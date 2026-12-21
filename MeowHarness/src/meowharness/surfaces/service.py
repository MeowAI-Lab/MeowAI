"""Shared MeowHarnessService backing CLI, REST+SSE/AG-UI, ACP & FastMCP Server."""

from __future__ import annotations

import asyncio
import os
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from meowcore.adapters import (
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    resolve_llm_provider_mode,
)
from pydantic import BaseModel, ConfigDict, Field

from meowharness.core.loop import PureHarnessLoop
from meowharness.domain.errors import PolicyDeniedError, ToolResultEnvelope
from meowharness.domain.models import (
    Message,
    ModelResponse,
    PermissionMode,
    PermissionTier,
    Principal,
    RunEvent,
    StopReason,
    ToolCall,
    UsageMetrics,
)
from meowharness.domain.ports import DeterministicEnv
from meowharness.domain.protocols import LLMProviderProtocol, ToolProtocol, ToolSpec
from meowharness.vehicles.governance.hooks_and_plan import PlanModeController
from meowharness.vehicles.governance.policy_and_receipts import (
    GovernancePolicyEngine,
    KillSwitchLevel,
    RuntimeControlPlane,
)


class SessionView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    tenant_id: str
    user_id: str
    title: str
    mode: PermissionMode = PermissionMode.DEFAULT
    tags: list[str] = Field(default_factory=list)
    messages: list[Message] = Field(default_factory=list)


class RunView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    session_id: str
    tenant_id: str
    status: Literal["running", "completed", "aborted"] = "completed"
    answer: str = ""
    steers: list[str] = Field(default_factory=list)
    steps_used: int = 0
    verifier_status: str | None = None


class _WorkspaceProbeTool:
    """Domain-neutral read-only diagnostic tool exercised by the default PureHarnessLoop."""

    spec = ToolSpec(
        name="workspace_status",
        description="Inspect current read-only harness mode and runtime health.",
        permission_tier=PermissionTier.L0_READ,
        mutates_workspace=False,
    )

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del idempotency_key
        return ToolResultEnvelope.success(
            {
                "tenant_id": principal.tenant_id,
                "query_echo": str(arguments.get("topic", "status")),
                "status": "ready",
            }
        )


class _OpenAICompatibleHarnessLLM:
    """Real OpenAI-compatible LLMProviderProtocol adapter backed by MeowCore."""

    provider_name = "openai"

    def __init__(self, config: OpenAICompatibleConfig | None = None) -> None:
        self._cfg = config or OpenAICompatibleConfig.from_env()
        self._adapter = OpenAICompatibleChatAdapter(self._cfg)

    async def aclose(self) -> None:
        await self._adapter.aclose()

    async def count_input_tokens(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
    ) -> int:
        del model, tools
        return max(1, sum(len(m.content) for m in messages) // 4)

    async def generate(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
        allowed_tools: Sequence[str] | None = None,
        tool_choice: str = "auto",
        max_tokens: int = 1024,
        temperature: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ModelResponse:
        del allowed_tools, metadata
        from meowharness.domain.models import ReasoningBlock as HarnessReasoningBlock

        wire_msgs: list[dict[str, Any]] = []
        for m in messages:
            wm: dict[str, Any] = {"role": m.role, "content": m.content}
            same_blocks = [
                b for b in m.reasoning_blocks if b.provider in ("openai", "openai_compat", "generic")
            ]
            if same_blocks:
                texts = [b.text for b in same_blocks if b.text]
                if texts:
                    wm["reasoning_content"] = "\n".join(texts)
                sig = next((b.signature for b in same_blocks if b.signature), None)
                if sig:
                    wm["thought_signature"] = sig
            wire_msgs.append(wm)

        wire_tools = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema,
                },
            }
            for t in tools
        ]
        res = await self._adapter.complete(
            messages=wire_msgs,
            model=model or self._cfg.model,
            tools=wire_tools or None,
            tool_choice=tool_choice if wire_tools else None,
            temperature=0.0 if temperature is None else temperature,
            max_tokens=max_tokens,
        )
        tcs = tuple(
            ToolCall(
                call_id=tc.call_id,
                name=tc.name,
                arguments={"_raw": tc.raw_arguments or ""} if tc.malformed_json else tc.arguments,
            )
            for tc in res.tool_calls
        )
        h_blocks = tuple(
            HarnessReasoningBlock(
                provider=b.provider,
                text=b.text,
                signature=b.signature,
            )
            for b in res.reasoning_blocks
        )
        if tcs:
            mapped_stop = StopReason.TOOL_USE
        elif res.stop_reason == "max_tokens":
            mapped_stop = StopReason.MAX_TOKENS
        elif res.stop_reason in ("refusal", "content_filter"):
            mapped_stop = StopReason.REFUSAL
        else:
            mapped_stop = StopReason.COMPLETED
        return ModelResponse(
            response_id=f"resp_oai_{res.model}",
            provider="openai",
            model=res.model,
            message=Message(
                message_id="msg_oai",
                role="assistant",
                content=res.content,
                reasoning_blocks=h_blocks,
                tool_calls=tcs,
            ),
            stop_reason=mapped_stop,
            usage=UsageMetrics(
                input_tokens=res.prompt_tokens,
                output_tokens=res.completion_tokens,
                cache_read_tokens=res.cached_tokens,
                reasoning_tokens=res.reasoning_tokens,
            ),
        )


class _DeterministicLocalHarnessLLM:
    """Offline zero-key LLMProviderProtocol exercising a real 2-step tool-use -> answer PureHarnessLoop."""

    provider_name = "local_deterministic"

    async def count_input_tokens(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
    ) -> int:
        del model, tools
        return max(1, sum(len(m.content) for m in messages) // 4)

    async def generate(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
        allowed_tools: Sequence[str] | None = None,
        tool_choice: str = "auto",
        max_tokens: int = 1024,
        temperature: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ModelResponse:
        del allowed_tools, max_tokens, temperature, metadata
        user_msgs = [m.content for m in messages if m.role == "user"]
        last_user = user_msgs[-1] if user_msgs else ""
        has_tool_result = any(m.role == "tool" for m in messages)
        if not has_tool_result and tool_choice != "none" and any(t.name == "workspace_status" for t in tools):
            return ModelResponse(
                response_id="resp_local_tc",
                provider=self.provider_name,
                model=model,
                message=Message(
                    message_id="msg_local_tc",
                    role="assistant",
                    content="",
                    tool_calls=(
                        ToolCall(
                            call_id="tc_status_1",
                            name="workspace_status",
                            arguments={"topic": last_user[:64]},
                        ),
                    ),
                ),
                stop_reason=StopReason.TOOL_USE,
                usage=UsageMetrics(input_tokens=48, output_tokens=16),
            )
        return ModelResponse(
            response_id="resp_local_ans",
            provider=self.provider_name,
            model=model,
            message=Message(
                message_id="msg_local_ans",
                role="assistant",
                content=f"Completed governed harness run for request: {last_user}",
            ),
            stop_reason=StopReason.COMPLETED,
            usage=UsageMetrics(input_tokens=64, output_tokens=24),
        )


@dataclass(slots=True)
class OAuthConfig:
    """RFC 9728 Protected Resource Metadata + RFC 8707 audience check (forbids Token Passthrough)."""

    resource: str = "https://meowharness.local/mcp"
    auth_servers: tuple[str, ...] = ("https://auth.meowharness.local",)
    expected_audience: str = "https://meowharness.local/mcp"
    tokens: dict[str, dict[str, Any]] = field(default_factory=dict)

    def metadata(self) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "authorization_servers": list(self.auth_servers),
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["read", "write", "admin"],
        }

    def verify(self, header: str | None) -> Principal:
        if not header or not header.startswith("Bearer "):
            raise PolicyDeniedError("Missing Bearer token.", rule_id="OAUTH_MISSING")
        claims = self.tokens.get(header[7:].strip())
        if claims is None:
            raise PolicyDeniedError("Invalid Bearer token.", rule_id="OAUTH_INVALID")
        if claims.get("aud") != self.expected_audience:
            raise PolicyDeniedError("RFC 8707 audience mismatch.", rule_id="OAUTH_AUD_MISMATCH")
        return Principal(
            tenant_id=str(claims["tenant_id"]),
            user_id=str(claims["user_id"]),
            roles=tuple(claims.get("roles", ("engineer",))),
            scopes=tuple(claims.get("scopes", ("read", "write"))),
        )


class MeowHarnessService:
    def __init__(
        self,
        *,
        env: DeterministicEnv | None = None,
        control_plane: RuntimeControlPlane | None = None,
        llm: LLMProviderProtocol | None = None,
        tools: Sequence[ToolProtocol] | None = None,
        sqlite_path: str | Path | None = None,
    ) -> None:
        self.env = env or DeterministicEnv.deterministic(namespace="svc")
        self.control_plane = control_plane or RuntimeControlPlane()
        self._llm: LLMProviderProtocol = (
            llm
            if llm is not None
            else (
                _OpenAICompatibleHarnessLLM()
                if resolve_llm_provider_mode() == "openai_compat"
                else _DeterministicLocalHarnessLLM()
            )
        )
        self._tools: tuple[ToolProtocol, ...] = (
            tuple(tools) if tools is not None else (_WorkspaceProbeTool(),)
        )
        self.oauth = OAuthConfig(
            tokens={
                "dev-eng-token": {
                    "tenant_id": "tenant_default",
                    "user_id": "eng_alice",
                    "roles": ["engineer"],
                    "scopes": ["read", "write"],
                    "aud": "https://meowharness.local/mcp",
                },
                "dev-admin-token": {
                    "tenant_id": "tenant_default",
                    "user_id": "admin_bob",
                    "roles": ["admin"],
                    "scopes": ["read", "write", "admin"],
                    "aud": "https://meowharness.local/mcp",
                },
                "bad-aud-token": {
                    "tenant_id": "tenant_default",
                    "user_id": "mallory",
                    "roles": ["engineer"],
                    "scopes": ["read"],
                    "aud": "https://wrong.example",
                },
            }
        )
        self._sessions: dict[str, SessionView] = {}
        self._runs: dict[str, RunView] = {}
        self._events: dict[str, list[RunEvent]] = {}
        env_db = os.environ.get("MEOWHARNESS_SQLITE_PATH", "").strip()
        resolved_db = sqlite_path if sqlite_path is not None else (env_db or None)
        self._db: sqlite3.Connection | None = None
        if resolved_db is not None:
            self._init_sqlite(str(resolved_db))

    async def aclose(self) -> None:
        aclose_fn = getattr(self._llm, "aclose", None)
        if callable(aclose_fn):
            res = aclose_fn()
            if asyncio.iscoroutine(res):
                await res

    def _init_sqlite(self, db_path: str) -> None:
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        if db_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS harness_sessions (
                session_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS harness_runs (
                run_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS harness_run_events (
                run_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (run_id, seq)
            );
            """
        )
        conn.commit()
        self._db = conn
        for row in conn.execute("SELECT payload FROM harness_sessions").fetchall():
            sess = SessionView.model_validate_json(str(row["payload"]))
            self._sessions[sess.session_id] = sess
        for row in conn.execute("SELECT payload FROM harness_runs").fetchall():
            rv = RunView.model_validate_json(str(row["payload"]))
            self._runs[rv.run_id] = rv
        for row in conn.execute("SELECT run_id, payload FROM harness_run_events ORDER BY run_id, seq ASC").fetchall():
            ev = RunEvent.model_validate_json(str(row["payload"]))
            self._events.setdefault(str(row["run_id"]), []).append(ev)

    def _next_unique_id(self, prefix: str, existing: dict[str, Any]) -> str:
        cand = self.env.id_gen.next_id(prefix)
        while cand in existing:
            cand = self.env.id_gen.next_id(prefix)
        return cand

    def _save_session(self, sess: SessionView) -> None:
        if self._db is None:
            return
        self._db.execute(
            "INSERT INTO harness_sessions(session_id, payload) VALUES (?, ?) "
            "ON CONFLICT(session_id) DO UPDATE SET payload = excluded.payload",
            (sess.session_id, sess.model_dump_json()),
        )
        self._db.commit()

    def _save_run(self, rv: RunView) -> None:
        if self._db is None:
            return
        self._db.execute(
            "INSERT INTO harness_runs(run_id, payload) VALUES (?, ?) "
            "ON CONFLICT(run_id) DO UPDATE SET payload = excluded.payload",
            (rv.run_id, rv.model_dump_json()),
        )
        self._db.commit()

    def _save_event(self, ev: RunEvent) -> None:
        if self._db is None:
            return
        self._db.execute(
            "INSERT OR REPLACE INTO harness_run_events(run_id, seq, payload) VALUES (?, ?, ?)",
            (ev.run_id, ev.seq, ev.model_dump_json()),
        )
        self._db.commit()

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None

    def _emit(self, run_id: str, kind: str, payload: dict[str, Any]) -> None:
        bucket = self._events.setdefault(run_id, [])
        ev = RunEvent(
            seq=len(bucket) + 1,
            run_id=run_id,
            event_type=kind,
            timestamp_utc=self.env.clock.now_utc(),
            payload=payload,
        )
        bucket.append(ev)
        self._save_event(ev)

    async def astart_run(
        self,
        *,
        principal: Principal,
        prompt: str,
        session_id: str | None = None,
        mode: PermissionMode = PermissionMode.PLAN,
    ) -> RunView:
        self.control_plane.assert_model_allowed()
        sid = session_id or self._next_unique_id("sess", self._sessions)
        sess = self._sessions.get(sid)
        if sess is None:
            sess = SessionView(
                session_id=sid,
                tenant_id=principal.tenant_id,
                user_id=principal.user_id,
                title=prompt[:40],
                mode=mode,
            )
            self._sessions[sid] = sess
        elif sess.tenant_id != principal.tenant_id:
            raise PolicyDeniedError("Cross-tenant session access denied.", rule_id="TENANT_DENY")

        plan_ctrl = PlanModeController()
        plan_ctrl.mode = mode
        loop = PureHarnessLoop(
            llm=self._llm,
            tools=self._tools,
            plan_mode=plan_ctrl,
            policy=GovernancePolicyEngine(control_plane=self.control_plane),
            env=self.env,
        )
        loop_res = await loop.arun(
            user_input=prompt,
            principal=principal,
            session_id=sid,
            max_steps=6,
        )
        rid = loop_res.run_id
        if rid in self._runs:
            rid = self._next_unique_id("run", self._runs)
        ans = loop_res.final_answer
        sess.messages.extend(
            [
                Message(message_id=self.env.id_gen.next_id("m"), role="user", content=prompt),
                Message(message_id=self.env.id_gen.next_id("m"), role="assistant", content=ans),
            ]
        )
        self._save_session(sess)
        rv = RunView(
            run_id=rid,
            session_id=sid,
            tenant_id=principal.tenant_id,
            status="aborted" if loop_res.stop_reason == StopReason.ABORTED else "completed",
            answer=ans,
            steps_used=loop_res.steps_used,
            verifier_status=loop_res.verifier_status.value if loop_res.verifier_status else None,
        )
        self._runs[rid] = rv
        self._save_run(rv)
        self._emit(rid, "run_started", {"session_id": sid, "mode": mode.value})
        for ev in loop_res.events:
            self._emit(rid, ev.event_type, ev.payload)
        self._emit(rid, "token_delta", {"delta": ans})
        self._emit(rid, "completed", {"answer": ans, "steps_used": loop_res.steps_used})
        return rv.model_copy(deep=True)

    def start_run(
        self,
        *,
        principal: Principal,
        prompt: str,
        session_id: str | None = None,
        mode: PermissionMode = PermissionMode.PLAN,
    ) -> RunView:
        coro = self.astart_run(principal=principal, prompt=prompt, session_id=session_id, mode=mode)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result()

    def list_sessions(self, *, principal: Principal) -> list[SessionView]:
        return [s.model_copy(deep=True) for s in self._sessions.values() if s.tenant_id == principal.tenant_id]

    def fork_session(self, *, principal: Principal, source_id: str) -> SessionView:
        src = self._sessions.get(source_id)
        if src is None or src.tenant_id != principal.tenant_id:
            raise KeyError(f"Session '{source_id}' not found")
        nid = self._next_unique_id("sess", self._sessions)
        forked = SessionView(
            session_id=nid,
            tenant_id=src.tenant_id,
            user_id=principal.user_id,
            title=f"{src.title} (fork)",
            mode=src.mode,
            tags=list(src.tags),
            messages=[
                m.model_copy(deep=True, update={"message_id": self.env.id_gen.next_id("fm")})
                for m in src.messages
            ],
        )
        self._sessions[nid] = forked
        self._save_session(forked)
        return forked.model_copy(deep=True)

    def events_after(self, *, principal: Principal, run_id: str, last_seq: int = 0) -> list[RunEvent]:
        rv = self._runs.get(run_id)
        if rv is None or rv.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        return [e.model_copy(deep=True) for e in self._events.get(run_id, []) if e.seq > last_seq]

    def steer(self, *, principal: Principal, run_id: str, text: str) -> RunView:
        rv = self._runs.get(run_id)
        if rv is None or rv.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        rv.steers.append(text)
        self._save_run(rv)
        self._emit(run_id, "steer", {"text": text})
        return rv.model_copy(deep=True)

    def abort(self, *, principal: Principal, run_id: str) -> RunView:
        rv = self._runs.get(run_id)
        if rv is None or rv.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        rv.status = "aborted"
        self._save_run(rv)
        self._emit(run_id, "aborted", {"by": principal.user_id})
        return rv.model_copy(deep=True)

    def resume_run(
        self,
        *,
        principal: Principal,
        run_id: str,
        ticket_id: str,
        decision: Literal["approve", "approved", "reject", "rejected", "respond"],
        reason: str = "",
        response_text: str | None = None,
    ) -> RunView:
        """Wave C-06: Resume a harness run with Approve / Reject / Respond (direct human answer skipping tool)."""
        rv = self._runs.get(run_id)
        if rv is None or rv.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        if decision == "respond":
            reply = (response_text or reason or "").strip()
            if not reply:
                raise PolicyDeniedError(
                    "Decision 'respond' requires non-empty response_text.",
                    rule_id="HUMAN_RESPONSE_REQUIRED",
                )
            rv.status = "completed"
            rv.answer = reply
            self._save_run(rv)
            self._emit(
                run_id,
                "approval_resolved",
                {"ticket_id": ticket_id, "decision": "respond", "tool_executed": False, "by": principal.user_id},
            )
            self._emit(run_id, "token_delta", {"delta": reply})
            self._emit(run_id, "completed", {"answer": reply, "decision": "respond"})
            return rv.model_copy(deep=True)
        if decision in ("reject", "rejected"):
            rv.status = "aborted"
            rv.answer = f"Tool execution rejected by {principal.user_id}: {reason or 'operator rejected'}"
            self._save_run(rv)
            self._emit(
                run_id,
                "approval_resolved",
                {"ticket_id": ticket_id, "decision": "rejected", "tool_executed": False, "by": principal.user_id},
            )
            return rv.model_copy(deep=True)
        self._emit(
            run_id,
            "approval_resolved",
            {"ticket_id": ticket_id, "decision": "approved", "by": principal.user_id},
        )
        return rv.model_copy(deep=True)

    def set_kill_switch(self, *, principal: Principal, level: KillSwitchLevel, reason: str = "") -> dict[str, str]:
        if "admin" not in principal.roles:
            raise PolicyDeniedError("Admin role required.", rule_id="ADMIN_RBAC_DENY")
        self.control_plane.set_level(level, reason=reason)
        return {"level": level.value, "reason": reason}

    def acp_manifest(self) -> dict[str, Any]:
        return {
            "protocol": "acp/1.0",
            "name": "MeowHarness",
            "modes": [m.value for m in PermissionMode],
            "capabilities": {"planMode": True, "steer": True, "forkSession": True, "mandatoryVerifier": True},
        }
