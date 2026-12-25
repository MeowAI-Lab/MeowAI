"""Shared MeowHarnessService backing CLI, REST+SSE/AG-UI, ACP & FastMCP Server."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from meowcore.adapters import (
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    resolve_llm_provider_mode,
)
from meowcore.config_base import is_dev_environment, resolve_strict_environment
from meowcore.protocol import BearerAuthError, verify_signed_bearer_token
from meowcore.verifier_kit import ReleaseBundle
from pydantic import BaseModel, ConfigDict, Field

from meowharness.config import HarnessSettings
from meowharness.core.loop import LiveTurnControl, PureHarnessLoop
from meowharness.domain.errors import ApprovalRequiredError, PolicyDeniedError, ToolResultEnvelope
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
from meowharness.domain.protocols import (
    LLMProviderProtocol,
    ToolProtocol,
    ToolSpec,
    VerifierProtocol,
)
from meowharness.vehicles.context.compaction import ContextCompactionEngine
from meowharness.vehicles.extensibility.scaffolding import run_entropy_doc_gardening_check
from meowharness.vehicles.extensibility.skills_mcp_rag import SkillCatalog
from meowharness.vehicles.governance.hooks_and_plan import PlanModeController
from meowharness.vehicles.governance.policy_and_receipts import (
    GovernancePolicyEngine,
    KillSwitchLevel,
    RuntimeControlPlane,
)
from meowharness.vehicles.verifier.harbor_runner import MultiStageStopVerifier
from meowharness.vehicles.workspace.aci_tools import build_builtin_aci_tools
from meowharness.vehicles.workspace.fs_and_repomap import RepoMapBuilder, WorkspaceCheckpointer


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
    status: Literal["running", "completed", "aborted", "awaiting_approval", "failed", "refused"] = "completed"
    answer: str = ""
    steers: list[str] = Field(default_factory=list)
    steps_used: int = 0
    verifier_status: str | None = None
    pending_ticket_id: str | None = None
    pending_action_digest: str | None = None


@dataclass(slots=True)
class PendingApprovalTicket:
    ticket_id: str
    run_id: str
    tenant_id: str
    initiator_id: str
    action_digest: str
    reason: str
    expires_at_utc: datetime
    consumed: bool = False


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
            role = m.role if m.role in ("system", "developer", "user", "assistant", "tool") else "user"
            wm: dict[str, Any] = {"role": role, "content": m.content or ""}
            if role == "assistant" and m.tool_calls:
                wm["tool_calls"] = [
                    {
                        "id": tc.call_id,
                        "type": "function",
                        "function": {
                            "name": tc.name,
                            "arguments": json.dumps(tc.arguments, ensure_ascii=False),
                        },
                    }
                    for tc in m.tool_calls
                ]
            if role == "tool" and m.tool_result is not None:
                wm["tool_call_id"] = m.tool_result.call_id
                wm["name"] = m.tool_result.tool_name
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
        _synthetic_models = {
            "plan-reasoner",
            "act-coder",
            "frontier-default",
            "fallback-frontier",
            "small-default",
        }
        resolved_model = self._cfg.model if (not model or model in _synthetic_models) else model
        low_model = resolved_model.lower()
        is_reasoning_model = any(
            low_model.startswith(p) or f"/{p}" in low_model for p in ("o1", "o3", "o4", "gpt-5")
        )
        eff_temp = None if is_reasoning_model else (0.0 if temperature is None else temperature)
        res = await self._adapter.complete(
            messages=wire_msgs,
            model=resolved_model,
            tools=wire_tools or None,
            tool_choice=tool_choice if wire_tools else None,
            temperature=eff_temp,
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
        uncached_in = max(0, res.prompt_tokens - res.cached_tokens)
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
                input_tokens=uncached_in,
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
    """RFC 9728 Protected Resource Metadata + signed v1.* Bearer / Admin token / dev-only fallback."""

    resource: str = "https://meowharness.local/mcp"
    auth_servers: tuple[str, ...] = ("https://auth.meowharness.local",)
    expected_audience: str = "https://meowharness.local/mcp"
    expected_jwt_audience: str = "meowharness"
    hmac_secret: str | None = None
    admin_token: str | None = None
    environment: str = "dev"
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
        raw = header[7:].strip()
        if not raw:
            raise PolicyDeniedError("Missing Bearer token.", rule_id="OAUTH_MISSING")
        if self.admin_token and hmac.compare_digest(raw, self.admin_token):
            return Principal(
                tenant_id="tenant_default",
                user_id="admin_static",
                roles=("admin",),
                scopes=("read", "write", "admin"),
            )
        if raw.startswith("v1.") and self.hmac_secret:
            try:
                claims = verify_signed_bearer_token(
                    header,
                    secret=self.hmac_secret,
                    expected_audience=self.expected_jwt_audience,
                )
            except BearerAuthError as exc:
                raise PolicyDeniedError(str(exc), rule_id=exc.code) from exc
            return Principal(
                tenant_id=claims.tenant_id,
                user_id=claims.user_id,
                roles=claims.roles,
                scopes=claims.scopes,
            )
        if not is_dev_environment(self.environment):
            raise PolicyDeniedError(
                "Unsigned static tokens are forbidden outside dev/test environments.",
                rule_id="OAUTH_INVALID",
            )
        matched_claims: dict[str, Any] | None = None
        for k, v in self.tokens.items():
            if hmac.compare_digest(raw, k):
                matched_claims = v
                break
        if matched_claims is None:
            raise PolicyDeniedError("Invalid Bearer token.", rule_id="OAUTH_INVALID")
        if matched_claims.get("aud") != self.expected_audience:
            raise PolicyDeniedError("RFC 8707 audience mismatch.", rule_id="OAUTH_AUD_MISMATCH")
        return Principal(
            tenant_id=str(matched_claims["tenant_id"]),
            user_id=str(matched_claims["user_id"]),
            roles=tuple(matched_claims.get("roles", ("engineer",))),
            scopes=tuple(matched_claims.get("scopes", ("read", "write"))),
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
        settings: HarnessSettings | None = None,
        workspace_root: Path | None = None,
        skills_root: Path | None = None,
        verifier: VerifierProtocol | None = None,
    ) -> None:
        self.settings = settings or HarnessSettings()
        effective_env = resolve_strict_environment("MEOWHARNESS", explicit=self.settings.environment)
        self.environment = effective_env
        self.in_isolated_sandbox = bool(self.settings.in_isolated_sandbox)
        self.env = env or DeterministicEnv()
        self.control_plane = control_plane or RuntimeControlPlane()
        self._workspace_root = workspace_root.resolve() if workspace_root is not None else None
        resolved_skills = (
            skills_root.resolve()
            if skills_root is not None
            else ((self._workspace_root / "skills") if self._workspace_root is not None else None)
        )
        self._skills_root = resolved_skills
        self._skill_catalog: SkillCatalog | None = (
            SkillCatalog(resolved_skills) if resolved_skills is not None else None
        )
        self._policy_engine = GovernancePolicyEngine(control_plane=self.control_plane)
        self._compaction_engine = ContextCompactionEngine()
        self._checkpointer: WorkspaceCheckpointer | None = (
            WorkspaceCheckpointer(self._workspace_root) if self._workspace_root is not None else None
        )
        self._verifier: VerifierProtocol = verifier or MultiStageStopVerifier(
            workspace_root=self._workspace_root
        )
        self._llm: LLMProviderProtocol = (
            llm
            if llm is not None
            else (
                _OpenAICompatibleHarnessLLM()
                if resolve_llm_provider_mode() == "openai_compat"
                else _DeterministicLocalHarnessLLM()
            )
        )
        if tools is not None:
            self._tools: tuple[ToolProtocol, ...] = tuple(tools)
        elif self._workspace_root is not None:
            self._tools = (_WorkspaceProbeTool(), *build_builtin_aci_tools(self._workspace_root))
        else:
            self._tools = (_WorkspaceProbeTool(),)
        dev_tokens: dict[str, dict[str, Any]] = (
            {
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
            if is_dev_environment(effective_env)
            else {}
        )
        self.oauth = OAuthConfig(
            hmac_secret=self.settings.hmac_secret,
            admin_token=self.settings.admin_token,
            environment=effective_env,
            tokens=dev_tokens,
        )
        self._sessions: dict[str, SessionView] = {}
        self._runs: dict[str, RunView] = {}
        self._events: dict[str, list[RunEvent]] = {}
        self._pending_tickets: dict[str, PendingApprovalTicket] = {}
        self._active_controls: dict[str, LiveTurnControl] = {}
        self._db_lock = threading.Lock()
        env_db = self.settings.sqlite_path or os.environ.get("MEOWHARNESS_SQLITE_PATH", "").strip()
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
        self.close()

    def _init_sqlite(self, db_path: str) -> None:
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        with self._db_lock:
            conn.execute("PRAGMA busy_timeout = 5000;")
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
            for row in conn.execute("SELECT payload FROM harness_sessions ORDER BY rowid DESC LIMIT 2000").fetchall():
                sess = SessionView.model_validate_json(str(row["payload"]))
                self._sessions[sess.session_id] = sess
            for row in conn.execute("SELECT payload FROM harness_runs ORDER BY rowid DESC LIMIT 5000").fetchall():
                rv = RunView.model_validate_json(str(row["payload"]))
                self._runs[rv.run_id] = rv
            for row in conn.execute("SELECT run_id, payload FROM harness_run_events ORDER BY run_id, seq ASC").fetchall():
                rid = str(row["run_id"])
                if rid in self._runs:
                    ev = RunEvent.model_validate_json(str(row["payload"]))
                    self._events.setdefault(rid, []).append(ev)

    def _next_unique_id(self, prefix: str, existing: dict[str, Any]) -> str:
        cand = self.env.id_gen.next_id(prefix)
        while cand in existing:
            cand = self.env.id_gen.next_id(prefix)
        return cand

    def _save_session(self, sess: SessionView) -> None:
        if self._db is None:
            return
        with self._db_lock:
            self._db.execute(
                "INSERT INTO harness_sessions(session_id, payload) VALUES (?, ?) "
                "ON CONFLICT(session_id) DO UPDATE SET payload = excluded.payload",
                (sess.session_id, sess.model_dump_json()),
            )
            self._db.commit()

    def _save_run(self, rv: RunView) -> None:
        if self._db is None:
            return
        with self._db_lock:
            self._db.execute(
                "INSERT INTO harness_runs(run_id, payload) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET payload = excluded.payload",
                (rv.run_id, rv.model_dump_json()),
            )
            self._db.commit()

    def _save_event(self, ev: RunEvent) -> None:
        if self._db is None:
            return
        with self._db_lock:
            self._db.execute(
                "INSERT OR REPLACE INTO harness_run_events(run_id, seq, payload) VALUES (?, ?, ?)",
                (ev.run_id, ev.seq, ev.model_dump_json()),
            )
            self._db.commit()

    def close(self) -> None:
        with self._db_lock:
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
        max_steps: int = 6,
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

        plan_ctrl = PlanModeController(
            initial_mode=mode,
            in_isolated_sandbox=self.in_isolated_sandbox,
            preserve_static_tool_prefix=True,
        )
        loop = PureHarnessLoop(
            llm=self._llm,
            tools=self._tools,
            plan_mode=plan_ctrl,
            policy=GovernancePolicyEngine(control_plane=self.control_plane),
            verifier=self._verifier,
            env=self.env,
        )
        prior_msgs = list(sess.messages)
        ctrl = LiveTurnControl()
        pre_run_id = self._next_unique_id("run", self._runs)
        self._active_controls[pre_run_id] = ctrl
        try:
            loop_res = await loop.arun(
                user_input=prompt,
                principal=principal,
                session_id=sid,
                max_steps=max_steps,
                control=ctrl,
                prior_messages=prior_msgs,
            )
        finally:
            self._active_controls.pop(pre_run_id, None)
        rid = loop_res.run_id
        if rid in self._runs:
            rid = pre_run_id
        ans = loop_res.final_answer
        sess.messages.extend(
            [
                Message(message_id=self.env.id_gen.next_id("m"), role="user", content=prompt),
                Message(message_id=self.env.id_gen.next_id("m"), role="assistant", content=ans),
            ]
        )
        await asyncio.to_thread(self._save_session, sess)

        status_map: dict[StopReason, Literal["running", "completed", "aborted", "awaiting_approval", "failed", "refused"]] = {
            StopReason.COMPLETED: "completed",
            StopReason.ABORTED: "aborted",
            StopReason.REQUIRES_ACTION: "awaiting_approval",
            StopReason.REFUSAL: "refused",
            StopReason.BUDGET_EXCEEDED: "failed",
            StopReason.LOOP_DETECTED: "failed",
            StopReason.VERIFIER_LIMIT: "failed",
            StopReason.MAX_TOKENS: "failed",
        }
        run_status = status_map.get(loop_res.stop_reason, "failed")
        pending_ticket_id: str | None = None
        pending_digest: str | None = None
        if run_status == "awaiting_approval":
            apv_ev = next((e for e in reversed(loop_res.events) if e.event_type == "approval_required"), None)
            pending_ticket_id = (
                str(apv_ev.payload.get("ticket_id")) if apv_ev and apv_ev.payload.get("ticket_id") else self.env.id_gen.next_id("tkt")
            )
            pending_digest = (
                str(apv_ev.payload.get("action_digest", "")) if apv_ev else ""
            )
            self._pending_tickets[pending_ticket_id] = PendingApprovalTicket(
                ticket_id=pending_ticket_id,
                run_id=rid,
                tenant_id=principal.tenant_id,
                initiator_id=principal.user_id,
                action_digest=pending_digest,
                reason=str(apv_ev.payload.get("reason", "")) if apv_ev else ans,
                expires_at_utc=self.env.clock.now_utc() + timedelta(seconds=900),
            )

        rv = RunView(
            run_id=rid,
            session_id=sid,
            tenant_id=principal.tenant_id,
            status=run_status,
            answer=ans,
            steps_used=loop_res.steps_used,
            verifier_status=loop_res.verifier_status.value if loop_res.verifier_status else None,
            pending_ticket_id=pending_ticket_id,
            pending_action_digest=pending_digest,
        )
        self._runs[rid] = rv
        await asyncio.to_thread(self._save_run, rv)
        self._emit(rid, "run_started", {"session_id": sid, "mode": mode.value})
        for ev in loop_res.events:
            self._emit(rid, ev.event_type, ev.payload)
        if run_status == "completed":
            self._emit(rid, "token_delta", {"delta": ans})
            self._emit(rid, "completed", {"answer": ans, "steps_used": loop_res.steps_used})
        elif run_status == "awaiting_approval":
            self._emit(
                rid,
                "awaiting_approval",
                {"ticket_id": pending_ticket_id, "action_digest": pending_digest, "reason": ans},
            )
        elif run_status == "aborted":
            self._emit(rid, "aborted", {"answer": ans, "steps_used": loop_res.steps_used})
        else:
            self._emit(
                rid,
                "failed",
                {"stop_reason": loop_res.stop_reason.value, "answer": ans, "steps_used": loop_res.steps_used},
            )
        return rv.model_copy(deep=True)

    def start_run(
        self,
        *,
        principal: Principal,
        prompt: str,
        session_id: str | None = None,
        mode: PermissionMode = PermissionMode.PLAN,
        max_steps: int = 6,
    ) -> RunView:
        coro = self.astart_run(
            principal=principal, prompt=prompt, session_id=session_id, mode=mode, max_steps=max_steps
        )
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result()

    def get_run(self, *, principal: Principal, run_id: str) -> RunView:
        rv = self._runs.get(run_id)
        if rv is None or rv.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        return rv.model_copy(deep=True)

    async def arewind_session(
        self,
        *,
        principal: Principal,
        session_id: str,
        mode: Literal["both", "conversation_only", "code_only", "summarize_from_here"] = "conversation_only",
        up_to_message_id: str | None = None,
        checkpoint_id: str | None = None,
        summary_text: str | None = None,
    ) -> dict[str, Any]:
        """4-mode session/workspace rewind (`both` | `conversation_only` | `code_only` | `summarize_from_here`)."""
        sess = self._sessions.get(session_id)
        if sess is None or sess.tenant_id != principal.tenant_id:
            raise KeyError(f"Session '{session_id}' not found")
        out: dict[str, Any] = {"mode": mode, "session_id": session_id}
        if mode in ("both", "conversation_only"):
            if up_to_message_id:
                idx = next((i for i, m in enumerate(sess.messages) if m.message_id == up_to_message_id), None)
                if idx is None:
                    raise KeyError(f"Message '{up_to_message_id}' not found in session '{session_id}'")
                sess.messages = list(sess.messages[: idx + 1])
            elif sess.messages:
                sess.messages = list(sess.messages[:-1])
            await asyncio.to_thread(self._save_session, sess)
            out["messages_remaining"] = len(sess.messages)
        if mode in ("both", "code_only"):
            if self._checkpointer is None:
                raise PolicyDeniedError(
                    "Code rewind requires workspace_root to be configured.",
                    rule_id="WORKSPACE_NOT_MOUNTED",
                )
            if not checkpoint_id:
                raise ValueError(f"Rewind mode '{mode}' requires checkpoint_id.")
            await self._checkpointer.restore(checkpoint_id)
            out["workspace_restored"] = checkpoint_id
        if mode == "summarize_from_here":
            summary = summary_text or "Rewound branch summarized from checkpoint."
            sess.messages.append(
                Message(
                    message_id=f"compact_summary_{self.env.id_gen.next_id('rw')}",
                    role="developer",
                    content=f"<compaction_summary>{summary}</compaction_summary>",
                )
            )
            await asyncio.to_thread(self._save_session, sess)
            out["summary_boundary_written"] = True
            out["messages_remaining"] = len(sess.messages)
        return out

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
        if rv.status in ("aborted", "failed", "refused"):
            raise PolicyDeniedError(f"Cannot steer terminal run '{run_id}' ({rv.status}).", rule_id="RUN_TERMINAL_STATE")
        ctrl = self._active_controls.get(run_id)
        if ctrl is not None:
            ctrl.steer(text)
        rv.steers.append(text)
        self._save_run(rv)
        self._emit(run_id, "steer", {"text": text})
        return rv.model_copy(deep=True)

    def abort(self, *, principal: Principal, run_id: str) -> RunView:
        rv = self._runs.get(run_id)
        if rv is None or rv.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        if rv.status in ("completed", "aborted", "failed", "refused"):
            raise PolicyDeniedError(f"Cannot abort terminal run '{run_id}' ({rv.status}).", rule_id="RUN_TERMINAL_STATE")
        ctrl = self._active_controls.get(run_id)
        if ctrl is not None:
            ctrl.abort()
        rv.status = "aborted"
        self._save_run(rv)
        self._emit(run_id, "aborted", {"by": principal.user_id})
        return rv.model_copy(deep=True)

    def register_pending_approval(
        self,
        *,
        run_id: str,
        tenant_id: str,
        initiator_id: str,
        ticket_id: str,
        action_digest: str,
        reason: str = "",
        ttl_seconds: float = 900.0,
    ) -> PendingApprovalTicket:
        rv = self._runs.get(run_id)
        if rv is None or rv.tenant_id != tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        ticket = PendingApprovalTicket(
            ticket_id=ticket_id,
            run_id=run_id,
            tenant_id=tenant_id,
            initiator_id=initiator_id,
            action_digest=action_digest,
            reason=reason,
            expires_at_utc=self.env.clock.now_utc() + timedelta(seconds=ttl_seconds),
        )
        self._pending_tickets[ticket_id] = ticket
        rv.status = "awaiting_approval"
        rv.pending_ticket_id = ticket_id
        rv.pending_action_digest = action_digest
        self._save_run(rv)
        return ticket

    def resume_run(
        self,
        *,
        principal: Principal,
        run_id: str,
        ticket_id: str,
        decision: Literal["approve", "approved", "reject", "rejected", "respond"],
        reason: str = "",
        response_text: str | None = None,
        action_digest: str | None = None,
    ) -> RunView:
        """Resume an awaiting_approval harness run with RBAC, SoD, ticket/digest verification & kill-switch check."""
        self.control_plane.assert_model_allowed()
        rv = self._runs.get(run_id)
        if rv is None or rv.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        if rv.status != "awaiting_approval":
            raise PolicyDeniedError(
                f"Run '{run_id}' is not awaiting approval (status={rv.status}).",
                rule_id="RUN_NOT_AWAITING_APPROVAL",
            )
        if not any(r in ("admin", "approver") for r in principal.roles):
            raise PolicyDeniedError(
                "Approver or admin role required to resolve HITL approval.",
                rule_id="APPROVER_RBAC_DENY",
            )
        ticket = self._pending_tickets.get(ticket_id)
        if (
            ticket is None
            or ticket.consumed
            or ticket.run_id != run_id
            or ticket.tenant_id != principal.tenant_id
        ):
            raise PolicyDeniedError(
                f"Unknown, consumed, or mismatched approval ticket '{ticket_id}'.",
                rule_id="INVALID_APPROVAL_TICKET",
            )
        if self.env.clock.now_utc() >= ticket.expires_at_utc:
            raise PolicyDeniedError(
                f"Approval ticket '{ticket_id}' has expired.",
                rule_id="APPROVAL_TICKET_EXPIRED",
            )
        if principal.user_id == ticket.initiator_id:
            raise PolicyDeniedError(
                "Separation of Duties violation: run initiator cannot approve their own request.",
                rule_id="SOD_SELF_APPROVAL_DENY",
            )
        if action_digest is not None and not hmac.compare_digest(action_digest, ticket.action_digest):
            raise PolicyDeniedError(
                "Action digest mismatch on HITL approval.",
                rule_id="ACTION_DIGEST_MISMATCH",
            )

        if decision == "respond":
            reply = (response_text or reason or "").strip()
            if not reply:
                raise PolicyDeniedError(
                    "Decision 'respond' requires non-empty response_text.",
                    rule_id="HUMAN_RESPONSE_REQUIRED",
                )
            ticket.consumed = True
            rv.status = "completed"
            rv.answer = reply
            rv.pending_ticket_id = None
            rv.pending_action_digest = None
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
            ticket.consumed = True
            rv.status = "aborted"
            rv.answer = f"Tool execution rejected by {principal.user_id}: {reason or 'operator rejected'}"
            rv.pending_ticket_id = None
            rv.pending_action_digest = None
            self._save_run(rv)
            self._emit(
                run_id,
                "approval_resolved",
                {"ticket_id": ticket_id, "decision": "rejected", "tool_executed": False, "by": principal.user_id},
            )
            self._emit(run_id, "aborted", {"answer": rv.answer, "decision": "rejected"})
            return rv.model_copy(deep=True)
        ticket.consumed = True
        rv.status = "completed"
        rv.answer = f"Approved by {principal.user_id} and completed."
        rv.pending_ticket_id = None
        rv.pending_action_digest = None
        self._save_run(rv)
        self._emit(
            run_id,
            "approval_resolved",
            {"ticket_id": ticket_id, "decision": "approved", "tool_executed": True, "by": principal.user_id},
        )
        self._emit(run_id, "token_delta", {"delta": rv.answer})
        self._emit(run_id, "completed", {"answer": rv.answer, "decision": "approved"})
        return rv.model_copy(deep=True)

    def set_kill_switch(
        self,
        *,
        principal: Principal,
        level: KillSwitchLevel,
        reason: str = "",
        shed_lanes: list[str] | None = None,
    ) -> dict[str, Any]:
        if "admin" not in principal.roles:
            raise PolicyDeniedError("Admin role required.", rule_id="ADMIN_RBAC_DENY")
        self.control_plane.set_level(level, reason=reason, shed_lanes=shed_lanes)
        return {"level": level.value, "reason": reason, "shed_lanes": sorted(self.control_plane.shed_lanes)}

    def release_bundle(self, *, policy_sha256: str = "") -> ReleaseBundle:
        return ReleaseBundle(
            service="MeowHarness",
            code_version="0.1.0",
            model_snapshots={"plan": "plan-reasoner", "act": "act-coder"},
            policy_sha256=policy_sha256,
        )

    def acp_manifest(self) -> dict[str, Any]:
        return {
            "protocol": "acp/1.0",
            "name": "MeowHarness",
            "modes": [m.value for m in PermissionMode],
            "capabilities": {"planMode": True, "steer": True, "forkSession": True, "mandatoryVerifier": True},
            "tools": [t.spec.name for t in self._tools],
            "release_bundle": self.release_bundle().model_dump(mode="json"),
        }

    # --- Atomic Vehicle Facade (Shared by SDK, REST /v1/components/*, MCP & CLI) ---
    def list_components(self) -> dict[str, Any]:
        return {
            "service": "MeowHarness",
            "kill_switch": self.control_plane.level.value,
            "workspace_mounted": self._workspace_root is not None,
            "skills_mounted": self._skill_catalog is not None,
            "mounted_tools": [t.spec.name for t in self._tools],
            "vehicles": [
                "workspace_aci_and_repomap",
                "context_compaction_and_gssc",
                "governance_hooks_plan_and_policy",
                "skills_l1_l2_l3_and_scaffolding",
                "subagents_and_worktree",
                "mandatory_and_harbor_verifier",
                "budget_and_resilience",
                "otel_observability",
            ],
        }

    async def component_policy_check(
        self,
        *,
        principal: Principal,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        mode: PermissionMode = PermissionMode.PLAN,
        permission_tier: PermissionTier = PermissionTier.L0_READ,
        mutates_workspace: bool = False,
    ) -> dict[str, Any]:
        """Dry-run Vehicle 3 governance evaluation (KillSwitch + Trust + PlanMode + ShellAstGuard)."""
        spec = ToolSpec(
            name=tool_name,
            description=f"Dry-run policy check for {tool_name}",
            input_schema={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
            strict=False,
            permission_tier=permission_tier,
            mutates_workspace=mutates_workspace,
        )
        try:
            dec = await self._policy_engine.authorize_tool(
                spec=spec,
                arguments=dict(arguments or {}),
                principal=principal,
                mode=mode,
            )
            return {
                "action": dec.action.value,
                "rule_id": dec.rule_id,
                "reason": dec.reason,
                "tool_name": tool_name,
                "mode": mode.value,
            }
        except PolicyDeniedError as exc:
            return {
                "action": "deny",
                "rule_id": exc.error_code,
                "reason": str(exc),
                "tool_name": tool_name,
                "mode": mode.value,
            }
        except ApprovalRequiredError as exc:
            return {
                "action": "ask",
                "rule_id": exc.error_code,
                "reason": str(exc),
                "ticket_id": exc.ticket_id,
                "action_digest": exc.action_digest,
                "tool_name": tool_name,
                "mode": mode.value,
            }

    async def component_verify(
        self,
        *,
        principal: Principal,
        workspace_mutated: bool = True,
        messages: Sequence[dict[str, Any]] = (),
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run Vehicle 6 Stop Verifier (`MultiStageStopVerifier`) atomically."""
        self.control_plane.assert_model_allowed()
        parsed_msgs = [
            Message(
                message_id=str(m.get("message_id") or f"vm_{idx}"),
                role=m.get("role", "assistant"),
                content=str(m.get("content", "")),
            )
            for idx, m in enumerate(messages)
        ]
        reset_fn = getattr(self._verifier, "reset_for_run", None)
        if callable(reset_fn):
            reset_fn()
        res = await self._verifier.verify(
            workspace_mutated=workspace_mutated,
            messages=parsed_msgs,
            context=dict(context or {}),
        )
        return {"tenant_id": principal.tenant_id, **res.model_dump(mode="json")}

    def component_compact(
        self,
        *,
        principal: Principal,
        messages: Sequence[dict[str, Any]],
        force_summarize: bool = False,
    ) -> dict[str, Any]:
        """Run Vehicle 2 context compaction & CJK-aware token estimation atomically."""
        self.control_plane.assert_model_allowed()
        parsed_msgs = [
            Message(
                message_id=str(m.get("message_id") or f"cm_{idx}"),
                role=m.get("role", "user"),
                content=str(m.get("content", "")),
                pinned=bool(m.get("pinned", False)),
            )
            for idx, m in enumerate(messages)
        ]
        before_tokens = self._compaction_engine.estimate_tokens(parsed_msgs)
        if force_summarize and len(parsed_msgs) > 4:
            compacted = self._compaction_engine.compact_history_sidecar(
                parsed_msgs, summary_id="atomic"
            )
        else:
            compacted = self._compaction_engine.prepare_messages(
                messages=parsed_msgs,
                step=1,
                sorted_tool_names=tuple(sorted(t.spec.name for t in self._tools)),
                summary_id="atomic",
            )
        after_tokens = self._compaction_engine.estimate_tokens(compacted)
        return {
            "tenant_id": principal.tenant_id,
            "before_count": len(parsed_msgs),
            "after_count": len(compacted),
            "before_tokens_est": before_tokens,
            "after_tokens_est": after_tokens,
            "messages": [m.model_dump(mode="json") for m in compacted],
        }

    def component_list_skills(self, *, principal: Principal) -> dict[str, Any]:
        """Discover Level-1 SKILL.md metadata index."""
        self.control_plane.assert_model_allowed()
        if self._skill_catalog is None:
            return {"tenant_id": principal.tenant_id, "skills_mounted": False, "skills": []}
        self._skill_catalog.discover()
        return {
            "tenant_id": principal.tenant_id,
            "skills_mounted": True,
            "skills": self._skill_catalog.level1_index(),
        }

    def component_activate_skill(self, *, principal: Principal, name: str) -> dict[str, Any]:
        """Activate Level-2 instructions of a discovered SKILL.md."""
        self.control_plane.assert_model_allowed()
        if self._skill_catalog is None:
            raise KeyError("No skills directory mounted.")
        self._skill_catalog.discover()
        data = self._skill_catalog.activate_level2(name)
        return {"tenant_id": principal.tenant_id, **data}

    async def component_repo_map(
        self,
        *,
        principal: Principal,
        max_map_tokens: int = 1024,
        chat_files: Sequence[str] = (),
        mentioned_identifiers: Sequence[str] = (),
    ) -> dict[str, Any]:
        """Build AST PageRank repository map snapshot for the mounted workspace."""
        self.control_plane.assert_model_allowed()
        if self._workspace_root is None:
            return {"tenant_id": principal.tenant_id, "workspace_mounted": False, "repo_map": ""}
        builder = RepoMapBuilder(self._workspace_root, max_map_tokens=max(128, max_map_tokens))
        rendered = await asyncio.to_thread(
            builder.build_map,
            chat_files=chat_files,
            mentioned_identifiers=mentioned_identifiers,
        )
        return {"tenant_id": principal.tenant_id, "workspace_mounted": True, "repo_map": rendered}

    def component_doc_gardening(self, *, principal: Principal) -> dict[str, Any]:
        """Run entropy doc-gardening check on mounted workspace."""
        self.control_plane.assert_model_allowed()
        if self._workspace_root is None:
            return {"tenant_id": principal.tenant_id, "workspace_mounted": False, "healthy": False, "issues": ["WORKSPACE_NOT_MOUNTED"]}
        res = run_entropy_doc_gardening_check(self._workspace_root)
        return {"tenant_id": principal.tenant_id, "workspace_mounted": True, **res}
