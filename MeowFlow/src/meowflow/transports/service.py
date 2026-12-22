"""Shared MeowFlowService coordinating Sessions, Runs, SSE Replay, A2A Tasks, OAuth & Kill Switch."""

from __future__ import annotations

import asyncio
import copy
import hmac
import os
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from meowcore.adapters import (
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    resolve_llm_provider_mode,
)
from meowcore.config_base import (
    is_dev_environment,
    resolve_strict_environment,
    validate_production_secret,
)
from meowcore.crypto import sha256_jcs_hex
from meowcore.protocol import BearerAuthError, verify_signed_bearer_token
from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import PolicyDeniedError, WorkflowBlockedError
from meowflow.domain.models import ApprovalDecisionType, Message, Principal, RunEvent
from meowflow.domain.ports import DeterministicEnv
from meowflow.graph.durable.sqlite_journal import SQLiteCheckpointer
from meowflow.graph.engine import (
    END,
    START,
    CompiledGraph,
    NodeContext,
    StateGraph,
)
from meowflow.graph.hitl import InterruptSignal, ResumeCommand
from meowflow.graph.state import LastValue, StateSchema, Topic
from meowflow.harness.capabilities.policy_and_authz import KillSwitchLevel, RuntimeControlPlane
from meowflow.harness.capabilities.security_guardrails import SecurityGuardrailCapability

DEFAULT_DEV_FLOW_HMAC_SECRET = "meowflow-dev-hmac-secret-must-be-32bytes-min!"
DEFAULT_DEV_FLOW_ADMIN_TOKEN = "meowflow-dev-admin-token"


class SessionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    tenant_id: str
    user_id: str
    title: str = "Untitled Session"
    tags: list[str] = Field(default_factory=list)
    messages: list[Message] = Field(default_factory=list)


class RunStateRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    session_id: str
    tenant_id: str
    requester_user_id: str = ""
    status: Literal["running", "completed", "aborted", "interrupted", "failed"] = "running"
    answer: str = ""
    steers: list[str] = Field(default_factory=list)
    checkpoint_id: str | None = None
    pending_interrupt: dict[str, Any] | None = None
    executed_nodes: list[str] = Field(default_factory=list)


class A2ATaskRecord(BaseModel):
    """A2A v1.0 Task FSM (submitted -> working -> input-required -> completed/failed/canceled)."""

    model_config = ConfigDict(extra="forbid")

    task_id: str
    tenant_id: str
    status: Literal["submitted", "working", "input-required", "completed", "failed", "canceled"] = "submitted"
    input_text: str
    artifacts: list[dict[str, Any]] = Field(default_factory=list)


@dataclass(slots=True)
class OAuthResourceConfig:
    """RFC 9728 Protected Resource Metadata + RFC 8707 audience + signed Bearer token verification."""

    resource_id: str = "https://meowflow.local/mcp"
    authorization_servers: tuple[str, ...] = ("https://auth.meowflow.local",)
    expected_audience: str = "https://meowflow.local/mcp"
    signed_token_audience: str = "meowflow"
    hmac_secret: str | None = None
    admin_token: str | None = None
    valid_tokens: dict[str, dict[str, Any]] = field(default_factory=dict)

    def metadata_document(self) -> dict[str, Any]:
        return {
            "resource": self.resource_id,
            "authorization_servers": list(self.authorization_servers),
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["read", "write", "admin"],
        }

    def verify_bearer(self, auth_header: str | None) -> Principal:
        if not auth_header or not auth_header.startswith("Bearer "):
            raise PolicyDeniedError("Missing Bearer token.", rule_id="OAUTH_MISSING_TOKEN")
        token = auth_header[7:].strip()
        if not token:
            raise PolicyDeniedError("Missing Bearer token.", rule_id="OAUTH_MISSING_TOKEN")

        # 1. Constant-time static admin Bearer token (when configured)
        if self.admin_token and hmac.compare_digest(token, self.admin_token):
            return Principal(
                tenant_id="tenant_default",
                user_id="admin_static",
                roles=("admin", "approver"),
                scopes=("read", "write", "admin"),
            )

        # 2. Cryptographically signed HMAC-SHA256 Bearer tokens (`v1.<payload>.<sig>`)
        if token.startswith("v1.") and self.hmac_secret:
            try:
                claims = verify_signed_bearer_token(
                    auth_header,
                    secret=self.hmac_secret,
                    expected_audience=self.signed_token_audience,
                )
            except BearerAuthError as exc:
                rule = "OAUTH_AUD_MISMATCH" if exc.code == "OAUTH_AUD_MISMATCH" else "OAUTH_INVALID_TOKEN"
                raise PolicyDeniedError(str(exc), rule_id=rule) from exc
            return Principal(
                tenant_id=claims.tenant_id,
                user_id=claims.user_id,
                roles=tuple(claims.roles),
                scopes=tuple(claims.scopes),
            )

        # 3. Dev/test static token map (empty in production!)
        matched_claims: dict[str, Any] | None = None
        for known_tok, known_claims in self.valid_tokens.items():
            if hmac.compare_digest(token, known_tok):
                matched_claims = known_claims
                break
        if matched_claims is None:
            raise PolicyDeniedError("Invalid or expired Bearer token.", rule_id="OAUTH_INVALID_TOKEN")
        # RFC 8707 strict audience validation!
        if matched_claims.get("aud") != self.expected_audience:
            raise PolicyDeniedError(
                f"RFC 8707 audience mismatch: expected '{self.expected_audience}'.",
                rule_id="OAUTH_AUD_MISMATCH",
            )
        return Principal(
            tenant_id=str(matched_claims["tenant_id"]),
            user_id=str(matched_claims["user_id"]),
            roles=tuple(matched_claims.get("roles", ("viewer",))),
            scopes=tuple(matched_claims.get("scopes", ("read",))),
        )


def _default_oauth_config(
    *,
    environment: str,
    hmac_secret: str | None = None,
    admin_token: str | None = None,
) -> OAuthResourceConfig:
    resolved_secret = hmac_secret or os.environ.get("MEOWFLOW_HMAC_SECRET", DEFAULT_DEV_FLOW_HMAC_SECRET)
    resolved_admin = admin_token or os.environ.get("MEOWFLOW_ADMIN_TOKEN", "")
    validate_production_secret(
        resolved_secret,
        field_name="MEOWFLOW_HMAC_SECRET",
        environment=environment,
    )
    if resolved_admin:
        validate_production_secret(
            resolved_admin,
            field_name="MEOWFLOW_ADMIN_TOKEN",
            environment=environment,
            min_length=24,
        )
    dev_tokens: dict[str, dict[str, Any]] = {}
    if is_dev_environment(environment):
        dev_tokens = {
            "dev-sales-token": {
                "tenant_id": "tenant_default",
                "user_id": "alice",
                "roles": ["sales"],
                "scopes": ["read", "write"],
                "aud": "https://meowflow.local/mcp",
            },
            "dev-admin-token": {
                "tenant_id": "tenant_default",
                "user_id": "admin_bob",
                "roles": ["admin", "approver"],
                "scopes": ["read", "write", "admin"],
                "aud": "https://meowflow.local/mcp",
            },
            "wrong-aud-token": {
                "tenant_id": "tenant_default",
                "user_id": "mallory",
                "roles": ["sales"],
                "scopes": ["read"],
                "aud": "https://other-service.example",
            },
        }
    return OAuthResourceConfig(
        hmac_secret=resolved_secret,
        admin_token=resolved_admin or None,
        valid_tokens=dev_tokens,
    )


class MeowFlowService:
    """Single shared domain service backing both REST/SSE-AG-UI and FastMCP Streamable HTTP/Stdio."""

    def __init__(
        self,
        *,
        env: DeterministicEnv | None = None,
        control_plane: RuntimeControlPlane | None = None,
        oauth_config: OAuthResourceConfig | None = None,
        workflow_graph: CompiledGraph | None = None,
        sqlite_path: str | Path | None = None,
        environment: str | None = None,
        hmac_secret: str | None = None,
        admin_token: str | None = None,
    ) -> None:
        self.environment = resolve_strict_environment("MEOWFLOW", explicit=environment)
        self.env = env or DeterministicEnv.production()
        self.control_plane = control_plane or RuntimeControlPlane()
        self.oauth_config = oauth_config or _default_oauth_config(
            environment=self.environment,
            hmac_secret=hmac_secret,
            admin_token=admin_token,
        )
        env_db = os.environ.get("MEOWFLOW_SQLITE_PATH", "").strip()
        resolved_db = sqlite_path if sqlite_path is not None else (env_db or None)
        self._sqlite_path: str | None = str(resolved_db) if resolved_db is not None else None
        self._db: sqlite3.Connection | None = None
        self._db_lock = threading.Lock()
        self._resume_locks: dict[str, asyncio.Lock] = {}
        self._checkpointer: SQLiteCheckpointer | None = None
        self._sessions: dict[str, SessionRecord] = {}
        self._runs: dict[str, RunStateRecord] = {}
        self._run_events: dict[str, list[RunEvent]] = {}
        self._a2a_tasks: dict[str, A2ATaskRecord] = {}
        self._chat_adapter: OpenAICompatibleChatAdapter | None = None
        self._guardrail = SecurityGuardrailCapability()
        if self._sqlite_path is not None:
            self._init_sqlite(self._sqlite_path)
        self._workflow_graph: CompiledGraph = workflow_graph or self._build_reference_workflow_graph()

    async def aclose(self) -> None:
        if self._chat_adapter is not None:
            await self._chat_adapter.aclose()
            self._chat_adapter = None
        self.close()

    def _init_sqlite(self, db_path: str) -> None:
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000;")
        if db_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS svc_sessions (
                session_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS svc_runs (
                run_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS svc_run_events (
                run_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (run_id, seq)
            );
            CREATE TABLE IF NOT EXISTS svc_a2a_tasks (
                task_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            );
            """
        )
        conn.commit()
        self._db = conn
        self._checkpointer = SQLiteCheckpointer(db_path, clock=self.env.clock)
        for row in conn.execute("SELECT payload FROM svc_sessions").fetchall():
            sess = SessionRecord.model_validate_json(str(row["payload"]))
            self._sessions[sess.session_id] = sess
        for row in conn.execute("SELECT payload FROM svc_runs").fetchall():
            run = RunStateRecord.model_validate_json(str(row["payload"]))
            self._runs[run.run_id] = run
        for row in conn.execute("SELECT run_id, payload FROM svc_run_events ORDER BY run_id, seq ASC").fetchall():
            ev = RunEvent.model_validate_json(str(row["payload"]))
            self._run_events.setdefault(str(row["run_id"]), []).append(ev)
        for row in conn.execute("SELECT payload FROM svc_a2a_tasks").fetchall():
            task = A2ATaskRecord.model_validate_json(str(row["payload"]))
            self._a2a_tasks[task.task_id] = task

    def _next_unique_id(self, prefix: str, existing: dict[str, Any]) -> str:
        candidate = self.env.id_gen.next_id(prefix)
        while candidate in existing:
            candidate = self.env.id_gen.next_id(prefix)
        return candidate

    def _save_session(self, sess: SessionRecord) -> None:
        with self._db_lock:
            if self._db is None:
                return
            self._db.execute(
                "INSERT INTO svc_sessions(session_id, payload) VALUES (?, ?) "
                "ON CONFLICT(session_id) DO UPDATE SET payload = excluded.payload",
                (sess.session_id, sess.model_dump_json()),
            )
            self._db.commit()

    def _delete_session_row(self, session_id: str) -> None:
        with self._db_lock:
            if self._db is None:
                return
            self._db.execute("DELETE FROM svc_sessions WHERE session_id = ?", (session_id,))
            self._db.commit()

    def _save_run(self, rec: RunStateRecord) -> None:
        with self._db_lock:
            if self._db is None:
                return
            self._db.execute(
                "INSERT INTO svc_runs(run_id, payload) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET payload = excluded.payload",
                (rec.run_id, rec.model_dump_json()),
            )
            self._db.commit()

    def _save_event(self, evt: RunEvent) -> None:
        with self._db_lock:
            if self._db is None:
                return
            self._db.execute(
                "INSERT OR REPLACE INTO svc_run_events(run_id, seq, payload) VALUES (?, ?, ?)",
                (evt.run_id, evt.seq, evt.model_dump_json()),
            )
            self._db.commit()

    def _save_a2a(self, task: A2ATaskRecord) -> None:
        with self._db_lock:
            if self._db is None:
                return
            self._db.execute(
                "INSERT INTO svc_a2a_tasks(task_id, payload) VALUES (?, ?) "
                "ON CONFLICT(task_id) DO UPDATE SET payload = excluded.payload",
                (task.task_id, task.model_dump_json()),
            )
            self._db.commit()

    def close(self) -> None:
        with self._db_lock:
            if self._checkpointer is not None:
                self._checkpointer.close()
                self._checkpointer = None
            if self._db is not None:
                self._db.close()
                self._db = None

    def _build_reference_workflow_graph(self) -> CompiledGraph:
        """Build a domain-neutral durable StateGraph (intake -> approval_gate? -> execute -> finalize)."""
        schema = StateSchema(
            [
                LastValue("query", ""),
                LastValue("tenant_id", "tenant_default"),
                LastValue("requires_approval", False),
                LastValue("approval_decision", "auto"),
                LastValue("human_response", ""),
                LastValue("answer", ""),
                Topic("trace", accumulate=True),
            ]
        )

        async def _intake(state: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
            q = str(state.get("query", ""))
            lower = q.lower()
            needs_hitl = any(
                k in lower for k in ("approve", "approval", "requires_approval", "需要审批", "发起审批")
            )
            return {
                "requires_approval": needs_hitl,
                "trace": ["intake"],
            }

        def _route_after_intake(state: dict[str, Any]) -> str:
            return "approval_gate" if state.get("requires_approval") else "execute"

        async def _approval_gate(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
            if ctx.resume_command is None:
                payload = {
                    "action": "workflow_high_risk_commit",
                    "query": state.get("query", ""),
                    "tenant_id": state.get("tenant_id", ""),
                }
                raise InterruptSignal(
                    ticket_id=self.env.id_gen.next_id("tkt"),
                    action_digest=sha256_jcs_hex(payload),
                    payload=payload,
                )
            decision = str(ctx.resume_command.decision.value)
            human_resp = str(ctx.resume_command.response_text or ctx.resume_command.reason or "")
            updates: dict[str, Any] = {
                "approval_decision": decision,
                "human_response": human_resp,
                "trace": [f"approval_gate:{decision}"],
            }
            if ctx.resume_command.edited_arguments and "query" in ctx.resume_command.edited_arguments:
                updates["query"] = str(ctx.resume_command.edited_arguments["query"])
            return updates

        async def _execute(state: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
            decision = str(state.get("approval_decision", "auto"))
            query = str(state.get("query", ""))
            tenant = str(state.get("tenant_id", "tenant_default"))
            if decision in ("reject", "rejected"):
                return {
                    "answer": f"Workflow execution halted: approval rejected for tenant '{tenant}'.",
                    "trace": ["execute:rejected"],
                }
            if decision == "respond":
                human_reply = str(state.get("human_response", "")).strip()
                return {
                    "answer": human_reply,
                    "trace": ["execute:human_responded_skipped_tool"],
                }
            if resolve_llm_provider_mode() == "openai_compat":
                self.control_plane.assert_model_allowed()
                if self._chat_adapter is None:
                    self._chat_adapter = OpenAICompatibleChatAdapter(OpenAICompatibleConfig.from_env())
                masked_query = self._guardrail.pii_gateway.mask_for_model(query)
                res = await self._chat_adapter.complete(
                    messages=[
                        {"role": "system", "content": "You are a concise enterprise workflow assistant."},
                        {"role": "user", "content": masked_query},
                    ]
                )
                if res.stop_reason in ("refusal", "content_filter") or res.refusal:
                    return {
                        "answer": "[BLOCKED_OUTPUT:MODEL_REFUSAL] Upstream model refused request.",
                        "trace": ["execute:openai_compat_refused"],
                    }
                scrubbed = self._guardrail.scrubber.scrub(res.content)
                return {"answer": scrubbed, "trace": ["execute:openai_compat"]}
            return {
                "answer": f"Workflow completed ({decision}) for tenant '{tenant}': {query}",
                "trace": ["execute:local"],
            }

        g = StateGraph(schema)
        g.add_node("intake", _intake)
        g.add_node("approval_gate", _approval_gate)
        g.add_node("execute", _execute)
        g.add_edge(START, "intake")
        g.add_conditional_edges("intake", _route_after_intake)
        g.add_edge("approval_gate", "execute")
        g.add_edge("execute", END)
        return g.compile(env=self.env, runtime=self._checkpointer)

    def _append_event(self, run_id: str, event_type: str, payload: dict[str, Any]) -> RunEvent:
        bucket = self._run_events.setdefault(run_id, [])
        evt = RunEvent(
            seq=len(bucket) + 1,
            run_id=run_id,
            event_type=event_type,
            timestamp_utc=self.env.clock.now_utc(),
            payload=payload,
        )
        bucket.append(evt)
        self._save_event(evt)
        return evt

    # --- Session Browser 5 Primitives ---
    def list_sessions(self, *, principal: Principal) -> list[SessionRecord]:
        return [
            s.model_copy(deep=True)
            for s in self._sessions.values()
            if s.tenant_id == principal.tenant_id and "__hidden" not in s.tags
        ]

    def get_session_messages(self, *, principal: Principal, session_id: str) -> list[Message]:
        sess = self._sessions.get(session_id)
        if sess is None or sess.tenant_id != principal.tenant_id:
            raise KeyError(f"Session '{session_id}' not found")
        return [m.model_copy(deep=True) for m in sess.messages]

    def rename_session(
        self,
        *,
        principal: Principal,
        session_id: str,
        title: str | None = None,
        tags: list[str] | None = None,
    ) -> SessionRecord:
        sess = self._sessions.get(session_id)
        if sess is None or sess.tenant_id != principal.tenant_id:
            raise KeyError(f"Session '{session_id}' not found")
        if title is not None:
            sess.title = title
        if tags is not None:
            sess.tags = list(tags)
        self._save_session(sess)
        return sess.model_copy(deep=True)

    def fork_session(
        self,
        *,
        principal: Principal,
        source_session_id: str,
        up_to_message_id: str | None = None,
    ) -> SessionRecord:
        """Lossless deep copy with freshly minted message UUIDs up to target message."""
        src = self._sessions.get(source_session_id)
        if src is None or src.tenant_id != principal.tenant_id:
            raise KeyError(f"Session '{source_session_id}' not found")
        copied_msgs: list[Message] = []
        found = up_to_message_id is None
        for msg in src.messages:
            copied_msgs.append(
                msg.model_copy(
                    deep=True,
                    update={"message_id": self.env.id_gen.next_id("fmsg")},
                )
            )
            if up_to_message_id is not None and msg.message_id == up_to_message_id:
                found = True
                break
        if not found:
            raise KeyError(f"Message '{up_to_message_id}' not found in session '{source_session_id}'")
        new_id = self._next_unique_id("sess", self._sessions)
        forked = SessionRecord(
            session_id=new_id,
            tenant_id=src.tenant_id,
            user_id=principal.user_id,
            title=f"{src.title} (fork)",
            tags=list(src.tags),
            messages=copied_msgs,
        )
        self._sessions[new_id] = forked
        self._save_session(forked)
        return forked.model_copy(deep=True)

    def delete_session(self, *, principal: Principal, session_id: str) -> bool:
        sess = self._sessions.get(session_id)
        if sess is None or sess.tenant_id != principal.tenant_id:
            return False
        del self._sessions[session_id]
        self._delete_session_row(session_id)
        return True

    # --- Runs, Real StateGraph Execution, HITL Resume, SSE Last-Event-ID Replay, Abort & Steer ---
    async def astart_run(
        self,
        *,
        principal: Principal,
        query: str,
        session_id: str | None = None,
    ) -> RunStateRecord:
        self.control_plane.assert_model_allowed()
        sid = session_id or self._next_unique_id("sess", self._sessions)
        sess = self._sessions.get(sid)
        if sess is None:
            sess = SessionRecord(
                session_id=sid,
                tenant_id=principal.tenant_id,
                user_id=principal.user_id,
                title=query[:40],
            )
            self._sessions[sid] = sess
        elif sess.tenant_id != principal.tenant_id:
            raise PolicyDeniedError("Cross-tenant session access denied.", rule_id="TENANT_ISOLATION")

        run_id = self._next_unique_id("run", self._runs)
        user_msg = Message(message_id=self.env.id_gen.next_id("msg"), role="user", content=query)
        sess.messages.append(user_msg)
        self._save_session(sess)
        # Register run in "running" state BEFORE ainvoke() so live /stream, /abort, /steer never 404!
        rec = RunStateRecord(
            run_id=run_id,
            session_id=sid,
            tenant_id=principal.tenant_id,
            requester_user_id=principal.user_id,
            status="running",
            answer="",
        )
        self._runs[run_id] = rec
        self._save_run(rec)
        self._append_event(run_id, "run_started", {"session_id": sid, "query": query})

        graph_res = await self._workflow_graph.ainvoke(
            {"query": query, "tenant_id": principal.tenant_id},
            thread_id=run_id,
            owner_id=principal.user_id,
        )
        for ev in graph_res.events:
            self._append_event(run_id, ev.event_type, ev.payload)

        executed_nodes = list(graph_res.state.get("trace", []))
        if graph_res.status == "interrupted" and graph_res.pending_interrupt is not None:
            pending_dict = dict(graph_res.pending_interrupt)
            pending_dict["requester_user_id"] = principal.user_id
            rec.status = "interrupted"
            rec.checkpoint_id = graph_res.checkpoint_id
            rec.pending_interrupt = pending_dict
            rec.executed_nodes = executed_nodes
            self._save_run(rec)
            self._append_event(run_id, "interrupt_required", pending_dict)
            return rec.model_copy(deep=True)

        answer_text = str(graph_res.state.get("answer", ""))
        asst_msg = Message(
            message_id=self.env.id_gen.next_id("msg"),
            role="assistant",
            content=answer_text,
        )
        sess.messages.append(asst_msg)
        self._save_session(sess)

        rec.status = "aborted" if graph_res.status == "aborted" else "completed"
        rec.answer = answer_text
        rec.checkpoint_id = graph_res.checkpoint_id
        rec.executed_nodes = executed_nodes
        self._save_run(rec)
        self._append_event(run_id, "token_delta", {"delta": answer_text})
        self._append_event(run_id, rec.status, {"answer": answer_text, "checkpoint_id": graph_res.checkpoint_id})
        return rec.model_copy(deep=True)

    async def aresume_run(
        self,
        *,
        principal: Principal,
        run_id: str,
        ticket_id: str,
        decision: Literal["approve", "approved", "reject", "rejected", "respond", "edit", "edit_and_approve"],
        reason: str = "",
        response_text: str | None = None,
        edited_arguments: dict[str, Any] | None = None,
    ) -> RunStateRecord:
        self.control_plane.assert_model_allowed()
        lock = self._resume_locks.setdefault(run_id, asyncio.Lock())
        if lock.locked():
            raise WorkflowBlockedError(f"Concurrent resume already in progress for run '{run_id}'.")
        async with lock:
            rec = self._runs.get(run_id)
            if rec is None or rec.tenant_id != principal.tenant_id:
                raise KeyError(f"Run '{run_id}' not found")
            if rec.status != "interrupted" or rec.pending_interrupt is None:
                raise PolicyDeniedError(f"Run '{run_id}' has no pending interrupt", rule_id="NO_PENDING_INTERRUPT")

            # Enforce approver RBAC & Separation of Duties (SoD) on approve/edit!
            if decision in ("approve", "approved", "edit", "edit_and_approve"):
                if not ({"admin", "approver"} & set(principal.roles)):
                    raise PolicyDeniedError(
                        f"Principal '{principal.user_id}' lacks approver/admin role to approve HITL interrupt.",
                        rule_id="HITL_APPROVER_ROLE_REQUIRED",
                    )
                if rec.requester_user_id and principal.user_id == rec.requester_user_id:
                    raise PolicyDeniedError(
                        f"Separation of Duties violation: requester '{principal.user_id}' cannot self-approve.",
                        rule_id="HITL_SOD_SELF_APPROVAL_FORBIDDEN",
                    )

            effective_response: str | None = None
            if decision == "respond":
                effective_response = (response_text or reason or "").strip()
                if not effective_response:
                    raise PolicyDeniedError(
                        "Decision 'respond' requires non-empty response_text.",
                        rule_id="HUMAN_RESPONSE_REQUIRED",
                    )
                norm_decision = ApprovalDecisionType.RESPOND
            elif decision in ("approve", "approved"):
                norm_decision = ApprovalDecisionType.APPROVE
            elif decision in ("edit", "edit_and_approve"):
                norm_decision = ApprovalDecisionType.EDIT
            else:
                norm_decision = ApprovalDecisionType.REJECT

            resumed = await self._workflow_graph.aresume(
                ResumeCommand(
                    ticket_id=ticket_id,
                    decision=norm_decision,
                    approver_id=principal.user_id,
                    response_text=effective_response,
                    edited_arguments=edited_arguments,
                    reason=reason,
                ),
                thread_id=run_id,
                owner_id=principal.user_id,
            )
            for ev in resumed.events:
                self._append_event(run_id, ev.event_type, ev.payload)

            rec.checkpoint_id = resumed.checkpoint_id
            rec.executed_nodes = list(resumed.state.get("trace", []))
            # Preserve chained interrupts or aborts cleanly!
            if resumed.status == "interrupted" and resumed.pending_interrupt is not None:
                pending_dict = dict(resumed.pending_interrupt)
                pending_dict["requester_user_id"] = rec.requester_user_id
                rec.status = "interrupted"
                rec.pending_interrupt = pending_dict
                self._save_run(rec)
                self._append_event(run_id, "interrupt_required", pending_dict)
                return rec.model_copy(deep=True)

            answer_text = str(resumed.state.get("answer", ""))
            rec.status = "aborted" if resumed.status == "aborted" else "completed"
            rec.answer = answer_text
            rec.pending_interrupt = None
            sess = self._sessions.get(rec.session_id)
            if sess is not None:
                sess.messages.append(
                    Message(message_id=self.env.id_gen.next_id("msg"), role="assistant", content=answer_text)
                )
                self._save_session(sess)
            self._save_run(rec)
            self._append_event(run_id, "token_delta", {"delta": answer_text})
            self._append_event(run_id, rec.status, {"answer": answer_text, "decision": decision})
            return rec.model_copy(deep=True)

    def start_run(
        self,
        *,
        principal: Principal,
        query: str,
        session_id: str | None = None,
    ) -> RunStateRecord:
        coro = self.astart_run(principal=principal, query=query, session_id=session_id)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result()

    def get_run(self, *, principal: Principal, run_id: str) -> RunStateRecord:
        rec = self._runs.get(run_id)
        if rec is None or rec.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        return rec.model_copy(deep=True)

    def get_events_after(
        self,
        *,
        principal: Principal,
        run_id: str,
        last_event_id: int = 0,
    ) -> list[RunEvent]:
        self.get_run(principal=principal, run_id=run_id)
        return [
            e.model_copy(deep=True)
            for e in self._run_events.get(run_id, [])
            if e.seq > last_event_id
        ]

    def abort_run(self, *, principal: Principal, run_id: str) -> RunStateRecord:
        rec = self._runs.get(run_id)
        if rec is None or rec.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        if rec.status in ("completed", "aborted", "failed"):
            raise WorkflowBlockedError(f"Cannot abort terminal run '{run_id}' (status={rec.status}).")
        rec.status = "aborted"
        rec.pending_interrupt = None
        self._save_run(rec)
        self._append_event(run_id, "aborted", {"by": principal.user_id})
        return rec.model_copy(deep=True)

    def steer_run(self, *, principal: Principal, run_id: str, instruction: str) -> RunStateRecord:
        rec = self._runs.get(run_id)
        if rec is None or rec.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        if rec.status in ("completed", "aborted", "failed"):
            raise WorkflowBlockedError(f"Cannot steer terminal run '{run_id}' (status={rec.status}).")
        rec.steers.append(instruction)
        self._save_run(rec)
        self._append_event(run_id, "steer_accepted", {"instruction": instruction})
        return rec.model_copy(deep=True)

    # --- Admin Control Plane ---
    def set_kill_switch(
        self,
        *,
        principal: Principal,
        level: KillSwitchLevel,
        reason: str = "",
    ) -> dict[str, str]:
        if "admin" not in principal.roles:
            raise PolicyDeniedError("Admin role required for Kill Switch control.", rule_id="ADMIN_RBAC_DENY")
        self.control_plane.set_level(level, reason=reason)
        return {"level": self.control_plane.level.value, "reason": self.control_plane.reason}

    # --- A2A v1.0 AgentCard & Task FSM ---
    def agent_card(self) -> dict[str, Any]:
        return {
            "protocolVersion": "1.0",
            "name": "MeowFlow Orchestrator",
            "description": "Deterministic State Graph + Pluggable Harness Enterprise Agent Service",
            "capabilities": {"streaming": True, "pushNotifications": False, "stateTransitionHistory": True},
            "authentication": {"schemes": ["Bearer", "mTLS"]},
            "skills": [
                {
                    "id": "workflow_approval_orchestration",
                    "name": "Enterprise Workflow Execution & Dual-Authority Approval",
                }
            ],
        }

    def submit_a2a_task(self, *, principal: Principal, input_text: str) -> A2ATaskRecord:
        self.control_plane.assert_model_allowed()
        tid = self._next_unique_id("a2a", self._a2a_tasks)
        task = A2ATaskRecord(
            task_id=tid,
            tenant_id=principal.tenant_id,
            status="completed",
            input_text=input_text,
            artifacts=[{"type": "text", "content": f"A2A completed: {input_text}"}],
        )
        self._a2a_tasks[tid] = task
        self._save_a2a(task)
        return copy.deepcopy(task)

    def get_a2a_task(self, *, principal: Principal, task_id: str) -> A2ATaskRecord:
        task = self._a2a_tasks.get(task_id)
        if task is None or task.tenant_id != principal.tenant_id:
            raise KeyError(f"A2A task '{task_id}' not found")
        return copy.deepcopy(task)
