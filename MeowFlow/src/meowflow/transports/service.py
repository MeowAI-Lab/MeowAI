"""Shared MeowFlowService coordinating Sessions, Runs, SSE Replay, A2A Tasks, OAuth & Kill Switch."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import PolicyDeniedError
from meowflow.domain.models import Message, Principal, RunEvent
from meowflow.domain.ports import DeterministicEnv
from meowflow.harness.capabilities.policy_and_authz import KillSwitchLevel, RuntimeControlPlane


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
    status: Literal["running", "completed", "aborted", "interrupted", "failed"] = "running"
    answer: str = ""
    steers: list[str] = Field(default_factory=list)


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
    """RFC 9728 Protected Resource Metadata + RFC 8707 audience enforcement (no token passthrough)."""

    resource_id: str = "https://meowflow.local/mcp"
    authorization_servers: tuple[str, ...] = ("https://auth.meowflow.local",)
    expected_audience: str = "https://meowflow.local/mcp"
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
        claims = self.valid_tokens.get(token)
        if claims is None:
            raise PolicyDeniedError("Invalid or expired Bearer token.", rule_id="OAUTH_INVALID_TOKEN")
        # RFC 8707 strict audience validation!
        if claims.get("aud") != self.expected_audience:
            raise PolicyDeniedError(
                f"RFC 8707 audience mismatch: expected '{self.expected_audience}'.",
                rule_id="OAUTH_AUD_MISMATCH",
            )
        return Principal(
            tenant_id=str(claims["tenant_id"]),
            user_id=str(claims["user_id"]),
            roles=tuple(claims.get("roles", ("viewer",))),
            scopes=tuple(claims.get("scopes", ("read",))),
        )


class MeowFlowService:
    """Single shared domain service backing both REST/SSE-AG-UI and FastMCP Streamable HTTP/Stdio."""

    def __init__(
        self,
        *,
        env: DeterministicEnv | None = None,
        control_plane: RuntimeControlPlane | None = None,
        oauth_config: OAuthResourceConfig | None = None,
    ) -> None:
        self.env = env or DeterministicEnv.deterministic(namespace="svc")
        self.control_plane = control_plane or RuntimeControlPlane()
        self.oauth_config = oauth_config or OAuthResourceConfig(
            valid_tokens={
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
                    "roles": ["admin"],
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
        )
        self._sessions: dict[str, SessionRecord] = {}
        self._runs: dict[str, RunStateRecord] = {}
        self._run_events: dict[str, list[RunEvent]] = {}
        self._a2a_tasks: dict[str, A2ATaskRecord] = {}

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
        new_id = self.env.id_gen.next_id("sess")
        forked = SessionRecord(
            session_id=new_id,
            tenant_id=src.tenant_id,
            user_id=principal.user_id,
            title=f"{src.title} (fork)",
            tags=list(src.tags),
            messages=copied_msgs,
        )
        self._sessions[new_id] = forked
        return forked.model_copy(deep=True)

    def delete_session(self, *, principal: Principal, session_id: str) -> bool:
        sess = self._sessions.get(session_id)
        if sess is None or sess.tenant_id != principal.tenant_id:
            return False
        del self._sessions[session_id]
        return True

    # --- Runs, SSE Last-Event-ID Replay, Abort & Steer ---
    def start_run(
        self,
        *,
        principal: Principal,
        query: str,
        session_id: str | None = None,
    ) -> RunStateRecord:
        self.control_plane.assert_model_allowed()
        sid = session_id or self.env.id_gen.next_id("sess")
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

        run_id = self.env.id_gen.next_id("run")
        user_msg = Message(message_id=self.env.id_gen.next_id("msg"), role="user", content=query)
        answer_text = f"[MeowFlow] Processed query for {principal.tenant_id}: {query}"
        asst_msg = Message(
            message_id=self.env.id_gen.next_id("msg"),
            role="assistant",
            content=answer_text,
        )
        sess.messages.extend([user_msg, asst_msg])

        rec = RunStateRecord(
            run_id=run_id,
            session_id=sid,
            tenant_id=principal.tenant_id,
            status="completed",
            answer=answer_text,
        )
        self._runs[run_id] = rec
        self._append_event(run_id, "run_started", {"session_id": sid, "query": query})
        self._append_event(run_id, "token_delta", {"delta": answer_text})
        self._append_event(run_id, "completed", {"answer": answer_text})
        return rec.model_copy(deep=True)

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
        rec.status = "aborted"
        self._append_event(run_id, "aborted", {"by": principal.user_id})
        return rec.model_copy(deep=True)

    def steer_run(self, *, principal: Principal, run_id: str, instruction: str) -> RunStateRecord:
        rec = self._runs.get(run_id)
        if rec is None or rec.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        rec.steers.append(instruction)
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
        tid = self.env.id_gen.next_id("a2a")
        task = A2ATaskRecord(
            task_id=tid,
            tenant_id=principal.tenant_id,
            status="completed",
            input_text=input_text,
            artifacts=[{"type": "text", "content": f"A2A completed: {input_text}"}],
        )
        self._a2a_tasks[tid] = task
        return copy.deepcopy(task)

    def get_a2a_task(self, *, principal: Principal, task_id: str) -> A2ATaskRecord:
        task = self._a2a_tasks.get(task_id)
        if task is None or task.tenant_id != principal.tenant_id:
            raise KeyError(f"A2A task '{task_id}' not found")
        return copy.deepcopy(task)
