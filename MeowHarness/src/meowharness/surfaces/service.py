"""Shared MeowHarnessService backing CLI, REST+SSE/AG-UI, ACP & FastMCP Server."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from meowharness.domain.errors import PolicyDeniedError
from meowharness.domain.models import Message, PermissionMode, Principal, RunEvent
from meowharness.domain.ports import DeterministicEnv
from meowharness.vehicles.governance.policy_and_receipts import KillSwitchLevel, RuntimeControlPlane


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
    ) -> None:
        self.env = env or DeterministicEnv.deterministic(namespace="svc")
        self.control_plane = control_plane or RuntimeControlPlane()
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

    def _emit(self, run_id: str, kind: str, payload: dict[str, Any]) -> None:
        bucket = self._events.setdefault(run_id, [])
        bucket.append(
            RunEvent(
                seq=len(bucket) + 1,
                run_id=run_id,
                event_type=kind,
                timestamp_utc=self.env.clock.now_utc(),
                payload=payload,
            )
        )

    def start_run(
        self,
        *,
        principal: Principal,
        prompt: str,
        session_id: str | None = None,
        mode: PermissionMode = PermissionMode.PLAN,
    ) -> RunView:
        self.control_plane.assert_model_allowed()
        sid = session_id or self.env.id_gen.next_id("sess")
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

        rid = self.env.id_gen.next_id("run")
        ans = f"[MeowHarness:{mode.value}] Processed: {prompt}"
        sess.messages.extend(
            [
                Message(message_id=self.env.id_gen.next_id("m"), role="user", content=prompt),
                Message(message_id=self.env.id_gen.next_id("m"), role="assistant", content=ans),
            ]
        )
        rv = RunView(run_id=rid, session_id=sid, tenant_id=principal.tenant_id, status="completed", answer=ans)
        self._runs[rid] = rv
        self._emit(rid, "run_started", {"session_id": sid, "mode": mode.value})
        self._emit(rid, "token_delta", {"delta": ans})
        self._emit(rid, "completed", {"answer": ans})
        return rv.model_copy(deep=True)

    def list_sessions(self, *, principal: Principal) -> list[SessionView]:
        return [s.model_copy(deep=True) for s in self._sessions.values() if s.tenant_id == principal.tenant_id]

    def fork_session(self, *, principal: Principal, source_id: str) -> SessionView:
        src = self._sessions.get(source_id)
        if src is None or src.tenant_id != principal.tenant_id:
            raise KeyError(f"Session '{source_id}' not found")
        nid = self.env.id_gen.next_id("sess")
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
        self._emit(run_id, "steer", {"text": text})
        return rv.model_copy(deep=True)

    def abort(self, *, principal: Principal, run_id: str) -> RunView:
        rv = self._runs.get(run_id)
        if rv is None or rv.tenant_id != principal.tenant_id:
            raise KeyError(f"Run '{run_id}' not found")
        rv.status = "aborted"
        self._emit(run_id, "aborted", {"by": principal.user_id})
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
