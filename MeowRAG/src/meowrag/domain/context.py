"""Verified authentication & tenant context via ContextVar.

Identity fields (tenant_id, user_id, acl_roles) are strictly injected from
verified transport auth layers (JWT / OAuth 2.1) and NEVER accepted from LLM
tool arguments.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from meowrag.domain.errors import AuthContextError


class RequestContext(BaseModel):
    """Immutable server-verified identity & tenancy envelope."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    user_id: str = Field(min_length=1, max_length=128)
    acl_roles: frozenset[str] = Field(default_factory=lambda: frozenset({"public"}))
    request_id: str = Field(default_factory=lambda: f"req_{uuid4().hex[:12]}")
    run_id: str = Field(default_factory=lambda: f"run_{uuid4().hex[:12]}")
    tier: str = Field(default="standard")
    inference_geo: str | None = Field(default=None)

    def can_access_roles(self, required_roles: frozenset[str] | set[str]) -> bool:
        """Return True if caller is tenant admin, document is public/unrestricted, or roles intersect."""
        if "admin" in self.acl_roles:
            return True
        if not required_roles or "public" in required_roles:
            return True
        return bool(self.acl_roles.intersection(required_roles))


_REQUEST_CTX: ContextVar[RequestContext | None] = ContextVar("meowrag_request_ctx", default=None)


@contextmanager
def bind_request_context(ctx: RequestContext) -> Iterator[RequestContext]:
    """Bind a verified RequestContext for the current async execution scope."""
    token = _REQUEST_CTX.set(ctx)
    try:
        yield ctx
    finally:
        _REQUEST_CTX.reset(token)


def get_request_context() -> RequestContext | None:
    """Return the active RequestContext if bound, otherwise None."""
    return _REQUEST_CTX.get()


def require_request_context() -> RequestContext:
    """Fail-Closed accessor requiring a verified RequestContext."""
    ctx = _REQUEST_CTX.get()
    if ctx is None:
        raise AuthContextError()
    return ctx
