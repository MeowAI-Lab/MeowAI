"""Thin FastAPI REST Service for Standalone MeowOntology (:8050)."""

import base64
import hashlib
import hmac
import json
import time
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from meowontology import __version__
from meowontology.domain.context import OntologyContext
from meowontology.domain.models import (
    ActionBinding,
    CausalRule,
    LinkType,
    ObjectInstance,
    ObjectLink,
    ObjectType,
)
from meowontology.engine import OntologyEngine

DEFAULT_DEV_ONTOLOGY_SECRET = "meowontology-dev-only-hmac-secret-change-in-production-32b"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def issue_ontology_jwt(
    *,
    tenant_id: str,
    user_id: str,
    acl_roles: list[str] | tuple[str, ...] = ("public",),
    secret: str = DEFAULT_DEV_ONTOLOGY_SECRET,
    audience: str = "https://meowontology.local/api",
    ttl_seconds: int = 3600,
) -> str:
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": user_id,
                "tenant_id": tenant_id,
                "acl_roles": list(acl_roles),
                "aud": audience,
                "exp": int(time.time()) + ttl_seconds,
            }
        ).encode("utf-8")
    )
    sig = hmac.new(secret.encode("utf-8"), f"{header}.{payload}".encode("ascii"), hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def verify_ontology_jwt(
    authorization: str | None,
    *,
    secret: str = DEFAULT_DEV_ONTOLOGY_SECRET,
    expected_audience: str = "https://meowontology.local/api",
) -> OntologyContext:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token.")
    token = authorization[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Malformed JWT.")
    header_b64, payload_b64, sig_b64 = parts
    expected_sig = _b64url_encode(
        hmac.new(
            secret.encode("utf-8"),
            f"{header_b64}.{payload_b64}".encode("ascii"),
            hashlib.sha256,
        ).digest()
    )
    if not hmac.compare_digest(expected_sig, sig_b64):
        raise HTTPException(status_code=401, detail="Invalid JWT signature.")
    try:
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid JWT payload.") from exc
    if int(claims.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401, detail="Expired JWT.")
    if expected_audience and claims.get("aud") not in (expected_audience, None):
        raise HTTPException(status_code=401, detail="JWT audience mismatch.")
    tenant_id = str(claims.get("tenant_id", "")).strip()
    user_id = str(claims.get("sub", "")).strip()
    if not tenant_id or not user_id:
        raise HTTPException(status_code=401, detail="Missing tenant_id or sub in JWT.")
    raw_roles = claims.get("acl_roles", ["public"])
    roles = frozenset(str(r) for r in raw_roles) if isinstance(raw_roles, list) else frozenset({"public"})
    return OntologyContext(tenant_id=tenant_id, user_id=user_id, acl_roles=roles)


class SearchPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=4000)
    top_k: int = Field(default=6, ge=1, le=50)


class TraversePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start_object_id: str = Field(min_length=1)
    max_hops: int = Field(default=2, ge=0, le=5)
    link_names: list[str] | None = None


class ActionValidatePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_name: str = Field(min_length=1)
    target_object_id: str = Field(min_length=1)
    params: dict[str, Any] = Field(default_factory=dict)


def create_app(
    engine: OntologyEngine | None = None,
    *,
    jwt_secret: str = DEFAULT_DEV_ONTOLOGY_SECRET,
) -> FastAPI:
    eng = engine or OntologyEngine()
    app = FastAPI(title="MeowOntology Enterprise Service", version=__version__)

    def get_ctx(authorization: Annotated[str | None, Header()] = None) -> OntologyContext:
        return verify_ontology_jwt(authorization, secret=jwt_secret)

    AuthCtx = Annotated[OntologyContext, Depends(get_ctx)]

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "MeowOntology", "version": __version__}

    @app.post("/v1/ontology/object-types")
    async def register_object_type(body: ObjectType, ctx: AuthCtx) -> dict[str, Any]:
        if "admin" not in ctx.acl_roles:
            raise HTTPException(status_code=403, detail="Admin role required.")
        return eng.register_object_type(body).model_dump(mode="json")

    @app.post("/v1/ontology/link-types")
    async def register_link_type(body: LinkType, ctx: AuthCtx) -> dict[str, Any]:
        if "admin" not in ctx.acl_roles:
            raise HTTPException(status_code=403, detail="Admin role required.")
        return eng.register_link_type(body).model_dump(mode="json")

    @app.post("/v1/ontology/objects")
    async def upsert_object(body: ObjectInstance, ctx: AuthCtx) -> dict[str, Any]:
        try:
            saved = eng.upsert_object(ctx, body)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return saved.model_dump(mode="json")

    @app.get("/v1/ontology/objects/{object_id}")
    async def get_object(object_id: str, ctx: AuthCtx) -> dict[str, Any]:
        obj = eng.get_object(ctx, object_id)
        if obj is None:
            raise HTTPException(status_code=404, detail="Object not found or access denied.")
        return obj.model_dump(mode="json")

    @app.post("/v1/ontology/links")
    async def upsert_link(body: ObjectLink, ctx: AuthCtx) -> dict[str, Any]:
        try:
            saved = eng.upsert_link(ctx, body)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return saved.model_dump(mode="json")

    @app.post("/v1/ontology/rules")
    async def register_rule(body: CausalRule, ctx: AuthCtx) -> dict[str, Any]:
        try:
            saved = eng.register_causal_rule(ctx, body)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return saved.model_dump(mode="json")

    @app.post("/v1/ontology/actions")
    async def register_action(body: ActionBinding, ctx: AuthCtx) -> dict[str, Any]:
        try:
            saved = eng.register_action_binding(ctx, body)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return saved.model_dump(mode="json")

    @app.post("/v1/ontology/search")
    async def search_ontology(body: SearchPayload, ctx: AuthCtx) -> dict[str, Any]:
        hits = eng.search(ctx, body.query, top_k=body.top_k)
        return {"hits": [h.model_dump(mode="json") for h in hits]}

    @app.post("/v1/ontology/traverse")
    async def traverse_ontology(body: TraversePayload, ctx: AuthCtx) -> dict[str, Any]:
        res = eng.traverse(
            ctx,
            body.start_object_id,
            max_hops=body.max_hops,
            link_names=body.link_names,
        )
        return res.model_dump(mode="json")

    @app.get("/v1/ontology/evaluate/{object_id}")
    async def evaluate_rules(object_id: str, ctx: AuthCtx) -> dict[str, Any]:
        res = eng.evaluate_rules(ctx, object_id)
        return {"object_id": object_id, "results": [r.model_dump(mode="json") for r in res]}

    @app.post("/v1/ontology/actions/validate")
    async def validate_action(body: ActionValidatePayload, ctx: AuthCtx) -> dict[str, Any]:
        res = eng.validate_action(
            ctx,
            action_name=body.action_name,
            target_object_id=body.target_object_id,
            params=body.params,
        )
        return res.model_dump(mode="json")

    @app.get("/v1/ontology/schema-hints")
    async def get_schema_hints(_ctx: AuthCtx) -> dict[str, Any]:
        return eng.export_sql_schema_hints()

    return app
