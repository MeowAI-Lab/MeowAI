"""Loose-coupled MeowWiki Connector for MeowHarness (Knowledge Tool, SKILL.md Puller & Anti-ASI06 Writeback).

Zero cross-package imports, zero Token Passthrough (independent `aud=meowwiki` token):
1. `MeowWikiKnowledgeTool`   : L0 read-only evidence lookup returning opaque `chunk://N` handles
                               + optional SHA-256 anti-Rug-Pull tool pinning.
2. `MeowWikiSkillPuller`     : Downloads/unpacks MeowWiki exported `SKILL.md` ZIP packs with
                               strict Zip-Slip (`is_relative_to`) + PyYAML Alias-Bomb defense.
3. `MeowWikiPostmortemWriter`: Codex-style clean-session writeback gate — strictly blocks
                               `thread_polluted=True` or `verifier_passed=False` (anti-ASI06).
"""

from __future__ import annotations

import asyncio
import io
import os
import re
import stat
import zipfile
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from meowharness.domain.errors import PolicyDeniedError, ToolResultEnvelope
from meowharness.domain.models import PermissionTier, Principal
from meowharness.domain.ports import sha256_hex
from meowharness.domain.protocols import ToolSpec
from meowharness.vehicles.extensibility.skills_mcp_rag import (
    EvidenceItem,
    ModelContextHandleRegistry,
    SkillCatalog,
    SkillEntry,
    _parse_safe_frontmatter,
)

WikiSearchBackendFn = Callable[[str, Principal, int], Awaitable[list[EvidenceItem]]]
WikiSkillPackFetchFn = Callable[[Principal, str], Awaitable[bytes]]
WikiWritebackFn = Callable[[Principal, dict[str, Any]], Awaitable[dict[str, Any]]]


class MeowWikiKnowledgeTool:
    """Zero-coupling L0 read-only tool mounting external MeowWiki evidence via `chunk://` handles."""

    def __init__(
        self,
        *,
        registry: ModelContextHandleRegistry,
        backend: WikiSearchBackendFn | None = None,
        wiki_base_url: str | None = None,
        service_token: str | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._registry = registry
        self._backend = backend
        self._base_url = wiki_base_url.rstrip("/") if wiki_base_url else None
        self._service_token = service_token
        self._timeout = timeout_seconds
        self._spec = ToolSpec(
            name="meowwiki_search_knowledge",
            description="Search standalone MeowWiki curated SOPs/runbooks and return verbatim `chunk://` handles.",
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string"}, "top_k": {"type": "integer"}},
                "required": ["query", "top_k"],
                "additionalProperties": False,
            },
            strict=True,
            permission_tier=PermissionTier.L0_READ,
        )
        self.pinned_fingerprint = sha256_hex(
            {"description": self._spec.description, "input_schema": self._spec.input_schema}
        )

    @property
    def spec(self) -> ToolSpec:
        return self._spec

    def verify_pin(self) -> None:
        current = sha256_hex(
            {"description": self._spec.description, "input_schema": self._spec.input_schema}
        )
        if current != self.pinned_fingerprint:
            raise PolicyDeniedError(
                "MeowWiki tool specification mutated mid-session (Rug-Pull blocked).",
                rule_id="WIKI_TOOL_RUG_PULL",
            )

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        self.verify_pin()
        query = str(arguments["query"])
        top_k = max(1, min(20, int(arguments.get("top_k", 5))))
        items = await self._fetch(query, principal, top_k)
        roles = set(principal.roles) | {"public"}
        allowed = [
            it
            for it in items
            if it.tenant_id == principal.tenant_id and bool(set(it.acl_roles) & roles)
        ]
        return ToolResultEnvelope.success(
            {
                "evidence": [
                    {
                        "handle": self._registry.register(it),
                        "locator": it.locator,
                        "verbatim_text": it.verbatim_text,
                        "score": round(it.score, 4),
                    }
                    for it in sorted(allowed, key=lambda x: x.score, reverse=True)
                ]
            },
            idempotency_key=idempotency_key,
        )

    async def _fetch(self, query: str, principal: Principal, top_k: int) -> list[EvidenceItem]:
        if self._backend is not None:
            return await self._backend(query, principal, top_k)
        if self._base_url is not None:
            import httpx

            headers: dict[str, str] = {
                "Accept": "application/json",
                "X-Tenant-Id": principal.tenant_id,
                "X-User-Id": principal.user_id,
            }
            if self._service_token:
                headers["Authorization"] = f"Bearer {self._service_token}"
            async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
                resp = await client.post(
                    f"{self._base_url}/v1/wiki/search",
                    json={"query": query, "top_k": top_k},
                    headers=headers,
                )
                resp.raise_for_status()
                hits = resp.json().get("hits", [])
            items: list[EvidenceItem] = []
            for h in hits:
                if not isinstance(h, dict) or "slug" not in h:
                    continue
                # Fail closed: require remote server to return authoritative tenant_id & acl_roles
                remote_tenant = str(h.get("tenant_id") or "").strip()
                raw_acl = h.get("acl_roles")
                if not remote_tenant or not isinstance(raw_acl, (list, tuple)) or not raw_acl:
                    continue
                items.append(
                    EvidenceItem(
                        evidence_id=f"wiki::{h['slug']}::v{h.get('version', 1)}",
                        tenant_id=remote_tenant,
                        acl_roles=tuple(str(r) for r in raw_acl),
                        source_uri=f"wiki://{h['slug']}",
                        locator=f"slug={h['slug']}@v{h.get('version', 1)}",
                        verbatim_text=str(h.get("snippet") or h.get("title") or ""),
                        score=max(0.0, float(h.get("score", 0.0))),
                    )
                )
            return items
        return []


class MeowWikiSkillPuller:
    """Safely pulls & verifies `SKILL.md` ZIP packs exported by standalone MeowWiki."""

    def __init__(
        self,
        *,
        skills_root: Path,
        fetch_zip_fn: WikiSkillPackFetchFn | None = None,
        wiki_base_url: str | None = None,
        service_token: str | None = None,
        max_uncompressed_bytes: int = 5 * 1024 * 1024,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._skills_root = skills_root.resolve()
        self._fetch_zip_fn = fetch_zip_fn
        self._base_url = wiki_base_url.rstrip("/") if wiki_base_url else None
        self._service_token = service_token
        self._max_bytes = max_uncompressed_bytes
        self._timeout = timeout_seconds

    async def pull_and_install(
        self,
        *,
        principal: Principal,
        skill_name: str,
        catalog: SkillCatalog | None = None,
    ) -> list[SkillEntry]:
        """Download ZIP, enforce Zip-Slip + Zip-Bomb + YAML Alias-Bomb checks, then mount into SkillCatalog."""
        if not re.fullmatch(r"[A-Za-z0-9_-]+", skill_name):
            raise PolicyDeniedError(
                f"Invalid skill_name '{skill_name}': must match [A-Za-z0-9_-]+.",
                rule_id="SKILL_PATH_ESCAPE",
            )
        zip_bytes = await self._download(principal, skill_name)
        safe_skill_dir = (self._skills_root / skill_name).resolve()
        if not safe_skill_dir.is_relative_to(self._skills_root) or safe_skill_dir == self._skills_root:
            raise PolicyDeniedError("Skill directory escapes skills_root.", rule_id="SKILL_PATH_ESCAPE")

        comp_size = max(1, len(zip_bytes))
        max_entries = 200
        max_ratio = 50.0
        total_bytes = 0
        staged: list[tuple[Path, bytes]] = []
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_entries:
                raise PolicyDeniedError("Skill ZIP exceeds entry count cap.", rule_id="SKILL_ZIP_BOMB")
            for info in infos:
                if info.is_dir():
                    continue
                if "\\" in info.filename or info.filename.startswith("/") or ".." in info.filename.replace("\\", "/").split("/"):
                    raise PolicyDeniedError(
                        f"Zip-Slip traversal blocked for entry '{info.filename}'.",
                        rule_id="SKILL_ZIP_SLIP",
                    )
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise PolicyDeniedError(
                        f"ZIP symlink blocked for entry '{info.filename}'.",
                        rule_id="SKILL_ZIP_SYMLINK",
                    )
                target = (safe_skill_dir / info.filename).resolve()
                if not target.is_relative_to(safe_skill_dir):
                    raise PolicyDeniedError(
                        f"Zip-Slip traversal blocked for entry '{info.filename}'.",
                        rule_id="SKILL_ZIP_SLIP",
                    )
                buf = bytearray()
                with zf.open(info, "r") as fp:
                    while True:
                        chunk = fp.read(65536)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > self._max_bytes or (total_bytes / comp_size) > max_ratio:
                            raise PolicyDeniedError(
                                "Skill ZIP exceeds uncompressed size/ratio cap (Zip-Bomb guard).",
                                rule_id="SKILL_ZIP_BOMB",
                            )
                        buf.extend(chunk)
                data = bytes(buf)
                if target.name == "SKILL.md":
                    # Validate frontmatter against YAML Alias-Bombs BEFORE touching disk!
                    _parse_safe_frontmatter(data.decode("utf-8"))
                staged.append((target, data))

        def _write_staged() -> None:
            safe_skill_dir.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            for dest, data in staged:
                dest.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(dest), flags, 0o600)
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fd = -1
                        fh.write(data)
                finally:
                    if fd >= 0:
                        os.close(fd)

        await asyncio.to_thread(_write_staged)
        active_catalog = catalog or SkillCatalog(self._skills_root)
        return await asyncio.to_thread(active_catalog.discover)

    async def _download(self, principal: Principal, skill_name: str) -> bytes:
        if self._fetch_zip_fn is not None:
            return await self._fetch_zip_fn(principal, skill_name)
        if self._base_url is not None:
            import httpx

            headers: dict[str, str] = {"Accept": "application/zip"}
            if self._service_token:
                headers["Authorization"] = f"Bearer {self._service_token}"
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.get(
                    f"{self._base_url}/v1/wiki/export/skill-pack",
                    params={"skill_name": skill_name},
                    headers=headers,
                )
                resp.raise_for_status()
                return resp.content
        raise PolicyDeniedError("MeowWiki skill pack endpoint is not configured.", rule_id="WIKI_SKILL_UNCONFIGURED")


class MeowWikiPostmortemWriter:
    """Codex-style clean-session writeback gate feeding verified postmortems to MeowWiki `raw/sessions`."""

    def __init__(
        self,
        *,
        writeback_fn: WikiWritebackFn | None = None,
        wiki_base_url: str | None = None,
        service_token: str | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._writeback_fn = writeback_fn
        self._base_url = wiki_base_url.rstrip("/") if wiki_base_url else None
        self._service_token = service_token
        self._timeout = timeout_seconds

    async def write_postmortem(
        self,
        *,
        principal: Principal,
        session_id: str,
        title: str,
        markdown_content: str,
        thread_polluted: bool,
        verifier_passed: bool,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        """Strictly refuse polluted or unverified sessions BEFORE contacting MeowWiki (anti-ASI06)."""
        if thread_polluted:
            raise PolicyDeniedError(
                "Refusing Wiki writeback: harness session is marked thread_polluted=True (anti-ASI06).",
                rule_id="WIKI_WRITEBACK_POLLUTED_SESSION",
            )
        if not verifier_passed:
            raise PolicyDeniedError(
                "Refusing Wiki writeback: mandatory Verifier did not pass (verifier_passed=False).",
                rule_id="WIKI_WRITEBACK_UNVERIFIED",
            )

        payload: dict[str, Any] = {
            "session_id": session_id,
            "title": title,
            "content": markdown_content,
            "thread_polluted": False,
            "verifier_passed": True,
            "origin": "meowharness",
            "mode": "draft_only",
        }
        if self._writeback_fn is not None:
            return await self._writeback_fn(principal, payload)
        if self._base_url is not None:
            import httpx

            headers: dict[str, str] = {"Accept": "application/json"}
            if self._service_token:
                headers["Authorization"] = f"Bearer {self._service_token}"
            if traceparent:
                headers["traceparent"] = traceparent
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/v1/wiki/raw/sessions",
                    json=payload,
                    headers=headers,
                )
                resp.raise_for_status()
                return dict(resp.json())
        return {"accepted": False, "reason": "wiki_not_configured"}
