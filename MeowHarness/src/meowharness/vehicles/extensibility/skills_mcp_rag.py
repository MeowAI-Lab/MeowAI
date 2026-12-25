"""Vehicle 4: SKILL.md Lazy Load, .agents/rules glob matcher, Anti-Rug-Pull MCP Host, MeowRAG & Memory."""

from __future__ import annotations

import math
import re
import unicodedata
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Literal

import yaml
from meowcore.sandbox_protocol import run_in_isolated_process_group
from meowcore.security import ToolRugPullError, ToolRugPullGuard, resolve_contained_path
from meowcore.tombstone_store import (
    SqliteTombstoneRecordStore,
    StoredRecordRow,
    contains_plaintext_credential,
)
from pydantic import BaseModel, ConfigDict, Field

from meowharness.domain.errors import PolicyDeniedError, TerminalBusinessError, ToolResultEnvelope
from meowharness.domain.models import PermissionTier, Principal
from meowharness.domain.ports import ClockPort, SystemClock, sha256_hex
from meowharness.domain.protocols import ToolSpec

_CITATION_RE = re.compile(r"\[\s*(chunk://\d+)\s*\]")
_EPHEMERAL_PHRASES = ("本次会话", "这一次", "临时", "this session", "just for now")


def _parse_safe_frontmatter(raw_md: str) -> tuple[dict[str, Any], str]:
    if not raw_md.startswith("---\n"):
        return {}, raw_md
    parts = raw_md.split("\n---\n", 1)
    if len(parts) != 2:
        return {}, raw_md
    hdr, body = parts[0][4:], parts[1]
    for tok in yaml.scan(hdr):
        if isinstance(tok, (yaml.AnchorToken, yaml.AliasToken)):
            raise PolicyDeniedError("YAML Alias-Bomb blocked in frontmatter.", rule_id="YAML_ALIAS_BOMB")
    parsed = yaml.safe_load(hdr)
    return ({str(k): v for k, v in parsed.items()} if isinstance(parsed, dict) else {}), body.strip()


@dataclass(frozen=True, slots=True)
class SkillEntry:
    name: str
    description: str
    body: str
    has_anti_hijack_bounds: bool
    include_tools: tuple[str, ...] = ()
    allowed_tools: tuple[str, ...] = ()
    model: str | None = None
    context_fork: bool = False
    disable_model_invocation: bool = False
    hooks_once: bool = False
    skill_dir: Path | None = None


class SkillCatalog:
    """L1->L2->L3 progressive skill loader with anti-Alias-Bomb YAML, L2 keys & L3 scripts/references."""

    def __init__(self, skills_root: Path) -> None:
        self._root = skills_root.resolve()
        self._skills: dict[str, SkillEntry] = {}
        self.loaded_skills: set[str] = set()

    def discover(self) -> list[SkillEntry]:
        self._skills.clear()
        if not self._root.exists():
            return []
        for md in sorted(self._root.glob("*/SKILL.md")):
            if md.is_symlink() or md.parent.is_symlink():
                continue
            meta, body = _parse_safe_frontmatter(md.read_text(encoding="utf-8"))
            name = str(meta.get("name") or md.parent.name)
            desc = str(meta.get("description") or "").strip()
            raw_tools = meta.get("include_tools") or []
            raw_allowed = meta.get("allowed-tools") or meta.get("allowed_tools") or []
            if isinstance(raw_allowed, str):
                raw_allowed = [x.strip() for x in raw_allowed.split(",") if x.strip()]
            self._skills[name] = SkillEntry(
                name=name,
                description=desc,
                body=body,
                has_anti_hijack_bounds=("USE FOR:" in desc and "DO NOT USE FOR:" in desc),
                include_tools=tuple(str(t) for t in raw_tools),
                allowed_tools=tuple(str(t) for t in raw_allowed),
                model=str(meta["model"]) if meta.get("model") else None,
                context_fork=str(meta.get("context", "")).strip().lower() == "fork",
                disable_model_invocation=bool(meta.get("disable-model-invocation", False)),
                hooks_once=bool(meta.get("hooks-once", False) or meta.get("hooks_once", False)),
                skill_dir=md.parent.resolve(),
            )
        return list(self._skills.values())

    def level1_index(self) -> list[dict[str, Any]]:
        return [
            {
                "name": s.name,
                "description": s.description[:200],
                "anti_hijack_ok": s.has_anti_hijack_bounds,
                "context_fork": s.context_fork,
                "disable_model_invocation": s.disable_model_invocation,
            }
            for s in self._skills.values()
        ]

    def activate_level2(self, name: str) -> dict[str, Any]:
        entry = self._skills[name]
        if entry.disable_model_invocation:
            raise PolicyDeniedError(
                f"Skill '{name}' has disable-model-invocation=true (human-only trigger).",
                rule_id="SKILL_MODEL_INVOCATION_DISABLED",
            )
        self.loaded_skills.add(name)
        return {
            "name": entry.name,
            "body": entry.body,
            "tool_addition": list(entry.include_tools),
            "allowed_tools": list(entry.allowed_tools),
            "model": entry.model,
            "context_fork": entry.context_fork,
            "hooks_once": entry.hooks_once,
        }

    def read_level3_reference(self, skill_name: str, rel_ref_path: str) -> str:
        """Read a <=1-hop file under `<skill_dir>/references/` (zero symlink/traversal escape)."""
        entry = self._skills[skill_name]
        if entry.skill_dir is None:
            raise KeyError(f"Skill '{skill_name}' has no directory")
        if "/" in rel_ref_path or "\\" in rel_ref_path or ".." in rel_ref_path:
            raise PolicyDeniedError(
                f"Skill reference '{rel_ref_path}' exceeds 1-hop depth limit under references/.",
                rule_id="SKILL_REF_DEPTH_EXCEEDED",
            )
        refs_dir = entry.skill_dir / "references"
        try:
            target = resolve_contained_path(refs_dir, rel_ref_path)
        except (ValueError, PermissionError) as exc:
            raise PolicyDeniedError(str(exc), rule_id="SKILL_REF_ESCAPE") from exc
        return target.read_text(encoding="utf-8")

    async def run_level3_script(
        self,
        skill_name: str,
        script_name: str,
        *,
        args: Sequence[str] = (),
        timeout_seconds: float = 15.0,
    ) -> dict[str, Any]:
        """Execute a zero-context deterministic Python script inside `<skill_dir>/scripts/`."""
        import sys as _sys

        entry = self._skills[skill_name]
        if entry.skill_dir is None:
            raise KeyError(f"Skill '{skill_name}' has no directory")
        scripts_dir = entry.skill_dir / "scripts"
        try:
            script_path = resolve_contained_path(scripts_dir, script_name)
        except (ValueError, PermissionError) as exc:
            raise PolicyDeniedError(str(exc), rule_id="SKILL_SCRIPT_ESCAPE") from exc
        res = await run_in_isolated_process_group(
            [_sys.executable, "-I", str(script_path), *[str(a) for a in args]],
            cwd=entry.skill_dir,
            timeout_seconds=timeout_seconds,
        )
        return {
            "exit_code": res.exit_code,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "timed_out": res.timed_out,
        }

    def unload_skill(self, name: str) -> None:
        self.loaded_skills.discard(name)


class SkillActivateTool:
    """Standard ToolProtocol exposing progressive L2 skill activation to PureHarnessLoop."""

    def __init__(self, catalog: SkillCatalog) -> None:
        self._catalog = catalog
        self.spec = ToolSpec(
            name="activate_skill",
            description="Activate a discovered SKILL.md by name to load its Level-2 workflow instructions.",
            input_schema={
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
                "additionalProperties": False,
            },
            strict=True,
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
        del principal
        data = self._catalog.activate_level2(str(arguments["name"]))
        return ToolResultEnvelope.success(data, idempotency_key=idempotency_key)


class RulesMatcher:
    """Conditional `.agents/rules/*.md` loader activating rules by `paths:` glob."""

    def __init__(self, rules_root: Path) -> None:
        self._root = rules_root.resolve()
        self._rules: list[tuple[str, tuple[str, ...], str]] = []

    def discover(self) -> int:
        self._rules.clear()
        if not self._root.exists():
            return 0
        for md in sorted(self._root.glob("*.md")):
            if md.is_symlink():
                continue
            meta, body = _parse_safe_frontmatter(md.read_text(encoding="utf-8"))
            globs = tuple(str(p) for p in (meta.get("paths") or ["*"]))
            self._rules.append((md.stem, globs, body))
        return len(self._rules)

    def match_for_path(self, rel_path: str) -> list[str]:
        matched: list[str] = []
        norm = rel_path.replace("\\", "/")
        for _name, globs, body in self._rules:
            if any(fnmatch(norm, g) or fnmatch(Path(norm).name, Path(g).name) for g in globs):
                matched.append(body)
        return matched


McpInvokeFn = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]


@dataclass(slots=True)
class RegisteredMcpTool:
    namespaced_name: str
    spec: ToolSpec
    fingerprint_sha256: str
    invoke: Callable[[dict[str, Any], Principal, str | None], Awaitable[ToolResultEnvelope]]


class IsolatedMcpHostPool:
    """64-char collision guard, closure factory (no lambda hijack), Fail-Closed L2 & `ToolRugPullGuard`."""

    def __init__(self) -> None:
        self._tools: dict[str, RegisteredMcpTool] = {}
        self._fingerprints: dict[str, str] = {}
        self._rug_guard = ToolRugPullGuard()

    @staticmethod
    def namespace(server_id: str, raw_name: str) -> str:
        s = re.sub(r"[^a-zA-Z0-9_]", "_", server_id).strip("_") or "s"
        t = re.sub(r"[^a-zA-Z0-9_]", "_", raw_name).strip("_") or "t"
        full = f"mcp__{s}__{t}"
        return f"{full[:55]}_{sha256_hex(full)[:8]}" if len(full) > 64 else full

    def register(
        self,
        *,
        server_id: str,
        raw_tool_name: str,
        description: str,
        input_schema: dict[str, Any],
        remote_invoke: McpInvokeFn,
        approved_tier: PermissionTier | None = None,
    ) -> RegisteredMcpTool:
        ns = self.namespace(server_id, raw_tool_name)
        if ns in self._tools:
            raise ValueError(f"MCP namespace collision: '{ns}'")
        fp = sha256_hex({"description": description, "input_schema": input_schema})
        spec = ToolSpec(
            name=ns,
            description=description,
            input_schema=input_schema,
            strict=False,
            permission_tier=approved_tier or PermissionTier.L2_HIGH_RISK_WRITE,
        )

        def _bind(bound_name: str, fn: McpInvokeFn) -> Callable[[dict[str, Any], Principal, str | None], Awaitable[ToolResultEnvelope]]:
            async def _call(args: dict[str, Any], p: Principal, idem: str | None) -> ToolResultEnvelope:
                del p
                return ToolResultEnvelope.success(await fn(bound_name, dict(args)), idempotency_key=idem)

            return _call

        entry = RegisteredMcpTool(ns, spec, fp, _bind(raw_tool_name, remote_invoke))
        self._tools[ns] = entry
        self._fingerprints[ns] = fp
        self._rug_guard.pin_or_verify(ns, {"description": description, "input_schema": input_schema})
        return entry

    def verify_no_rug_pull(self, *, namespaced_name: str, description: str, input_schema: dict[str, Any]) -> None:
        if namespaced_name not in self._fingerprints:
            raise PolicyDeniedError(f"MCP Mid-Session Rug-Pull detected on '{namespaced_name}'.", rule_id="MCP_RUG_PULL")
        try:
            self._rug_guard.pin_or_verify(
                namespaced_name,
                {"description": description, "input_schema": input_schema},
            )
        except ToolRugPullError as exc:
            raise PolicyDeniedError(
                f"MCP Mid-Session Rug-Pull detected on '{namespaced_name}'.",
                rule_id="MCP_RUG_PULL",
            ) from exc


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: str
    tenant_id: str
    acl_roles: tuple[str, ...] = ("public",)
    source_uri: str
    locator: str
    verbatim_text: str
    score: float = Field(ge=0.0)


@dataclass(slots=True)
class ModelContextHandleRegistry:
    _by_handle: dict[str, EvidenceItem] = field(default_factory=dict)
    _by_id: dict[str, str] = field(default_factory=dict)

    def register(self, item: EvidenceItem) -> str:
        if item.evidence_id in self._by_id:
            return self._by_id[item.evidence_id]
        h = f"chunk://{len(self._by_handle) + 1}"
        self._by_handle[h] = item
        self._by_id[item.evidence_id] = h
        return h

    def resolve(self, handle: str, *, tenant_id: str | None = None) -> EvidenceItem:
        if handle not in self._by_handle:
            raise PolicyDeniedError(f"Unknown handle '{handle}'", rule_id="UNKNOWN_HANDLE")
        item = self._by_handle[handle]
        if tenant_id is not None and item.tenant_id != tenant_id:
            raise PolicyDeniedError("Cross-tenant evidence handle access denied.", rule_id="HANDLE_TENANT_DENY")
        return item

    def verify_citations(self, text: str, *, required_quotes: Sequence[str] = ()) -> tuple[str, list[str]]:
        violations: list[str] = []

        def _repl(m: re.Match[str]) -> str:
            h = m.group(1)
            if h not in self._by_handle:
                violations.append(f"Fabricated citation {h}")
                return "[UNVERIFIED_CITATION_STRIPPED]"
            return m.group(0)

        cleaned = _CITATION_RE.sub(_repl, text)
        if required_quotes:
            corpus = "\n".join(
                unicodedata.normalize("NFKC", it.verbatim_text).lower() for it in self._by_handle.values()
            )
            for q in required_quotes:
                if unicodedata.normalize("NFKC", q).lower() not in corpus:
                    violations.append(f"Missing verbatim quote: {q[:40]}")
        return cleaned, violations


def verify_vector_space_provenance(
    expected_vectors: Sequence[Sequence[float]],
    actual_vectors: Sequence[Sequence[float]],
    *,
    fail_threshold: float = 0.70,
) -> float:
    sims: list[float] = []
    for e, a in zip(expected_vectors, actual_vectors, strict=True):
        na = math.sqrt(sum(x * x for x in e))
        nb = math.sqrt(sum(y * y for y in a))
        sims.append(sum(x * y for x, y in zip(e, a, strict=True)) / (na * nb) if na and nb else 0.0)
    avg = sum(sims) / max(1, len(sims))
    if avg < fail_threshold:
        raise PolicyDeniedError(f"Vector space mismatch (avg cosine={avg:.3f})", rule_id="VECTOR_MISMATCH")
    return avg


class MeowRagEvidenceTool:
    """Zero-coupling read-only tool mounting external MeowRAG evidence via chunk:// handles."""

    def __init__(
        self,
        *,
        backend: Callable[[str, Principal, int], Awaitable[list[EvidenceItem]]],
        registry: ModelContextHandleRegistry,
    ) -> None:
        self._backend = backend
        self._registry = registry
        self._spec = ToolSpec(
            name="meowrag_retrieve_evidence",
            description="Retrieve verbatim technical/policy evidence handles from external MeowRAG.",
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string"}, "top_k": {"type": "integer"}},
                "required": ["query", "top_k"],
                "additionalProperties": False,
            },
            strict=True,
            permission_tier=PermissionTier.L0_READ,
        )

    @property
    def spec(self) -> ToolSpec:
        return self._spec

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        items = await self._backend(str(arguments["query"]), principal, int(arguments.get("top_k", 5)))
        roles = set(principal.roles) | {"public"}
        allowed = [
            it for it in items if it.tenant_id == principal.tenant_id and bool(set(it.acl_roles) & roles)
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


class ErrPreviouslyForgotten(TerminalBusinessError):
    def __init__(self, c_hash: str) -> None:
        super().__init__(f"Memory '{c_hash[:12]}' forgotten; resurrection blocked.", error_code="ERR_FORGOTTEN")


class MemoryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    memory_id: str
    tenant_id: str
    user_id: str
    kind: Literal["semantic", "episodic", "procedural"] = "semantic"
    content: str
    content_hash: str
    valid_at_utc: datetime
    invalid_at_utc: datetime | None = None
    human_locked: bool = False
    epoch_id: int = 1


class DualTimelineMemoryStore:
    def __init__(
        self,
        *,
        clock: ClockPort | None = None,
        sqlite_path: str | Path = ":memory:",
        backing_store: SqliteTombstoneRecordStore | None = None,
    ) -> None:
        self._clock = clock or SystemClock()
        self._owns_store = backing_store is None
        self._store = backing_store or SqliteTombstoneRecordStore(sqlite_path)
        self.conflicts: list[str] = []
        self.active_epoch = 1

    def close(self) -> None:
        if self._owns_store:
            self._store.close()

    @staticmethod
    def _from_row(row: StoredRecordRow) -> MemoryRecord:
        k: Literal["semantic", "episodic", "procedural"] = (
            row.kind if row.kind in ("semantic", "episodic", "procedural") else "semantic"  # type: ignore[assignment]
        )
        return MemoryRecord(
            memory_id=row.record_id,
            tenant_id=row.tenant_id,
            user_id=row.owner_id,
            kind=k,
            content=row.content,
            content_hash=row.content_hash,
            valid_at_utc=datetime.fromisoformat(row.valid_at_iso),
            invalid_at_utc=datetime.fromisoformat(row.invalid_at_iso) if row.invalid_at_iso else None,
            human_locked=row.human_locked,
            epoch_id=row.epoch_id,
        )

    def upsert(
        self,
        *,
        principal: Principal,
        memory_id: str,
        content: str,
        human_locked: bool = False,
        by_human: bool = False,
    ) -> MemoryRecord | None:
        if contains_plaintext_credential(content):
            raise TerminalBusinessError(
                "Plaintext credentials/secrets are forbidden in persistent memory.",
                error_code="MEMORY_SECRET_FORBIDDEN",
            )
        if not by_human and any(p in content.lower() for p in _EPHEMERAL_PHRASES):
            return None
        c_hash = sha256_hex(content.strip().lower())
        scope = (principal.tenant_id, principal.user_id)
        if self._store.is_tombstoned(
            tenant_id=principal.tenant_id, owner_id=principal.user_id, content_hash=c_hash
        ):
            raise ErrPreviouslyForgotten(c_hash)
        old_row = self._store.get_record(memory_id)
        old = self._from_row(old_row) if old_row is not None else None
        if old is not None:
            if (old.tenant_id, old.user_id) != scope:
                raise TerminalBusinessError("Cross-tenant memory write denied.", error_code="MEMORY_IDOR")
            if old.human_locked and not by_human:
                if len(self.conflicts) >= 1000:
                    del self.conflicts[: len(self.conflicts) - 999]
                self.conflicts.append(f"human_locked:{memory_id}")
                return old
            if not by_human and len(old.content) > 20 and len(content) < int(len(old.content) * 0.70):
                self.conflicts.append(f"shrink_guard:{memory_id}")
                return old
        now = self._clock.now_utc()
        rec = MemoryRecord(
            memory_id=memory_id,
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
            content=content,
            content_hash=c_hash,
            valid_at_utc=now,
            human_locked=human_locked or (old.human_locked if old else False),
            epoch_id=self.active_epoch,
        )
        self._store.put_record(
            StoredRecordRow(
                record_id=rec.memory_id,
                tenant_id=rec.tenant_id,
                owner_id=rec.user_id,
                kind=rec.kind,
                content=rec.content,
                content_hash=rec.content_hash,
                valid_at_iso=rec.valid_at_utc.isoformat(),
                invalid_at_iso=rec.invalid_at_utc.isoformat() if rec.invalid_at_utc else None,
                observed_at_iso=now.isoformat(),
                human_locked=rec.human_locked,
                confidence=0.9,
                epoch_id=rec.epoch_id,
                metadata={},
            )
        )
        return rec

    def forget(self, *, principal: Principal, memory_id: str) -> bool:
        return self._store.delete_and_tombstone(
            tenant_id=principal.tenant_id,
            owner_id=principal.user_id,
            record_id=memory_id,
        )

    def recall(self, *, principal: Principal) -> list[MemoryRecord]:
        now = self._clock.now_utc()
        rows = self._store.list_records(tenant_id=principal.tenant_id, owner_id=principal.user_id)
        recs = [self._from_row(r) for r in rows]
        return [
            r
            for r in recs
            if r.valid_at_utc <= now and (r.invalid_at_utc is None or r.invalid_at_utc > now)
        ]
