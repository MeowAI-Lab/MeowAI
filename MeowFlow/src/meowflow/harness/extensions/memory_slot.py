"""Extension Slot 2: Dual-Timeline Cognitive Memory, Anti-Resurrection Tombstones & Dreaming."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

from meowcore.tombstone_store import (
    SqliteTombstoneRecordStore,
    StoredRecordRow,
    contains_plaintext_credential,
)
from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import TerminalBusinessError
from meowflow.domain.models import Principal
from meowflow.domain.ports import ClockPort, SystemClock, sha256_hex

_EPHEMERAL_PHRASES = (
    "本次会话",
    "这一次",
    "临时",
    "this session",
    "just for now",
    "temporarily",
)


class ErrPreviouslyForgotten(TerminalBusinessError):
    """Raised when dreaming/ingestion attempts to resurrect a user-deleted memory."""

    def __init__(self, content_hash: str) -> None:
        super().__init__(
            f"Memory hash '{content_hash[:12]}' was previously forgotten by user; resurrection blocked.",
            error_code="ERR_PREVIOUSLY_FORGOTTEN",
            hint="Respect the user's deletion tombstone and skip re-storing this fact.",
        )


class MemoryRecord(BaseModel):
    """Dual-timeline memory item separating fact validity (valid_at/invalid_at) from observation time."""

    model_config = ConfigDict(extra="forbid")

    memory_id: str
    tenant_id: str
    user_id: str
    kind: Literal["semantic", "episodic", "procedural"] = "semantic"
    content: str
    content_hash: str
    valid_at_utc: datetime
    invalid_at_utc: datetime | None = None
    observed_at_utc: datetime
    human_locked: bool = False
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    epoch_id: int = Field(default=1, ge=1)


@dataclass(frozen=True, slots=True)
class ConsolidationConflict:
    memory_id: str
    reason: str
    proposed_content: str


class DualTimelineMemoryStore:
    """Tenant/user-scoped persistent SQLite WAL memory store with tombstones, human-locked & 70% guards."""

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
        self.conflicts: list[ConsolidationConflict] = []
        self.active_epoch: int = 1

    def close(self) -> None:
        if self._owns_store:
            self._store.close()

    def _scope(self, principal: Principal) -> tuple[str, str]:
        return (principal.tenant_id, principal.user_id)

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
            observed_at_utc=datetime.fromisoformat(row.observed_at_iso),
            human_locked=row.human_locked,
            confidence=row.confidence,
            epoch_id=row.epoch_id,
        )

    def upsert(
        self,
        *,
        principal: Principal,
        memory_id: str,
        content: str,
        kind: Literal["semantic", "episodic", "procedural"] = "semantic",
        valid_at_utc: datetime | None = None,
        human_locked: bool = False,
        by_human: bool = False,
    ) -> MemoryRecord | None:
        """Write memory respecting credential guard, ephemeral gate, tombstones, human-locked & 70% guard."""
        if contains_plaintext_credential(content):
            raise TerminalBusinessError(
                "Plaintext credentials/secrets are forbidden in persistent memory.",
                error_code="MEMORY_SECRET_FORBIDDEN",
            )
        lowered = content.lower()
        if not by_human and any(phrase in lowered for phrase in _EPHEMERAL_PHRASES):
            return None

        c_hash = sha256_hex(content.strip().lower())
        scope = self._scope(principal)
        if self._store.is_tombstoned(
            tenant_id=principal.tenant_id, owner_id=principal.user_id, content_hash=c_hash
        ):
            raise ErrPreviouslyForgotten(c_hash)

        existing_row = self._store.get_record(memory_id)
        existing = self._from_row(existing_row) if existing_row is not None else None
        if existing is not None:
            if (existing.tenant_id, existing.user_id) != scope:
                raise TerminalBusinessError(
                    "Cross-tenant/cross-user memory modification denied.",
                    error_code="MEMORY_IDOR_DENY",
                )
            if existing.human_locked and not by_human:
                self.conflicts.append(
                    ConsolidationConflict(
                        memory_id=memory_id,
                        reason="HUMAN_LOCKED_PROTECTED",
                        proposed_content=content,
                    )
                )
                return existing
            if not by_human and len(existing.content) > 20 and len(content) < int(len(existing.content) * 0.70):
                self.conflicts.append(
                    ConsolidationConflict(
                        memory_id=memory_id,
                        reason="ANTI_SHRINKAGE_70PCT_GUARD",
                        proposed_content=content,
                    )
                )
                return existing

        now = self._clock.now_utc()
        rec = MemoryRecord(
            memory_id=memory_id,
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
            kind=kind,
            content=content,
            content_hash=c_hash,
            valid_at_utc=valid_at_utc or now,
            observed_at_utc=now,
            human_locked=human_locked or (existing.human_locked if existing else False),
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
                observed_at_iso=rec.observed_at_utc.isoformat(),
                human_locked=rec.human_locked,
                confidence=rec.confidence,
                epoch_id=rec.epoch_id,
                metadata={},
            )
        )
        return rec

    def forget(self, *, principal: Principal, memory_id: str) -> bool:
        """Physical GDPR delete + persistent anti-resurrection tombstone scoped strictly to principal."""
        return self._store.delete_and_tombstone(
            tenant_id=principal.tenant_id,
            owner_id=principal.user_id,
            record_id=memory_id,
        )

    def recall(
        self,
        *,
        principal: Principal,
        as_of_utc: datetime | None = None,
    ) -> list[MemoryRecord]:
        """Pre-filtered recall scoped strictly to principal and active validity window."""
        now = as_of_utc or self._clock.now_utc()
        rows = self._store.list_records(tenant_id=principal.tenant_id, owner_id=principal.user_id)
        recs = [self._from_row(r) for r in rows]
        return [
            rec
            for rec in recs
            if rec.valid_at_utc <= now and (rec.invalid_at_utc is None or rec.invalid_at_utc > now)
        ]

    def run_gated_dreaming_epoch(
        self,
        *,
        principal: Principal,
        candidates: list[tuple[str, str]],
        dry_run: bool = True,
    ) -> dict[str, int | bool]:
        """Zero-LLM gate() pre-check + atomic epoch pointer commit (defaults dry_run=True)."""
        if not candidates:
            return {"skipped_by_gate": True, "committed": 0, "epoch": self.active_epoch}
        if dry_run:
            return {"skipped_by_gate": False, "dry_run": True, "would_process": len(candidates), "epoch": self.active_epoch}

        next_epoch = self.active_epoch + 1
        committed = 0
        for mem_id, text in candidates:
            try:
                saved = self.upsert(principal=principal, memory_id=mem_id, content=text)
                if saved is not None:
                    saved.epoch_id = next_epoch
                    # Persist updated epoch_id back to SQLite so restarts don't lose epoch assignment!
                    self._store.put_record(
                        StoredRecordRow(
                            record_id=saved.memory_id,
                            tenant_id=saved.tenant_id,
                            owner_id=saved.user_id,
                            kind=saved.kind,
                            content=saved.content,
                            content_hash=saved.content_hash,
                            valid_at_iso=saved.valid_at_utc.isoformat(),
                            invalid_at_iso=saved.invalid_at_utc.isoformat() if saved.invalid_at_utc else None,
                            observed_at_iso=saved.observed_at_utc.isoformat(),
                            human_locked=saved.human_locked,
                            confidence=saved.confidence,
                            epoch_id=next_epoch,
                            metadata={},
                        )
                    )
                    committed += 1
            except ErrPreviouslyForgotten:
                continue
        self.active_epoch = next_epoch
        return {"skipped_by_gate": False, "dry_run": False, "committed": committed, "epoch": self.active_epoch}
