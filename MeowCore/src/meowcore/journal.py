"""M5: Deterministic Idempotency Keys, TOCTOU Verification & Crash-Safe `WorkflowJournal`.

Shared across MeowGate, MeowFlow, and MeowHarness:
- `make_idempotency_key()`: deterministic `run_id:step:biz_id` SHA-256 key
- `verify_toctou_state()`: rejects digest or optimistic-version drift between proposal and execution
- `WorkflowJournal`: crash-resumable JSONL ledger using `O_CREAT|O_EXCL` init, `fcntl.flock`,
  `os.fsync`, torn-tail tolerance, cross-process SHA-256 semantic keys, and path containment.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from meowcore.crypto import canonicalize_jcs
from meowcore.security import resolve_contained_path


class ToctouDriftError(RuntimeError):
    """Raised when payload digest or entity version drifted between approval and execution."""


def make_idempotency_key(*, run_id: str, step: str | int, biz_id: str) -> str:
    """Generate a deterministic, cross-process stable idempotency key."""
    raw = f"{run_id.strip()}:{str(step).strip()}:{biz_id.strip()}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
    return f"idem_{digest}"


def verify_toctou_state(
    *,
    expected_digest: str,
    actual_payload: Any,
    expected_version: int | None = None,
    actual_version: int | None = None,
) -> str:
    """Verify payload JCS digest and optional optimistic version match; raises `ToctouDriftError` on drift."""
    actual_digest = hashlib.sha256(canonicalize_jcs(actual_payload).encode("utf-8")).hexdigest()
    if actual_digest != expected_digest:
        raise ToctouDriftError(f"TOCTOU_DIGEST_DRIFT:expected={expected_digest}:actual={actual_digest}")
    if expected_version is not None and actual_version != expected_version:
        raise ToctouDriftError(
            f"TOCTOU_VERSION_CONFLICT:expected={expected_version}:actual={actual_version}"
        )
    return actual_digest


@dataclass(frozen=True)
class JournalRecord:
    semantic_key: str
    payload: dict[str, Any]


class WorkflowJournal:
    """Crash-resumable append-only JSONL journal with advisory file locking and torn-tail tolerance."""

    def __init__(self, journal_dir: Path, filename: str = "workflow_journal.jsonl") -> None:
        self.journal_dir = journal_dir.resolve()
        self.journal_dir.mkdir(parents=True, exist_ok=True)
        self.path = resolve_contained_path(self.journal_dir, filename)
        if not self.path.exists():
            try:
                fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
            except FileExistsError:
                pass

    @staticmethod
    def semantic_key(namespace: str, payload: Any) -> str:
        """Compute cross-process stable SHA-256 semantic key (never uses Python `hash()`)."""
        canonical = canonicalize_jcs({"ns": namespace, "payload": payload})
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def append(self, semantic_key: str, payload: dict[str, Any]) -> None:
        line = json.dumps({"k": semantic_key, "v": payload}, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self.path.open("a", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def load_all(self) -> dict[str, dict[str, Any]]:
        """Replay all intact journal records, tolerating a truncated trailing line after crash."""
        if not self.path.exists():
            return {}
        records: dict[str, dict[str, Any]] = {}
        with self.path.open("r", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
            try:
                lines = fh.readlines()
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        for idx, raw in enumerate(lines):
            text = raw.strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                if idx == len(lines) - 1:
                    break  # tolerate torn trailing line after hard crash
                continue
            if isinstance(obj, dict) and isinstance(obj.get("k"), str) and isinstance(obj.get("v"), dict):
                records[obj["k"]] = obj["v"]
        return records
