"""Engine 4: Dual-Track Batch Engine (Online Micro-Batch + 50% Batch API + TOON + WorkflowJournal + DLQ)."""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import re
import sqlite3
import threading
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

from meowcore.journal import WorkflowJournal as _CoreWorkflowJournal
from meowcore.security import resolve_contained_path

from meowgate.domain.errors import (
    BudgetExceededError,
    CircuitOpenError,
    MeowGateError,
    ModelRefusalError,
    PolicyDeniedError,
    TerminalBusinessError,
    UnpricedModelError,
)
from meowgate.domain.models import (
    BatchItemRequest,
    BatchItemResult,
    BatchJobRecord,
    BatchJobStatus,
    ProviderName,
)
from meowgate.domain.ports import sha256_hex
from meowgate.domain.protocols import ProviderBatchProtocol

_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _SAFE_RUN_ID_RE.match(run_id) or ".." in run_id:
        raise TerminalBusinessError(
            f"Invalid run_id '{run_id}': must match ^[A-Za-z0-9._-]{{1,128}}$ without '..'.",
            error_code="INVALID_RUN_ID",
        )
    return run_id


def _validate_tenant_id(tenant_id: str) -> str:
    cleaned = tenant_id.strip() if isinstance(tenant_id, str) else ""
    if not cleaned:
        raise PolicyDeniedError("Missing tenant_id for offline batch operation.", rule_id="MISSING_TENANT_ID")
    return cleaned


def _scoped_adapter_batch_id(tenant_id: str, batch_id: str) -> str:
    """Unambiguous length-prefixed + hashed composite key preventing delimiter collisions."""
    return f"t{len(tenant_id)}_{sha256_hex(f'{tenant_id}:{batch_id}')[:16]}_{batch_id}"


class ToonMicroBatchCodec:
    """TOON (Token-Oriented Object Notation) compact tabular encoder + exact-once coverage auditor."""

    @staticmethod
    def encode(items: Sequence[BatchItemRequest], *, fields: Sequence[str]) -> str:
        cols = ["item_id", *fields]
        header = f"items[{len(items)}]{{{','.join(cols)}}}:"
        rows: list[str] = [header]
        for it in items:
            vals = [it.item_id] + [str(it.payload.get(f, "")).replace("\n", " ").replace(",", ";") for f in fields]
            rows.append(",".join(vals))
        return "\n".join(rows)

    @staticmethod
    def verify_exact_once_coverage(
        *,
        expected_ids: Sequence[str],
        returned_records: Sequence[dict[str, Any]],
    ) -> tuple[bool, list[str]]:
        """Enforces exact-once item_id matching (zero silent drops, zero duplicates)."""
        seen_list = [str(r.get("item_id", "")) for r in returned_records]
        seen_set = set(seen_list)
        exp_set = set(expected_ids)
        errors: list[str] = []
        if len(seen_list) != len(seen_set):
            errors.append("DUPLICATE_ITEM_ID")
        missing = sorted(exp_set - seen_set)
        extra = sorted(seen_set - exp_set)
        if missing:
            errors.append(f"MISSING_IDS:{missing}")
        if extra:
            errors.append(f"UNEXPECTED_IDS:{extra}")
        return (len(errors) == 0), errors


class WorkflowJournal:
    """Crash-resumable batch journal delegating JSONL storage & semantic keys to `meowcore.journal.WorkflowJournal`."""

    def __init__(self, journal_dir: Path, run_id: str) -> None:
        self.journal_dir = journal_dir.resolve()
        self.journal_dir.mkdir(parents=True, exist_ok=True)
        safe_id = _validate_run_id(run_id)
        self.run_id = safe_id
        try:
            self.journal_path = resolve_contained_path(self.journal_dir, f"{safe_id}.journal.jsonl")
            self.manifest_path = resolve_contained_path(self.journal_dir, f"{safe_id}.manifest.json")
            self.lock_path = resolve_contained_path(self.journal_dir, f"{safe_id}.lock")
        except ValueError as exc:
            raise PolicyDeniedError(
                f"Journal path escapes journal_dir for run_id='{run_id}'.",
                rule_id="JOURNAL_PATH_TRAVERSAL",
            ) from exc
        self._core = _CoreWorkflowJournal(self.journal_dir, filename=f"{safe_id}.journal.jsonl")
        self._lock_fd: int | None = None
        self._write_lock = threading.Lock()

    @staticmethod
    def semantic_key(*, kind: str, item_id: str, payload: dict[str, Any], schema_version: str = "v1") -> str:
        """Cross-process stable SHA-256 semantic key delegated to `meowcore.journal.WorkflowJournal`."""
        return _CoreWorkflowJournal.semantic_key(
            f"{kind}:{schema_version}",
            {"item_id": item_id, "payload": payload},
        )

    def acquire_exclusive_lock(self) -> None:
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise TerminalBusinessError(
                f"Concurrent duplicate resume blocked for run_id='{self.run_id}'.",
                error_code="JOURNAL_LOCK_CONFLICT",
            ) from exc
        self._lock_fd = fd

    def release_exclusive_lock(self) -> None:
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None

    def reserve_new_run_atomic(self, metadata: dict[str, Any]) -> None:
        """Atomic run creation via O_CREAT | O_EXCL preventing two workers minting the same run_id."""
        fd = os.open(str(self.manifest_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = -1
                fh.write(json.dumps(metadata, ensure_ascii=False, sort_keys=True))
        finally:
            if fd >= 0:
                os.close(fd)

    def write_manifest_atomic(self, metadata: dict[str, Any]) -> None:
        tmp = self.manifest_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(metadata, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.manifest_path)

    def load_completed(self) -> dict[str, BatchItemResult]:
        if not self.journal_path.exists():
            return {}
        done: dict[str, BatchItemResult] = {}
        # Support both MeowCore `{k, v}` format and legacy `{semantic_key, result}` lines
        for skey, payload in self._core.load_all().items():
            done[skey] = BatchItemResult.model_validate(payload).model_copy(update={"from_journal": True})
        if done:
            return done
        lines = self.journal_path.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if "semantic_key" in row and "result" in row:
                    done[str(row["semantic_key"])] = BatchItemResult.model_validate(row["result"]).model_copy(
                        update={"from_journal": True}
                    )
            except (json.JSONDecodeError, KeyError, ValueError):
                if idx == len(lines) - 1:
                    break
                raise
        return done

    def append_result(self, semantic_key: str, result: BatchItemResult) -> None:
        with self._write_lock:
            self._core.append(semantic_key, result.model_dump(mode="json"))


class IngestCommitCoordinator:
    """Concurrent prepare + strict launch-order serial commit (eliminates shared index merge races)."""

    def __init__(self) -> None:
        self.committed_order: list[str] = []

    async def run_ordered_commits(
        self,
        *,
        items: Sequence[BatchItemRequest],
        prepare_fn: Callable[[BatchItemRequest], Awaitable[dict[str, Any]]],
        commit_fn: Callable[[str, dict[str, Any]], Awaitable[None]],
        max_concurrency: int = 8,
    ) -> list[str]:
        sem = asyncio.Semaphore(max(1, max_concurrency))

        async def _prep(it: BatchItemRequest) -> tuple[str, dict[str, Any]]:
            async with sem:
                return it.item_id, await prepare_fn(it)

        prepared = await asyncio.gather(*[_prep(it) for it in items])
        for item_id, artifact in prepared:
            await commit_fn(item_id, artifact)
            self.committed_order.append(item_id)
        return list(self.committed_order)


@dataclass(frozen=True, slots=True)
class BatchCostRecommendation:
    recommended_track: str
    online_cached_usd: Fraction
    offline_batch_usd: Fraction
    reason: str


class BatchVsCachedCostAdvisor:
    """Explicitly models the Batch-API vs Prompt-Cache locality trade-off (Ch 17.3 Counter-Example C)."""

    @staticmethod
    def recommend(
        *,
        item_count: int,
        shared_prefix_tokens: int,
        per_item_dynamic_tokens: int,
        per_item_output_tokens: int,
        input_per_1m_usd: Fraction,
        cache_read_per_1m_usd: Fraction,
        output_per_1m_usd: Fraction,
        sla_hours: float = 24.0,
    ) -> BatchCostRecommendation:
        n = max(1, item_count)
        # Online Cached: 1 cold prefix + (n-1) cached prefix reads + full dynamic + full output
        online_prefix = Fraction(shared_prefix_tokens, 1_000_000) * (
            input_per_1m_usd + Fraction(n - 1) * cache_read_per_1m_usd
        )
        online_dyn = Fraction(n * per_item_dynamic_tokens, 1_000_000) * input_per_1m_usd
        online_out = Fraction(n * per_item_output_tokens, 1_000_000) * output_per_1m_usd
        online_total = online_prefix + online_dyn + online_out

        # Offline Batch (50% off, conservative 0% cache locality because concurrent batch scatters KV cache)
        batch_in = Fraction(n * (shared_prefix_tokens + per_item_dynamic_tokens), 1_000_000) * input_per_1m_usd
        batch_out = Fraction(n * per_item_output_tokens, 1_000_000) * output_per_1m_usd
        offline_total = (batch_in + batch_out) * Fraction(1, 2)

        if sla_hours < 4.0:
            return BatchCostRecommendation(
                recommended_track="online_cached_micro_batch",
                online_cached_usd=online_total,
                offline_batch_usd=offline_total,
                reason=f"SLA ({sla_hours}h) tighter than 24h Batch SLA; use online cached micro-batch.",
            )
        if online_total < offline_total:
            return BatchCostRecommendation(
                recommended_track="online_cached_micro_batch",
                online_cached_usd=online_total,
                offline_batch_usd=offline_total,
                reason="Large shared prefix hits 0.1x Prompt Cache, beating 0.5x Batch API without cache locality!",
            )
        return BatchCostRecommendation(
            recommended_track="offline_batch_50pct",
            online_cached_usd=online_total,
            offline_batch_usd=offline_total,
            reason="Dynamic/output tokens dominate; 50%-discount Offline Batch API wins on unit cost.",
        )


@dataclass(frozen=True, slots=True)
class OnlineBatchReport:
    run_id: str
    total_items: int
    succeeded: int
    failed: int
    resumed_from_journal: int
    results: tuple[BatchItemResult, ...]
    dlq_items: tuple[BatchItemResult, ...]


class DualTrackBatchEngine:
    """Unified Online Micro-Batch (Priority + Ordered + Journal + DLQ + TOON Binary-Split) & Offline 50% Batch API."""

    def __init__(
        self,
        *,
        journal_root: Path,
        offline_providers: dict[ProviderName, ProviderBatchProtocol] | None = None,
        max_concurrency: int = 8,
        sqlite_path: str | Path | None = None,
    ) -> None:
        self._journal_root = journal_root.resolve()
        self._journal_root.mkdir(parents=True, exist_ok=True)
        self._offline = dict(offline_providers or {})
        self.max_concurrency = max(1, max_concurrency)
        self._db: sqlite3.Connection | None = None
        self._db_lock = threading.Lock()
        if sqlite_path is not None:
            path_str = str(sqlite_path)
            if path_str != ":memory:":
                Path(path_str).parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(path_str, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 5000;")
            if path_str != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS offline_batch_jobs (
                    tenant_id TEXT NOT NULL DEFAULT 'tenant_default',
                    provider TEXT NOT NULL,
                    batch_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    results_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, provider, batch_id)
                );
                """
            )
            # Migrate legacy table lacking tenant_id if present
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(offline_batch_jobs)").fetchall()}
            if "tenant_id" not in cols:
                conn.executescript(
                    """
                    ALTER TABLE offline_batch_jobs RENAME TO offline_batch_jobs_legacy;
                    CREATE TABLE offline_batch_jobs (
                        tenant_id TEXT NOT NULL DEFAULT 'tenant_default',
                        provider TEXT NOT NULL,
                        batch_id TEXT NOT NULL,
                        record_json TEXT NOT NULL,
                        results_json TEXT NOT NULL,
                        PRIMARY KEY (tenant_id, provider, batch_id)
                    );
                    INSERT INTO offline_batch_jobs(tenant_id, provider, batch_id, record_json, results_json)
                    SELECT 'tenant_default', provider, batch_id, record_json, results_json FROM offline_batch_jobs_legacy;
                    DROP TABLE offline_batch_jobs_legacy;
                    """
                )
            conn.commit()
            self._db = conn
        self._tenant_batch_keys: dict[tuple[str, ProviderName, str], str] = {}

    def close(self) -> None:
        with self._db_lock:
            if self._db is not None:
                self._db.close()
                self._db = None

    def _save_offline_batch(
        self,
        tenant_id: str,
        provider: ProviderName,
        record: BatchJobRecord,
        results: list[BatchItemResult],
    ) -> None:
        with self._db_lock:
            if self._db is None:
                return
            self._db.execute(
                """
                INSERT INTO offline_batch_jobs(tenant_id, provider, batch_id, record_json, results_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, provider, batch_id) DO UPDATE SET
                    record_json = excluded.record_json,
                    results_json = excluded.results_json
                """,
                (
                    tenant_id,
                    provider.value,
                    record.batch_id,
                    record.model_dump_json(),
                    json.dumps([r.model_dump(mode="json") for r in results], ensure_ascii=False),
                ),
            )
            self._db.commit()

    def _load_offline_batch_row(
        self,
        column: str,
        tenant_id: str,
        provider: ProviderName,
        batch_id: str,
    ) -> str | None:
        if column not in ("record_json", "results_json"):
            raise ValueError(f"Unsupported column: {column}")
        with self._db_lock:
            if self._db is None:
                return None
            row = self._db.execute(
                f"SELECT {column} FROM offline_batch_jobs WHERE tenant_id = ? AND provider = ? AND batch_id = ?",
                (tenant_id, provider.value, batch_id),
            ).fetchone()
            return str(row[column]) if row is not None else None

    async def run_online_batch(
        self,
        *,
        run_id: str,
        items: Sequence[BatchItemRequest],
        worker_fn: Callable[[BatchItemRequest], Awaitable[dict[str, Any]]],
        schema_version: str = "v1",
        max_item_retries: int = 1,
        fail_fast_on_error: bool = False,
    ) -> OnlineBatchReport:
        """Priority-scheduled, input-order-preserving, crash-resumable batch with DLQ & paid-work preservation."""
        journal = WorkflowJournal(self._journal_root, run_id)
        await asyncio.to_thread(journal.acquire_exclusive_lock)
        try:
            completed = await asyncio.to_thread(journal.load_completed)
            # Schedule P0 -> P1 -> P2 while preserving original indices for ordered_map return!
            indexed = list(enumerate(items))
            indexed.sort(key=lambda pair: (pair[1].priority, pair[0]))

            sem = asyncio.Semaphore(self.max_concurrency)
            results_by_idx: dict[int, BatchItemResult] = {}
            dlq: list[BatchItemResult] = []
            resumed_count = 0

            async def _run_item(orig_idx: int, item: BatchItemRequest) -> tuple[int, str, BatchItemResult, bool]:
                skey = journal.semantic_key(
                    kind="online_batch", item_id=item.item_id, payload=item.payload, schema_version=schema_version
                )
                if skey in completed:
                    return orig_idx, skey, completed[skey], True

                async with sem:
                    attempts = 0
                    while True:
                        try:
                            data = await worker_fn(item)
                            res = BatchItemResult(item_id=item.item_id, ok=True, data=data)
                            # Flush each paid item immediately to journal so crash mid-batch preserves work!
                            await asyncio.to_thread(journal.append_result, skey, res)
                            return orig_idx, skey, res, False
                        except (TerminalBusinessError, PolicyDeniedError, ModelRefusalError) as exc:
                            # Permanent errors: 0 retries -> instant DLQ!
                            res = BatchItemResult(
                                item_id=item.item_id,
                                ok=False,
                                error_code=exc.error_code,
                                error_message=str(exc),
                                dlq=True,
                            )
                            return orig_idx, skey, res, False
                        except Exception as exc:  # noqa: BLE001
                            attempts += 1
                            if attempts > max_item_retries:
                                code = exc.error_code if isinstance(exc, MeowGateError) else type(exc).__name__
                                res = BatchItemResult(
                                    item_id=item.item_id,
                                    ok=False,
                                    error_code=code,
                                    error_message=str(exc),
                                    dlq=True,
                                )
                                return orig_idx, skey, res, False

            # CRITICAL INVARIANT: return_exceptions=True so ALL in-flight paid sibling tasks flush to journal!
            outcomes = await asyncio.gather(
                *[_run_item(orig_idx, item) for orig_idx, item in indexed],
                return_exceptions=True,
            )

            first_err: BaseException | None = None
            for (orig_idx, item), out in zip(indexed, outcomes, strict=True):
                if isinstance(out, BaseException):
                    first_err = first_err or out
                    err_res = BatchItemResult(
                        item_id=item.item_id,
                        ok=False,
                        error_code=type(out).__name__,
                        error_message=str(out),
                        dlq=True,
                    )
                    dlq.append(err_res)
                    results_by_idx[orig_idx] = err_res
                    continue
                o_idx, _skey, res, was_resumed = out
                if was_resumed:
                    resumed_count += 1
                elif not res.ok:
                    dlq.append(res)
                results_by_idx[o_idx] = res

            ordered = tuple(results_by_idx[i] for i in range(len(items)) if i in results_by_idx)
            succeeded = sum(1 for r in ordered if r.ok)
            failed = sum(1 for r in ordered if not r.ok)
            await asyncio.to_thread(
                journal.write_manifest_atomic,
                {
                    "run_id": run_id,
                    "total": len(items),
                    "succeeded": succeeded,
                    "failed": failed,
                    "resumed": resumed_count,
                },
            )
            if first_err is not None and fail_fast_on_error:
                raise first_err
            if fail_fast_on_error and dlq:
                raise TerminalBusinessError(
                    f"Batch '{run_id}' encountered {len(dlq)} failed items (all {succeeded} paid items flushed to journal).",
                    error_code="BATCH_PARTIAL_FAIL",
                )
            return OnlineBatchReport(
                run_id=run_id,
                total_items=len(items),
                succeeded=succeeded,
                failed=failed,
                resumed_from_journal=resumed_count,
                results=ordered,
                dlq_items=tuple(dlq),
            )
        finally:
            await asyncio.to_thread(journal.release_exclusive_lock)

    async def run_toon_micro_batch_with_binary_split(
        self,
        *,
        items: Sequence[BatchItemRequest],
        fields: Sequence[str],
        batch_call_fn: Callable[[str, Sequence[BatchItemRequest]], Awaitable[list[dict[str, Any]]]],
    ) -> list[BatchItemResult]:
        """Packs K small items in TOON + exact-once coverage audit; auto binary-splits to 1-item on poison/parse error!"""
        if not items:
            return []
        toon_text = ToonMicroBatchCodec.encode(items, fields=fields)
        expected_ids = [it.item_id for it in items]
        try:
            returned = await batch_call_fn(toon_text, items)
            ok, errs = ToonMicroBatchCodec.verify_exact_once_coverage(
                expected_ids=expected_ids, returned_records=returned
            )
            if ok:
                by_id = {str(r["item_id"]): r for r in returned}
                return [BatchItemResult(item_id=eid, ok=True, data=by_id[eid]) for eid in expected_ids]
            raise TerminalBusinessError(f"Coverage violation: {errs}", error_code="TOON_COVERAGE_FAIL")
        except (BudgetExceededError, PolicyDeniedError, UnpricedModelError, CircuitOpenError):
            raise
        except Exception as exc:  # noqa: BLE001
            if len(items) == 1:
                code = exc.error_code if isinstance(exc, MeowGateError) else type(exc).__name__
                return [
                    BatchItemResult(
                        item_id=items[0].item_id,
                        ok=False,
                        error_code=code,
                        error_message=str(exc),
                        dlq=True,
                    )
                ]
            mid = len(items) // 2
            left = await self.run_toon_micro_batch_with_binary_split(
                items=items[:mid], fields=fields, batch_call_fn=batch_call_fn
            )
            right = await self.run_toon_micro_batch_with_binary_split(
                items=items[mid:], fields=fields, batch_call_fn=batch_call_fn
            )
            return left + right

    async def submit_offline_batch(
        self,
        *,
        provider: ProviderName,
        batch_id: str,
        model: str,
        items: Sequence[BatchItemRequest],
        system_prompt: str,
        json_schema: dict[str, Any] | None = None,
        tenant_id: str = "tenant_default",
    ) -> BatchJobRecord:
        tid = _validate_tenant_id(tenant_id)
        adapter = self._offline.get(provider)
        if adapter is None:
            raise TerminalBusinessError(
                f"No offline Batch API provider registered for '{provider.value}'.",
                error_code="UNREGISTERED_BATCH_PROVIDER",
            )
        scoped_id = _scoped_adapter_batch_id(tid, batch_id)
        rec_raw = await adapter.start_batch(
            batch_id=scoped_id,
            model=model,
            items=items,
            system_prompt=system_prompt,
            json_schema=json_schema,
        )
        # Preserve caller-facing batch_id while storing scoped/remote identifiers in metadata
        meta = dict(rec_raw.metadata)
        meta["tenant_id"] = tid
        meta["scoped_batch_id"] = scoped_id
        rec = rec_raw.model_copy(update={"batch_id": batch_id, "metadata": meta})
        self._tenant_batch_keys[(tid, provider, batch_id)] = scoped_id
        if self._db is not None:
            res_items: list[BatchItemResult] = []
            # Only fetch results eagerly when already completed (e.g. ScriptedBatchProvider);
            # live async cloud batches are in_progress and must NOT fail on eager result fetch.
            if rec.status == BatchJobStatus.COMPLETED:
                try:
                    res_items = await adapter.get_batch_results(scoped_id)
                except (KeyError, MeowGateError):
                    res_items = []
            await asyncio.to_thread(self._save_offline_batch, tid, provider, rec, res_items)
        return rec

    async def get_offline_batch_status(
        self,
        *,
        provider: ProviderName,
        batch_id: str,
        tenant_id: str = "tenant_default",
    ) -> BatchJobRecord:
        tid = _validate_tenant_id(tenant_id)
        scoped_id = self._tenant_batch_keys.get((tid, provider, batch_id))
        saved_rec: BatchJobRecord | None = None
        if self._db is not None:
            raw_rec = await asyncio.to_thread(
                self._load_offline_batch_row, "record_json", tid, provider, batch_id
            )
            if raw_rec is not None:
                saved_rec = BatchJobRecord.model_validate_json(raw_rec)
                if scoped_id is None:
                    scoped_id = str(
                        saved_rec.metadata.get("remote_batch_id")
                        or saved_rec.metadata.get("remote_batch_name")
                        or saved_rec.metadata.get("scoped_batch_id")
                        or _scoped_adapter_batch_id(tid, batch_id)
                    )
        if scoped_id is None:
            raise KeyError(f"Batch '{batch_id}' not found for tenant '{tid}'.")
        try:
            polled = await self._offline[provider].get_batch_status(scoped_id)
            rec = polled.model_copy(update={"batch_id": batch_id, "metadata": {**polled.metadata, "tenant_id": tid, "scoped_batch_id": scoped_id}})
            if self._db is not None:
                existing_res_raw = await asyncio.to_thread(
                    self._load_offline_batch_row, "results_json", tid, provider, batch_id
                )
                existing_res = (
                    [BatchItemResult.model_validate(item) for item in json.loads(existing_res_raw)]
                    if existing_res_raw
                    else []
                )
                await asyncio.to_thread(self._save_offline_batch, tid, provider, rec, existing_res)
            return rec
        except KeyError:
            if saved_rec is not None:
                return saved_rec
            raise

    async def get_offline_batch_results(
        self,
        *,
        provider: ProviderName,
        batch_id: str,
        tenant_id: str = "tenant_default",
    ) -> list[BatchItemResult]:
        tid = _validate_tenant_id(tenant_id)
        scoped_id = self._tenant_batch_keys.get((tid, provider, batch_id))
        saved_rec: BatchJobRecord | None = None
        saved_res: list[BatchItemResult] | None = None
        if self._db is not None:
            raw_rec = await asyncio.to_thread(
                self._load_offline_batch_row, "record_json", tid, provider, batch_id
            )
            raw_res = await asyncio.to_thread(
                self._load_offline_batch_row, "results_json", tid, provider, batch_id
            )
            if raw_rec is not None:
                saved_rec = BatchJobRecord.model_validate_json(raw_rec)
                if scoped_id is None:
                    scoped_id = str(
                        saved_rec.metadata.get("remote_batch_id")
                        or saved_rec.metadata.get("remote_batch_name")
                        or saved_rec.metadata.get("scoped_batch_id")
                        or _scoped_adapter_batch_id(tid, batch_id)
                    )
            if raw_res is not None:
                saved_res = [BatchItemResult.model_validate(item) for item in json.loads(raw_res)]
        if scoped_id is None:
            raise KeyError(f"Batch '{batch_id}' not found for tenant '{tid}'.")
        try:
            items = await self._offline[provider].get_batch_results(scoped_id)
            if self._db is not None and saved_rec is not None:
                await asyncio.to_thread(self._save_offline_batch, tid, provider, saved_rec, items)
            return items
        except KeyError:
            if saved_res is not None:
                return saved_res
            raise

    async def cancel_offline_batch(
        self,
        *,
        provider: ProviderName,
        batch_id: str,
        tenant_id: str = "tenant_default",
    ) -> BatchJobRecord:
        tid = _validate_tenant_id(tenant_id)
        scoped_id = self._tenant_batch_keys.get((tid, provider, batch_id))
        if scoped_id is None and self._db is not None:
            raw_rec = await asyncio.to_thread(
                self._load_offline_batch_row, "record_json", tid, provider, batch_id
            )
            if raw_rec is not None:
                saved_rec = BatchJobRecord.model_validate_json(raw_rec)
                scoped_id = str(
                    saved_rec.metadata.get("remote_batch_id")
                    or saved_rec.metadata.get("remote_batch_name")
                    or saved_rec.metadata.get("scoped_batch_id")
                    or _scoped_adapter_batch_id(tid, batch_id)
                )
        if scoped_id is None:
            raise KeyError(f"Batch '{batch_id}' not found for tenant '{tid}'.")
        rec_raw = await self._offline[provider].cancel_batch(scoped_id)
        rec = rec_raw.model_copy(update={"batch_id": batch_id, "metadata": {**rec_raw.metadata, "tenant_id": tid, "scoped_batch_id": scoped_id}})
        if self._db is not None:
            await asyncio.to_thread(self._save_offline_batch, tid, provider, rec, [])
        return rec
