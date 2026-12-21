"""Engine 4: Dual-Track Batch Engine (Online Micro-Batch + 50% Batch API + TOON + WorkflowJournal + DLQ)."""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import sqlite3
import threading
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

from meowgate.domain.errors import (
    MeowGateError,
    ModelRefusalError,
    PolicyDeniedError,
    TerminalBusinessError,
)
from meowgate.domain.models import (
    BatchItemRequest,
    BatchItemResult,
    BatchJobRecord,
    ProviderName,
)
from meowgate.domain.ports import sha256_hex
from meowgate.domain.protocols import ProviderBatchProtocol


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
    """Zero-dependency crash-resumable batch journal with O_CREAT|O_EXCL, flock & cross-process SHA-256 keys."""

    def __init__(self, journal_dir: Path, run_id: str) -> None:
        self.journal_dir = journal_dir.resolve()
        self.journal_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.journal_path = self.journal_dir / f"{run_id}.journal.jsonl"
        self.manifest_path = self.journal_dir / f"{run_id}.manifest.json"
        self.lock_path = self.journal_dir / f"{run_id}.lock"
        self._lock_fd: int | None = None

    @staticmethod
    def semantic_key(*, kind: str, item_id: str, payload: dict[str, Any], schema_version: str = "v1") -> str:
        """Cross-process stable SHA-256 semantic key (NEVER Python salted built-in hash())."""
        return sha256_hex({"kind": kind, "item_id": item_id, "payload": payload, "v": schema_version})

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
        for line in self.journal_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            done[str(row["semantic_key"])] = BatchItemResult.model_validate(row["result"]).model_copy(
                update={"from_journal": True}
            )
        return done

    def append_result(self, semantic_key: str, result: BatchItemResult) -> None:
        with self.journal_path.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {"semantic_key": semantic_key, "result": result.model_dump(mode="json")},
                    ensure_ascii=False,
                    sort_keys=True,
                )
                + "\n"
            )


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
            if path_str != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS offline_batch_jobs (
                    provider TEXT NOT NULL,
                    batch_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    results_json TEXT NOT NULL,
                    PRIMARY KEY (provider, batch_id)
                );
                """
            )
            conn.commit()
            self._db = conn

    def close(self) -> None:
        with self._db_lock:
            if self._db is not None:
                self._db.close()
                self._db = None

    def _save_offline_batch(
        self,
        provider: ProviderName,
        record: BatchJobRecord,
        results: list[BatchItemResult],
    ) -> None:
        with self._db_lock:
            if self._db is None:
                return
            self._db.execute(
                """
                INSERT INTO offline_batch_jobs(provider, batch_id, record_json, results_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(provider, batch_id) DO UPDATE SET
                    record_json = excluded.record_json,
                    results_json = excluded.results_json
                """,
                (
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
        provider: ProviderName,
        batch_id: str,
    ) -> str | None:
        with self._db_lock:
            if self._db is None:
                return None
            row = self._db.execute(
                f"SELECT {column} FROM offline_batch_jobs WHERE provider = ? AND batch_id = ?",
                (provider.value, batch_id),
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
            for out in outcomes:
                if isinstance(out, BaseException):
                    first_err = first_err or out
                    continue
                orig_idx, skey, res, was_resumed = out
                if was_resumed:
                    resumed_count += 1
                elif res.ok:
                    await asyncio.to_thread(journal.append_result, skey, res)
                else:
                    dlq.append(res)
                results_by_idx[orig_idx] = res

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
    ) -> BatchJobRecord:
        adapter = self._offline.get(provider)
        if adapter is None:
            raise TerminalBusinessError(
                f"No offline Batch API provider registered for '{provider.value}'.",
                error_code="UNREGISTERED_BATCH_PROVIDER",
            )
        rec = await adapter.start_batch(
            batch_id=batch_id,
            model=model,
            items=items,
            system_prompt=system_prompt,
            json_schema=json_schema,
        )
        if self._db is not None:
            try:
                res_items = await adapter.get_batch_results(batch_id)
            except KeyError:
                res_items = []
            await asyncio.to_thread(self._save_offline_batch, provider, rec, res_items)
        return rec

    async def get_offline_batch_status(self, *, provider: ProviderName, batch_id: str) -> BatchJobRecord:
        try:
            return await self._offline[provider].get_batch_status(batch_id)
        except KeyError:
            if self._db is not None:
                raw_rec = await asyncio.to_thread(
                    self._load_offline_batch_row, "record_json", provider, batch_id
                )
                if raw_rec is not None:
                    return BatchJobRecord.model_validate_json(raw_rec)
            raise

    async def get_offline_batch_results(self, *, provider: ProviderName, batch_id: str) -> list[BatchItemResult]:
        try:
            return await self._offline[provider].get_batch_results(batch_id)
        except KeyError:
            if self._db is not None:
                raw_res = await asyncio.to_thread(
                    self._load_offline_batch_row, "results_json", provider, batch_id
                )
                if raw_res is not None:
                    raw = json.loads(raw_res)
                    return [BatchItemResult.model_validate(item) for item in raw]
            raise

    async def cancel_offline_batch(self, *, provider: ProviderName, batch_id: str) -> BatchJobRecord:
        rec = await self._offline[provider].cancel_batch(batch_id)
        if self._db is not None:
            await asyncio.to_thread(self._save_offline_batch, provider, rec, [])
        return rec
