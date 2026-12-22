"""Wave 4 P5: Persistent SQLite WAL FinOps Ledger Store (Exact Fraction Arithmetic Across Restarts).

Persists team budget policies, exact rational `Fraction(numerator, denominator)` cost ledger entries,
and idempotency dedup tokens in SQLite WAL so team budgets & chargeback reports survive restarts
without any IEEE-754 float drift.
"""

from __future__ import annotations

import sqlite3
import threading
import uuid
from fractions import Fraction
from pathlib import Path
from typing import Any, Literal

from meowcore.billing import (
    DEFAULT_MODEL_PRICING,
    BillingAttribution,
    BudgetExceededError,
    LedgerEntry,
    ModelPricing,
    TeamBudgetPolicy,
    UnpricedModelError,
)
from meowcore.crypto import utc_now_iso


class SqliteTeamFinOpsStore:
    """Crash-safe SQLite WAL exact-Fraction FinOps ledger reusable across all Meow templates."""

    def __init__(
        self,
        sqlite_path: str | Path = ":memory:",
        *,
        pricing: dict[str, ModelPricing] | None = None,
    ) -> None:
        self.pricing = dict(pricing or DEFAULT_MODEL_PRICING)
        self._lock = threading.Lock()
        path_str = str(sqlite_path)
        if path_str != ":memory:":
            Path(path_str).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path_str, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 5000;")
        if path_str != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS team_budget_policies (
                org_id TEXT NOT NULL,
                team_id TEXT NOT NULL,
                cap_num TEXT NOT NULL,
                cap_den TEXT NOT NULL,
                warn_num TEXT NOT NULL,
                warn_den TEXT NOT NULL,
                downgrade_model_id TEXT NOT NULL,
                PRIMARY KEY (org_id, team_id)
            );
            CREATE TABLE IF NOT EXISTS finops_ledger_entries (
                entry_id TEXT PRIMARY KEY,
                dedup_token TEXT UNIQUE,
                category TEXT NOT NULL,
                org_id TEXT NOT NULL,
                cost_center TEXT NOT NULL,
                team_id TEXT NOT NULL,
                project_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                harness_id TEXT NOT NULL,
                model_id TEXT NOT NULL,
                cost_num TEXT NOT NULL,
                cost_den TEXT NOT NULL,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                cache_read_tokens INTEGER NOT NULL DEFAULT 0,
                cache_write_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                reasoning_tokens INTEGER NOT NULL DEFAULT 0,
                sandbox_vcpu_seconds REAL NOT NULL DEFAULT 0.0,
                sandbox_ram_gb_seconds REAL NOT NULL DEFAULT 0.0,
                recorded_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_finops_org_team
                ON finops_ledger_entries(org_id, team_id);
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def set_team_budget(self, policy: TeamBudgetPolicy) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO team_budget_policies (
                        org_id, team_id, cap_num, cap_den, warn_num, warn_den, downgrade_model_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(org_id, team_id) DO UPDATE SET
                        cap_num = excluded.cap_num,
                        cap_den = excluded.cap_den,
                        warn_num = excluded.warn_num,
                        warn_den = excluded.warn_den,
                        downgrade_model_id = excluded.downgrade_model_id
                    """,
                    (
                        policy.org_id,
                        policy.team_id,
                        str(policy.monthly_hard_cap_usd.numerator),
                        str(policy.monthly_hard_cap_usd.denominator),
                        str(policy.soft_warn_ratio.numerator),
                        str(policy.soft_warn_ratio.denominator),
                        policy.downgrade_model_id,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_team_budget(self, org_id: str, team_id: str) -> TeamBudgetPolicy | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM team_budget_policies WHERE org_id = ? AND team_id = ?",
                (org_id, team_id),
            ).fetchone()
        if row is None:
            return None
        return TeamBudgetPolicy(
            org_id=str(row["org_id"]),
            team_id=str(row["team_id"]),
            monthly_hard_cap_usd=Fraction(int(row["cap_num"]), int(row["cap_den"])),
            soft_warn_ratio=Fraction(int(row["warn_num"]), int(row["warn_den"])),
            downgrade_model_id=str(row["downgrade_model_id"]),
        )

    def get_team_spend(self, org_id: str, team_id: str) -> Fraction:
        with self._lock:
            rows = self._conn.execute(
                "SELECT cost_num, cost_den FROM finops_ledger_entries WHERE org_id = ? AND team_id = ?",
                (org_id, team_id),
            ).fetchall()
        return sum((Fraction(int(r["cost_num"]), int(r["cost_den"])) for r in rows), Fraction(0))

    def record_llm_usage(
        self,
        *,
        attribution: BillingAttribution,
        input_uncached_tokens: int,
        cache_write_tokens: int = 0,
        cache_read_tokens: int = 0,
        output_tokens: int = 0,
        reasoning_tokens: int = 0,
        dedup_token: str | None = None,
        span_kind: str = "SERVER",
        enforce_budget: bool = True,
    ) -> tuple[LedgerEntry | None, bool, str | None]:
        """Persist exact-Fraction LLM cost idempotently; enforces reasoning invariant & team budget cap."""
        if span_kind.upper() != "SERVER":
            return None, False, None
        if reasoning_tokens > output_tokens:
            raise ValueError(
                f"BILLING_INVARIANT_VIOLATION: reasoning_tokens ({reasoning_tokens}) > output_tokens ({output_tokens})"
            )
        price = self.pricing.get(attribution.model_id)
        if price is None:
            raise UnpricedModelError(f"UNPRICED_MODEL_FAIL_CLOSED:{attribution.model_id}")

        cost = (
            Fraction(max(0, input_uncached_tokens), 1_000_000) * price.input_per_1m
            + Fraction(max(0, cache_write_tokens), 1_000_000) * price.cache_write_per_1m
            + Fraction(max(0, cache_read_tokens), 1_000_000) * price.cache_read_per_1m
            + Fraction(max(0, output_tokens), 1_000_000) * price.output_per_1m
        )
        token = dedup_token or f"ddp_{uuid.uuid4().hex[:12]}"

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT * FROM finops_ledger_entries WHERE dedup_token = ?", (token,)
                ).fetchone()
                if existing is not None:
                    self._conn.execute("COMMIT")
                    return self._row_to_entry(existing), False, None

                now_iso = utc_now_iso()
                month_prefix = f"{now_iso[:7]}%"
                pol_row = self._conn.execute(
                    "SELECT * FROM team_budget_policies WHERE org_id = ? AND team_id = ?",
                    (attribution.org_id, attribution.team_id),
                ).fetchone()
                soft_warn = False
                downgrade_to: str | None = None
                if pol_row is not None and enforce_budget:
                    cap = Fraction(int(pol_row["cap_num"]), int(pol_row["cap_den"]))
                    warn_ratio = Fraction(int(pol_row["warn_num"]), int(pol_row["warn_den"]))
                    rows = self._conn.execute(
                        "SELECT cost_num, cost_den FROM finops_ledger_entries "
                        "WHERE org_id = ? AND team_id = ? AND recorded_at LIKE ?",
                        (attribution.org_id, attribution.team_id, month_prefix),
                    ).fetchall()
                    current = sum((Fraction(int(r["cost_num"]), int(r["cost_den"])) for r in rows), Fraction(0))
                    projected = current + cost
                    if projected > cap:
                        raise BudgetExceededError(
                            f"TEAM_BUDGET_100PCT_BLOCKED:{attribution.org_id}/{attribution.team_id} "
                            f"projected=${float(projected):.4f} > cap=${float(cap):.4f}"
                        )
                    if projected >= (cap * warn_ratio):
                        soft_warn = True
                        downgrade_to = str(pol_row["downgrade_model_id"])

                entry = LedgerEntry(
                    entry_id=f"led_{uuid.uuid4().hex[:10]}",
                    category="llm_tokens",
                    attribution=attribution,
                    cost_usd=cost,
                    input_tokens=input_uncached_tokens,
                    cache_read_tokens=cache_read_tokens,
                    cache_write_tokens=cache_write_tokens,
                    output_tokens=output_tokens,
                    reasoning_tokens=reasoning_tokens,
                    recorded_at=now_iso,
                )
                self._conn.execute(
                    """
                    INSERT INTO finops_ledger_entries (
                        entry_id, dedup_token, category, org_id, cost_center, team_id,
                        project_id, user_id, harness_id, model_id, cost_num, cost_den,
                        input_tokens, cache_read_tokens, cache_write_tokens,
                        output_tokens, reasoning_tokens, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry.entry_id,
                        token,
                        entry.category,
                        attribution.org_id,
                        attribution.cost_center,
                        attribution.team_id,
                        attribution.project_id,
                        attribution.user_id,
                        attribution.harness_id,
                        attribution.model_id,
                        str(cost.numerator),
                        str(cost.denominator),
                        input_uncached_tokens,
                        cache_read_tokens,
                        cache_write_tokens,
                        output_tokens,
                        reasoning_tokens,
                        entry.recorded_at,
                    ),
                )
                self._conn.execute("COMMIT")
                return entry, soft_warn, downgrade_to
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def chargeback_report(self, *, org_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            if org_id is None:
                rows = self._conn.execute("SELECT * FROM finops_ledger_entries").fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM finops_ledger_entries WHERE org_id = ?", (org_id,)
                ).fetchall()

        total = Fraction(0)
        by_team: dict[str, Fraction] = {}
        by_model: dict[str, Fraction] = {}
        for r in rows:
            cost = Fraction(int(r["cost_num"]), int(r["cost_den"]))
            total += cost
            tk = f"{r['org_id']}/{r['team_id']}"
            by_team[tk] = by_team.get(tk, Fraction(0)) + cost
            mk = str(r["model_id"])
            by_model[mk] = by_model.get(mk, Fraction(0)) + cost

        return {
            "total_usd_fraction": str(total),
            "total_usd_float": round(float(total), 6),
            "by_team_usd": {k: str(v) for k, v in by_team.items()},
            "by_model_usd": {k: str(v) for k, v in by_model.items()},
            "entries_count": len(rows),
        }

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> LedgerEntry:
        cat: Literal["llm_tokens", "sandbox_tco"] = (
            "sandbox_tco" if str(row["category"]) == "sandbox_tco" else "llm_tokens"
        )
        return LedgerEntry(
            entry_id=str(row["entry_id"]),
            category=cat,
            attribution=BillingAttribution(
                org_id=str(row["org_id"]),
                cost_center=str(row["cost_center"]),
                team_id=str(row["team_id"]),
                project_id=str(row["project_id"]),
                user_id=str(row["user_id"]),
                harness_id=str(row["harness_id"]),
                model_id=str(row["model_id"]),
            ),
            cost_usd=Fraction(int(row["cost_num"]), int(row["cost_den"])),
            input_tokens=int(row["input_tokens"]),
            cache_read_tokens=int(row["cache_read_tokens"]),
            cache_write_tokens=int(row["cache_write_tokens"]),
            output_tokens=int(row["output_tokens"]),
            reasoning_tokens=int(row["reasoning_tokens"]),
            sandbox_vcpu_seconds=float(row["sandbox_vcpu_seconds"]),
            sandbox_ram_gb_seconds=float(row["sandbox_ram_gb_seconds"]),
            recorded_at=str(row["recorded_at"]),
        )
