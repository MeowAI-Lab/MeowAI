"""Wave 2 (W2-02): Disk SQLite WAL restart-survival tests for MeowHarness."""

from __future__ import annotations

from pathlib import Path

import pytest

from meowharness.domain.models import PermissionMode, Principal
from meowharness.surfaces.service import MeowHarnessService


@pytest.mark.asyncio
async def test_w2_02_meowharness_sqlite_wal_survives_restart(tmp_path: Path) -> None:
    """Sessions, runs, and SSE event log survive full MeowHarnessService restart."""
    db_file = tmp_path / "harness_state" / "meowharness.db"
    principal = Principal(
        tenant_id="tenant_persist",
        user_id="eng_1",
        roles=("engineer",),
        scopes=("read", "write"),
    )

    svc1 = MeowHarnessService(sqlite_path=db_file)
    try:
        rv = await svc1.astart_run(
            principal=principal,
            prompt="Check workspace diagnostics",
            mode=PermissionMode.PLAN,
        )
        assert rv.status == "completed"
        svc1.steer(principal=principal, run_id=rv.run_id, text="Focus on readiness")
    finally:
        svc1.close()

    svc2 = MeowHarnessService(sqlite_path=db_file)
    try:
        sessions = svc2.list_sessions(principal=principal)
        assert len(sessions) == 1
        assert sessions[0].session_id == rv.session_id
        events = svc2.events_after(principal=principal, run_id=rv.run_id, last_seq=0)
        assert any(e.event_type == "completed" for e in events)
        assert any(e.event_type == "steer" for e in events)
    finally:
        svc2.close()
