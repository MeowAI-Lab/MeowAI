"""Wave 2 (W2-02): Disk SQLite WAL restart-survival & cross-restart HITL resume for MeowFlow."""

from __future__ import annotations

from pathlib import Path

import pytest

from meowflow.domain.models import Principal
from meowflow.transports.service import MeowFlowService


@pytest.mark.asyncio
async def test_w2_02_meowflow_sqlite_wal_survives_restart_and_resumes_hitl(tmp_path: Path) -> None:
    """Interrupted StateGraph run, checkpoint, session & events survive full process restart."""
    db_file = tmp_path / "flow_state" / "meowflow.db"
    principal = Principal(
        tenant_id="tenant_persist",
        user_id="alice",
        roles=("sales",),
        scopes=("read", "write"),
    )

    svc1 = MeowFlowService(sqlite_path=db_file)
    try:
        run1 = await svc1.astart_run(
            principal=principal,
            query="Please submit change that requires_approval for Q4 release",
        )
        assert run1.status == "interrupted"
        assert run1.pending_interrupt is not None
        ticket_id = str(run1.pending_interrupt["ticket_id"])
    finally:
        svc1.close()

    # Fresh service instance against the same SQLite WAL file (simulating full restart)
    svc2 = MeowFlowService(sqlite_path=db_file)
    try:
        loaded_run = svc2.get_run(principal=principal, run_id=run1.run_id)
        assert loaded_run.status == "interrupted"
        events_before = svc2.get_events_after(principal=principal, run_id=run1.run_id, last_event_id=0)
        assert any(e.event_type == "interrupt_required" for e in events_before)

        approver = Principal(
            tenant_id="tenant_persist",
            user_id="approver_bob",
            roles=("approver",),
            scopes=("read", "write"),
        )
        resumed = await svc2.aresume_run(
            principal=approver,
            run_id=run1.run_id,
            ticket_id=ticket_id,
            decision="approved",
            reason="Approved after server restart",
        )
        assert resumed.status == "completed"
        assert "approved" in resumed.answer or "approve" in resumed.answer

        sessions = svc2.list_sessions(principal=principal)
        assert len(sessions) == 1
        assert len(sessions[0].messages) == 2
    finally:
        svc2.close()
