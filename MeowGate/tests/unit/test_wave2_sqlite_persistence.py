"""Wave 2 (W2-02): Disk SQLite WAL restart-survival tests for MeowGate."""

from __future__ import annotations

from pathlib import Path

import pytest

from meowgate.domain.models import BatchItemRequest, ProviderName
from meowgate.surfaces.sidecar_sdk import build_default_sidecar


@pytest.mark.asyncio
async def test_w2_02_meowgate_sqlite_wal_survives_restart(tmp_path: Path) -> None:
    """Submitted offline batch metadata & results survive full MeowGate sidecar restart."""
    db_file = tmp_path / "gate_state" / "meowgate.db"
    sc1 = build_default_sidecar(journal_root=tmp_path / "j1", sqlite_path=db_file)
    try:
        rec = await sc1.submit_offline_batch(
            provider=ProviderName.OPENAI,
            batch_id="batch_persist_1",
            model="gpt-4o-mini",
            items=[BatchItemRequest(item_id="i1", payload={"text": "classify ticket"})],
            system_prompt="Classify.",
        )
        assert rec.batch_id == "batch_persist_1"
    finally:
        sc1.batch_engine.close()

    # Reopen in a fresh sidecar instance (empty in-memory provider, backed by SQLite WAL)
    sc2 = build_default_sidecar(journal_root=tmp_path / "j2", sqlite_path=db_file)
    try:
        loaded_status = await sc2.batch_engine.get_offline_batch_status(
            provider=ProviderName.OPENAI,
            batch_id="batch_persist_1",
        )
        assert loaded_status.batch_id == "batch_persist_1"
        loaded_results = await sc2.batch_engine.get_offline_batch_results(
            provider=ProviderName.OPENAI,
            batch_id="batch_persist_1",
        )
        assert len(loaded_results) == 1
        assert loaded_results[0].item_id == "i1"
    finally:
        sc2.batch_engine.close()
