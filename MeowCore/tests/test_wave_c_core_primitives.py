"""Wave C (C-01 & C-05) Core Tests: Shared CJK Compaction Summary & Schema Version Guards."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from meowcore import (
    SchemaVersionMismatchError,
    build_structured_compaction_summary,
    ensure_postgres_schema_version,
    ensure_sqlite_schema_version,
    estimate_messages_tokens_cjk,
)


def test_c01_cjk_token_estimation_and_structured_compaction_summary() -> None:
    """C-01: CJK token estimator tracks Chinese accurately & structured summary preserves 5 XML sections."""
    cn_msgs = [{"role": "user", "content": "请严格审查订单 ord_98765 与工单 tkt_2026 的合规审批状态"}]
    en_msgs = [{"role": "user", "content": "Review order ord_98765 and ticket tkt_2026."}]
    cn_tokens = estimate_messages_tokens_cjk(cn_msgs)
    en_tokens = estimate_messages_tokens_cjk(en_msgs)
    # 19 CJK chars + ASCII IDs must be significantly larger than naive chars//4 (~10)
    assert cn_tokens >= 25
    assert en_tokens >= 10

    transcript = [
        {"role": "system", "content": "You are an enterprise governance assistant."},
        {
            "role": "user",
            "content": "审查文档 doc_policy_42 与引用 [chunk://3]，必须禁止自动跳过 L2 审批。",
        },
        {
            "role": "developer",
            "content": "MUST enforce dual-authority signature for apr_1001",
            "pinned": True,
        },
        {
            "role": "assistant",
            "content": "已检查 src/meowflow/transports/triggers.py 与代码 ERR-402，建议挂起等待签批。",
            "tool_calls": [
                {
                    "call_id": "call_audit_1",
                    "name": "kb_search",
                    "arguments": {"doc_id": "doc_policy_42"},
                }
            ],
        },
    ]
    summary = build_structured_compaction_summary(transcript)
    xml = summary.render_xml()

    for tag in (
        "<original_question>",
        "<goal>",
        "<hard_constraints>",
        "<decisions>",
        "<artifacts>",
        "<exact_ids>",
    ):
        assert tag in xml

    assert "doc_policy_42" in summary.exact_ids
    assert "chunk://3" in summary.exact_ids
    assert "apr_1001" in summary.exact_ids
    assert "ERR-402" in summary.exact_ids
    assert "src/meowflow/transports/triggers.py" in summary.artifacts
    assert any("PINNED_SAFETY" in c for c in summary.hard_constraints)


def test_c05_sqlite_schema_version_init_upgrade_and_fail_closed_downgrade(tmp_path: Path) -> None:
    """C-05: Initializes version, upgrades older version, and fails closed on newer DB downgrade."""
    db_file = tmp_path / "versioned.db"
    conn = sqlite3.connect(str(db_file))
    try:
        info1 = ensure_sqlite_schema_version(
            conn,
            component="test_store",
            expected_version=1,
            description="Initial v1",
        )
        assert info1.version == 1

        # Forward upgrade v1 -> v2 succeeds when allow_upgrade=True
        info2 = ensure_sqlite_schema_version(
            conn,
            component="test_store",
            expected_version=2,
            description="Added search_tokens",
            allow_upgrade=True,
        )
        assert info2.version == 2

        # Older binary expecting v1 against v2 DB MUST fail closed!
        with pytest.raises(SchemaVersionMismatchError) as exc:
            ensure_sqlite_schema_version(
                conn,
                component="test_store",
                expected_version=1,
            )
        assert exc.value.actual_version == 2
        assert exc.value.expected_version == 1
        assert "SCHEMA_DOWNGRADE_FORBIDDEN" in str(exc.value)
    finally:
        conn.close()


class _FakeAsyncCursor:
    def __init__(self, existing_row: tuple[int, str, str] | None = None) -> None:
        self.existing_row = existing_row
        self.executed: list[tuple[str, tuple[object, ...] | None]] = []

    async def execute(self, sql: str, params: tuple[object, ...] | None = None) -> None:
        self.executed.append((sql, params))

    async def fetchone(self) -> tuple[int, str, str] | None:
        return self.existing_row


@pytest.mark.asyncio
async def test_c05_postgres_schema_version_fail_closed() -> None:
    """C-05: Async Postgres schema version verifier initializes empty DB and blocks downgrade."""
    cur_empty = _FakeAsyncCursor(existing_row=None)
    info = await ensure_postgres_schema_version(
        cur_empty,
        component="meowrag_postgres",
        expected_version=2,
        description="v2",
    )
    assert info.version == 2
    assert any("INSERT INTO meow_schema_versions" in sql for sql, _ in cur_empty.executed)

    cur_newer = _FakeAsyncCursor(existing_row=(5, "future", "2027-01-01T00:00:00Z"))
    with pytest.raises(SchemaVersionMismatchError):
        await ensure_postgres_schema_version(
            cur_newer,
            component="meowrag_postgres",
            expected_version=2,
        )
