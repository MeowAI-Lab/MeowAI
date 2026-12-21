"""Wave A unit tests for MeowCore: A-01 secrets, A-03 CJK search, A-04 guard, A-05 adapters/tools, A-06 store."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from meowcore import (
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    SqliteTombstoneRecordStore,
    StoredRecordRow,
    ToolArgumentValidator,
    assert_single_worker_for_sqlite,
    build_cjk_search_tokens,
    build_fts5_match_expr,
    contains_plaintext_credential,
    estimate_cjk_aware_tokens,
    format_assistant_message_with_reasoning,
    has_unterminated_json_string,
    normalize_finish_reason,
    repair_tool_json_bounded,
    validate_production_secret,
)


def test_a01_env_example_and_low_entropy_secrets_rejected_in_production() -> None:
    env_example = Path(__file__).resolve().parents[2] / ".env.example"
    assert env_example.exists()
    secret_keys = ("MEOW_HMAC_SECRET", "MEOW_SESSION_SECRET", "MEOW_VAULT_MASTER_KEY_HEX")
    found = 0
    for line in env_example.read_text(encoding="utf-8").splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        k, v = line.split("=", 1)
        if k.strip() in secret_keys:
            found += 1
            with pytest.raises(ValueError, match="FAIL_CLOSED_SECRET_VIOLATION"):
                validate_production_secret(v.strip(), field_name=k.strip(), environment="production")
    assert found == 3

    # Low-entropy and placeholder patterns rejected in production
    for weak in (
        "a" * 40,
        "abcd1234" * 5,
        "your-secret-value-9f8a7b6c5d4e3f2a1b0c9d8e",
        "prod-key-<insert-random-value-here>-123456",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED_SECRET_VIOLATION"):
            validate_production_secret(weak, field_name="hmac_secret", environment="production")

    # Strong random-like secret succeeds
    validate_production_secret(
        "k9X!mP2$vL8#qR4@wT7^nB3&cZ6*fH1%yJ5",
        field_name="hmac_secret",
        environment="production",
    )


def test_a03_cjk_search_tokens_and_token_estimator() -> None:
    toks = build_cjk_search_tokens("发票报销与差旅标准 ERR-SYS-402")
    assert "发票" in toks and "报销" in toks and "差旅" in toks
    assert "err_sys_402" in toks
    expr = build_fts5_match_expr("发票 报销 ERR-SYS-402")
    assert '"发票"' in expr and '"err_sys_402"' in expr
    assert estimate_cjk_aware_tokens("发票报销标准") == 6
    assert estimate_cjk_aware_tokens("hello world test") == 4


def test_a04_multi_worker_sqlite_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WEB_CONCURRENCY", "4")
    with pytest.raises(ValueError, match="FAIL_CLOSED_SQLITE_MULTI_WORKER"):
        assert_single_worker_for_sqlite(database_url=None, sqlite_path="/tmp/app.db")
    # Allowed with DATABASE_URL or single worker
    assert_single_worker_for_sqlite(database_url="postgresql://pg/db", sqlite_path="/tmp/app.db")
    assert_single_worker_for_sqlite(database_url=None, sqlite_path="/tmp/app.db", workers=1)


@pytest.mark.asyncio
async def test_a05_adapter_reasoning_passback_stop_reasons_and_tool_validation() -> None:
    seen_payloads: list[dict[str, object]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        seen_payloads.append(body)
        if len(seen_payloads) == 1:
            return httpx.Response(
                200,
                json={
                    "model": "deepseek-reasoner",
                    "choices": [
                        {
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "reasoning_content": "Step 1: check config.",
                                "thought_signature": "sig_xyz_123",
                                "tool_calls": [
                                    {
                                        "id": "tc_1",
                                        "type": "function",
                                        "function": {
                                            "name": "read_file",
                                            "arguments": '{"path": "a.py",}',  # trailing comma -> safe repair
                                        },
                                    },
                                    {
                                        "id": "tc_2",
                                        "type": "function",
                                        "function": {
                                            "name": "write_file",
                                            "arguments": '{"content": "unterminated string...',
                                        },
                                    },
                                ],
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10},
                },
            )
        return httpx.Response(
            200,
            json={
                "model": "deepseek-reasoner",
                "choices": [
                    {
                        "finish_reason": "content_filter",
                        "message": {"role": "assistant", "content": "", "refusal": "Policy blocked"},
                    }
                ],
                "usage": {"prompt_tokens": 30, "completion_tokens": 5},
            },
        )

    adapter = OpenAICompatibleChatAdapter(
        OpenAICompatibleConfig(base_url="https://api.test/v1", api_key="k", model="deepseek-reasoner"),
        transport=httpx.MockTransport(_handler),
    )
    r1 = await adapter.complete(messages=[{"role": "user", "content": "check"}])
    assert r1.stop_reason == "tool_calls"
    assert len(r1.reasoning_blocks) == 1
    assert r1.reasoning_blocks[0].text == "Step 1: check config."
    assert r1.reasoning_blocks[0].signature == "sig_xyz_123"
    assert r1.tool_calls[0].arguments == {"path": "a.py"}
    assert r1.tool_calls[0].repaired_json is True
    assert r1.tool_calls[1].malformed_json is True
    assert r1.tool_calls[1].arguments == {}

    # Same-provider passback preserves reasoning_content & thought_signature; foreign provider strips them
    same_msg = format_assistant_message_with_reasoning(r1, target_provider="openai_compat")
    assert same_msg["reasoning_content"] == "Step 1: check config."
    assert same_msg["thought_signature"] == "sig_xyz_123"
    foreign_msg = format_assistant_message_with_reasoning(r1, target_provider="anthropic")
    assert "reasoning_content" not in foreign_msg

    r2 = await adapter.complete(messages=[{"role": "user", "content": "check"}, same_msg])
    assert r2.stop_reason == "refusal"
    assert r2.refusal == "Policy blocked"
    assert normalize_finish_reason("length") == "max_tokens"
    assert normalize_finish_reason("content_filter") == "content_filter"

    # ToolArgumentValidator invariants
    assert has_unterminated_json_string('{"a": "cut off') is True
    assert repair_tool_json_bounded('{"a": "cut off')[0] is None

    schema = {
        "type": "object",
        "properties": {"count": {"type": "integer", "minimum": 1}, "path": {"type": "string"}},
        "required": ["count", "path"],
        "additionalProperties": False,
    }
    assert ToolArgumentValidator.validate(schema, {"count": True, "path": "a.py"}).ok is False
    assert ToolArgumentValidator.validate(schema, {"count": 1}).ok is False
    assert ToolArgumentValidator.validate(schema, {"count": 1, "path": "a.py", "extra": 1}).ok is False
    assert ToolArgumentValidator.validate(schema, {"_raw": '{"count": "unclosed'}).ok is False
    ok_res = ToolArgumentValidator.validate(schema, {"count": 3, "path": "a.py"})
    assert ok_res.ok is True and ok_res.arguments == {"count": 3, "path": "a.py"}


def test_a06_sqlite_tombstone_record_store_persists_across_restarts(tmp_path: Path) -> None:
    db_file = tmp_path / "tombstones.db"
    assert contains_plaintext_credential("token sk-1234567890abcdef123456") is True
    assert contains_plaintext_credential("user prefers concise Chinese replies") is False

    s1 = SqliteTombstoneRecordStore(db_file)
    try:
        s1.put_record(
            StoredRecordRow(
                record_id="m1",
                tenant_id="t1",
                owner_id="u1",
                kind="semantic",
                content="prefer json",
                content_hash="h1",
                valid_at_iso="2026-12-21T00:00:00+00:00",
                invalid_at_iso=None,
                observed_at_iso="2026-12-21T00:00:00+00:00",
                human_locked=True,
                confidence=0.95,
                epoch_id=1,
                metadata={},
            )
        )
        assert s1.mark_dedup_once(namespace="post_tool", marker_id="call_1") is True
        assert s1.mark_dedup_once(namespace="post_tool", marker_id="call_1") is False
        assert s1.delete_and_tombstone(tenant_id="t1", owner_id="u1", record_id="m1") is True
    finally:
        s1.close()

    s2 = SqliteTombstoneRecordStore(db_file)
    try:
        assert s2.get_record("m1") is None
        assert s2.is_tombstoned(tenant_id="t1", owner_id="u1", content_hash="h1") is True
        assert s2.has_dedup_marker(namespace="post_tool", marker_id="call_1") is True
    finally:
        s2.close()
