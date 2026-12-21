"""Wave B (B-06) Tests: Webhook HMAC ±300s Anti-Replay Window & Persistent SQLite/Redis Dedup."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from meowflow.domain.errors import PolicyDeniedError
from meowflow.domain.ports import FrozenClock
from meowflow.transports.triggers import WebhookHmacVerifier


def test_b06_webhook_timestamp_window_and_sqlite_restart_dedup(tmp_path: Path) -> None:
    """B-06: Rejects expired/future/missing timestamps and persists dedup across verifier restarts."""
    db_path = tmp_path / "webhook_dedup.db"
    base_time = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    clock = FrozenClock(base_time)
    now_ts = int(base_time.timestamp())

    verifier1 = WebhookHmacVerifier(
        secret="webhook-prod-signing-secret-0123456789",
        max_age_seconds=300,
        clock=clock,
        require_timestamp=True,
        sqlite_path=db_path,
    )
    body = b'{"event":"order.updated","id":"ord_42"}'
    sig = verifier1.sign(body, timestamp=now_ts)

    # 1. Valid fresh delivery accepted
    assert (
        verifier1.verify_and_dedup(
            raw_body=body,
            signature_hex=sig,
            turn_id="turn_1",
            call_id="call_1",
            timestamp=now_ts,
        )
        is True
    )
    # 2. Immediate replay returns False
    assert (
        verifier1.verify_and_dedup(
            raw_body=body,
            signature_hex=sig,
            turn_id="turn_1",
            call_id="call_1",
            timestamp=now_ts,
        )
        is False
    )
    verifier1.close()

    # 3. After process restart (new instance on same SQLite WAL), same (turn_id, call_id) still deduped!
    verifier2 = WebhookHmacVerifier(
        secret="webhook-prod-signing-secret-0123456789",
        max_age_seconds=300,
        clock=clock,
        require_timestamp=True,
        sqlite_path=db_path,
    )
    try:
        assert (
            verifier2.verify_and_dedup(
                raw_body=body,
                signature_hex=sig,
                turn_id="turn_1",
                call_id="call_1",
                timestamp=now_ts,
            )
            is False
        )

        # 4. Missing timestamp rejected when require_timestamp=True
        with pytest.raises(PolicyDeniedError) as exc_missing:
            verifier2.verify_and_dedup(
                raw_body=body,
                signature_hex=verifier2.sign(body),
                turn_id="turn_2",
                call_id="call_2",
                timestamp=None,
            )
        assert exc_missing.value.error_code == "WEBHOOK_TIMESTAMP_MISSING"

        # 5. Stale (>300s old) and future (>300s ahead) timestamps rejected
        old_ts = int((base_time - timedelta(seconds=301)).timestamp())
        with pytest.raises(PolicyDeniedError) as exc_old:
            verifier2.verify_and_dedup(
                raw_body=body,
                signature_hex=verifier2.sign(body, timestamp=old_ts),
                turn_id="turn_3",
                call_id="call_3",
                timestamp=old_ts,
            )
        assert exc_old.value.error_code == "WEBHOOK_TIMESTAMP_EXPIRED"

        future_ts = int((base_time + timedelta(seconds=305)).timestamp())
        with pytest.raises(PolicyDeniedError) as exc_future:
            verifier2.verify_and_dedup(
                raw_body=body,
                signature_hex=verifier2.sign(body, timestamp=future_ts),
                turn_id="turn_4",
                call_id="call_4",
                timestamp=future_ts,
            )
        assert exc_future.value.error_code == "WEBHOOK_TIMESTAMP_EXPIRED"

        # 6. Timestamp tampering with previously signed payload fails HMAC check
        with pytest.raises(PolicyDeniedError) as exc_tamper:
            verifier2.verify_and_dedup(
                raw_body=body,
                signature_hex=sig,
                turn_id="turn_5",
                call_id="call_5",
                timestamp=now_ts + 5,
            )
        assert exc_tamper.value.error_code == "WEBHOOK_HMAC_INVALID"
    finally:
        verifier2.close()


class _FakeSyncRedis:
    def __init__(self) -> None:
        self.store: dict[str, tuple[str, int]] = {}

    def set(self, key: str, value: str, *, nx: bool = False, ex: int = 60) -> bool:
        if nx and key in self.store:
            return False
        self.store[key] = (value, ex)
        return True


def test_b06_webhook_redis_nx_dedup() -> None:
    """B-06: Redis SET NX EX dedup works atomically without duplicate acceptance."""
    redis = _FakeSyncRedis()
    base_time = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    now_ts = int(base_time.timestamp())
    verifier = WebhookHmacVerifier(
        secret="webhook-redis-secret-1234567890",
        clock=FrozenClock(base_time),
        redis_client=redis,
    )
    body = b'{"ok":true}'
    sig = verifier.sign(body, timestamp=now_ts)
    assert verifier.verify_and_dedup(raw_body=body, signature_hex=sig, turn_id="t1", call_id="c1", timestamp=now_ts) is True
    assert verifier.verify_and_dedup(raw_body=body, signature_hex=sig, turn_id="t1", call_id="c1", timestamp=now_ts) is False
