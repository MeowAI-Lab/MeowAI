"""2026 Production Paradigm A: Dual-Brain Client Delegation (Ch13 §13.2).

Combines:
- Low-latency S2S voice front-brain (natural conversation, fillers, instant barge-in)
- Strong reasoning backend brain (`MeowFlow` / `MeowRAG` / `MeowWiki`)
- 3-Level Anti-Miss Delegation Fallback:
    1. `level1_native_delegation` — front-brain explicitly triggers delegation tool
    2. `level2_transcript_recovery` — MeowGate realtime transcript classifier catches missed action
    3. `level3_settled_unclassified` — 1.8s silence fallback forces convergence so requests are never dropped
- Persist-First Monotonic `revision`: ALWAYS persists incremented `revision` BEFORE querying backend;
  any backend response carrying a stale `revision` is atomically discarded!
- `EchoBrief` builder for messy spoken dictation read-back confirmation
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from meowvoice.context.dst_store import ExternalDstStore
from meowvoice.models import DelegationFallbackLevel, EchoBrief

BackendDelegateFn = Callable[[str, str, int, dict[str, Any]], Awaitable[dict[str, Any]]]


@dataclass(frozen=True)
class DelegationOutcome:
    delegated: bool
    fallback_level: DelegationFallbackLevel | None
    revision: int
    stale_discarded: bool
    backend_result: dict[str, Any] | None
    echo_brief: EchoBrief | None = None


class DualBrainDelegator:
    """Coordinates fast voice front-brain with strong reasoning backend under monotonic revision."""

    ACTION_TRIGGERS = (
        "err-bus",
        "402",
        "故障",
        "报修",
        "审批",
        "退款",
        "赔偿",
        "维保",
        "合同",
        "工单",
        "异常",
        "重启",
    )

    def __init__(
        self,
        dst_store: ExternalDstStore,
        *,
        unclassified_silence_settle_ms: int = 1800,
    ) -> None:
        self.dst_store = dst_store
        self.unclassified_silence_settle_ms = unclassified_silence_settle_ms

    def determine_fallback_level(
        self,
        *,
        front_brain_delegated: bool,
        transcript: str,
        silence_elapsed_ms: float,
    ) -> DelegationFallbackLevel | None:
        """Apply 3-Level Anti-Miss Delegation Fallback (Ch13 §13.2)."""
        if front_brain_delegated:
            return DelegationFallbackLevel.NATIVE_DELEGATION
        lower = transcript.lower()
        if any(kw in lower for kw in self.ACTION_TRIGGERS):
            return DelegationFallbackLevel.TRANSCRIPT_RECOVERY
        if silence_elapsed_ms >= self.unclassified_silence_settle_ms and transcript.strip():
            return DelegationFallbackLevel.SETTLED_UNCLASSIFIED
        return None

    async def delegate_with_revision_guard(
        self,
        *,
        session_id: str,
        transcript: str,
        front_brain_delegated: bool,
        silence_elapsed_ms: float,
        backend_fn: BackendDelegateFn,
        extra_context: dict[str, Any] | None = None,
        require_echo_brief: bool = False,
    ) -> DelegationOutcome:
        """Persist monotonic revision FIRST, invoke slow backend, discard if superseded by barge-in."""
        level = self.determine_fallback_level(
            front_brain_delegated=front_brain_delegated,
            transcript=transcript,
            silence_elapsed_ms=silence_elapsed_ms,
        )
        if level is None:
            cur_rev = await self.dst_store.current_revision(session_id)
            return DelegationOutcome(
                delegated=False,
                fallback_level=None,
                revision=cur_rev,
                stale_discarded=False,
                backend_result=None,
            )

        # HARD INVARIANT: persist monotonic revision BEFORE calling slow backend!
        persisted_rev = await self.dst_store.persist_revision_bump(session_id)

        echo = self.build_echo_brief(transcript) if require_echo_brief else None
        result = await backend_fn(
            session_id,
            transcript,
            persisted_rev,
            {
                "fallback_level": level.value,
                **(extra_context or {}),
            },
        )

        # Verify no newer barge-in superseded our revision while backend was running
        latest_rev = await self.dst_store.current_revision(session_id)
        if latest_rev > persisted_rev:
            return DelegationOutcome(
                delegated=True,
                fallback_level=level,
                revision=persisted_rev,
                stale_discarded=True,
                backend_result=None,
                echo_brief=echo,
            )

        return DelegationOutcome(
            delegated=True,
            fallback_level=level,
            revision=persisted_rev,
            stale_discarded=False,
            backend_result=result,
            echo_brief=echo,
        )

    @staticmethod
    def build_echo_brief(messy_dictation: str) -> EchoBrief:
        """Extract clean structured read-back fields from spoken dictation (Ch13 §13.2 Echo Brief)."""
        sku_match = re.search(r"([A-Z]{2,5}-[A-Z0-9-]+|ERR-[A-Z0-9-]+)", messy_dictation, re.IGNORECASE)
        qty_match = re.search(r"(\d+|一|两|二|三|四|五)\s*(台|套|个|件)", messy_dictation)
        site_match = re.search(
            r"(?:发往|送到|寄到|到|至)([\u4e00-\u9fa5A-Za-z0-9_-]{2,20})",
            messy_dictation,
        )

        cn_map = {"一": 1, "两": 2, "二": 2, "三": 3, "四": 4, "五": 5}
        qty_val: int | str = 1
        if qty_match:
            raw_qty = qty_match.group(1)
            qty_val = int(raw_qty) if raw_qty.isdigit() else cn_map.get(raw_qty, raw_qty)

        extracted: dict[str, Any] = {
            "item_or_code": sku_match.group(1).upper() if sku_match else "UNSPECIFIED",
            "quantity": qty_val,
            "destination": site_match.group(1) if site_match else "UNSPECIFIED",
            "priority": "urgent" if ("加急" in messy_dictation or "紧急" in messy_dictation) else "standard",
        }
        return EchoBrief(
            brief_id=f"eb_{uuid.uuid4().hex[:8]}",
            verbatim_quotes=[messy_dictation.strip()[:180]],
            extracted_fields=extracted,
            proposed_action=(
                f"确认信息：对象={extracted['item_or_code']}，数量={extracted['quantity']}，"
                f"目标={extracted['destination']}（优先级={extracted['priority']}）"
            ),
            confirmed=False,
        )
