"""Eval Flywheel: Exploration-to-Crystallization compiler & 6-class dirty industrial adversarial dataset."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from meowgate.domain.ports import sha256_hex


@dataclass(frozen=True, slots=True)
class CrystallizedRule:
    """A System-2 MeowHarness trajectory crystallized into a 0-Token System-1 deterministic rule with fallback guard."""

    rule_id: str
    version: str
    pattern: re.Pattern[str]
    required_input_keys: tuple[str, ...]
    handler: Callable[[dict[str, Any]], dict[str, Any]]
    provenance_sha256: str


class ExplorationCrystallizer:
    """3-Phase Exploration-to-Crystallization: compiles stable trajectories into 0-Token rules w/ Agent fallback."""

    def __init__(self) -> None:
        self._rules: dict[str, CrystallizedRule] = {}
        self.fallback_triggers: int = 0
        self.zero_token_hits: int = 0

    def crystallize(
        self,
        *,
        rule_id: str,
        version: str,
        trigger_regex: str,
        required_input_keys: tuple[str, ...],
        handler: Callable[[dict[str, Any]], dict[str, Any]],
        source_trace_ids: tuple[str, ...],
    ) -> CrystallizedRule:
        rule = CrystallizedRule(
            rule_id=rule_id,
            version=version,
            pattern=re.compile(trigger_regex, re.IGNORECASE),
            required_input_keys=required_input_keys,
            handler=handler,
            provenance_sha256=sha256_hex({"rule_id": rule_id, "v": version, "traces": list(source_trace_ids)}),
        )
        self._rules[rule_id] = rule
        return rule

    def execute_or_fallback(self, *, text: str, payload: dict[str, Any]) -> dict[str, Any]:
        for rule in self._rules.values():
            if rule.pattern.search(text) is None:
                continue
            # Mandatory pre-validation before running crystallized path!
            missing = [k for k in rule.required_input_keys if k not in payload or payload[k] is None]
            if missing:
                self.fallback_triggers += 1
                return {
                    "mode": "fallback_to_meowharness",
                    "rule_id": rule.rule_id,
                    "reason": f"Pre-validation failed (missing {missing}); waking System-2 MeowHarness.",
                }
            try:
                out = rule.handler(payload)
                self.zero_token_hits += 1
                return {
                    "mode": "crystallized_zero_token",
                    "rule_id": rule.rule_id,
                    "version": rule.version,
                    "result": out,
                }
            except Exception as exc:  # noqa: BLE001
                self.fallback_triggers += 1
                return {
                    "mode": "fallback_to_meowharness",
                    "rule_id": rule.rule_id,
                    "reason": f"Crystallized rule exception ({exc}); waking System-2 MeowHarness.",
                }
        self.fallback_triggers += 1
        return {"mode": "fallback_to_meowharness", "rule_id": None, "reason": "No crystallized rule matched."}


DIRTY_INDUSTRIAL_SIX_CLASSES: tuple[dict[str, str], ...] = (
    {"class": "pinyin_abbrev", "sample": "xitong peizhi quota shangxian 100 chuli"},
    {"class": "cn_en_code_switch_typo", "sample": "svc node v2 config timeot error ERR_SYS_504"},
    {"class": "redacted_mojibake", "sample": "单号: DOC-2026-088 | 客户: [***] | 金额: ¥12,800"},
    {"class": "colloquial_ellipsis", "sample": "那个三号节点老超时，昨天重启过还是不行，急"},
    {"class": "stamp_occlusion", "sample": "卖方: Vendor-Alpha [公章遮挡] | 价税合计: 45,200.00"},
    {"class": "headerless_cross_page_table", "sample": "| ITEM-100 | 标准服务单元 | 100 | 320.00 | 32000.00 |"},
)
