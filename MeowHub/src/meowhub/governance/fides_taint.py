"""FIDES Information-Flow Taint Defense, ModelContext Handle Isolation & Tool Rug-Pull Fingerprinting.

Synthesizes:
- Microsoft Agent Framework FIDES (`security.py` 6,815L): Integrity (`TRUSTED`/`UNTRUSTED`) &
  Confidentiality (`PUBLIC`..`SECRET`) lattice, `ContentVariableStore` automatic variable
  indirection, and Sink policy enforcement breaking Simon Willison's Lethal Trifecta!
- WeKnora `ModelContext`: opaque handles (`var://...`) preventing internal ID/secret leakage.
- Vercel `tool-fingerprint.ts`: SHA-256 baseline fingerprinting catching MCP/Tool Rug-Pull mutations!
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from meowhub.crypto.jcs_receipts import sha256_jcs_hex
from meowhub.models import ConfidentialityLabel, FidesLabel, IntegrityLabel

_CONF_RANK: dict[ConfidentialityLabel, int] = {
    ConfidentialityLabel.PUBLIC: 0,
    ConfidentialityLabel.INTERNAL: 1,
    ConfidentialityLabel.CONFIDENTIAL: 2,
    ConfidentialityLabel.SECRET: 3,
}


def join_fides_labels(a: FidesLabel, b: FidesLabel) -> FidesLabel:
    """Monotonic lattice join: UNTRUSTED taints TRUSTED; higher confidentiality dominates."""
    integrity = (
        IntegrityLabel.UNTRUSTED
        if (a.integrity == IntegrityLabel.UNTRUSTED or b.integrity == IntegrityLabel.UNTRUSTED)
        else IntegrityLabel.TRUSTED
    )
    conf = (
        a.confidentiality
        if _CONF_RANK[a.confidentiality] >= _CONF_RANK[b.confidentiality]
        else b.confidentiality
    )
    return FidesLabel(integrity=integrity, confidentiality=conf, source=f"join({a.source},{b.source})")


@dataclass(frozen=True)
class SinkCheckResult:
    allowed: bool
    reason: str
    effective_label: FidesLabel


class FidesTaintController:
    """Tracks context & variable taint labels, stores untrusted payloads behind opaque handles."""

    def __init__(self) -> None:
        self.context_label = FidesLabel(
            integrity=IntegrityLabel.TRUSTED,
            confidentiality=ConfidentialityLabel.PUBLIC,
            source="session_init",
        )
        self._var_store: dict[str, tuple[str, FidesLabel]] = {}

    def ingest_tool_output(
        self,
        *,
        payload: str,
        label: FidesLabel,
        auto_hide_untrusted: bool = True,
    ) -> tuple[str, str | None]:
        """Store UNTRUSTED/CONFIDENTIAL tool outputs behind an opaque `var://` handle (FIDES indirection).

        Returns `(llm_visible_text, handle_id_or_None)`.
        """
        if auto_hide_untrusted and (
            label.integrity == IntegrityLabel.UNTRUSTED
            or _CONF_RANK[label.confidentiality] >= _CONF_RANK[ConfidentialityLabel.CONFIDENTIAL]
        ):
            handle_id = f"var://{uuid.uuid4().hex[:12]}"
            self._var_store[handle_id] = (payload, label)
            # LLM context remains UNTAINTED because raw untrusted content stays hidden in store!
            return (
                f"[FIDES_INDIRECT_HANDLE {handle_id} integrity={label.integrity.value} "
                f"confidentiality={label.confidentiality.value}; inspect via quarantined_llm only]",
                handle_id,
            )

        self.context_label = join_fides_labels(self.context_label, label)
        return payload, None

    def check_sink_invocation(
        self,
        *,
        sink_name: str,
        referenced_handles: list[str],
        max_allowed_confidentiality: ConfidentialityLabel = ConfidentialityLabel.PUBLIC,
        allow_untrusted_trigger: bool = False,
        actor_present: bool = True,
    ) -> SinkCheckResult:
        """Enforce confidentiality & integrity bounds before calling an external/public sink tool.

        Also defeats Mastra Code-Mode / DeepAgents PTC actor-drop bypass (`actor_present=True` mandatory!).
        """
        if not actor_present:
            return SinkCheckResult(
                allowed=False,
                reason=f"PTC_CODEMODE_ACTOR_MISSING_DENIED:{sink_name}",
                effective_label=self.context_label,
            )

        effective = self.context_label
        for h in referenced_handles:
            stored = self._var_store.get(h)
            if stored is None:
                return SinkCheckResult(
                    allowed=False,
                    reason=f"MODELCONTEXT_UNKNOWN_HANDLE_FAIL_CLOSED:{h}",
                    effective_label=effective,
                )
            effective = join_fides_labels(effective, stored[1])

        if _CONF_RANK[effective.confidentiality] > _CONF_RANK[max_allowed_confidentiality]:
            return SinkCheckResult(
                allowed=False,
                reason=(
                    f"FIDES_CONFIDENTIALITY_EXFIL_BLOCKED:sink={sink_name} "
                    f"data={effective.confidentiality.value}>max={max_allowed_confidentiality.value}"
                ),
                effective_label=effective,
            )

        if effective.integrity == IntegrityLabel.UNTRUSTED and not allow_untrusted_trigger:
            return SinkCheckResult(
                allowed=False,
                reason=f"FIDES_UNTRUSTED_SINK_HIJACK_BLOCKED:sink={sink_name}",
                effective_label=effective,
            )

        return SinkCheckResult(allowed=True, reason="FIDES_ALLOW", effective_label=effective)


class ToolRugPullGuard:
    """Pins SHA-256 fingerprints of tool descriptions & schemas to catch post-approval Rug Pulls."""

    def __init__(self) -> None:
        self._baselines: dict[str, str] = {}

    @staticmethod
    def fingerprint_tool(
        *,
        name: str,
        description: str,
        input_schema: dict[str, Any],
    ) -> str:
        return sha256_jcs_hex(
            {
                "name": name,
                "description_tagged": ["str", description],
                "input_schema": input_schema,
            }
        )

    def pin_catalog(self, tools: list[dict[str, Any]]) -> dict[str, str]:
        pinned: dict[str, str] = {}
        for t in tools:
            name = str(t["name"])
            fp = self.fingerprint_tool(
                name=name,
                description=str(t.get("description", "")),
                input_schema=dict(t.get("input_schema", {})),
            )
            self._baselines[name] = fp
            pinned[name] = fp
        return pinned

    def detect_drift(self, current_tools: list[dict[str, Any]]) -> list[str]:
        """Return list of tool names whose description or schema drifted after pinning (Rug Pull!)."""
        drifted: list[str] = []
        for t in current_tools:
            name = str(t["name"])
            if name not in self._baselines:
                continue
            fp = self.fingerprint_tool(
                name=name,
                description=str(t.get("description", "")),
                input_schema=dict(t.get("input_schema", {})),
            )
            if fp != self._baselines[name]:
                drifted.append(name)
        return drifted
