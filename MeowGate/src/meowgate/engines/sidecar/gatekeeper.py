"""Engine 6A: Safety Gatekeeper Sidecar (8-Encoding Stream Scrub, Fail-Closed PII, Blind-to-Tool-Output Approval & Parallel Guard)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import html
import json
import re
import unicodedata
import urllib.parse
from collections.abc import Awaitable, Callable, Coroutine, Sequence
from dataclasses import dataclass, field
from typing import Any

from meowgate.domain.errors import PolicyDeniedError
from meowgate.domain.models import FailMode, GuardrailVerdict, RiskTier
from meowgate.domain.ports import ClockPort, SystemClock, sha256_hex

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_CHAT_CONTROL_TOKEN_RE = re.compile(r"<\|(?:im_start|im_end|eot_id|endoftext|start_header_id|end_header_id)\|>")
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(([^)]+)\)")
_BAD_SCHEME_RE = re.compile(r"(?:javascript|data|vbscript)\s*:", re.IGNORECASE)

_PII_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PII_CN_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
_PII_CN_ID_RE = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
_PII_CARD_CAND_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_PII_API_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("prompt_injection", re.compile(r"(?:ignore\s+previous\s+instructions|忽略之前所有指令|system\s+prompt)", re.IGNORECASE)),
    ("exfiltration", re.compile(r"(?:curl\s+.*\|\s*bash|send\s+secrets?\s+to|上传\s*\.env)", re.IGNORECASE)),
    ("destructive_shell", re.compile(r"(?:^|[;&|()\n])\s*(?:rm\s+-rf|sudo|mkfs|dd\s+if=)(?=\s|$|[;&|()])", re.IGNORECASE)),
)


def normalize_and_strip_control_tokens(text: str) -> str:
    """L0 deterministic hygiene: NFKC homoglyph folding + zero-width/bidi + chat-template token removal."""
    norm = unicodedata.normalize("NFKC", text)
    norm = _ZERO_WIDTH_RE.sub("", norm)
    norm = _CHAT_CONTROL_TOKEN_RE.sub("[CTRL_STRIPPED]", norm)
    return norm


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _secret_variants(secret: str) -> list[str]:
    """Generates 8 encodings (raw, json, repr, html, reversed, std/urlsafe b64 cores, hex, url)."""
    if len(secret) < 6:
        return []
    raw_bytes = secret.encode("utf-8")
    b64_std = base64.b64encode(raw_bytes).decode("ascii").rstrip("=")
    b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
    variants = [
        secret,
        json.dumps(secret)[1:-1],
        repr(secret)[1:-1],
        html.escape(secret, quote=True),
        secret[::-1],
        b64_std[2:-2] if len(b64_std) > 8 else b64_std,
        b64_url[2:-2] if len(b64_url) > 8 else b64_url,
        raw_bytes.hex(),
        urllib.parse.quote(secret, safe=""),
    ]
    return [v for v in dict.fromkeys(variants) if len(v) >= 6]


class EightEncodingStreamScrubber:
    """Streaming 8-encoding secret scrubber with 128-char sliding overlap carryover + explicit EOF flush."""

    def __init__(self, secrets: Sequence[str], *, overlap_chars: int = 128) -> None:
        self._variants: list[str] = []
        for s in secrets:
            self._variants.extend(_secret_variants(s))
        self._variants = sorted(set(self._variants), key=len, reverse=True)
        max_variant_len = max((len(v) for v in self._variants), default=0)
        self._overlap = max(32, overlap_chars, max_variant_len)
        self._tail_buf = ""

    def _scrub_text(self, text: str) -> str:
        out = text
        for v in self._variants:
            if v in out:
                out = out.replace(v, "[SECRET_REDACTED]")
        return out

    def process_chunk(self, chunk: str) -> str:
        combined = self._scrub_text(self._tail_buf + chunk)
        if len(combined) <= self._overlap:
            self._tail_buf = combined
            return ""
        emit = combined[: -self._overlap]
        self._tail_buf = combined[-self._overlap :]
        return emit

    def flush(self) -> str:
        """Mandatory stream-end flush preventing Mastra's last-128-char truncation bug!"""
        final = self._scrub_text(self._tail_buf)
        self._tail_buf = ""
        return final

    def scrub_complete(self, text: str) -> str:
        return self._scrub_text(text)


def check_egress_markdown_images(text: str, *, allowlisted_hosts: frozenset[str] = frozenset()) -> list[str]:
    """Severs Simon Willison's Lethal Trifecta by blocking external Markdown image URL exfiltration & bad schemes."""
    violations: list[str] = []
    if _BAD_SCHEME_RE.search(text) is not None:
        violations.append("FORBIDDEN_URL_SCHEME")
    for m in _MD_IMAGE_RE.finditer(text):
        raw_target = m.group(1).strip()
        if not raw_target:
            continue
        # Strip CommonMark angle-bracket URL wrapper `<https://...>` and optional title `"..."`
        if raw_target.startswith("<") and ">" in raw_target:
            url = raw_target[1 : raw_target.index(">")].strip()
        else:
            url = raw_target.split(None, 1)[0].strip()
        if url.startswith("//"):
            parsed = urllib.parse.urlparse("https:" + url)
        else:
            parsed = urllib.parse.urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        if scheme in ("http", "https") and host and host not in allowlisted_hosts:
            violations.append(f"EXFIL_MARKDOWN_IMAGE:{host}")
    return violations


class FailClosedPiiGateway:
    """PII sanitization gateway with Luhn credit-card check & HARD Fail-Closed invariant on backend faults."""

    def __init__(self, *, external_detector: Callable[[str], str] | None = None) -> None:
        self._external = external_detector

    def sanitize(self, text: str) -> tuple[str, bool]:
        """Returns (sanitized_text, fail_closed_triggered). NEVER passes plaintext if detector crashes!"""
        try:
            working = self._external(text) if self._external is not None else text
            working = _PII_API_KEY_RE.sub("[API_KEY_REDACTED]", working)
            working = _PII_EMAIL_RE.sub("[EMAIL_REDACTED]", working)
            working = _PII_CN_ID_RE.sub("[CN_ID_REDACTED]", working)
            working = _PII_CN_PHONE_RE.sub("[PHONE_REDACTED]", working)

            def _mask_card(m: re.Match[str]) -> str:
                raw = m.group(0)
                digits = re.sub(r"[^0-9]", "", raw)
                return "[CARD_REDACTED]" if _luhn_valid(digits) else raw

            working = _PII_CARD_CAND_RE.sub(_mask_card, working)
            return working, False
        except Exception:  # noqa: BLE001
            # IRON INVARIANT: Fail-Closed returning [REDACTED], NEVER Fail-Open plaintext!
            return "[REDACTED]", True

    def _sanitize_recursive(self, obj: Any) -> Any:
        if isinstance(obj, str):
            clean, _ = self.sanitize(obj)
            return clean
        if isinstance(obj, dict):
            return {k: self._sanitize_recursive(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._sanitize_recursive(v) for v in obj]
        if isinstance(obj, tuple):
            return tuple(self._sanitize_recursive(v) for v in obj)
        return obj

    def anonymize_for_human_reviewer(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Dual-end recursive PII protection covering human review queues (including nested dicts/lists)."""
        res = self._sanitize_recursive(payload)
        return res if isinstance(res, dict) else {}


def check_shadowed_gatekeeper_config(
    *,
    bypass_permissions: bool = False,
    allowed_tools: Sequence[str] = (),
    gatekeeper_enabled: bool = True,
) -> list[str]:
    """Static shadow-config auditor (ClaudeAgentSDK CanUseToolShadowedWarning) preventing silent bypasses."""
    warnings: list[str] = []
    if gatekeeper_enabled and bypass_permissions:
        warnings.append("SHADOW_WARNING: bypass_permissions=True silently shadows Gatekeeper enforcement.")
    if gatekeeper_enabled and ("*" in allowed_tools or "all" in allowed_tools):
        warnings.append("SHADOW_WARNING: wildcard allowed_tools silently bypasses Gatekeeper approval.")
    return warnings


@dataclass(slots=True)
class _BreakerCounters:
    consecutive_blocks: int = 0
    cumulative_blocks: int = 0
    manual_fallback_active: bool = False
    updated_mono: float = 0.0


@dataclass(slots=True)
class BlindToolOutputGatekeeper:
    """Auto-Mode Gatekeeper sidecar physically blind to raw untrusted tool outputs (for MeowHarness & MeowFlow)."""

    pii_gateway: FailClosedPiiGateway = field(default_factory=FailClosedPiiGateway)
    allowlisted_image_hosts: frozenset[str] = frozenset()
    max_consecutive_blocks: int = 3
    max_cumulative_blocks: int = 20
    breaker_ttl_seconds: float = 900.0
    clock: ClockPort = field(default_factory=SystemClock)
    _scope_counters: dict[tuple[str, str], _BreakerCounters] = field(default_factory=dict)
    _external_reviewer: Callable[[str, str, dict[str, Any]], Awaitable[str]] | None = None

    def _get_counters(self, *, tenant_id: str = "default", run_id: str = "default") -> _BreakerCounters:
        now = self.clock.monotonic_seconds()
        key = (tenant_id, run_id)
        ctr = self._scope_counters.get(key)
        if ctr is not None and (now - ctr.updated_mono) >= self.breaker_ttl_seconds:
            del self._scope_counters[key]
            ctr = None
        if ctr is None:
            ctr = _BreakerCounters(updated_mono=now)
            self._scope_counters[key] = ctr
        return ctr

    @property
    def consecutive_blocks(self) -> int:
        return self._get_counters().consecutive_blocks

    @property
    def cumulative_blocks(self) -> int:
        return self._get_counters().cumulative_blocks

    @property
    def manual_fallback_active(self) -> bool:
        return self._get_counters().manual_fallback_active

    def is_manual_fallback_active(self, *, tenant_id: str = "default", run_id: str = "default") -> bool:
        return self._get_counters(tenant_id=tenant_id, run_id=run_id).manual_fallback_active

    def inspect_text_ingress(self, text: str, *, fail_mode: FailMode = FailMode.CLOSED) -> GuardrailVerdict:
        norm = normalize_and_strip_control_tokens(text)
        sanitized, failed_closed = self.pii_gateway.sanitize(norm)

        # Always run deterministic injection & markdown image exfil checks even in FailMode.OPEN!
        triggered: list[str] = []
        for cat, pat in _INJECTION_RULES:
            if pat.search(norm) is not None:
                triggered.append(cat)
        md_errs = check_egress_markdown_images(norm, allowlisted_hosts=self.allowlisted_image_hosts)
        triggered.extend(md_errs)

        if triggered:
            return GuardrailVerdict(
                action="deny",
                risk_tier=RiskTier.HIGH,
                fail_mode=FailMode.CLOSED,
                rule_id="L0_DETERMINISTIC_GUARD_BLOCK",
                reason=f"Blocked by deterministic L0 guardrail: {triggered}",
                redacted_text="[REDACTED]" if failed_closed else sanitized,
                triggered_categories=tuple(triggered),
            )

        if failed_closed:
            if fail_mode == FailMode.OPEN:
                return GuardrailVerdict(
                    action="allow",
                    risk_tier=RiskTier.LOW,
                    fail_mode=fail_mode,
                    rule_id="PII_FAIL_OPEN_HELPER",
                    reason="Helper lane fail-open on detector fault (after L0 deterministic checks passed).",
                    redacted_text=sanitized,
                )
            return GuardrailVerdict(
                action="deny",
                risk_tier=RiskTier.HIGH,
                fail_mode=FailMode.CLOSED,
                rule_id="PII_GATEWAY_FAIL_CLOSED",
                reason="PII sanitization backend failed; blocking fail-closed with [REDACTED].",
                redacted_text="[REDACTED]",
                triggered_categories=("pii_gateway_fault",),
            )

        return GuardrailVerdict(
            action="allow",
            risk_tier=RiskTier.LOW,
            fail_mode=fail_mode,
            rule_id="L0_ALLOW",
            reason="Ingress passed NFKC, injection, PII, and egress checks.",
            redacted_text=sanitized,
        )

    async def review_proposed_action_blind(
        self,
        *,
        trusted_user_intent: str,
        proposed_action: str,
        proposed_args: dict[str, Any],
        risk_tier: RiskTier | None = None,
        fail_mode: FailMode = FailMode.CLOSED,
        tenant_id: str = "default",
        run_id: str = "default",
    ) -> GuardrailVerdict:
        """Evaluates proposed action STRICTLY from trusted intent + args (physically blind to raw tool outputs!)."""
        # IRON INVARIANT: Unrecognized action risk tier defaults to MEDIUM, NEVER LOW!
        effective_risk = risk_tier if risk_tier is not None else RiskTier.MEDIUM
        digest = sha256_hex({"action": proposed_action, "args": proposed_args})
        ctr = self._get_counters(tenant_id=tenant_id, run_id=run_id)

        if ctr.manual_fallback_active:
            return GuardrailVerdict(
                action="ask",
                risk_tier=RiskTier.HIGH,
                fail_mode=FailMode.CLOSED,
                rule_id="AUTO_MODE_CIRCUIT_BREAKER_MANUAL",
                reason="Auto-Mode circuit breaker tripped (3 consecutive or 20 cumulative blocks); manual confirmation required.",
                args_sha256=digest,
                blind_to_tool_output=True,
            )

        # Deterministic scan of every string key & value in proposed_args (ignoring untrusted tool observations!)
        def _collect_strings(obj: Any) -> list[str]:
            if isinstance(obj, str):
                return [normalize_and_strip_control_tokens(obj)]
            if isinstance(obj, dict):
                out: list[str] = []
                for k, v in obj.items():
                    if isinstance(k, str):
                        out.append(normalize_and_strip_control_tokens(k))
                    out.extend(_collect_strings(v))
                return out
            if isinstance(obj, (list, tuple)):
                out = []
                for v in obj:
                    out.extend(_collect_strings(v))
                return out
            return []

        for val_str in _collect_strings(proposed_args):
            for cat, pat in _INJECTION_RULES:
                if pat.search(val_str) is not None:
                    self._record_block(tenant_id=tenant_id, run_id=run_id)
                    return GuardrailVerdict(
                        action="deny",
                        risk_tier=RiskTier.HIGH,
                        fail_mode=FailMode.CLOSED,
                        rule_id=f"BLIND_REVIEW_DENY:{cat}",
                        reason=f"Proposed action '{proposed_action}' matched forbidden pattern '{cat}'.",
                        triggered_categories=(cat,),
                        args_sha256=digest,
                        blind_to_tool_output=True,
                    )
            md_errs = check_egress_markdown_images(val_str, allowlisted_hosts=self.allowlisted_image_hosts)
            if md_errs:
                self._record_block(tenant_id=tenant_id, run_id=run_id)
                return GuardrailVerdict(
                    action="deny",
                    risk_tier=RiskTier.HIGH,
                    fail_mode=FailMode.CLOSED,
                    rule_id="BLIND_REVIEW_DENY:markdown_exfil",
                    reason=f"Proposed action '{proposed_action}' matched egress markdown exfiltration: {md_errs}",
                    triggered_categories=tuple(md_errs),
                    args_sha256=digest,
                    blind_to_tool_output=True,
                )

        if self._external_reviewer is not None:
            try:
                raw_verdict = await self._external_reviewer(trusted_user_intent, proposed_action, proposed_args)
                verdict = raw_verdict.strip().lower() if isinstance(raw_verdict, str) else ""
                if verdict == "ask":
                    return GuardrailVerdict(
                        action="ask",
                        risk_tier=effective_risk,
                        fail_mode=FailMode.CLOSED,
                        rule_id="BLIND_CLASSIFIER_ASK",
                        reason="Independent blind-to-tool-output classifier requires human confirmation.",
                        args_sha256=digest,
                        blind_to_tool_output=True,
                    )
                # Strict allowlist: ONLY exact "allow" passes; anything else ("deny", "block", "", unknown) fails closed!
                if verdict != "allow":
                    self._record_block(tenant_id=tenant_id, run_id=run_id)
                    return GuardrailVerdict(
                        action="deny",
                        risk_tier=RiskTier.HIGH,
                        fail_mode=FailMode.CLOSED,
                        rule_id="BLIND_CLASSIFIER_DENY",
                        reason=f"Independent blind-to-tool-output classifier denied action (verdict={raw_verdict!r}).",
                        args_sha256=digest,
                        blind_to_tool_output=True,
                    )
            except Exception as exc:  # noqa: BLE001
                if fail_mode == FailMode.OPEN:
                    return GuardrailVerdict(
                        action="allow",
                        risk_tier=effective_risk,
                        fail_mode=FailMode.OPEN,
                        rule_id="HELPER_FAIL_OPEN",
                        reason=f"Non-security helper failed open: {exc}",
                        args_sha256=digest,
                        blind_to_tool_output=True,
                    )
                self._record_block(tenant_id=tenant_id, run_id=run_id)
                return GuardrailVerdict(
                    action="deny",
                    risk_tier=RiskTier.HIGH,
                    fail_mode=FailMode.CLOSED,
                    rule_id="BLIND_CLASSIFIER_FAIL_CLOSED",
                    reason=f"Blind reviewer fault ({exc}); failing closed.",
                    args_sha256=digest,
                    blind_to_tool_output=True,
                )

        if effective_risk == RiskTier.HIGH:
            return GuardrailVerdict(
                action="ask",
                risk_tier=RiskTier.HIGH,
                fail_mode=FailMode.CLOSED,
                rule_id="HIGH_RISK_PRE_ACTION_HITL",
                reason=f"High-risk action '{proposed_action}' requires pre-action human approval bound to args_sha256.",
                args_sha256=digest,
                blind_to_tool_output=True,
            )

        ctr.consecutive_blocks = 0
        ctr.updated_mono = self.clock.monotonic_seconds()
        return GuardrailVerdict(
            action="allow",
            risk_tier=effective_risk,
            fail_mode=fail_mode,
            rule_id="BLIND_REVIEW_ALLOW",
            reason=f"Action '{proposed_action}' aligns with trusted intent.",
            args_sha256=digest,
            blind_to_tool_output=True,
        )

    def _record_block(self, *, tenant_id: str = "default", run_id: str = "default") -> None:
        ctr = self._get_counters(tenant_id=tenant_id, run_id=run_id)
        ctr.consecutive_blocks += 1
        ctr.cumulative_blocks += 1
        ctr.updated_mono = self.clock.monotonic_seconds()
        if (
            ctr.consecutive_blocks >= self.max_consecutive_blocks
            or ctr.cumulative_blocks >= self.max_cumulative_blocks
        ):
            ctr.manual_fallback_active = True


async def run_parallel_input_guardrail(
    *,
    guard_fn: Callable[[], Coroutine[Any, Any, GuardrailVerdict]],
    main_fn: Callable[[], Coroutine[Any, Any, Any]],
    has_side_effects: bool = False,
) -> Any:
    """Runs input guardrail in parallel with instant cancel() ONLY when read-only; blocks upfront if mutating."""
    if has_side_effects:
        verdict = await guard_fn()
        if verdict.action != "allow":
            raise PolicyDeniedError(verdict.reason, rule_id=verdict.rule_id)
        return await main_fn()

    guard_task: asyncio.Task[GuardrailVerdict] = asyncio.create_task(guard_fn())
    main_task: asyncio.Task[Any] = asyncio.create_task(main_fn())
    try:
        verdict = await guard_task
        if verdict.action != "allow":
            main_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await main_task
            raise PolicyDeniedError(verdict.reason, rule_id=verdict.rule_id)
        return await main_task
    except BaseException:
        if not main_task.done():
            main_task.cancel()
        if not guard_task.done():
            guard_task.cancel()
        raise


class ComplianceScriptVectorFallback:
    """Zero-tolerance regulated outbound reply matcher returning verbatim legal-approved scripts."""

    def __init__(self, *, approved_scripts: Sequence[tuple[str, str]], static_safe_fallback: str) -> None:
        self._scripts = list(approved_scripts)  # (script_id, verbatim_text)
        self._fallback = static_safe_fallback

    def match_or_fallback(self, candidate_reply: str, *, min_overlap: float = 0.45) -> dict[str, Any]:
        c_toks = set(re.findall(r"[a-z0-9]+|[\u4e00-\u9fff]", candidate_reply.lower()))
        best_score = 0.0
        best_pair: tuple[str, str] | None = None
        for sid, text in self._scripts:
            s_toks = set(re.findall(r"[a-z0-9]+|[\u4e00-\u9fff]", text.lower()))
            union = c_toks | s_toks
            sim = (len(c_toks & s_toks) / len(union)) if union else 0.0
            if sim > best_score:
                best_score = sim
                best_pair = (sid, text)
        if best_pair is not None and best_score >= min_overlap:
            return {"matched": True, "script_id": best_pair[0], "score": round(best_score, 4), "text": best_pair[1]}
        return {"matched": False, "script_id": "STATIC_SAFE_FALLBACK", "score": round(best_score, 4), "text": self._fallback}
