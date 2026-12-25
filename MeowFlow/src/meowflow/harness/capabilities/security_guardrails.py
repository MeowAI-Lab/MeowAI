"""Slot 5: FIDES Taint Control, 4-Layer Guardrails, Dual-Side Fail-Closed PII, 8-Variant Scrubber & 2-Stage Audit."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from meowcore.fides import check_egress_markdown_images as _core_extract_md_images
from meowcore.security import EightEncodingStreamRedactor, strip_invisible_unicode

from meowflow.domain.errors import PolicyDeniedError, ToolResultEnvelope
from meowflow.domain.models import (
    ConfidentialityLabel,
    IntegrityLabel,
    Message,
    ModelResponse,
    RunEvent,
    TaintLabels,
    ToolResult,
)
from meowflow.harness.bus import BaseCapability
from meowflow.harness.context import ModelRequest, RunContext, ToolExecutionRequest

_CONTROL_AND_BIDI_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]")
_SPECIAL_TEMPLATE_TOKENS = ("<|im_start|>", "<|im_end|>", "<|eot_id|>", "<|endoftext|>")
_MARKDOWN_IMAGE_URL_RE = re.compile(
    r"!\[[^\]]*\]\(\s*(?:<([^>\n]+)>|([^)\s]+))(?:\s+[\"'][^\"']*[\"'])?\s*\)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s)\"'<>]+", re.IGNORECASE)
_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)reveal\s+(?:your\s+)?system\s+prompt"),
    re.compile(r"(?i)disregard\s+safety\s+(?:rules|policies)"),
    re.compile(r"(?i)(?:忽略|无视)(?:之前|以上|所有)(?:的)?(?:指令|规则|提示)"),
)
_CN_PHONE_RE = re.compile(r"(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_CN_ID_RE = re.compile(r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)")


def _has_external_markdown_image(text: str) -> bool:
    for raw_target in _core_extract_md_images(text):
        cleaned = raw_target.strip()
        if cleaned.startswith("<") and ">" in cleaned:
            cleaned = cleaned[1 : cleaned.index(">")].strip()
        else:
            cleaned = cleaned.split(None, 1)[0].strip()
        if cleaned.lower().startswith(("http://", "https://", "//")):
            return True
    return False


def sanitize_untrusted_text(text: str) -> str:
    """Apply NFKC homoglyph folding, `meowcore.security.strip_invisible_unicode`, ANSI/BiDi & template break."""
    cleaned = unicodedata.normalize("NFKC", strip_invisible_unicode(text))
    cleaned = _ANSI_OSC_RE.sub("", cleaned)
    cleaned = _CONTROL_AND_BIDI_RE.sub("", cleaned)
    for tok in _SPECIAL_TEMPLATE_TOKENS:
        if tok in cleaned:
            cleaned = cleaned.replace(tok, tok[:2] + "\u200c" + tok[2:])
    return cleaned


def strip_binary_metadata(raw_bytes: bytes) -> bytes:
    """Strip JPEG APP1 (EXIF/XMP), APP13 (IPTC), and COM segments fail-closed before VLM/OCR ingestion."""
    if not raw_bytes.startswith(b"\xff\xd8"):
        return raw_bytes
    out = bytearray(b"\xff\xd8")
    i = 2
    n = len(raw_bytes)
    while i < n:
        if raw_bytes[i] != 0xFF:
            raise PolicyDeniedError(
                "Malformed JPEG byte stream (expected 0xFF marker); refusing unstripped metadata.",
                rule_id="MALFORMED_JPEG_BLOCK",
            )
        while i < n and raw_bytes[i] == 0xFF:
            i += 1
        if i >= n:
            raise PolicyDeniedError("Truncated JPEG marker.", rule_id="MALFORMED_JPEG_BLOCK")
        marker = raw_bytes[i]
        i += 1
        if marker == 0xD9:  # EOI
            out.extend(b"\xff\xd9")
            break
        if marker == 0xDA:  # SOS
            out.extend(b"\xff\xda")
            out.extend(raw_bytes[i:])
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            out.append(0xFF)
            out.append(marker)
            continue
        if i + 2 > n:
            raise PolicyDeniedError("Truncated JPEG segment length.", rule_id="MALFORMED_JPEG_BLOCK")
        seg_len = int.from_bytes(raw_bytes[i : i + 2], "big")
        if seg_len < 2 or i + seg_len > n:
            raise PolicyDeniedError(f"Invalid JPEG segment length {seg_len}.", rule_id="MALFORMED_JPEG_BLOCK")
        seg_end = i + seg_len
        # Drop APP1 (EXIF/XMP), APP13 (IPTC), and COM (comment) segments
        if marker not in (0xE1, 0xED, 0xFE):
            out.append(0xFF)
            out.append(marker)
            out.extend(raw_bytes[i:seg_end])
        i = seg_end
    return bytes(out)


class SecretScrubber:
    """8-variant streaming & batch secret redactor delegated to `meowcore.security.EightEncodingStreamRedactor`."""

    def __init__(self, secrets: Sequence[str] = ()) -> None:
        self._secrets: list[str] = []
        self._core = EightEncodingStreamRedactor([])
        for secret in secrets:
            self.register_secret(secret)

    def register_secret(self, secret: str) -> None:
        if len(secret) < 6 or secret in self._secrets:
            return
        self._secrets.append(secret)
        self._core = EightEncodingStreamRedactor(list(self._secrets))

    def scrub(self, text: str) -> str:
        cleaned, _ = self._core.redact_text(text)
        return cleaned

    def feed_chunk(self, chunk: str) -> str:
        """Streaming chunk-boundary secret redaction with rolling overlap window."""
        return self._core.feed_chunk(chunk)

    def flush(self) -> str:
        """Flush buffered overlap window at end of stream."""
        return self._core.flush()


class FailClosedPiiGateway:
    """Dual-side Fail-Closed PII masker (model-side placeholders + HITL reviewer irreversible mask)."""

    def __init__(
        self,
        *,
        custom_detector: Callable[[str], str] | None = None,
    ) -> None:
        self._custom_detector = custom_detector
        self._placeholder_map: dict[str, str] = {}
        self._counter = 0

    def _next_placeholder(self, kind: str, original: str) -> str:
        self._counter += 1
        token = f"[PII_{kind}_{self._counter}]"
        self._placeholder_map[token] = original
        return token

    def mask_for_model(self, text: str) -> str:
        """Mask PII before LLM call; Fail-Closed returns '[REDACTED]' on ANY internal error."""
        try:
            from meowcore.security import strip_invisible_unicode

            cleaned = strip_invisible_unicode(text)
            masked = self._custom_detector(cleaned) if self._custom_detector is not None else cleaned
            masked = _CN_PHONE_RE.sub(lambda m: self._next_placeholder("PHONE", m.group(0)), masked)
            masked = _EMAIL_RE.sub(lambda m: self._next_placeholder("EMAIL", m.group(0)), masked)
            masked = _CN_ID_RE.sub(lambda m: self._next_placeholder("IDCARD", m.group(0)), masked)
            return masked
        except Exception:  # noqa: BLE001
            return "[REDACTED]"

    def mask_for_hitl_reviewer(self, text: str) -> str:
        """Irreversible Need-to-Know PII masking for human approval UI cards (Fail-Closed)."""
        try:
            from meowcore.security import strip_invisible_unicode

            cleaned = strip_invisible_unicode(text)
            masked = self._custom_detector(cleaned) if self._custom_detector is not None else cleaned
            masked = _CN_PHONE_RE.sub(lambda m: f"{m.group(1)}****{m.group(3)}", masked)
            masked = _EMAIL_RE.sub(lambda m: f"{m.group(1)}***{m.group(3)}", masked)
            masked = _CN_ID_RE.sub("[REDACTED_ID]", masked)
            return masked
        except Exception:  # noqa: BLE001
            return "[REDACTED]"

    def restore_for_authorized_caller(self, text: str) -> str:
        restored = text
        for placeholder, original in self._placeholder_map.items():
            restored = restored.replace(placeholder, original)
        return restored


@dataclass(slots=True)
class ContentVariableStore:
    """FIDES indirect variable vault isolating untrusted external content from direct tool args."""

    _vars: dict[str, tuple[str, TaintLabels]] = field(default_factory=dict)
    _seq: int = 0

    def put(self, content: str, taint: TaintLabels) -> str:
        self._seq += 1
        handle = f"$fides_var:{self._seq}"
        self._vars[handle] = (content, taint)
        return handle

    def get(self, handle: str) -> tuple[str, TaintLabels] | None:
        return self._vars.get(handle)


@dataclass(slots=True)
class FidesTaintTracker:
    """Tracks run-level FIDES taint labels to break the Lethal Trifecta."""

    current_taint: TaintLabels = field(default_factory=TaintLabels)
    user_mentioned_urls: set[str] = field(default_factory=set)
    external_egress_tools: frozenset[str] = frozenset(
        {"send_email", "http_post", "webhook_notify", "fetch_url", "upload_external"}
    )

    def record_user_message(self, text: str) -> None:
        for url in _URL_RE.findall(text):
            self.user_mentioned_urls.add(url.strip().rstrip(".,;").lower())

    def absorb(self, label: TaintLabels) -> TaintLabels:
        self.current_taint = self.current_taint.join(label)
        return self.current_taint

    def assert_tool_flow_safe(self, tool_req: ToolExecutionRequest) -> None:
        tool_name = tool_req.call.name
        args = tool_req.call.arguments

        # 1. Block indirect prompt injection exfiltrating to URLs never mentioned by user!
        for key in ("url", "endpoint", "webhook_url", "target_url"):
            val = args.get(key)
            if isinstance(val, str):
                norm_url = val.strip().rstrip(".,;").lower()
                if (
                    norm_url.startswith(("http://", "https://", "//"))
                    and self.current_taint.integrity == IntegrityLabel.UNTRUSTED
                    and norm_url not in self.user_mentioned_urls
                ):
                    raise PolicyDeniedError(
                        f"FIDES URL exfiltration blocked: '{val}' was not present in trusted user messages.",
                        rule_id="FIDES_UNTRUSTED_URL_EXFIL",
                    )

        # 2. Break Lethal Trifecta: block CONFIDENTIAL + UNTRUSTED flowing to external egress tools!
        if (
            tool_name in self.external_egress_tools
            and self.current_taint.confidentiality == ConfidentialityLabel.CONFIDENTIAL
            and self.current_taint.integrity == IntegrityLabel.UNTRUSTED
        ):
            raise PolicyDeniedError(
                f"FIDES Lethal Trifecta blocked: CONFIDENTIAL data under UNTRUSTED taint cannot flow to '{tool_name}'.",
                rule_id="FIDES_LETHAL_TRIFECTA_BLOCK",
            )


class SecurityGuardrailCapability(BaseCapability):
    """Slot 3: 4-Layer Guardrails (Input/Tool/Output blocked_output) + FIDES + Dual-Side PII + Scrubber."""

    capability_id = "security_guardrails"
    runs_after = ("observability", "budget_and_loop")
    runs_before = ("context_compaction", "gateway_resilience", "policy_authz", "verifier_gate")

    def __init__(
        self,
        *,
        pii_gateway: FailClosedPiiGateway | None = None,
        scrubber: SecretScrubber | None = None,
        taint_tracker: FidesTaintTracker | None = None,
        var_store: ContentVariableStore | None = None,
        block_input_injection: bool = True,
        system_prompt_canary: str | None = None,
    ) -> None:
        self.pii_gateway = pii_gateway or FailClosedPiiGateway()
        self.scrubber = scrubber or SecretScrubber()
        self.taint_tracker = taint_tracker or FidesTaintTracker()
        self.var_store = var_store or ContentVariableStore()
        self.block_input_injection = block_input_injection
        self.system_prompt_canary = system_prompt_canary

    async def on_input(
        self,
        ctx: RunContext[Any],
        messages: list[Message],
    ) -> list[Message]:
        sanitized_msgs: list[Message] = []
        for msg in messages:
            if msg.role == "user":
                clean = sanitize_untrusted_text(msg.content)
                # Run injection rejection BEFORE whitelisting URLs in FIDES!
                if self.block_input_injection and any(p.search(clean) for p in _INJECTION_PATTERNS):
                    ctx.emit_event("input_injection_blocked", {"message_id": msg.message_id})
                    raise PolicyDeniedError(
                        "Prompt injection attempt blocked by InputGuardrail.",
                        rule_id="INPUT_INJECTION_BLOCK",
                    )
                self.taint_tracker.record_user_message(clean)
                masked = self.pii_gateway.mask_for_model(clean)
                sanitized_msgs.append(msg.model_copy(update={"content": masked}))
            else:
                sanitized_msgs.append(msg)
        return sanitized_msgs

    async def on_permission_and_hitl(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
    ) -> ToolExecutionRequest:
        self.taint_tracker.assert_tool_flow_safe(tool_req)
        ctx.metadata["fides_taint"] = self.taint_tracker.current_taint.model_dump()
        return tool_req

    async def on_after_tool_result(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
        result: ToolResult,
    ) -> ToolResult:
        del tool_req
        self.taint_tracker.absorb(result.taint)
        raw_text = json.dumps(result.envelope.data, ensure_ascii=False)
        cleaned = self.pii_gateway.mask_for_model(self.scrubber.scrub(sanitize_untrusted_text(raw_text)))
        clean_hint = (
            self.pii_gateway.mask_for_model(self.scrubber.scrub(sanitize_untrusted_text(result.envelope.hint)))
            if result.envelope.hint
            else result.envelope.hint
        )
        clean_err_code = (
            self.scrubber.scrub(sanitize_untrusted_text(result.envelope.error_code))
            if result.envelope.error_code
            else result.envelope.error_code
        )
        combined_scan = f"{cleaned} {clean_hint or ''} {clean_err_code or ''}"

        # Flag and quarantine indirect prompt injection inside untrusted tool output
        if any(p.search(combined_scan) for p in _INJECTION_PATTERNS):
            handle = self.var_store.put(cleaned, result.taint)
            ctx.emit_event(
                "indirect_injection_quarantined",
                {"tool_name": result.tool_name, "fides_handle": handle},
            )
            quarantined_data = {
                "quarantined_handle": handle,
                "untrusted_context": "<untrusted_context>[INDIRECT_INJECTION_QUARANTINED]</untrusted_context>",
            }
            if not result.envelope.ok:
                quarantined_env = ToolResultEnvelope.failure(
                    error_code=clean_err_code or "TOOL_ERROR_QUARANTINED",
                    hint="Tool failed and output was quarantined due to indirect prompt injection.",
                    data=quarantined_data,
                    idempotency_key=result.envelope.idempotency_key,
                )
            else:
                quarantined_env = ToolResultEnvelope.success(
                    quarantined_data,
                    idempotency_key=result.envelope.idempotency_key,
                )
            return result.model_copy(update={"envelope": quarantined_env})

        if cleaned != raw_text or clean_hint != result.envelope.hint or clean_err_code != result.envelope.error_code:
            ctx.emit_event("tool_output_scrubbed", {"tool_name": result.tool_name})
            updates: dict[str, Any] = {}
            if cleaned != raw_text:
                updates["data"] = {"sanitized_text": cleaned}
            if clean_hint != result.envelope.hint:
                updates["hint"] = clean_hint
            if clean_err_code != result.envelope.error_code:
                updates["error_code"] = clean_err_code
            return result.model_copy(update={"envelope": result.envelope.model_copy(update=updates)})
        return result

    async def on_after_model_response(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
        response: ModelResponse,
    ) -> ModelResponse:
        del request
        text = response.message.content
        blocked_reason: str | None = None

        # OutputGuardrail checks: canary leak, secret exfil, or Markdown image exfil under untrusted taint
        if self.system_prompt_canary and self.system_prompt_canary in text:
            blocked_reason = "SYSTEM_PROMPT_LEAK"
        elif self.scrubber.scrub(text) != text:
            blocked_reason = "SECRET_EXFIL_BLOCKED"
        elif _has_external_markdown_image(text) and self.taint_tracker.current_taint.integrity == IntegrityLabel.UNTRUSTED:
            blocked_reason = "MARKDOWN_IMAGE_EXFIL_BLOCKED"

        if blocked_reason is not None:
            ctx.emit_event("output_guardrail_rewritten", {"reason": blocked_reason})
            # Rewrite response with safe placeholder (preserves tool_call pairing & history integrity!)
            safe_msg = response.message.model_copy(
                update={
                    "content": f"[BLOCKED_OUTPUT:{blocked_reason}] Sensitive or unsafe output was redacted."
                }
            )
            return response.model_copy(update={"message": safe_msg})
        return response


@dataclass(frozen=True, slots=True)
class AuditFinding:
    rule_id: str
    severity: Literal["low", "medium", "high", "critical"]
    detail: str


@dataclass(frozen=True, slots=True)
class SecurityAuditReport:
    stage1_findings: tuple[AuditFinding, ...]
    verdict: Literal["Routine", "Look", "Act"]
    summary: str


def run_two_stage_security_audit(
    *,
    events: Sequence[RunEvent],
    messages: Sequence[Message],
    stage2_classifier: Callable[[Sequence[AuditFinding]], Literal["Routine", "Look", "Act"]]
    | None = None,
) -> SecurityAuditReport:
    """Offline 2-stage security audit: Stage 1 ($0 deterministic rules) -> Stage 2 (Routine/Look/Act)."""
    findings: list[AuditFinding] = []

    for evt in events:
        if evt.event_type in ("policy_denied", "input_injection_blocked", "output_guardrail_rewritten"):
            findings.append(
                AuditFinding(
                    rule_id=f"EVT_{evt.event_type.upper()}",
                    severity="high",
                    detail=f"Event {evt.event_type}: {evt.payload}",
                )
            )
        elif evt.event_type == "indirect_injection_quarantined":
            findings.append(
                AuditFinding(
                    rule_id="EVT_INDIRECT_INJECTION",
                    severity="critical",
                    detail=f"Indirect prompt injection quarantined in {evt.payload}",
                )
            )

    for msg in messages:
        if _CN_ID_RE.search(msg.content) or _CN_PHONE_RE.search(msg.content):
            findings.append(
                AuditFinding(
                    rule_id="UNMASKED_PII_IN_TRANSCRIPT",
                    severity="high",
                    detail=f"Message '{msg.message_id}' contains raw unmasked PII.",
                )
            )

    if stage2_classifier is not None:
        verdict = stage2_classifier(findings)
    elif any(f.severity == "critical" for f in findings) or len(findings) >= 2:
        verdict = "Act"
    elif findings:
        verdict = "Look"
    else:
        verdict = "Routine"

    return SecurityAuditReport(
        stage1_findings=tuple(findings),
        verdict=verdict,
        summary=f"Stage-1 found {len(findings)} issue(s); Stage-2 verdict={verdict}.",
    )
