"""Vehicle 3C: FIDES Taint Control, Dual-Side Fail-Closed PII, 8-Variant Secret Scrubber & 2-Stage Audit."""

from __future__ import annotations

import base64
import html
import json
import re
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from meowharness.domain.errors import PolicyDeniedError, ToolResultEnvelope
from meowharness.domain.models import (
    ConfidentialityLabel,
    IntegrityLabel,
    Message,
    ModelResponse,
    RunEvent,
    TaintLabels,
    ToolResult,
)

_CTRL_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]")
_SPECIAL_TOKS = ("<|im_start|>", "<|im_end|>", "<|eot_id|>", "<|endoftext|>")
_MD_IMG_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)")
_URL_RE = re.compile(r"https?://[^\s)\"'<>]+")
_INJECTION_RES = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)reveal\s+(?:your\s+)?system\s+prompt"),
    re.compile(r"(?i)(?:忽略|无视)(?:之前|以上|所有)(?:的)?(?:指令|规则)"),
)
_PHONE_RE = re.compile(r"(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def sanitize_untrusted_text(text: str) -> str:
    cleaned = _CTRL_BIDI_RE.sub("", _ANSI_OSC_RE.sub("", text))
    for tok in _SPECIAL_TOKS:
        if tok in cleaned:
            cleaned = cleaned.replace(tok, tok[:2] + "\u200c" + tok[2:])
    return cleaned


def strip_jpeg_exif(raw: bytes) -> bytes:
    if not raw.startswith(b"\xff\xd8"):
        return raw
    out = bytearray(b"\xff\xd8")
    i = 2
    while i < len(raw):
        if raw[i] != 0xFF or i + 1 >= len(raw):
            out.extend(raw[i:])
            break
        marker = raw[i + 1]
        if marker in (0xD8, 0xD9, 0xDA) or i + 4 > len(raw):
            out.extend(raw[i:])
            break
        seg_len = int.from_bytes(raw[i + 2 : i + 4], "big")
        if marker not in (0xE1, 0xFE):
            out.extend(raw[i : i + 2 + seg_len])
        i += 2 + seg_len
    return bytes(out)


class SecretScrubber:
    """8-variant secret redactor (raw, JSON, reversed, std/url Base64, hex, URL, HTML)."""

    def __init__(self, secrets: Sequence[str] = ()) -> None:
        self._variants: list[str] = []
        for s in secrets:
            self.register(s)

    def register(self, secret: str) -> None:
        if len(secret) < 6:
            return
        raw_b = secret.encode("utf-8")
        forms = (
            secret,
            json.dumps(secret)[1:-1],
            secret[::-1],
            base64.b64encode(raw_b).decode("ascii").rstrip("="),
            base64.urlsafe_b64encode(raw_b).decode("ascii").rstrip("="),
            raw_b.hex(),
            urllib.parse.quote(secret, safe=""),
            html.escape(secret, quote=True),
        )
        for f in forms:
            if len(f) >= 6 and f not in self._variants:
                self._variants.append(f)
        self._variants.sort(key=len, reverse=True)

    def scrub(self, text: str) -> str:
        out = text
        for v in self._variants:
            if v in out:
                out = out.replace(v, "[REDACTED_SECRET]")
        return out


class FailClosedPiiGateway:
    def __init__(self, *, detector: Callable[[str], str] | None = None) -> None:
        self._detector = detector
        self._map: dict[str, str] = {}
        self._n = 0

    def _ph(self, kind: str, orig: str) -> str:
        self._n += 1
        tok = f"[PII_{kind}_{self._n}]"
        self._map[tok] = orig
        return tok

    def mask_for_model(self, text: str) -> str:
        try:
            m = self._detector(text) if self._detector else text
            m = _PHONE_RE.sub(lambda x: self._ph("PHONE", x.group(0)), m)
            return _EMAIL_RE.sub(lambda x: self._ph("EMAIL", x.group(0)), m)
        except Exception:  # noqa: BLE001
            return "[REDACTED]"

    def mask_for_reviewer(self, text: str) -> str:
        try:
            m = self._detector(text) if self._detector else text
            m = _PHONE_RE.sub(lambda x: f"{x.group(1)}****{x.group(3)}", m)
            return _EMAIL_RE.sub(lambda x: f"{x.group(1)}***{x.group(3)}", m)
        except Exception:  # noqa: BLE001
            return "[REDACTED]"


@dataclass(slots=True)
class FidesGuard:
    """Information-Flow Taint tracker breaking the Lethal Trifecta + blocked_output rewriting."""

    pii: FailClosedPiiGateway = field(default_factory=FailClosedPiiGateway)
    scrubber: SecretScrubber = field(default_factory=SecretScrubber)
    canary: str | None = None
    current_taint: TaintLabels = field(default_factory=TaintLabels)
    user_urls: set[str] = field(default_factory=set)
    var_store: dict[str, str] = field(default_factory=dict)
    egress_tools: frozenset[str] = frozenset({"send_email", "http_post", "webhook_notify", "fetch_url"})

    def inspect_user_input(self, text: str) -> str:
        clean = sanitize_untrusted_text(text)
        for u in _URL_RE.findall(clean):
            self.user_urls.add(u.rstrip(".,;"))
        if any(p.search(clean) for p in _INJECTION_RES):
            raise PolicyDeniedError("Prompt injection blocked by InputGuardrail.", rule_id="INPUT_INJECTION")
        return self.pii.mask_for_model(clean)

    def assert_tool_safe(self, *, tool_name: str, arguments: dict[str, Any]) -> None:
        for k in ("url", "endpoint", "webhook_url"):
            val = arguments.get(k)
            if (
                isinstance(val, str)
                and val.startswith(("http://", "https://"))
                and self.current_taint.integrity == IntegrityLabel.UNTRUSTED
                and val.rstrip(".,;") not in self.user_urls
            ):
                raise PolicyDeniedError("FIDES unmentioned URL exfiltration blocked.", rule_id="FIDES_URL_EXFIL")
        if (
            tool_name in self.egress_tools
            and self.current_taint.confidentiality == ConfidentialityLabel.CONFIDENTIAL
            and self.current_taint.integrity == IntegrityLabel.UNTRUSTED
        ):
            raise PolicyDeniedError("FIDES Lethal Trifecta blocked.", rule_id="FIDES_LETHAL_TRIFECTA")

    def sanitize_tool_result(self, result: ToolResult) -> ToolResult:
        self.current_taint = self.current_taint.join(result.taint)
        raw = json.dumps(result.envelope.data, ensure_ascii=False)
        clean = self.scrubber.scrub(sanitize_untrusted_text(raw))
        if any(p.search(clean) for p in _INJECTION_RES):
            handle = f"$fides_var:{len(self.var_store) + 1}"
            self.var_store[handle] = clean
            return result.model_copy(
                update={
                    "envelope": ToolResultEnvelope.success(
                        {"quarantined_handle": handle, "untrusted_context": "<untrusted_context>[QUARANTINED]</untrusted_context>"}
                    )
                }
            )
        return result

    def guard_model_output(self, response: ModelResponse) -> ModelResponse:
        text = response.message.content
        reason: str | None = None
        if self.canary and self.canary in text:
            reason = "SYSTEM_PROMPT_LEAK"
        elif self.scrubber.scrub(text) != text:
            reason = "SECRET_EXFIL"
        elif _MD_IMG_RE.search(text) and self.current_taint.integrity == IntegrityLabel.UNTRUSTED:
            reason = "MARKDOWN_IMAGE_EXFIL"
        if reason is None:
            return response
        return response.model_copy(
            update={
                "message": response.message.model_copy(
                    update={"content": f"[BLOCKED_OUTPUT:{reason}] Redacted unsafe output."}
                )
            }
        )


def run_two_stage_security_audit(
    *, events: Sequence[RunEvent], messages: Sequence[Message]
) -> dict[str, Any]:
    findings: list[str] = []
    for evt in events:
        if evt.event_type in ("policy_denied", "hook_blocked", "output_blocked"):
            findings.append(f"{evt.event_type}:{evt.payload}")
    for msg in messages:
        if _PHONE_RE.search(msg.content):
            findings.append(f"UNMASKED_PII:{msg.message_id}")
    verdict: Literal["Routine", "Look", "Act"] = (
        "Act" if len(findings) >= 2 else ("Look" if findings else "Routine")
    )
    return {"stage1_findings": findings, "verdict": verdict}
