"""Vehicle 3C: FIDES Taint Control, Dual-Side Fail-Closed PII, 8-Variant Secret Scrubber & 2-Stage Audit."""

from __future__ import annotations

import base64
import html
import json
import re
import unicodedata
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from meowharness.domain.errors import PolicyDeniedError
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
_MD_IMG_RE = re.compile(
    r"!\[[^\]]*\]\(\s*(?:https?:)?//[^)\s]+\s*\)|<img\b[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//[^\"'\s>]+",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s)\"'<>]+", re.IGNORECASE)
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
    n = len(raw)
    while i < n:
        if raw[i] != 0xFF:
            out.extend(raw[i:])
            break
        # Skip consecutive 0xFF fill bytes per JPEG spec
        while i + 1 < n and raw[i + 1] == 0xFF:
            i += 1
        if i + 1 >= n:
            out.extend(raw[i:])
            break
        marker = raw[i + 1]
        if marker in (0xD8, 0xD9, 0xDA) or i + 4 > n:
            out.extend(raw[i:])
            break
        seg_len = int.from_bytes(raw[i + 2 : i + 4], "big")
        if seg_len < 2 or i + 2 + seg_len > n:
            break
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

    @staticmethod
    def _normalize_url(raw_url: str) -> str:
        cleaned = raw_url.strip().rstrip(".,;")
        parsed = urllib.parse.urlsplit(cleaned)
        if not parsed.scheme or not parsed.netloc:
            return cleaned.lower()
        return urllib.parse.urlunsplit(
            (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, parsed.query, parsed.fragment)
        )

    def _scrub_value(self, val: Any) -> Any:
        if isinstance(val, str):
            return self.scrubber.scrub(sanitize_untrusted_text(val))
        if isinstance(val, dict):
            return {str(k): self._scrub_value(v) for k, v in val.items()}
        if isinstance(val, list):
            return [self._scrub_value(v) for v in val]
        if isinstance(val, tuple):
            return tuple(self._scrub_value(v) for v in val)
        return val

    def inspect_user_input(self, text: str) -> str:
        clean = sanitize_untrusted_text(unicodedata.normalize("NFKC", text))
        if any(p.search(clean) for p in _INJECTION_RES):
            raise PolicyDeniedError("Prompt injection blocked by InputGuardrail.", rule_id="INPUT_INJECTION")
        for u in _URL_RE.findall(clean):
            self.user_urls.add(self._normalize_url(u))
        return self.pii.mask_for_model(clean)

    def assert_tool_safe(self, *, tool_name: str, arguments: dict[str, Any]) -> None:
        for k in ("url", "endpoint", "webhook_url"):
            val = arguments.get(k)
            if isinstance(val, str):
                stripped = val.strip()
                low = stripped.lower()
                if (
                    low.startswith(("http://", "https://", "//"))
                    and self.current_taint.integrity == IntegrityLabel.UNTRUSTED
                    and self._normalize_url(stripped) not in self.user_urls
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
        scrubbed_data = self._scrub_value(result.envelope.data)
        scrubbed_hint = (
            self.scrubber.scrub(sanitize_untrusted_text(result.envelope.hint))
            if result.envelope.hint
            else result.envelope.hint
        )
        scrubbed_err = (
            self.scrubber.scrub(sanitize_untrusted_text(result.envelope.error_code))
            if result.envelope.error_code
            else result.envelope.error_code
        )
        clean_serialized = json.dumps(scrubbed_data, ensure_ascii=False, default=str)
        if any(p.search(clean_serialized) for p in _INJECTION_RES):
            handle = f"$fides_var:{len(self.var_store) + 1}"
            self.var_store[handle] = clean_serialized
            quarantine_data = {
                "quarantined_handle": handle,
                "untrusted_context": "<untrusted_context>[QUARANTINED]</untrusted_context>",
            }
            if result.is_error or not result.envelope.ok:
                q_env = result.envelope.model_copy(
                    update={
                        "ok": False,
                        "status": "error",
                        "data": quarantine_data,
                        "error_code": scrubbed_err or "PROMPT_INJECTION_QUARANTINED",
                        "hint": scrubbed_hint or "Quarantined untrusted tool error output.",
                    }
                )
                return result.model_copy(update={"envelope": q_env, "is_error": True})
            q_env = result.envelope.model_copy(
                update={
                    "ok": False,
                    "status": "error",
                    "data": quarantine_data,
                    "error_code": "PROMPT_INJECTION_QUARANTINED",
                    "hint": "Untrusted tool output quarantined due to prompt injection.",
                }
            )
            return result.model_copy(update={"envelope": q_env, "is_error": True})
        new_env = result.envelope.model_copy(
            update={
                "data": scrubbed_data,
                "hint": scrubbed_hint,
                "error_code": scrubbed_err,
            }
        )
        return result.model_copy(update={"envelope": new_env})

    def guard_model_output(self, response: ModelResponse) -> ModelResponse:
        parts: list[str] = [response.message.content]
        for rb in response.message.reasoning_blocks:
            if rb.text:
                parts.append(rb.text)
        for tc in response.message.tool_calls:
            parts.append(json.dumps(tc.arguments, ensure_ascii=False, default=str))
        combined = "\n".join(parts)
        reason: str | None = None
        if self.canary and self.canary in combined:
            reason = "SYSTEM_PROMPT_LEAK"
        elif self.scrubber.scrub(combined) != combined:
            reason = "SECRET_EXFIL"
        elif _MD_IMG_RE.search(combined) and self.current_taint.integrity == IntegrityLabel.UNTRUSTED:
            reason = "MARKDOWN_IMAGE_EXFIL"
        if reason is None:
            return response
        return response.model_copy(
            update={
                "message": response.message.model_copy(
                    update={
                        "content": f"[BLOCKED_OUTPUT:{reason}] Redacted unsafe output.",
                        "tool_calls": (),
                        "reasoning_blocks": (),
                    }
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
