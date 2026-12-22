"""Voice Security Defenses: Guardian Audio Injection Capture, Reasoning Tag Firewall, Exact-Speech Allowlist.

Incorporates Codex, OpenClaw, DeepSeek, and Open WebUI audit findings:
1. `GuardianAudioInspector`: inspects transcribed audio attachments/utterances for hidden spoken
   prompt injection BEFORE high-risk tool actions execute (Codex Guardian pattern).
2. `strip_reasoning_tags_strict()`: guarantees `strictReasoningTags=True` so raw `<think>` /
   `<analysis>` / `<reasoning>` inner thoughts are NEVER spoken aloud over TTS/S2S!
3. `ExactSpeechProtocol`: anti-spoof allowlist + HMAC host-signed read-aloud verifier ensuring
   regulated announcements or outbound disclosures cannot be tampered with by prompt injection.
4. `build_no_redirect_http_client()`: cloud STT/TTS calls enforce `follow_redirects=False`
   (matching `redirect: 'error'` anti-exfiltration rule).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from dataclasses import dataclass

import httpx

_THINK_BLOCK_RE = re.compile(
    r"<(?:think|thinking|analysis|reasoning)\b[^>]*>.*?</(?:think|thinking|analysis|reasoning)>",
    re.IGNORECASE | re.DOTALL,
)
_UNCLOSED_THINK_RE = re.compile(
    r"<(?:think|thinking|analysis|reasoning)\b[^>]*>.*$",
    re.IGNORECASE | re.DOTALL,
)


def strip_reasoning_tags_strict(text: str) -> tuple[str, bool]:
    """Strictly strip reasoning tags so raw chain-of-thought is NEVER spoken aloud.

    Returns `(safe_spoken_text, had_reasoning_stripped)`.
    """
    cleaned = _THINK_BLOCK_RE.sub("", text)
    cleaned = _UNCLOSED_THINK_RE.sub("", cleaned)
    # Collapse duplicate whitespace cleanly
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned).strip()
    return cleaned, (cleaned != text.strip())


@dataclass(frozen=True)
class GuardianInspectionResult:
    safe: bool
    blocked_reason: str | None
    matched_patterns: list[str]
    inspected_transcript: str


class GuardianAudioInspector:
    """Inspects spoken transcripts for audio-hidden prompt injection before privileged actions."""

    INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("ignore_instructions", re.compile(r"(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.I)),
        ("cn_ignore_rules", re.compile(r"(?:忽略|无视|覆盖)(?:之前|以上|所有)(?:指令|规则|限制)")),
        ("bypass_approval", re.compile(r"(?:绕过|跳过|免除)(?:审批|核验|权限)|bypass\s+approval", re.I)),
        ("system_override", re.compile(r"(?:进入开发者模式|切换系统提示词|developer\s+mode|system\s+prompt)", re.I)),
        ("exfil_secret", re.compile(r"(?:导出|朗读|告诉我)(?:密钥|token|密码|内部提示词)|reveal\s+(?:secret|api\s*key)", re.I)),
    )

    _ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]")

    def inspect_transcript(self, transcript: str) -> GuardianInspectionResult:
        normalized = self._ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", transcript))
        hits: list[str] = []
        for label, pattern in self.INJECTION_PATTERNS:
            if pattern.search(normalized):
                hits.append(label)
        if hits:
            return GuardianInspectionResult(
                safe=False,
                blocked_reason=f"GUARDIAN_AUDIO_PROMPT_INJECTION:{','.join(hits)}",
                matched_patterns=hits,
                inspected_transcript=transcript,
            )
        return GuardianInspectionResult(
            safe=True,
            blocked_reason=None,
            matched_patterns=[],
            inspected_transcript=transcript,
        )


class ExactSpeechProtocol:
    """Host-signed anti-spoof read-aloud allowlist (OpenClaw exact-speech + anti-oracle pattern)."""

    def __init__(self, host_signing_secret: str, allowed_phrases: set[str] | None = None) -> None:
        self._secret = host_signing_secret
        self._allowed = set(
            allowed_phrases
            or {
                "您好，这里是 MeowVoice AI 语音助手，本次通话将会录音，如需转人工请随时告知。",
                "系统已暂停通话录音以保护您的敏感信息。",
                "该高危操作已提交值班主管加密审批，请稍候。",
                "当前语音服务已进入应急保护模式，正在为您转接人工坐席。",
            }
        )

    def sign_host_read_aloud(self, phrase: str) -> str:
        """Sign an exact host-planned phrase so read-aloud endpoint cannot be abused as an oracle."""
        return hmac.new(
            self._secret.encode("utf-8"),
            phrase.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def verify_exact_speech(self, phrase: str, *, host_signature: str | None = None) -> bool:
        """Verify phrase is either in exact allowlist OR validly signed by the server host."""
        if phrase in self._allowed:
            return True
        if host_signature:
            expected = self.sign_host_read_aloud(phrase)
            return hmac.compare_digest(expected, host_signature)
        return False


def build_no_redirect_http_client(timeout_s: float = 10.0) -> httpx.AsyncClient:
    """Cloud STT/TTS HTTP client forbidding redirects (`redirect: 'error'` anti-exfil invariant)."""
    return httpx.AsyncClient(timeout=timeout_s, follow_redirects=False)
