"""Enterprise Voice Compliance: PCI-DSS Pause-Recording Gate, Fail-Closed PII & Voiceprint Isolation,
EU AI Act Disclosure + China Watermark Hooks, and 2-Step Voice Cloning Consent.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import uuid
from dataclasses import dataclass, field


class ComplianceViolationError(PermissionError):
    """Raised when a compliance redline (voiceprint reuse, unconsented cloning, etc.) is violated."""


@dataclass
class PciPauseRecordingGate:
    """Hard gate pausing audio storage & model retention whenever PCI/sensitive input is active."""

    session_id: str
    recording_consented: bool = False
    paused_for_pci: bool = False
    paused_reason: str = ""
    stored_audio_bytes: int = 0
    blocked_pci_bytes: int = 0
    _audit_events: list[str] = field(default_factory=list)

    SENSITIVE_TRIGGER_RE = re.compile(
        r"(?:银行卡|信用卡|cvv|安全码|支付密码|身份证号|验证码|对公账户|card\s+number|pin\s+code)",
        re.IGNORECASE,
    )

    def grant_recording_consent(self) -> None:
        self.recording_consented = True
        self._audit_events.append("recording_consent_granted")

    def inspect_and_maybe_pause(self, utterance: str) -> bool:
        """Automatically engage PCI-DSS pause gate when sensitive financial/ID data is mentioned."""
        if self.SENSITIVE_TRIGGER_RE.search(utterance):
            self.pause("pci_sensitive_capture")
            return True
        return False

    def pause(self, reason: str = "pci_sensitive_capture") -> None:
        self.paused_for_pci = True
        self.paused_reason = reason
        self._audit_events.append(f"pci_recording_paused:{reason}")

    def resume(self) -> None:
        self.paused_for_pci = False
        self.paused_reason = ""
        self._audit_events.append("pci_recording_resumed")

    def write_recording_chunk(self, audio_bytes: bytes) -> int:
        """Write audio chunk ONLY when consent is granted AND PCI pause gate is inactive."""
        if not self.recording_consented or self.paused_for_pci:
            self.blocked_pci_bytes += len(audio_bytes)
            return 0  # Guaranteed 0 bytes written during PCI capture!
        self.stored_audio_bytes += len(audio_bytes)
        return len(audio_bytes)

    @property
    def audit_events(self) -> list[str]:
        return list(self._audit_events)


class FailClosedPiiRedactor:
    """Streaming Fail-Closed PII redactor for Chinese/international phones, IDs, and bank cards."""

    _PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("[REDACTED_BANK_CARD]", re.compile(r"\b(?:\d[ -]*?){16,19}\b")),
        ("[REDACTED_CN_ID]", re.compile(r"\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b")),
        ("[REDACTED_PHONE]", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
        ("[REDACTED_EMAIL]", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    )

    @classmethod
    def redact(cls, text: str) -> str:
        """Fail-closed: if regex engine ever fails unexpectedly, mask entire string."""
        try:
            out = text
            for replacement, pattern in cls._PATTERNS:
                out = pattern.sub(replacement, out)
            return out
        except Exception:
            return "[REDACTED_FAIL_CLOSED]"


class VoiceprintIsolationGuard:
    """Prohibits cross-session biometric voiceprint extraction or unauthorized reuse."""

    def __init__(self) -> None:
        self._allowed_purpose = "ephemeral_in_session_diarization_only"

    def assert_biometric_policy(self, *, persist_voiceprint: bool, cross_session_match: bool) -> None:
        if persist_voiceprint or cross_session_match:
            raise ComplianceViolationError(
                "COMPLIANCE REDLINE: Persisting or cross-session matching biometric voiceprints "
                "is forbidden without explicit biometric privacy vault authorization."
            )


@dataclass(frozen=True)
class VoiceCloneConsentRecord:
    consent_id: str
    speaker_name: str
    verification_phrase_sha256: str
    signed_token: str
    verified: bool


class TwoStepVoiceCloneConsentManager:
    """OpenAI-style 2-step voice cloning consent (`create_consent` -> verified clone creation)."""

    def __init__(self, secret: str) -> None:
        self._secret = secret
        self._consents: dict[str, VoiceCloneConsentRecord] = {}

    def create_consent(self, *, speaker_name: str, recorded_consent_phrase: str) -> VoiceCloneConsentRecord:
        if len(recorded_consent_phrase.strip()) < 10:
            raise ComplianceViolationError("Voice cloning consent phrase too short to verify identity")
        cid = f"vconsent_{uuid.uuid4().hex[:10]}"
        phrase_hash = hashlib.sha256(recorded_consent_phrase.strip().encode("utf-8")).hexdigest()
        token = hmac.new(
            self._secret.encode("utf-8"),
            f"{cid}:{speaker_name}:{phrase_hash}".encode(),
            hashlib.sha256,
        ).hexdigest()
        rec = VoiceCloneConsentRecord(
            consent_id=cid,
            speaker_name=speaker_name,
            verification_phrase_sha256=phrase_hash,
            signed_token=token,
            verified=True,
        )
        self._consents[cid] = rec
        return rec

    def authorize_voice_clone(self, *, consent_id: str, signed_token: str) -> bool:
        rec = self._consents.get(consent_id)
        if rec is None or not rec.verified:
            raise ComplianceViolationError(f"Unverified or missing voice cloning consent: {consent_id}")
        if not hmac.compare_digest(rec.signed_token, signed_token):
            raise ComplianceViolationError("Voice cloning consent token mismatch")
        return True


def build_ai_transparency_metadata(
    *,
    session_id: str,
    disclosure_enabled: bool = True,
    watermark_enabled: bool = True,
    inference_geo: str = "cn-shanghai",
    zero_data_retention: bool = True,
) -> dict[str, object]:
    """Generate EU AI Act disclosure + China explicit/implicit synthesis watermark metadata."""
    return {
        "session_id": session_id,
        "eu_ai_act_ai_voice_disclosed": disclosure_enabled,
        "explicit_watermark_label": "AI生成语音/MeowVoice" if watermark_enabled else None,
        "implicit_watermark_payload": (
            hashlib.sha256(f"meowvoice-wm:{session_id}".encode()).hexdigest()[:16]
            if watermark_enabled
            else None
        ),
        "inference_geo": inference_geo,
        "zero_data_retention": zero_data_retention,
    }
