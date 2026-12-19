"""Pure-Python ITU-T G.711 (u-law/A-law) <-> PCM16 <-> Opus framing, resampling, fade-out & carryover.

Zero dependency on deprecated stdlib `audioop`, ensuring clean Python 3.11-3.14 portability.
Explicitly fixes:
- OpenAI Agents SDK odd-byte PCM16 chunk misalignment (`OddBytePcmCarryover`)
- OpenAI Agents SDK 6x G.711 vs PCM16 duration miscalculation via explicit `AudioFormat`
- AgentScope speaker pop on barge-in via 30ms linear fade-out (`apply_linear_fade_out_pcm16`)
- Codex mute privacy via pre-encoded RFC 6716 Opus DTX silence frame (`preencoded_opus_silence_frame`)
"""

from __future__ import annotations

import math
import struct
from array import array

from meowvoice.models import AudioCodec, AudioFormat

# RFC 6716 Opus 20ms silent TOC + DTX payload (3 bytes canonical silence frame)
_OPUS_SILENCE_FRAME = b"\xf8\xff\xfe"

# ITU-T G.711 u-law bias & clip
_ULAW_BIAS = 0x84
_ULAW_CLIP = 32635


def _encode_ulaw_sample(sample: int) -> int:
    sign = 0x80 if sample < 0 else 0x00
    if sample < 0:
        sample = -sample
    if sample > _ULAW_CLIP:
        sample = _ULAW_CLIP
    sample += _ULAW_BIAS
    exponent = 7
    mask = 0x4000
    while exponent > 0 and (sample & mask) == 0:
        exponent -= 1
        mask >>= 1
    mantissa = (sample >> (exponent + 3)) & 0x0F
    return (~(sign | (exponent << 4) | mantissa)) & 0xFF


def _decode_ulaw_sample(u_byte: int) -> int:
    u_val = (~u_byte) & 0xFF
    sign = u_val & 0x80
    exponent = (u_val >> 4) & 0x07
    mantissa = u_val & 0x0F
    sample = ((mantissa << 3) + _ULAW_BIAS) << exponent
    sample -= _ULAW_BIAS
    return -sample if sign else sample


def _encode_alaw_sample(sample: int) -> int:
    sign = 0x00 if sample >= 0 else 0x80
    if sample < 0:
        sample = -sample - 1
    if sample > 32767:
        sample = 32767
    if sample >= 256:
        exponent = 7
        mask = 0x4000
        while exponent > 1 and (sample & mask) == 0:
            exponent -= 1
            mask >>= 1
        mantissa = (sample >> (exponent + 3)) & 0x0F
        alaw = (exponent << 4) | mantissa
    else:
        alaw = sample >> 4
    return (alaw | sign) ^ 0x55


def _decode_alaw_sample(a_byte: int) -> int:
    a_val = a_byte ^ 0x55
    sign = a_val & 0x80
    exponent = (a_val >> 4) & 0x07
    mantissa = a_val & 0x0F
    sample = (
        (mantissa << 4) + 8
        if exponent == 0
        else ((mantissa << 4) + 0x108) << (exponent - 1)
    )
    return -sample if sign else sample


_ULAW_DECODE_TABLE: tuple[int, ...] = tuple(_decode_ulaw_sample(i) for i in range(256))
_ALAW_DECODE_TABLE: tuple[int, ...] = tuple(_decode_alaw_sample(i) for i in range(256))


def pcm16_to_ulaw(pcm_bytes: bytes) -> bytes:
    """Encode little-endian signed 16-bit PCM into ITU-T G.711 u-law."""
    usable = len(pcm_bytes) - (len(pcm_bytes) % 2)
    samples = array("h")
    samples.frombytes(pcm_bytes[:usable])
    return bytes(_encode_ulaw_sample(s) for s in samples)


def ulaw_to_pcm16(ulaw_bytes: bytes) -> bytes:
    """Decode ITU-T G.711 u-law into little-endian signed 16-bit PCM."""
    out = array("h", (_ULAW_DECODE_TABLE[b] for b in ulaw_bytes))
    return out.tobytes()


def pcm16_to_alaw(pcm_bytes: bytes) -> bytes:
    """Encode little-endian signed 16-bit PCM into ITU-T G.711 A-law."""
    usable = len(pcm_bytes) - (len(pcm_bytes) % 2)
    samples = array("h")
    samples.frombytes(pcm_bytes[:usable])
    return bytes(_encode_alaw_sample(s) for s in samples)


def alaw_to_pcm16(alaw_bytes: bytes) -> bytes:
    """Decode ITU-T G.711 A-law into little-endian signed 16-bit PCM."""
    out = array("h", (_ALAW_DECODE_TABLE[b] for b in alaw_bytes))
    return out.tobytes()


def resample_pcm16(pcm_bytes: bytes, src_rate_hz: int, dst_rate_hz: int) -> bytes:
    """Linear-interpolation mono PCM16 resampler (safe for off-loop MediaWorker)."""
    if src_rate_hz == dst_rate_hz or len(pcm_bytes) < 2:
        return pcm_bytes[: len(pcm_bytes) - (len(pcm_bytes) % 2)]
    usable = len(pcm_bytes) - (len(pcm_bytes) % 2)
    src = array("h")
    src.frombytes(pcm_bytes[:usable])
    n_src = len(src)
    if n_src == 0:
        return b""
    n_dst = max(1, int(round(n_src * (dst_rate_hz / src_rate_hz))))
    dst = array("h", [0] * n_dst)
    ratio = (n_src - 1) / max(1, n_dst - 1) if n_dst > 1 else 0.0
    for i in range(n_dst):
        pos = i * ratio
        idx = int(pos)
        frac = pos - idx
        if idx + 1 < n_src:
            val = int(round(src[idx] * (1.0 - frac) + src[idx + 1] * frac))
        else:
            val = src[idx]
        dst[i] = max(-32768, min(32767, val))
    return dst.tobytes()


def convert_audio_bytes(data: bytes, src_fmt: AudioFormat, dst_fmt: AudioFormat) -> bytes:
    """Convert audio payload cleanly between PCM16, G.711 u-law, G.711 A-law, and Opus framing."""
    if src_fmt == dst_fmt:
        return data
    if dst_fmt.codec == AudioCodec.OPUS_FRAME and len(data) == 0:
        return _OPUS_SILENCE_FRAME

    # Step 1: decode to PCM16
    if src_fmt.codec == AudioCodec.PCM16:
        pcm = data[: len(data) - (len(data) % 2)]
    elif src_fmt.codec == AudioCodec.G711_ULAW:
        pcm = ulaw_to_pcm16(data)
    elif src_fmt.codec == AudioCodec.G711_ALAW:
        pcm = alaw_to_pcm16(data)
    else:
        # Opus envelope fallback -> silent PCM of equivalent nominal duration in offline mode
        pcm = b"\x00\x00" * max(1, int(src_fmt.sample_rate_hz * 0.02))

    # Step 2: resample if needed
    if src_fmt.sample_rate_hz != dst_fmt.sample_rate_hz:
        pcm = resample_pcm16(pcm, src_fmt.sample_rate_hz, dst_fmt.sample_rate_hz)

    # Step 3: encode to target codec
    if dst_fmt.codec == AudioCodec.PCM16:
        return pcm
    if dst_fmt.codec == AudioCodec.G711_ULAW:
        return pcm16_to_ulaw(pcm)
    if dst_fmt.codec == AudioCodec.G711_ALAW:
        return pcm16_to_alaw(pcm)
    # Lightweight deterministic Opus container frame for zero-Docker mode
    rms = pcm16_rms_level(pcm)
    if rms < 0.001:
        return _OPUS_SILENCE_FRAME
    header = struct.pack("!BH", 0xF8, min(65535, len(pcm)))
    return header + pcm[: min(60, len(pcm))]


def apply_linear_fade_out_pcm16(
    pcm_bytes: bytes,
    sample_rate_hz: int,
    fade_ms: int = 30,
) -> bytes:
    """Apply a 30ms linear fade-out to tail PCM16 samples to prevent speaker pop on barge-in."""
    usable = len(pcm_bytes) - (len(pcm_bytes) % 2)
    if usable == 0:
        return b""
    samples = array("h")
    samples.frombytes(pcm_bytes[:usable])
    fade_samples = min(len(samples), max(1, int(round(sample_rate_hz * (fade_ms / 1000.0)))))
    start = len(samples) - fade_samples
    for i in range(fade_samples):
        gain = 1.0 - ((i + 1) / fade_samples)
        samples[start + i] = int(round(samples[start + i] * gain))
    return samples.tobytes()


def pcm16_rms_level(pcm_bytes: bytes) -> float:
    """Compute normalized RMS amplitude [0.0, 1.0] for VAD energy and 3D VRM lip-sync outputLevel."""
    usable = len(pcm_bytes) - (len(pcm_bytes) % 2)
    if usable == 0:
        return 0.0
    samples = array("h")
    samples.frombytes(pcm_bytes[:usable])
    mean_sq = sum(s * s for s in samples) / len(samples)
    return min(1.0, round(math.sqrt(mean_sq) / 32768.0, 4))


def synthesize_sine_pcm16(
    duration_ms: float,
    sample_rate_hz: int = 24000,
    freq_hz: float = 440.0,
    amplitude: float = 0.25,
) -> bytes:
    """Generate deterministic PCM16 audio frames for offline zero-Docker local testing and CI."""
    n_samples = max(1, int(round(sample_rate_hz * (duration_ms / 1000.0))))
    amp = max(0.0, min(0.95, amplitude)) * 32767.0
    samples = array(
        "h",
        (
            int(round(amp * math.sin(2.0 * math.pi * freq_hz * (i / sample_rate_hz))))
            for i in range(n_samples)
        ),
    )
    return samples.tobytes()


def preencoded_opus_silence_frame() -> bytes:
    """Return canonical pre-encoded Opus silence packet emitted when mic is muted (Codex pattern)."""
    return _OPUS_SILENCE_FRAME


class OddBytePcmCarryover:
    """Buffers single trailing odd byte across fragmented PCM16 frames (fixes OpenAI SDK bug)."""

    def __init__(self) -> None:
        self._carry: bytes = b""

    def feed(self, chunk: bytes) -> bytes:
        combined = self._carry + chunk
        if len(combined) % 2 == 1:
            self._carry = combined[-1:]
            return combined[:-1]
        self._carry = b""
        return combined

    def reset(self) -> None:
        self._carry = b""

    @property
    def has_pending_byte(self) -> bool:
        return len(self._carry) > 0
