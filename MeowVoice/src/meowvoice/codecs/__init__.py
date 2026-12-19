"""Audio & Video codec utilities for MeowVoice."""

from meowvoice.codecs.audio import (
    OddBytePcmCarryover,
    alaw_to_pcm16,
    apply_linear_fade_out_pcm16,
    convert_audio_bytes,
    pcm16_rms_level,
    pcm16_to_alaw,
    pcm16_to_ulaw,
    preencoded_opus_silence_frame,
    resample_pcm16,
    synthesize_sine_pcm16,
    ulaw_to_pcm16,
)
from meowvoice.codecs.video import VideoFrameDoSError, VideoFrameSampler, compute_perceptual_hash

__all__ = [
    "OddBytePcmCarryover",
    "VideoFrameDoSError",
    "VideoFrameSampler",
    "alaw_to_pcm16",
    "apply_linear_fade_out_pcm16",
    "compute_perceptual_hash",
    "convert_audio_bytes",
    "pcm16_rms_level",
    "pcm16_to_alaw",
    "pcm16_to_ulaw",
    "preencoded_opus_silence_frame",
    "resample_pcm16",
    "synthesize_sine_pcm16",
    "ulaw_to_pcm16",
]
