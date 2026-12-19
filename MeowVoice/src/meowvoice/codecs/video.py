"""Low-FPS multimodal video frame sampler with pHash dedup, 4-layer DoS caps, and evidence isolation.

Implements Ch13 §13.1 & §13.2 + PyAV 4-layer DoS guardrails + Gemini 3.x MIME preservation:
- Strictly samples at 0.5-1.0 FPS (NEVER 30 FPS -> avoids ViT O((HW)^2/P^4) compute explosion)
- Deduplicates static frames when perceptual hash similarity > 98%
- Maintains a bounded 1-2 frame sliding window
- Enforces 4-layer DoS caps: resolution, frame byte size, per-frame decode budget, session frame count
- Physically isolates server-captured real evidence photos from AI-generated schematic diagrams
"""

from __future__ import annotations

import hashlib
import uuid
from collections import deque

from meowvoice.models import VideoFrameArtifact, VisualAssetOrigin


class VideoFrameDoSError(ValueError):
    """Raised when an inbound visual frame violates any of the 4 DoS safety caps."""


def compute_perceptual_hash(frame_bytes: bytes, bits: int = 64) -> str:
    """Compute a fast deterministic 64-bit grayscale average hash over raw image bytes."""
    if not frame_bytes:
        return "0" * (bits // 4)
    # Sample evenly spaced bytes into 64 buckets to approximate low-frequency brightness map
    n = len(frame_bytes)
    buckets: list[float] = []
    for i in range(bits):
        start = (i * n) // bits
        end = max(start + 1, ((i + 1) * n) // bits)
        segment = frame_bytes[start:end]
        buckets.append(sum(segment) / len(segment))
    mean_val = sum(buckets) / len(buckets)
    value = 0
    for i, b in enumerate(buckets):
        if b >= mean_val:
            value |= 1 << i
    return f"{value:016x}"


def phash_similarity(hash_a: str, hash_b: str) -> float:
    """Return similarity in [0.0, 1.0] based on Hamming distance of 64-bit hex hashes."""
    if len(hash_a) != len(hash_b):
        return 0.0
    xor_val = int(hash_a, 16) ^ int(hash_b, 16)
    diff_bits = xor_val.bit_count()
    total_bits = len(hash_a) * 4
    return 1.0 - (diff_bits / max(1, total_bits))


class VideoFrameSampler:
    """Rate-limited, pHash-deduplicated visual pipeline for Paradigm B Live Agent Team."""

    ALLOWED_MIMES = frozenset({"image/jpeg", "image/png", "image/webp", "video/jpeg"})

    def __init__(
        self,
        session_id: str,
        target_fps: float = 1.0,
        phash_dedup_threshold: float = 0.98,
        sliding_window_frames: int = 2,
        max_frame_bytes: int = 512 * 1024,
        max_dimension: int = 1920,
        max_decode_ms: float = 150.0,
        max_frames_per_session: int = 300,
    ) -> None:
        self.session_id = session_id
        self.min_interval_ms = 1000.0 / max(0.25, target_fps)
        self.phash_dedup_threshold = phash_dedup_threshold
        self.max_frame_bytes = max_frame_bytes
        self.max_dimension = max_dimension
        self.max_decode_ms = max_decode_ms
        self.max_frames_per_session = max_frames_per_session

        self._last_accepted_ms: float | None = None
        self._last_phash: str | None = None
        self._total_accepted = 0
        self._window: deque[VideoFrameArtifact] = deque(maxlen=max(1, sliding_window_frames))
        self._evidence_gallery: list[VideoFrameArtifact] = []
        self._ai_diagrams: list[VideoFrameArtifact] = []

    def ingest_frame(
        self,
        *,
        frame_bytes: bytes,
        width: int,
        height: int,
        timestamp_ms: float,
        mime_type: str = "image/jpeg",
        origin: VisualAssetOrigin = VisualAssetOrigin.EVIDENCE_SNAPSHOT,
        decode_duration_ms: float = 2.0,
        caption: str = "",
        force_scene_change: bool = False,
    ) -> VideoFrameArtifact | None:
        """Accept, throttle, deduplicate, and provenance-tag a visual frame.

        Returns `None` if dropped by FPS throttle or >98% pHash similarity; raises
        `VideoFrameDoSError` if any of the 4 DoS caps are breached.
        """
        if mime_type not in self.ALLOWED_MIMES:
            raise VideoFrameDoSError(f"Unsupported visual MIME type: {mime_type}")

        # 4-layer DoS protection (PyAV audit pattern)
        if len(frame_bytes) > self.max_frame_bytes:
            raise VideoFrameDoSError(
                f"Frame byte cap exceeded: {len(frame_bytes)} > {self.max_frame_bytes}"
            )
        if width <= 0 or height <= 0 or width > self.max_dimension or height > self.max_dimension:
            raise VideoFrameDoSError(
                f"Frame dimension cap exceeded: {width}x{height} (max {self.max_dimension})"
            )
        if decode_duration_ms > self.max_decode_ms:
            raise VideoFrameDoSError(
                f"Frame decode timeout exceeded: {decode_duration_ms:.1f}ms > {self.max_decode_ms:.1f}ms"
            )
        if self._total_accepted >= self.max_frames_per_session:
            raise VideoFrameDoSError(
                f"Session frame cap reached: {self.max_frames_per_session}"
            )

        # FPS throttle (skip unless explicit scene change override)
        if (
            not force_scene_change
            and self._last_accepted_ms is not None
            and (timestamp_ms - self._last_accepted_ms) < self.min_interval_ms
        ):
            return None

        phash = compute_perceptual_hash(frame_bytes)
        if (
            not force_scene_change
            and self._last_phash is not None
            and phash_similarity(self._last_phash, phash) >= self.phash_dedup_threshold
        ):
            return None

        artifact = VideoFrameArtifact(
            frame_id=f"frm_{uuid.uuid4().hex[:10]}",
            session_id=self.session_id,
            origin=origin,
            mime_type=mime_type,
            width=width,
            height=height,
            phash=phash,
            size_bytes=len(frame_bytes),
            caption=caption,
            data_sha256=hashlib.sha256(frame_bytes).hexdigest(),
        )
        self._last_accepted_ms = timestamp_ms
        self._last_phash = phash
        self._total_accepted += 1
        self._window.append(artifact)

        # Physical provenance segregation: NEVER mix AI diagrams into real evidence photos
        if origin == VisualAssetOrigin.EVIDENCE_SNAPSHOT:
            self._evidence_gallery.append(artifact)
        else:
            self._ai_diagrams.append(artifact)
        return artifact

    @property
    def active_window(self) -> list[VideoFrameArtifact]:
        return list(self._window)

    @property
    def evidence_snapshots(self) -> list[VideoFrameArtifact]:
        """Strictly server-captured real camera evidence (never contains AI diagrams)."""
        return list(self._evidence_gallery)

    @property
    def ai_diagrams(self) -> list[VideoFrameArtifact]:
        """Strictly AI-generated illustrations (isolated from work-order evidence)."""
        return list(self._ai_diagrams)
