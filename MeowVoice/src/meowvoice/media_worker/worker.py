"""Out-of-process / off-loop isolated Media & DSP Worker with strict backpressure.

Incorporates Codex + SurfSense production lessons:
- Offloads audio transcoding / resampling off FastAPI's asyncio event loop
- Enforces dual backpressure permits: max 64 inflight packets AND max 2 MiB inflight bytes
- Sets OPENBLAS_NUM_THREADS=1 (prevents ~491MB OpenBLAS thread-pool bloat)
- Tracks RSS memory and schedules clean graceful worker recycling if RSS > 400 MiB
"""

from __future__ import annotations

import asyncio
import os
import resource
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from meowvoice.codecs.audio import convert_audio_bytes, pcm16_rms_level
from meowvoice.models import AudioFormat


class BackpressureRejectedError(RuntimeError):
    """Raised when media worker inflight packets or byte budget is saturated."""


@dataclass(frozen=True)
class TranscodeResult:
    data: bytes
    rms_level: float
    dst_format: AudioFormat
    worker_rss_mb: float
    recycling_recommended: bool


def _current_rss_mb() -> float:
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports ru_maxrss in bytes; Linux reports KiB
    if sys.platform == "darwin":
        return round(usage / (1024 * 1024), 2)
    return round(usage / 1024.0, 2)


class IsolatedMediaWorker:
    """Off-event-loop DSP & codec transcoding pool with packet/byte permits."""

    def __init__(
        self,
        max_inflight_packets: int = 64,
        max_inflight_bytes: int = 2 * 1024 * 1024,
        rss_restart_mb: int = 400,
        openblas_threads: int = 1,
    ) -> None:
        # SurfSense optimization: prevent thread-pool RAM explosion
        os.environ.setdefault("OPENBLAS_NUM_THREADS", str(openblas_threads))
        os.environ.setdefault("OMP_NUM_THREADS", str(openblas_threads))

        self.max_inflight_packets = max_inflight_packets
        self.max_inflight_bytes = max_inflight_bytes
        self.rss_restart_mb = rss_restart_mb
        self._inflight_packets = 0
        self._inflight_bytes = 0
        self._lock = asyncio.Lock()
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="meowvoice-dsp")
        self._recycled_count = 0
        self._closed = False
        self._rss_threshold_mb = float(rss_restart_mb)
        self._task_timeout_seconds = 15.0

    async def transcode(
        self,
        data: bytes,
        src_fmt: AudioFormat,
        dst_fmt: AudioFormat,
    ) -> TranscodeResult:
        """Transcode audio off the asyncio event loop under strict packet + byte backpressure."""
        payload_len = len(data)
        async with self._lock:
            if self._closed:
                raise RuntimeError("IsolatedMediaWorker is closed")
            if (
                self._inflight_packets >= self.max_inflight_packets
                or (self._inflight_bytes + payload_len) > self.max_inflight_bytes
            ):
                raise BackpressureRejectedError(
                    f"Media worker backpressure saturated: packets={self._inflight_packets}/"
                    f"{self.max_inflight_packets}, bytes={self._inflight_bytes + payload_len}/"
                    f"{self.max_inflight_bytes}"
                )
            self._inflight_packets += 1
            self._inflight_bytes += payload_len
            executor = self._executor

        loop = asyncio.get_running_loop()
        try:
            out_bytes, rms = await asyncio.wait_for(
                loop.run_in_executor(
                    executor,
                    self._sync_transcode_and_rms,
                    data,
                    src_fmt,
                    dst_fmt,
                ),
                timeout=self._task_timeout_seconds,
            )
            rss_mb = _current_rss_mb()
            return TranscodeResult(
                data=out_bytes,
                rms_level=rms,
                dst_format=dst_fmt,
                worker_rss_mb=rss_mb,
                recycling_recommended=rss_mb > self._rss_threshold_mb,
            )
        finally:
            async with self._lock:
                self._inflight_packets = max(0, self._inflight_packets - 1)
                self._inflight_bytes = max(0, self._inflight_bytes - payload_len)

    @staticmethod
    def _sync_transcode_and_rms(
        data: bytes,
        src_fmt: AudioFormat,
        dst_fmt: AudioFormat,
    ) -> tuple[bytes, float]:
        out = convert_audio_bytes(data, src_fmt, dst_fmt)
        pcm_for_rms = (
            out
            if dst_fmt.codec == "pcm16"
            else convert_audio_bytes(
                out,
                dst_fmt,
                AudioFormat(sample_rate_hz=dst_fmt.sample_rate_hz),
            )
        )
        return out, pcm16_rms_level(pcm_for_rms)

    def recycle_if_idle(self) -> bool:
        """Gracefully recycle worker executor during turn idle gap when RSS exceeds budget."""
        if self._closed or self._inflight_packets > 0:
            return False
        old = self._executor
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="meowvoice-dsp")
        old.shutdown(wait=False)
        self._recycled_count += 1
        # ru_maxrss is a process lifetime high-water mark; raise threshold above current peak
        # to avoid infinite recycle thrashing on subsequent frames.
        self._rss_threshold_mb = max(self._rss_threshold_mb, _current_rss_mb() + 64.0)
        return True

    def close(self) -> None:
        self._closed = True
        self._executor.shutdown(wait=False)

    @property
    def stats(self) -> dict[str, int | float]:
        return {
            "inflight_packets": self._inflight_packets,
            "inflight_bytes": self._inflight_bytes,
            "max_inflight_packets": self.max_inflight_packets,
            "max_inflight_bytes": self.max_inflight_bytes,
            "recycled_count": self._recycled_count,
            "rss_mb": _current_rss_mb(),
        }
