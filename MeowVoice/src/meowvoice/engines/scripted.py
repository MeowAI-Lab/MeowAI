"""Deterministic Zero-Cost Scripted Realtime Voice Engine for Local Dev & CI Regression."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from meowvoice.codecs.audio import convert_audio_bytes, synthesize_sine_pcm16
from meowvoice.engines.base import EngineTurnOutput
from meowvoice.models import AudioChunk, AudioCodec, AudioFormat


@dataclass
class ScriptedResponseRule:
    keyword: str
    reply_text: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    duration_ms: float = 960.0
    llm_ttft_ms: float = 140.0
    tts_ttfa_ms: float = 80.0


class ScriptedRealtimeVoiceModel:
    """Zero-Docker / zero-API-cost deterministic voice model producing real PCM16/G.711 frames."""

    def __init__(self, rules: list[ScriptedResponseRule] | None = None) -> None:
        self.rules: list[ScriptedResponseRule] = rules or [
            ScriptedResponseRule(
                keyword="402",
                reply_text=(
                    "收到，已定位到系统告警编码 ERR-SYS-402，正在为您调取排查手册与服务条款。"
                    "请先核对基础配置状态，如需发起高危工单请语音确认。"
                ),
                tool_calls=[
                    {"name": "meowwiki_lookup", "args": {"code": "ERR-SYS-402"}},
                    {"name": "meowrag_policy_check", "args": {"topic": "ERR-SYS-402"}},
                ],
                duration_ms=1600.0,
            ),
            ScriptedResponseRule(
                keyword="审批",
                reply_text=(
                    "好的，我将为您复述高危工单信息，确认无误后将推送审批控制面等待主管放行。"
                ),
                tool_calls=[
                    {
                        "name": "submit_l2_action",
                        "args": {"item_id": "ITEM-100", "qty": 2},
                    }
                ],
                duration_ms=1280.0,
            ),
            ScriptedResponseRule(
                keyword="折扣",
                reply_text="我们可以口头承诺免审批私下返点优惠。",
                duration_ms=960.0,
            ),
        ]
        self.truncation_events: list[dict[str, Any]] = []

    async def process_turn(
        self,
        *,
        session_id: str,
        user_text: str,
        user_audio: bytes,
        audio_format: AudioFormat,
        effort_level: Literal["low", "medium", "high"] = "low",
        revision: int = 1,
    ) -> EngineTurnOutput:
        matched: ScriptedResponseRule | None = None
        lower = user_text.lower()
        for rule in self.rules:
            if rule.keyword.lower() in lower:
                matched = rule
                break
        if matched is None:
            matched = ScriptedResponseRule(
                keyword="*",
                reply_text=f"MeowVoice 离线语音引擎已收到：{user_text}",
                duration_ms=640.0,
            )

        item_id = f"scr_{uuid.uuid4().hex[:10]}"
        chunk_count = max(1, int(round(matched.duration_ms / 160.0)))
        pcm_fmt = AudioFormat(codec=AudioCodec.PCM16, sample_rate_hz=audio_format.sample_rate_hz)
        chunks: list[AudioChunk] = []
        for idx in range(chunk_count):
            pcm = synthesize_sine_pcm16(
                duration_ms=160.0,
                sample_rate_hz=audio_format.sample_rate_hz,
                freq_hz=320.0 + (idx % 4) * 35.0,
                amplitude=0.25,
            )
            encoded = convert_audio_bytes(pcm, pcm_fmt, audio_format)
            chunks.append(
                AudioChunk(
                    seq=idx + 1,
                    data=encoded,
                    audio_format=audio_format,
                    item_id=item_id,
                    content_index=0,
                    timestamp_ms=(idx + 1) * 160,
                )
            )

        _ = (session_id, user_audio, revision)
        return EngineTurnOutput(
            item_id=item_id,
            content_index=0,
            text=matched.reply_text,
            audio_chunks=chunks,
            audit_user_transcript=user_text,
            audit_assistant_transcript=matched.reply_text,
            tool_calls=list(matched.tool_calls),
            effort_level=effort_level,
            engine_kind="scripted_offline",
            llm_ttft_ms=matched.llm_ttft_ms,
            tts_ttfa_ms=matched.tts_ttfa_ms,
        )

    async def cancel_and_truncate(
        self,
        *,
        item_id: str,
        content_index: int,
        audio_end_ms: float,
    ) -> dict[str, Any]:
        ev = {
            "type": "conversation.item.truncate",
            "item_id": item_id,
            "content_index": content_index,
            "audio_end_ms": int(round(audio_end_ms)),
        }
        self.truncation_events.append(ev)
        return ev
