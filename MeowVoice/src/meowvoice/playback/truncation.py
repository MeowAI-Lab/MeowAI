"""CJK-safe transcript truncation for partial barge-in (fixes Google ADK `\\S+` CJK wipeout bug).

Uses grapheme/character + punctuation speaking-time weights inspired by DeepSeek `segments.ts`:
- CJK ideographs / Hangul / Kana: ~200ms per character
- Latin / numeric characters: ~70ms per character
- Clause punctuation (，, 、 ; ；): +140ms pause weight
- Sentence punctuation (。. ! ！ ? ？): +260ms pause weight
- Provider word-level timestamps take priority whenever available
- Never slices inside Unicode surrogate pairs or wipes CJK sentences due to missing spaces
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

_CLAUSE_PUNCT = frozenset({",", "，", "、", ";", "；", ":", "："})
_SENTENCE_PUNCT = frozenset({".", "。", "!", "！", "?", "？", "\n"})


def _is_cjk_char(ch: str) -> bool:
    code = ord(ch)
    return (
        0x4E00 <= code <= 0x9FFF
        or 0x3400 <= code <= 0x4DBF
        or 0x3040 <= code <= 0x30FF
        or 0xAC00 <= code <= 0xD7AF
        or 0x0E00 <= code <= 0x0E7F  # Thai (space-less script)
    )


def _char_duration_weight_ms(ch: str) -> float:
    if ch.isspace():
        return 35.0
    if ch in _SENTENCE_PUNCT:
        return 260.0
    if ch in _CLAUSE_PUNCT:
        return 140.0
    if _is_cjk_char(ch):
        return 200.0
    if unicodedata.category(ch).startswith("M"):  # combining diacritic mark -> attach to base char
        return 0.0
    return 70.0


@dataclass(frozen=True)
class WordTimestamp:
    text: str
    start_ms: float
    end_ms: float


def truncate_transcript_cjk_safe(
    full_text: str,
    *,
    audio_end_ms: float,
    total_audio_ms: float,
    word_timestamps: list[WordTimestamp] | None = None,
) -> tuple[str, str]:
    """Return `(heard_text, truncated_tail)` accurately across CJK, Thai, English, and mixed text."""
    if not full_text:
        return "", ""
    if audio_end_ms <= 0.0:
        return "", full_text
    if total_audio_ms > 0.0 and audio_end_ms >= total_audio_ms:
        return full_text, ""

    # Priority 1: exact provider word timestamps if present
    if word_timestamps:
        heard_parts: list[str] = []
        tail_parts: list[str] = []
        for wt in word_timestamps:
            if wt.start_ms < audio_end_ms:
                heard_parts.append(wt.text)
            else:
                tail_parts.append(wt.text)
        return "".join(heard_parts).strip(), "".join(tail_parts).strip()

    # Priority 2: weighted Unicode character duration proportional to actual audio_end_ms / total_audio_ms
    weights = [_char_duration_weight_ms(ch) for ch in full_text]
    total_weight = sum(weights)
    if total_weight <= 0.0:
        return full_text, ""

    if total_audio_ms > 0.0:
        target_ratio = max(0.0, min(1.0, audio_end_ms / total_audio_ms))
        target_weight = total_weight * target_ratio
    else:
        target_weight = audio_end_ms

    acc = 0.0
    split_idx = 0
    for idx, w in enumerate(weights):
        if acc + w > target_weight and split_idx > 0:
            break
        acc += w
        split_idx = idx + 1
        # Keep combining marks glued to the base grapheme
        while split_idx < len(full_text) and unicodedata.category(full_text[split_idx]).startswith("M"):
            split_idx += 1

    # For Latin words, avoid splitting mid-ASCII word if right at an alphanumeric interior
    if 0 < split_idx < len(full_text):
        prev_ch = full_text[split_idx - 1]
        next_ch = full_text[split_idx]
        if prev_ch.isascii() and prev_ch.isalnum() and next_ch.isascii() and next_ch.isalnum():
            # Extend to word end if nearly finished, else back to word start
            word_start = split_idx
            while word_start > 0 and full_text[word_start - 1].isascii() and full_text[word_start - 1].isalnum():
                word_start -= 1
            if word_start > 0:
                split_idx = word_start

    return full_text[:split_idx], full_text[split_idx:]
