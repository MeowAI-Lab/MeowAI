"""UTF-8 safe line truncation helper (binary-search exact byte ceiling, zero multi-byte CJK splitting)."""

from __future__ import annotations


def utf8_truncate_lines(lines: list[str], *, start_line_no: int, max_bytes: int) -> tuple[str, int | None]:
    """Format 1-based numbered lines without splitting multi-byte UTF-8 characters."""
    out: list[str] = []
    used_bytes = 0
    for offset, line in enumerate(lines):
        line_no = start_line_no + offset
        formatted = f"{line_no}: {line}"
        encoded_len = len((formatted + "\n").encode("utf-8"))
        if out and used_bytes + encoded_len > max_bytes:
            return "\n".join(out), line_no
        if not out and encoded_len > max_bytes:
            lo, hi = 0, len(formatted)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if len(formatted[:mid].encode("utf-8")) <= max_bytes:
                    lo = mid
                else:
                    hi = mid - 1
            out.append(formatted[:lo])
            return "\n".join(out), (line_no + 1 if offset + 1 < len(lines) else None)
        out.append(formatted)
        used_bytes += encoded_len
    return "\n".join(out), None
