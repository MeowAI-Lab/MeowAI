"""Optional Multimodal Browser/Vision Slot: API-first, AXTree 80/20, Dual CDP & Absolute-Pixel Crop."""

from __future__ import annotations

from dataclasses import dataclass

from meowharness.domain.errors import PolicyDeniedError

_SOFT_BLOCK_MARKERS = ("captcha", "cloudflare", "access denied", "verify you are human", "blocked")


def truncate_ax_tree_80_20(lines: list[str], *, max_lines: int = 100) -> list[str]:
    """Keep first 80% + last 20% of AX tree lines so bottom submit buttons survive truncation."""
    if len(lines) <= max_lines:
        return list(lines)
    head = int(max_lines * 0.8)
    tail = max(1, max_lines - head)
    return [*lines[:head], "...[AX_TRUNCATED]...", *lines[-tail:]]


def is_real_browser_success(*, html_or_text: str, status_code: int = 200) -> bool:
    """Detect soft blocks / CAPTCHA walls instead of blindly trusting HTTP 200 COMPLETED."""
    if status_code >= 400:
        return False
    low = html_or_text.lower()
    return not any(marker in low for marker in _SOFT_BLOCK_MARKERS)


def crop_absolute_pixel_box(
    *,
    image_width: int,
    image_height: int,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
) -> tuple[int, int, int, int]:
    """Validate absolute pixel crop coordinates (NEVER 0-1 normalized coords which drift on resize)."""
    if not (0 <= x1 < x2 <= image_width and 0 <= y1 < y2 <= image_height):
        raise ValueError("Invalid absolute pixel crop coordinates")
    return (x1, y1, x2, y2)


@dataclass(slots=True)
class DualCdpDomainGuard:
    """Independent 2nd CDP WebSocket domain allowlist immune to agent Fetch.disable tampering."""

    allowed_domains: frozenset[str]

    def assert_navigation_allowed(self, hostname: str) -> None:
        if hostname.lower() not in self.allowed_domains:
            raise PolicyDeniedError(
                f"Browser navigation to '{hostname}' blocked by independent CDP domain guard.",
                rule_id="BROWSER_DOMAIN_DENY",
            )
