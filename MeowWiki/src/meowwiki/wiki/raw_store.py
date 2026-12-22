"""Immutable `raw/` Source Security Guard: `fnmatch` Secret Exclusions & Safe Path Resolution.

Fixes two source-verified P0 pitfalls:
1. DeepWikiOpen `==` glob bypass: uses `fnmatch` across every path segment so `*.env`,
   `.env.*`, `*.pem`, `*.key`, `.git/*`, and `id_rsa*` are reliably excluded.
2. OpenDeepWiki prefix bypass: uses `Path.resolve().is_relative_to(root.resolve())`
   so `/data/vault-private` can NEVER bypass `/data/vault`.
3. LLMWiki 255-byte UTF-8 filename cap: safely hashes long CJK filenames to fit all OSes.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
from pathlib import Path, PurePosixPath

from meowwiki.domain.errors import MeowWikiError

DEFAULT_EXCLUDED_GLOBS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    ".git",
    ".git/*",
    ".claude/*",
    ".husky/*",
    "node_modules/*",
    "__pycache__/*",
    "*.sqlite*",
    "*.db",
    ".DS_Store",
)


class RawPathSecurityError(MeowWikiError):
    code = "WIKI_RAW_PATH_SECURITY_VIOLATION"

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            safe_public_message="Requested Wiki source path rejected by security policy.",
        )


def is_sensitive_or_excluded_path(
    rel_path: str,
    *,
    excluded_globs: tuple[str, ...] = DEFAULT_EXCLUDED_GLOBS,
) -> bool:
    """True if path or any segment matches sensitive/hidden globs via proper `fnmatch`."""
    normalized = rel_path.replace("\\", "/").strip("/")
    if not normalized:
        return True
    parts = PurePosixPath(normalized).parts
    for pattern in excluded_globs:
        if fnmatch.fnmatch(normalized, pattern):
            return True
        if any(fnmatch.fnmatch(seg, pattern) for seg in parts):
            return True
    return False


def resolve_within_root(root_dir: Path, rel_path: str) -> Path:
    """Resolve `rel_path` strictly inside `root_dir`, blocking symlinks & prefix-bypass traversals."""
    if "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
        raise RawPathSecurityError(f"Unsafe relative path: {rel_path!r}")
    posix = PurePosixPath(rel_path)
    if ".." in posix.parts or posix.is_absolute():
        raise RawPathSecurityError(f"Path traversal blocked: {rel_path!r}")

    resolved_root = root_dir.resolve()
    target = (resolved_root / Path(*posix.parts)).resolve()
    if not target.is_relative_to(resolved_root):
        raise RawPathSecurityError(f"Path escapes root boundary: {rel_path!r}")
    return target


def safe_utf8_filename(name: str, *, suffix: str = ".md", max_bytes: int = 200) -> str:
    """Create a cross-OS UTF-8 <=255-byte safe filename preserving readability + SHA-256 uniqueness."""
    cleaned = re.sub(r"[/\\:*?\"<>|\x00-\x1f]+", "_", name).strip(" ._")
    if not cleaned:
        cleaned = "source"
    stem = cleaned.removesuffix(suffix)
    raw = f"{stem}{suffix}"
    if len(raw.encode("utf-8")) <= max_bytes:
        return raw

    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
    budget = max(16, max_bytes - len(f"_{digest}{suffix}".encode()))
    lo, hi = 0, len(stem)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(stem[:mid].encode("utf-8")) <= budget:
            lo = mid
        else:
            hi = mid - 1
    return f"{stem[:lo]}_{digest}{suffix}"


def assert_raw_immutable_for_agent(rel_path: str) -> None:
    """Hard-block any agent write/delete targeting immutable `raw/` or protected control paths."""
    import posixpath

    normalized = posixpath.normpath(rel_path.replace("\\", "/")).lstrip("/")
    if (
        normalized == "raw"
        or normalized.startswith("raw/")
        or normalized == "SCHEMA.md"
        or normalized == ".git"
        or normalized.startswith(".git/")
        or normalized.startswith("..")
    ):
        raise RawPathSecurityError(
            f"Automated modification of immutable path '{rel_path}' is strictly forbidden."
        )
