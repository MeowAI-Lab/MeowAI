"""M4: Deterministic Shell Command Analyzer & Space-Bounded Prefix Policy Guard.

Defends against compound-shell smuggling (`&&`, `;`, `|`, `$()`, backticks, `bash -lc`),
wrapper smuggling (`env`, `exec`, `command`, `timeout`, `nohup`), the `Bash(ls*)` vs `Bash(ls *)`
prefix bug, and destructive workspace commands (`rm -rf`, `git reset --hard`, `git checkout --`).
"""

from __future__ import annotations

import importlib
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum


class ShellDecision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


@dataclass(frozen=True)
class ShellGuardResult:
    decision: ShellDecision
    reason: str
    subcommands: tuple[str, ...] = ()


_WRAPPER_BINS = frozenset({"env", "exec", "command", "nohup", "time", "nice"})
_SHELL_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
_FORBIDDEN_SUBSHELL_RE = re.compile(r"\$\(|`|<\(|>\(")
_DEFAULT_DENY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DESTRUCTIVE_RM_RF", re.compile(r"(?:^|\s)rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b")),
    ("DESTRUCTIVE_GIT_RESET_HARD", re.compile(r"\bgit\s+reset\s+--hard\b")),
    ("DESTRUCTIVE_GIT_CHECKOUT_DISCARD", re.compile(r"\bgit\s+checkout\s+--(?:\s|$)")),
    ("DESTRUCTIVE_GIT_CLEAN_FD", re.compile(r"\bgit\s+clean\s+-[a-zA-Z]*f")),
    ("PRIVILEGE_ESCALATION", re.compile(r"\b(?:sudo|su|doas|chmod\s+777)\b")),
    ("RG_PREPROCESSOR_EXEC", re.compile(r"\brg\b.*--pre(?:=|\s)")),
    ("SED_INPLACE_WRITE", re.compile(r"\bsed\b.*\s-i(?:\b|$)")),
)


def has_tree_sitter_support() -> bool:
    """Return True when optional `[ast-policy]` `tree_sitter` extra is installed."""
    try:
        importlib.import_module("tree_sitter")
        return True
    except ImportError:
        return False


def split_compound_shell(command: str) -> list[str]:
    """Quote-aware splitter breaking `&&`, `||`, `;`, and `|` into atomic subcommands."""
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            two = command[i : i + 2]
            if two in ("&&", "||"):
                seg = "".join(buf).strip()
                if seg:
                    parts.append(seg)
                buf.clear()
                i += 2
                continue
            if ch in (";", "|", "\n"):
                seg = "".join(buf).strip()
                if seg:
                    parts.append(seg)
                buf.clear()
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _unwrap_tokens(tokens: list[str]) -> list[str]:
    """Strip benign wrapper binaries (`env VAR=1`, `timeout 10`, `nohup`) to inspect real executable."""
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if "=" in tok and not tok.startswith("-"):
            idx += 1
            continue
        base = tok.rsplit("/", 1)[-1]
        if base in _WRAPPER_BINS:
            idx += 1
            continue
        if base == "timeout":
            idx += 2  # skip `timeout <duration>`
            continue
        break
    return tokens[idx:]


def matches_space_bounded_prefix(command: str, allowed_prefix: str) -> bool:
    """Match command against prefix with strict word/space boundary (prevents `ls*` matching `lsof`)."""
    cmd = command.strip()
    pref = allowed_prefix.strip()
    if not pref:
        return False
    return cmd == pref or cmd.startswith(pref + " ")


class ShellAstGuard:
    """Fail-closed shell command analyzer with compound splitting, wrapper unwrapping & prefix allowlist."""

    def __init__(
        self,
        *,
        allowed_read_prefixes: Sequence[str] = (
            "ls",
            "pwd",
            "cat",
            "head",
            "tail",
            "wc",
            "rg",
            "grep",
            "find",
            "git status",
            "git diff",
            "git log",
            "pytest",
        ),
        deny_network_tools: bool = True,
    ) -> None:
        self._allowed = tuple(p.strip() for p in allowed_read_prefixes if p.strip())
        self._deny_network_tools = deny_network_tools

    def evaluate(self, command: str) -> ShellGuardResult:
        raw = command.strip()
        if not raw:
            return ShellGuardResult(ShellDecision.DENY, "EMPTY_SHELL_COMMAND")
        if _FORBIDDEN_SUBSHELL_RE.search(raw):
            return ShellGuardResult(ShellDecision.DENY, "SUBSHELL_SUBSTITUTION_FORBIDDEN")

        subcommands = split_compound_shell(raw)
        if not subcommands:
            return ShellGuardResult(ShellDecision.DENY, "EMPTY_SUBCOMMANDS")

        needs_approval = False
        for sub in subcommands:
            for code, pat in _DEFAULT_DENY_PATTERNS:
                if pat.search(sub):
                    return ShellGuardResult(ShellDecision.DENY, code, tuple(subcommands))
            try:
                tokens = shlex.split(sub)
            except ValueError:
                return ShellGuardResult(ShellDecision.DENY, "UNBALANCED_SHELL_QUOTES", tuple(subcommands))
            unwrapped = _unwrap_tokens(tokens)
            if not unwrapped:
                return ShellGuardResult(ShellDecision.DENY, "EMPTY_UNWRAPPED_COMMAND", tuple(subcommands))
            exe = unwrapped[0].rsplit("/", 1)[-1]
            if exe in _SHELL_INTERPRETERS and any(flag in unwrapped[1:] for flag in ("-c", "-lc")):
                return ShellGuardResult(
                    ShellDecision.DENY,
                    f"NESTED_SHELL_EXEC_FORBIDDEN:{exe}",
                    tuple(subcommands),
                )
            if self._deny_network_tools and exe in ("curl", "wget", "nc", "ncat", "ssh", "scp"):
                return ShellGuardResult(
                    ShellDecision.DENY,
                    f"NETWORK_EXFIL_BINARY_FORBIDDEN:{exe}",
                    tuple(subcommands),
                )
            normalized = " ".join(unwrapped)
            if not any(matches_space_bounded_prefix(normalized, p) for p in self._allowed):
                needs_approval = True

        if needs_approval:
            return ShellGuardResult(
                ShellDecision.REQUIRE_APPROVAL,
                "COMMAND_OUTSIDE_READONLY_ALLOWLIST",
                tuple(subcommands),
            )
        return ShellGuardResult(ShellDecision.ALLOW, "ALLOWED_READONLY_PREFIX", tuple(subcommands))
