"""Slot 4: OPA (Local + HTTP/Shadow), Shell AST, 0-1000 Trust Ladder, JCS+Ed25519 Receipts & Kill Switch."""

from __future__ import annotations

import base64
import json
import re
import shlex
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from meowcore.governance import StandardKillSwitchController, StandardKillSwitchLevel
from meowcore.security import resolve_contained_path
from meowcore.shell_guard import ShellAstGuard as _CoreShellAstGuard
from meowcore.shell_guard import ShellDecision as _CoreShellDecision
from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import (
    ApprovalRequiredError,
    PolicyDeniedError,
    ReceiptVerificationError,
)
from meowflow.domain.models import PermissionTier, Principal
from meowflow.domain.ports import (
    ClockPort,
    SystemClock,
    canonical_json_bytes,
    sha256_hex,
)
from meowflow.harness.bus import BaseCapability
from meowflow.harness.context import ModelRequest, RunContext, ToolExecutionRequest


class KillSwitchLevel(StrEnum):
    """3-tier dynamic runtime kill controls."""

    NORMAL = "normal"
    TOOL_SHEDDING = "tool_shedding"  # hot-disable L1/L2 writes; keep L0 reads alive
    HUMAN_FALLBACK = "human_fallback"  # degrade to static/human
    GLOBAL_KILL = "global_kill"  # immediate full stop


class RuntimeControlPlane:
    """Thread/async-safe 3-tier Kill Switch backed by `meowcore.governance.StandardKillSwitchController`."""

    _TO_STD: dict[KillSwitchLevel, StandardKillSwitchLevel] = {
        KillSwitchLevel.NORMAL: StandardKillSwitchLevel.NORMAL,
        KillSwitchLevel.TOOL_SHEDDING: StandardKillSwitchLevel.TOOL_SHEDDING,
        KillSwitchLevel.HUMAN_FALLBACK: StandardKillSwitchLevel.DEGRADED_READ_ONLY,
        KillSwitchLevel.GLOBAL_KILL: StandardKillSwitchLevel.GLOBAL_KILL,
    }

    def __init__(self) -> None:
        self.level: KillSwitchLevel = KillSwitchLevel.NORMAL
        self.shed_tools: set[str] = set()
        self.reason: str = ""
        self._controller = StandardKillSwitchController()

    @property
    def standard_level(self) -> StandardKillSwitchLevel:
        return self._TO_STD[self.level]

    def set_level(self, level: KillSwitchLevel, *, reason: str = "") -> None:
        self.level = level
        self.reason = reason
        self._controller.update(level=self._TO_STD[level], reason=reason)

    def shed_tool(self, tool_name: str) -> None:
        self.shed_tools.add(tool_name)

    def restore_all(self) -> None:
        self.level = KillSwitchLevel.NORMAL
        self.shed_tools.clear()
        self.reason = ""
        self._controller.update(level=StandardKillSwitchLevel.NORMAL, reason="restore_all")

    def assert_model_allowed(self) -> None:
        if self.level == KillSwitchLevel.GLOBAL_KILL:
            raise PolicyDeniedError(
                f"Global Kill Switch active: {self.reason or 'emergency halt'}",
                rule_id="GLOBAL_KILL_SWITCH",
            )
        if self.level == KillSwitchLevel.HUMAN_FALLBACK:
            raise PolicyDeniedError(
                f"Human fallback mode active: {self.reason or 'routed to human operator'}",
                rule_id="HUMAN_FALLBACK_ACTIVE",
            )

    def assert_tool_allowed(self, tool_name: str, tier: PermissionTier) -> None:
        self.assert_model_allowed()
        if tool_name in self.shed_tools:
            raise PolicyDeniedError(
                f"Tool '{tool_name}' is currently shed by RuntimeControlPlane",
                rule_id="TOOL_SHED",
            )
        if self.level == KillSwitchLevel.TOOL_SHEDDING and tier != PermissionTier.L0_READ:
            raise PolicyDeniedError(
                f"Tool Capability Shedding active: write tool '{tool_name}' ({tier.value}) disabled; L0 reads remain available.",
                rule_id="TOOL_CAPABILITY_SHEDDING",
            )


class TrustBand(StrEnum):
    TRUSTED = "trusted"  # 900-1000
    STANDARD = "standard"  # 700-899
    PROBATION = "probation"  # 500-699
    RESTRICTED = "restricted"  # 300-499
    SUSPENDED = "suspended"  # <300


class TrustLadder:
    """Dynamic 0-1000 behavioral trust score scoped per (tenant_id, user_id)."""

    def __init__(self, initial_scores: dict[str | tuple[str, str], int] | None = None) -> None:
        self._scores: dict[tuple[str, str], int] = {}
        self._legacy_scores: dict[str, int] = {}
        for k, v in (initial_scores or {}).items():
            if isinstance(k, tuple):
                self._scores[k] = v
            else:
                self._legacy_scores[k] = v

    def score_of(self, principal: Principal) -> int:
        key = (principal.tenant_id, principal.user_id)
        if key in self._scores:
            return self._scores[key]
        if principal.user_id in self._legacy_scores:
            return self._legacy_scores[principal.user_id]
        return principal.trust_score

    def band_of(self, principal: Principal) -> TrustBand:
        score = self.score_of(principal)
        if score >= 900:
            return TrustBand.TRUSTED
        if score >= 700:
            return TrustBand.STANDARD
        if score >= 500:
            return TrustBand.PROBATION
        if score >= 300:
            return TrustBand.RESTRICTED
        return TrustBand.SUSPENDED

    def penalize(self, principal: Principal, delta: int = 100) -> int:
        next_score = max(0, self.score_of(principal) - abs(delta))
        self._scores[(principal.tenant_id, principal.user_id)] = next_score
        return next_score

    def reward(self, principal: Principal, delta: int = 20) -> int:
        next_score = min(1000, self.score_of(principal) + abs(delta))
        self._scores[(principal.tenant_id, principal.user_id)] = next_score
        return next_score

    def assert_permitted(self, principal: Principal, tier: PermissionTier) -> None:
        band = self.band_of(principal)
        if band == TrustBand.SUSPENDED:
            raise PolicyDeniedError(
                f"Principal '{principal.user_id}' trust score < 300 (SUSPENDED)",
                rule_id="TRUST_SUSPENDED",
            )
        if band == TrustBand.RESTRICTED and tier != PermissionTier.L0_READ:
            raise PolicyDeniedError(
                f"Principal '{principal.user_id}' is RESTRICTED (score={self.score_of(principal)}); write tools blocked.",
                rule_id="TRUST_RESTRICTED",
            )


class PolicyAction(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: PolicyAction
    rule_id: str
    reason: str
    bypass_immune: bool = False


_PROTECTED_GLOBS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "id_rsa*",
    ".git",
    ".git/*",
    "**/.git/**",
)

_FORBIDDEN_VERBS: frozenset[str] = frozenset({"sudo", "mkfs", "dd", "shutdown", "reboot", "chmod"})
_DESTRUCTIVE_VERBS: frozenset[str] = frozenset({"rm", "del", "rmdir", "sed"})
_READONLY_VERBS: frozenset[str] = frozenset({"ls", "cat", "head", "tail", "wc", "pwd", "echo", "rg", "grep"})


def assert_path_contained(root: Path, candidate: str | Path) -> Path:
    """Canonical symlink-resolving path containment check delegated to `meowcore.security.resolve_contained_path`."""
    try:
        return resolve_contained_path(root, str(candidate))
    except (ValueError, PermissionError) as exc:
        raise PolicyDeniedError(
            f"Path traversal blocked: '{candidate}' escapes workspace root",
            rule_id="PATH_ESCAPE_DENY",
        ) from exc


def is_protected_path(path_text: str, extra_globs: tuple[str, ...] = ()) -> bool:
    normalized = path_text.strip().strip("\"'").replace("\\", "/").lower()
    basename = Path(normalized).name
    for glob in (*_PROTECTED_GLOBS, *extra_globs):
        low_glob = glob.lower()
        if fnmatch(normalized, low_glob) or fnmatch(basename, low_glob) or "/.git/" in f"/{normalized}/":
            return True
    return False


_SHELL_ENV_VAR_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]*\})")
_SHELL_BRACE_RE = re.compile(r"\{[^}]*,[^}]*\}")
_SHELL_GLOB_CHARS = frozenset({"*", "?", "["})


class ShellAstGuard:
    """Hardened structural compound-command parser blocking &, ANSI-C, redirects, globs, wrappers & sed -i."""

    def __init__(
        self,
        *,
        allowed_prefixes: tuple[str, ...] = (),
        workspace_root: Path | None = None,
        extra_protected_globs: tuple[str, ...] = (),
        denied_command_patterns: tuple[re.Pattern[str], ...] = (),
    ) -> None:
        self.allowed_prefixes = allowed_prefixes
        self.workspace_root = workspace_root
        self.extra_protected_globs = extra_protected_globs
        self.denied_command_patterns = denied_command_patterns

    def split_compound_segments(self, command: str) -> list[str]:
        """Split compound shell command on ;, &&, ||, &, |, newline while handling backslash escapes."""
        segments: list[str] = []
        buf: list[str] = []
        in_single = False
        in_double = False
        i = 0
        n = len(command)
        while i < n:
            ch = command[i]
            if ch == "\\" and not in_single:
                # Preserve escaped character so \" inside double quotes doesn't desync quote state!
                buf.append(ch)
                if i + 1 < n:
                    buf.append(command[i + 1])
                    i += 2
                else:
                    i += 1
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                buf.append(ch)
                i += 1
            elif ch == '"' and not in_single:
                in_double = not in_double
                buf.append(ch)
                i += 1
            elif not in_single and not in_double:
                two = command[i : i + 2]
                if two in ("&&", "||"):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append(seg)
                    buf.clear()
                    i += 2
                    continue
                if ch in (";", "|", "&", "\n"):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append(seg)
                    buf.clear()
                    i += 1
                    continue
                buf.append(ch)
                i += 1
            else:
                buf.append(ch)
                i += 1
        tail = "".join(buf).strip()
        if tail:
            segments.append(tail)
        return segments

    @staticmethod
    def _unwrap_command_tokens(tokens: list[str]) -> list[str]:
        """Recursively unwrap leading VAR=val assignments and env/exec/command/timeout/nohup wrappers."""
        cur = list(tokens)
        for _ in range(8):
            idx = 0
            while idx < len(cur) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*", cur[idx]):
                idx += 1
            cur = cur[idx:]
            if not cur:
                return []
            head = Path(cur[0]).name.lower()
            if head == "nohup":
                cur = cur[1:]
                continue
            if head == "command":
                j = 1
                while j < len(cur) and cur[j].startswith("-"):
                    if cur[j] == "--":
                        j += 1
                        break
                    j += 1
                cur = cur[j:]
                continue
            if head == "exec":
                j = 1
                while j < len(cur) and cur[j].startswith("-"):
                    opt = cur[j]
                    if opt == "--":
                        j += 1
                        break
                    if opt == "-a" and j + 1 < len(cur):
                        j += 2
                        continue
                    j += 1
                cur = cur[j:]
                continue
            if head == "env":
                j = 1
                while j < len(cur):
                    tok = cur[j]
                    if tok == "--":
                        j += 1
                        break
                    if tok.startswith("-"):
                        # Handle -u VAR, -S CMD, -C DIR, or bundled flags like -iu VAR / -iS CMD
                        if tok in ("-u", "-C", "--unset", "--chdir") and j + 1 < len(cur):
                            j += 2
                            continue
                        if tok in ("-S", "--split-string") and j + 1 < len(cur):
                            split_part = shlex.split(cur[j + 1])
                            cur = split_part + cur[j + 2 :]
                            j = 0
                            break
                        if tok.startswith("-") and "S" in tok[1:] and j + 1 < len(cur):
                            split_part = shlex.split(cur[j + 1])
                            cur = split_part + cur[j + 2 :]
                            j = 0
                            break
                        if tok.startswith("-") and "u" in tok[1:] and j + 1 < len(cur):
                            j += 2
                            continue
                        j += 1
                        continue
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*", tok):
                        j += 1
                        continue
                    break
                cur = cur[j:]
                continue
            if head == "timeout":
                j = 1
                while j < len(cur) and cur[j].startswith("-"):
                    if cur[j] in ("-s", "-k", "--signal", "--kill-after") and j + 1 < len(cur):
                        j += 2
                        continue
                    j += 1
                # Skip duration positional argument
                if j < len(cur):
                    j += 1
                cur = cur[j:]
                continue
            break
        return cur

    @staticmethod
    def _has_sed_inplace(args: list[str]) -> bool:
        for a in args:
            if a == "--in-place" or a.startswith("--in-place="):
                return True
            if a.startswith("-") and not a.startswith("--") and "i" in a[1:]:
                return True
        return False

    def inspect_command(self, command: str) -> PolicyDecision:
        # Delegate shared high-risk git/destructive AST guards to MeowCore (`git reset --hard`, `git checkout --`, etc.)
        core_res = _CoreShellAstGuard().evaluate(command)
        if core_res.decision == _CoreShellDecision.DENY and core_res.reason in (
            "DESTRUCTIVE_GIT_RESET_HARD",
            "DESTRUCTIVE_GIT_CHECKOUT_DISCARD",
            "DESTRUCTIVE_GIT_CLEAN_FD",
        ):
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id=core_res.reason,
                reason=core_res.reason,
                bypass_immune=True,
            )
        for pat in self.denied_command_patterns:
            if pat.search(command) is not None:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="HOOK_COMMAND_PATTERN_DENY",
                    reason=f"Command matched denied hook pattern '{pat.pattern}'.",
                    bypass_immune=True,
                )
        if "$(" in command or "`" in command or "<(" in command or ">(" in command:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="SHELL_SUBSHELL_DENY",
                reason="Command or process substitution ($(...), <(...), >(...), backticks) is forbidden.",
                bypass_immune=True,
            )
        if "$'" in command:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="SHELL_ANSIC_QUOTE_DENY",
                reason="ANSI-C $'...' quoting is forbidden in governed shell commands.",
                bypass_immune=True,
            )
        # Block unquoted output/input redirections (both spaced and adjacent like foo>bar or <secret)
        if re.search(r"[<>]", command):
            # Verify whether < or > occurs outside quotes
            in_s = False
            in_d = False
            i = 0
            while i < len(command):
                c = command[i]
                if c == "\\" and not in_s:
                    i += 2
                    continue
                if c == "'" and not in_d:
                    in_s = not in_s
                elif c == '"' and not in_s:
                    in_d = not in_d
                elif not in_s and not in_d and c in ("<", ">"):
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="SHELL_REDIRECT_DENY",
                        reason="Shell redirection (< or >) is forbidden; use controlled workspace file tools.",
                        bypass_immune=True,
                    )
                i += 1
        if _SHELL_ENV_VAR_RE.search(command) or _SHELL_BRACE_RE.search(command):
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="SHELL_EXPANSION_DENY",
                reason="Shell variable ($VAR) or brace ({a,b}) expansion is forbidden.",
                bypass_immune=True,
            )

        segments = self.split_compound_segments(command)
        if not segments:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="SHELL_EMPTY",
                reason="Empty command rejected.",
            )

        verdicts: list[PolicyDecision] = []
        for raw_seg in segments:
            # Strip enclosing subshell parens `(...)` so `(rm -rf /)` still evaluates inner verb as DENY!
            seg = raw_seg.strip()
            if seg.startswith("(") or seg.endswith(")"):
                seg = seg.strip("() \t")
            try:
                tokens = shlex.split(seg)
            except ValueError:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="SHELL_PARSE_ERROR",
                    reason="Malformed/unclosed shell quotes rejected fail-closed.",
                    bypass_immune=True,
                )
            if not tokens:
                continue
            try:
                unwrapped = self._unwrap_command_tokens(tokens)
            except ValueError:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="SHELL_PARSE_ERROR",
                    reason="Malformed wrapper arguments rejected fail-closed.",
                    bypass_immune=True,
                )
            if not unwrapped:
                continue
            verb = Path(unwrapped[0]).name.lower()
            args = unwrapped[1:]

            # Protected path, glob, and workspace containment inspection on ALL arguments!
            for arg in args:
                if is_protected_path(arg, extra_globs=self.extra_protected_globs):
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="PROTECTED_PATH_IN_SHELL",
                        reason=f"Shell command references protected path '{arg}'.",
                        bypass_immune=True,
                    )
                if any(ch in arg for ch in _SHELL_GLOB_CHARS) and not arg.startswith("-"):
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="SHELL_GLOB_DENY",
                        reason=f"Shell glob wildcard '{arg}' forbidden (could expand protected files).",
                        bypass_immune=True,
                    )
                if (
                    self.workspace_root is not None
                    and not arg.startswith("-")
                    and ("/" in arg or arg.startswith((".", "~")))
                ):
                    try:
                        assert_path_contained(self.workspace_root, arg)
                    except PolicyDeniedError:
                        return PolicyDecision(
                            action=PolicyAction.DENY,
                            rule_id="PATH_ESCAPE_DENY",
                            reason=f"Shell path argument '{arg}' escapes workspace root.",
                            bypass_immune=True,
                        )

            if verb in _FORBIDDEN_VERBS:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="FORBIDDEN_SHELL_VERB",
                    reason=f"Forbidden privileged/destructive verb '{verb}'.",
                    bypass_immune=True,
                )
            if verb == "rg" and any(a in ("--pre", "--pre-glob") or a.startswith(("--pre=", "--pre-glob=")) for a in args):
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="RG_PREPROCESSOR_DENY",
                    reason="ripgrep --pre/--pre-glob executes arbitrary commands and is forbidden.",
                    bypass_immune=True,
                )
            if verb == "sed" and self._has_sed_inplace(args):
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="SED_INPLACE_DENY",
                    reason="In-place 'sed -i/--in-place' bypasses controlled file editor.",
                    bypass_immune=True,
                )
            if verb == "rm":
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="SHELL_RM_DENY",
                    reason="Shell 'rm' is forbidden; use controlled workspace delete with approval.",
                    bypass_immune=True,
                )
            if verb in _DESTRUCTIVE_VERBS:
                verdicts.append(
                    PolicyDecision(
                        action=PolicyAction.ASK,
                        rule_id="SHELL_MUTATING_ASK",
                        reason=f"Potentially mutating verb '{verb}' requires explicit approval.",
                    )
                )
            elif verb in _READONLY_VERBS or any(
                seg == pref or seg.startswith(f"{pref} ") for pref in self.allowed_prefixes
            ):
                verdicts.append(
                    PolicyDecision(
                        action=PolicyAction.ALLOW,
                        rule_id="SHELL_READONLY_ALLOW",
                        reason=f"Read-only verb '{verb}' allowed.",
                    )
                )
            else:
                verdicts.append(
                    PolicyDecision(
                        action=PolicyAction.ASK,
                        rule_id="SHELL_UNKNOWN_VERB_ASK",
                        reason=f"Unclassified shell verb '{verb}' defaults to ASK (fail-closed).",
                    )
                )

        # Compound aggregation rule: ANY DENY -> DENY; ANY ASK -> ASK; ALL ALLOW -> ALLOW.
        for v in verdicts:
            if v.action == PolicyAction.DENY:
                return v
        for v in verdicts:
            if v.action == PolicyAction.ASK:
                return v
        return PolicyDecision(
            action=PolicyAction.ALLOW,
            rule_id="SHELL_ALL_ALLOW",
            reason="All compound segments permitted.",
        )


class LocalRulePolicyEngine:
    """Zero-external-dependency deterministic policy engine (deny > ask > allow + ConSecA + non-interactive)."""

    def __init__(
        self,
        *,
        shell_guard: ShellAstGuard | None = None,
        deny_tools: frozenset[str] = frozenset({"drop_table", "flush_all", "delete_tenant"}),
        ask_tools: frozenset[str] = frozenset(
            {"approve_project_discount", "commit_project_order", "issue_refund"}
        ),
        interactive: bool = True,
        workspace_root: Path | None = None,
    ) -> None:
        self.shell_guard = shell_guard or ShellAstGuard(workspace_root=workspace_root)
        self.deny_tools = set(deny_tools)
        self.ask_tools = set(ask_tools)
        self.interactive = interactive
        self.workspace_root = workspace_root

    @classmethod
    def from_hook_config(
        cls,
        config_path: Path,
        *,
        interactive: bool = True,
        workspace_root: Path | None = None,
    ) -> LocalRulePolicyEngine:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        ask_tools: set[str] = set()
        deny_tools: set[str] = set()
        extra_globs: list[str] = []
        cmd_patterns: list[re.Pattern[str]] = []
        for rule in raw.get("rules", []):
            action = rule.get("action")
            for t in rule.get("tool_names", []):
                if action == "ask":
                    ask_tools.add(str(t))
                elif action == "deny":
                    deny_tools.add(str(t))
            for g in rule.get("protected_path_globs", []):
                extra_globs.append(str(g))
            if action == "deny":
                for p in rule.get("command_patterns", []):
                    cmd_patterns.append(re.compile(str(p), re.IGNORECASE))
        return cls(
            shell_guard=ShellAstGuard(
                workspace_root=workspace_root,
                extra_protected_globs=tuple(extra_globs),
                denied_command_patterns=tuple(cmd_patterns),
            ),
            deny_tools=frozenset(deny_tools),
            ask_tools=frozenset(ask_tools),
            interactive=interactive,
            workspace_root=workspace_root,
        )

    def evaluate(
        self,
        *,
        tool_req: ToolExecutionRequest,
        principal: Principal,
        conseca_allowed_tools: frozenset[str] | None = None,
    ) -> PolicyDecision:
        name = tool_req.call.name
        tier = tool_req.spec.permission_tier
        args = tool_req.call.arguments

        # 1. Hard L3 / explicit deny gate
        if tier == PermissionTier.L3_FORBIDDEN or name in self.deny_tools:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="L3_FORBIDDEN_DENY",
                reason=f"Tool '{name}' is unconditionally denied.",
                bypass_immune=True,
            )

        # 2. Effective Perms = User Perms ∩ Agent Toolset (viewer cannot execute write tools)
        if tier != PermissionTier.L0_READ and "write" not in principal.scopes and "admin" not in principal.roles:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="SCOPE_INTERSECTION_DENY",
                reason=f"Principal '{principal.user_id}' lacks write scope for '{name}'.",
                bypass_immune=True,
            )

        # 3. ConSecA dynamic least-privilege intent filter
        if conseca_allowed_tools is not None and name not in conseca_allowed_tools:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="CONSECA_INTENT_DENY",
                reason=f"Tool '{name}' is outside ConSecA per-turn least-privilege policy.",
            )

        # 4. Path & protected-file guard across arguments (return PolicyDecision(DENY) so TrustLadder/OPA/audit run!)
        for key in ("path", "file_path", "target_path"):
            if key in args and isinstance(args[key], str):
                if is_protected_path(args[key], extra_globs=self.shell_guard.extra_protected_globs):
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="PROTECTED_PATH_DENY",
                        reason=f"Protected path '{args[key]}' cannot be accessed.",
                        bypass_immune=True,
                    )
                if self.workspace_root is not None:
                    try:
                        assert_path_contained(self.workspace_root, args[key])
                    except PolicyDeniedError as exc:
                        return PolicyDecision(
                            action=PolicyAction.DENY,
                            rule_id=exc.error_code,
                            reason=str(exc),
                            bypass_immune=True,
                        )

        # 5. Shell AST guard for any shell/exec command arguments
        if "command" in args and isinstance(args["command"], str):
            shell_decision = self.shell_guard.inspect_command(args["command"])
            if shell_decision.action != PolicyAction.ALLOW:
                if shell_decision.action == PolicyAction.ASK and not self.interactive:
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="NON_INTERACTIVE_AUTO_DENY",
                        reason=f"Non-interactive run auto-denied ASK: {shell_decision.reason}",
                    )
                return shell_decision

        # 6. L2 / ASK gate (non-interactive auto-denies instead of blocking on stdin!)
        if tier == PermissionTier.L2_HIGH_RISK_WRITE or name in self.ask_tools:
            if not self.interactive:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="NON_INTERACTIVE_L2_DENY",
                    reason=f"Non-interactive run cannot approve L2 tool '{name}' without pre-signed receipt.",
                )
            return PolicyDecision(
                action=PolicyAction.ASK,
                rule_id="L2_APPROVAL_REQUIRED",
                reason=f"High-risk tool '{name}' requires dual-authority approval receipt.",
            )

        return PolicyDecision(
            action=PolicyAction.ALLOW,
            rule_id="LOCAL_POLICY_ALLOW",
            reason=f"Tool '{name}' permitted.",
        )


OpaEvaluatorFn = Callable[[dict[str, Any]], Awaitable[PolicyDecision]]


@dataclass(slots=True)
class OpaShadowDiff:
    tool_name: str
    local_action: PolicyAction
    opa_action: PolicyAction
    opa_rule_id: str


class OpaHttpPolicyAdapter:
    """Standard OPA HTTP/Rego policy adapter supporting callback or real `httpx` HTTP evaluation (shadow/enforce)."""

    def __init__(
        self,
        *,
        mode: Literal["shadow", "enforce"] = "shadow",
        opa_url: str = "http://127.0.0.1:8181/v1/data/meowflow/authz",
        evaluator: OpaEvaluatorFn | None = None,
        enable_http: bool = False,
        http_timeout_seconds: float = 3.0,
        http_transport: Any | None = None,
    ) -> None:
        self.mode = mode
        self.opa_url = opa_url
        self._evaluator = evaluator
        self._enable_http = enable_http or (http_transport is not None)
        self._http_timeout_seconds = max(0.5, float(http_timeout_seconds))
        self._http_transport = http_transport
        self.shadow_diffs: deque[OpaShadowDiff] = deque(maxlen=512)

    async def _evaluate_via_http(self, opa_input: dict[str, Any]) -> PolicyDecision:
        import importlib

        try:
            httpx_mod: Any = importlib.import_module("httpx")
        except ImportError:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="OPA_HTTPX_MISSING",
                reason="httpx not installed for OPA HTTP evaluation; failing closed.",
                bypass_immune=True,
            )
        try:
            async with httpx_mod.AsyncClient(
                timeout=self._http_timeout_seconds,
                transport=self._http_transport,
            ) as client:
                resp = await client.post(self.opa_url, json={"input": opa_input})
            if resp.status_code != 200:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="OPA_HTTP_STATUS_ERROR",
                    reason=f"OPA returned HTTP {resp.status_code}; failing closed.",
                    bypass_immune=True,
                )
            body = resp.json()
            result = body.get("result") if isinstance(body, dict) else None
            if isinstance(result, bool):
                return PolicyDecision(
                    action=PolicyAction.ALLOW if result else PolicyAction.DENY,
                    rule_id="OPA_HTTP_BOOL",
                    reason="OPA boolean policy decision.",
                )
            if isinstance(result, dict):
                raw_action = str(result.get("action") or ("allow" if result.get("allow") is True else "deny")).lower()
                action_map = {
                    "allow": PolicyAction.ALLOW,
                    "ask": PolicyAction.ASK,
                    "require_approval": PolicyAction.ASK,
                    "deny": PolicyAction.DENY,
                }
                return PolicyDecision(
                    action=action_map.get(raw_action, PolicyAction.DENY),
                    rule_id=str(result.get("rule_id") or "OPA_HTTP_POLICY"),
                    reason=str(result.get("reason") or f"OPA HTTP decision={raw_action}"),
                )
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="OPA_HTTP_EMPTY_RESULT",
                reason="OPA response missing decision result; failing closed.",
                bypass_immune=True,
            )
        except Exception as exc:  # noqa: BLE001
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="OPA_HTTP_FAIL_CLOSED",
                reason=f"OPA HTTP evaluation failed ({type(exc).__name__}); failing closed.",
                bypass_immune=True,
            )

    async def evaluate_with_local(
        self,
        *,
        ctx: RunContext[Any],
        local_decision: PolicyDecision,
        opa_input: dict[str, Any],
    ) -> PolicyDecision:
        if self._evaluator is not None:
            opa_decision = await self._evaluator(opa_input)
        elif self._enable_http:
            opa_decision = await self._evaluate_via_http(opa_input)
        else:
            if self.mode == "enforce":
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="OPA_ENFORCE_UNCONFIGURED",
                    reason="OPA enforce mode active without configured evaluator; failing closed.",
                    bypass_immune=True,
                )
            return local_decision
        if self.mode == "shadow":
            if opa_decision.action != local_decision.action:
                diff = OpaShadowDiff(
                    tool_name=str(opa_input.get("tool_name", "")),
                    local_action=local_decision.action,
                    opa_action=opa_decision.action,
                    opa_rule_id=opa_decision.rule_id,
                )
                self.shadow_diffs.append(diff)
                ctx.emit_event(
                    "opa_shadow_diff",
                    {
                        "tool_name": diff.tool_name,
                        "local_action": diff.local_action.value,
                        "opa_action": diff.opa_action.value,
                        "opa_rule_id": diff.opa_rule_id,
                    },
                )
            return local_decision
        # In enforce mode, bypass_immune local DENY still wins!
        if local_decision.bypass_immune and local_decision.action == PolicyAction.DENY:
            return local_decision
        return opa_decision


class SignedReceipt(BaseModel):
    """IETF draft-farley-acta-signed-receipts JCS (RFC 8785) + Ed25519 (RFC 8032) receipt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    receipt_type: Literal["human.approval.v1", "agent.action.v1"]
    receipt_id: str = Field(min_length=1)
    key_id: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    action_digest: str = Field(min_length=64, max_length=64)
    idempotency_key: str = Field(min_length=1)
    issued_at_utc: datetime
    expires_at_utc: datetime
    parent_approval_ref: str | None = None
    previous_receipt_hash: str = ""
    signature_b64: str = Field(min_length=1)
    # Explicitly ignored by verifier to prove immunity against forged inline keys!
    inline_public_key_b64: str | None = None

    def canonical_signable_bytes(self) -> bytes:
        payload = {
            "receipt_type": self.receipt_type,
            "receipt_id": self.receipt_id,
            "key_id": self.key_id,
            "policy_version": self.policy_version,
            "action_digest": self.action_digest,
            "idempotency_key": self.idempotency_key,
            "issued_at_utc": self.issued_at_utc.isoformat(),
            "expires_at_utc": self.expires_at_utc.isoformat(),
            "parent_approval_ref": self.parent_approval_ref,
            "previous_receipt_hash": self.previous_receipt_hash,
        }
        return canonical_json_bytes(payload)

    def receipt_hash(self) -> str:
        return sha256_hex(self.canonical_signable_bytes() + self.signature_b64.encode("utf-8"))


@dataclass(slots=True)
class PinnedKeyRegistry:
    """Out-of-band Pinned Key Registry separating APPROVER_KEYS from AGENT_KEYS."""

    approver_keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)
    agent_keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)

    def register_approver_key(self, key_id: str, public_key: Ed25519PublicKey) -> None:
        self.approver_keys[key_id] = public_key

    def register_agent_key(self, key_id: str, public_key: Ed25519PublicKey) -> None:
        self.agent_keys[key_id] = public_key


def sign_receipt(
    *,
    private_key: Ed25519PrivateKey,
    receipt_type: Literal["human.approval.v1", "agent.action.v1"],
    receipt_id: str,
    key_id: str,
    policy_version: str,
    action_digest: str,
    idempotency_key: str,
    issued_at_utc: datetime,
    ttl_seconds: float = 300.0,
    parent_approval_ref: str | None = None,
    previous_receipt_hash: str = "",
) -> SignedReceipt:
    unsigned = SignedReceipt(
        receipt_type=receipt_type,
        receipt_id=receipt_id,
        key_id=key_id,
        policy_version=policy_version,
        action_digest=action_digest,
        idempotency_key=idempotency_key,
        issued_at_utc=issued_at_utc,
        expires_at_utc=issued_at_utc + timedelta(seconds=ttl_seconds),
        parent_approval_ref=parent_approval_ref,
        previous_receipt_hash=previous_receipt_hash,
        signature_b64="pending",
    )
    sig = private_key.sign(unsigned.canonical_signable_bytes())
    return unsigned.model_copy(update={"signature_b64": base64.b64encode(sig).decode("ascii")})


class DualAuthorityReceiptVerifier:
    """Verifies dual-authority Ed25519 chains strictly against out-of-band PinnedKeyRegistry."""

    def __init__(
        self,
        *,
        registry: PinnedKeyRegistry,
        expected_policy_version: str = "1.0",
        clock: ClockPort | None = None,
    ) -> None:
        self.registry = registry
        self.expected_policy_version = expected_policy_version
        self._clock = clock or SystemClock()
        self._consumed_idempotency_keys: set[str] = set()

    def _verify_single(
        self,
        receipt: SignedReceipt,
        *,
        expected_type: Literal["human.approval.v1", "agent.action.v1"],
        expected_action_digest: str,
    ) -> None:
        if receipt.receipt_type != expected_type:
            raise ReceiptVerificationError(
                f"Expected receipt_type='{expected_type}', got '{receipt.receipt_type}'",
                error_code="RECEIPT_TYPE_MISMATCH",
            )
        if receipt.policy_version != self.expected_policy_version:
            raise ReceiptVerificationError(
                f"Stale policy_version '{receipt.policy_version}' != '{self.expected_policy_version}'",
                error_code="STALE_POLICY_VERSION",
            )
        now = self._clock.now_utc()
        if receipt.expires_at_utc <= now:
            raise ReceiptVerificationError(
                f"Receipt '{receipt.receipt_id}' expired at {receipt.expires_at_utc.isoformat()}",
                error_code="RECEIPT_EXPIRED",
            )
        if receipt.action_digest != expected_action_digest:
            raise ReceiptVerificationError(
                "Action digest substitution detected: receipt digest does not match execution payload.",
                error_code="ACTION_DIGEST_MISMATCH",
            )
        # Strict trust anchor: ONLY look up pinned registry matching role (blocks Confused Deputy & forged inline keys!)
        key_pool = (
            self.registry.approver_keys
            if expected_type == "human.approval.v1"
            else self.registry.agent_keys
        )
        pinned_key = key_pool.get(receipt.key_id)
        if pinned_key is None:
            raise ReceiptVerificationError(
                f"Key '{receipt.key_id}' is not pinned in {expected_type} registry (forged or Confused Deputy rejected).",
                error_code="UNPINNED_OR_CONFUSED_KEY",
            )
        try:
            sig_bytes = base64.b64decode(receipt.signature_b64, validate=True)
            pinned_key.verify(sig_bytes, receipt.canonical_signable_bytes())
        except (ValueError, InvalidSignature) as exc:
            raise ReceiptVerificationError(
                f"Ed25519 signature verification failed for receipt '{receipt.receipt_id}'",
                error_code="INVALID_SIGNATURE",
            ) from exc

    def verify_and_consume_pair(
        self,
        *,
        approval_receipt: SignedReceipt,
        action_receipt: SignedReceipt,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> None:
        expected_digest = sha256_hex({"tool_name": tool_name, "arguments": arguments})
        self._verify_single(
            approval_receipt,
            expected_type="human.approval.v1",
            expected_action_digest=expected_digest,
        )
        self._verify_single(
            action_receipt,
            expected_type="agent.action.v1",
            expected_action_digest=expected_digest,
        )
        if action_receipt.parent_approval_ref != approval_receipt.receipt_id:
            raise ReceiptVerificationError(
                "agent.action.v1 parent_approval_ref does not match human.approval.v1 receipt_id",
                error_code="BROKEN_APPROVAL_CHAIN",
            )
        if action_receipt.idempotency_key != approval_receipt.idempotency_key:
            raise ReceiptVerificationError(
                "Idempotency key mismatch between approval and action receipts",
                error_code="IDEMPOTENCY_KEY_MISMATCH",
            )
        if action_receipt.idempotency_key in self._consumed_idempotency_keys:
            raise ReceiptVerificationError(
                f"Receipt idempotency_key '{action_receipt.idempotency_key}' already consumed (replay blocked).",
                error_code="RECEIPT_REPLAY",
            )
        self._consumed_idempotency_keys.add(action_receipt.idempotency_key)


class PolicyAuthzCapability(BaseCapability):
    """Slot 6: Unified Kill Switch, Trust Ladder, Local+OPA(Shadow/Enforce), Shell AST & Dual-Authority Gate."""

    capability_id = "policy_authz"
    runs_after = (
        "observability",
        "budget_and_loop",
        "security_guardrails",
        "context_compaction",
        "gateway_resilience",
    )
    runs_before = ("verifier_gate",)

    def __init__(
        self,
        *,
        control_plane: RuntimeControlPlane | None = None,
        trust_ladder: TrustLadder | None = None,
        local_engine: LocalRulePolicyEngine | None = None,
        opa_adapter: OpaHttpPolicyAdapter | None = None,
        receipt_verifier: DualAuthorityReceiptVerifier | None = None,
    ) -> None:
        self.control_plane = control_plane or RuntimeControlPlane()
        self.trust_ladder = trust_ladder or TrustLadder()
        self.local_engine = local_engine or LocalRulePolicyEngine()
        self.opa_adapter = opa_adapter
        self.receipt_verifier = receipt_verifier

    async def on_before_model_request(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
    ) -> ModelRequest:
        del ctx
        self.control_plane.assert_model_allowed()
        return request

    async def on_permission_and_hitl(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
    ) -> ToolExecutionRequest:
        """Enforced identically on initial run AND resume_approval (closes TOCTOU)."""
        name = tool_req.call.name
        tier = tool_req.spec.permission_tier

        self.control_plane.assert_tool_allowed(name, tier)
        self.trust_ladder.assert_permitted(ctx.principal, tier)

        conseca_raw = ctx.metadata.get("conseca_allowed_tools")
        conseca_set = frozenset(conseca_raw) if conseca_raw is not None else None
        decision = self.local_engine.evaluate(
            tool_req=tool_req,
            principal=ctx.principal,
            conseca_allowed_tools=conseca_set,
        )

        if self.opa_adapter is not None:
            decision = await self.opa_adapter.evaluate_with_local(
                ctx=ctx,
                local_decision=decision,
                opa_input={
                    "tenant_id": ctx.principal.tenant_id,
                    "user_id": ctx.principal.user_id,
                    "roles": list(ctx.principal.roles),
                    "scopes": list(ctx.principal.scopes),
                    "tool_name": name,
                    "permission_tier": tier.value,
                    "surface": tool_req.surface,
                    "arguments": tool_req.call.arguments,
                },
            )

        if decision.action == PolicyAction.DENY:
            self.trust_ladder.penalize(ctx.principal, delta=50)
            ctx.emit_event(
                "policy_denied",
                {"tool_name": name, "rule_id": decision.rule_id, "surface": tool_req.surface},
            )
            raise PolicyDeniedError(decision.reason, rule_id=decision.rule_id)

        if decision.action == PolicyAction.ASK:
            approval_receipt = tool_req.metadata.get("approval_receipt")
            action_receipt = tool_req.metadata.get("action_receipt")
            if (
                self.receipt_verifier is not None
                and isinstance(approval_receipt, SignedReceipt)
                and isinstance(action_receipt, SignedReceipt)
            ):
                self.receipt_verifier.verify_and_consume_pair(
                    approval_receipt=approval_receipt,
                    action_receipt=action_receipt,
                    tool_name=name,
                    arguments=tool_req.call.arguments,
                )
                ctx.emit_event(
                    "dual_authority_receipt_verified",
                    {"tool_name": name, "approval_id": approval_receipt.receipt_id},
                )
                return tool_req

            digest = sha256_hex({"tool_name": name, "arguments": tool_req.call.arguments})
            ticket_id = ctx.env.id_gen.next_id("apv")
            ctx.emit_event("approval_requested", {"tool_name": name, "ticket_id": ticket_id})
            raise ApprovalRequiredError(
                decision.reason,
                ticket_id=ticket_id,
                action_digest=digest,
            )

        return tool_req
