"""Vehicle 1A: Controlled WorkspaceFS, Model-Aware Edit Router, AST PageRank RepoMap & Git Stash."""

from __future__ import annotations

import ast
import asyncio
import copy
import math
import os
import re
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Literal

from meowcore.security import resolve_contained_path

from meowharness.domain.errors import PolicyDeniedError, TerminalBusinessError
from meowharness.domain.ports import sha256_hex

_PROTECTED_GLOBS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "id_rsa*",
    ".git",
    ".git/*",
    "**/.git/**",
)


def is_protected_path(path_text: str) -> bool:
    normalized = path_text.strip().strip("\"'").replace("\\", "/").lower()
    basename = Path(normalized).name
    for glob in _PROTECTED_GLOBS:
        if fnmatch(normalized, glob) or fnmatch(basename, glob) or "/.git/" in f"/{normalized}/":
            return True
    return False


def assert_path_contained(root: Path, candidate: str | Path) -> Path:
    try:
        return resolve_contained_path(root, str(candidate))
    except (ValueError, PermissionError) as exc:
        raise PolicyDeniedError(
            f"Path traversal blocked: '{candidate}' escapes workspace root.",
            rule_id="PATH_ESCAPE_DENY",
        ) from exc


@dataclass(slots=True)
class ThreadStateFileReadTracker:
    """Persists Read-before-Write mtime watermarks across turns/suspends."""

    read_mtimes_ms: dict[str, int] = field(default_factory=dict)

    def mark_read(self, rel_path: str, mtime_ms: int) -> None:
        self.read_mtimes_ms[rel_path] = mtime_ms

    def assert_read_and_fresh(
        self,
        rel_path: str,
        *,
        current_mtime_ms: int,
        expected_mtime_ms: int | None = None,
    ) -> None:
        if rel_path not in self.read_mtimes_ms:
            raise TerminalBusinessError(
                f"Read-before-Write violated for '{rel_path}'.",
                error_code="READ_BEFORE_WRITE_REQUIRED",
                hint=f"Call read_file('{rel_path}') before modifying it.",
            )
        ref = expected_mtime_ms if expected_mtime_ms is not None else self.read_mtimes_ms[rel_path]
        if current_mtime_ms != ref:
            raise TerminalBusinessError(
                f"Optimistic lock conflict on '{rel_path}': expected mtime {ref}, disk has {current_mtime_ms}.",
                error_code="FILE_MTIME_CONFLICT",
                hint=f"Re-read '{rel_path}' and retry with updated mtime.",
            )


class ModelAwareEditRouter:
    """Mutually exclusive edit tool selection: GPT/Codex -> apply_patch, Claude -> edit_file."""

    @staticmethod
    def select_edit_tool(model_name: str) -> Literal["apply_patch", "edit_file"]:
        lower = model_name.lower()
        if any(k in lower for k in ("gpt", "codex", "o1", "o3", "o4")):
            return "apply_patch"
        return "edit_file"

    @staticmethod
    def assert_mutually_exclusive(tool_names: set[str]) -> None:
        if "apply_patch" in tool_names and "edit_file" in tool_names:
            raise ValueError("Never expose both apply_patch and edit_file simultaneously.")


class LocalWorkspaceFS:
    """O_NOFOLLOW + symlink-safe workspace filesystem with Read-before-Write, fuzzy edit & ReDoS-safe grep."""

    def __init__(
        self,
        root: Path,
        *,
        read_tracker: ThreadStateFileReadTracker | None = None,
        max_read_bytes: int = 2_000_000,
    ) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        self.read_tracker = read_tracker or ThreadStateFileReadTracker()
        self._max_read_bytes = max_read_bytes

    @property
    def root(self) -> Path:
        return self._root

    def _safe_resolve_sync(self, rel_path: str) -> tuple[Path, str]:
        if is_protected_path(rel_path):
            raise PolicyDeniedError(f"Protected path '{rel_path}' blocked.", rule_id="PROTECTED_PATH")
        cand = Path(rel_path)
        if cand.is_absolute():
            # Also check symlinks on every component relative to workspace root for absolute paths
            try:
                rel_cand = cand.relative_to(self._root)
            except ValueError:
                rel_cand = None
            if rel_cand is not None:
                walk = self._root
                for part in rel_cand.parts:
                    if part in ("", "."):
                        continue
                    if part == "..":
                        raise PolicyDeniedError("Parent '..' traversal blocked.", rule_id="PATH_ESCAPE_DENY")
                    walk = walk / part
                    if walk.is_symlink():
                        raise PolicyDeniedError(
                            f"Symlink component blocked in '{rel_path}'.", rule_id="SYMLINK_DENY"
                        )
        else:
            walk = self._root
            for part in cand.parts:
                if part in ("", "."):
                    continue
                if part == "..":
                    raise PolicyDeniedError("Parent '..' traversal blocked.", rule_id="PATH_ESCAPE_DENY")
                walk = walk / part
                if walk.is_symlink():
                    raise PolicyDeniedError(
                        f"Symlink component blocked in '{rel_path}'.", rule_id="SYMLINK_DENY"
                    )
        resolved = assert_path_contained(self._root, cand)
        if resolved.is_symlink():
            raise PolicyDeniedError(f"Symlink target blocked in '{rel_path}'.", rule_id="SYMLINK_DENY")
        rel = resolved.relative_to(self._root).as_posix()
        if is_protected_path(rel):
            raise PolicyDeniedError(f"Protected path '{rel}' blocked.", rule_id="PROTECTED_PATH")
        return resolved, rel

    def _read_nofollow_sync(self, target: Path) -> tuple[bytes, int]:
        fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            st = os.fstat(fd)
            if st.st_size > self._max_read_bytes:
                raise TerminalBusinessError("File exceeds max_read_bytes", error_code="FILE_TOO_LARGE")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                return fh.read(), int(st.st_mtime_ns // 1_000_000)
        finally:
            if fd >= 0:
                os.close(fd)

    def _ls_sync(self, path: str) -> list[str]:
        base = self._root if path in ("", ".") else self._safe_resolve_sync(path)[0]
        if not base.is_dir():
            return []
        items: list[str] = []
        for child in sorted(base.iterdir(), key=lambda p: p.name):
            rel = child.relative_to(self._root).as_posix()
            if child.is_symlink() or is_protected_path(rel):
                continue
            items.append(f"{rel}/" if child.is_dir() else rel)
        return items

    async def ls(self, path: str = ".") -> list[str]:
        return await asyncio.to_thread(self._ls_sync, path)

    def _read_file_sync(self, path: str, offset_line: int, limit_lines: int) -> str:
        target, rel = self._safe_resolve_sync(path)
        raw, mtime_ms = self._read_nofollow_sync(target)
        self.read_tracker.mark_read(rel, mtime_ms)
        lines = raw.decode("utf-8", errors="replace").splitlines()
        start = max(0, offset_line - 1)
        end = min(len(lines), start + max(1, limit_lines))
        header = f"@@ lines {start + 1}-{end} of {len(lines)} | mtime_ms={mtime_ms} @@"
        body = [f"{i + 1}: {lines[i][:5000]}" for i in range(start, end)]
        return "\n".join([header, *body])

    async def read_file(self, path: str, *, offset_line: int = 1, limit_lines: int = 200) -> str:
        return await asyncio.to_thread(self._read_file_sync, path, offset_line, limit_lines)

    def _write_file_sync(
        self, path: str, content: str, expected_mtime_ms: int | None
    ) -> dict[str, Any]:
        target, rel = self._safe_resolve_sync(path)
        if target.exists():
            cur_mtime = int(target.stat().st_mtime_ns // 1_000_000)
            self.read_tracker.assert_read_and_fresh(
                rel, current_mtime_ms=cur_mtime, expected_mtime_ms=expected_mtime_ms
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp_name, target)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise
        new_mtime = int(target.stat().st_mtime_ns // 1_000_000)
        self.read_tracker.mark_read(rel, new_mtime)
        return {"path": rel, "sha256": sha256_hex(content), "mtime_ms": new_mtime}

    async def write_file(
        self, path: str, content: str, *, expected_mtime_ms: int | None = None
    ) -> dict[str, Any]:
        return await asyncio.to_thread(self._write_file_sync, path, content, expected_mtime_ms)

    def _edit_file_sync(
        self, path: str, old_text: str, new_text: str, expected_mtime_ms: int | None
    ) -> dict[str, Any]:
        target, rel = self._safe_resolve_sync(path)
        raw, cur_mtime = self._read_nofollow_sync(target)
        self.read_tracker.assert_read_and_fresh(
            rel, current_mtime_ms=cur_mtime, expected_mtime_ms=expected_mtime_ms
        )
        text = raw.decode("utf-8")
        if text.count(old_text) == 1:
            updated = text.replace(old_text, new_text, 1)
            return self._write_file_sync(rel, updated, expected_mtime_ms=cur_mtime)
        # Tier-2 Aider-style uniform trailing-whitespace normalized fallback
        norm_lines = [ln.rstrip() for ln in text.splitlines()]
        norm_old = [ln.rstrip() for ln in old_text.splitlines()]
        matches: list[int] = []
        if norm_old:
            for idx in range(len(norm_lines) - len(norm_old) + 1):
                if norm_lines[idx : idx + len(norm_old)] == norm_old:
                    matches.append(idx)
        if len(matches) == 1:
            start = matches[0]
            orig_lines = text.splitlines()
            replaced = orig_lines[:start] + new_text.splitlines() + orig_lines[start + len(norm_old) :]
            suffix = "\n" if text.endswith("\n") else ""
            return self._write_file_sync(rel, "\n".join(replaced) + suffix, expected_mtime_ms=cur_mtime)
        raise TerminalBusinessError(
            f"Exact edit requires unique match (found {text.count(old_text)} literal, {len(matches)} normalized) in '{rel}'.",
            error_code="EDIT_MATCH_NOT_UNIQUE",
            hint="Provide more surrounding context lines so old_text uniquely identifies one block.",
        )

    async def edit_file(
        self, path: str, old_text: str, new_text: str, *, expected_mtime_ms: int | None = None
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            self._edit_file_sync, path, old_text, new_text, expected_mtime_ms
        )

    def _apply_patch_sync(
        self,
        path: str,
        unified_diff: str,
        expected_mtime_ms: int | None,
    ) -> dict[str, Any]:
        """Apply a Unified Diff patch to a single workspace file with Read-before-Write mtime check."""
        target, rel = self._safe_resolve_sync(path)
        raw, cur_mtime = self._read_nofollow_sync(target)
        self.read_tracker.assert_read_and_fresh(
            rel, current_mtime_ms=cur_mtime, expected_mtime_ms=expected_mtime_ms
        )
        orig_text = raw.decode("utf-8")
        lines = orig_text.splitlines()
        hunk_re = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")
        diff_lines = unified_diff.splitlines()
        hunks: list[tuple[int, list[str]]] = []
        i = 0
        while i < len(diff_lines):
            m = hunk_re.match(diff_lines[i])
            if m is None:
                i += 1
                continue
            old_start = int(m.group(1))
            i += 1
            body: list[str] = []
            while i < len(diff_lines) and not hunk_re.match(diff_lines[i]) and not diff_lines[i].startswith(("--- ", "+++ ")):
                body.append(diff_lines[i])
                i += 1
            hunks.append((old_start, body))
        if not hunks:
            raise TerminalBusinessError(
                "Unified diff contained no valid @@ hunks.",
                error_code="INVALID_UNIFIED_DIFF",
                hint="Provide standard unified diff hunks starting with `@@ -L,N +L,M @@`.",
            )
        offset = 0
        for old_start, body in hunks:
            old_block = [ln[1:] for ln in body if ln.startswith((" ", "-"))]
            new_block = [ln[1:] for ln in body if ln.startswith((" ", "+"))]
            pos = max(0, old_start - 1 + offset)
            if lines[pos : pos + len(old_block)] != old_block:
                # Tolerant search by stripped context if line numbers shifted slightly
                norm_target = [x.rstrip() for x in old_block]
                found = [
                    idx
                    for idx in range(len(lines) - len(old_block) + 1)
                    if [x.rstrip() for x in lines[idx : idx + len(old_block)]] == norm_target
                ]
                if len(found) != 1:
                    raise TerminalBusinessError(
                        f"Patch hunk at line {old_start} did not match '{rel}'.",
                        error_code="PATCH_HUNK_MISMATCH",
                        hint=f"Re-read '{rel}' and regenerate the unified diff hunk.",
                    )
                pos = found[0]
            lines = lines[:pos] + new_block + lines[pos + len(old_block) :]
            offset += len(new_block) - len(old_block)
        suffix = "\n" if orig_text.endswith("\n") else ""
        return self._write_file_sync(rel, "\n".join(lines) + suffix, expected_mtime_ms=cur_mtime)

    async def apply_patch(
        self,
        path: str,
        unified_diff: str,
        *,
        expected_mtime_ms: int | None = None,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(self._apply_patch_sync, path, unified_diff, expected_mtime_ms)

    def _parse_rg_output_sync(self, raw_text: str, *, max_hits: int) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        root_str = str(self._root)
        for raw_ln in raw_text.splitlines():
            parts = raw_ln.split(":", 2)
            if len(parts) == 3 and parts[1].isdigit():
                rel = (
                    os.path.relpath(parts[0], root_str).replace("\\", "/")
                    if os.path.isabs(parts[0])
                    else parts[0]
                )
                if not is_protected_path(rel):
                    hits.append({"path": rel, "line": int(parts[1]), "snippet": parts[2][:200]})
                    if len(hits) >= max_hits:
                        break
        return hits

    async def rg_search(self, pattern: str, *, path: str = ".", max_hits: int = 50) -> list[dict[str, Any]]:
        """Fast `rg --json` search with automatic fallback to safe Python grep when `rg` is absent."""
        import shutil as _shutil

        rg_bin = _shutil.which("rg")
        if rg_bin is None:
            return await self.grep(pattern, path=path)
        target = self._root if path in ("", ".") else self._safe_resolve_sync(path)[0]
        proc = await asyncio.create_subprocess_exec(
            rg_bin, "--line-number", "--no-heading", "--color", "never", "--max-count", str(max_hits), "--", pattern, str(target),
            cwd=str(self._root),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=15.0)
        return self._parse_rg_output_sync(out_b.decode("utf-8", errors="replace"), max_hits=max_hits)

    def _delete_sync(self, path: str) -> bool:
        target, rel = self._safe_resolve_sync(path)
        if not target.is_file():
            return False
        cur_mtime = int(target.stat().st_mtime_ns // 1_000_000)
        self.read_tracker.assert_read_and_fresh(rel, current_mtime_ms=cur_mtime)
        target.unlink()
        self.read_tracker.read_mtimes_ms.pop(rel, None)
        return True

    async def delete(self, path: str) -> bool:
        return await asyncio.to_thread(self._delete_sync, path)

    def _glob_sync(self, pattern: str) -> list[str]:
        if ".." in pattern:
            raise PolicyDeniedError("Traversal forbidden in glob", rule_id="GLOB_TRAVERSAL")
        return [
            p.relative_to(self._root).as_posix()
            for p in sorted(self._root.glob(pattern))
            if p.is_file() and not p.is_symlink() and not is_protected_path(p.relative_to(self._root).as_posix())
        ]

    async def glob(self, pattern: str) -> list[str]:
        return await asyncio.to_thread(self._glob_sync, pattern)

    def _grep_sync(self, pattern: str, path: str, max_hits: int = 50) -> list[dict[str, Any]]:
        if (
            len(pattern) > 200
            or re.search(r"\([^)]*[+*{][^)]*\)[+*{]", pattern)
            or re.search(r"\([^)]*\|[^)]*\)[+*{]", pattern)
            or pattern.count(".*") > 2
            or pattern.count(".+") > 2
        ):
            raise PolicyDeniedError("Potential ReDoS regex blocked by safe grep.", rule_id="REDOS_DENY")
        compiled = re.compile(pattern)
        base = self._root if path in ("", ".") else self._safe_resolve_sync(path)[0]
        files = [base] if base.is_file() else sorted(base.rglob("*"))
        hits: list[dict[str, Any]] = []
        for f in files:
            if f.is_symlink() or not f.is_file():
                continue
            rel = f.relative_to(self._root).as_posix()
            if is_protected_path(rel):
                continue
            try:
                if f.stat().st_size > self._max_read_bytes:
                    continue
            except OSError:
                continue
            for idx, ln in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                if compiled.search(ln):
                    hits.append({"path": rel, "line": idx, "snippet": ln[:200]})
                    if len(hits) >= max_hits:
                        return hits
        return hits

    async def grep(self, pattern: str, *, path: str = ".") -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._grep_sync, pattern, path)


class RepoMapBuilder:
    """Zero-vector-DB global code map (Aider paradigm): AST symbol graph + PageRank + binary token fit."""

    def __init__(self, root: Path, *, max_map_tokens: int = 1024) -> None:
        self._root = root.resolve()
        self.max_map_tokens = max_map_tokens

    def _extract_python_defs_and_refs(self, path: Path) -> tuple[list[str], set[str]]:
        text = path.read_text(encoding="utf-8", errors="replace")
        defs: list[str] = []
        refs: set[str] = set()
        try:
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    defs.append(f"def {node.name}(...) [L{node.lineno}]")
                elif isinstance(node, ast.ClassDef):
                    defs.append(f"class {node.name} [L{node.lineno}]")
                elif isinstance(node, ast.Name):
                    refs.add(node.id)
        except SyntaxError:
            pass
        return defs, refs

    def build_map(
        self,
        *,
        chat_files: Sequence[str] = (),
        mentioned_identifiers: Sequence[str] = (),
    ) -> str:
        py_files = [
            p
            for p in sorted(self._root.rglob("*.py"))
            if not p.is_symlink() and not is_protected_path(p.relative_to(self._root).as_posix())
        ]
        if not py_files:
            return "(empty repository)"

        defs_by_file: dict[str, list[str]] = {}
        symbol_owner: dict[str, set[str]] = {}
        refs_by_file: dict[str, set[str]] = {}
        for p in py_files:
            rel = p.relative_to(self._root).as_posix()
            defs, refs = self._extract_python_defs_and_refs(p)
            defs_by_file[rel] = defs
            refs_by_file[rel] = refs
            for d in defs:
                sym = d.split()[1].split("(")[0]
                symbol_owner.setdefault(sym, set()).add(rel)

        # Weighted directed graph + personalized PageRank (chat files x50, mentioned symbols x10)
        nodes = sorted(defs_by_file.keys())
        chat_set = set(chat_files)
        mentioned_set = set(mentioned_identifiers)
        out_edges: dict[str, dict[str, float]] = {n: {} for n in nodes}
        for src in nodes:
            for sym in refs_by_file[src]:
                owners = symbol_owner.get(sym, set())
                weight = 1.0 / math.sqrt(max(1, len(owners)))
                if src in chat_set:
                    weight *= 50.0
                if sym in mentioned_set:
                    weight *= 10.0
                for dst in owners:
                    if dst != src:
                        out_edges[src][dst] = out_edges[src].get(dst, 0.0) + weight

        rank = {n: (2.0 if n in chat_set else 1.0) / len(nodes) for n in nodes}
        damping = 0.85
        for _ in range(15):
            next_rank = {n: (1.0 - damping) / len(nodes) for n in nodes}
            for src, edges in out_edges.items():
                total_w = sum(edges.values())
                if total_w <= 0:
                    continue
                for dst, w in edges.items():
                    next_rank[dst] += damping * rank[src] * (w / total_w)
            rank = next_rank

        ordered = sorted(nodes, key=lambda n: (-rank[n], n))
        rendered_blocks = [
            f"{rel}:\n" + "\n".join(f"  - {d}" for d in defs_by_file[rel])
            for rel in ordered
            if defs_by_file[rel]
        ]
        if not rendered_blocks:
            return "\n".join(ordered)

        # Binary search exact prefix fitting within max_map_tokens (~4 chars/tok)
        budget_chars = self.max_map_tokens * 4
        lo, hi = 1, len(rendered_blocks)
        best = rendered_blocks[0][:budget_chars]
        while lo <= hi:
            mid = (lo + hi) // 2
            candidate = "\n".join(rendered_blocks[:mid])
            if len(candidate) <= budget_chars:
                best = candidate
                lo = mid + 1
            else:
                hi = mid - 1
        return best


class WorkspaceCheckpointer:
    """3-Parent Git Stash / content-addressed transactional rollback covering Shell + File edits."""

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._snapshots: dict[str, dict[str, bytes]] = {}
        self._git_trees: dict[str, str] = {}

    @staticmethod
    def _validate_checkpoint_id(checkpoint_id: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", checkpoint_id) or ".." in checkpoint_id:
            raise PolicyDeniedError(f"Invalid checkpoint_id '{checkpoint_id}'.", rule_id="INVALID_CHECKPOINT_ID")
        return checkpoint_id

    def _capture_sync(self, checkpoint_id: str) -> str:
        cid = self._validate_checkpoint_id(checkpoint_id)
        if (self._root / ".git").exists():
            idx_file = self._root / ".git" / f"mh_idx_{cid}"
            env = {**os.environ, "GIT_INDEX_FILE": str(idx_file)}
            try:
                # Stage non-protected workspace files only (never stage .env or *.pem secrets!)
                non_protected = [
                    p.relative_to(self._root).as_posix()
                    for p in sorted(self._root.rglob("*"))
                    if not p.is_symlink()
                    and p.is_file()
                    and not is_protected_path(p.relative_to(self._root).as_posix())
                ]
                if non_protected:
                    subprocess.run(
                        ["git", "add", "--", *non_protected],
                        cwd=str(self._root),
                        env=env,
                        check=True,
                        capture_output=True,
                    )
                tree = subprocess.run(
                    ["git", "write-tree"], cwd=str(self._root), env=env, check=True, capture_output=True, text=True
                ).stdout.strip()
                self._git_trees[cid] = tree
                return tree
            finally:
                if idx_file.exists():
                    idx_file.unlink()

        files: dict[str, bytes] = {}
        for p in sorted(self._root.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(self._root).as_posix()
            if is_protected_path(rel):
                continue
            files[rel] = p.read_bytes()
        self._snapshots[cid] = files
        return sha256_hex({k: sha256_hex(v) for k, v in files.items()})

    async def capture(self, checkpoint_id: str) -> str:
        return await asyncio.to_thread(self._capture_sync, checkpoint_id)

    def _restore_sync(self, checkpoint_id: str) -> None:
        cid = self._validate_checkpoint_id(checkpoint_id)
        if cid in self._git_trees and (self._root / ".git").exists():
            tree_id = self._git_trees[cid]
            tracked = set(
                subprocess.run(
                    ["git", "ls-tree", "-r", "--name-only", tree_id],
                    cwd=str(self._root),
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.splitlines()
            )
            subprocess.run(
                ["git", "read-tree", "--reset", "-u", tree_id],
                cwd=str(self._root),
                check=True,
                capture_output=True,
            )
            # Remove untracked non-protected files created after checkpoint
            for p in list(self._root.rglob("*")):
                if p.is_symlink() or not p.is_file():
                    continue
                rel = p.relative_to(self._root).as_posix()
                if not is_protected_path(rel) and rel not in tracked:
                    p.unlink()
            return
        if cid not in self._snapshots:
            raise KeyError(f"Unknown checkpoint '{cid}'")
        target = copy.deepcopy(self._snapshots[cid])
        for p in list(self._root.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(self._root).as_posix()
            if not is_protected_path(rel) and rel not in target:
                p.unlink()
        for rel, content in target.items():
            dest = self._root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)

    async def restore(self, checkpoint_id: str) -> None:
        await asyncio.to_thread(self._restore_sync, checkpoint_id)
