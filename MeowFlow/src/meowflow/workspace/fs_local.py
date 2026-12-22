"""Bottom-layer controlled WorkspaceFilesystem (O_NOFOLLOW, Read-before-Write, Edit Router & Checkpoints)."""

from __future__ import annotations

import asyncio
import copy
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from meowflow.domain.errors import PolicyDeniedError, TerminalBusinessError
from meowflow.domain.ports import sha256_hex
from meowflow.harness.capabilities.policy_and_authz import (
    assert_path_contained,
    is_protected_path,
)


@dataclass(slots=True)
class ThreadStateFileReadTracker:
    """Persists read-before-write mtime watermarks across suspend/resume & serverless restarts."""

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
                f"Read-before-Write violated for '{rel_path}': read the file before modifying it.",
                error_code="READ_BEFORE_WRITE_REQUIRED",
                hint=f"Call read_file('{rel_path}') first to observe current contents and mtime.",
            )
        reference = expected_mtime_ms if expected_mtime_ms is not None else self.read_mtimes_ms[rel_path]
        if current_mtime_ms != reference:
            raise TerminalBusinessError(
                f"Optimistic lock conflict on '{rel_path}': expected mtime {reference}, disk has {current_mtime_ms}.",
                error_code="FILE_MTIME_CONFLICT",
                hint=f"Re-read '{rel_path}' to merge latest disk state before retrying write/edit.",
            )

    def export_state(self) -> dict[str, int]:
        return dict(self.read_mtimes_ms)

    @classmethod
    def from_state(cls, state: dict[str, int]) -> ThreadStateFileReadTracker:
        return cls(read_mtimes_ms=dict(state))


class ModelAwareEditRouter:
    """Mutually exclusive edit tool routing: GPT/Codex -> apply_patch, Claude -> exact editor."""

    @staticmethod
    def select_edit_tool(model_name: str) -> Literal["apply_patch", "editor"]:
        lower = model_name.lower()
        if any(tok in lower for tok in ("gpt", "codex", "o1", "o3", "o4")):
            return "apply_patch"
        return "editor"

    @staticmethod
    def assert_not_both_exposed(tool_names: set[str]) -> None:
        if "apply_patch" in tool_names and "editor" in tool_names:
            raise ValueError(
                "Never expose both 'apply_patch' and 'editor' simultaneously; pick one via ModelAwareEditRouter."
            )


class LocalWorkspaceFilesystem:
    """Containment-enforced local VFS with O_NOFOLLOW, protected-path blocks, Read-before-Write & safe grep."""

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
            raise PolicyDeniedError(
                f"Protected workspace path '{rel_path}' is blocked.",
                rule_id="WORKSPACE_PROTECTED_PATH",
            )
        # Reject any symlink component inside the workspace before resolution (both relative & absolute)!
        raw_candidate = Path(rel_path)
        if raw_candidate.is_absolute():
            candidate = raw_candidate
            try:
                rel_parts = candidate.relative_to(self._root).parts
            except ValueError:
                rel_parts = ()
            walk = self._root
            for part in rel_parts:
                if part == "..":
                    raise PolicyDeniedError(
                        f"Parent traversal '..' forbidden in workspace path '{rel_path}'.",
                        rule_id="WORKSPACE_TRAVERSAL_DENY",
                    )
                walk = walk / part
                if walk.is_symlink():
                    raise PolicyDeniedError(
                        f"Symlink component blocked in workspace path '{rel_path}'.",
                        rule_id="WORKSPACE_SYMLINK_DENY",
                    )
        else:
            candidate = self._root / raw_candidate
            walk = self._root
            for part in raw_candidate.parts:
                if part in ("", "."):
                    continue
                if part == "..":
                    raise PolicyDeniedError(
                        f"Parent traversal '..' forbidden in workspace path '{rel_path}'.",
                        rule_id="WORKSPACE_TRAVERSAL_DENY",
                    )
                walk = walk / part
                if walk.is_symlink():
                    raise PolicyDeniedError(
                        f"Symlink component blocked in workspace path '{rel_path}'.",
                        rule_id="WORKSPACE_SYMLINK_DENY",
                    )
        resolved = assert_path_contained(self._root, candidate)
        canonical_rel = resolved.relative_to(self._root).as_posix()
        if is_protected_path(canonical_rel):
            raise PolicyDeniedError(
                f"Resolved protected workspace path '{canonical_rel}' is blocked.",
                rule_id="WORKSPACE_PROTECTED_PATH",
            )
        return resolved, canonical_rel

    def _read_bytes_nofollow_sync(self, target: Path) -> tuple[bytes, int]:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags)
        try:
            st = os.fstat(fd)
            if st.st_size > self._max_read_bytes:
                raise TerminalBusinessError(
                    f"File exceeds max_read_bytes ({st.st_size} > {self._max_read_bytes})",
                    error_code="FILE_TOO_LARGE",
                    hint="Use read_file with smaller offset_line/limit_lines or grep instead.",
                )
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                return fh.read(), int(st.st_mtime_ns // 1_000_000)
        finally:
            if fd >= 0:
                os.close(fd)

    def _ls_sync(self, path: str) -> list[str]:
        target = self._root if path in ("", ".") else self._safe_resolve_sync(path)[0]
        if not target.is_dir():
            return []
        entries: list[str] = []
        for child in sorted(target.iterdir(), key=lambda p: p.name):
            rel = child.relative_to(self._root).as_posix()
            if is_protected_path(rel) or child.is_symlink():
                continue
            entries.append(f"{rel}/" if child.is_dir() else rel)
        return entries

    async def ls(self, path: str = ".") -> list[str]:
        return await asyncio.to_thread(self._ls_sync, path)

    def _read_file_sync(self, path: str, offset_line: int, limit_lines: int) -> str:
        target, rel = self._safe_resolve_sync(path)
        if not target.is_file():
            raise FileNotFoundError(f"Workspace file not found: {rel}")
        raw, mtime_ms = self._read_bytes_nofollow_sync(target)
        self.read_tracker.mark_read(rel, mtime_ms)
        lines = raw.decode("utf-8", errors="replace").splitlines()
        start = max(0, offset_line - 1)
        end = min(len(lines), start + max(1, limit_lines))
        header = f"@@ lines {start + 1}-{end} of {len(lines)} | mtime_ms={mtime_ms} @@"
        numbered = [f"{i + 1}: {lines[i]}" for i in range(start, end)]
        return "\n".join([header, *numbered])

    async def read_file(
        self,
        path: str,
        *,
        offset_line: int = 1,
        limit_lines: int = 200,
    ) -> str:
        return await asyncio.to_thread(self._read_file_sync, path, offset_line, limit_lines)

    def _write_file_sync(
        self,
        path: str,
        content: str,
        expected_mtime_ms: int | None,
    ) -> dict[str, Any]:
        target, rel = self._safe_resolve_sync(path)
        if target.exists():
            current_mtime = int(target.stat().st_mtime_ns // 1_000_000)
            self.read_tracker.assert_read_and_fresh(
                rel,
                current_mtime_ms=current_mtime,
                expected_mtime_ms=expected_mtime_ms,
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        import tempfile as _tempfile

        fd, tmp_name = _tempfile.mkstemp(prefix=f".{target.name}.tmp.", dir=str(target.parent))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp, target)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        new_mtime = int(target.stat().st_mtime_ns // 1_000_000)
        self.read_tracker.mark_read(rel, new_mtime)
        return {
            "path": rel,
            "sha256": sha256_hex(content),
            "mtime_ms": new_mtime,
            "bytes": len(content.encode("utf-8")),
        }

    async def write_file(
        self,
        path: str,
        content: str,
        *,
        expected_mtime_ms: int | None = None,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(self._write_file_sync, path, content, expected_mtime_ms)

    def _edit_file_sync(
        self,
        path: str,
        old_text: str,
        new_text: str,
        expected_mtime_ms: int | None,
    ) -> dict[str, Any]:
        target, rel = self._safe_resolve_sync(path)
        if not target.is_file():
            raise FileNotFoundError(f"Workspace file not found: {rel}")
        raw, current_mtime = self._read_bytes_nofollow_sync(target)
        self.read_tracker.assert_read_and_fresh(
            rel,
            current_mtime_ms=current_mtime,
            expected_mtime_ms=expected_mtime_ms,
        )
        text = raw.decode("utf-8")
        occurrences = text.count(old_text)
        if occurrences != 1:
            raise TerminalBusinessError(
                f"Exact Search/Replace requires count(old_text)==1, found {occurrences} in '{rel}'.",
                error_code="AMBIGUOUS_OR_MISSING_EDIT",
                hint="Include more surrounding context lines so old_text matches uniquely.",
            )
        updated = text.replace(old_text, new_text, 1)
        return self._write_file_sync(rel, updated, expected_mtime_ms=current_mtime)

    async def edit_file(
        self,
        path: str,
        old_text: str,
        new_text: str,
        *,
        expected_mtime_ms: int | None = None,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            self._edit_file_sync, path, old_text, new_text, expected_mtime_ms
        )

    def _delete_sync(self, path: str) -> bool:
        target, rel = self._safe_resolve_sync(path)
        if not target.is_file():
            return False
        current_mtime = int(target.stat().st_mtime_ns // 1_000_000)
        self.read_tracker.assert_read_and_fresh(rel, current_mtime_ms=current_mtime)
        target.unlink()
        self.read_tracker.read_mtimes_ms.pop(rel, None)
        return True

    async def delete(self, path: str) -> bool:
        return await asyncio.to_thread(self._delete_sync, path)

    def _glob_sync(self, pattern: str) -> list[str]:
        if ".." in pattern:
            raise PolicyDeniedError("Parent traversal forbidden in glob pattern", rule_id="GLOB_TRAVERSAL")
        matches: list[str] = []
        for p in sorted(self._root.glob(pattern)):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(self._root).as_posix()
            if is_protected_path(rel):
                continue
            matches.append(rel)
        return matches

    async def glob(self, pattern: str) -> list[str]:
        return await asyncio.to_thread(self._glob_sync, pattern)

    def _grep_sync(self, pattern: str, path: str, max_hits: int = 50) -> list[dict[str, Any]]:
        if len(pattern) > 200 or re.search(r"\([^)]*[+*][^)]*\)[+*]", pattern):
            raise PolicyDeniedError(
                "Potential ReDoS regex pattern rejected by safe grep.",
                rule_id="REDOS_PATTERN_DENY",
            )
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
            text = f.read_text(encoding="utf-8", errors="replace")
            for idx, line in enumerate(text.splitlines(), start=1):
                if compiled.search(line):
                    hits.append({"path": rel, "line": idx, "snippet": line[:200]})
                    if len(hits) >= max_hits:
                        return hits
        return hits

    async def grep(self, pattern: str, *, path: str = ".") -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._grep_sync, pattern, path)


class VirtualStateFilesystem:
    """Zero-disk in-memory VFS for L0 NoSandbox nodes and unit tests."""

    def __init__(self) -> None:
        self._files: dict[str, str] = {}
        self._versions: dict[str, int] = {}

    async def ls(self, path: str = ".") -> list[str]:
        prefix = "" if path in ("", ".") else f"{path.strip('/')}/"
        return sorted(p for p in self._files if p.startswith(prefix))

    async def read_file(
        self,
        path: str,
        *,
        offset_line: int = 1,
        limit_lines: int = 200,
    ) -> str:
        rel = path.lstrip("./")
        if is_protected_path(rel):
            raise PolicyDeniedError(f"Protected path '{rel}' denied.", rule_id="WORKSPACE_PROTECTED_PATH")
        if rel not in self._files:
            raise FileNotFoundError(rel)
        lines = self._files[rel].splitlines()
        start = max(0, offset_line - 1)
        end = min(len(lines), start + max(1, limit_lines))
        return "\n".join(f"{i + 1}: {lines[i]}" for i in range(start, end))

    async def write_file(
        self,
        path: str,
        content: str,
        *,
        expected_mtime_ms: int | None = None,
    ) -> dict[str, Any]:
        rel = path.lstrip("./")
        if is_protected_path(rel):
            raise PolicyDeniedError(f"Protected path '{rel}' denied.", rule_id="WORKSPACE_PROTECTED_PATH")
        cur_v = self._versions.get(rel, 0)
        if expected_mtime_ms is not None and expected_mtime_ms != cur_v:
            raise TerminalBusinessError("Version conflict", error_code="FILE_MTIME_CONFLICT")
        self._files[rel] = content
        self._versions[rel] = cur_v + 1
        return {"path": rel, "sha256": sha256_hex(content), "mtime_ms": self._versions[rel]}

    async def edit_file(
        self,
        path: str,
        old_text: str,
        new_text: str,
        *,
        expected_mtime_ms: int | None = None,
    ) -> dict[str, Any]:
        rel = path.lstrip("./")
        text = self._files[rel]
        if text.count(old_text) != 1:
            raise TerminalBusinessError("Exact match count != 1", error_code="AMBIGUOUS_OR_MISSING_EDIT")
        return await self.write_file(
            rel, text.replace(old_text, new_text, 1), expected_mtime_ms=expected_mtime_ms
        )

    async def delete(self, path: str) -> bool:
        rel = path.lstrip("./")
        return self._files.pop(rel, None) is not None

    async def glob(self, pattern: str) -> list[str]:
        from fnmatch import fnmatch

        return sorted(p for p in self._files if fnmatch(p, pattern))

    async def grep(self, pattern: str, *, path: str = ".") -> list[dict[str, Any]]:
        compiled = re.compile(pattern)
        hits: list[dict[str, Any]] = []
        for rel in await self.ls(path):
            for idx, line in enumerate(self._files[rel].splitlines(), start=1):
                if compiled.search(line):
                    hits.append({"path": rel, "line": idx, "snippet": line[:200]})
        return hits


class WorkspaceCheckpointer:
    """Transactional workspace snapshot/rollback (Git isolated GIT_INDEX_FILE or content-addressed)."""

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._snapshots: dict[str, dict[str, bytes]] = {}
        self._git_refs: dict[str, str] = {}

    def _is_git_repo(self) -> bool:
        return (self._root / ".git").exists()

    def _capture_snapshot_sync(self, checkpoint_id: str) -> str:
        if not re.match(r"^[A-Za-z0-9._-]{1,128}$", checkpoint_id) or ".." in checkpoint_id:
            raise PolicyDeniedError(f"Invalid checkpoint_id '{checkpoint_id}'.", rule_id="INVALID_CHECKPOINT_ID")
        if self._is_git_repo():
            index_file = self._root / ".git" / f"meowflow_idx_{checkpoint_id}"
            env = {**os.environ, "GIT_INDEX_FILE": str(index_file)}
            try:
                # Exclude protected files (.env, *.pem, id_rsa*) so secrets are never staged into git objects!
                subprocess.run(
                    ["git", "add", "-A", "--", ".", ":(exclude).env", ":(exclude).env.*", ":(exclude)*.pem", ":(exclude)id_rsa*"],
                    cwd=str(self._root),
                    env=env,
                    check=True,
                    capture_output=True,
                )
                tree = subprocess.run(
                    ["git", "write-tree"],
                    cwd=str(self._root),
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                self._git_refs[checkpoint_id] = tree
                return tree
            finally:
                if index_file.exists():
                    index_file.unlink()

        files: dict[str, bytes] = {}
        for p in sorted(self._root.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(self._root).as_posix()
            if is_protected_path(rel):
                continue
            files[rel] = p.read_bytes()
        self._snapshots[checkpoint_id] = files
        return sha256_hex({k: sha256_hex(v) for k, v in files.items()})

    async def capture(self, checkpoint_id: str) -> str:
        return await asyncio.to_thread(self._capture_snapshot_sync, checkpoint_id)

    def _restore_snapshot_sync(self, checkpoint_id: str) -> None:
        if checkpoint_id in self._git_refs and self._is_git_repo():
            tree = self._git_refs[checkpoint_id]
            index_file = self._root / ".git" / f"meowflow_restore_idx_{checkpoint_id}"
            env = {**os.environ, "GIT_INDEX_FILE": str(index_file)}
            try:
                subprocess.run(
                    ["git", "read-tree", "--reset", "-u", tree],
                    cwd=str(self._root),
                    env=env,
                    check=True,
                    capture_output=True,
                )
            finally:
                if index_file.exists():
                    index_file.unlink()
            return
        if checkpoint_id not in self._snapshots:
            raise KeyError(f"Workspace checkpoint '{checkpoint_id}' not found")
        target_files = copy.deepcopy(self._snapshots[checkpoint_id])
        # Remove untracked files added after checkpoint
        for p in list(self._root.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(self._root).as_posix()
            if is_protected_path(rel):
                continue
            if rel not in target_files:
                p.unlink()
        for rel, content in target_files.items():
            dest = self._root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)

    async def restore(self, checkpoint_id: str) -> None:
        await asyncio.to_thread(self._restore_snapshot_sync, checkpoint_id)
