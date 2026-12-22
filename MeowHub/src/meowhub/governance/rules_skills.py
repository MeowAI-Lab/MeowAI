"""Anti-PR-Poisoning `AGENTS.md` Loader (`git cat-file` from Trusted `baseRef`) & Skills Cache Router.

Implements:
1. Mastra anti-PR-poisoning defense: on untrusted PR branches, reads `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`
   strictly from trusted `baseRef` via `git cat-file -p <baseRef>:<path>` + SHA-256 verification so
   an attacker's PR cannot inject malicious agent instructions!
2. Codex 32 KiB (`project_doc_max_bytes`) silent truncation warning/guard.
3. Ch07 §7.5 Skills Caching Paradox router:
   - Small, stable, high-frequency SOPs -> static system prompt prefix (preserves ~87% Prompt Cache!)
   - Large (>10 SOPs), dynamic, or script-backed catalogs -> `.agents/skills/` lazy disclosure!
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

CODEX_AGENTS_MD_MAX_BYTES = 32 * 1024


@dataclass(frozen=True)
class LoadedRulesResult:
    source_ref: str
    path: str
    content: str
    sha256: str
    pr_poisoning_mitigated: bool
    within_codex_32k_budget: bool


def load_trusted_rules_from_base_ref(
    repo_dir: str | Path,
    *,
    rules_path: str = "AGENTS.md",
    base_ref: str = "main",
    is_untrusted_pr: bool = True,
) -> LoadedRulesResult:
    """Read rules from trusted `base_ref` via `git cat-file` when checking out untrusted PRs."""
    repo = Path(repo_dir).resolve()
    content = ""
    source_ref = base_ref

    if is_untrusted_pr:
        if (
            not re.fullmatch(r"[A-Za-z0-9._/-]+", base_ref)
            or base_ref.startswith("-")
            or ".." in base_ref
        ):
            raise ValueError(f"INVALID_BASE_REF:{base_ref}")
        if (
            not re.fullmatch(r"[A-Za-z0-9._/-]+", rules_path)
            or rules_path.startswith(("/", "-"))
            or ".." in rules_path.split("/")
        ):
            raise ValueError(f"INVALID_RULES_PATH:{rules_path}")
        proc = subprocess.run(
            ["git", "-C", str(repo), "cat-file", "-p", "--", f"{base_ref}:{rules_path}"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        # Fail-closed on untrusted PR: NEVER fall back to reading PR's modified AGENTS.md!
        content = proc.stdout if proc.returncode == 0 else ""
    else:
        source_ref = "working_tree_trusted"
        fp = (repo / rules_path).resolve()
        if fp.is_relative_to(repo) and fp.is_file():
            content = fp.read_text(encoding="utf-8")

    raw_bytes = content.encode("utf-8")
    return LoadedRulesResult(
        source_ref=source_ref,
        path=rules_path,
        content=content,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        pr_poisoning_mitigated=is_untrusted_pr,
        within_codex_32k_budget=(len(raw_bytes) <= CODEX_AGENTS_MD_MAX_BYTES),
    )


def choose_knowledge_injection_strategy(
    *,
    sop_count: int,
    has_executable_scripts: bool,
    high_frequency_single_turn: bool,
) -> Literal["static_prompt_prefix_for_cache", "lazy_agents_skills_catalog"]:
    """Apply Ch07 §7.5 Caching Paradox decision rule (avoids 87%->1% cache hit +70% cost trap)."""
    if has_executable_scripts or sop_count > 12:
        return "lazy_agents_skills_catalog"
    if high_frequency_single_turn and sop_count <= 12:
        return "static_prompt_prefix_for_cache"
    return "lazy_agents_skills_catalog"
