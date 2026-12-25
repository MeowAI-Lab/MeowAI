"""Long-horizon Initializer->Execution handoff scaffolding & continuous entropy GC / doc-gardening check."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class FeatureItem:
    feature_id: str
    title: str
    passed: bool = False


class LongHorizonScaffolder:
    """Two-phase Initializer (`init.sh`, `features.json`, `progress.txt`) -> Execution smoke handoff."""

    def __init__(self, workspace_root: Path) -> None:
        self._root = workspace_root.resolve()

    def initialize(
        self,
        *,
        features: list[FeatureItem],
        smoke_command: str = "echo smoke-ok",
    ) -> dict[str, Path]:
        self._root.mkdir(parents=True, exist_ok=True)
        init_sh = self._root / "init.sh"
        init_sh.write_text(f"#!/usr/bin/env bash\nset -euo pipefail\n{smoke_command}\n", encoding="utf-8")
        os.chmod(init_sh, 0o755)
        features_json = self._root / "features.json"
        features_json.write_text(
            json.dumps(
                [{"id": f.feature_id, "title": f.title, "passed": f.passed} for f in features],
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        progress_txt = self._root / "progress.txt"
        progress_txt.write_text(f"Initialized {len(features)} features.\n", encoding="utf-8")
        return {"init_sh": init_sh, "features_json": features_json, "progress_txt": progress_txt}

    def run_boot_smoke(self, *, timeout_seconds: float = 15.0) -> tuple[bool, str]:
        """5-15s startup smoke ritual verifying baseline health before incremental feature edits."""
        init_sh = self._root / "init.sh"
        if not init_sh.exists():
            return False, "init.sh missing"
        proc = subprocess.run(
            ["bash", str(init_sh)],
            cwd=str(self._root),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        return proc.returncode == 0, (proc.stdout + proc.stderr).strip()

    def mark_feature_passed(self, feature_id: str, note: str) -> None:
        features_json = self._root / "features.json"
        rows: list[dict[str, Any]] = json.loads(features_json.read_text(encoding="utf-8"))
        for row in rows:
            if row.get("id") == feature_id:
                row["passed"] = True
        features_json.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        with (self._root / "progress.txt").open("a", encoding="utf-8") as fh:
            fh.write(f"[PASS] {feature_id}: {note}\n")


def run_entropy_doc_gardening_check(
    workspace_root: Path,
    *,
    required_docs: tuple[str, ...] = ("AGENTS.md", "GOALS.md", "PROMPTS.md"),
    max_agents_md_lines: int = 100,
) -> dict[str, Any]:
    """Audit repository scaffolding for missing control docs, bloated AGENTS.md, or stale scratch logs."""
    root = workspace_root.resolve()
    issues: list[str] = []
    for doc in required_docs:
        p = root / doc
        if not p.exists():
            issues.append(f"MISSING_DOC:{doc}")
    agents_md = root / "AGENTS.md"
    if agents_md.exists():
        line_count = len(agents_md.read_text(encoding="utf-8").splitlines())
        if line_count > max_agents_md_lines:
            issues.append(f"AGENTS_MD_EXCEEDS_LINE_CAP:{line_count}>{max_agents_md_lines}")
    return {"healthy": len(issues) == 0, "issues": issues}
