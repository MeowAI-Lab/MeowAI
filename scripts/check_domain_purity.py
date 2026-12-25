#!/usr/bin/env python3
"""Strict Zero-Example & Zero-Domain-Leak Purity Gate for the MeowAI pure template suite.

Enforces two invariants across all 9 repos in MeowAI:
1. Structural invariant: ZERO example/demo packages, ZERO sample corpora, ZERO sample .jsonl datasets.
2. Lexical invariant: ZERO vertical-lighting terms AND ZERO fictional company / hardware demo remnants.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_DIR_SUFFIXES = (
    "/src/meowflow/examples",
    "/src/meowharness/examples",
    "/src/meowgate/examples",
    "/src/meowvoice/demo",
    "/src/meowhub/demo",
    "/src/server/demo",
)

FORBIDDEN_FILE_SUFFIXES = (
    "/data/sample_corpus.py",
    "/rules/hardware-bus-rules.md",
)

# Encoded where useful to keep this script clean while scanning the rest of the repository
FORBIDDEN_TERMS = (
    # Vertical lighting domain
    "meowlux",
    "\u5149\u55b5",
    "\u706f\u5177",
    "\u7167\u660e",
    "\u9762\u677f\u706f",
    "\u7b52\u706f",
    "\u8f68\u9053\u5c04\u706f",
    "\u661f\u5149\u5e7f\u573a",
    "\u661f\u6d77\u5e7f\u573a",
    "\u661f\u6d77\u8d2d\u7269\u4e2d\u5fc3",
    "ML-PNL",
    "ML-GW",
    "ML-HB",
    "ML-PANEL",
    "ML-TRK",
    "ML-SNS",
    "ML-SEN",
    "ERR-DALI",
    "\u8282\u80fd\u706f",
    "\u5e94\u6025\u706f",
    "\u7167\u5ea6",
    "\u5149\u6548",
    "\u8272\u6e29",
    "\u5907\u4ef6\u53d1\u8fd0",
    "luminaire",
    # Fictional company & hardware demo remnants
    "acmetech",
    "acmeos",
    "acme-",
    "orgalpha",
    "err-bus-402",
    "err_bus_",
    "bus-2",
    "\u5317\u533a\u56ed\u533a",
    "\u4e1c\u533a\u56ed\u533a",
    "\u5907\u4ef6\u8c03\u62e8",
    "\u6beb\u7c73\u6ce2",
    "\u5fae\u6ce2\u96f7\u8fbe",
    "250mA",
    "IEC 62386",
    "GB 50034",
    "bus_guard.py",
    "\u4e03\u6298",
    "roi-calculator",
    "MEOW_DEMO_MODE",
    "sample_corpus",
    "sample_golden",
    "sample_wiki_20q",
    "sample_dirty_adversarial",
    "holdout_hidden",
    "generic-demo",
    "generic_system1_demo",
    "generic_codefix_demo",
    "generic_scenarios",
    "generic_platform_demo",
    "generic_ontology",
    "generic_workflow",
    "bus-gateway-v3",
    "scenario-chip-",
    "16V\u00b12V",
)

PATTERN = re.compile(
    "|".join([*(re.escape(t) for t in FORBIDDEN_TERMS), r"(?<![a-zA-Z])dali(?![a-zA-Z])"]),
    re.IGNORECASE,
)
SKIP_DIRS = {
    ".venv",
    "node_modules",
    ".next",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".git",
    ".meow-runtime",
    "test-results",
    "playwright-report",
}
CHECK_EXTS = {
    ".py",
    ".ts",
    ".tsx",
    ".mjs",
    ".js",
    ".json",
    ".jsonl",
    ".yaml",
    ".yml",
    ".toml",
    ".conf",
    ".html",
    ".css",
    ".md",
    ".sql",
    ".sh",
    ".txt",
    ".example",
}
CHECK_EXACT_NAMES = {
    "Dockerfile",
    "Makefile",
}


SIBLING_PACKAGES: dict[str, str] = {
    "MeowRAG": "meowrag",
    "MeowWiki": "meowwiki",
    "MeowFlow": "meowflow",
    "MeowHarness": "meowharness",
    "MeowGate": "meowgate",
    "MeowVoice": "meowvoice",
    "MeowHub": "meowhub",
}
_IMPORT_RE = re.compile(r"^\s*(?:from|import)\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.MULTILINE)
_FORBIDDEN_ORCHESTRATION_FRAMEWORKS = frozenset({"langchain", "langgraph", "crewai", "autogen"})
_DUPLICATED_CORE_CLASS_RE = re.compile(
    r"^\s*class\s+_?StreamingBodyLimitMiddleware\b",
    re.MULTILINE,
)


def check_shared_foundation_anti_drift() -> list[str]:
    """Prevent duplicated MeowCore infrastructure boilerplate & forbidden framework drift."""
    drift_violations: list[str] = []
    # 1. Zero orchestration framework dependency in MeowCore (Layer-0) and MeowHarness (Template 2)
    for zero_fw_repo in ("MeowCore", "MeowHarness"):
        repo_dir = ROOT / zero_fw_repo
        if not repo_dir.exists():
            continue
        for sub in ("src", "tests"):
            sub_dir = repo_dir / sub
            if not sub_dir.exists():
                continue
            for py_file in sorted(sub_dir.rglob("*.py")):
                text = py_file.read_text(encoding="utf-8", errors="ignore")
                for m in _IMPORT_RE.finditer(text):
                    top_mod = m.group(1).lower()
                    if top_mod in _FORBIDDEN_ORCHESTRATION_FRAMEWORKS:
                        drift_violations.append(
                            f"[FORBIDDEN_FRAMEWORK:{top_mod}] {py_file.relative_to(ROOT)} violates zero-framework redline"
                        )
        pyproject = repo_dir / "pyproject.toml"
        if pyproject.exists():
            pyp_text = pyproject.read_text(encoding="utf-8", errors="ignore").lower()
            for fw in sorted(_FORBIDDEN_ORCHESTRATION_FRAMEWORKS):
                if re.search(rf'["\']{re.escape(fw)}(?:[-_][a-z0-9_-]+)?(?:[><=!~\s"\'\[]|$)', pyp_text):
                    drift_violations.append(
                        f"[FORBIDDEN_FRAMEWORK_DEP:{fw}] {pyproject.relative_to(ROOT)} violates zero-framework redline"
                    )

    # 2. Ban local redefinition of MeowCore-consolidated HTTP middleware in sibling repos
    for repo_name in SIBLING_PACKAGES:
        src_dir = ROOT / repo_name / "src"
        if not src_dir.exists():
            continue
        for py_file in sorted(src_dir.rglob("*.py")):
            text = py_file.read_text(encoding="utf-8", errors="ignore")
            if _DUPLICATED_CORE_CLASS_RE.search(text):
                drift_violations.append(
                    f"[DUPLICATED_CORE_MIDDLEWARE] {py_file.relative_to(ROOT)} must import StreamingBodyLimitMiddleware from meowcore.protocol"
                )
    return drift_violations


def check_single_repo_isolation() -> list[str]:
    """Ensure no Python template repo (src, tests, or pyproject.toml) or MeowCore imports/depends on a sibling."""
    iso_violations: list[str] = []
    all_pkgs = set(SIBLING_PACKAGES.values())
    repos_to_check: list[tuple[str, str | None]] = [
        ("MeowCore", None),
        *((repo_name, own_pkg) for repo_name, own_pkg in SIBLING_PACKAGES.items()),
    ]
    for repo_name, own_pkg in repos_to_check:
        repo_dir = ROOT / repo_name
        if not repo_dir.exists():
            continue
        forbidden_pkgs = all_pkgs - ({own_pkg} if own_pkg else set())

        # Check both src/ and tests/ Python files
        for sub in ("src", "tests"):
            sub_dir = repo_dir / sub
            if not sub_dir.exists():
                continue
            for py_file in sorted(sub_dir.rglob("*.py")):
                text = py_file.read_text(encoding="utf-8", errors="ignore")
                for m in _IMPORT_RE.finditer(text):
                    top_mod = m.group(1)
                    if top_mod in forbidden_pkgs:
                        iso_violations.append(
                            f"[CROSS_REPO_IMPORT:{top_mod}] {py_file.relative_to(ROOT)} illegally imports sibling '{top_mod}'"
                        )

        # Check pyproject.toml for illegal sibling package dependencies
        pyproject = repo_dir / "pyproject.toml"
        if pyproject.exists():
            pyp_text = pyproject.read_text(encoding="utf-8", errors="ignore").lower()
            for pkg in sorted(forbidden_pkgs):
                if re.search(rf'["\']{re.escape(pkg)}(?:[><=!~\s"\'\[]|$)', pyp_text):
                    iso_violations.append(
                        f"[CROSS_REPO_DEP:{pkg}] {pyproject.relative_to(ROOT)} illegally references sibling '{pkg}'"
                    )
    return iso_violations


def main() -> int:
    self_path = Path(__file__).resolve()
    violations: list[str] = []
    violations.extend(check_single_repo_isolation())
    violations.extend(check_shared_foundation_anti_drift())

    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        rel_dir = "/" + Path(dirpath).relative_to(ROOT).as_posix()
        for bad_dir in FORBIDDEN_DIR_SUFFIXES:
            if rel_dir.endswith(bad_dir):
                violations.append(f"[FORBIDDEN_DIR] {Path(dirpath).relative_to(ROOT)}")

        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.resolve() == self_path:
                continue
            rel_file = "/" + p.relative_to(ROOT).as_posix()

            # Structural checks
            for bad_file in FORBIDDEN_FILE_SUFFIXES:
                if rel_file.endswith(bad_file):
                    violations.append(f"[FORBIDDEN_FILE] {p.relative_to(ROOT)}")
            if "/evals/datasets/" in rel_file and p.suffix == ".jsonl":
                violations.append(f"[FORBIDDEN_DATASET] {p.relative_to(ROOT)}")

            # Lexical checks
            if p.suffix not in CHECK_EXTS and fn not in CHECK_EXACT_NAMES and not fn.startswith(".env"):
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
            for idx, line in enumerate(text.splitlines(), 1):
                m = PATTERN.search(line)
                if m:
                    violations.append(
                        f"[LEAK:{m.group(0)}] {p.relative_to(ROOT)}:{idx}: {line.strip()[:120]}"
                    )

    if violations:
        print(
            f"[FAIL] Strict Zero-Example Purity Gate found {len(violations)} violation(s) in MeowAI:",
            file=sys.stderr,
        )
        for item in violations[:50]:
            print(f"  {item}", file=sys.stderr)
        return 1

    print(
        "[OK] Strict Zero-Example & Zero-Domain-Leak Purity Gate passed "
        "(0 example/demo dirs, 0 sample corpora/datasets, 0 domain/brand leaks across all 9 MeowAI repos)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
