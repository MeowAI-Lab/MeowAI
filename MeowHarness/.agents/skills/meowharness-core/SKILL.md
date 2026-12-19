---
name: meowharness-core
description: >
  USE FOR: Developing, debugging, auditing, or extending the MeowHarness pure-harness
  while loop, workspace/sandbox vehicle, context compaction, hooks, PlanMode, skills,
  subagents, and mandatory external verifier.
  DO NOT USE FOR: Unrelated static marketing pages or bypassing policy/verifier gates.
---

# MeowHarness Engineering Skill

1. Keep `src/meowharness/core/loop.py` minimal (~200 LOC, zero graph frameworks).
2. Always route every execution surface (`tool`, `ptc`, `subagent`, `skill`, `browser`) through the single governance gate.
3. Never weaken `MandatoryVerifierGate` or `PlanMode` physical write removal.
4. Always run `uv run pytest -v`, `uv run ruff check src tests`, and `uv run mypy src`.
