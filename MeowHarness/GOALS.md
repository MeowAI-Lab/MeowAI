# MeowHarness Engineering Goals (`GOALS.md`)

1. Keep the core execution engine a transparent, zero-framework async `while` loop surrounded by modular outer vehicles.
2. Enforce external ground-truth verification (`MultiStageStopVerifier` / `HarborIsolatedVerifier`) on every mutating run.
3. Preserve byte-level Prompt Cache prefix stability across multi-turn sessions and Plan-to-Act transitions.
4. Keep all compute sandboxes strictly zero-credential (`build_minimal_sandbox_env`) with Fail-Closed isolation.
5. Maintain 100% zero-Docker offline test parity (`ruff`, `mypy --strict`, `pytest`).
