# MeowOntology Architecture Rules (AGENTS.md)

- `src/meowontology/domain/` MUST remain zero-framework (Python standard library + Pydantic v2 only).
- All read/search/traverse/rule-evaluation/action-validation paths MUST enforce server-verified `tenant_id` and `acl_roles` Pre-Filtering.
- Zero bundled industry/demo corpora in `src/`; test fixtures live exclusively under `tests/`.
- L2 write actions MUST return `requires_hitl_approval=True` and enforce caller role checks Fail-Closed.
