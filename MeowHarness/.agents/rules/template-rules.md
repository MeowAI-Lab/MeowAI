---
paths:
  - "src/**/*.py"
---

# Workspace Coding Rules Template
- All workspace mutations must pass read-before-write tracking and mandatory external verifier gates.
- Keep system prompt and static tool definitions immutable for prompt-cache stability.
