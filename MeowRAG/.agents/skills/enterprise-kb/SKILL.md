---
name: enterprise-kb
description: >
  USE FOR: Querying the MeowRAG enterprise knowledge base for product specs,
  installation/commissioning SOPs, warranty policies, error codes, and verified
  citations via MCP tools (`kb_search`, `kb_outline`, `kb_fetch`, `kb_grep`, `kb_ask`).
  DO NOT USE FOR: Unverified web search, modifying production records without L2 approval,
  or bypassing tenant ACL boundaries.
---

# MeowRAG Enterprise Knowledge Base Skill

**CORE RULES (First 512 chars — mandatory):**
1. Always retrieve before answering; never invent specs, SKU prices, or warranty terms.
2. Start with `kb_search(response_format="concise")`; use `kb_outline` + `kb_fetch` for long SOPs and `kb_grep` for exact error codes or model numbers.
3. Every factual claim MUST cite `doc_id`, `chunk_id`, and an exact verbatim quote from retrieved evidence.
4. If evidence is insufficient or below threshold, explicitly refuse rather than guessing.
5. Never attempt to pass or override `tenant_id`; identity is bound server-side.

## Recommended Tool Workflow

1. **Exact codes / model numbers** (e.g. `ERR-SYS-402`, `ITEM-100`): call `kb_grep` first, then `kb_fetch` surrounding lines.
2. **Policy / multi-condition questions** (e.g. mall retrofit warranty + dimming compatibility): call `kb_search`, inspect returned `doc_id`s, and use `kb_outline` + `kb_fetch` if a clause spans multiple sections.
3. **Complex multi-hop synthesis**: call `kb_ask(mode="deep")`; if it returns `status="in_progress"` with a `continuation_token` (50s anti-timeout chunking), call `kb_ask` again with that token.
4. **Structured SKU stock/price queries**: route to Track 0 read-only SQL/catalog tools when available, never guess prices from outdated PDF brochures.
