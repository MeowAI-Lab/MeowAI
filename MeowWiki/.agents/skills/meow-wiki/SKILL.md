---
name: meow-wiki
description: >
  USE FOR: Operating MeowRAG's standalone Zero-Vector Enterprise LLM Wiki via MCP
  (`wiki_map`, `wiki_search`, `wiki_read_page`, `wiki_read_raw`, `wiki_query`, `wiki_lint`)
  for concept navigation, cross-document synthesis, contradiction audits, and verified raw citations.
  DO NOT USE FOR: Mutating immutable `raw/` files, altering `<!-- human-locked -->` blocks,
  or inventing specs not backed by `wiki_read_raw`.
---

# MeowRAG Standalone Enterprise LLM Wiki Skill

**CORE RULES (First 512 chars — mandatory):**
1. Always orient with `wiki_map` before reading individual pages; never scan blindly.
2. Follow `[[wikilinks]]` 1-2 hops with `wiki_read_page`; verify exact figures/warranties via `wiki_read_raw`.
3. Preserve `[src]` vs `[inferred]` separation; explicitly warn users if a page is `status: contested`, `confidence: low`, or stale (`>90d`).
4. Never edit `raw/` or `<!-- human-locked -->` blocks; use `wiki_propose_edit` (when enabled) to submit L2 Diff approval tickets.
5. Call `wiki_lint` after any ingest or edit to enforce 0 broken links and `<=400` lines/page.

## Standalone 3-Tier Workflow (Zero Vector RAG Required)

1. **L1 Orient**: Call `wiki_map(include_pagerank=True)` or read Resource `wiki://index`.
2. **L2 Retrieve**: Call `wiki_search(query=..., response_format="concise")` and read top 2-4 pages with `wiki_read_page(slug=...)`.
3. **L3 Verify**: Trace `sources[]` to immutable primary truth using `wiki_read_raw(source_id=...)` before quoting numbers or warranty clauses.
4. **Compound (when write tools enabled)**: File verified cross-page syntheses via `wiki_file_back` into `wiki/syntheses/` (draft review queue).
