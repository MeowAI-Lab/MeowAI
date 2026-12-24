# MeowOntology

Enterprise Business Ontology Foundation (`:8050`) — sibling service to `MeowRAG` (`:8000`) and `MeowWiki` (`:8020`) in the `MeowAI` suite.

## Core 4-Tuple Capabilities

1. **Object Types & Instances**: Strongly-typed enterprise entities (`tenant_id` + `acl_roles` isolated) with optional SQL table/column mappings for zero-hallucination Text2SQL.
2. **Directed Link Types & Graph Traversal**: Explicit typed business relationships with ACL pre-filtered multi-hop traversal.
3. **Causal & Compliance Rules**: Deterministic condition-predicate rules returning auditable explanation chains.
4. **Action Bindings**: Controlled L1 read-only / L2 HITL approval-gated business action descriptors bound to object types.

## Quickstart

```bash
uv sync --extra dev --extra server
uv run pytest
uv run meowontology serve --host 127.0.0.1 --port 8050
```
