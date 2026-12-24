# MeowRAG Evaluation Datasets Directory

This directory intentionally ships **empty** (zero bundled business/industry sample data).

Place your own domain JSONL files here following the unified Stage 7 golden evaluation schema (compatible with `meowrag eval` and RAGAS export):

```json
{
  "id": "q001",
  "question": "Your domain question",
  "expected_doc_ids": ["doc_001"],
  "expected_keywords": ["keyword_a"],
  "ground_truths": ["Reference answer sentence"],
  "expected_refusal": false,
  "rgb_category": "noise_robustness",
  "tenant_id": "tenant_default",
  "acl_roles": ["public"]
}
```
