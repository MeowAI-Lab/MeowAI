# MeowWiki Evaluation Datasets Directory

This directory intentionally ships **empty** (zero bundled business/industry sample data).

Place your own domain JSONL evaluation questions here following this schema:

```json
{"id": "wq001", "question": "Your domain wiki question", "expected_slugs": ["entities/item-001"], "tenant_id": "tenant_default"}
```
