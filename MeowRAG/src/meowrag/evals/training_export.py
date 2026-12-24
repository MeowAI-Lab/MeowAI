"""Offline Training Data Builders for Vertical Fine-Tuning: RAFT & Search-R1 (Phase 8E).

Zero-dependency exporters keeping GPU training decoupled from the MeowRAG inference runtime:
1. `build_raft_dataset`: Generates RAFT (Retrieval-Augmented Fine-Tuning) open-book noise-robust
   SFT JSONL samples mixing Oracle chunks + Distractor chunks + verbatim-cited CoT answers.
2. `build_search_r1_trajectories`: Converts verified multi-hop run traces into Search-R1
   `<think>/<search>/<information>/<answer>` RL trajectories with deterministic rule rewards.
"""

from __future__ import annotations

import json
import random
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from meowrag.domain.models import Chunk
from meowrag.observability.flywheel import RunTraceRecord


@dataclass(frozen=True, slots=True)
class RAFTInputItem:
    question: str
    oracle_chunk_id: str
    answer: str
    verbatim_quote: str


@dataclass(frozen=True, slots=True)
class RAFTSample:
    instruction: str
    context_documents: list[dict[str, str]]
    has_oracle: bool
    cot_response: str
    oracle_chunk_id: str

    def to_jsonl_dict(self) -> dict[str, Any]:
        return {
            "instruction": self.instruction,
            "context_documents": self.context_documents,
            "has_oracle": self.has_oracle,
            "output": self.cot_response,
            "oracle_chunk_id": self.oracle_chunk_id,
        }


def build_raft_dataset(
    items: Sequence[RAFTInputItem],
    corpus_chunks: Sequence[Chunk],
    *,
    oracle_prob: float = 0.80,
    num_distractors: int = 3,
    seed: int = 42,
) -> list[RAFTSample]:
    """Construct RAFT noise-robust open-book fine-tuning samples with Oracle + Distractor documents."""
    rng = random.Random(seed)
    chunk_by_id = {ch.chunk_id: ch for ch in corpus_chunks}
    all_chunks = list(corpus_chunks)
    samples: list[RAFTSample] = []

    for item in items:
        oracle = chunk_by_id.get(item.oracle_chunk_id)
        if oracle is None:
            continue
        distractor_pool = [c for c in all_chunks if c.chunk_id != oracle.chunk_id and c.doc_id != oracle.doc_id]
        if not distractor_pool:
            distractor_pool = [c for c in all_chunks if c.chunk_id != oracle.chunk_id]

        include_oracle = rng.random() <= max(0.0, min(1.0, oracle_prob))
        k_dist = min(len(distractor_pool), max(0, int(num_distractors)))
        picked_distractors = rng.sample(distractor_pool, k=k_dist) if k_dist > 0 else []

        docs: list[Chunk] = list(picked_distractors)
        if include_oracle:
            docs.append(oracle)
        rng.shuffle(docs)

        formatted_docs = [
            {
                "doc_id": d.doc_id,
                "chunk_id": d.chunk_id,
                "content": d.content,
            }
            for d in docs
        ]
        if include_oracle:
            cot = (
                f"##Reason: 在给定上下文中，片段 `{oracle.chunk_id}` 包含直接证据 "
                f'##begin_quote## {item.verbatim_quote} ##end_quote##。\n'
                f"##Answer: {item.answer} [{oracle.doc_id}#{oracle.chunk_id}: \"{item.verbatim_quote}\"]"
            )
        else:
            cot = (
                "##Reason: 所提供的全部上下文片段均不包含可支撑该问题的可靠依据。\n"
                "##Answer: 知识库上下文中未包含足够依据，无法确认答案。"
            )
        samples.append(
            RAFTSample(
                instruction=item.question,
                context_documents=formatted_docs,
                has_oracle=include_oracle,
                cot_response=cot,
                oracle_chunk_id=oracle.chunk_id,
            )
        )
    return samples


@dataclass(frozen=True, slots=True)
class SearchR1Trajectory:
    run_id: str
    question: str
    trajectory_text: str
    format_reward: float
    grounding_reward: float
    total_reward: float

    def to_jsonl_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "prompt": self.question,
            "trajectory": self.trajectory_text,
            "rewards": {
                "format": self.format_reward,
                "grounding": self.grounding_reward,
                "total": self.total_reward,
            },
        }


def build_search_r1_trajectories(
    traces: Sequence[RunTraceRecord],
) -> list[SearchR1Trajectory]:
    """Export verified multi-hop RunTraceRecords as Search-R1 RL trajectories + rule rewards."""
    trajectories: list[SearchR1Trajectory] = []
    for trace in traces:
        ledger = trace.retrieval_ledger or {}
        raw_plan = ledger.get("plan")
        plan: dict[str, Any] = raw_plan if isinstance(raw_plan, dict) else {}
        raw_reranked = ledger.get("reranked")
        reranked: list[Any] = raw_reranked if isinstance(raw_reranked, list) else []
        raw_sub_qs = plan.get("sub_queries")
        sub_qs: list[Any] = raw_sub_qs if isinstance(raw_sub_qs, list) else []
        search_q = str(sub_qs[0]) if sub_qs else trace.question

        info_snippets = [
            f"[{r.get('doc_id')}/{r.get('chunk_id')}] score={r.get('score')}"
            for r in reranked[:4]
            if isinstance(r, dict)
        ]
        info_block = "; ".join(info_snippets) if info_snippets else "NO_HITS"
        ans_tag = (
            f"REFUSED:{trace.refusal_reason or 'INSUFFICIENT_EVIDENCE'}"
            if trace.refused
            else f"VERIFIED_ANSWER(citations={trace.citation_count})"
        )
        traj_text = (
            f"<think>需要检索知识库验证问题：{trace.question}</think>\n"
            f"<search>{search_q}</search>\n"
            f"<information>{info_block}</information>\n"
            f"<answer>{ans_tag}</answer>"
        )
        format_ok = 1.0 if ("<search>" in traj_text and "<answer>" in traj_text) else 0.0
        grounding = (
            1.0
            if (trace.citation_verified and (trace.citation_count > 0 or trace.refused))
            else 0.0
        )
        total = round(format_ok * (0.3 + 0.7 * grounding), 4)
        trajectories.append(
            SearchR1Trajectory(
                run_id=trace.run_id,
                question=trace.question,
                trajectory_text=traj_text,
                format_reward=format_ok,
                grounding_reward=grounding,
                total_reward=total,
            )
        )
    return trajectories


def export_jsonl_records(records: Sequence[dict[str, Any]], output_path: str | Path) -> int:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return len(records)
