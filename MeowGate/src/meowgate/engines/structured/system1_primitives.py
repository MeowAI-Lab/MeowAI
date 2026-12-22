"""Engine 2B: Native System-1 non-generative decision primitives, logprobs Verbalizer & Temperature Scaling."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict

from meowgate.domain.errors import ModelRefusalError
from meowgate.domain.models import (
    DecisionQuestionType,
    DecisionVerdict,
    ProviderName,
    ServiceTier,
    StopReason,
)
from meowgate.domain.protocols import ModelGatewayProtocol
from meowgate.engines.structured.schema_and_repair import (
    StructuredOutputPipeline,
    tool_free_settings,
)


def softmax_logprobs(logprobs: dict[str, float], *, temperature: float = 1.0) -> dict[str, float]:
    """Numerically stable Temperature-Scaled softmax over option logprobs."""
    if not logprobs:
        return {}
    t = max(1e-4, temperature)
    scaled = {k: v / t for k, v in logprobs.items()}
    max_val = max(scaled.values())
    exps = {k: math.exp(v - max_val) for k, v in scaled.items()}
    total = sum(exps.values())
    if total <= 0.0:
        n = len(exps)
        return {k: 1.0 / n for k in exps}
    return {k: v / total for k, v in exps.items()}


@dataclass(slots=True)
class TemperatureScaler:
    """Calibrates overconfident RLHF probabilities via held-out NLL minimization & ECE audit."""

    temperature: float = 1.0

    def calibrate_probs(self, probs: dict[str, float]) -> dict[str, float]:
        if not probs:
            return {}
        eps = 1e-12
        logprobs = {k: math.log(max(eps, min(1.0, p))) for k, p in probs.items()}
        return softmax_logprobs(logprobs, temperature=self.temperature)

    @staticmethod
    def compute_nll(samples: Sequence[tuple[dict[str, float], str]], *, temperature: float) -> float:
        if not samples:
            return 0.0
        scaler = TemperatureScaler(temperature=temperature)
        eps = 1e-12
        total = 0.0
        for probs, gold_label in samples:
            cal = scaler.calibrate_probs(probs)
            p_gold = max(eps, cal.get(gold_label, eps))
            total += -math.log(p_gold)
        return total / len(samples)

    @staticmethod
    def compute_ece(samples: Sequence[tuple[dict[str, float], str]], *, bins: int = 10) -> float:
        """Expected Calibration Error across confidence bins."""
        if not samples:
            return 0.0
        n = len(samples)
        ece = 0.0
        for b in range(bins):
            lo = b / bins
            hi = (b + 1) / bins
            bucket: list[tuple[float, float]] = []
            for probs, gold in samples:
                if not probs:
                    continue
                pred_label, pred_conf = max(probs.items(), key=lambda kv: kv[1])
                in_bin = (lo <= pred_conf <= hi) if b == bins - 1 else (lo <= pred_conf < hi)
                if in_bin:
                    bucket.append((pred_conf, 1.0 if pred_label == gold else 0.0))
            if bucket:
                avg_conf = sum(c for c, _ in bucket) / len(bucket)
                avg_acc = sum(a for _, a in bucket) / len(bucket)
                ece += (len(bucket) / n) * abs(avg_acc - avg_conf)
        return round(ece, 6)

    def fit(
        self,
        heldout: Sequence[tuple[dict[str, float], str]],
        *,
        t_min: float = 0.5,
        t_max: float = 4.0,
        steps: int = 71,
    ) -> tuple[float, float, float]:
        """Grid-searches optimal T minimizing NLL on held-out labeled validation samples.

        Returns (best_T, nll_before, nll_after).
        """
        nll_before = self.compute_nll(heldout, temperature=1.0)
        best_t = 1.0
        best_nll = nll_before
        step_size = (t_max - t_min) / max(1, steps - 1)
        for i in range(steps):
            cand_t = round(t_min + i * step_size, 4)
            cand_nll = self.compute_nll(heldout, temperature=cand_t)
            if cand_nll < best_nll:
                best_nll = cand_nll
                best_t = cand_t
        self.temperature = best_t
        return best_t, round(nll_before, 6), round(best_nll, 6)


class _StructuredChoiceSchema(BaseModel):
    """Evidence-first schema with integer action_index preventing long-string label hallucination."""

    model_config = ConfigDict(extra="forbid")

    evidence: str
    reason: str
    action_index: int
    confidence: float


class System1DecisionClient:
    """Unified System-1 decision client: First-Token Logprobs Verbalizer, Decisions API & Bounded Fallback."""

    def __init__(
        self,
        gateway: ModelGatewayProtocol,
        *,
        scaler: TemperatureScaler | None = None,
        provider: ProviderName = ProviderName.DECISIONS,
        model: str = "system1-fast",
    ) -> None:
        self._gateway = gateway
        self.scaler = scaler or TemperatureScaler(temperature=1.0)
        self.provider = provider
        self.model = model
        self._structured = StructuredOutputPipeline(gateway, max_repair_retries=1)

    async def decide_choice_via_logprobs(
        self,
        *,
        state_text: str,
        options: Sequence[str],
        system_rubric: str = "Classify strictly into one option letter.",
        abstain_label: str = "insufficient_evidence",
        min_confidence: float = 0.70,
        min_margin: float = 0.15,
        tenant_id: str = "default",
    ) -> DecisionVerdict:
        """Single forward-pass first-token logprobs router using compact Verbalizer letters A/B/C..."""
        all_options = list(options)
        if abstain_label not in all_options:
            all_options.append(abstain_label)
        letters = [chr(ord("A") + i) for i in range(len(all_options))]
        letter_to_opt = dict(zip(letters, all_options, strict=True))
        mapping_lines = "\n".join(f"{ltr}: {opt}" for ltr, opt in letter_to_opt.items())

        invoke_kwargs: dict[str, object] = {
            "provider": self.provider,
            "model": self.model,
            "system_prompt": f"{system_rubric}\nRespond ONLY with one letter:\n{mapping_lines}",
            "user_prompt": state_text,
            "max_tokens": 16,
            "temperature": 0.0,
            "reasoning_effort": "none",
            "service_tier": ServiceTier.STANDARD,
            "provider_options": tool_free_settings(),
            "request_logprobs": True,
            "tool_free": True,
        }
        # Pass tenant_id when backed by ResilientSystem1Gateway
        if hasattr(self._gateway, "l1_cache"):
            invoke_kwargs["tenant_id"] = tenant_id
        resp = await self._gateway.invoke(**invoke_kwargs)  # type: ignore[arg-type]
        if resp.stop_reason in (StopReason.REFUSAL, StopReason.CONTENT_FILTER):
            raise ModelRefusalError("System-1 decision refused", refusal_reason=resp.stop_reason.value)

        if resp.first_token_logprobs:
            filtered: dict[str, float] = {}
            for raw_ltr, lp in resp.first_token_logprobs.items():
                ltr = raw_ltr.strip()
                if ltr in letter_to_opt:
                    opt = letter_to_opt[ltr]
                    if opt not in filtered or lp > filtered[opt]:
                        filtered[opt] = lp
            if not filtered:
                return DecisionVerdict(
                    evidence="first_token_logprobs(0 matching options)",
                    reason="No returned first-token logprob matched valid option letters; abstaining safely.",
                    question_type=DecisionQuestionType.CHOICE,
                    label=abstain_label,
                    raw_probability=0.0,
                    calibrated_probability=0.0,
                    margin_top2=0.0,
                    probabilities={},
                    abstained=True,
                    model_used=resp.model,
                )
            raw_probs = softmax_logprobs(filtered, temperature=1.0)
            cal_probs = softmax_logprobs(filtered, temperature=self.scaler.temperature)
            ranked = sorted(cal_probs.items(), key=lambda kv: kv[1], reverse=True)
            top_label, top_cal = ranked[0]
            second_cal = ranked[1][1] if len(ranked) > 1 else 0.0
            margin = round(top_cal - second_cal, 6)
            raw_top = raw_probs.get(top_label, top_cal)
            abstained = top_label == abstain_label or top_cal < min_confidence or margin < min_margin
            return DecisionVerdict(
                evidence=f"first_token_logprobs({len(filtered)} options)",
                reason=f"Top-1={top_label} (cal={top_cal:.3f}, margin={margin:.3f}, T={self.scaler.temperature})",
                question_type=DecisionQuestionType.CHOICE,
                label=abstain_label if abstained else top_label,
                raw_probability=round(raw_top, 6),
                calibrated_probability=round(top_cal, 6),
                margin_top2=margin,
                probabilities={k: round(v, 6) for k, v in cal_probs.items()},
                abstained=abstained,
                model_used=resp.model,
            )

        # Fallback: integer action_index structured choice (prevents long-string label hallucination!)
        indexed_prompt = (
            f"Options (return integer action_index 0..{len(all_options) - 1}):\n"
            + "\n".join(f"{i}: {opt}" for i, opt in enumerate(all_options))
            + f"\n\nInput:\n{state_text}"
        )
        res = await self._structured.extract_typed(
            provider=self.provider,
            model=self.model,
            system_prompt=system_rubric,
            user_prompt=indexed_prompt,
            output_model=_StructuredChoiceSchema,
            enforce_evidence_first=True,
            max_tokens=128,
        )
        parsed = res.parsed
        assert isinstance(parsed, _StructuredChoiceSchema)
        idx = parsed.action_index
        chosen = all_options[idx] if 0 <= idx < len(all_options) else abstain_label
        raw_p = max(0.0, min(1.0, parsed.confidence))
        cal_probs = self.scaler.calibrate_probs({chosen: raw_p, "__other__": max(1e-6, 1.0 - raw_p)})
        cal_p = cal_probs.get(chosen, raw_p)
        abstained = chosen == abstain_label or cal_p < min_confidence
        return DecisionVerdict(
            evidence=parsed.evidence,
            reason=parsed.reason,
            question_type=DecisionQuestionType.CHOICE,
            label=abstain_label if abstained else chosen,
            raw_probability=round(raw_p, 6),
            calibrated_probability=round(cal_p, 6),
            margin_top2=round(abs(2.0 * cal_p - 1.0), 6),
            probabilities={chosen: round(cal_p, 6)},
            abstained=abstained,
            model_used=res.raw_response.model,
        )

    async def decide_noul(
        self,
        *,
        state_text: str,
        predicate: str,
        threshold: float = 0.70,
    ) -> DecisionVerdict:
        """Probabilistic boolean primitive (`noul` in [0, 1], inspired by TypeSafe Jev / PydanticAI)."""
        verdict = await self.decide_choice_via_logprobs(
            state_text=f"Predicate: {predicate}\n\nState:\n{state_text}",
            options=("yes", "no"),
            system_rubric="Answer strictly whether the predicate holds.",
            abstain_label="uncertain",
            min_confidence=threshold,
            min_margin=0.10,
        )
        return verdict.model_copy(update={"question_type": DecisionQuestionType.NOUL})
