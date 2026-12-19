"""Unit tests for S0/S1/S2: Strict Schema, Safe Repair, System-1 Calibration, Extraction & 0-LLM Compliance."""

from __future__ import annotations

import json
import math
from collections.abc import AsyncIterator
from typing import Literal

import pytest
from pydantic import BaseModel, ConfigDict

from meowgate.domain import (
    LengthTruncatedError,
    ModelRefusalError,
    NormalizedUsage,
    ProviderName,
    RawModelResponse,
    SchemaValidationError,
    StopReason,
    TerminalBusinessError,
)
from meowgate.engines.extraction import (
    DeterministicInvoiceTableParser,
    MimeAndPageCostRouter,
    OfflinePolicyCompiler,
    ZeroLlmComplianceEngine,
    compute_server_resized_size,
    inject_vlm_placeholder_text,
    is_real_success,
    map_crop_to_original,
)
from meowgate.engines.structured import (
    JsonSchemaTransformer,
    SchemaFlowPostGuards,
    StructuredOutputPipeline,
    System1DecisionClient,
    TemperatureScaler,
    has_unterminated_string,
    is_optional_annotation,
    lint_strict_schema,
    normalize_tool_arguments,
    parse_jsonl_stream,
    reverse_null_to_undefined,
    safe_extract_non_falsy,
    safe_json_parse_and_repair,
    validate_field_ordering,
    validate_typed_payload,
)
from meowgate.testing import ScriptedGateway


class _TicketOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence: str
    reason: str
    order_id: int | None
    score: int
    verdict: Literal["approve", "reject", "insufficient_evidence"]


class _BadOrderOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: str
    evidence: str


@pytest.mark.unit
def test_schema_lint_transform_field_order_and_safe_repair() -> None:
    # 1. UnionType Python 3.10+ detection & falsy preservation
    assert is_optional_annotation(int | None) is True
    assert is_optional_annotation(int) is False
    assert safe_extract_non_falsy({"flag": False, "zero": 0, "empty": ""}, "flag") is False
    assert safe_extract_non_falsy({"zero": 0}, "zero") == 0
    assert safe_extract_non_falsy({"empty": ""}, "empty") == ""
    assert reverse_null_to_undefined({"a": None, "b": 0, "c": False}, optional_keys={"a"}) == {"b": 0, "c": False}

    # 2. Strict linter + field ordering (evidence BEFORE verdict!)
    good_schema = JsonSchemaTransformer().transform(_TicketOutput.model_json_schema(), provider=ProviderName.OPENAI)
    assert lint_strict_schema(good_schema) == []
    assert validate_field_ordering(good_schema) == []
    assert validate_field_ordering(_BadOrderOutput.model_json_schema()) != []

    # 3. Cyclic $ref truncation & Anthropic root-level union stripping
    cyclic = {
        "type": "object",
        "oneOf": [{"type": "object"}],
        "$defs": {"Node": {"type": "object", "properties": {"next": {"$ref": "#/$defs/Node"}}}},
        "properties": {"root": {"$ref": "#/$defs/Node"}},
    }
    ant = JsonSchemaTransformer().transform(cyclic, provider=ProviderName.ANTHROPIC)
    assert "oneOf" not in ant and "$defs" not in ant

    # 4. Safe repair: strips <think>, repairs \alpha & trailing comma, unwraps double-encoded JSON, blocks NaN & unterminated string!
    val, repaired, thought = safe_json_parse_and_repair(
        '<think>internal {"x": 1}</think>\n```json\n{"formula": "\\alpha", "ok": true,}\n```'
    )
    assert repaired is True and thought.startswith("<think>") and val["ok"] is True

    double_enc = json.dumps(json.dumps({"a": 1}))
    val2, rep2, _ = safe_json_parse_and_repair(double_enc)
    assert rep2 is True and val2 == {"a": 1}

    assert has_unterminated_string('{"a": "truncated') is True
    with pytest.raises(LengthTruncatedError):
        safe_json_parse_and_repair('{"a": "truncated')
    with pytest.raises(SchemaValidationError):
        safe_json_parse_and_repair('{"x": NaN}')

    # 5. Python bool-is-int trap explicitly blocked!
    with pytest.raises(SchemaValidationError):
        validate_typed_payload(
            {"evidence": "e", "reason": "r", "order_id": True, "score": 1, "verdict": "approve"},
            _TicketOutput,
        )
    # OpenAI str vs Anthropic dict tool args normalization
    assert normalize_tool_arguments('{"x": 1}') == {"x": 1}
    assert normalize_tool_arguments({"x": 1}) == {"x": 1}


@pytest.mark.unit
async def test_bounded_structured_pipeline_refusal_length_repair_and_jsonl() -> None:
    # 1. Refusal -> 0 retries, immediate ModelRefusalError
    gw_ref = ScriptedGateway(
        [RawModelResponse(response_id="r1", provider=ProviderName.OPENAI, model="fast-mini", stop_reason=StopReason.REFUSAL, text="No")]
    )
    pipe_ref = StructuredOutputPipeline(gw_ref, max_repair_retries=2)
    with pytest.raises(ModelRefusalError):
        await pipe_ref.extract_typed(
            provider=ProviderName.OPENAI, model="fast-mini", system_prompt="s", user_prompt="u", output_model=_TicketOutput
        )
    assert len(gw_ref.recorded_calls) == 1

    # 2. Length truncation escalates max_tokens cleanly, then bad schema gets 1 bounded repair retry + SchemaFlow post-guard!
    gw = ScriptedGateway(
        [
            RawModelResponse(response_id="t1", provider=ProviderName.OPENAI, model="fast-mini", stop_reason=StopReason.LENGTH, text='{"evidence":"cut'),
            RawModelResponse(response_id="t2", provider=ProviderName.OPENAI, model="fast-mini", text='{"evidence":"bad_quote","reason":"r","order_id":999,"score":0,"verdict":"approve"}'),
            RawModelResponse(response_id="t3", provider=ProviderName.OPENAI, model="fast-mini", text='{"evidence":"ORD-102 paid","reason":"verified","order_id":102,"score":0,"verdict":"approve"}'),
        ]
    )
    pipe = StructuredOutputPipeline(gw, max_repair_retries=2)
    res = await pipe.extract_typed(
        provider=ProviderName.OPENAI,
        model="fast-mini",
        system_prompt="s",
        user_prompt="u",
        output_model=_TicketOutput,
        max_tokens=64,
        enforce_evidence_first=True,
        post_guards=SchemaFlowPostGuards(
            valid_ids={"102"},
            id_field="order_id",
            source_corpus="Invoice shows ORD-102 paid on time.",
            evidence_field="evidence",
        ),
    )
    assert isinstance(res.parsed, _TicketOutput)
    assert res.parsed.order_id == 102 and res.parsed.score == 0 and res.repairs_used == 1
    assert gw.recorded_calls[1].max_tokens == 128

    # 3. Streaming JSONL validates each line atomically
    async def _lines() -> AsyncIterator[str]:
        yield '{"evidence":"ok","reason":"r","order_id":1,"score":0,"verdict":"approve"}\n'
        yield '{"bad": true}\n'

    parsed_rows = [row async for row in parse_jsonl_stream(_lines(), _TicketOutput)]
    assert parsed_rows[0][1] is not None and parsed_rows[0][2] is None
    assert parsed_rows[1][1] is None and parsed_rows[1][2] is not None


@pytest.mark.unit
async def test_temperature_scaling_system1_logprobs_vision_crop_and_zero_llm_compliance() -> None:
    # 1. Temperature Scaling pulls overconfident ambiguous sample below 0.70 threshold!
    heldout = [
        ({"a": 0.95, "b": 0.05}, "a"),
        ({"a": 0.90, "b": 0.10}, "b"),
        ({"a": 0.85, "b": 0.15}, "b"),
        ({"a": 0.92, "b": 0.08}, "a"),
    ]
    scaler = TemperatureScaler()
    t_opt, nll_before, nll_after = scaler.fit(heldout)
    assert t_opt > 1.0 and nll_after < nll_before
    assert scaler.compute_ece(heldout) >= 0.0

    gw = ScriptedGateway(
        [
            RawModelResponse(
                response_id="lp1",
                provider=ProviderName.DECISIONS,
                model="system1-fast",
                first_token_logprobs={"A": math.log(0.7335), "B": math.log(0.2665)},
                usage=NormalizedUsage(input_uncached_tokens=100, output_tokens=0),
            )
        ]
    )
    client = System1DecisionClient(gateway=gw, scaler=TemperatureScaler(temperature=1.5))
    verdict = await client.decide_choice_via_logprobs(
        state_text="ambiguous query", options=("refund", "faq"), min_confidence=0.70
    )
    assert verdict.raw_probability > 0.73 and verdict.calibrated_probability < 0.70 and verdict.abstained is True

    # 2. Vision Path-A absolute pixel crop & normalized [0,1] rejection + MIME router + soft-block
    resized = compute_server_resized_size(3200, 2400)
    assert max(resized) <= 1568
    orig_box = map_crop_to_original(crop_box_abs=(100, 100, 300, 300), resized_dims=(800, 600), original_dims=(1600, 1200))
    assert orig_box == (200, 200, 600, 600)
    with pytest.raises(TerminalBusinessError):
        map_crop_to_original(crop_box_abs=(0.1, 0.2, 0.5, 0.8), resized_dims=(800, 600), original_dims=(1600, 1200))
    assert inject_vlm_placeholder_text("   ").startswith("Inspect")
    assert is_real_success("Please solve CAPTCHA to continue")[0] is False
    probes = MimeAndPageCostRouter().route_document(
        mime_type="application/pdf", page_probes=[(600, 0.05, False), (10, 0.95, False), (200, 0.20, True)]
    )
    assert [p.tier for p in probes] == ["flash_text", "vlm_crop", "vlm_full_page"]

    # 3. 0-LLM invoice arithmetic + compiled compliance engine (missing field -> needs_review, $0 reaudit!)
    rec, errs = DeterministicInvoiceTableParser().parse_text(
        "发票号: INV-1\n卖方: Vendor-Alpha\n| ITEM-1 | 标准单元 | 2 | 100.00 | 250.00 |\n不含税合计: 250.00\n税额: 0.00\n价税合计: 250.00\n"
    )
    assert any("LINE_MATH_MISMATCH" in e for e in errs)
    bundle = OfflinePolicyCompiler().compile(
        policy_id="p1",
        version="v1",
        raw_rules=[
            {"rule_id": "R1", "clause_ref": "§1", "field": "vendor_name", "operator": "required"},
            {"rule_id": "R2", "clause_ref": "§2", "field": "payment_terms_days", "operator": "lte", "value": 60},
        ],
    )
    eng = ZeroLlmComplianceEngine()
    res_missing = eng.evaluate(record=rec.model_dump(mode="json"), bundle=bundle)
    assert res_missing.verdict == "needs_review" and res_missing.llm_calls_used == 0
    assert len(eng.reaudit_batch(records=[rec.model_dump(mode="json")], bundle=bundle)) == 1
