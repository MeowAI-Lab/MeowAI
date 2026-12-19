"""Unit tests for Per-Run Fraction Fail-Closed Hard Budget Controller (Ch 17 / Ch 22)."""

from __future__ import annotations

from fractions import Fraction

import pytest

from meowrag.domain.errors import BudgetBlockedError, BudgetExceededError
from meowrag.domain.models import LLMRequest, LLMResponse, Message, TokenUsage
from meowrag.gateway.budget import DEFAULT_MOCK_PRICING, RunBudgetController
from meowrag.gateway.mock_provider import MockLLMProvider


@pytest.mark.unit
async def test_fraction_exact_pricing_never_double_counts_reasoning_tokens() -> None:
    """CRITICAL BILLING INVARIANT: output_tokens ALREADY includes reasoning_tokens."""
    usage_with_reasoning = TokenUsage(
        input_tokens=1_000,
        cache_read_input_tokens=2_000,
        output_tokens=500,
        reasoning_tokens=400,  # Subset of output_tokens — MUST NOT be added!
    )
    usage_without_reasoning = TokenUsage(
        input_tokens=1_000,
        cache_read_input_tokens=2_000,
        output_tokens=500,
        reasoning_tokens=0,
    )
    cost_a = DEFAULT_MOCK_PRICING.actual_cost(usage_with_reasoning)
    cost_b = DEFAULT_MOCK_PRICING.actual_cost(usage_without_reasoning)
    assert cost_a == cost_b
    # 1000 * 3/1e6 + 2000 * 0.3/1e6 + 500 * 15/1e6 = 0.003 + 0.0006 + 0.0075 = 0.0111
    assert cost_a == Fraction("0.0111")
    # Context usage MUST include cache_read_input_tokens
    assert usage_with_reasoning.total_context_tokens == 3_000


@pytest.mark.unit
async def test_budget_pre_reservation_settle_and_hard_limit() -> None:
    budget = RunBudgetController(limit_usd="0.02")
    res = await budget.reserve(
        model_id="mock-lighting-v1",
        estimated_input_tokens=500,
        max_output_tokens=1_000,
    )
    # Worst case: 500*3/1e6 + 1000*15/1e6 = 0.0015 + 0.015 = 0.0165
    assert res.amount == Fraction("0.0165")
    assert budget.reserved == Fraction("0.0165")
    assert budget.remaining == Fraction("0.0035")

    # Second concurrent call exceeding remaining must be rejected BEFORE provider call
    with pytest.raises(BudgetExceededError):
        await budget.reserve(
            model_id="mock-lighting-v1",
            estimated_input_tokens=500,
            max_output_tokens=1_000,
        )

    # Settling refunds unused delta
    actual = await budget.settle(
        res,
        TokenUsage(input_tokens=200, output_tokens=100, reasoning_tokens=40),
    )
    assert actual == Fraction("0.0021")
    assert budget.reserved == Fraction(0)
    assert budget.spent == Fraction("0.0021")


@pytest.mark.unit
async def test_budget_fail_closed_no_refund_on_exception_or_incomplete() -> None:
    """Timeout/exception or status!='completed' MUST permanently block run without refund."""
    budget = RunBudgetController(limit_usd="0.10")

    def boom_handler(_req: LLMRequest, _n: int) -> LLMResponse:
        raise TimeoutError("upstream provider timed out")

    provider = MockLLMProvider(scripted_handler=boom_handler)
    req = LLMRequest(
        model_id="mock-lighting-v1",
        messages=[Message(role="user", content="测试超时")],
        max_output_tokens=1000,
    )

    with pytest.raises(TimeoutError):
        await budget.execute_guarded(provider, req)

    assert budget.is_blocked is True
    assert budget.reserved == Fraction(0)
    assert budget.spent > Fraction(0)  # Worst-case reservation committed, NOT refunded!

    # Any subsequent call on this run MUST be rejected with BudgetBlockedError
    with pytest.raises(BudgetBlockedError):
        await budget.execute_guarded(MockLLMProvider(), req)


@pytest.mark.unit
async def test_budget_fail_closed_on_incomplete_status() -> None:
    budget = RunBudgetController(limit_usd="0.10")

    def incomplete_handler(_req: LLMRequest, _n: int) -> LLMResponse:
        return LLMResponse(content="partial...", status="incomplete", model_id="mock-lighting-v1")

    req = LLMRequest(
        model_id="mock-lighting-v1",
        messages=[Message(role="user", content="测试未完成响应")],
        max_output_tokens=512,
    )
    with pytest.raises(BudgetBlockedError):
        await budget.execute_guarded(MockLLMProvider(scripted_handler=incomplete_handler), req)

    assert budget.is_blocked is True
    assert budget.spent > Fraction(0)
