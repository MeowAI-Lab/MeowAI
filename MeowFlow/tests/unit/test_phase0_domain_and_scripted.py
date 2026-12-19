"""Phase 0 unit & architectural invariant tests (zero API cost, zero Docker)."""

from __future__ import annotations

import ast
import json
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError
from tests.fixtures import (
    FixtureOrderRequest,
    build_test_catalog,
    evaluate_test_discount_guardrail,
)

from meowflow.cli import main as cli_main
from meowflow.domain import (
    ApprovalBrokerProtocol,
    ApprovalDecisionType,
    ApprovalResolution,
    ConfidentialityLabel,
    DeterministicEnv,
    IntegrityLabel,
    LLMProviderProtocol,
    Message,
    ModelResponse,
    PermissionTier,
    Principal,
    ReceiptVerificationError,
    SandboxRuntimeProtocol,
    StopReason,
    TaintLabels,
    ToolCall,
    ToolProtocol,
    ToolResultEnvelope,
    ToolSpec,
    TransientInfraError,
    UsageMetrics,
    has_tool_use,
    scrub_exception_chain,
    sha256_hex,
)
from meowflow.testing import (
    ScriptedApprover,
    ScriptedLLM,
    ScriptedSandbox,
    ScriptedTool,
)

DOMAIN_DIR = Path(__file__).resolve().parents[2] / "src" / "meowflow" / "domain"
FORBIDDEN_DOMAIN_IMPORTS = {
    "fastapi",
    "fastmcp",
    "temporalio",
    "langgraph",
    "langchain",
    "openai",
    "anthropic",
    "httpx",
    "psycopg",
    "redis",
}


@pytest.mark.unit
def test_domain_has_zero_external_framework_imports() -> None:
    py_files = sorted(DOMAIN_DIR.glob("*.py"))
    assert py_files, "Expected domain Python modules to exist"
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root not in FORBIDDEN_DOMAIN_IMPORTS, (
                        f"{py_file.name} imports forbidden external package '{root}'"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                assert root not in FORBIDDEN_DOMAIN_IMPORTS, (
                    f"{py_file.name} imports forbidden external package '{root}'"
                )


@pytest.mark.unit
def test_deterministic_env_and_canonical_sha256() -> None:
    env_a = DeterministicEnv.deterministic(namespace="run", seed=123)
    env_b = DeterministicEnv.deterministic(namespace="run", seed=123)

    assert env_a.clock.now_utc() == env_b.clock.now_utc()
    assert env_a.id_gen.next_id("evt") == env_b.id_gen.next_id("evt") == "evt_run000001"
    assert env_a.rng.random() == env_b.rng.random()

    digest_1 = sha256_hex({"b": 2, "a": 1})
    digest_2 = sha256_hex({"a": 1, "b": 2})
    assert digest_1 == digest_2
    assert len(digest_1) == 64


@pytest.mark.unit
def test_tool_result_envelope_enforces_self_healing_hint() -> None:
    ok_env = ToolResultEnvelope.success({"item_id": "ITEM-100"})
    assert ok_env.ok is True
    assert ok_env.status == "success"

    partial_env = ToolResultEnvelope.success({"rows": []}, has_more=True, next_cursor="c2")
    assert partial_env.status == "partial"

    err_env = ToolResultEnvelope.failure(
        error_code="VERSION_CONFLICT",
        hint="Re-read latest project snapshot and retry with updated expected_version.",
    )
    assert err_env.ok is False
    assert err_env.status == "error"

    with pytest.raises(ValidationError):
        ToolResultEnvelope(status="error", ok=False, error_code="ERR", hint="   ")

    with pytest.raises(ValidationError):
        ToolResultEnvelope(status="error", ok=True, error_code="ERR", hint="bad ok flag")


@pytest.mark.unit
def test_scrub_exception_chain_clears_context_and_redacts_secrets() -> None:
    secret_key = "sk-live-secret-9876543210abcdef"
    try:
        try:
            raise ValueError(f"upstream failed with key={secret_key}")
        except ValueError:
            raise RuntimeError("outer failure with bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456") from None
    except RuntimeError as outer:
        assert outer.__context__ is not None  # Python pitfall verified!
        cleaned = scrub_exception_chain(outer, extra_secrets=(secret_key,))
        assert cleaned.__context__ is None
        assert cleaned.__cause__ is None
        assert secret_key not in str(cleaned)
        assert "eyJhbGciOiJIUzI1NiJ9" not in str(cleaned)
        assert "[REDACTED]" in str(cleaned)


@pytest.mark.unit
def test_usage_metrics_rejects_bool_and_reasoning_double_count() -> None:
    usage = UsageMetrics(
        input_tokens=1000,
        output_tokens=500,
        reasoning_tokens=300,
        cache_read_tokens=4000,
        cache_write_tokens=500,
    )
    assert usage.full_context_tokens == 5500
    assert usage.total_tokens == 6000  # reasoning_tokens NOT double-counted

    with pytest.raises(ValidationError):
        UsageMetrics(input_tokens=100, output_tokens=200, reasoning_tokens=250)

    with pytest.raises(ValidationError):
        UsageMetrics(input_tokens=True, output_tokens=10)  # type: ignore[arg-type]


@pytest.mark.unit
def test_has_tool_use_is_sole_continuation_truth() -> None:
    empty_tool_resp = ModelResponse(
        response_id="r1",
        model="mock-gpt",
        provider="scripted",
        message=Message(message_id="m1", role="assistant", content=""),
        stop_reason=StopReason.TOOL_USE,
    )
    assert has_tool_use(empty_tool_resp) is False

    real_tool_resp = ModelResponse(
        response_id="r2",
        model="mock-gpt",
        provider="scripted",
        message=Message(
            message_id="m2",
            role="assistant",
            tool_calls=(ToolCall(call_id="c1", name="get_item", arguments={"item_id": "ITEM-100"}),),
        ),
        stop_reason=StopReason.TOOL_USE,
    )
    assert has_tool_use(real_tool_resp) is True


@pytest.mark.unit
def test_strict_tool_spec_validation() -> None:
    valid = ToolSpec(
        name="lookup_enterprise_sku",
        description="Read SKU catalog item by exact SKU code.",
        input_schema={
            "type": "object",
            "properties": {"sku": {"type": "string"}},
            "required": ["sku"],
            "additionalProperties": False,
        },
        strict=True,
    )
    assert valid.permission_tier == PermissionTier.L0_READ

    with pytest.raises(ValidationError):
        ToolSpec(
            name="bad_additional_props",
            description="Missing additionalProperties=False",
            input_schema={
                "type": "object",
                "properties": {"sku": {"type": "string"}},
                "required": ["sku"],
            },
            strict=True,
        )

    with pytest.raises(ValidationError):
        ToolSpec(
            name="bad_missing_required",
            description="Missing required field in strict schema",
            input_schema={
                "type": "object",
                "properties": {"sku": {"type": "string"}, "note": {"type": "string"}},
                "required": ["sku"],
                "additionalProperties": False,
            },
            strict=True,
        )


@pytest.mark.unit
def test_taint_lattice_and_principal_monotonic_narrowing() -> None:
    trusted_public = TaintLabels(
        integrity=IntegrityLabel.TRUSTED,
        confidentiality=ConfidentialityLabel.PUBLIC,
        source="user",
    )
    untrusted_conf = TaintLabels(
        integrity=IntegrityLabel.UNTRUSTED,
        confidentiality=ConfidentialityLabel.CONFIDENTIAL,
        source="external_doc",
    )
    joined = trusted_public.join(untrusted_conf)
    assert joined.integrity == IntegrityLabel.UNTRUSTED
    assert joined.confidentiality == ConfidentialityLabel.CONFIDENTIAL

    parent = Principal(
        tenant_id="tenant_default",
        user_id="sales_alice",
        roles=("sales", "analyst"),
        scopes=("read", "propose_discount"),
    )
    child = parent.narrow_for_subagent(
        allowed_roles=("analyst", "superadmin"),  # superadmin cannot be escalated!
        allowed_scopes=("read", "drop_db"),
    )
    assert child.roles == ("analyst",)
    assert child.scopes == ("read",)
    assert child.human_sponsor == "sales_alice"
    assert child.delegation_depth == 1

    grandchild = child.narrow_for_subagent(max_depth=2)
    with pytest.raises(ValueError, match="exceeds hard cap"):
        grandchild.narrow_for_subagent(max_depth=2)


@pytest.mark.unit
def test_discount_guardrail_fixtures() -> None:
    catalog = build_test_catalog()
    item = catalog["ITEM-100"]

    l1 = evaluate_test_discount_guardrail(item=item, requested_unit_price=Decimal("240.00"))
    assert l1.verdict == "auto_approve_l1"

    l2 = evaluate_test_discount_guardrail(item=item, requested_unit_price=Decimal("210.00"))
    assert l2.verdict == "require_dual_approval_l2"

    rejected = evaluate_test_discount_guardrail(item=item, requested_unit_price=Decimal("170.00"))
    assert rejected.verdict == "hard_reject_margin"

    req = FixtureOrderRequest(
        request_id="req_001",
        tenant_id="tenant_default",
        account_name="Tenant Alpha",
        item_id="ITEM-100",
        quantity=500,
    )
    assert req.quantity == 500


@pytest.mark.unit
async def test_four_scripted_test_doubles() -> None:
    principal = Principal(tenant_id="t1", user_id="u1", roles=("sales",), scopes=("read", "write"))

    # 1. ScriptedLLM
    resp = ModelResponse(
        response_id="resp_1",
        model="mock-frontier",
        provider="scripted",
        message=Message(message_id="msg_1", role="assistant", content="Verified ROI."),
        stop_reason=StopReason.COMPLETED,
        usage=UsageMetrics(input_tokens=40, output_tokens=15),
    )
    llm = ScriptedLLM([TransientInfraError("429 rate limited", status_code=429), resp])
    assert isinstance(llm, LLMProviderProtocol)

    user_msg = Message(message_id="u_1", role="user", content="Calculate mall ROI")
    tokens = await llm.count_input_tokens(model="mock-frontier", messages=[user_msg])
    assert tokens >= 1
    with pytest.raises(TransientInfraError):
        await llm.generate(model="mock-frontier", messages=[user_msg])
    actual = await llm.generate(model="mock-frontier", messages=[user_msg])
    assert actual.message.content == "Verified ROI."
    assert len(llm.recorded_calls) == 2

    # 2. ScriptedTool (idempotency prevents duplicate side effects)
    call_counter = 0

    def _mutate(args: dict[str, object], p: Principal, idem: str | None) -> ToolResultEnvelope:
        nonlocal call_counter
        del p
        call_counter += 1
        return ToolResultEnvelope.success({"count": call_counter, "args": args}, idempotency_key=idem)

    tool = ScriptedTool(
        ToolSpec(
            name="commit_order",
            description="Idempotent order commit",
            permission_tier=PermissionTier.L2_HIGH_RISK_WRITE,
        ),
        handler=_mutate,
    )
    assert isinstance(tool, ToolProtocol)
    r1 = await tool.execute(arguments={"qty": 10}, principal=principal, idempotency_key="idem_001")
    r2 = await tool.execute(arguments={"qty": 10}, principal=principal, idempotency_key="idem_001")
    assert r1.data == r2.data
    assert call_counter == 1

    # 3. ScriptedSandbox (OpenEnv 4 primitives + argv exec)
    sb = ScriptedSandbox([{"exit_code": 0, "stdout": "payback=12.4\n", "stderr": ""}])
    assert isinstance(sb, SandboxRuntimeProtocol)
    await sb.reset()
    out = await sb.exec_shell(["python3", "-I", "calc_roi.py"])
    assert out["exit_code"] == 0
    assert (await sb.state())["commands"] == 1
    await sb.close()
    with pytest.raises(RuntimeError, match="already closed"):
        await sb.exec_shell(["echo", "hi"])

    # 4. ScriptedApprover (post-approval arg tamper & replay blocked)
    approver = ScriptedApprover()
    assert isinstance(approver, ApprovalBrokerProtocol)
    args = {"project_id": "proj_1", "unit_price": "210.00"}
    digest = sha256_hex({"tool_name": "approve_project_discount", "arguments": args})
    ticket_id = await approver.request_approval(
        run_id="run_1",
        tool_name="approve_project_discount",
        arguments=args,
        action_digest=digest,
        principal=principal,
    )
    await approver.resolve_approval(
        ticket_id=ticket_id,
        resolution=ApprovalResolution(
            ticket_id=ticket_id,
            decision=ApprovalDecisionType.APPROVE,
            approver_id="director_bob",
        ),
    )
    with pytest.raises(ReceiptVerificationError, match="mutated after approval"):
        approver.consume_for_execution(
            ticket_id=ticket_id,
            tool_name="approve_project_discount",
            arguments={"project_id": "proj_1", "unit_price": "150.00"},
        )
    resolved = approver.consume_for_execution(
        ticket_id=ticket_id,
        tool_name="approve_project_discount",
        arguments=args,
    )
    assert resolved.approver_id == "director_bob"
    with pytest.raises(ReceiptVerificationError, match="already consumed"):
        approver.consume_for_execution(
            ticket_id=ticket_id,
            tool_name="approve_project_discount",
            arguments=args,
        )


@pytest.mark.unit
def test_cli_info_smoke(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["info"])
    assert rc == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["name"] == "MeowFlow"
    assert captured["mode"] == "pure_template"
