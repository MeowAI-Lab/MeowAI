"""Engine 1B: Offline Policy Compiler + ~150 LOC Pure-Python 0-LLM Deterministic Compliance Rule Engine."""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from meowgate.domain.errors import TerminalBusinessError
from meowgate.domain.ports import sha256_hex

RuleOperator = Literal[
    "required",
    "eq",
    "neq",
    "lte",
    "gte",
    "in",
    "not_in",
    "regex_forbid",
    "judged_field",
]


class ComplianceRuleSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str
    clause_ref: str
    field: str
    operator: RuleOperator
    value: Any = None
    severity: Literal["blocker", "warning"] = "blocker"
    description: str = ""


class CompiledPolicyBundle(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str
    version: str
    rules: tuple[ComplianceRuleSpec, ...]
    policy_sha256: str


class RuleAssertionOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str
    clause_ref: str
    field: str
    status: Literal["pass", "fail", "missing_field", "needs_human_judgment"]
    observed_value: Any = None
    detail: str


class ComplianceEvaluationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str
    policy_version: str
    policy_sha256: str
    verdict: Literal["pass", "reject", "needs_review"]
    llm_calls_used: int = 0  # Strictly 0 for deterministic rule engine!
    assertions: tuple[RuleAssertionOutcome, ...] = Field(default_factory=tuple)


class OfflinePolicyCompiler:
    """Compiles policy specs offline into validated, immutable, hash-pinned JSON rule bundles."""

    def compile(
        self,
        *,
        policy_id: str,
        version: str,
        raw_rules: list[dict[str, Any]],
    ) -> CompiledPolicyBundle:
        if not raw_rules:
            raise TerminalBusinessError("Policy bundle cannot have 0 rules.", error_code="EMPTY_POLICY")
        compiled: list[ComplianceRuleSpec] = []
        seen_ids: set[str] = set()
        for raw in raw_rules:
            spec = ComplianceRuleSpec.model_validate(raw)
            if spec.rule_id in seen_ids:
                raise TerminalBusinessError(
                    f"Duplicate rule_id '{spec.rule_id}' in policy '{policy_id}'.",
                    error_code="DUPLICATE_RULE_ID",
                )
            if spec.operator == "regex_forbid":
                if not isinstance(spec.value, str) or not spec.value:
                    raise TerminalBusinessError(
                        f"Rule '{spec.rule_id}' requires non-empty regex pattern.",
                        error_code="INVALID_RULE_REGEX",
                    )
                try:
                    re.compile(spec.value)
                except re.error as exc:
                    raise TerminalBusinessError(
                        f"Uncompilable regex in rule '{spec.rule_id}': {exc}",
                        error_code="INVALID_RULE_REGEX",
                    ) from None
            seen_ids.add(spec.rule_id)
            compiled.append(spec)
        digest = sha256_hex({"policy_id": policy_id, "version": version, "rules": [r.model_dump() for r in compiled]})
        return CompiledPolicyBundle(
            policy_id=policy_id,
            version=version,
            rules=tuple(compiled),
            policy_sha256=digest,
        )


def _to_comparable_decimal(val: Any) -> Decimal:
    if isinstance(val, bool):
        raise ValueError("Boolean is not a valid numeric field value")
    d = Decimal(str(val).strip())
    if not d.is_finite():
        raise ValueError("Non-finite numeric value is not comparable")
    return d


def _strict_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    return bool(a == b)


class ZeroLlmComplianceEngine:
    """0-LLM deterministic rule evaluator: 100% auditable, $0 historical re-audit, missing field -> needs_review."""

    def evaluate(
        self,
        *,
        record: dict[str, Any],
        bundle: CompiledPolicyBundle,
    ) -> ComplianceEvaluationResult:
        outcomes: list[RuleAssertionOutcome] = []
        has_blocker_fail = False
        has_needs_review = False

        for rule in bundle.rules:
            present = rule.field in record and record[rule.field] is not None
            val = record.get(rule.field)

            # Subjective clauses tagged at offline compile time ALWAYS escalate to review
            if rule.operator == "judged_field":
                has_needs_review = True
                outcomes.append(
                    RuleAssertionOutcome(
                        rule_id=rule.rule_id,
                        clause_ref=rule.clause_ref,
                        field=rule.field,
                        status="needs_human_judgment",
                        observed_value=val,
                        detail=f"Subjective clause requires reviewer/System-1 verification: {rule.description}",
                    )
                )
                continue

            # HARD INVARIANT: Missing required field NEVER guesses -> routes to needs_review!
            if not present or (isinstance(val, str) and not val.strip()):
                has_needs_review = True
                outcomes.append(
                    RuleAssertionOutcome(
                        rule_id=rule.rule_id,
                        clause_ref=rule.clause_ref,
                        field=rule.field,
                        status="missing_field",
                        observed_value=val,
                        detail=f"Field '{rule.field}' missing; never fabricate — escalate to human review.",
                    )
                )
                continue

            passed, detail = self._eval_operator(rule, val)
            if passed:
                outcomes.append(
                    RuleAssertionOutcome(
                        rule_id=rule.rule_id,
                        clause_ref=rule.clause_ref,
                        field=rule.field,
                        status="pass",
                        observed_value=val,
                        detail=detail,
                    )
                )
            else:
                if rule.severity == "blocker":
                    has_blocker_fail = True
                else:
                    has_needs_review = True
                outcomes.append(
                    RuleAssertionOutcome(
                        rule_id=rule.rule_id,
                        clause_ref=rule.clause_ref,
                        field=rule.field,
                        status="fail",
                        observed_value=val,
                        detail=detail,
                    )
                )

        if has_blocker_fail:
            verdict: Literal["pass", "reject", "needs_review"] = "reject"
        elif has_needs_review:
            verdict = "needs_review"
        else:
            verdict = "pass"
        return ComplianceEvaluationResult(
            policy_id=bundle.policy_id,
            policy_version=bundle.version,
            policy_sha256=bundle.policy_sha256,
            verdict=verdict,
            llm_calls_used=0,
            assertions=tuple(outcomes),
        )

    def reaudit_batch(
        self,
        *,
        records: list[dict[str, Any]],
        bundle: CompiledPolicyBundle,
    ) -> list[ComplianceEvaluationResult]:
        """$0 historical re-audit across new policy versions without calling any LLM."""
        return [self.evaluate(record=r, bundle=bundle) for r in records]

    @staticmethod
    def _eval_operator(rule: ComplianceRuleSpec, val: Any) -> tuple[bool, str]:
        op = rule.operator
        if op == "required":
            return True, f"Field '{rule.field}' present."
        if op == "eq":
            ok = _strict_equal(val, rule.value)
            return ok, f"{val!r} == {rule.value!r}"
        if op == "neq":
            ok = not _strict_equal(val, rule.value)
            return ok, f"{val!r} != {rule.value!r}"
        if op == "lte":
            try:
                ok = _to_comparable_decimal(val) <= _to_comparable_decimal(rule.value)
                return ok, f"{val} <= {rule.value}"
            except (InvalidOperation, ValueError) as exc:
                return False, f"Invalid numeric comparison for '{rule.field}': {exc}"
        if op == "gte":
            try:
                ok = _to_comparable_decimal(val) >= _to_comparable_decimal(rule.value)
                return ok, f"{val} >= {rule.value}"
            except (InvalidOperation, ValueError) as exc:
                return False, f"Invalid numeric comparison for '{rule.field}': {exc}"
        if op == "in":
            allowed = list(rule.value) if isinstance(rule.value, (list, tuple, set)) else []
            ok = any(_strict_equal(val, item) for item in allowed)
            return ok, f"{val!r} in {allowed!r}"
        if op == "not_in":
            forbidden = list(rule.value) if isinstance(rule.value, (list, tuple, set)) else []
            ok = not any(_strict_equal(val, item) for item in forbidden)
            return ok, f"{val!r} not in {forbidden!r}"
        if op == "regex_forbid":
            text = " ".join(str(x) for x in val) if isinstance(val, (list, tuple)) else str(val)
            m = re.search(str(rule.value), text, re.IGNORECASE)
            if m is not None:
                return False, f"Forbidden clause matched: {m.group(0)!r}"
            return True, "No forbidden clause pattern matched."
        return False, f"Unsupported operator '{op}'"
