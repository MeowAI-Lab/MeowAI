"""Wave A-05: Safe Bounded Tool JSON Repair & Strict JSON Schema Argument Validator.

Enforces enterprise ACI tool invariants before ANY authorization or side effect runs:
1. Detects unterminated JSON strings (`has_unterminated_json_string`) before any repair so truncated
   payloads NEVER silently write half-finished files (Cline invariant).
2. Performs bounded safe JSON repair (strip code fences, remove trailing commas, close braces, max 2 passes).
3. Validates `required`, `additionalProperties`, `type` (strictly rejecting `bool` masquerading as `int`/`number`),
   `enum`, `minimum`/`maximum`, `minLength`/`maxLength`, and nested objects/arrays.
4. Returns structured `INVALID_ARGUMENTS` with exact JSON paths for model self-healing.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any

_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\n?(.*?)\n?\s*```\s*$", re.DOTALL | re.IGNORECASE)


def _strip_trailing_commas_outside_strings(text: str) -> str:
    """Remove trailing commas before `}` or `]` without mutating commas inside double-quoted JSON strings."""
    out: list[str] = []
    in_str = False
    esc = False
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def has_unterminated_json_string(raw: str) -> bool:
    """Return True if raw text ends inside an unclosed JSON double-quoted string."""
    in_string = False
    escaped = False
    for ch in raw:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_string:
            escaped = True
            continue
        if ch == '"':
            in_string = not in_string
    return in_string


def repair_tool_json_bounded(
    raw: str,
    *,
    max_attempts: int = 2,
) -> tuple[dict[str, Any] | None, bool]:
    """Attempt safe bounded JSON repair; returns `(parsed_dict_or_None, was_repaired)`."""
    text = raw.strip()
    if not text or text.lower() == "null":
        return {}, bool(text)

    try:
        loaded = json.loads(text)
        if loaded is None:
            return {}, True
        if isinstance(loaded, dict):
            return dict(loaded), False
        return None, False
    except json.JSONDecodeError:
        pass

    # Never auto-close an unterminated string literal (prevents silent partial writes!)
    if has_unterminated_json_string(text):
        return None, False

    candidate = text
    for _ in range(max(1, min(max_attempts, 2))):
        m = _FENCE_RE.match(candidate)
        if m:
            candidate = m.group(1).strip()
        candidate = _strip_trailing_commas_outside_strings(candidate)

        # Balance unclosed braces/brackets outside strings
        open_braces = 0
        open_brackets = 0
        in_str = False
        esc = False
        for ch in candidate:
            if esc:
                esc = False
                continue
            if ch == "\\" and in_str:
                esc = True
                continue
            if ch == '"':
                in_str = not in_str
                continue
            if not in_str:
                if ch == "{":
                    open_braces += 1
                elif ch == "}":
                    open_braces -= 1
                elif ch == "[":
                    open_brackets += 1
                elif ch == "]":
                    open_brackets -= 1
        if open_brackets > 0:
            candidate += "]" * open_brackets
        if open_braces > 0:
            candidate += "}" * open_braces

        try:
            loaded = json.loads(candidate)
            if isinstance(loaded, dict):
                return dict(loaded), True
        except json.JSONDecodeError:
            continue

    return None, False


@dataclass(frozen=True, slots=True)
class ToolArgValidationResult:
    ok: bool
    arguments: dict[str, Any]
    error_code: str | None = None
    hint: str | None = None
    repaired: bool = False
    violations: tuple[str, ...] = ()


def _matches_json_type(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        # Explicitly reject bool masquerading as int (isinstance(True, int) is True in Python!)
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return True


def _validate_node(value: Any, schema: dict[str, Any], path: str, violations: list[str]) -> None:
    expected_type = schema.get("type")
    if isinstance(expected_type, str):
        if not _matches_json_type(value, expected_type):
            violations.append(f"{path}: expected type '{expected_type}', got '{type(value).__name__}'")
            return
    elif isinstance(expected_type, list) and not any(
        isinstance(t, str) and _matches_json_type(value, t) for t in expected_type
    ):
        violations.append(f"{path}: expected one of {expected_type}, got '{type(value).__name__}'")
        return

    if "enum" in schema and isinstance(schema["enum"], list):
        allowed = schema["enum"]
        # Use strict type+value check so True doesn't match 1 in enum
        if not any(type(value) is type(opt) and value == opt for opt in allowed):
            violations.append(f"{path}: value must be one of {allowed}")

    if isinstance(value, str):
        min_len = schema.get("minLength")
        max_len = schema.get("maxLength")
        if isinstance(min_len, int) and len(value) < min_len:
            violations.append(f"{path}: string length {len(value)} < minLength {min_len}")
        if isinstance(max_len, int) and len(value) > max_len:
            violations.append(f"{path}: string length {len(value)} > maxLength {max_len}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(value):
            violations.append(f"{path}: non-finite number {value!r} is forbidden")
            return
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if isinstance(minimum, (int, float)) and value < minimum:
            violations.append(f"{path}: value {value} < minimum {minimum}")
        if isinstance(maximum, (int, float)) and value > maximum:
            violations.append(f"{path}: value {value} > maximum {maximum}")

    if isinstance(value, list):
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                _validate_node(item, item_schema, f"{path}[{idx}]", violations)

    if isinstance(value, dict):
        props = schema.get("properties")
        prop_map = props if isinstance(props, dict) else {}
        required = schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                if isinstance(req_key, str) and req_key not in value:
                    violations.append(f"{path}.{req_key}: missing required field")
        addl = schema.get("additionalProperties", True)
        if addl is False:
            for key in sorted(value.keys()):
                if key not in prop_map:
                    violations.append(f"{path}.{key}: unexpected additional property")
        for key, sub_val in value.items():
            sub_schema = prop_map.get(key)
            if isinstance(sub_schema, dict):
                _validate_node(sub_val, sub_schema, f"{path}.{key}", violations)


class ToolArgumentValidator:
    """Server-side JSON Schema validator + bounded JSON repair for all tool invocations."""

    @staticmethod
    def validate(
        schema: dict[str, Any] | None,
        raw_args: Any,
        *,
        malformed_json: bool = False,
        raw_json_text: str | None = None,
    ) -> ToolArgValidationResult:
        repaired = False
        args: dict[str, Any]
        props = (schema or {}).get("properties") if isinstance(schema, dict) else {}
        prop_names = set(props.keys()) if isinstance(props, dict) else set()

        if malformed_json or (
            isinstance(raw_args, dict) and "_raw" in raw_args and "_raw" not in prop_names
        ):
            raw_str = raw_json_text if raw_json_text is not None else str(
                raw_args.get("_raw", "") if isinstance(raw_args, dict) else raw_args
            )
            parsed, did_repair = repair_tool_json_bounded(raw_str)
            if parsed is None:
                reason = (
                    "unterminated JSON string literal (truncated output)"
                    if has_unterminated_json_string(raw_str)
                    else "malformed JSON arguments"
                )
                return ToolArgValidationResult(
                    ok=False,
                    arguments={},
                    error_code="INVALID_ARGUMENTS",
                    hint=f"Tool call rejected: {reason}. Re-emit valid complete JSON matching the tool schema.",
                    violations=(f"$: {reason}",),
                )
            args = parsed
            repaired = did_repair
        elif raw_args is None:
            args = {}
        elif isinstance(raw_args, str):
            parsed, did_repair = repair_tool_json_bounded(raw_args)
            if parsed is None:
                return ToolArgValidationResult(
                    ok=False,
                    arguments={},
                    error_code="INVALID_ARGUMENTS",
                    hint="Tool call rejected: arguments string is not valid JSON object.",
                    violations=("$: invalid JSON string",),
                )
            args = parsed
            repaired = did_repair
        elif isinstance(raw_args, dict):
            args = dict(raw_args)
        else:
            return ToolArgValidationResult(
                ok=False,
                arguments={},
                error_code="INVALID_ARGUMENTS",
                hint=f"Tool arguments must be a JSON object, got {type(raw_args).__name__}.",
                violations=(f"$: expected object, got {type(raw_args).__name__}",),
            )

        if not schema or not isinstance(schema, dict):
            return ToolArgValidationResult(ok=True, arguments=args, repaired=repaired)

        violations: list[str] = []
        _validate_node(args, schema, "$", violations)
        if violations:
            return ToolArgValidationResult(
                ok=False,
                arguments=args,
                error_code="INVALID_ARGUMENTS",
                hint="Fix tool argument schema errors: " + "; ".join(violations[:6]),
                repaired=repaired,
                violations=tuple(violations),
            )
        return ToolArgValidationResult(ok=True, arguments=args, repaired=repaired)


# ---------------------------------------------------------------------------
# Strict JSON Schema Linting, Causal Field Ordering & Cross-Provider Compiler
# ---------------------------------------------------------------------------

_EVIDENCE_KEYS = frozenset({"evidence", "reason", "rationale", "reasoning", "analysis", "citations"})
_VERDICT_KEYS = frozenset({"verdict", "label", "decision", "score", "passed", "target", "action", "winner"})


def validate_field_ordering(schema: dict[str, Any]) -> list[str]:
    """Enforce causal evidence-before-verdict ordering in structured decision/judge schemas."""
    props = schema.get("properties")
    if not isinstance(props, dict):
        return []
    keys = [str(k).lower() for k in props]
    first_verdict = next((i for i, k in enumerate(keys) if k in _VERDICT_KEYS), None)
    last_evidence = max((i for i, k in enumerate(keys) if k in _EVIDENCE_KEYS), default=None)
    if first_verdict is not None and last_evidence is not None and last_evidence > first_verdict:
        return [f"CAUSAL_ORDER_VIOLATION: evidence field at idx {last_evidence} appears after verdict at idx {first_verdict}"]
    return []


def lint_strict_schema(
    schema: dict[str, Any],
    *,
    max_depth: int = 5,
    max_nodes: int = 256,
    enforce_evidence_first: bool = False,
) -> list[str]:
    """Lint a JSON Schema for strict structured-output portability across OpenAI/Anthropic/Gemini."""
    errors: list[str] = []
    node_count = 0

    def _walk(node: Any, path: str, depth: int) -> None:
        nonlocal node_count
        if not isinstance(node, dict):
            return
        node_count += 1
        if node_count > max_nodes:
            errors.append(f"{path}: schema exceeds max_nodes={max_nodes}")
            return
        if depth > max_depth:
            errors.append(f"{path}: schema exceeds max_depth={max_depth}")
            return
        if node.get("type") == "object" or "properties" in node:
            if node.get("additionalProperties") is not False:
                errors.append(f"{path}: object must declare additionalProperties=False")
            props = node.get("properties")
            if isinstance(props, dict):
                req = set(node.get("required") or [])
                for k, sub in props.items():
                    if k not in req:
                        errors.append(f"{path}.{k}: missing from required list")
                    _walk(sub, f"{path}.{k}", depth + 1)
        if isinstance(node.get("items"), dict):
            _walk(node["items"], f"{path}[]", depth + 1)
        for comb in ("anyOf", "oneOf", "allOf"):
            if isinstance(node.get(comb), list):
                for idx, branch in enumerate(node[comb]):
                    _walk(branch, f"{path}.{comb}[{idx}]", depth + 1)

    _walk(schema, "$", 0)
    if enforce_evidence_first:
        errors.extend(validate_field_ordering(schema))
    return errors


class JsonSchemaTransformer:
    """Normalizes Pydantic JSON Schemas for strict cross-provider structured output compatibility."""

    @classmethod
    def transform(cls, schema: dict[str, Any], *, provider: str = "openai", max_depth: int = 5) -> dict[str, Any]:
        defs = dict(schema.get("$defs") or schema.get("definitions") or {})
        prov = provider.strip().lower()

        def _visit(node: Any, depth: int, seen_refs: frozenset[str]) -> Any:
            if not isinstance(node, dict):
                return node
            if depth > max_depth:
                return {"type": "string"}
            if "$ref" in node and isinstance(node["$ref"], str):
                ref_name = node["$ref"].rsplit("/", 1)[-1]
                if ref_name in seen_refs or ref_name not in defs:
                    return {"type": "string"}
                return _visit(defs[ref_name], depth + 1, seen_refs | {ref_name})
            out: dict[str, Any] = {}
            for k, v in node.items():
                if k in ("$defs", "definitions", "$schema", "title"):
                    continue
                if prov == "gemini" and k in ("additionalProperties", "default"):
                    continue
                if k == "properties" and isinstance(v, dict):
                    out["properties"] = {pk: _visit(pv, depth + 1, seen_refs) for pk, pv in v.items()}
                elif k == "items" and isinstance(v, dict):
                    out["items"] = _visit(v, depth + 1, seen_refs)
                elif k in ("anyOf", "oneOf", "allOf") and isinstance(v, list):
                    out[k] = [_visit(b, depth + 1, seen_refs) for b in v]
                else:
                    out[k] = v
            if (out.get("type") == "object" or "properties" in out) and prov != "gemini":
                out["additionalProperties"] = False
                if isinstance(out.get("properties"), dict):
                    out["required"] = list(out["properties"].keys())
            return out

        result = _visit(schema, 0, frozenset())
        return result if isinstance(result, dict) else {"type": "object", "properties": {}, "required": []}
