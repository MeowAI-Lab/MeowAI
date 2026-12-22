"""Engine 2A: Cross-provider Strict JSON Schema transformer, safe state-machine repair, bounded retry & JSONL."""

from __future__ import annotations

import copy
import json
import math
import re
import types
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal, TypeVar, Union, get_args, get_origin

from pydantic import BaseModel, ValidationError

from meowgate.domain.errors import (
    LengthTruncatedError,
    ModelRefusalError,
    SchemaValidationError,
)
from meowgate.domain.models import ProviderName, RawModelResponse, ServiceTier, StopReason
from meowgate.domain.protocols import ModelGatewayProtocol

TModel = TypeVar("TModel", bound=BaseModel)

StructuredMode = Literal["native_strict", "forced_tool", "no_think", "prompted_repair"]

_THINK_BLOCK_RE = re.compile(r"<think>.*?(?:</think>|$)", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)
_INVALID_LATEX_ESC_RE = re.compile(r'(?<!\\)\\(?!["\\/bfnrtu])')
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def is_optional_annotation(annotation: Any) -> bool:
    """Handles BOTH typing.Union[T, None] and Python 3.10+ types.UnionType (T | None)."""
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType):
        return type(None) in get_args(annotation)
    return False


_TOOL_BEARING_KEYS = frozenset({"tools", "tool_choice", "mcp_servers", "functions", "function_call"})


def _strip_tool_keys_recursive(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_tool_keys_recursive(v) for k, v in obj.items() if k not in _TOOL_BEARING_KEYS}
    if isinstance(obj, list):
        return [_strip_tool_keys_recursive(v) for v in obj]
    return obj


def tool_free_settings(provider_options: dict[str, Any] | None = None) -> dict[str, Any]:
    """Deep-strips tools/tool_choice/mcp_servers/functions/function_call recursively so router/guardrail/judge calls can NEVER fire tools."""
    cleaned = copy.deepcopy(dict(provider_options or {}))
    result = _strip_tool_keys_recursive(cleaned)
    return result if isinstance(result, dict) else {}


def lint_strict_schema(
    schema: dict[str, Any],
    *,
    path: str = "root",
    depth: int = 0,
    max_depth: int = 5,
) -> list[str]:
    """Startup/CI static linter enforcing Strict JSON Schema invariants (OpenAI/Anthropic subset)."""
    issues: list[str] = []
    if depth > max_depth:
        issues.append(f"{path}: nesting depth {depth} exceeds strict max_depth={max_depth}")
        return issues

    if schema.get("type") == "object":
        if schema.get("additionalProperties") is not False:
            issues.append(f"{path}: must explicitly declare additionalProperties=False")
        props = schema.get("properties", {})
        if isinstance(props, dict):
            req = set(schema.get("required", []))
            missing = sorted(set(props.keys()) - req)
            if missing:
                issues.append(f"{path}: Strict mode requires all properties in required; missing {missing}")
            for key, sub in props.items():
                if isinstance(sub, dict):
                    issues.extend(lint_strict_schema(sub, path=f"{path}.{key}", depth=depth + 1, max_depth=max_depth))
    if schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        issues.extend(lint_strict_schema(schema["items"], path=f"{path}[]", depth=depth + 1, max_depth=max_depth))
    for comb in ("anyOf", "oneOf", "allOf"):
        branches = schema.get(comb)
        if isinstance(branches, list):
            for idx, branch in enumerate(branches):
                if isinstance(branch, dict):
                    issues.extend(
                        lint_strict_schema(branch, path=f"{path}.{comb}[{idx}]", depth=depth + 1, max_depth=max_depth)
                    )
    return issues


def validate_field_ordering(
    schema: dict[str, Any],
    *,
    evidence_fields: Sequence[str] = ("evidence", "verbatim_evidence", "reason", "thought"),
    verdict_fields: Sequence[str] = ("verdict", "label", "decision", "passed", "score", "action"),
) -> list[str]:
    """Enforces causal decoder invariant: reasoning/evidence fields MUST precede verdict/label fields."""
    props = schema.get("properties")
    if not isinstance(props, dict):
        return []
    order = list(props.keys())
    ev_indices = [order.index(f) for f in evidence_fields if f in order]
    vd_indices = [order.index(f) for f in verdict_fields if f in order]
    if not ev_indices or not vd_indices:
        return []
    if max(ev_indices) > min(vd_indices):
        return [
            f"Causal field-order violation: evidence/reason fields must precede verdict fields; got order={order}"
        ]
    return []


class JsonSchemaTransformer:
    """Provider-aware JSON Schema transformer with recursion node budget & cycle truncation."""

    def __init__(self, *, max_nodes: int = 256, max_depth: int = 5) -> None:
        self._max_nodes = max_nodes
        self._max_depth = max_depth

    def transform(self, schema: dict[str, Any], *, provider: ProviderName) -> dict[str, Any]:
        defs = copy.deepcopy(schema.get("$defs", {}))
        counter = [0]
        transformed = self._walk(
            copy.deepcopy(schema),
            provider=provider,
            defs=defs,
            seen_refs=frozenset(),
            depth=0,
            counter=counter,
        )
        transformed.pop("$defs", None)
        if provider == ProviderName.ANTHROPIC:
            # Anthropic rejects top-level oneOf/anyOf/allOf on root schema
            for comb in ("oneOf", "anyOf", "allOf"):
                transformed.pop(comb, None)
        return transformed

    def _walk(
        self,
        node: dict[str, Any],
        *,
        provider: ProviderName,
        defs: dict[str, Any],
        seen_refs: frozenset[str],
        depth: int,
        counter: list[int],
    ) -> dict[str, Any]:
        counter[0] += 1
        if counter[0] > self._max_nodes or depth > self._max_depth:
            return {"type": "object", "additionalProperties": False, "properties": {}, "required": []}

        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/"):
            name = ref.removeprefix("#/$defs/")
            if name in seen_refs or name not in defs:
                return {"type": "string", "description": f"Cycle-truncated ref '{name}'"}
            target = copy.deepcopy(defs[name])
            return self._walk(
                target,
                provider=provider,
                defs=defs,
                seen_refs=seen_refs | {name},
                depth=depth + 1,
                counter=counter,
            )

        out = dict(node)
        if provider == ProviderName.GEMINI:
            out.pop("additionalProperties", None)
            out.pop("prefixItems", None)
            out.pop("const", None)
            if "oneOf" in out and "anyOf" not in out:
                out["anyOf"] = out.pop("oneOf")
        elif provider in (ProviderName.OPENAI, ProviderName.ANTHROPIC, ProviderName.SCRIPTED):
            out.pop("format", None)
            if out.get("type") == "object":
                out["additionalProperties"] = False
                props = out.get("properties", {})
                if isinstance(props, dict):
                    out["required"] = list(props.keys())

        props = out.get("properties")
        if isinstance(props, dict):
            new_props: dict[str, Any] = {}
            for k, v in props.items():
                if isinstance(v, dict):
                    new_props[k] = self._walk(
                        v,
                        provider=provider,
                        defs=defs,
                        seen_refs=seen_refs,
                        depth=depth + 1,
                        counter=counter,
                    )
                else:
                    new_props[k] = v
            out["properties"] = new_props

        items = out.get("items")
        if isinstance(items, dict):
            out["items"] = self._walk(
                items,
                provider=provider,
                defs=defs,
                seen_refs=seen_refs,
                depth=depth + 1,
                counter=counter,
            )

        for comb in ("anyOf", "oneOf", "allOf"):
            if isinstance(out.get(comb), list):
                out[comb] = [
                    self._walk(
                        b,
                        provider=provider,
                        defs=defs,
                        seen_refs=seen_refs,
                        depth=depth + 1,
                        counter=counter,
                    )
                    if isinstance(b, dict)
                    else b
                    for b in out[comb]
                ]
        return out


def reverse_null_to_undefined(data: dict[str, Any], *, optional_keys: set[str]) -> dict[str, Any]:
    """Converts OpenAI Strict `null` back to omitted optional keys while preserving falsy 0/False/''."""
    cleaned: dict[str, Any] = {}
    for k, v in data.items():
        if k in optional_keys and v is None:
            continue
        cleaned[k] = v
    return cleaned


def negotiate_structured_mode(
    *,
    provider: ProviderName,
    model: str,
    reasoning_enabled: bool = False,
) -> StructuredMode:
    """4-level automatic negotiation: native_strict -> forced_tool -> no_think -> prompted_repair."""
    low = model.lower()
    if provider in (ProviderName.OPENAI, ProviderName.ANTHROPIC, ProviderName.GEMINI, ProviderName.SCRIPTED):
        if "legacy" in low:
            return "forced_tool"
        if reasoning_enabled and "deepseek-r1" in low:
            return "no_think"
        return "native_strict"
    if provider == ProviderName.LOCAL:
        if any(k in low for k in ("qwen", "llama", "gemma")):
            return "prompted_repair"
        return "forced_tool"
    return "native_strict"


def build_provider_wire_payload(
    *,
    provider: ProviderName,
    model: str,
    schema: dict[str, Any],
    schema_name: str,
    max_tokens: int,
    temperature: float | None = 0.0,
    reasoning_effort: str = "none",
    use_responses_api: bool = True,
) -> dict[str, Any]:
    """Emits provider-safe wire parameters avoiding GPT-5 temp=0 400, Azure <16 400, and dead prefill '{'."""
    transformer = JsonSchemaTransformer()
    adapted_schema = transformer.transform(schema, provider=provider)
    safe_max_tokens = max(16, max_tokens)  # Prevents Azure OpenAI <16 HTTP 400
    payload: dict[str, Any] = {
        "model": model,
        "max_output_tokens": safe_max_tokens,
        "assistant_prefill_disabled": True,
    }
    low = model.lower()
    is_reasoning_series = any(k in low for k in ("gpt-5", "o1", "o3", "o4"))
    if not is_reasoning_series and temperature is not None:
        payload["temperature"] = temperature
    if reasoning_effort != "none":
        payload["reasoning"] = {"effort": reasoning_effort}

    if provider == ProviderName.OPENAI:
        if use_responses_api:
            payload["text"] = {
                "format": {
                    "type": "json_schema",
                    "name": schema_name,
                    "strict": True,
                    "schema": adapted_schema,
                }
            }
        else:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": schema_name, "strict": True, "schema": adapted_schema},
            }
    elif provider == ProviderName.ANTHROPIC:
        payload["output_config"] = {"format": {"type": "json_schema", "schema": adapted_schema}}
    elif provider == ProviderName.GEMINI:
        payload["response_mime_type"] = "application/json"
        payload["response_schema"] = adapted_schema
    return payload


def strip_think_tags(text: str) -> tuple[str, str]:
    """Strips DeepSeek-R1 <think>...</think> (including unclosed blocks) before JSON decoding."""
    thoughts = _THINK_BLOCK_RE.findall(text)
    cleaned = _THINK_BLOCK_RE.sub("", text).strip()
    return cleaned, "\n".join(thoughts).strip()


def has_unterminated_string(text: str) -> bool:
    """State-machine scan guarding against Cline's truncated-JSON silent corruption trap."""
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
    return in_str


def _extract_first_json_candidate(text: str) -> str:
    fence = _CODE_FENCE_RE.search(text)
    candidate = fence.group(1).strip() if fence is not None else text.strip()
    if candidate.startswith('"') and candidate.endswith('"'):
        return candidate
    for idx, ch in enumerate(candidate):
        if ch in "{[":
            return candidate[idx:]
    return candidate


def _strip_trailing_commas_outside_strings(raw: str) -> str:
    """Remove trailing commas before `}` or `]` strictly outside JSON double-quoted strings."""
    out: list[str] = []
    in_str = False
    escaped = False
    n = len(raw)
    i = 0
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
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
            while j < n and raw[j] in " \t\r\n":
                j += 1
            if j < n and raw[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strict_json_loads(raw: str) -> Any:
    def _reject_nan(token: str) -> Any:
        raise ValueError(f"Non-standard JSON constant '{token}' forbidden (allow_nan=False)")

    return json.loads(raw, parse_constant=_reject_nan)


def safe_json_parse_and_repair(
    raw_text: str,
    *,
    expected_keys: set[str] | None = None,
) -> tuple[Any, bool, str]:
    """State-machine JSON parser & safe repair: strips <think>, blocks truncated strings, forbids NaN/Inf.

    Returns (parsed_value, repaired_flag, extracted_thinking).
    """
    cleaned, thinking = strip_think_tags(raw_text)
    candidate = _extract_first_json_candidate(cleaned)

    if has_unterminated_string(candidate):
        raise LengthTruncatedError(
            "Unterminated JSON string detected; refusing blind jsonrepair to prevent silent truncation.",
            partial_text=candidate,
        )

    # 1. Direct strict parse or raw_decode (handles trailing chatter cleanly)
    try:
        val = _strict_json_loads(candidate)
        repaired = False
    except (json.JSONDecodeError, ValueError):
        repaired = True
        try:
            decoder = json.JSONDecoder(parse_constant=lambda t: (_ for _ in ()).throw(ValueError(t)))
            val, _ = decoder.raw_decode(candidate)
        except (json.JSONDecodeError, ValueError):
            # 2. Safe deterministic repairs: invalid LaTeX escapes + trailing commas outside strings ONLY
            fixed = _INVALID_LATEX_ESC_RE.sub(r"\\\\", candidate)
            fixed = _strip_trailing_commas_outside_strings(fixed)
            try:
                decoder2 = json.JSONDecoder(parse_constant=lambda t: (_ for _ in ()).throw(ValueError(t)))
                val, _ = decoder2.raw_decode(fixed)
            except (json.JSONDecodeError, ValueError) as exc:
                raise SchemaValidationError(
                    f"JSON parse failed after safe repair: {exc}",
                    violations=(str(exc),),
                ) from None

    # 3. Unwrap double-encoded JSON string (`_unquoted` pattern from BrowserUse)
    if isinstance(val, str):
        inner = val.strip()
        if (inner.startswith("{") and inner.endswith("}")) or (inner.startswith("[") and inner.endswith("]")):
            if has_unterminated_string(inner):
                raise LengthTruncatedError("Double-encoded JSON has unterminated string.", partial_text=inner)
            try:
                val = _strict_json_loads(inner)
                repaired = True
            except (json.JSONDecodeError, ValueError):
                pass

    # 4. Dropped-key guard (catches silent additionalProperties stripping or missing required fields)
    if expected_keys is not None and isinstance(val, dict):
        missing = sorted(expected_keys - set(val.keys()))
        if missing:
            raise SchemaValidationError(
                f"Missing required keys after parse: {missing}",
                violations=tuple(f"missing:{k}" for k in missing),
            )
    return val, repaired, thinking


def reject_bool_as_number(data: dict[str, Any], *, numeric_fields: set[str]) -> list[str]:
    """Explicitly rejects Python bool masquerading as int/float (since isinstance(True, int) is True)."""
    violations: list[str] = []
    for key in numeric_fields:
        if key in data and isinstance(data[key], bool):
            violations.append(f"Field '{key}' got boolean {data[key]!r} where numeric value is required.")
    return violations


def validate_typed_payload(
    data: Any,
    model_cls: type[TModel],
    *,
    strict_numeric_fields: set[str] | None = None,
) -> TModel:
    """'Parse, don't validate': rejects bool-as-int and preserves legitimate falsy 0/False/''."""
    if not isinstance(data, dict):
        raise SchemaValidationError(
            f"Expected JSON object for {model_cls.__name__}, got {type(data).__name__}",
            violations=("top_level_not_object",),
        )
    if strict_numeric_fields:
        bool_errs = reject_bool_as_number(data, numeric_fields=strict_numeric_fields)
        if bool_errs:
            raise SchemaValidationError("; ".join(bool_errs), violations=tuple(bool_errs))
    # Also auto-detect int/float model fields to reject bool everywhere!
    auto_num_errs: list[str] = []
    for fname, finfo in model_cls.model_fields.items():
        ann = finfo.annotation
        if fname in data and isinstance(data[fname], bool):
            args = get_args(ann) if get_origin(ann) in (Union, types.UnionType) else (ann,)
            if (int in args or float in args) and bool not in args:
                auto_num_errs.append(f"Field '{fname}' received bool {data[fname]!r} for numeric field.")
    if auto_num_errs:
        raise SchemaValidationError("; ".join(auto_num_errs), violations=tuple(auto_num_errs))

    try:
        return model_cls.model_validate(data)
    except ValidationError as exc:
        errs = tuple(f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors())
        raise SchemaValidationError(f"Pydantic validation failed: {'; '.join(errs)}", violations=errs) from None


def normalize_tool_arguments(raw_args: Any) -> dict[str, Any]:
    """Normalizes OpenAI str arguments vs Anthropic already-parsed dict arguments safely."""
    if isinstance(raw_args, dict):
        return dict(raw_args)
    if isinstance(raw_args, str):
        parsed, _, _ = safe_json_parse_and_repair(raw_args)
        if not isinstance(parsed, dict):
            raise SchemaValidationError("Normalized tool arguments must be a JSON object")
        return parsed
    raise SchemaValidationError(f"Unsupported tool_arguments type: {type(raw_args).__name__}")


@dataclass(slots=True)
class SchemaFlowPostGuards:
    """4 deterministic post-parse business guards ('Syntax-valid != Business-valid')."""

    valid_ids: set[str] | None = None
    id_field: str | None = None
    arithmetic_check: Callable[[dict[str, Any]], str | None] | None = None
    state_sequence_check: Callable[[dict[str, Any]], str | None] | None = None
    source_corpus: str | None = None
    evidence_field: str | None = None

    def check(self, payload: dict[str, Any]) -> list[str]:
        violations: list[str] = []
        # 1. Existence 404 check
        if self.valid_ids is not None and self.id_field is not None:
            val = payload.get(self.id_field)
            if val is not None and str(val) not in self.valid_ids:
                violations.append(f"EXISTENCE_404: '{self.id_field}'={val!r} not found in authoritative registry.")
        # 2. Deterministic arithmetic/range check
        if self.arithmetic_check is not None:
            err = self.arithmetic_check(payload)
            if err is not None:
                violations.append(f"ARITHMETIC_MISMATCH: {err}")
        # 3. Spatiotemporal / state-sequence check
        if self.state_sequence_check is not None:
            err = self.state_sequence_check(payload)
            if err is not None:
                violations.append(f"STATE_SEQUENCE_INVALID: {err}")
        # 4. Verbatim quote/evidence substring grounding check
        if self.source_corpus is not None and self.evidence_field is not None:
            ev = payload.get(self.evidence_field)
            if isinstance(ev, str) and ev.strip() and ev.strip() not in self.source_corpus:
                violations.append(f"UNGROUNDED_QUOTE: '{self.evidence_field}' not verbatim in source document.")
            elif isinstance(ev, list):
                for idx, quote in enumerate(ev):
                    if isinstance(quote, str) and quote.strip() and quote.strip() not in self.source_corpus:
                        violations.append(f"UNGROUNDED_QUOTE[{idx}]: quote not verbatim in source document.")
        return violations


@dataclass(frozen=True, slots=True)
class StructuredCallResult:
    parsed: BaseModel
    raw_response: RawModelResponse
    mode_used: StructuredMode
    repairs_used: int
    thinking_trace: str
    post_guard_ok: bool = True


class StructuredOutputPipeline:
    """Loop-free 3-layer structured output contract with bounded 1-2 repair retries (NEVER unbounded loop)."""

    def __init__(
        self,
        gateway: ModelGatewayProtocol,
        *,
        max_repair_retries: int = 2,
        max_length_escalations: int = 2,
    ) -> None:
        self._gateway = gateway
        self.max_repair_retries = min(max(0, max_repair_retries), 2)  # Hard ceiling = 2
        self.max_length_escalations = min(max(0, max_length_escalations), 2)

    async def extract_typed(
        self,
        *,
        provider: ProviderName,
        model: str,
        system_prompt: str,
        user_prompt: str,
        output_model: type[TModel],
        reasoning_effort: str = "none",
        service_tier: ServiceTier = ServiceTier.STANDARD,
        max_tokens: int = 512,
        post_guards: SchemaFlowPostGuards | None = None,
        enforce_evidence_first: bool = False,
        provider_options: dict[str, Any] | None = None,
    ) -> StructuredCallResult:
        raw_schema = output_model.model_json_schema()
        if enforce_evidence_first:
            order_issues = validate_field_ordering(raw_schema)
            if order_issues:
                raise SchemaValidationError("; ".join(order_issues), violations=tuple(order_issues))

        transformer = JsonSchemaTransformer()
        adapted = transformer.transform(raw_schema, provider=provider)
        mode = negotiate_structured_mode(
            provider=provider, model=model, reasoning_enabled=(reasoning_effort != "none")
        )
        safe_opts = tool_free_settings(provider_options)

        cur_user_prompt = user_prompt
        cur_max_tokens = max(16, max_tokens)
        repairs_used = 0
        length_escalations = 0
        last_violations: tuple[str, ...] = ()

        while True:
            resp = await self._gateway.invoke(
                provider=provider,
                model=model,
                system_prompt=system_prompt,
                user_prompt=cur_user_prompt,
                json_schema=adapted,
                schema_name=output_model.__name__,
                strict_schema=(mode == "native_strict"),
                temperature=0.0 if not any(k in model.lower() for k in ("gpt-5", "o1", "o3", "o4")) else None,
                max_tokens=cur_max_tokens,
                reasoning_effort="none" if mode == "no_think" else reasoning_effort,
                service_tier=service_tier,
                provider_options=safe_opts,
                tool_free=True,
            )

            # Pre-parse Gate 1: HTTP 200 Refusal -> 0 retries, terminal!
            if resp.stop_reason in (StopReason.REFUSAL, StopReason.CONTENT_FILTER):
                raise ModelRefusalError(
                    f"Model refused structured request ({resp.stop_reason.value}): {resp.text[:200]}",
                    refusal_reason=resp.stop_reason.value,
                )

            # Pre-parse Gate 2: Length truncation -> NEVER prefix-continue or blindly repair!
            if resp.stop_reason == StopReason.LENGTH:
                if length_escalations < self.max_length_escalations:
                    length_escalations += 1
                    cur_max_tokens = min(cur_max_tokens * 2, 16_384)
                    continue
                raise LengthTruncatedError(
                    f"Structured output truncated at max_tokens={cur_max_tokens} after {length_escalations} escalations.",
                    partial_text=resp.text,
                )

            try:
                if resp.tool_arguments is not None:
                    raw_obj: Any = normalize_tool_arguments(resp.tool_arguments)
                    thinking = ""
                else:
                    raw_obj, _, thinking = safe_json_parse_and_repair(resp.text)

                parsed = validate_typed_payload(raw_obj, output_model)
                if post_guards is not None:
                    pg_errs = post_guards.check(parsed.model_dump())
                    if pg_errs:
                        raise SchemaValidationError("; ".join(pg_errs), violations=tuple(pg_errs))
                return StructuredCallResult(
                    parsed=parsed,
                    raw_response=resp,
                    mode_used=mode,
                    repairs_used=repairs_used,
                    thinking_trace=thinking,
                    post_guard_ok=True,
                )
            except (SchemaValidationError, LengthTruncatedError) as exc:
                if isinstance(exc, LengthTruncatedError):
                    if length_escalations < self.max_length_escalations:
                        length_escalations += 1
                        cur_max_tokens = min(cur_max_tokens * 2, 16_384)
                        continue
                    raise
                last_violations = exc.violations or (str(exc),)
                if repairs_used >= self.max_repair_retries:
                    raise SchemaValidationError(
                        f"Bounded repair cap ({self.max_repair_retries}) exhausted: {'; '.join(last_violations)}",
                        violations=last_violations,
                    ) from None
                repairs_used += 1
                cur_user_prompt = (
                    f"{user_prompt}\n\n"
                    f"[VIOLATION] {'; '.join(last_violations)} | "
                    f"[FIX] Return a single valid JSON object strictly matching {output_model.__name__}."
                )


async def parse_jsonl_stream(
    lines: AsyncIterator[str],
    output_model: type[TModel],
) -> AsyncIterator[tuple[int, TModel | None, str | None]]:
    """Streaming NDJSON/JSONL batch parser validating each item atomically per line (never partial JSON)."""
    line_no = 0
    async for raw_line in lines:
        line_no += 1
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj, _, _ = safe_json_parse_and_repair(stripped)
            parsed = validate_typed_payload(obj, output_model)
            yield (line_no, parsed, None)
        except Exception as exc:  # noqa: BLE001
            yield (line_no, None, str(exc))


def safe_extract_non_falsy(payload: dict[str, Any], key: str, default: Any = None) -> Any:
    """Preserves legitimate falsy structured outputs (0, False, ''); only falls back on missing/None."""
    val = payload.get(key)
    return val if val is not None else default


def is_finite_score(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)
