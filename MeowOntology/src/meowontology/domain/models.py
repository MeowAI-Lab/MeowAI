"""Core Enterprise Ontology 4-Tuple Models (Objects, Links, Causal Rules, Action Bindings)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ActionPermissionLevel(StrEnum):
    L1_READONLY = "L1_READONLY"
    L2_APPROVAL = "L2_APPROVAL"


class ObjectType(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type_name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="")
    primary_key: str = Field(default="id")
    properties_schema: dict[str, str] = Field(default_factory=dict)
    mapped_sql_table: str | None = Field(default=None)
    mapped_columns: dict[str, str] = Field(default_factory=dict)


class ObjectInstance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    object_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    type_name: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=256)
    properties: dict[str, Any] = Field(default_factory=dict)
    acl_roles: frozenset[str] = Field(default_factory=lambda: frozenset({"public"}))
    version: int = Field(default=1, ge=1)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)


class LinkType(BaseModel):
    model_config = ConfigDict(extra="forbid")

    link_name: str = Field(min_length=1, max_length=128)
    source_type: str = Field(min_length=1, max_length=128)
    target_type: str = Field(min_length=1, max_length=128)
    description: str = Field(default="")
    directed: bool = Field(default=True)
    cardinality: Literal["1:1", "1:N", "N:1", "N:M"] = Field(default="N:M")


class ObjectLink(BaseModel):
    model_config = ConfigDict(extra="forbid")

    link_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    link_name: str = Field(min_length=1, max_length=128)
    source_id: str = Field(min_length=1, max_length=128)
    target_id: str = Field(min_length=1, max_length=128)
    properties: dict[str, Any] = Field(default_factory=dict)
    acl_roles: frozenset[str] = Field(default_factory=lambda: frozenset({"public"}))
    weight: float = Field(default=1.0, ge=0.0)


RuleOp = Literal["eq", "neq", "gt", "gte", "lt", "lte", "in", "contains"]


class RuleCondition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str = Field(min_length=1)
    op: RuleOp
    value: Any


class CausalRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=256)
    target_type: str = Field(min_length=1, max_length=128)
    conditions: list[RuleCondition] = Field(min_length=1)
    consequence: str = Field(min_length=1)
    severity: Literal["INFO", "WARNING", "CRITICAL"] = Field(default="WARNING")
    recommended_action: str | None = Field(default=None)
    acl_roles: frozenset[str] = Field(default_factory=lambda: frozenset({"public"}))


class ActionBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_name: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    target_type: str = Field(min_length=1, max_length=128)
    permission_level: ActionPermissionLevel = Field(default=ActionPermissionLevel.L2_APPROVAL)
    description: str = Field(default="")
    required_params: list[str] = Field(default_factory=list)
    required_roles: frozenset[str] = Field(default_factory=lambda: frozenset({"admin"}))
    requires_hitl_approval: bool = Field(default=True)
    idempotent: bool = Field(default=True)


class RuleEvaluationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    rule_name: str
    object_id: str
    triggered: bool
    severity: Literal["INFO", "WARNING", "CRITICAL"]
    consequence: str
    recommended_action: str | None = None
    explanation: str


class GraphTraversalResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start_object_id: str
    visited_objects: list[ObjectInstance] = Field(default_factory=list)
    traversed_links: list[ObjectLink] = Field(default_factory=list)


class ActionValidationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed: bool
    action_name: str
    target_object_id: str
    requires_hitl_approval: bool
    permission_level: ActionPermissionLevel
    reason: str


class OntologySearchHit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    object_id: str
    type_name: str
    display_name: str
    score: float
    summary: str
    properties: dict[str, Any] = Field(default_factory=dict)
    related_links: list[dict[str, Any]] = Field(default_factory=list)
    triggered_rules: list[RuleEvaluationResult] = Field(default_factory=list)
    available_actions: list[str] = Field(default_factory=list)
