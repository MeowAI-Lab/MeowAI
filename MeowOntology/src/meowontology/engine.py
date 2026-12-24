"""Core Enterprise Ontology Engine with Dual Persistence (In-Memory / SQLite WAL) & ACL Pre-Filtering."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import unicodedata
from collections import deque
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from meowontology.domain.context import OntologyContext
from meowontology.domain.models import (
    ActionBinding,
    ActionPermissionLevel,
    ActionValidationResult,
    CausalRule,
    GraphTraversalResult,
    LinkType,
    ObjectInstance,
    ObjectLink,
    ObjectType,
    OntologySearchHit,
    RuleCondition,
    RuleEvaluationResult,
)


def _tokenize_search(text: str) -> set[str]:
    norm = unicodedata.normalize("NFKC", text).lower()
    words = re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", norm)
    cjk_runs = re.findall(r"[\u4e00-\u9fff]+", norm)
    out: set[str] = set(words)
    for run in cjk_runs:
        if len(run) == 1:
            out.add(run)
        else:
            for i in range(len(run) - 1):
                out.add(run[i : i + 2])
    return out


def _evaluate_condition(props: dict[str, Any], cond: RuleCondition) -> tuple[bool, str]:
    actual = props.get(cond.field)
    if actual is None:
        return False, f"{cond.field}=None"

    if cond.op == "eq":
        ok = actual == cond.value
    elif cond.op == "neq":
        ok = actual != cond.value
    elif cond.op in ("gt", "gte", "lt", "lte"):
        try:
            lhs = float(actual)
            rhs = float(cond.value)
        except (TypeError, ValueError):
            return False, f"{cond.field}={actual!r} non-numeric"
        if cond.op == "gt":
            ok = lhs > rhs
        elif cond.op == "gte":
            ok = lhs >= rhs
        elif cond.op == "lt":
            ok = lhs < rhs
        else:
            ok = lhs <= rhs
    elif cond.op == "in":
        allowed = cond.value if isinstance(cond.value, list) else [cond.value]
        ok = actual in allowed
    elif cond.op == "contains":
        ok = str(cond.value).lower() in str(actual).lower()
    else:
        ok = False
    return ok, f"{cond.field}({actual!r}) {cond.op} {cond.value!r} -> {ok}"


class OntologyEngine:
    """Tenant & ACL pre-filtered enterprise ontology engine (Objects, Links, Causal Rules, Actions)."""

    def __init__(self, sqlite_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._object_types: dict[str, ObjectType] = {}
        self._link_types: dict[str, LinkType] = {}
        self._objects: dict[tuple[str, str], ObjectInstance] = {}
        self._links: dict[tuple[str, str], ObjectLink] = {}
        self._rules: dict[tuple[str, str], CausalRule] = {}
        self._actions: dict[tuple[str, str], ActionBinding] = {}
        self._conn: sqlite3.Connection | None = None

        if sqlite_path is not None and str(sqlite_path) != ":memory:":
            path_str = str(sqlite_path)
            Path(path_str).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(path_str, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            with self._lock:
                self._conn.execute("PRAGMA journal_mode = WAL;")
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS ontology_kv (
                        kind       TEXT NOT NULL,
                        tenant_id  TEXT NOT NULL,
                        item_id    TEXT NOT NULL,
                        payload    TEXT NOT NULL,
                        PRIMARY KEY (kind, tenant_id, item_id)
                    )
                    """
                )
                self._conn.commit()
                self._hydrate_from_sqlite()

    def _hydrate_from_sqlite(self) -> None:
        if self._conn is None:
            return
        for row in self._conn.execute("SELECT kind, tenant_id, item_id, payload FROM ontology_kv").fetchall():
            kind = str(row["kind"])
            raw = str(row["payload"])
            if kind == "object_type":
                ot = ObjectType.model_validate_json(raw)
                self._object_types[ot.type_name] = ot
            elif kind == "link_type":
                lt = LinkType.model_validate_json(raw)
                self._link_types[lt.link_name] = lt
            elif kind == "object":
                obj = ObjectInstance.model_validate_json(raw)
                self._objects[(obj.tenant_id, obj.object_id)] = obj
            elif kind == "link":
                lnk = ObjectLink.model_validate_json(raw)
                self._links[(lnk.tenant_id, lnk.link_id)] = lnk
            elif kind == "rule":
                rule = CausalRule.model_validate_json(raw)
                self._rules[(rule.tenant_id, rule.rule_id)] = rule
            elif kind == "action":
                act = ActionBinding.model_validate_json(raw)
                self._actions[(act.tenant_id, act.action_name)] = act

    def _persist(self, kind: str, tenant_id: str, item_id: str, payload_json: str) -> None:
        if self._conn is None:
            return
        self._conn.execute(
            """
            INSERT INTO ontology_kv (kind, tenant_id, item_id, payload)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (kind, tenant_id, item_id) DO UPDATE SET payload = excluded.payload
            """,
            (kind, tenant_id, item_id, payload_json),
        )
        self._conn.commit()

    def _delete_persisted(self, kind: str, tenant_id: str, item_id: str) -> None:
        if self._conn is None:
            return
        self._conn.execute(
            "DELETE FROM ontology_kv WHERE kind = ? AND tenant_id = ? AND item_id = ?",
            (kind, tenant_id, item_id),
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    # ------------------------------------------------------------------
    # 1. Object Types & Object Instances
    # ------------------------------------------------------------------
    def register_object_type(self, obj_type: ObjectType) -> ObjectType:
        with self._lock:
            self._object_types[obj_type.type_name] = obj_type
            self._persist("object_type", "_global", obj_type.type_name, obj_type.model_dump_json())
            return obj_type

    def list_object_types(self) -> list[ObjectType]:
        with self._lock:
            return sorted(self._object_types.values(), key=lambda t: t.type_name)

    def upsert_object(self, ctx: OntologyContext, obj: ObjectInstance) -> ObjectInstance:
        if obj.tenant_id != ctx.tenant_id:
            raise PermissionError("Cannot write ontology object outside caller tenant.")
        with self._lock:
            if self._object_types and obj.type_name not in self._object_types:
                raise ValueError(f"Unknown ObjectType {obj.type_name!r}; register type first.")
            self._objects[(obj.tenant_id, obj.object_id)] = obj
            self._persist("object", obj.tenant_id, obj.object_id, obj.model_dump_json())
            return obj

    def get_object(self, ctx: OntologyContext, object_id: str) -> ObjectInstance | None:
        with self._lock:
            obj = self._objects.get((ctx.tenant_id, object_id))
            if obj is None or not ctx.can_access_roles(obj.acl_roles):
                return None
            return obj

    def list_objects(
        self,
        ctx: OntologyContext,
        *,
        type_name: str | None = None,
    ) -> list[ObjectInstance]:
        with self._lock:
            out = [
                obj
                for (tid, _oid), obj in self._objects.items()
                if tid == ctx.tenant_id
                and ctx.can_access_roles(obj.acl_roles)
                and (type_name is None or obj.type_name == type_name)
            ]
        out.sort(key=lambda o: o.object_id)
        return out

    def delete_object(self, ctx: OntologyContext, object_id: str) -> bool:
        with self._lock:
            obj = self._objects.get((ctx.tenant_id, object_id))
            if obj is None or not ctx.can_access_roles(obj.acl_roles):
                return False
            del self._objects[(ctx.tenant_id, object_id)]
            self._delete_persisted("object", ctx.tenant_id, object_id)
            # Clean up incident links in same tenant
            for key in [
                k
                for k, lnk in self._links.items()
                if k[0] == ctx.tenant_id and (lnk.source_id == object_id or lnk.target_id == object_id)
            ]:
                del self._links[key]
                self._delete_persisted("link", key[0], key[1])
            return True

    # ------------------------------------------------------------------
    # 2. Link Types & Directed Graph Traversal (ACL Pre-Filtered)
    # ------------------------------------------------------------------
    def register_link_type(self, link_type: LinkType) -> LinkType:
        with self._lock:
            self._link_types[link_type.link_name] = link_type
            self._persist("link_type", "_global", link_type.link_name, link_type.model_dump_json())
            return link_type

    def upsert_link(self, ctx: OntologyContext, link: ObjectLink) -> ObjectLink:
        if link.tenant_id != ctx.tenant_id:
            raise PermissionError("Cannot write ontology link outside caller tenant.")
        with self._lock:
            if (ctx.tenant_id, link.source_id) not in self._objects or (
                ctx.tenant_id,
                link.target_id,
            ) not in self._objects:
                raise ValueError("Both source_id and target_id must exist in tenant ontology.")
            self._links[(link.tenant_id, link.link_id)] = link
            self._persist("link", link.tenant_id, link.link_id, link.model_dump_json())
            return link

    def traverse(
        self,
        ctx: OntologyContext,
        start_object_id: str,
        *,
        max_hops: int = 2,
        link_names: Iterable[str] | None = None,
    ) -> GraphTraversalResult:
        """ACL & tenant pre-filtered BFS traversal over typed ontology relationships."""
        start = self.get_object(ctx, start_object_id)
        if start is None:
            return GraphTraversalResult(start_object_id=start_object_id)

        allowed_links = set(link_names) if link_names is not None else None
        visited: dict[str, ObjectInstance] = {start.object_id: start}
        traversed: list[ObjectLink] = []
        seen_links: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(start.object_id, 0)])

        with self._lock:
            tenant_links = [
                lnk
                for (tid, _lid), lnk in self._links.items()
                if tid == ctx.tenant_id
                and ctx.can_access_roles(lnk.acl_roles)
                and (allowed_links is None or lnk.link_name in allowed_links)
            ]
            link_type_map = dict(self._link_types)

            while queue:
                cur_id, depth = queue.popleft()
                if depth >= max(0, int(max_hops)):
                    continue
                for lnk in tenant_links:
                    lt = link_type_map.get(lnk.link_name)
                    directed = lt.directed if lt is not None else True
                    next_id: str | None = None
                    if lnk.source_id == cur_id:
                        next_id = lnk.target_id
                    elif not directed and lnk.target_id == cur_id:
                        next_id = lnk.source_id
                    if next_id is None:
                        continue
                    nxt_obj = self._objects.get((ctx.tenant_id, next_id))
                    if nxt_obj is None or not ctx.can_access_roles(nxt_obj.acl_roles):
                        continue
                    if lnk.link_id not in seen_links:
                        seen_links.add(lnk.link_id)
                        traversed.append(lnk)
                    if next_id not in visited:
                        visited[next_id] = nxt_obj
                        queue.append((next_id, depth + 1))

        return GraphTraversalResult(
            start_object_id=start_object_id,
            visited_objects=list(visited.values()),
            traversed_links=traversed,
        )

    # ------------------------------------------------------------------
    # 3. Deterministic Causal & Compliance Rules
    # ------------------------------------------------------------------
    def register_causal_rule(self, ctx: OntologyContext, rule: CausalRule) -> CausalRule:
        if rule.tenant_id != ctx.tenant_id:
            raise PermissionError("Cannot register causal rule outside caller tenant.")
        with self._lock:
            self._rules[(rule.tenant_id, rule.rule_id)] = rule
            self._persist("rule", rule.tenant_id, rule.rule_id, rule.model_dump_json())
            return rule

    def evaluate_rules(self, ctx: OntologyContext, object_id: str) -> list[RuleEvaluationResult]:
        """Evaluate all authorized causal rules matching `object_id`'s ObjectType."""
        obj = self.get_object(ctx, object_id)
        if obj is None:
            return []
        with self._lock:
            candidate_rules = [
                r
                for (tid, _rid), r in self._rules.items()
                if tid == ctx.tenant_id
                and r.target_type == obj.type_name
                and ctx.can_access_roles(r.acl_roles)
            ]
        results: list[RuleEvaluationResult] = []
        for rule in sorted(candidate_rules, key=lambda r: r.rule_id):
            checks = [_evaluate_condition(obj.properties, c) for c in rule.conditions]
            triggered = all(ok for ok, _ in checks)
            explanation = "; ".join(msg for _, msg in checks)
            results.append(
                RuleEvaluationResult(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    object_id=obj.object_id,
                    triggered=triggered,
                    severity=rule.severity,
                    consequence=rule.consequence,
                    recommended_action=rule.recommended_action if triggered else None,
                    explanation=explanation,
                )
            )
        return results

    # ------------------------------------------------------------------
    # 4. Controlled Action Bindings (L1 Read / L2 HITL Approval Gate)
    # ------------------------------------------------------------------
    def register_action_binding(self, ctx: OntologyContext, action: ActionBinding) -> ActionBinding:
        if action.tenant_id != ctx.tenant_id:
            raise PermissionError("Cannot register action binding outside caller tenant.")
        with self._lock:
            self._actions[(action.tenant_id, action.action_name)] = action
            self._persist("action", action.tenant_id, action.action_name, action.model_dump_json())
            return action

    def validate_action(
        self,
        ctx: OntologyContext,
        *,
        action_name: str,
        target_object_id: str,
        params: dict[str, Any] | None = None,
    ) -> ActionValidationResult:
        """Fail-closed pre-flight validation of an ontology action before execution or HITL approval."""
        with self._lock:
            action = self._actions.get((ctx.tenant_id, action_name))
        if action is None:
            return ActionValidationResult(
                allowed=False,
                action_name=action_name,
                target_object_id=target_object_id,
                requires_hitl_approval=True,
                permission_level=ActionPermissionLevel.L2_APPROVAL,
                reason=f"Action {action_name!r} is not registered in tenant ontology.",
            )
        obj = self.get_object(ctx, target_object_id)
        if obj is None:
            return ActionValidationResult(
                allowed=False,
                action_name=action_name,
                target_object_id=target_object_id,
                requires_hitl_approval=action.requires_hitl_approval,
                permission_level=action.permission_level,
                reason=f"Target object {target_object_id!r} not found or access denied.",
            )
        if obj.type_name != action.target_type:
            return ActionValidationResult(
                allowed=False,
                action_name=action_name,
                target_object_id=target_object_id,
                requires_hitl_approval=action.requires_hitl_approval,
                permission_level=action.permission_level,
                reason=f"Type mismatch: action requires {action.target_type!r}, got {obj.type_name!r}.",
            )
        if not ctx.can_access_roles(action.required_roles):
            return ActionValidationResult(
                allowed=False,
                action_name=action_name,
                target_object_id=target_object_id,
                requires_hitl_approval=action.requires_hitl_approval,
                permission_level=action.permission_level,
                reason="Caller lacks required ACL roles for this ontology action.",
            )
        supplied = params or {}
        missing = [p for p in action.required_params if p not in supplied or supplied[p] is None]
        if missing:
            return ActionValidationResult(
                allowed=False,
                action_name=action_name,
                target_object_id=target_object_id,
                requires_hitl_approval=action.requires_hitl_approval,
                permission_level=action.permission_level,
                reason=f"Missing required action parameters: {', '.join(missing)}.",
            )
        return ActionValidationResult(
            allowed=True,
            action_name=action_name,
            target_object_id=target_object_id,
            requires_hitl_approval=(
                action.requires_hitl_approval
                or action.permission_level == ActionPermissionLevel.L2_APPROVAL
            ),
            permission_level=action.permission_level,
            reason="validated",
        )

    # ------------------------------------------------------------------
    # 5. Structured Ontology Search & Text2SQL Schema Hints Export
    # ------------------------------------------------------------------
    def search(
        self,
        ctx: OntologyContext,
        query: str,
        *,
        top_k: int = 6,
    ) -> list[OntologySearchHit]:
        """Search authorized ontology objects, enrich with 1-hop links, triggered rules & actions."""
        q_toks = _tokenize_search(query)
        q_lower = query.lower()
        objects = self.list_objects(ctx)
        scored: list[tuple[float, ObjectInstance]] = []

        for obj in objects:
            searchable = (
                f"{obj.object_id} {obj.type_name} {obj.display_name} "
                f"{json.dumps(obj.properties, ensure_ascii=False)}"
            )
            o_toks = _tokenize_search(searchable)
            overlap = (len(q_toks & o_toks) / len(q_toks)) if q_toks else 0.0
            exact_id_boost = 0.45 if (obj.object_id.lower() in q_lower or obj.display_name.lower() in q_lower) else 0.0
            score = min(1.0, overlap + exact_id_boost)
            if score > 0.0:
                scored.append((round(score, 6), obj))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        hits: list[OntologySearchHit] = []
        for score, obj in scored[: max(1, int(top_k))]:
            trav = self.traverse(ctx, obj.object_id, max_hops=1)
            rel_links = [
                {
                    "link_name": lnk.link_name,
                    "source_id": lnk.source_id,
                    "target_id": lnk.target_id,
                    "properties": lnk.properties,
                }
                for lnk in trav.traversed_links
            ]
            triggered = [r for r in self.evaluate_rules(ctx, obj.object_id) if r.triggered]
            with self._lock:
                avail_actions = sorted(
                    a.action_name
                    for (tid, _an), a in self._actions.items()
                    if tid == ctx.tenant_id
                    and a.target_type == obj.type_name
                    and ctx.can_access_roles(a.required_roles)
                )
            prop_str = ", ".join(f"{k}={v}" for k, v in sorted(obj.properties.items()))
            rule_str = "; ".join(f"[{r.severity}] {r.rule_name}: {r.consequence}" for r in triggered)
            link_str = "; ".join(
                f"{lnk['source_id']} -[{lnk['link_name']}]-> {lnk['target_id']}" for lnk in rel_links
            )
            summary_parts = [f"{obj.type_name}({obj.object_id} / {obj.display_name}): {prop_str}"]
            if link_str:
                summary_parts.append(f"Relations: {link_str}")
            if rule_str:
                summary_parts.append(f"TriggeredRules: {rule_str}")
            if avail_actions:
                summary_parts.append(f"BoundActions: {', '.join(avail_actions)}")
            hits.append(
                OntologySearchHit(
                    object_id=obj.object_id,
                    type_name=obj.type_name,
                    display_name=obj.display_name,
                    score=score,
                    summary=" | ".join(summary_parts),
                    properties=obj.properties,
                    related_links=rel_links,
                    triggered_rules=triggered,
                    available_actions=avail_actions,
                )
            )
        return hits

    def export_sql_schema_hints(self) -> dict[str, Any]:
        """Export ObjectType -> SQL table/column mappings & LinkTypes as ER hints for Text2SQL."""
        with self._lock:
            tables = [
                {
                    "type_name": ot.type_name,
                    "table_name": ot.mapped_sql_table,
                    "description": ot.description,
                    "primary_key": ot.primary_key,
                    "columns": ot.mapped_columns or ot.properties_schema,
                }
                for ot in sorted(self._object_types.values(), key=lambda x: x.type_name)
                if ot.mapped_sql_table
            ]
            er_links = [
                {
                    "link_name": lt.link_name,
                    "source_type": lt.source_type,
                    "target_type": lt.target_type,
                    "cardinality": lt.cardinality,
                    "description": lt.description,
                }
                for lt in sorted(self._link_types.values(), key=lambda x: x.link_name)
            ]
        return {"tables": tables, "er_links": er_links}
