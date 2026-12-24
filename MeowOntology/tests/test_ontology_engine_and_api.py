"""Offline unit & integration tests for standalone MeowOntology (:8050)."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from meowontology.domain.context import OntologyContext
from meowontology.domain.models import (
    ActionBinding,
    ActionPermissionLevel,
    CausalRule,
    LinkType,
    ObjectInstance,
    ObjectLink,
    ObjectType,
    RuleCondition,
)
from meowontology.engine import OntologyEngine
from meowontology.server import create_app, issue_ontology_jwt


def _seed_engine(engine: OntologyEngine) -> OntologyContext:
    admin_ctx = OntologyContext(
        tenant_id="tenant_default",
        user_id="admin_1",
        acl_roles=frozenset({"admin", "public", "ops"}),
    )
    engine.register_object_type(
        ObjectType(
            type_name="Device",
            description="Enterprise hardware asset",
            primary_key="device_id",
            properties_schema={"sku": "str", "temp_c": "float", "status": "str"},
            mapped_sql_table="sku_catalog",
            mapped_columns={"sku": "sku", "warranty_years": "warranty_years"},
        )
    )
    engine.register_object_type(
        ObjectType(
            type_name="Contract",
            description="Service SLA contract",
            primary_key="contract_id",
            properties_schema={"sla_hours": "int", "tier": "str"},
        )
    )
    engine.register_link_type(
        LinkType(
            link_name="COVERED_BY",
            source_type="Device",
            target_type="Contract",
            directed=True,
            cardinality="N:1",
        )
    )
    engine.upsert_object(
        admin_ctx,
        ObjectInstance(
            object_id="dev_001",
            tenant_id="tenant_default",
            type_name="Device",
            display_name="核心控制器 CTL-02",
            properties={"sku": "CTL-02", "temp_c": 88.5, "status": "overheating"},
            acl_roles=frozenset({"public", "ops"}),
        ),
    )
    engine.upsert_object(
        admin_ctx,
        ObjectInstance(
            object_id="ctr_vip_01",
            tenant_id="tenant_default",
            type_name="Contract",
            display_name="金牌 4 小时 SLA 协议",
            properties={"sla_hours": 4, "tier": "gold"},
            acl_roles=frozenset({"ops"}),
        ),
    )
    engine.upsert_link(
        admin_ctx,
        ObjectLink(
            link_id="lnk_1",
            tenant_id="tenant_default",
            link_name="COVERED_BY",
            source_id="dev_001",
            target_id="ctr_vip_01",
            acl_roles=frozenset({"ops"}),
        ),
    )
    engine.register_causal_rule(
        admin_ctx,
        CausalRule(
            rule_id="rule_overheat",
            tenant_id="tenant_default",
            name="高温停机保护规则",
            target_type="Device",
            conditions=[RuleCondition(field="temp_c", op="gt", value=80.0)],
            consequence="设备超过 80°C 安全阈值，需立即降频或派单检修。",
            severity="CRITICAL",
            recommended_action="dispatch_maintenance",
            acl_roles=frozenset({"public", "ops"}),
        ),
    )
    engine.register_action_binding(
        admin_ctx,
        ActionBinding(
            action_name="dispatch_maintenance",
            tenant_id="tenant_default",
            target_type="Device",
            permission_level=ActionPermissionLevel.L2_APPROVAL,
            description="Dispatch on-site maintenance ticket",
            required_params=["reason"],
            required_roles=frozenset({"ops"}),
            requires_hitl_approval=True,
        ),
    )
    return admin_ctx


@pytest.mark.unit
def test_ontology_4tuple_traversal_rules_actions_and_acl_isolation(tmp_path: Path) -> None:
    db_file = tmp_path / "onto.db"
    engine = OntologyEngine(sqlite_path=db_file)
    _seed_engine(engine)
    engine.close()

    # Reload from SQLite WAL to verify durability
    reloaded = OntologyEngine(sqlite_path=db_file)
    ops_ctx = OntologyContext(tenant_id="tenant_default", user_id="ops_1", acl_roles=frozenset({"ops"}))
    pub_ctx = OntologyContext(tenant_id="tenant_default", user_id="pub_1", acl_roles=frozenset({"public"}))
    other_tenant = OntologyContext(tenant_id="tenant_other", user_id="u2", acl_roles=frozenset({"admin"}))

    # 1. Tenant & ACL pre-filtering on traversal
    ops_trav = reloaded.traverse(ops_ctx, "dev_001", max_hops=2)
    assert {o.object_id for o in ops_trav.visited_objects} == {"dev_001", "ctr_vip_01"}
    pub_trav = reloaded.traverse(pub_ctx, "dev_001", max_hops=2)
    assert {o.object_id for o in pub_trav.visited_objects} == {"dev_001"}  # ops-only contract hidden!
    assert reloaded.get_object(other_tenant, "dev_001") is None

    # 2. Causal rule evaluation & structured ontology search
    rule_evals = reloaded.evaluate_rules(ops_ctx, "dev_001")
    assert len(rule_evals) == 1 and rule_evals[0].triggered is True
    hits = reloaded.search(ops_ctx, "CTL-02 温度异常")
    assert len(hits) >= 1 and hits[0].object_id == "dev_001"
    assert "dispatch_maintenance" in hits[0].available_actions

    # 3. Action binding validation (Fail-Closed on missing role or missing params)
    denied_role = reloaded.validate_action(
        pub_ctx, action_name="dispatch_maintenance", target_object_id="dev_001", params={"reason": "overheat"}
    )
    assert denied_role.allowed is False
    denied_param = reloaded.validate_action(
        ops_ctx, action_name="dispatch_maintenance", target_object_id="dev_001", params={}
    )
    assert denied_param.allowed is False
    allowed = reloaded.validate_action(
        ops_ctx, action_name="dispatch_maintenance", target_object_id="dev_001", params={"reason": "88.5C"}
    )
    assert allowed.allowed is True and allowed.requires_hitl_approval is True

    # 4. SQL schema hints export
    hints = reloaded.export_sql_schema_hints()
    assert len(hints["tables"]) == 1 and hints["tables"][0]["table_name"] == "sku_catalog"
    reloaded.close()


@pytest.mark.integration
async def test_ontology_standalone_rest_api() -> None:
    engine = OntologyEngine()
    _seed_engine(engine)
    secret = "test_onto_secret_32_bytes_minimum!"
    app = create_app(engine, jwt_secret=secret)
    tok = issue_ontology_jwt(
        tenant_id="tenant_default",
        user_id="ops_1",
        acl_roles=["ops", "public"],
        secret=secret,
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        h = await client.get("/healthz")
        assert h.status_code == 200 and h.json()["service"] == "MeowOntology"

        s = await client.post(
            "/v1/ontology/search",
            headers={"Authorization": f"Bearer {tok}"},
            json={"query": "CTL-02", "top_k": 3},
        )
        assert s.status_code == 200 and len(s.json()["hits"]) >= 1

        v = await client.post(
            "/v1/ontology/actions/validate",
            headers={"Authorization": f"Bearer {tok}"},
            json={"action_name": "dispatch_maintenance", "target_object_id": "dev_001", "params": {"reason": "hot"}},
        )
        assert v.status_code == 200 and v.json()["allowed"] is True
