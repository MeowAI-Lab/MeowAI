"""Wave 0 Security Negative Tests for MeowRAG: SQL comma-join isolation & full-spectrum SSRF."""

from __future__ import annotations

import pytest

from meowrag.domain.context import RequestContext
from meowrag.ingestion.security import IngestionSecurityError, validate_url_ssrf
from meowrag.retrieval.sql_track import SafeReadOnlySQLTrack, SQLGuardViolationError


@pytest.mark.regression
async def test_sql_track_blocks_comma_join_and_quoted_ident_and_isolates_explicit_join() -> None:
    track = SafeReadOnlySQLTrack(
        seed_rows=[
            {
                "tenant_id": "tenant_a",
                "sku": "SKU-A1",
                "name": "Alpha",
                "category": "cat1",
                "list_price_cny": 100.0,
                "stock_qty": 10,
                "warranty_years": 3,
            },
            {
                "tenant_id": "tenant_b",
                "sku": "SKU-B-SECRET",
                "name": "Beta Secret",
                "category": "cat1",
                "list_price_cny": 999.0,
                "stock_qty": 5,
                "warranty_years": 5,
            },
        ]
    )
    ctx_a = RequestContext(tenant_id="tenant_a", user_id="u_a", acl_roles=frozenset({"engineer"}))

    # W0-05: Comma-join MUST be rejected (previously leaked tenant_b rows!)
    with pytest.raises(SQLGuardViolationError, match="comma joins"):
        await track.execute_readonly(
            ctx_a,
            "SELECT a.sku, b.sku AS other_sku FROM sku_catalog a, sku_catalog b LIMIT 10",
        )

    # Quoted table identifier MUST be rejected
    with pytest.raises(SQLGuardViolationError, match="quoted"):
        await track.execute_readonly(ctx_a, 'SELECT sku FROM "sku_catalog" LIMIT 10')

    # Explicit JOIN is allowed AND both sides are strictly tenant-scoped
    rows = await track.execute_readonly(
        ctx_a,
        "SELECT a.sku, b.name FROM sku_catalog AS a JOIN sku_catalog AS b ON a.category = b.category LIMIT 10",
    )
    assert len(rows) == 1
    assert rows[0]["sku"] == "SKU-A1"
    assert all("B-SECRET" not in str(r) for r in rows)
    track.close()


@pytest.mark.regression
def test_ssrf_blocks_cgnat_6to4_mapped_ipv6_obfuscated_and_imdsv6() -> None:
    forbidden_urls = (
        "http://100.64.0.1/secret",
        "http://[2002:7f00:1::]/secret",
        "http://[::ffff:127.0.0.1]/secret",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[64:ff9b::169.254.169.254]/latest",
        "http://0177.0.0.1/admin",
        "http://0x7f000001/admin",
    )
    for url in forbidden_urls:
        with pytest.raises(IngestionSecurityError):
            validate_url_ssrf(url)

    # Public IP still allowed
    pinned = validate_url_ssrf(
        "https://docs.example.org/guide.md",
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    assert pinned.pinned_ip == "93.184.216.34"
