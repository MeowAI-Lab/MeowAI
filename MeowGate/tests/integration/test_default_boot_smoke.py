"""Wave 2 (W2-04): Default boot smoke test for MeowGate (zero injected fakes)."""

from __future__ import annotations

from fastapi.testclient import TestClient
from meowcore.config_base import MeowBaseSettings

from meowgate.cli import main as cli_main
from meowgate.config import GateSettings
from meowgate.surfaces.app import create_app
from meowgate.surfaces.rest_and_a2a import issue_gate_bearer_token


def test_default_boot_smoke_health_docker_host_repeated_route_and_cli() -> None:
    assert isinstance(GateSettings(), MeowBaseSettings)
    app = create_app()
    tok = issue_gate_bearer_token(tenant_id="tenant_smoke", user_id="u1")
    with TestClient(app, base_url="http://meowgate:8095") as client:
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["status"] == "ok"
        assert "kill_switch" in hz.json()
        rz = client.get("/readyz")
        assert rz.status_code == 200
        assert rz.json()["ready"] is True

        # Repeated calls on default create_app() MUST never hit 500 ScriptedGateway exhausted!
        for idx in range(5):
            r = client.post(
                "/v1/route",
                json={"text": f"Standard operational inquiry #{idx}"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert r.status_code == 200
            assert "target" in r.json()

    assert cli_main(["info"]) == 0
