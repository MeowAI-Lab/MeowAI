"""Wave 2 (W2-04): Default boot smoke test for MeowFlow (zero injected fakes)."""

from __future__ import annotations

from fastapi.testclient import TestClient
from meowcore.config_base import MeowBaseSettings

from meowflow.cli import build_parser
from meowflow.config import FlowSettings
from meowflow.transports.app import create_app


def test_default_boot_smoke_health_docker_host_run_and_cli() -> None:
    assert isinstance(FlowSettings(), MeowBaseSettings)
    app = create_app()
    with TestClient(app, base_url="http://meowflow:8010") as client:
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["status"] == "ok"
        rz = client.get("/readyz")
        assert rz.status_code == 200
        assert rz.json()["ready"] is True

        run = client.post(
            "/v1/runs",
            json={"query": "Standard operational check"},
            headers={"Authorization": "Bearer dev-sales-token"},
        )
        assert run.status_code == 200
        body = run.json()
        assert body["status"] == "completed"
        assert "intake" in body["executed_nodes"]

    args = build_parser().parse_args(["serve", "--host", "0.0.0.0", "--port", "8010", "--sqlite-path", "/tmp/f.db"])
    assert args.command == "serve"
    assert args.host == "0.0.0.0"
    assert args.port == 8010
    assert args.sqlite_path == "/tmp/f.db"
