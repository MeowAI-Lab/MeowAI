"""Wave 2 (W2-04): Default boot smoke test for MeowHarness (zero injected fakes)."""

from __future__ import annotations

from fastapi.testclient import TestClient
from meowcore.config_base import MeowBaseSettings

from meowharness.cli import build_parser
from meowharness.config import HarnessSettings
from meowharness.surfaces.app import create_app


def test_default_boot_smoke_health_docker_host_run_and_cli() -> None:
    assert isinstance(HarnessSettings(), MeowBaseSettings)
    app = create_app()
    with TestClient(app, base_url="http://meowharness:8090") as client:
        hz = client.get("/healthz")
        assert hz.status_code == 200
        rz = client.get("/readyz")
        assert rz.status_code == 200
        assert rz.json()["ready"] is True

        run = client.post(
            "/v1/runs",
            json={"prompt": "Inspect workspace readiness"},
            headers={"Authorization": "Bearer dev-eng-token"},
        )
        assert run.status_code == 200
        body = run.json()
        assert body["status"] == "completed"
        assert body["steps_used"] >= 1

    args = build_parser().parse_args(
        ["serve", "--host", "0.0.0.0", "--port", "8090", "--sqlite-path", "/tmp/h.db"]
    )
    assert args.command == "serve"
    assert args.opt_host == "0.0.0.0"
    assert args.opt_port == 8090
    assert args.sqlite_path == "/tmp/h.db"
