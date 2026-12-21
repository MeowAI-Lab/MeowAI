"""Wave 2 (W2-04): Default boot smoke test & Docker env alignment for MeowHub (:8040/:8041)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from meowcore.config_base import MeowBaseSettings

from meowhub.api.control_app import create_control_app
from meowhub.config import HubSettings
from meowhub.proxy.egress_app import create_egress_proxy_app


def test_default_boot_smoke_control_proxy_and_env_alignment(monkeypatch: pytest.MonkeyPatch) -> None:
    # W2-01 / W3-03: Verify HubSettings inherits MeowBaseSettings & honors Docker Compose env vars
    monkeypatch.setenv("MEOWHARNESS_URL", "http://meowharness:8090")
    monkeypatch.setenv("MEOWRAG_URL", "http://meowrag:8000")
    settings = HubSettings()
    assert isinstance(settings, MeowBaseSettings)
    assert settings.meowharness_url == "http://meowharness:8090"
    assert settings.meowrag_url == "http://meowrag:8000"

    ctrl_app = create_control_app()
    with TestClient(ctrl_app, base_url="http://meowhub:8040") as client:
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["status"] == "ok"
        rz = client.get("/readyz")
        assert rz.status_code == 200
        assert rz.json()["ready"] is True

    proxy_app = create_egress_proxy_app()
    with TestClient(proxy_app, base_url="http://meowhub-proxy:8041") as pclient:
        phz = pclient.get("/healthz")
        assert phz.status_code == 200
