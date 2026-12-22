"""Wave 2 (W2-04): Default boot smoke test & Docker env alignment for MeowVoice."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from meowcore.config_base import MeowBaseSettings

from meowvoice.api.app import create_app
from meowvoice.config import VoiceSettings


def test_default_boot_smoke_health_session_and_env_alignment(monkeypatch: pytest.MonkeyPatch) -> None:
    # W2-01 / W3-03: Verify VoiceSettings inherits MeowBaseSettings and honors shared Docker Compose env vars
    monkeypatch.setenv("MEOWRAG_URL", "http://meowrag:8000")
    monkeypatch.setenv("MEOWWIKI_URL", "http://meowwiki:8020")
    monkeypatch.setenv("MEOWFLOW_URL", "http://meowflow:8010")
    settings = VoiceSettings()
    assert isinstance(settings, MeowBaseSettings)
    assert settings.meowrag_url == "http://meowrag:8000"
    assert settings.meowwiki_url == "http://meowwiki:8020"
    assert settings.meowflow_url == "http://meowflow:8010"
    assert "meowvoice" in settings.allowed_hosts

    app = create_app()
    with TestClient(app, base_url="http://meowvoice:8030") as client:
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["status"] == "ok"
        rz = client.get("/readyz")
        assert rz.status_code == 200
        assert rz.json()["ready"] is True

        sess = client.post(
            "/v1/sessions",
            json={"direction": "webrtc", "tenant_id": "org-default", "prompt": "hello"},
            headers={"Authorization": "Bearer meowvoice-dev-token"},
        )
        assert sess.status_code == 200
        body = sess.json()
        assert "run_id" in body and "session_id" in body["session"]
