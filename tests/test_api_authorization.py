import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.security_middleware import install_security


def _client():
    app = FastAPI()
    install_security(app)

    @app.get("/alerts")
    def alerts():
        return {"ok": True}

    @app.post("/alerts/NIDS-1/feedback")
    def feedback():
        return {"reviewed": True}

    @app.post("/start")
    def start():
        return {"started": True}

    return TestClient(app)


def test_api_authentication_fails_closed_without_tokens(monkeypatch):
    monkeypatch.delenv("NIDS_API_TOKENS", raising=False)
    monkeypatch.delenv("NIDS_API_TOKEN", raising=False)
    monkeypatch.delenv("NIDS_API_AUTH_DISABLED", raising=False)
    response = _client().get("/alerts")
    assert response.status_code == 503


def test_viewer_can_read_but_cannot_mutate(monkeypatch):
    monkeypatch.setenv("NIDS_API_TOKENS", json.dumps({"viewer-token": "viewer"}))
    monkeypatch.delenv("NIDS_API_AUTH_DISABLED", raising=False)
    client = _client()
    assert client.get("/alerts", headers={"Authorization": "Bearer viewer-token"}).status_code == 200
    assert client.post("/start", headers={"Authorization": "Bearer viewer-token"}).status_code == 403


def test_analyst_can_submit_feedback_but_not_operate_stack(monkeypatch):
    monkeypatch.setenv("NIDS_API_TOKENS", json.dumps({"analyst-token": "analyst"}))
    monkeypatch.delenv("NIDS_API_AUTH_DISABLED", raising=False)
    client = _client()
    headers = {"Authorization": "Bearer analyst-token"}
    assert client.post("/alerts/NIDS-1/feedback", headers=headers).status_code == 200
    assert client.post("/start", headers=headers).status_code == 403
