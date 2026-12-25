import json

from src.security_middleware import _tokens


def test_role_tokens_are_loaded_from_json_environment(monkeypatch):
    monkeypatch.setenv("NIDS_API_TOKENS", json.dumps({"viewer-secret": "viewer", "admin-secret": "admin"}))
    monkeypatch.delenv("NIDS_API_TOKEN", raising=False)
    assert _tokens() == {"viewer-secret": "viewer", "admin-secret": "admin"}


def test_single_token_is_admin_fallback(monkeypatch):
    monkeypatch.delenv("NIDS_API_TOKENS", raising=False)
    monkeypatch.setenv("NIDS_API_TOKEN", "one-admin-token")
    assert _tokens() == {"one-admin-token": "admin"}


def test_invalid_token_json_fails_closed(monkeypatch):
    monkeypatch.setenv("NIDS_API_TOKENS", "{not-json")
    monkeypatch.setenv("NIDS_API_TOKEN", "fallback-token")
    assert _tokens() == {}
