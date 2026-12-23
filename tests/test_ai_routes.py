"""/api/ai/* through the real app. Fake providers and cipher, no network."""
from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from aegis.ai.providers import Providers
from aegis.api.app import create_app
from aegis.service import AegisCore

TOKEN = "t" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ANSWER = {"verdict": "clean", "confidence": 0.7, "family": "", "summary": "Harmless.", "reasons": [],
          "recommended_action": "allow"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    core = AegisCore()
    reply = lambda r: httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(ANSWER)}}]})  # noqa: E731
    core.ai.providers = Providers(http=httpx.Client(transport=httpx.MockTransport(reply)))
    core.ai.keys._protect = lambda b: b[::-1]
    core.ai.keys._unprotect = lambda b: b[::-1]
    core.ai.verify_signature = lambda p: {"status": "unsigned", "signer": ""}
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<!doctype html><title>x</title>")
    app = create_app(core, TOKEN, ui)
    with TestClient(app, base_url="http://127.0.0.1", headers=AUTH, raise_server_exceptions=False) as c:
        c.core = core
        yield c
    core.close()


def test_key_lifecycle_and_masking(client):
    assert client.get("/api/ai/keys").json() == {"keys": [], "strategy": "failover"}
    r = client.post("/api/ai/keys", json={"provider": "openai", "key": "sk-route-secret-wxyz", "label": "one"})
    assert r.status_code == 200 and r.json()["key"] == "sk-…wxyz"
    kid = r.json()["id"]
    assert "route-secret" not in client.get("/api/ai/keys").text
    r = client.put(f"/api/ai/keys/{kid}", json={"label": "renamed", "key": "sk-…wxyz", "priority": 5})
    assert r.json()["label"] == "renamed" and r.json()["priority"] == 5
    assert client.post(f"/api/ai/keys/{kid}/test").json()["ok"]
    assert client.post("/api/ai/test-all").json()["ok"] == 1
    usage = client.get("/api/ai/usage").json()
    assert usage["today"]["requests"] == 2 and usage["keys"][0]["uses"] == 2
    assert client.delete(f"/api/ai/keys/{kid}").json() == {"ok": True}
    assert client.delete(f"/api/ai/keys/{kid}").status_code == 404
    assert "route-secret" not in json.dumps(client.core.db.query("SELECT * FROM events"))


def test_validation_errors(client):
    r = client.post("/api/ai/keys", json={"provider": "nope", "key": "sk-abcdefgh"})
    assert r.status_code == 422 and r.json()["error"] == "invalid_request" and r.json()["message"]
    assert client.post("/api/ai/keys/99/test").status_code == 404
    assert client.put("/api/ai/keys/abc", json={}).status_code == 404
    assert client.put("/api/ai/settings", json={"strategy": "x"}).status_code == 422
    assert client.post("/api/ai/analyze", json={}).status_code == 422
    assert client.post("/api/ai/analyze", json={"path": "\\\\server\\share\\a.exe"}).status_code >= 400


def test_requires_token(client):
    anon = TestClient(client.app, base_url="http://127.0.0.1")
    assert anon.get("/api/ai/keys").status_code == 401


def test_settings_and_analyze(client, tmp_path):
    s = client.get("/api/ai/settings").json()
    assert s["models"]["anthropic"] == "claude-opus-5-5" and s["send_content_allowed"] is False
    s = client.put("/api/ai/settings", json={"strategy": "round_robin", "models": {"openai": "m2"}}).json()
    assert s["strategy"] == "round_robin" and s["models"]["openai"] == "m2" and s["models"]["gemini"]

    path = tmp_path / "a.ps1"
    path.write_text("Write-Host hello\n")
    assert client.post("/api/ai/analyze", json={"path": str(path)}).json()["status"] == "no_keys"
    client.post("/api/ai/keys", json={"provider": "openai", "key": "sk-route-secret-wxyz"})
    r = client.post("/api/ai/analyze", json={"path": str(path)}).json()
    assert r["status"] == "ok" and r["result"]["verdict"] == "clean" and r["result"]["model"] == "m2"
    r = client.post("/api/ai/analyze", json={"path": str(path), "include_content": True})
    assert r.status_code == 403 and r.json()["error"] == "content_not_allowed"
    assert client.post("/api/ai/analyze", json={"detection_id": 12345}).status_code == 404
    assert client.get("/api/ai/results/1").json() == {"result": None}


def test_explain_behavior_route(client):
    body = {"app": "x.exe", "timeline": [{"time": "1", "action": "connect", "target": "1.2.3.4", "why": "unknown"}]}
    out = client.post("/api/ai/explain-behavior", json=body).json()
    assert out["provider"] == "local" and out["risk"] == "medium"
    assert set(out) == {"purpose", "risk", "summary", "recommended_action", "confidence", "provider"}
    assert client.post("/api/ai/explain-behavior", json={"evidence": body}).json() == out
