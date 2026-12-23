"""API v2: status additions (badges/problems/features/scans), scan dismiss, next-phase placeholder, JsApi."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app
from aegis.main import JsApi
from aegis.service import AegisCore

TOKEN = "t" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def core(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    c = AegisCore()
    yield c
    c.close()


@pytest.fixture
def client(core, tmp_path):
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<html><head></head><body>x</body></html>")
    with TestClient(create_app(core, TOKEN, ui), base_url="http://127.0.0.1", headers=AUTH,
                    raise_server_exceptions=False) as c:
        yield c


def test_status_has_ui_fields(client):
    st = client.get("/api/status").json()
    assert set(st["badges"]) == {"overview", "scan", "update", "setup"}
    assert isinstance(st["problems"], list) and isinstance(st["features"], list) and isinstance(st["scans"], list)
    assert {f["id"] for f in st["features"]} >= {"folderguard", "web", "firewall", "ai", "securefiles", "netinspector"}
    assert st["badges"]["overview"] == len(st["problems"])


def test_disabled_module_becomes_problem_and_badge(client):
    client.post("/api/protection/realtime/toggle", json={"enabled": False})
    st = client.get("/api/status").json()
    p = next(x for x in st["problems"] if x["id"] == "off:realtime")
    assert p["title"] == "Real-time file system protection is paused"
    assert p["fix_action"] == "enable:realtime" and p["fix_label"]
    assert st["badges"]["setup"] == 1 and st["state"] == "threat"


def test_scan_cards_and_dismiss(client, core):
    core.db.execute("INSERT INTO scans(kind,started,finished,status,files_scanned,threats,paths) "
                    "VALUES('full',1,2,'completed',10,3,'[]')")
    sid = core.db.query("SELECT id FROM scans")[0]["id"]
    st = client.get("/api/status").json()
    card = st["scans"][0]
    assert card["id"] == sid and card["title"] == "Full scan" and card["result"] == "detections"
    assert card["dismissed"] is False and st["badges"]["scan"] == 1
    assert client.post(f"/api/scan/{sid}/dismiss").json()["dismissed"] is True
    st = client.get("/api/status").json()
    assert st["scans"][0]["dismissed"] is True and st["badges"]["scan"] == 0
    assert client.post("/api/scan/9999/dismiss").status_code == 404


def test_unimplemented_tool_paths_still_answer_next_phase(client):
    r = client.get("/api/tools/does-not-exist")
    assert r.status_code == 501
    assert r.json()["error"] == "next_phase" and r.json()["message"] == "Available in the next update"


def test_placeholders_require_auth(client):
    anon = TestClient(client.app, base_url="http://127.0.0.1", raise_server_exceptions=False)
    assert anon.get("/api/tools/processes").status_code == 401


def test_existing_report_route_still_works(client):
    assert client.get("/api/reports/threats?fmt=json").status_code == 200


def test_jsapi_is_safe_without_window():
    js = JsApi()
    assert js.is_frameless() is True
    js.minimize()
    js.close()
    assert js.toggle_maximize() in (False, True)
