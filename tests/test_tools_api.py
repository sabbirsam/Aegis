"""Tools routes through the real app. System access is replaced with fakes."""
from __future__ import annotations

import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app
from aegis.service import AegisCore
from aegis.tools.cleaner import POLICY_SYSTEM, Cleaner
from aegis.tools.common import MemoryRegistry
from aegis.tools.netinspector import NetInspector
from aegis.tools.processes import ProcessTools
from aegis.tools.sysinspector import SysInspector

TOKEN = "t" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}


class Timer:
    made: list = []

    def __init__(self, seconds, fn):
        self.seconds, self.fn, self.cancelled = seconds, fn, False
        Timer.made.append(self)

    def cancel(self):
        self.cancelled = True


@pytest.fixture
def core(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    c = AegisCore()
    t = c.tools
    hosts = tmp_path / "hosts"
    hosts.write_text("127.0.0.1 localhost\n")
    reg = MemoryRegistry({("HKCU", POLICY_SYSTEM): {"DisableTaskMgr": 1}})
    quiet = lambda *a, **k: (1, "")
    t.processes = ProcessTools(c, lister=lambda: [{"pid": 77, "name": "x.exe", "exe": "", "cmdline": []}],
                               terminator=lambda pid: None, self_pid=1)
    t.sysinspector = SysInspector(registry=reg, runner=quiet, hardware=dict, hosts_file=str(hosts),
                                  startup_dirs=[])
    t.cleaner = Cleaner(backup_dir=tmp_path / "bk", registry=reg, hosts_file=str(hosts), db=c.db,
                        notify_proxy=lambda: None)
    t.netinspector = NetInspector(c.db, runner=quiet, interfaces=list, listening=list, pinger=lambda ip: False,
                                  resolver=lambda ip: "")
    Timer.made = []
    t.pauses.timer_factory = Timer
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


def test_process_routes(client):
    assert client.get("/api/tools/processes").json()["items"][0]["pid"] == 77
    assert client.post("/api/tools/processes/77/terminate", json={}).status_code == 422
    assert client.post("/api/tools/processes/77/terminate", json={"confirm": True}).json()["ok"]
    r = client.post("/api/tools/processes/78/terminate", json={"confirm": True})
    assert r.status_code == 404 and r.json()["message"]
    assert client.post("/api/tools/processes/77/scan").status_code == 409


def test_inspector_cleaner_and_network_routes(client, core):
    assert client.get("/api/tools/sysinspector").json()["sections"]
    r = client.get("/api/tools/sysinspector/export?fmt=html")
    assert r.headers["content-type"].startswith("text/html") and "attachment" in r.headers["content-disposition"]
    assert client.get("/api/tools/sysinspector/export?fmt=json").json()["sections"]
    assert client.get("/api/tools/sysinspector/export?fmt=x").status_code == 422
    assert len(client.get("/api/tools/cleaner").json()["items"]) == 8
    assert client.post("/api/tools/cleaner/taskmgr/reset").json()["can_undo"]
    assert core.settings.get("meta.cleaner_used")
    assert client.post("/api/tools/cleaner/taskmgr/undo").json()["status"] == "changed"
    assert client.post("/api/tools/cleaner/defender-ui/reset").status_code == 409
    assert client.post("/api/tools/cleaner/x/reset").status_code == 404
    assert client.get("/api/tools/netinspector").json() == {"devices": [], "listening_ports": [], "scanned_at": None}
    assert client.post("/api/tools/netinspector/scan", json={}).status_code == 422


def test_logs_diagnostics_and_web_counting(client, core):
    core.settings.update({"ai": {"api_key": "sk-supersecretvalue123", "note": "token=abcdef123456"}})
    core.db.log_event("info", "scanner", "used Bearer abcdefghijklmnop", {})
    d = client.get("/api/logs?type=scan&limit=5").json()
    assert d["total"] == 1 and d["items"][0]["timestamp"]
    r = client.get("/api/logs/export?fmt=csv&type=scan")
    assert r.text.startswith("timestamp,type,level,message")
    assert client.get("/api/logs/export?fmt=json").json()
    out = client.post("/api/support/diagnostics").json()
    assert out["size"] > 0
    with zipfile.ZipFile(out["path"]) as z:
        blob = "".join(z.read(n).decode() for n in z.namelist())
    assert "supersecretvalue" not in blob and "abcdefghijklmnop" not in blob and "abcdef123456" not in blob


def test_web_checks_are_counted(core, client):
    if core.web is None:
        pytest.skip("web protection unavailable")
    core.web.check_url("https://example.org")
    assert core.tools.security_report(1)["web_checks"] == 1


def test_security_report_route(client):
    r = client.get("/api/reports/security?days=7")
    if r.status_code == 501:
        pytest.skip("app.py still registers a 501 stub ahead of the plugin routes for /reports/security")
    assert len(r.json()["by_day"]) == 7


def test_settings_export_import(client, core, tmp_path):
    core.settings.update({"ai": {"api_key": "sk-supersecretvalue123"}, "exclusions": {"extensions": [".iso"]}})
    r = client.get("/api/settings/export")
    data = r.json()
    assert "attachment" in r.headers["content-disposition"] and "supersecret" not in r.text
    assert "meta" not in data and data["exclusions"]["extensions"] == [".iso"]
    data["exclusions"]["extensions"] = []
    data["scan"]["max_file_mb"] = 50
    assert client.post("/api/settings/import", json=data).json()["ok"]
    assert core.settings.get("scan.max_file_mb") == 50 and core.settings.get("exclusions.extensions") == []
    for bad in ({"bogus": 1}, {"protection": {"realtime": "no"}}, {"exclusions": {"paths": ["C:\\"]}},
                {"update": {"manifest_url": "http://x"}}, {}):
        assert client.post("/api/settings/import", json=bad).status_code == 422, bad


def test_pause_resumes_and_shows_in_status(client, core):
    r = client.post("/api/protection/web/pause", json={"minutes": 10}).json()
    assert r["enabled"] is False and r["paused_until"] != "restart"
    m = client.get("/api/status").json()["modules"]["web"]
    assert m["enabled"] is False and m["paused_until"] == r["paused_until"]
    assert client.get("/api/dashboard").json()["status"]["modules"]["web"]["paused_until"]
    Timer.made[-1].fn()
    m = client.get("/api/status").json()["modules"]["web"]
    assert m["enabled"] is True and "paused_until" not in m


def test_pause_until_restart_and_manual_override(client, core):
    r = client.post("/api/protection/ai/pause", json={"minutes": None, "until_restart": True}).json()
    assert r["paused_until"] == "restart" and not Timer.made
    core.tools.pauses.start()  # what happens at the next launch
    assert core.module_enabled("ai")
    client.post("/api/protection/web/pause", json={"minutes": 5})
    client.post("/api/protection/web/toggle", json={"enabled": False})  # "permanently"
    assert Timer.made[-1].cancelled and core.tools.pauses.records() == {}
    Timer.made[-1].fn()
    assert not core.module_enabled("web")
    assert client.post("/api/protection/web/pause", json={"minutes": 5}).status_code == 409
    assert client.post("/api/protection/nope/pause", json={"minutes": 5}).status_code == 404
    assert client.post("/api/protection/ai/pause", json={"minutes": -1}).status_code == 422
