"""HTTP routes of plugins/appcontrol.py through the real app. The firewall, icacls, process API, resolver and
signer are replaced with fakes; nothing real is changed."""
import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app
from aegis.protection import appcontrol as ac_mod
from aegis.service import AegisCore
from test_appcontrol_fakes import DENIED, FakeIcacls, FakeProc, make_fw

TOKEN = "t" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def core(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    c = AegisCore()
    fw, netsh, admin = make_fw()
    c.fake = type("F", (), {})()
    c.fake.fw, c.fake.netsh, c.fake.admin, c.fake.icacls, c.fake.proc = fw, netsh, admin, FakeIcacls(), FakeProc()
    a = c.appcontrol
    a._firewall, a.icacls, a.proc = fw, c.fake.icacls, c.fake.proc
    a.resolver = lambda h: ["10.2.2.2"]
    k = a.containment
    k._firewall, k.icacls, k.proc = fw, c.fake.icacls, c.fake.proc
    k.signer_fn = lambda p: {"status": "unsigned", "signer": ""}
    k.uninstall_reader = lambda: []
    k._assets, k._dirs, k.sync_ai, k.sleep = [], {}, True, (lambda s: None)
    c.settings.update({"containment": {"auto": "ask"}})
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


@pytest.fixture
def exe(tmp_path):
    p = tmp_path / "prog" / "tool.exe"
    p.parent.mkdir()
    p.write_bytes(b"MZ tool")
    return str(p)


def create(client, exe, **kw):
    return client.post("/api/appcontrol/rules", json={"path": exe, "network": "block", **kw})


def test_plugin_is_loaded_with_safe_default(core):
    assert core.appcontrol is not None and core.containment is core.appcontrol.containment
    # containment.auto default stays "ask" until live-tested
    from aegis.protection.containment import DEFAULTS
    assert DEFAULTS["containment.auto"] == "ask"


def test_response_settings_roundtrip_and_validation(client):
    r = client.get("/api/response/settings").json()
    assert r["auto_quarantine"] == "signature" and r["suspend_on_violation"] is False and r["modes"] == ["signature", "never"]
    assert client.put("/api/response/settings", json={"auto_quarantine": "never"}).json()["auto_quarantine"] == "never"
    bad = client.put("/api/response/settings", json={"auto_quarantine": "yolo"})
    assert bad.status_code == 422 and bad.json()["code"] == "invalid_mode"


def test_rule_crud_and_apply(client, core, exe):
    res = create(client, exe)
    assert res.status_code == 200
    rule = res.json()
    rid = rule["id"]
    assert rule["enforcement"]["status"] == "applied" and len(core.fake.netsh.rules) == 1
    assert client.get("/api/appcontrol/rules").json()["items"][0]["id"] == rid
    assert client.get(f"/api/appcontrol/rules/{rid}").json()["path"] == exe
    up = client.put(f"/api/appcontrol/rules/{rid}", json={"network": "allowlist", "allow_hosts": ["x.example"],
                                                           "allow_ports": [443]})
    assert up.status_code == 200 and up.json()["network"] == "allowlist"
    assert up.json()["enforcement"]["allow_ips"] == ["10.2.2.2"]
    again = client.post(f"/api/appcontrol/rules/{rid}/apply").json()
    assert again["ok"] is True and again["enforcement"]["gen"] >= 3 and again["rule"]["id"] == rid
    assert client.post("/api/appcontrol/refresh").json()["items"][0]["changed"] is False
    d = client.delete(f"/api/appcontrol/rules/{rid}")
    assert d.status_code == 200 and d.json()["ok"] and core.fake.netsh.rules == {}
    assert client.get(f"/api/appcontrol/rules/{rid}").status_code == 404


def test_rule_errors(client, core, exe, tmp_path):
    assert create(client, str(tmp_path / "missing.exe")).status_code == 404
    assert client.post("/api/appcontrol/rules", json={"path": "\\\\server\\x.exe"}).status_code == 400
    assert client.post("/api/appcontrol/rules", json={"path": "relative.exe"}).status_code == 400
    r = create(client, exe, network="sideways")
    assert r.status_code == 422 and r.json()["code"] == "invalid_network"
    assert create(client, exe, allow_ports=[99999]).json()["code"] == "invalid_ports"
    assert client.get("/api/appcontrol/rules/abc").status_code == 404
    assert client.get("/api/appcontrol/rules/999").status_code == 404
    assert client.put("/api/appcontrol/rules/999", json={"network": "block"}).status_code == 404
    assert client.delete("/api/appcontrol/rules/999").status_code == 404
    assert client.post("/api/appcontrol/rules/999/apply").status_code == 404
    assert client.post("/api/appcontrol/rules/zzz/apply").status_code == 404
    assert core.fake.netsh.rules == {}
    # error shape: both the new {error, code, message} and the older {detail}
    body = create(client, exe, network="sideways").json()
    assert {"error", "code", "message", "detail"} <= set(body)


def test_needs_admin_surfaces_in_enforcement_and_on_delete(client, core, exe):
    core.fake.icacls.fail = DENIED
    rule = create(client, exe, file_access="low_integrity").json()
    assert rule["enforcement"]["needs_admin"] is True and rule["enforcement"]["status"] == "partial"
    core.fake.admin.value = False
    res = client.delete(f"/api/appcontrol/rules/{rule['id']}")
    assert res.status_code == 403 and res.json()["code"] == "needs_admin"
    assert client.get(f"/api/appcontrol/rules/{rule['id']}").status_code == 200


def test_activity_and_status_routes(client, core, exe):
    rid = create(client, exe).json()["id"]
    core.appcontrol.record(rid, "network", "1.1.1.1:80", 5, True, {"why": "x"})
    items = client.get(f"/api/appcontrol/activity?rule_id={rid}").json()["items"]
    assert items[0]["violation"] is True and items[0]["target"] == "1.1.1.1:80"
    assert client.get("/api/appcontrol/activity?limit=0").status_code == 422
    st = client.get("/api/appcontrol/status").json()
    assert st["rules"] == 1 and "containment" in st and st["mode"] == "signature"


def add_detection(core, path, action="reported"):
    sha = ac_mod.sha256_file(path)
    return core.db.execute("INSERT INTO detections(path,sha256,verdict,score,threat_name,action,ts) VALUES(?,?,?,?,?,?,?)",
                           (path, sha, "malicious", 90, "Test.Sig", action, 1.0)).lastrowid


def test_restrict_and_allow_once_routes(client, core, exe):
    did = add_detection(core, exe)
    res = client.post(f"/api/detections/{did}/restrict", json={"network": "block"})
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] and body["detection"]["status"] == "restricted" and body["rule"]["detection_id"] == did
    assert core.fake.icacls.levels() == ["low"]
    listed = client.get("/api/detections?status=restricted").json()
    assert any(d["id"] == did for d in (listed["items"] if isinstance(listed, dict) else listed))
    did2 = add_detection(core, exe)
    ao = client.post(f"/api/detections/{did2}/allow-once")
    assert ao.status_code == 200 and ao.json()["until"] == "restart" and ao.json()["detection"]["status"] == "ignored"
    assert client.post("/api/detections/9999/restrict", json={}).status_code == 404
    assert client.post("/api/detections/9999/allow-once").status_code == 404
    assert client.post("/api/detections/nope/restrict", json={}).status_code == 404


def test_restrict_changed_file_is_409(client, core, exe):
    did = add_detection(core, exe)
    with open(exe, "wb") as fh:
        fh.write(b"MZ replaced")
    res = client.post(f"/api/detections/{did}/restrict", json={})
    assert res.status_code == 409 and res.json()["code"] == "changed"
    missing_id = add_detection(core, exe)
    import os
    os.remove(exe)
    assert client.post(f"/api/detections/{missing_id}/restrict", json={}).status_code == 404


def make_incident(core, exe, pid=700):
    return core.containment.add_evidence(pid, "tool.exe", exe, "read", "C:\\x\\Cookies", "touched a store", "high", 80, "area")


def test_incident_routes_allow_modes_and_report(client, core, exe):
    inc = make_incident(core, exe)
    assert not inc["contained"]                                   # shipped default: ask first
    items = client.get("/api/incidents").json()["items"]
    assert items[0]["id"] == inc["id"] and items[0]["options"]
    full = client.get(f"/api/incidents/{inc['id']}").json()
    assert full["timeline"][0]["target"].endswith("Cookies") and full["app"] == "tool.exe"
    assert client.post(f"/api/incidents/{inc['id']}/report").json()["report"]["id"] == inc["id"]
    res = client.post(f"/api/incidents/{inc['id']}/allow", json={"mode": "watch", "reblock": True}).json()
    assert res["mode"] == "watch" and res["incident"]["state"] == "allowed"
    progs = client.get("/api/behavior/programs").json()
    assert [p["path"] for p in progs["strict"]] == [exe] and progs["trusted"] == []
    assert client.post("/api/behavior/programs/forget", json={"list": "strict", "path": exe}).json()["removed"] is True
    assert client.post("/api/behavior/programs/forget", json={"list": "bogus", "path": exe}).status_code == 400
    assert client.post("/api/behavior/programs/forget", json={}).status_code == 400
    bad = client.post(f"/api/incidents/{make_incident(core, exe, pid=701)['id']}/allow", json={"mode": "sometimes"})
    assert bad.status_code == 422


def test_incident_routes_contain_restore_and_unknowns(client, core, exe):
    core.settings.update({"containment": {"auto": "high_confidence"}})
    inc = make_incident(core, exe, pid=710)
    assert inc["contained"] and core.fake.proc.suspended == [710] and len(core.fake.netsh.rules) == 1
    res = client.post(f"/api/incidents/{inc['id']}/restore").json()
    assert res["ok"] and core.fake.proc.resumed == [710] and core.fake.netsh.rules == {}
    assert client.get("/api/incidents/999").status_code == 404
    assert client.get("/api/incidents/x").status_code == 404
    assert client.post("/api/incidents/999/allow", json={}).status_code == 404
    assert client.post(f"/api/incidents/{inc['id']}/explode", json={}).status_code == 404
    assert client.post("/api/incidents/x/allow", json={}).status_code == 404


def test_incident_remove_and_keep_contained_routes(client, core, exe):
    inc = make_incident(core, exe, pid=720)
    kept = client.post(f"/api/incidents/{inc['id']}/keep_contained", json={"network": "block"})
    assert kept.status_code == 200 and kept.json()["rule"]["path"] == exe and kept.json()["incident"]["state"] == "tracked"
    inc2 = make_incident(core, exe, pid=721)
    rm = client.post(f"/api/incidents/{inc2['id']}/remove")
    assert rm.status_code == 200 and rm.json()["ok"] and rm.json()["incident"]["state"] == "removed"
    assert core.fake.proc.killed == [721]


def test_incident_explain_route_uses_local_rules_without_ai(client, core, exe):
    inc = make_incident(core, exe, pid=730)
    res = client.post(f"/api/incidents/{inc['id']}/explain")
    assert res.status_code == 200 and res.json()["ai"]["summary"]


def test_behavior_settings_and_profiles_routes(client, core, exe):
    s = client.get("/api/behavior/settings").json()
    assert s["containment"]["auto"] == "ask" and "limits" in s["honesty"]
    out = client.put("/api/behavior/settings", json={"containment": {"auto": "high_confidence", "threshold": 5000},
                                                     "watch": {"poll_s": 0.1}}).json()
    assert out["containment"]["auto"] == "high_confidence" and out["containment"]["threshold"] == 500
    assert out["watch"]["poll_s"] == 1.0
    assert client.put("/api/behavior/settings", json={"containment": {"auto": "wild"}}).status_code == 422
    assert client.get("/api/behavior/profiles").json()["items"] == []
    assert client.post("/api/behavior/profiles/xyz/reset").status_code == 404


def test_reliable_mode_route_needs_admin(client, core):
    core.containment.sacl.is_admin = lambda: False
    res = client.put("/api/behavior/settings", json={"watch": {"reliable_mode": True}})
    assert res.status_code == 403 and res.json()["code"] == "needs_admin"
