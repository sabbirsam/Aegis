"""API tests: auth, host/origin defence, scan flow, quarantine, settings, exclusions, path safety."""
from __future__ import annotations

import hashlib
import json
import time

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app, parse_upload
from aegis.service import AegisCore, selftest_payloads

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
    (ui / "index.html").write_text("<!doctype html><html><head><title>x</title></head><body>hi</body></html>")
    (ui / "app.js").write_text("console.log(1)")
    app = create_app(core, TOKEN, ui)
    with TestClient(app, base_url="http://127.0.0.1", headers=AUTH, raise_server_exceptions=False) as c:
        yield c


def anon(client, **kw):
    return TestClient(client.app, base_url=kw.pop("base_url", "http://127.0.0.1"), raise_server_exceptions=False, **kw)


def make_tree(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir(exist_ok=True)
    (tree / "probe.bin").write_bytes(selftest_payloads()["hash"])
    (tree / "ok.txt").write_text("nothing to see\n" * 10)
    return tree


def run_scan(client, tree):
    r = client.post("/api/scan", json={"kind": "custom", "paths": [str(tree)]})
    assert r.status_code == 200, r.text
    sid = r.json()["scan_id"]
    for _ in range(200):
        v = client.get(f"/api/scan/{sid}").json()
        if v["state"] not in ("running", "paused"):
            return v
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


# ---- auth / network defence
def test_health_is_public_and_minimal(client):
    r = anon(client).get("/health")
    assert r.status_code == 200 and r.json() == {"ok": True, "version": __import__("aegis").__version__}


def test_api_requires_token(client):
    assert anon(client).get("/api/status").status_code == 401
    assert anon(client, headers={"Authorization": "Bearer wrong"}).get("/api/status").status_code == 401
    assert anon(client).get("/api/status?token=" + TOKEN).status_code == 401  # query token is SSE/page only
    assert client.get("/api/status").status_code == 200


def test_sse_and_index_accept_query_token(client):
    c = anon(client)
    r = c.get("/api/events?once=1&token=" + TOKEN)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    assert c.get("/api/events?once=1").status_code == 401
    assert c.get("/").status_code == 401
    page = c.get("/?token=" + TOKEN)
    assert page.status_code == 200 and f"window.__AEGIS_TOKEN__={json.dumps(TOKEN)}" in page.text
    assert "script-src" in page.headers["content-security-policy"]
    assert c.get("/app.js").status_code == 200  # static assets carry no secrets


def test_bad_host_rejected(client):
    for host in ("evil.example.com", "127.0.0.1.evil.com", "testserver"):
        r = anon(client, base_url=f"http://{host}").get("/health")
        assert r.status_code == 400, host
    assert anon(client, base_url="http://localhost:1234").get("/health").status_code == 200


def test_no_cors_and_cross_origin_refused(client):
    r = client.get("/api/status", headers={"Origin": "http://evil.example.com"})
    assert r.status_code == 403
    r = client.get("/api/status", headers={"Origin": "http://127.0.0.1"})
    assert r.status_code == 200 and "access-control-allow-origin" not in r.headers
    pre = client.options("/api/status", headers={"Origin": "http://evil.example.com",
                                                 "Access-Control-Request-Method": "GET"})
    assert pre.status_code in (403, 405)


def test_errors_are_json_without_tracebacks(client, core, monkeypatch):
    assert client.get("/api/nope").status_code == 404
    monkeypatch.setattr(core, "status", lambda: 1 / 0)
    r = client.get("/api/status")
    assert r.status_code == 500 and "Traceback" not in r.text and r.json()["error"] == "internal_error"


# ---- status / dashboard / toggles
def test_status_dashboard_shapes(client):
    s = client.get("/api/status").json()
    assert s["state"] in ("protected", "attention", "threat")
    assert {"realtime", "ransomware", "web", "firewall", "ai"} <= set(s["modules"])
    d = client.get("/api/dashboard").json()
    for k in ("status", "last_scan", "signature_version", "model_version", "threats_blocked", "open_detections",
              "quarantine_count", "health"):
        assert k in d
    assert d["health"]["db_ok"] is True


def test_toggle_realtime_changes_status(client):
    r = client.post("/api/protection/realtime/toggle", json={"enabled": False}).json()
    assert r["enabled"] is False
    s = client.get("/api/status").json()
    assert s["state"] == "threat"
    assert any(c["fix_action"] == "enable:realtime" for c in s["causes"])
    assert client.post("/api/protection/realtime/toggle", json={"enabled": True}).json()["enabled"] is True
    assert client.post("/api/protection/bogus/toggle", json={"enabled": True}).status_code == 404
    assert client.post("/api/protection/web/toggle", json={"enabled": "yes"}).status_code == 422


# ---- scan + quarantine flow
def test_scan_quarantine_restore_delete(client, tmp_path):
    tree = make_tree(tmp_path)
    v = run_scan(client, tree)
    assert v["state"] == "completed" and v["progress"]["threats"] == 1
    f = v["findings"][0]
    assert f["verdict"] == "MALICIOUS" and f["status"] == "quarantined"
    assert not (tree / "probe.bin").exists() and (tree / "ok.txt").exists()
    items = client.get("/api/quarantine").json()["items"]
    assert len(items) == 1 and items[0]["original_path"].endswith("probe.bin")
    qid = items[0]["id"]
    dest = tmp_path / "elsewhere" / "restored.bin"
    r = client.post(f"/api/quarantine/{qid}/restore", json={"dest": str(dest)})
    assert r.status_code == 200 and r.json()["restored_to"] == str(dest) and dest.exists()
    assert client.get("/api/quarantine").json()["items"] == []
    # scan again (file restored to the tree); delete the new quarantine item
    dest.rename(tree / "probe2.bin")
    run_scan(client, tree)
    qid2 = client.get("/api/quarantine").json()["items"][0]["id"]
    assert client.post(f"/api/quarantine/{qid2}/delete", json={}).json() == {"ok": True}
    assert client.get("/api/quarantine").json()["items"] == []
    assert client.post("/api/quarantine/0123456789abcdef/delete").status_code == 404
    assert client.post("/api/quarantine/not-an-id/restore").status_code == 404
    rep = client.get(f"/api/reports/{v['id']}?fmt=csv")
    assert rep.status_code == 200 and "probe.bin" in rep.text
    assert any(x["id"] == v["id"] for x in client.get("/api/reports").json()["items"])


def test_restore_conflict_and_vault_dest_refused(client, core, tmp_path):
    tree = make_tree(tmp_path)
    run_scan(client, tree)
    qid = client.get("/api/quarantine").json()["items"][0]["id"]
    existing = tmp_path / "exists.bin"
    existing.write_bytes(b"x")
    assert client.post(f"/api/quarantine/{qid}/restore", json={"dest": str(existing)}).status_code == 409
    vault_target = core.vault_dir / "pwn.bin"
    r = client.post(f"/api/quarantine/{qid}/restore", json={"dest": str(vault_target)})
    assert r.status_code == 403 and not vault_target.exists()


def test_detection_actions(client, core, tmp_path):
    f = tmp_path / "sus.bin"
    f.write_bytes(b"suspicious but unsigned " * 5)
    sha = hashlib.sha256(f.read_bytes()).hexdigest()
    cur = core.db.execute("INSERT INTO detections(scan_id,path,sha256,verdict,score,threat_name,category,reasons,layers,"
                          "action,ts,source) VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?)",
                          (str(f), sha, "suspicious", 55, "Heur.Test", "script", "[]", "{}", "reported", time.time(), "realtime"))
    did = cur.lastrowid
    assert client.get("/api/detections?status=open").json()["items"][0]["id"] == did
    assert client.get("/api/status").json()["state"] == "attention"
    assert client.post(f"/api/detections/{did}/ignore").json()["status"] == "ignored"
    assert client.get("/api/detections?status=open").json()["items"] == []
    core.db.execute("UPDATE detections SET action='reported' WHERE id=?", (did,))
    ex = client.post(f"/api/detections/{did}/exclude").json()
    assert ex["status"] == "ignored" and sha in core.settings.get("exclusions.hashes")
    core.db.execute("UPDATE detections SET action='reported' WHERE id=?", (did,))
    q = client.post(f"/api/detections/{did}/quarantine").json()
    assert q["status"] == "quarantined" and not f.exists()
    assert client.post("/api/detections/99999/ignore").status_code == 404
    assert client.post("/api/detections/abc/quarantine").status_code == 404


# ---- settings / exclusions / schedules
def test_settings_round_trip(client, core):
    s = client.get("/api/settings").json()
    assert "meta" not in s
    s["scan"]["max_file_mb"] = 50
    s["notifications"]["toasts"] = False
    out = client.put("/api/settings", json=s).json()
    assert out["scan"]["max_file_mb"] == 50 and client.get("/api/settings").json()["notifications"]["toasts"] is False
    assert core.settings.get("scan.max_file_mb") == 50
    assert client.put("/api/settings", json={"scan": {"max_file_mb": "lots"}}).status_code == 422
    assert client.put("/api/settings", json={"update": {"manifest_url": "http://insecure.example/m.json"}}).status_code == 422
    r = client.put("/api/settings", json={"ransomware": {"protected_folders": ["C:\\Users"]}}).json()
    assert r["ransomware"]["protected_folders"] == ["C:\\Users"] and core.settings.get("protected_folders") == ["C:\\Users"]


def test_default_roots_and_trusted_processes(core):
    assert core.settings.get("realtime.include_user_profile") is False
    assert "explorer.exe" in core.settings.get("network.trusted_processes")


def test_exclusions_crud_and_validation(client):
    h = "ab" * 32
    assert client.post("/api/exclusions", json={"kind": "hash", "value": h.upper()}).status_code == 200
    assert client.post("/api/exclusions", json={"kind": "extension", "value": "ISO"}).json()["value"] == ".iso"
    assert client.post("/api/exclusions", json={"kind": "path", "value": "D:\\Builds\\cache"}).status_code == 200
    items = client.get("/api/exclusions").json()["items"]
    assert {i["kind"] for i in items} == {"hash", "extension", "path"}
    for bad in ({"kind": "hash", "value": "abc"},
                {"kind": "path", "value": "\\\\srv\\share"}, {"kind": "path", "value": "D:\\a\\..\\b"},
                {"kind": "nope", "value": "x"}):
        assert client.post("/api/exclusions", json=bad).status_code in (400, 422), bad
    for i in items:
        assert client.delete(f"/api/exclusions/{i['id']}").json() == {"ok": True}
    assert client.get("/api/exclusions").json()["items"] == []
    assert client.delete("/api/exclusions/path:000").status_code == 404


def test_hash_exclusion_stops_detection(client, tmp_path):
    payload = selftest_payloads()["hash"]
    client.post("/api/exclusions", json={"kind": "hash", "value": hashlib.sha256(payload).hexdigest()})
    v = run_scan(client, make_tree(tmp_path))
    assert v["progress"]["threats"] == 0 and (tmp_path / "tree" / "probe.bin").exists()


def test_schedules_roundtrip(client):
    items = [{"name": "Nightly", "kind": "quick", "frequency": "daily", "time": "02:30", "enabled": True},
             {"name": "Weekend", "kind": "full", "frequency": "weekly", "time": "04:00", "days": [6], "enabled": True},
             {"name": "Sweep", "kind": "custom", "frequency": "interval", "interval_hours": 6,
              "paths": ["C:\\Users"], "enabled": False}]
    out = client.put("/api/schedules", json={"items": items}).json()["items"]
    assert [i["frequency"] for i in out] == ["daily", "weekly", "interval"]
    assert out[1]["days"] == [6] and out[2]["interval_hours"] == 6 and out[0]["next_run"]
    nxt = client.get("/api/schedules/next").json()["items"]
    assert len(nxt) == 3
    assert client.put("/api/schedules", json={"items": [{"frequency": "daily", "time": "25:99"}]}).status_code == 422


# ---- path safety
def test_path_traversal_and_unc_rejected(client, tmp_path, core):
    base = str(tmp_path)
    for bad in (base + "\\..\\..", "\\\\server\\share\\x", "//server/share", "..\\x", "relative\\dir",
                "C:\\a\\b:stream", base + "\x00"):
        assert client.post("/api/scan", json={"kind": "custom", "paths": [bad]}).status_code in (400, 404), bad
        assert client.get("/api/fs/list", params={"path": bad}).status_code in (400, 404), bad
    assert client.get("/api/fs/list", params={"path": str(core.vault_dir)}).status_code == 403
    assert client.post("/api/scan", json={"kind": "custom", "paths": [str(core.vault_dir)]}).status_code == 403
    assert client.post("/api/scan", json={"kind": "custom", "paths": []}).status_code == 422
    assert client.post("/api/scan", json={"kind": "weird"}).status_code == 422
    assert client.post("/api/update/import", json={"path": "\\\\srv\\x.zip"}).status_code == 400


def test_fs_list(client, core, tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "f.txt").write_text("x")
    r = client.get("/api/fs/list", params={"path": str(tmp_path)}).json()
    assert "sub" in r["dirs"] and "f.txt" in r["files"] and r["parent"]
    assert client.get("/api/fs/list").json()["dirs"]  # drives
    listing = client.get("/api/fs/list", params={"path": str(core.data_dir)}).json()
    assert "quarantine" not in listing["dirs"]  # the vault is hidden


# ---- updater / web / firewall
def test_update_check_strips_manifest(client, core, monkeypatch):
    man = {"version": 9, "files": [{"path": "rules/a.json", "size": 10}], "signature": "SECRET-SIG"}
    monkeypatch.setattr(core.updater, "check", lambda: {"ok": True, "action": "check", "update_available": True,
                                                         "version": 9, "message": "Update 9 is available.",
                                                         "_manifest": man})
    r = client.post("/api/update/check")
    assert r.status_code == 200 and "_manifest" not in r.text and "SECRET-SIG" not in r.text
    assert r.json()["available"] is True and r.json()["latest"]["size"] == 10
    info = client.get("/api/update").json()
    assert "signature_version" in info and "rollback_available" in info and "_manifest" not in json.dumps(info)


def test_update_apply_never_leaks_manifest(client, core, monkeypatch):
    monkeypatch.setattr(core.updater, "check_and_apply",
                        lambda: {"ok": True, "action": "check", "message": "up to date", "_manifest": {"x": 1}})
    r = client.post("/api/update/apply")
    assert r.status_code == 200 and "_manifest" not in r.text and r.json()["applied"] is False


def test_update_import_garbage_is_refused(client, tmp_path):
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    assert client.post("/api/update/import", json={"path": str(bad)}).status_code == 422
    files = {"file": ("b.zip", b"not a zip", "application/zip")}
    assert client.post("/api/update/import", files=files).status_code == 422
    r = client.post("/api/update/import", content=b"", headers={"Content-Type": "multipart/form-data; boundary=x"})
    assert r.status_code == 422


def test_parse_upload():
    body = b'--B\r\nContent-Disposition: form-data; name="file"; filename="a.zip"\r\n\r\nPAYLOAD\r\n--B--\r\n'
    assert parse_upload("multipart/form-data; boundary=B", body) == b"PAYLOAD"


def test_web_check(client):
    r = client.post("/api/web/check", json={"url": "http://paypa1-secure-login.xyz/verify"}).json()
    assert r["verdict"] in ("SUSPICIOUS", "MALICIOUS") and r["reasons"]
    assert client.post("/api/web/check", json={"url": ""}).status_code == 422


def test_firewall_admin_error_is_403(client, core, monkeypatch):
    monkeypatch.setattr(core.firewall, "_is_admin", lambda: False)
    r = client.post("/api/firewall/rules", json={"name": "t", "direction": "out", "action": "block",
                                                  "remote_ip": "203.0.113.0/24", "protocol": "any"})
    assert r.status_code == 403 and r.json()["error"] == "needs_admin"
    assert client.delete("/api/firewall/rules/t").status_code == 403


def test_network_connections_shape(client):
    r = client.get("/api/network/connections")
    assert r.status_code == 200 and isinstance(r.json()["items"], list)


def test_events_sse_translation(client, core):
    core.bus.publish("scan.progress", {"scan_id": 1, "percent": 5, "detections": [1]})
    core.bus.publish("threat", {"finding": {"path": "C:\\x.exe", "verdict": "malicious", "threat_name": "T",
                                            "action": "reported"}, "needs_approval": True})
    text = client.get("/api/events?once=1").text
    msgs = [json.loads(ln[6:]) for ln in text.splitlines() if ln.startswith("data: ")]
    types = [m["type"] for m in msgs]
    assert "scan_progress" in types and "detection" in types
    det = next(m for m in msgs if m["type"] == "detection")
    assert det["level"] == "bad" and det["path"] == "C:\\x.exe"
    assert "detections" not in next(m for m in msgs if m["type"] == "scan_progress")


def test_threat_event_persisted_as_pending_alert(client, core):
    core.bus.publish("threat", {"finding": {"path": "C:\\y.exe", "verdict": "suspicious", "threat_name": "S",
                                            "action": "reported"}, "needs_approval": True})
    core.bus.publish("alert", {"module": "ransomware", "message": "burst", "severity": "high", "kind": "burst"})
    items = client.get("/api/alerts").json()["items"]
    assert any(i["data"].get("pending") for i in items) and any(i["data"].get("source") == "ransomware" for i in items)


def test_whole_drive_exclusions_allowed_by_user_choice(client):
    # users exclude data drives and USB pen drives; even the Windows drive (the UI warns strongly first)
    for raw, want in (("e:", "E:\\"), ("E:\\", "E:\\"), ("c:/", "C:\\")):
        r = client.post("/api/exclusions", json={"kind": "path", "value": raw})
        assert r.status_code == 200 and r.json()["value"] == want, (raw, r.text)
    drives = client.get("/api/exclusions/drives").json()["items"]
    assert drives and all(d["root"].endswith(":\\") and d["kind"] in ("fixed", "removable", "network", "optical")
                          for d in drives)
    sysd = [d for d in drives if d["system"]]
    assert len(sysd) == 1 and sysd[0]["excluded"] is True
