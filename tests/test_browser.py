"""Browser bridge: pairing, tokens, check-url / check-download, CORS."""
import hashlib
import hmac

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app
from aegis.plugins.browser import BrowserError, create_bridge_app
from aegis.service import AegisCore, selftest_payloads

EXT = "abcdefghijklmnopabcdefghijklmnop"
OTHER = "p" * 32
ORIGIN = f"chrome-extension://{EXT}"
APP_TOKEN = "t" * 43


@pytest.fixture
def core(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    c = AegisCore()
    yield c
    c.close()


@pytest.fixture
def bridge(core):
    with TestClient(create_bridge_app(core.browser), base_url="http://127.0.0.1:8765",
                    raise_server_exceptions=False) as c:
        yield c


def pair(core, bridge):
    code = core.browser.pair_start()["code"]
    r = bridge.post("/api/browser/pair/complete", json={"code": code, "extension_id": EXT, "name": "Chrome"},
                    headers={"Origin": ORIGIN})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}", "X-Aegis-Extension": EXT, "Origin": ORIGIN}


def test_pairing_token_is_hashed_and_code_is_one_time(core, bridge):
    code = core.browser.pair_start()["code"]
    body = {"code": code, "extension_id": EXT}
    token = bridge.post("/api/browser/pair/complete", json=body, headers={"Origin": ORIGIN}).json()["token"]
    row = core.db.query("SELECT * FROM browser_pairs")[0]
    assert row["token_hash"] == hashlib.sha256(token.encode()).hexdigest() and token not in str(row)
    assert bridge.post("/api/browser/pair/complete", json=body, headers={"Origin": ORIGIN}).status_code == 403


@pytest.mark.parametrize("origin", [None, "https://evil.example", f"chrome-extension://{OTHER}", "null"])
def test_pairing_needs_the_extensions_own_origin(core, bridge, origin):
    code = core.browser.pair_start()["code"]
    r = bridge.post("/api/browser/pair/complete", json={"code": code, "extension_id": EXT},
                    headers={"Origin": origin} if origin else {})
    assert r.status_code == 403
    assert not core.browser.is_paired(EXT)


def test_code_expires_and_locks_after_bad_guesses(core):
    now = [1000.0]
    core.browser.clock = lambda: now[0]
    code = core.browser.pair_start()["code"]
    now[0] += 301
    with pytest.raises(BrowserError) as e:
        core.browser.pair_complete(code, EXT)
    assert e.value.code == "no_code"
    code = core.browser.pair_start()["code"]
    for _ in range(5):
        with pytest.raises(BrowserError):
            core.browser.pair_complete("0000-0000", EXT)
    with pytest.raises(BrowserError) as e:
        core.browser.pair_complete(code, EXT)
    assert e.value.code == "no_code"


def test_token_checks(core, bridge):
    auth = pair(core, bridge)
    url = {"url": "https://example.com/"}
    assert bridge.post("/api/browser/check-url", json=url, headers=auth).status_code == 200
    for bad in ({**auth, "Authorization": "Bearer nope"}, {**auth, "X-Aegis-Extension": OTHER},
                {**auth, "Origin": f"chrome-extension://{OTHER}"}, {}):
        assert bridge.post("/api/browser/check-url", json=url, headers=bad).status_code in (401, 403)
    assert core.browser.unpair(EXT)
    assert bridge.post("/api/browser/check-url", json=url, headers=auth).status_code == 401


def test_ping_proof(core, bridge):
    auth = pair(core, bridge)
    token = auth["Authorization"].split()[1]
    r = bridge.get(f"/api/browser/ping?nonce=abc&extension_id={EXT}").json()
    assert r["app"] == "aegis-shield"
    assert r["proof"] == hmac.new(hashlib.sha256(token.encode()).digest(), b"abc", hashlib.sha256).hexdigest()
    assert "proof" not in bridge.get(f"/api/browser/ping?nonce=abc&extension_id={OTHER}").json()


def test_check_url_and_no_history(core, bridge):
    auth = pair(core, bridge)
    bad = bridge.post("/api/browser/check-url", json={"url": "http://malware-test.invalid/secret?q=1"},
                      headers=auth).json()
    assert bad["verdict"] == "malicious" and bad["reasons"]
    good = bridge.post("/api/browser/check-url", json={"url": "https://docs.python.org/3/private"},
                       headers=auth).json()
    assert good["verdict"] == "clean"
    logged = str(core.db.query("SELECT message, data FROM events"))
    assert "secret" not in logged and "python.org" not in logged and "malware-test.invalid" in logged
    assert core.bus.history(type_="web.blocked")
    listing = bridge.get("/api/browser/blocklist", headers=auth).json()
    assert "malware-test.invalid" in listing["domains"]
    core.settings.update({"protection": {"web": False}})
    off = bridge.post("/api/browser/check-url", json={"url": "http://malware-test.invalid/"}, headers=auth).json()
    assert off["enabled"] is False and off["verdict"] == "unknown"


def test_check_download(core, bridge, tmp_path):
    auth = pair(core, bridge)
    bad = tmp_path / "bad.bin"
    bad.write_bytes(selftest_payloads()["hash"])
    ok = tmp_path / "ok.txt"
    ok.write_text("hello " * 50)
    post = lambda body: bridge.post("/api/browser/check-download", json=body, headers=auth)
    r = post({"path": str(bad)}).json()
    assert r["verdict"] == "malicious" and r["scanned"] and r["name"] == "bad.bin"
    assert bad.exists()  # the bridge never deletes anything
    assert post({"path": str(ok)}).json()["verdict"] == "clean"
    assert post({"path": str(tmp_path / "gone.exe")}).json()["verdict"] == "unknown"
    for p in ("relative.exe", "\\\\server\\share\\x.exe", str(tmp_path / ".." / "x"), ""):
        assert post({"path": p}).status_code == 400, p


def test_cors_only_for_paired_extensions(core, bridge):
    pre = {"Origin": ORIGIN, "Access-Control-Request-Method": "POST"}
    assert bridge.options("/api/browser/check-url", headers=pre).status_code == 403
    core.browser.pair_start()  # while pairing, only the discovery and pairing paths open up
    assert bridge.options("/api/browser/pair/complete", headers=pre).status_code == 204
    assert bridge.options("/api/browser/check-url", headers=pre).status_code == 403
    auth = pair(core, bridge)
    r = bridge.options("/api/browser/check-url", headers=pre)
    assert r.status_code == 204 and r.headers["access-control-allow-origin"] == ORIGIN
    r = bridge.get("/api/browser/status", headers=auth)
    assert r.headers["access-control-allow-origin"] == ORIGIN
    stranger = {"Origin": f"chrome-extension://{OTHER}"}
    assert "access-control-allow-origin" not in bridge.get("/api/browser/ping", headers=stranger).headers
    web = bridge.options("/api/browser/check-url", headers={**pre, "Origin": "https://evil.example"})
    assert web.status_code == 403 and "access-control-allow-origin" not in web.headers


def test_host_and_size_limits(core, bridge):
    assert bridge.get("/api/browser/ping", headers={"Host": "evil.example"}).status_code == 400
    assert bridge.post("/api/browser/pair/complete", content=b"x" * 70000).status_code == 413
    assert bridge.post("/api/browser/pair/start").status_code == 404  # only the app can create codes


def test_main_api_routes(core, tmp_path):
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<html></html>")
    with TestClient(create_app(core, APP_TOKEN, ui), base_url="http://127.0.0.1",
                    headers={"Authorization": f"Bearer {APP_TOKEN}"}) as c:
        start = c.post("/api/browser/pair/start").json()
        assert len(start["code"]) == 9
        assert c.post("/api/browser/pair/complete",
                      json={"code": start["code"], "extension_id": EXT}).status_code == 200
        st = c.get("/api/browser/status").json()
        assert st["paired"][0]["extension_id"] == EXT and "token_hash" not in st["paired"][0]
        assert c.post("/api/browser/check-url", json={"url": "http://malware-test.invalid/"}).json()["verdict"] == "malicious"
        assert c.delete(f"/api/browser/pair/{EXT}").json()["ok"]


def test_listener_start_stop(core, tmp_path):
    import httpx
    core.browser.ports = (0,)
    core.browser.start()
    try:
        port = core.browser.port
        for _ in range(100):
            if core.browser._server.started:
                break
            import time
            time.sleep(0.05)
        r = httpx.get(f"http://127.0.0.1:{port}/api/browser/ping", trust_env=False)
        assert r.json()["app"] == "aegis-shield"
        assert (core.data_dir / "browser.json").is_file()
    finally:
        core.browser.stop()
    assert not (core.data_dir / "browser.json").exists()


def test_trust_site_from_extension_covers_subdomains_and_applies_at_once(core, bridge):
    auth = pair(core, bridge)
    url = "http://shop.malware-test.invalid/login"
    assert bridge.post("/api/browser/check-url", json={"url": url}, headers=auth).json()["verdict"] == "malicious"
    r = bridge.post("/api/browser/trust", json={"domain": "https://Malware-Test.invalid:443/x"}, headers=auth)
    assert r.status_code == 200 and r.json()["domain"] == "malware-test.invalid"
    ok = bridge.post("/api/browser/check-url", json={"url": url}, headers=auth).json()
    assert ok["verdict"] == "clean" and ok.get("trusted") is True          # subdomain covered, no restart
    assert "malware-test.invalid" in bridge.get("/api/browser/blocklist", headers=auth).json()["trusted"]
    assert bridge.get("/api/browser/trusted", headers=auth).json()["items"] == ["malware-test.invalid"]
    assert bridge.post("/api/browser/untrust", json={"domain": "malware-test.invalid"}, headers=auth).status_code == 200
    assert bridge.post("/api/browser/check-url", json={"url": url}, headers=auth).json()["verdict"] == "malicious"
    assert bridge.post("/api/browser/untrust", json={"domain": "malware-test.invalid"}, headers=auth).status_code == 404
    for bad in ("", "not a domain", "localhost", "a" * 300 + ".com"):
        assert bridge.post("/api/browser/trust", json={"domain": bad}, headers=auth).status_code == 422, bad
    assert bridge.post("/api/browser/trust", json={"domain": "x.com"}).status_code in (401, 403)  # unpaired caller


def test_trust_site_from_app(core, tmp_path):
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<html></html>")
    with TestClient(create_app(core, APP_TOKEN, ui), base_url="http://127.0.0.1",
                    headers={"Authorization": f"Bearer {APP_TOKEN}"}) as c:
        assert c.post("/api/browser/trust", json={"domain": "*.intranet.example.org"}).json()["domain"] == "intranet.example.org"
        assert c.get("/api/browser/trusted").json()["items"] == ["intranet.example.org"]
        assert core.settings.get("web.allowlist") == ["intranet.example.org"]   # same list as Setup > Web protection
        assert c.post("/api/browser/untrust", json={"domain": "intranet.example.org"}).json()["items"] == []
