"""Tor install/verify, torrc, system proxy and process lifecycle with fakes only."""
import hashlib
import io
import queue
import subprocess
import tarfile

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app
from aegis.privacy import PrivacyError, tor, vpn
from aegis.privacy.countries import COUNTRIES
from aegis.privacy.manager import PrivacyManager
from aegis.privacy.proxy import REG_DWORD, REG_SZ, SystemProxy
from aegis.service import AegisCore

NAME = "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz"
URL = f"https://dist.torproject.org/torbrowser/16.0.4/{NAME}"


def bundle(extra: str | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        files = {"tor/tor.exe": b"fake", "data/geoip": b"16909056,16909311,DE\n", "data/geoip6": b""}
        if extra:
            files[extra] = b"x"
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def fake_fetch(data=None, sums=None):
    data = bundle() if data is None else data
    sums = f"{hashlib.sha256(data).hexdigest()}  {NAME}\n" if sums is None else sums
    page = (f'<a href="{URL}">stable</a> <a href="{URL.replace("16.0.4", "15.9")}">old</a> '
            f'<a href="{URL.replace("16.0.4", "17.0a2")}">alpha</a>')
    pages = {tor.DOWNLOAD_PAGE: page.encode(), URL: data,
             URL.rsplit("/", 1)[0] + "/" + tor.SUMS_NAME: sums.encode()}
    return lambda url: pages[url]


class FakeRegistry:
    def __init__(self, values=None):
        self.values = dict(values or {})
        self.refreshed = 0

    def get(self, n):
        return self.values.get(n)

    def set(self, n, v, t):
        self.values[n] = (v, t)

    def delete(self, n):
        self.values.pop(n, None)

    def refresh(self):
        self.refreshed += 1


class Pipe:
    def __init__(self):
        self.q = queue.Queue()

    def readline(self):
        return self.q.get(timeout=2)


class FakeProc:
    def __init__(self, args, **kw):
        self.args, self.kw, self.stdout = args, kw, Pipe()
        self.code, self.terminated = None, False

    def poll(self):
        return self.code

    def terminate(self):
        self.terminated, self.code = True, 0

    def wait(self, timeout=None):
        return self.code

    def kill(self):
        self.code = -9

    def say(self, *lines, eof=True):
        for line in lines:
            self.stdout.q.put(line.encode() + b"\n")
        if eof:
            self.stdout.q.put(b"")


ORIGINAL = {"ProxyEnable": (0, REG_DWORD), "ProxyServer": ("corp:8080", REG_SZ),
            "AutoConfigURL": ("http://corp/pac", REG_SZ)}


@pytest.fixture
def core(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    c = AegisCore()
    yield c
    c.close()


def make(core, tmp_path, registry=None, **kw):
    procs, jobs = [], []

    def popen(args, **k):
        procs.append(FakeProc(args, **k))
        return procs[-1]

    reg = registry or FakeRegistry(ORIGINAL)
    opts = dict(base_dir=tmp_path / "privacy", popen=popen, proxy=SystemProxy(tmp_path / "privacy" / "bk.json", reg),
                fetch=fake_fetch(), exit_info=lambda port: {"ip": "1.2.3.4", "is_tor": True},
                port_free=lambda p: True, spawn=jobs.append, vpn_detect=lambda: [])
    opts.update(kw)
    m = PrivacyManager(core, **opts)
    return m, procs, jobs, reg


def installed(core, tmp_path, **kw):
    m, procs, jobs, reg = make(core, tmp_path, **kw)
    m.install()
    jobs.pop()()
    assert m.installed()
    return m, procs, jobs, reg


def test_find_bundle_url_picks_newest_stable():
    assert tor.find_bundle_url(fake_fetch()(tor.DOWNLOAD_PAGE).decode()) == URL


@pytest.mark.parametrize("url", ["http://dist.torproject.org/x", "https://torproject.org.evil.com/x",
                                 "https://evil.com/x", "https://a@dist.torproject.org/x"])
def test_only_torproject_https(url):
    with pytest.raises(PrivacyError):
        tor.check_url(url)


def test_install_verifies_and_extracts(tmp_path):
    assert tor.install(tmp_path / "tor", fake_fetch()) == "16.0.4"
    assert tor.tor_exe(tmp_path / "tor").read_bytes() == b"fake"


@pytest.mark.parametrize("sums,code", [(f"{'0' * 64}  {NAME}\n", "checksum_mismatch"), ("", "no_checksum")])
def test_checksum_failure_leaves_nothing(tmp_path, sums, code):
    with pytest.raises(PrivacyError) as e:
        tor.install(tmp_path / "tor", fake_fetch(sums=sums))
    assert e.value.code == code and not (tmp_path / "tor").exists()


def test_archive_traversal_refused(tmp_path):
    with pytest.raises(PrivacyError) as e:
        tor.install(tmp_path / "tor", fake_fetch(data=bundle("../evil.txt")))
    assert e.value.code == "bad_archive" and not (tmp_path / "evil.txt").exists()


@pytest.mark.parametrize("cc", ["", *sorted(COUNTRIES)])
def test_torrc_per_country(tmp_path, cc):
    rc = tor.build_torrc(tmp_path, tmp_path / "state", country=cc, owner_pid=42)
    assert "SocksPort 127.0.0.1:9150" in rc and "HTTPTunnelPort 127.0.0.1:9151" in rc
    assert "__OwningControllerProcess 42" in rc and "GeoIPFile" in rc
    assert (f"ExitNodes {{{cc}}}\nStrictNodes 1" in rc) if cc else ("ExitNodes" not in rc)


def test_torrc_rejects_injection(tmp_path):
    with pytest.raises(PrivacyError):
        tor.build_torrc(tmp_path, tmp_path, country="de}\nControlPort 1")


def test_proxy_set_and_restore(tmp_path):
    reg = FakeRegistry(ORIGINAL)
    p = SystemProxy(tmp_path / "bk.json", reg)
    p.enable(9151, 9150)
    p.enable(9151, 9150)  # must not overwrite the saved original
    assert reg.values["ProxyEnable"] == (1, REG_DWORD) and "https=127.0.0.1:9151" in reg.values["ProxyServer"][0]
    assert "AutoConfigURL" not in reg.values and p.pending()
    assert p.restore() and reg.values == ORIGINAL and not p.pending() and reg.refreshed


def test_proxy_restores_to_absent_and_respects_user_change(tmp_path):
    reg = FakeRegistry()
    p = SystemProxy(tmp_path / "bk.json", reg)
    p.enable(9151, 9150)
    p.restore()
    assert reg.values == {"ProxyEnable": (0, REG_DWORD)}
    p.enable(9151, 9150)
    reg.set("ProxyServer", "mine:1", REG_SZ)
    assert p.restore() is False and reg.values["ProxyServer"][0] == "mine:1"


def test_restore_on_app_start_after_crash(core, tmp_path):
    reg = FakeRegistry(ORIGINAL)
    SystemProxy(tmp_path / "privacy" / "bk.json", reg).enable(9151, 9150)
    m, *_ = make(core, tmp_path, registry=reg)
    m.start()
    assert reg.values == ORIGINAL and not m.status()["system_proxy"]


def test_lifecycle(core, tmp_path):
    m, procs, jobs, reg = installed(core, tmp_path)
    assert m.connect("de", True)["state"] == "connecting"
    proc = procs[0]
    assert proc.args[1] == "-f" and reg.values == ORIGINAL  # proxy waits for the bootstrap
    watch = jobs.pop()
    seen = {}
    m.exit_info = lambda port: seen.update(m.status()) or {"ip": "1.2.3.4", "is_tor": True}
    proc.say("Bootstrapped 45% (x)", "Bootstrapped 100% (done)", eof=False)
    import threading
    t = threading.Thread(target=watch)
    t.start()
    for _ in range(200):
        if m.status()["exit_ip"]:
            break
        t.join(0.01)
    st = m.status()
    assert (st["state"], st["bootstrap"], st["exit_ip"], st["exit_country"]) == ("connected", 100, "1.2.3.4", "de")
    assert st["system_proxy"] and reg.values["ProxyEnable"][0] == 1 and st["notes"]
    m.disconnect()
    proc.say()
    t.join(3)
    assert proc.terminated and reg.values == ORIGINAL and m.status()["state"] == "disconnected"


def test_unexpected_exit_restores_proxy(core, tmp_path):
    m, procs, jobs, reg = installed(core, tmp_path)
    m.connect("", True)
    procs[0].say("Bootstrapped 100% (done)")  # then tor dies
    jobs.pop()()
    st = m.status()
    assert st["state"] == "error" and reg.values == ORIGINAL and not st["system_proxy"]


def test_timeout_and_errors(core, tmp_path):
    m, procs, jobs, reg = make(core, tmp_path)
    with pytest.raises(PrivacyError) as e:
        m.connect()
    assert e.value.code == "not_installed" and m.status()["state"] == "not_installed"
    m.install()
    jobs.pop()()
    with pytest.raises(PrivacyError):
        m.connect("zz")
    m.connect("de", True)
    m._on_timeout(procs[0])
    assert procs[0].terminated and m.status()["state"] == "error" and reg.values == ORIGINAL
    m.port_free = lambda p: False
    with pytest.raises(PrivacyError) as e:
        m.connect()
    assert e.value.code == "port_in_use"


def test_failed_install_reports_error(core, tmp_path):
    m, _, jobs, _ = make(core, tmp_path, fetch=fake_fetch(sums=""))
    m.install()
    jobs.pop()()
    st = m.status()
    assert st["state"] == "error" and st["error"] and not st["installed"]


def test_vpn_detect_and_open():
    found = vpn.detect({"ProgramFiles": "P"}, exists=lambda p: "WireGuard" in p)
    assert [c["id"] for c in found] == ["wireguard"]
    calls = []
    vpn.open_client("wireguard", found, popen=lambda a, **k: calls.append(a))
    assert calls and calls[0][0].endswith("wireguard.exe")
    with pytest.raises(PrivacyError):
        vpn.open_client("cmd", found, popen=subprocess.Popen)


def test_routes(core, tmp_path):
    m, procs, jobs, _ = make(core, tmp_path)
    core.privacy = m
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<html></html>")
    token = "t" * 43
    with TestClient(create_app(core, token, ui), base_url="http://127.0.0.1",
                    headers={"Authorization": f"Bearer {token}"}) as c:
        assert c.get("/api/privacy/status").json()["state"] == "not_installed"
        assert c.get("/api/privacy/countries").json()["items"][0]["code"] == ""
        assert c.post("/api/privacy/connect", json={}).status_code == 409
        assert c.post("/api/privacy/install").json()["state"] == "installing"
        jobs.pop()()
        assert c.post("/api/privacy/connect", json={"country": "nl"}).json()["state"] == "connecting"
        assert c.post("/api/privacy/disconnect").json()["state"] == "disconnected"
