"""Extras: winget parser, checks, drive health, quiet mode, backup, routes. Fakes only."""
from __future__ import annotations

import collections
import json

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app
from aegis.config import Settings
from aegis.db import DB
from aegis.extras.backup import BackupManager
from aegis.extras.common import ExtraError
from aegis.extras.drivehealth import DriveHealth
from aegis.extras.performance import PerformanceMode, covers, is_quiet
from aegis.extras.vuln import VulnScanner, parse_winget
from aegis.notify import EventBus
from aegis.service import AegisCore
from aegis.tools.common import MemoryRegistry

from test_extras_core import FAST, MASTER, Clock, FakeClipboard, FakeProtector, code

WINGET = (
    "\r   - \r   \\ \r"
    "Name                          Id                        Version      Available    Source\r\n"
    "-----------------------------------------------------------------------------------------\r\n"
    "Google Chrome                 Google.Chrome             120.0.1      121.0.2      winget\r\n"
    "Microsoft Visual C++ 2015-20\u2026 Microsoft.VCRedist.2015+\u2026 14.3\u2026        14.40.1      winget\r\n"
    "\u65e5\u672c\u8a9e\u30a2\u30d7\u30ea Example.App < 4.0 4.2 winget\r\n"
    "Mystery Tool                  Some.Tool                 Unknown      2.0          winget\r\n"
    "4 upgrades available.\r\n\r\n"
    "The following packages have an upgrade available, but require explicit targeting for upgrade:\r\n"
    "Name    Id            Version Available Source\r\n"
    "----------------------------------------------\r\n"
    "Discord Discord.Discord 1.0.1 1.0.2     winget\r\n"
)


def test_winget_parser():
    apps = {a["id"]: a for a in parse_winget(WINGET)}
    assert len(apps) == 5
    assert apps["Google.Chrome"]["name"] == "Google Chrome" and apps["Google.Chrome"]["available"] == "121.0.2"
    cut = apps["Microsoft.VCRedist.2015+"]
    assert cut["truncated"] and cut["update_command"] is None and cut["current"] == "14.3"
    assert apps["Example.App"]["current"] == "< 4.0" and apps["Some.Tool"]["current"] == "Unknown"
    assert apps["Discord.Discord"]["update_command"].endswith("--exact")
    four = "Name Id Version Available\n--------------------\nApp One   A.One  1.0  2.0\n\n"
    assert parse_winget(four)[0] == {**parse_winget(four)[0], "name": "App One", "source": "", "available": "2.0"}
    assert parse_winget("No installed package found matching input criteria.") == []


def test_vuln_checks_recommend_defender_on(tmp_path):
    reg = MemoryRegistry({
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"):
            {"CurrentBuild": "26100", "UBR": 5, "ProductName": "Windows 10 Home", "DisplayVersion": "24H2"},
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server"): {"fDenyTSConnections": 0},
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\mrxsmb10"): {"Start": 2},
    })

    def runner(args, timeout=0):
        if args[0] == "winget":
            return 0, WINGET
        if "Get-MpComputerStatus" in args[-1]:
            return 0, json.dumps({"AntivirusEnabled": True, "RealTimeProtectionEnabled": False})
        return 0, "3\n"

    db = DB(tmp_path / "v.db")
    res = VulnScanner(db, runner=runner, registry=reg, windows=True).scan()
    db.close()
    checks = {c["id"]: c for c in res["checks"]}
    assert checks["defender"]["status"] == "risk" and "Turn Microsoft Defender on" in checks["defender"]["recommendation"]
    assert checks["smb1"]["status"] == "risk" and checks["rdp"]["status"] == "warning"
    assert res["windows"]["product"] == "Windows 11 Home" and res["windows"]["pending_updates"] == 3
    assert res["summary"]["outdated_apps"] == 5 and not reg.writes


Usage = collections.namedtuple("Usage", "total used free")


def test_drive_health():
    def runner(args, timeout=0):
        if "Get-PhysicalDisk" in args[-1]:
            return 0, json.dumps({"Name": "SSD", "Media": "SSD", "Health": "0", "Size": 1000, "Id": "0"})
        return 0, json.dumps({"InstanceName": "x", "PredictFailure": True})

    d = DriveHealth(runner=runner, windows=True, volumes=lambda: [("C:\\", "NTFS")],
                    usage=lambda m: Usage(100, 93, 7)).report()
    assert d["disks"][0]["health"] == "Healthy" and d["disks"][0]["status"] == "critical"
    assert d["overall"] == "critical" and d["volumes"][0]["status"] == "warning" and d["smart_available"]
    none = DriveHealth(runner=lambda *a: (1, ""), windows=True, volumes=lambda: []).report()
    assert none["overall"] == "unknown" and none["disks"] == [] and none["notes"]


class FakePriority:
    low = False

    def lower(self):
        self.low = True

    def restore(self):
        self.low = False


def test_quiet_mode_triggers(tmp_path):
    state = {"full": False, "cpu": 10.0}
    bus, events, clock = EventBus(), [], Clock()
    bus.subscribe(events.append)
    p = PerformanceMode(Settings(tmp_path / "s.json"), bus, fullscreen=lambda: state["full"],
                        cpu=lambda: state["cpu"], priority=FakePriority(), clock=clock)
    assert not p.evaluate()
    state["full"] = True
    assert p.evaluate() and p.status()["reasons"] == ["fullscreen"] and p.priority.low
    ran = []
    assert p.run_or_defer("a", lambda: ran.append(1)) is False and not ran
    assert p.should_defer("scheduled_scan") and not p.should_defer("signature")
    assert p.run_or_defer("sig", lambda: ran.append("s"), "signature") and ran == ["s"]
    state["full"] = False
    assert p.evaluate()  # held briefly
    clock.now += 11
    assert not p.evaluate() and not p.priority.low
    state["cpu"] = 95.0
    assert not p.evaluate()  # must be sustained
    clock.now += 16
    assert p.evaluate() and p.status()["reasons"] == ["high_cpu"]
    state["cpu"] = 10.0
    p.set_manual(False)
    assert not p.quiet
    p.set_manual(True, 5)
    assert p.quiet and p.status()["reasons"] == ["manual"]
    clock.now += 301
    p.evaluate()
    assert not p.quiet
    p.set_manual(True)
    p.set_manual(None)
    assert not p.quiet
    assert [e for e in events if e["type"] == "performance.mode"]
    assert covers((0, 0, 1920, 1080), (0, 0, 1920, 1080)) and not covers((-8, -8, 1928, 1040), (0, 0, 1920, 1080))
    assert is_quiet(object()) is False


@pytest.fixture
def backup(tmp_path):
    src, dest = tmp_path / "docs", tmp_path / "drive"
    src.mkdir(), dest.mkdir()
    db = DB(tmp_path / "b.db")
    b = BackupManager(db, Settings(tmp_path / "s.json"), clock=Clock())
    b.set_config({"sources": [str(src)], "destination": str(dest), "max_versions": 3})
    yield b, src, dest
    db.close()


def test_backup_versions_and_restore(backup, tmp_path):
    b, src, _ = backup
    f = src / "note.txt"
    for i in range(5):
        f.write_text("v" * (i + 1))
        b.clock.now += 60
        assert b.run()["copied"] == 1
    assert b.run() == {**b.last, "copied": 0, "unchanged": 1}
    item = b.files()["items"][0]
    versions = b.versions(item["id"])["versions"]
    assert item["path"] == str(f) and len(versions) == 3
    oldest = versions[-1]["version"]
    res = b.restore(item["id"], oldest)
    assert res["restored_to"] != str(f) and f.read_text() == "vvvvv"
    assert code(b.restore, item["id"], oldest, overwrite=True) == "confirm_required"
    res = b.restore(item["id"], oldest, overwrite=True, confirm=True)
    assert f.read_text() == "vvv" and res["previous_saved_as"]
    out = tmp_path / "out"
    out.mkdir()
    b.restore(item["id"], oldest, target_dir=str(out))
    assert (out / "note.txt").read_text() == "vvv"
    assert code(b.restore, item["id"], "../meta.json") == "not_found"
    assert code(b.versions, "../..") == "not_found"


def test_backup_caps_and_untrusted_record(backup, tmp_path):
    b, src, dest = backup
    b.set_config({"max_file_mb": 1, "max_total_mb": 1})
    (src / "big.bin").write_bytes(b"0" * (2 * 1048576))
    (src / "a.bin").write_bytes(b"a" * 700_000)
    (src / "b.bin").write_bytes(b"b" * 700_000)
    res = b.run()
    assert res["too_large"] == 1 and res["copied"] == 1 and res["over_cap"] == 1
    item = b.files()["items"][0]
    meta = dest / "AegisBackup" / item["id"] / "meta.json"
    meta.write_text(json.dumps({"orig_path": str(tmp_path / "elsewhere" / "evil.bat")}))
    version = b.versions(item["id"])["versions"][0]["version"]
    assert code(b.restore, item["id"], version) == "choose_folder"
    with pytest.raises(ExtraError):
        b.set_config({"destination": str(src / "inside")})


# ---- routes
TOKEN = "t" * 43


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    core = AegisCore()
    core.vault.protector = core.breach.protector = FakeProtector()
    core.vault.clipboard, core.vault.kdf = FakeClipboard(), FAST
    core.breach.http_get = lambda url, headers: (200, "", {})
    core.cleanup._categories, core.cleanup.processes = [], lambda: []
    core.drivehealth.runner, core.drivehealth.volumes = (lambda *a: (1, "")), (lambda: [])
    core.vuln.runner, core.vuln.registry = (lambda *a: (1, "")), MemoryRegistry()
    core.performance.fullscreen, core.performance.cpu = (lambda: False), (lambda: 0.0)
    core.performance.priority = FakePriority()
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<html></html>")
    with TestClient(create_app(core, TOKEN, ui), base_url="http://127.0.0.1",
                    headers={"Authorization": f"Bearer {TOKEN}"}, raise_server_exceptions=False) as c:
        yield c
    core.close()


def test_routes(client, tmp_path):
    for url in ("/vault/status", "/breach/status", "/cleanup/preview", "/health/drives", "/vuln/status",
                "/performance/status", "/backup/status"):
        r = client.get("/api" + url)
        assert r.status_code == 200, (url, r.text)
    r = client.get("/api/vault/entries")
    assert r.status_code == 423 and r.json()["error"] == "vault_locked" and r.json()["message"]
    assert client.post("/api/vault/create", json={"password": MASTER}).json()["unlocked"]
    eid = client.post("/api/vault/entries", json={"site": "s", "password": "p"}).json()["id"]
    assert client.get("/api/vault/entries").json()["items"][0]["id"] == eid
    assert client.post(f"/api/vault/entries/{eid}/copy", json={}).json()["ok"]
    assert client.delete(f"/api/vault/entries/{eid}").status_code == 422
    assert client.delete(f"/api/vault/entries/{eid}?confirm=true").json()["ok"]
    assert len(client.post("/api/vault/generate", json={"length": 16}).json()["password"]) == 16
    assert client.post("/api/breach/password", json={"password": "x"}).json()["breached"] is False
    assert client.post("/api/breach/email", json={"email": "a@b.co"}).json()["error"] == "no_api_key"
    assert client.post("/api/cleanup/run", json={}).status_code == 422
    assert client.post("/api/vuln/scan").json()["apps"]["available"] is False
    assert client.post("/api/performance/quiet", json={"enabled": True}).json()["quiet"]
    assert client.put("/api/performance/settings", json={"cpu_threshold": 5}).status_code == 422
    assert client.post("/api/backup/run").json()["error"] == "not_configured"
    assert client.put("/api/backup/settings", json={"sources": ["relative"]}).status_code == 422
