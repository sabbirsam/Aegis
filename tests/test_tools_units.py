"""Tools: unit tests with fakes. Nothing here touches the real registry, processes, hosts file or network."""
from __future__ import annotations

import ipaddress
import json
import time
import zipfile

import pytest

from aegis.db import DB
from aegis.tools import logs, secreport
from aegis.tools.cleaner import EXPLORER_ADVANCED, IFEO, INTERNET_SETTINGS, POLICY_SYSTEM, Cleaner
from aegis.tools.common import REG_DWORD, MemoryRegistry, ToolError
from aegis.tools.netinspector import NetInspector, parse_gateway, parse_neighbors
from aegis.tools.processes import ProcessTools
from aegis.tools.scrub import scrub, scrub_text
from aegis.tools.sysinspector import RUN_KEYS, SERVICES, SysInspector

HOSTS = "# header\r\n127.0.0.1 localhost\r\n0.0.0.0 ads.example.net\r\n203.0.113.9 www.paypal.com\r\n10.0.0.2 nas\r\n"


@pytest.fixture
def db(tmp_path):
    d = DB(tmp_path / "t.db")
    yield d
    d.close()


class Core:
    def __init__(self, db):
        self.db, self.settings, self.sigdb = db, {}, None


def proc(pid, name, exe="", cmdline=None):
    return {"pid": pid, "name": name, "user": "u", "exe": exe, "cmdline": cmdline or [], "create_time": 1000.0,
            "cpu": 0, "mem_mb": 1}


def ptools(db, procs, killed, **kw):
    kw.setdefault("verifier", lambda p: {"status": "unsigned", "signer": ""})
    kw.setdefault("terminator", killed.append)
    return ProcessTools(Core(db), lister=lambda: procs, self_pid=999, sysroot="C:\\Windows", **kw)


# ---------------------------------------------------------------- processes
def test_process_listing_reputation_and_risk(db, tmp_path):
    exe = tmp_path / "Temp" / "a.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"MZ" + b"\0" * 200)
    t = ptools(db, [proc(10, "a.exe", str(exe)), proc(4, "System")], [])
    row = next(r for r in t.list() if r["pid"] == 10)
    assert row["signed"] is False and row["seen_count"] == 1 and row["first_seen"]
    assert row["risk_score"] > 0 and row["risk_level"] in ("low", "medium", "high")
    assert next(r for r in t.list() if r["pid"] == 10)["seen_count"] == 1  # same process counted once
    assert db.query("SELECT COUNT(*) AS n FROM reputation")[0]["n"] == 1


def test_process_scan_uses_analyzer_and_stores_verdict(db, tmp_path):
    exe = tmp_path / "a.exe"
    exe.write_bytes(b"MZ")
    t = ptools(db, [proc(10, "a.exe", str(exe))], [],
               analyzer=lambda p: {"verdict": "clean", "sha256": "ab", "reasons": []})
    assert t.scan(10)["verdict"] == "CLEAN"
    with pytest.raises(ToolError) as e:
        t.scan(11)
    assert e.value.status == 404


@pytest.mark.parametrize("p", [
    proc(4, "System"), proc(999, "python.exe"), proc(50, "AegisService.exe"), proc(51, "lsass.exe"),
    proc(52, "MsMpEng.exe"), proc(53, "svchost.exe", "C:\\Windows\\System32\\svchost.exe"),
    proc(54, "python.exe", "C:\\py\\python.exe", ["python", "-m", "aegis"]),
])
def test_protected_processes_are_never_terminated(db, p):
    killed = []
    t = ptools(db, [p], killed)
    with pytest.raises(ToolError) as e:
        t.terminate(p["pid"], True, force=True)
    assert e.value.status == 403 and not killed


def test_terminate_needs_confirm_and_maps_access_denied(db):
    killed = []
    t = ptools(db, [proc(60, "bad.exe")], killed)
    with pytest.raises(ToolError) as e:
        t.terminate(60, "yes")
    assert e.value.code == "confirm_required" and not killed
    assert t.terminate(60, True)["ok"] and killed == [60]

    def denied(_pid):
        raise PermissionError
    with pytest.raises(ToolError) as e:
        ptools(db, [proc(60, "bad.exe")], [], terminator=denied).terminate(60, True)
    assert e.value.code == "needs_admin" and e.value.status == 403


# ---------------------------------------------------------------- cleaner
def cleaner(tmp_path, reg, **kw):
    hosts = tmp_path / "hosts"
    if not hosts.exists():
        hosts.write_bytes(HOSTS.encode())
    return Cleaner(backup_dir=tmp_path / "bk", registry=reg, hosts_file=str(hosts), notify_proxy=lambda: None, **kw)


def test_cleaner_reports_and_resets_policy_then_undoes(tmp_path):
    reg = MemoryRegistry({("HKCU", POLICY_SYSTEM): {"DisableTaskMgr": 1},
                          ("HKCU", EXPLORER_ADVANCED): {"HideFileExt": 1}})
    c = cleaner(tmp_path, reg)
    items = {i["id"]: i for i in c.items()}
    assert set(items) == {"taskmgr", "regedit", "cmd", "defender-ui", "hosts", "proxy", "explorer", "ifeo"}
    assert items["taskmgr"]["status"] == "changed" and items["regedit"]["status"] == "ok"
    assert not reg.writes  # reading never changes anything
    out = c.reset("taskmgr")
    assert out["status"] == "ok" and out["can_undo"] and reg.get("HKCU", POLICY_SYSTEM, "DisableTaskMgr") is None
    backup = json.loads(next((tmp_path / "bk").glob("taskmgr.*.json")).read_text())
    assert backup["registry"][0]["value"] == 1
    out = c.undo("taskmgr")
    assert out["status"] == "changed" and not out["can_undo"]
    assert reg.get("HKCU", POLICY_SYSTEM, "DisableTaskMgr") == (1, REG_DWORD)
    c.reset("explorer")
    assert reg.get("HKCU", EXPLORER_ADVANCED, "HideFileExt")[0] == 0


def test_cleaner_hklm_without_admin_changes_nothing(tmp_path):
    reg = MemoryRegistry({("HKLM", POLICY_SYSTEM): {"DisableRegistryTools": 1},
                          ("HKCU", POLICY_SYSTEM): {"DisableRegistryTools": 1}}, deny_hklm=True)
    c = cleaner(tmp_path, reg)
    with pytest.raises(ToolError) as e:
        c.reset("regedit")
    assert e.value.code == "needs_admin" and not reg.writes
    assert reg.get("HKCU", POLICY_SYSTEM, "DisableRegistryTools") and not c.item("regedit")["can_undo"]


def test_cleaner_defender_is_report_only(tmp_path):
    reg = MemoryRegistry({("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender"): {"DisableAntiSpyware": 1}})
    c = cleaner(tmp_path, reg)
    it = c.item("defender-ui")
    assert it["status"] == "changed" and it["report_only"] and not it["can_reset"]
    for op in (c.reset, c.undo):
        with pytest.raises(ToolError) as e:
            op("defender-ui")
        assert e.value.code == "report_only"
    assert not reg.writes


def test_cleaner_hosts_removes_only_flagged_lines_and_restores(tmp_path):
    c = cleaner(tmp_path, MemoryRegistry())
    assert c.item("hosts")["status"] == "changed"
    c.reset("hosts")
    assert (tmp_path / "hosts").read_bytes() == HOSTS.replace("203.0.113.9 www.paypal.com\r\n", "").encode()
    c.undo("hosts")
    assert (tmp_path / "hosts").read_bytes() == HOSTS.encode()
    with pytest.raises(ToolError):
        c.undo("hosts")


def test_cleaner_proxy_and_ifeo(tmp_path):
    reg = MemoryRegistry({("HKCU", INTERNET_SETTINGS): {"ProxyEnable": 1, "ProxyServer": "203.0.113.1:8080",
                                                       "AutoConfigURL": "http://evil.example/p.pac"},
                          ("HKLM", IFEO[0] + r"\notepad.exe"): {"Debugger": "C:\\x\\evil.exe"}})
    c = cleaner(tmp_path, reg)
    assert c.item("proxy")["status"] == "changed" and c.item("ifeo")["status"] == "changed"
    assert c.reset("proxy")["status"] == "ok" and reg.get("HKCU", INTERNET_SETTINGS, "ProxyEnable")[0] == 0
    assert c.reset("ifeo")["status"] == "ok"
    assert c.undo("proxy")["status"] == "changed"
    with pytest.raises(ToolError) as e:
        c.reset("cmd")
    assert e.value.code == "nothing_to_reset"
    with pytest.raises(ToolError) as e:
        c.reset("nope")
    assert e.value.status == 404


def test_cleaner_keeps_our_own_privacy_proxy(tmp_path):
    reg = MemoryRegistry({("HKCU", INTERNET_SETTINGS): {"ProxyEnable": 1, "ProxyServer": "socks=127.0.0.1:9150"}})
    assert cleaner(tmp_path, reg, own_proxy=lambda s: True).item("proxy")["status"] == "ok"
    assert cleaner(tmp_path, reg).item("proxy")["status"] == "changed"


# ---------------------------------------------------------------- system inspector
def test_sysinspector_report_and_export(tmp_path):
    reg = MemoryRegistry({
        RUN_KEYS[0]: {"Bad<script>": "C:\\Users\\x\\AppData\\Local\\Temp\\s.exe --token=abc123secret"},
        ("HKLM", SERVICES + r"\LegacySvc"): {"Type": 0x10, "Start": 2, "ImagePath": "C:\\ProgramData\\l.exe"},
        ("HKLM", SERVICES + r"\olddrv"): {"Type": 1, "Start": 0, "ImagePath": "System32\\drivers\\olddrv.sys"},
        ("HKLM", SERVICES + r"\manual"): {"Type": 0x10, "Start": 3, "ImagePath": "C:\\m.exe"},
    })
    hosts = tmp_path / "hosts"
    hosts.write_text(HOSTS)
    tasks = ('"HostName","TaskName","Next","Status","Mode","Last","Result","Author","Task To Run"\n'
             '"PC","\\SyncCheck","x","Ready","x","x","0","me","C:\\Users\\x\\AppData\\Roaming\\u.exe"\n')
    s = SysInspector(registry=reg, runner=lambda *a, **k: (0, tasks), hardware=lambda: {"cpu": "c", "cores": 4},
                     verifier=lambda p: {"status": "unknown"}, hosts_file=str(hosts), startup_dirs=[])
    rep = s.collect()
    by = {sec["id"]: sec["items"] for sec in rep["sections"]}
    assert set(by) == {"os", "hardware", "autoruns", "services", "drivers", "tasks", "hosts", "proxy"}
    assert by["autoruns"][0]["risk"] == "high" and "abc123secret" not in json.dumps(rep)
    assert [i["name"].lower() for i in by["services"]] == ["legacysvc"] and [i["name"] for i in by["drivers"]] == ["olddrv"]
    assert [i["name"] for i in by["tasks"]] == ["SyncCheck"] and by["hosts"][0]["risk"] == "high"
    page, mime = s.export("html")
    assert mime == "text/html" and "Bad&lt;script&gt;" in page and "<script>" not in page
    assert json.loads(s.export("json")[0])["sections"]


# ---------------------------------------------------------------- network
ARP = """
Interface: 192.168.1.24 --- 0x5
  192.168.1.1           4c-ed-fb-12-90-a1     dynamic
  192.168.1.31          f0-18-98-7a-21-d4     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  192.168.1.99          00-00-00-00-00-00     invalid
"""
ROUTE = "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.24     35\n"


def net(db, pinged, **kw):
    kw.setdefault("interfaces", lambda: [{"name": "eth", "ip": "192.168.1.24", "netmask": "255.255.0.0",
                                          "mac": "A4:6B:B6:33:0E:5C"}])
    kw.setdefault("resolver", lambda ip: "router.lan" if ip == "192.168.1.1" else "")
    return NetInspector(db, runner=lambda a, **k: (0, ROUTE if a[0] == "route" else ARP),
                        listening=lambda: [{"port": 445, "proto": "tcp", "process": "System", "pid": 4,
                                            "address": "0.0.0.0"},
                                           {"port": 8765, "proto": "tcp", "process": "p", "pid": 9,
                                            "address": "127.0.0.1"}],
                        pinger=pinged.append, **kw)


def test_parsers():
    assert parse_neighbors(ARP) == {"192.168.1.1": "4C:ED:FB:12:90:A1", "192.168.1.31": "F0:18:98:7A:21:D4"}
    assert parse_gateway(ROUTE) == ("192.168.1.1", "192.168.1.24")


def test_snapshot_is_passive_and_shaped(db):
    pinged = []
    out = net(db, pinged).snapshot()
    d = {x["ip"]: x for x in out["devices"]}
    assert d["192.168.1.1"]["is_gateway"] and d["192.168.1.1"]["vendor"] == "ASUSTek"
    assert d["192.168.1.1"]["hostname"] == "router.lan" and d["192.168.1.24"]["is_self"]
    assert [p["exposed"] for p in out["listening_ports"]] == [True, False]
    assert out["scanned_at"] is None and not pinged


def test_reverse_dns_times_out(db):
    n = net(db, [], resolver=lambda ip: time.sleep(1) or "late", dns_timeout=0.05)
    started = time.monotonic()
    assert all(d["hostname"] == "" for d in n.snapshot()["devices"])
    assert time.monotonic() - started < 0.8


def test_scan_needs_confirm_and_stays_on_private_subnet(db):
    pinged = []
    n = net(db, pinged)
    with pytest.raises(ToolError):
        n.scan(False)
    assert not pinged
    assert n.scan(True)["scanned_at"]
    assert len(pinged) == 254 and all(ipaddress.ip_address(i) in ipaddress.ip_network("192.168.1.0/24")
                                      for i in pinged)
    assert n.target_network("192.168.0.0/22").prefixlen == 22
    for bad in ("192.168.0.0/21", "8.8.8.0/24", "10.1.1.0/24", "nonsense"):
        with pytest.raises(ToolError):
            n.scan(True, bad)
    public = net(db, pinged, interfaces=lambda: [{"ip": "8.8.4.4", "netmask": "255.255.255.0", "mac": ""}])
    with pytest.raises(ToolError) as e:
        public.scan(True)
    assert e.value.code == "no_private_network"


# ---------------------------------------------------------------- logs, report, scrubbing
def test_logs_filters_and_csv(db):
    db.log_event("warning", "alerts", "=evil formula", {})
    db.log_event("info", "scanner", "scan completed", {})
    db.log_event("error", "updater", "Update failed", {})
    assert logs.query(db)["total"] == 3
    assert logs.query(db, type="scan")["items"][0]["message"] == "scan completed"
    assert logs.query(db, level="warn")["items"][0]["type"] == "detection"
    assert logs.query(db, q="UPDATE")["total"] == 1
    assert logs.query(db, since="2999-01-01T00:00:00.000Z")["total"] == 0
    assert logs.query(db, limit=1, offset=1)["total"] == 3
    assert "'=evil formula" in logs.export(db, "csv")[0]


def test_security_report(db):
    secreport.ensure_counters(db)
    secreport.bump(db, "web_checks", 5)
    now = time.time()
    db.execute("INSERT INTO scans(kind,started,status,files_scanned,threats) VALUES('quick',?,'completed',40,1)", (now,))
    db.execute("INSERT INTO detections(verdict,action,ts) VALUES('malicious','quarantined',?)", (now,))
    db.log_event("warning", "alerts", "x", {"source": "ransomware"})
    db.log_event("info", "updater", "ok", {"ok": True, "action": "apply"})
    r = secreport.build(db, 7)
    assert (r["files_scanned"], r["threats_found"], r["threats_blocked"], r["scans"]) == (40, 1, 1, 1)
    assert (r["web_checks"], r["ransomware_blocks"], r["updates"]) == (5, 1, 1)
    assert len(r["by_day"]) == 7 and r["by_day"][-1]["threats"] == 1


def test_scrub():
    for secret in ("sk-ant-abcdefgh12345678", "AIza" + "x" * 30, "Bearer abcdefgh12345", "password=hunter22",
                   "--token hunter22", "http://u:hunter22@host/x"):
        out = scrub_text(secret)
        assert "***" in out and "hunter22" not in out and "abcdefgh12345" not in out, out
    assert scrub_text("C:\\My secret folder") == "C:\\My secret folder"
    assert scrub({"api_key": "x", "a": {"token": "y", "keep": 1}}, drop=True) == {"a": {"keep": 1}}


def test_listing_over_budget_finishes_in_background(db, tmp_path):
    exe = tmp_path / "a.exe"
    exe.write_bytes(b"MZ")
    t = ptools(db, [proc(10, "a.exe", str(exe)), proc(11, "MemCompression", "MemCompression")], [], budget_s=-1)
    rows = {r["pid"]: r for r in t.list()}
    assert rows[10]["pending"] and rows[10]["signed"] is None
    assert rows[11]["path"] == "" and rows[11]["risk_score"] == 0
    t._warmer.join(10)
    assert not {r["pid"]: r for r in t.list()}[10]["pending"]
