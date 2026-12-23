"""Behaviour containment (protection/containment.py): steps, undo, never-contain, owner software, SACL, 4663.
Fakes only: fake process API, fake netsh, fake icacls, fake signer, fake PowerShell/auditpol runner."""
import os
import sys
from types import SimpleNamespace

import pytest

from aegis.db import DB
from aegis.protection import containment as ct
from aegis.protection.appcontrol import AppControl
from aegis.protection.containment import Containment, SaclAuditor, classify_asset, owner_software
from test_appcontrol_fakes import DENIED, FakeBus, FakeIcacls, FakeProc, make_fw


@pytest.fixture
def env(tmp_path):
    e = SimpleNamespace()
    e.db = DB(tmp_path / "aegis.db")
    e.fw, e.netsh, e.admin = make_fw()
    e.icacls, e.proc, e.bus = FakeIcacls(), FakeProc(), FakeBus()
    e.settings = {"containment": {"auto": "high_confidence"}}
    e.core = SimpleNamespace(settings=e.settings, db=e.db, bus=e.bus, firewall=e.fw)
    e.signed = {}
    e.entries = []
    e.exe = str(tmp_path / "stealer.exe")
    with open(e.exe, "wb") as fh:
        fh.write(b"MZ not so nice")
    e.cookies = str(tmp_path / "Chrome" / "Cookies")
    e.assets = [{"category": "browser", "name": "Chrome cookies", "path": str(tmp_path / "Chrome"),
                 "owners": ["chrome.exe"]}]
    e.make = lambda **kw: Containment(
        e.core, proc_api=e.proc, firewall=e.fw, icacls_runner=e.icacls,
        signer=lambda p: e.signed.get(p, {"status": "unsigned", "signer": ""}),
        uninstall_reader=lambda: e.entries, assets=e.assets, dirs={}, sync_ai=True, sleep=lambda s: None, **kw)
    e.c = e.make()
    e.tmp = tmp_path
    yield e
    e.db.close()


def steal(c, exe, pid=500, target="C:\\x\\Cookies"):
    return c.add_evidence(pid, os.path.basename(exe), exe, "read", target, "touched a browser store", "high", 80, "area")


# ------------------------------------------------------------------------------------------ containment steps
def test_high_confidence_contains_tree_blocks_network(env):
    env.proc.kids[500] = [{"pid": 501, "name": "child.exe", "exe": "D:\\x\\child.exe"},
                          {"pid": 4, "name": "System", "exe": ""}]
    inc = steal(env.c, env.exe)
    assert inc["contained"] and inc["state"] == "contained"
    assert env.proc.suspended == [500, 501]                 # the tree, never a system process
    names = list(env.netsh.rules)
    assert names == [f"AegisShield:Contain i{inc['id']} block"] and env.netsh.rules[names[0]]["program"] == env.exe
    acts = [(a["action"], a["ok"]) for a in inc["actions"]]
    assert acts == [("suspend", True), ("suspend", True), ("firewall_block", True)]
    assert env.icacls.calls == []                           # low integrity is optional and off
    assert env.bus.of("behavior.contained") and env.bus.of("behavior.contained")[0]["contained"] is True


def test_optional_low_integrity_step_and_undo(env):
    env.settings["containment"]["low_integrity"] = True
    inc = steal(env.c, env.exe)
    assert env.icacls.levels() == ["low"] and any(a["action"] == "low_integrity" for a in inc["actions"])
    res = env.c.act(inc["id"], "restore")
    assert res["ok"] and env.icacls.levels() == ["low", "medium"]


def test_full_undo_resumes_and_removes_firewall_rule(env):
    env.proc.kids[500] = [{"pid": 501, "name": "c.exe", "exe": "D:\\c.exe"}]
    inc = steal(env.c, env.exe)
    res = env.c.act(inc["id"], "restore")
    assert res["ok"] and res["incident"]["state"] == "restored" and not res["incident"]["contained"]
    assert sorted(env.proc.resumed) == [500, 501] and env.netsh.rules == {}
    assert all(a["undone"] for a in env.c._get(inc["id"])["actions"] if a["action"] in ("suspend", "firewall_block"))


def test_firewall_failure_is_recorded_and_undo_still_resumes(env):
    env.admin.value = False
    inc = steal(env.c, env.exe)
    fwstep = [a for a in inc["actions"] if a["action"] == "firewall_block"][0]
    assert fwstep["ok"] is False and inc["contained"]           # suspend still counts as contained
    assert env.c.act(inc["id"], "restore")["ok"] and env.proc.resumed == [500]


def test_ask_mode_does_not_contain_and_off_never_does(env):
    env.settings["containment"]["auto"] = "ask"
    inc = steal(env.c, env.exe)
    assert not inc["contained"] and env.proc.suspended == [] and env.netsh.rules == {}
    env.settings["containment"]["auto"] = "off"
    inc2 = steal(env.make(), env.exe, pid=600, target="C:\\y\\Cookies")
    assert not inc2["contained"]
    env.settings["containment"]["auto"] = "garbage"          # unknown value falls back to ask
    assert env.c._auto_mode() == "ask"


def test_new_evidence_on_open_incident_contains_once_mode_allows(env):
    env.settings["containment"]["auto"] = "ask"
    inc = steal(env.c, env.exe)
    env.c.act(inc["id"], "allow", {"mode": "watch", "reblock": True})
    again = steal(env.c, env.exe, pid=501, target="C:\\z\\Login Data")
    assert again["contained"] and 501 in env.proc.suspended


def test_threshold_needs_enough_score_and_ignores_duplicate_evidence(env):
    c = env.c
    assert c.add_evidence(700, "t.exe", env.exe, "connect", "1.2.3.4:1", "new", "medium", 30, "net") is None
    assert c.add_evidence(700, "t.exe", env.exe, "connect", "1.2.3.4:1", "new", "medium", 30, "net") is None  # dup
    inc = c.add_evidence(700, "t.exe", env.exe, "connect", "1.2.3.5:1", "new", "medium", 40, "net")
    assert inc and inc["score"] == 70 and not inc["contained"]         # medium: opens, but not high confidence
    assert env.proc.suspended == []


# ------------------------------------------------------------------------------------------ never contain
def test_never_contain_system_process(env):
    win = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "svchost.exe")
    assert "Windows" in env.c.never_contain(900, "svchost.exe", win)
    assert env.c.never_contain(os.getpid(), "python.exe", sys.executable)
    assert env.c.never_contain(900, "x.exe", "")


def test_never_contain_microsoft_signed(env):
    env.signed[env.exe] = {"status": "valid", "signer": "Microsoft Corporation"}
    assert env.c.never_contain(900, "stealer.exe", env.exe) == "signed by Microsoft"
    inc = steal(env.c, env.exe)
    assert inc["never_contain"] and not inc["contained"] and env.proc.suspended == []
    assert env.c.view(inc)["options"] == ["allow", "report"]
    with pytest.raises(PermissionError):
        env.c.act(inc["id"], "remove")


def test_never_contain_verified_in_program_files(env, monkeypatch):
    pf = env.tmp / "Program Files"
    (pf / "Acme").mkdir(parents=True)
    exe = pf / "Acme" / "acme.exe"
    exe.write_bytes(b"MZ acme")
    monkeypatch.setenv("ProgramFiles", str(pf))
    env.signed[str(exe)] = {"status": "valid", "signer": "Acme Ltd"}
    assert "Program Files" in env.c.never_contain(900, "acme.exe", str(exe))
    env.signed[str(exe)] = {"status": "invalid", "signer": "Acme Ltd"}      # tampered signature: no free pass
    c2 = env.make()
    assert c2.never_contain(900, "acme.exe", str(exe)) is None
    env.signed[env.exe] = {"status": "valid", "signer": "Acme Ltd"}          # valid but not in Program Files
    assert env.make().never_contain(900, "stealer.exe", env.exe) is None
    assert env.c.never_contain(900, "stealer.exe", env.exe) is None          # unsigned


def test_never_contain_skips_contain_even_in_strict_list(env):
    env.signed[env.exe] = {"status": "valid", "signer": "Microsoft Corporation"}
    env.settings["containment"]["strict"] = [{"path": env.exe, "sha256": env.c.sha(env.exe)}]
    inc = steal(env.c, env.exe)
    assert not inc["contained"] and env.proc.suspended == []


def test_contain_refuses_critical_names(env):
    inc = {"pid": 900, "app": "lsass.exe", "path": env.exe, "actions": [], "id": 1, "contained": False}
    env.c._contain(inc)
    assert inc["actions"] == [] and env.proc.suspended == []


# ------------------------------------------------------------------------------------------ remove / keep_contained
def test_remove_kills_tree_quarantines_and_reports_uninstall(env):
    from aegis.quarantine import Quarantine
    env.core.quarantine = Quarantine(env.db, env.tmp / "vault")
    env.entries = [{"DisplayName": "Shady Suite", "Publisher": "Shady", "InstallLocation": str(env.tmp),
                    "UninstallString": "C:\\uninst.exe /S", "DisplayIcon": ""}]
    env.proc.kids[500] = [{"pid": 501, "name": "c.exe", "exe": "D:\\c.exe"}]
    inc = steal(env.c, env.exe)
    res = env.c.act(inc["id"], "remove")
    assert res["ok"] and res["uninstall_string"] == "C:\\uninst.exe /S" and res["incident"]["state"] == "removed"
    assert sorted(env.proc.killed) == [500, 501] and not os.path.exists(env.exe)
    assert env.netsh.rules == {}                                  # the containment rule is dropped with the exe
    assert env.core.quarantine._row(res["quarantine_id"])["state"] == "quarantined"
    back = env.c.act(inc["id"], "restore")                        # remove is reversible
    assert back["restored_to"] == env.exe and os.path.exists(env.exe)


def test_remove_reports_quarantine_failure(env):
    env.core.quarantine = SimpleNamespace(add=lambda f: (_ for _ in ()).throw(OSError("locked")))
    inc = steal(env.c, env.exe)
    res = env.c.act(inc["id"], "remove")
    assert res["ok"] is False and res["error"] == "quarantine_failed" and res["incident"]["state"] == "killed"


def test_keep_contained_creates_restrict_rule_and_releases_process(env):
    env.core.appcontrol = AppControl(env.core, firewall=env.fw, icacls_runner=env.icacls, proc_api=env.proc)
    inc = steal(env.c, env.exe)
    res = env.c.act(inc["id"], "keep_contained", {"network": "block"})
    assert res["ok"] and res["rule"]["path"] == env.exe and res["incident"]["state"] == "tracked"
    assert env.proc.resumed == [500]
    names = list(env.netsh.rules)
    assert len(names) == 1 and "AppControl" in names[0]            # the Contain rule was swapped for the restrict rule
    assert [x["path"] for x in env.c.program_choices()["strict"]] == [env.exe]
    env.core.appcontrol = None
    with pytest.raises(RuntimeError):
        env.c.act(steal(env.c, env.exe, pid=9, target="q")["id"], "keep_contained")


def test_unknown_incident_and_option(env):
    with pytest.raises(KeyError):
        env.c.act(404, "report")
    inc = steal(env.c, env.exe)
    assert env.c.act(inc["id"], "report")["report"]["id"] == inc["id"]
    with pytest.raises(ValueError):
        env.c.act(inc["id"], "detonate")


# ------------------------------------------------------------------------------------------ polling
def test_tick_flags_asset_read_by_foreign_program_but_not_by_owner(env):
    env.proc.procs = [{"pid": 500, "name": "stealer.exe", "exe": env.exe},
                      {"pid": 501, "name": "chrome.exe", "exe": str(env.tmp / "chrome.exe")}]
    (env.tmp / "chrome.exe").write_bytes(b"MZ chrome")
    env.proc.files = {500: [env.cookies], 501: [env.cookies]}
    out = env.c.tick()
    assert [i["pid"] for i in out] == [500] and env.proc.suspended == [500]
    assert classify_asset(env.cookies, env.assets)["name"] == "Chrome cookies"
    assert classify_asset(str(env.tmp / "else"), env.assets) is None


def test_tick_mass_read_of_documents_is_high_confidence(env):
    docs = env.tmp / "Docs"
    docs.mkdir()
    bin_ = env.tmp / "bin"
    bin_.mkdir()
    exe = str(bin_ / "stealer.exe")
    with open(exe, "wb") as fh:
        fh.write(b"MZ mass reader")
    env.c._dirs = {"documents": [os.path.normcase(os.path.abspath(str(docs)))]}
    env.settings["watch"] = {"mass_read_threshold": 5}
    env.proc.procs = [{"pid": 500, "name": "stealer.exe", "exe": exe}]
    env.proc.files = {500: [str(docs / f"f{i}.docx") for i in range(6)]}
    out = env.c.tick()
    assert out and any(e["action"] == "mass_read" for e in out[-1]["evidence"]) and out[-1]["contained"]


def test_tick_never_touches_self_or_system(env):
    win = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "x.exe")
    env.proc.procs = [{"pid": os.getpid(), "name": "python.exe", "exe": sys.executable},
                      {"pid": 800, "name": "x.exe", "exe": win}]
    env.proc.files = {os.getpid(): [env.cookies], 800: [env.cookies]}
    assert env.c.tick() == [] and env.proc.suspended == []


def test_on_bus_behavior_alert_becomes_evidence(env):
    env.c.on_bus({"type": "alert", "data": {"module": "behavior", "pid": 500, "exe": env.exe, "name": "stealer.exe",
                                             "severity": "high", "kind": "injection", "message": "injected"}})
    rows = env.db.query("SELECT * FROM behavior_incidents")
    assert len(rows) == 1 and rows[0]["pid"] == 500 and rows[0]["state"] == "contained"
    env.c.on_bus({"type": "alert", "data": {"module": "other", "pid": 1, "exe": env.exe}})
    env.c.on_bus({"type": "x"})
    env.c.on_bus({"type": "alert", "data": {"module": "behavior", "pid": 502}})      # no exe: ignored
    assert len(env.db.query("SELECT * FROM behavior_incidents")) == 1


# ------------------------------------------------------------------------------------------ owner software
ENTRIES = [
    {"DisplayName": "Suite", "Publisher": "Acme", "InstallLocation": "C:\\Apps\\Acme", "UninstallString": "u1",
     "DisplayIcon": ""},
    {"DisplayName": "Suite Plugin", "Publisher": "Acme", "InstallLocation": "C:\\Apps\\Acme\\plugin",
     "UninstallString": "u2", "DisplayIcon": ""},
    {"DisplayName": "IconOnly", "Publisher": "P", "InstallLocation": "", "UninstallString": "u3",
     "DisplayIcon": "\"D:\\Tools\\Icon\\app.exe\",0"},
    {"DisplayName": "Tiny", "Publisher": "P", "InstallLocation": "C:", "UninstallString": "u4", "DisplayIcon": ""},
]


def test_owner_software_longest_match_icon_folder_and_none():
    assert owner_software("C:\\Apps\\Acme\\bin\\a.exe", ENTRIES)["name"] == "Suite"
    assert owner_software("C:\\Apps\\Acme\\plugin\\p.exe", ENTRIES)["name"] == "Suite Plugin"
    assert owner_software("D:\\Tools\\Icon\\other.exe", ENTRIES)["uninstall_string"] == "u3"
    assert owner_software("C:\\Elsewhere\\a.exe", ENTRIES) is None       # "C:" is too short to be a location
    assert owner_software("C:\\Apps\\AcmeEvil\\a.exe", ENTRIES) is None  # sibling folder, not a child


def test_incident_carries_owner_software(env):
    env.entries = [{"DisplayName": "Shady Suite", "Publisher": "Shady", "InstallLocation": str(env.tmp),
                    "UninstallString": "x", "DisplayIcon": ""}]
    inc = steal(env.c, env.exe)
    assert inc["owner"]["name"] == "Shady Suite"
    assert "Shady Suite" in env.c.view(inc)["owner_software"]["name"]
    assert "part of Shady Suite" in env.c.get(inc["id"])["explanation"]["summary"]


def test_uninstall_reader_failure_is_survivable(env):
    def boom():
        raise OSError("registry")
    c = Containment(env.core, proc_api=env.proc, firewall=env.fw, signer=lambda p: {"status": "unsigned"},
                    uninstall_reader=boom, assets=env.assets, dirs={}, sync_ai=True)
    assert c.owner(env.exe) is None


# ------------------------------------------------------------------------------------------ SACL backup / restore
class PsRunner:
    """Fake auditpol / powershell / wevtutil."""

    def __init__(self):
        self.calls = []
        self.fail_on = None
        self.sddl = "O:BAG:DUS:(AU;SA;FR;;;WD)"
        self.events = ""

    def __call__(self, args):
        self.calls.append(list(args))
        text = " ".join(args)
        if self.fail_on and self.fail_on in text:
            return 1, "", "Access denied"
        if args[0] == "auditpol" and args[1] == "/get":
            return 0, "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n" \
                      "PC,System,File System,{0CCE921D},Success and Failure,\n", ""
        if args[0] == "powershell" and "GetSecurityDescriptorSddlForm" in text and "SetSecurity" not in text:
            return 0, self.sddl + "\n", ""
        if args[0] == "wevtutil":
            return 0, self.events, ""
        return 0, "", ""

    def scripts(self):
        return [c[-1] for c in self.calls if c[0] == "powershell"]


@pytest.fixture
def sacl(env):
    f = env.tmp / "Login Data"
    f.write_bytes(b"x")
    r = PsRunner()
    s = SaclAuditor(env.db, runner=r, is_admin=lambda: True)
    for stmt in ct.SCHEMA.strip().split(";"):
        if stmt.strip():
            env.db.execute(stmt)
    return SimpleNamespace(s=s, r=r, f=str(f), env=env)


def test_sacl_enable_requires_admin(env):
    for stmt in ct.SCHEMA.strip().split(";"):
        if stmt.strip():
            env.db.execute(stmt)
    r = PsRunner()
    res = SaclAuditor(env.db, runner=r, is_admin=lambda: False).enable([str(env.tmp)])
    assert res["ok"] is False and res["error"] == "needs_admin" and r.calls == []


def test_sacl_enable_backs_up_before_changing_then_disable_restores(sacl):
    res = sacl.s.enable([sacl.f, str(sacl.env.tmp / "missing")])
    assert res["ok"] and res["files"] == [sacl.f]
    cmds = [c[0] for c in sacl.r.calls]
    assert cmds[0] == "auditpol" and sacl.r.calls[0][1] == "/get"                 # original policy read first
    assert sacl.r.calls[1][1] == "/set" and "/success:enable" in sacl.r.calls[1]
    assert "AddAuditRule" in sacl.r.scripts()[-1]                                  # change after the backup read
    row = sacl.env.db.query("SELECT * FROM behavior_sacl_backup")[0]
    assert row["sddl"] == sacl.r.sddl and sacl.s.status() == {"enabled": True, "files": 1}
    sacl.r.calls.clear()
    out = sacl.s.disable()
    assert out["ok"] and out["restored"] == [sacl.f]
    assert any("SetSecurityDescriptorSddlForm" in s and sacl.r.sddl in s for s in sacl.r.scripts())
    last = sacl.r.calls[-1]
    assert last[:2] == ["auditpol", "/set"] and "/success:enable" in last and "/failure:enable" in last
    assert sacl.s.status() == {"enabled": False, "files": 0}


def test_sacl_disable_removes_our_rule_when_there_was_no_audit_rule_before(sacl):
    sacl.r.sddl = ""
    sacl.s.enable([sacl.f])
    sacl.r.calls.clear()
    assert sacl.s.disable()["ok"]
    assert any("RemoveAuditRuleAll" in s for s in sacl.r.scripts())


def test_sacl_failure_is_rolled_back_and_reported(sacl):
    sacl.r.fail_on = "AddAuditRule"
    res = sacl.s.enable([sacl.f])
    assert res["ok"] is False and res["errors"] and sacl.env.db.query("SELECT * FROM behavior_sacl_backup") == []
    sacl.r.fail_on = "/subcategory"
    assert SaclAuditor(sacl.env.db, runner=sacl.r, is_admin=lambda: True).enable([sacl.f])["error"] == "auditpol_failed"


def test_sacl_disable_keeps_backup_when_restore_fails(sacl):
    sacl.s.enable([sacl.f])
    sacl.r.fail_on = "SetSecurityDescriptorSddlForm"
    out = sacl.s.disable()
    assert out["ok"] is False and sacl.s.status()["enabled"] is True
    sacl.r.fail_on = None
    assert sacl.s.disable()["ok"] and sacl.s.status()["enabled"] is False


def test_sacl_disable_when_file_deleted_just_drops_backup(sacl):
    sacl.s.enable([sacl.f])
    os.remove(sacl.f)
    assert sacl.s.disable()["ok"] and sacl.env.db.query("SELECT * FROM behavior_sacl_backup") == []


def test_reliable_mode_setting_needs_admin_and_toggles(env):
    r = PsRunner()
    env.c.sacl = SaclAuditor(env.db, runner=r, is_admin=lambda: False)
    with pytest.raises(PermissionError):
        env.c.update_settings({"watch": {"reliable_mode": True}})
    assert not env.settings.get("watch", {}).get("reliable_mode")
    env.c.sacl = SaclAuditor(env.db, runner=r, is_admin=lambda: True)
    os.makedirs(env.assets[0]["path"])
    (env.tmp / "Chrome" / "Cookies").write_bytes(b"c")
    env.c.assets[0]["path"] = env.cookies                    # watch-list entry that is a file
    out = env.c.update_settings({"watch": {"reliable_mode": True}})
    assert out["watch"]["reliable_mode"] is True and out["reliable"]["ok"]
    out = env.c.update_settings({"watch": {"reliable_mode": False}})
    assert out["watch"]["reliable_mode"] is False and out["reliable"]["ok"]


XML_EVENT = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4663</EventID>
<TimeCreated SystemTime="2026-12-23T10:00:00.000Z"/><EventRecordID>{rec}</EventRecordID></System><EventData>
<Data Name="ObjectName">C:\\Users\\u\\Login Data</Data><Data Name="ProcessId">{pid}</Data>
<Data Name="ProcessName">C:\\Temp\\steal.exe</Data></EventData></Event>"""


def test_parse_4663_hex_and_decimal_pids_and_garbage():
    text = XML_EVENT.format(rec=11, pid="0x1f4") + "\n" + XML_EVENT.format(rec=12, pid="321") + "\n<Event>broken"
    evs = SaclAuditor.parse_4663(text)
    assert [(e["record"], e["pid"]) for e in evs] == [(11, 500), (12, 321)]
    assert evs[0]["object"].endswith("Login Data") and evs[0]["process"] == "C:\\Temp\\steal.exe"
    assert evs[0]["time"] == "2026-12-23T10:00:00.000Z"
    assert SaclAuditor.parse_4663("") == [] and SaclAuditor.parse_4663("<Event>x</Event>")[0]["pid"] == 0
    assert SaclAuditor.parse_auditpol("Inclusion Setting\nSuccess\n") == {"success": True, "failure": False,
                                                                           "raw": "Success"}
    assert SaclAuditor.parse_auditpol("")["raw"] == ""


def test_reliable_mode_tick_turns_4663_events_into_incidents(env):
    r = PsRunner()
    r.events = XML_EVENT.format(rec=21, pid="500").replace("C:\\Users\\u\\Login Data", env.cookies) \
        .replace("C:\\Temp\\steal.exe", env.exe)
    env.c.sacl = SaclAuditor(env.db, runner=r, is_admin=lambda: True)
    env.settings["watch"] = {"reliable_mode": True}
    env.proc.procs = [{"pid": 500, "name": "stealer.exe", "exe": env.exe}]
    out = env.c.tick()
    assert any(i["pid"] == 500 and i["contained"] for i in out)
    assert env.c.tick() == []                                   # the same record number is not processed twice
    assert env.c._last_record == 21
