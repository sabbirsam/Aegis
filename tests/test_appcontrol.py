"""Restrict rules and enforcement (protection/appcontrol.py). Fakes only: fake netsh/firewall, fake icacls, fake
resolver, fake process API. No real firewall rule, label or process is touched."""
import os
import sys
from types import SimpleNamespace

import pytest

from aegis.db import DB
from aegis.models import Finding, Verdict
from aegis.protection import appcontrol as ac
from aegis.protection.appcontrol import AppControl, RuleError
from test_appcontrol_fakes import (DENIED, FakeBus, FakeIcacls, FakeProc, fw_names, make_fw, rules_matching)


class Env:
    pass


@pytest.fixture
def env(tmp_path):
    e = Env()
    e.db = DB(tmp_path / "aegis.db")
    e.fw, e.netsh, e.admin = make_fw()
    e.icacls = FakeIcacls()
    e.proc = FakeProc()
    e.bus = FakeBus()
    e.dns = {"example.com": ["93.184.216.34"], "cdn.test": ["10.1.1.1", "10.1.1.2"]}
    e.now = [1000.0]
    e.settings = {}
    e.core = SimpleNamespace(settings=e.settings, db=e.db, bus=e.bus, firewall=e.fw)
    e.ac = AppControl(e.core, firewall=e.fw, icacls_runner=e.icacls, resolver=lambda h: e.dns[h], proc_api=e.proc,
                      clock=lambda: e.now[0])
    e.tmp = tmp_path
    e.exe = str(tmp_path / "app.exe")
    with open(e.exe, "wb") as fh:
        fh.write(b"MZ pretend program")
    e.docs = tmp_path / "Docs"
    e.docs.mkdir()
    yield e
    e.db.close()


def mk(env, **kw):
    data = {"path": env.exe, "network": "block", **kw}
    return env.ac.create_rule(data)


# ------------------------------------------------------------------------------------------ pure helpers
def test_complement_networks_excludes_allowed_and_loopback():
    nets = ac.complement_networks(["10.1.1.1"], 4)
    import ipaddress
    parsed = [ipaddress.ip_network(n) for n in nets]
    assert not any(ipaddress.ip_address("10.1.1.1") in n for n in parsed)
    assert not any(ipaddress.ip_address("127.0.0.1") in n for n in parsed)
    assert any(ipaddress.ip_address("8.8.8.8") in n for n in parsed)
    assert any(ipaddress.ip_address("10.1.1.2") in n for n in parsed)
    v6 = [ipaddress.ip_network(n) for n in ac.complement_networks([], 6)]
    assert not any(ipaddress.ip_address("::1") in n for n in v6)
    assert any(ipaddress.ip_address("2001:db8::1") in n for n in v6)


def test_complement_ports():
    assert ac.complement_ports([443]) == "1-442,444-65535"
    assert ac.complement_ports([1, 65535]) == "2-65534"
    assert ac.complement_ports([80, 81]) == "1-79,82-65535"


# ------------------------------------------------------------------------------------------ rule validation
@pytest.mark.parametrize("patch,code", [
    ({"path": ""}, "invalid_path"),
    ({"path": "relative\\app.exe"}, "invalid_path"),
    ({"path": "\\\\server\\share\\a.exe"}, "invalid_path"),
    ({"path": 'C:\\a"b.exe'}, "invalid_path"),
    ({"network": "everything"}, "invalid_network"),
    ({"allow_hosts": ["bad host!"]}, "invalid_hosts"),
    ({"allow_hosts": "example.com"}, "invalid_hosts"),
    ({"allow_ports": [0]}, "invalid_ports"),
    ({"allow_ports": [70000]}, "invalid_ports"),
    ({"allow_ports": ["x"]}, "invalid_ports"),
    ({"file_access": "root"}, "invalid_file_access"),
    ({"watched_folders": ["relative"]}, "invalid_folders"),
])
def test_validation_rejects_bad_input(env, patch, code):
    with pytest.raises(RuleError) as ei:
        env.ac.create_rule({"path": env.exe, "network": "block", **patch})
    assert ei.value.code == code and ei.value.status in (422,)
    assert env.netsh.rules == {}


def test_validation_missing_file_and_protected_paths(env):
    with pytest.raises(RuleError) as ei:
        env.ac.create_rule({"path": str(env.tmp / "nope.exe")})
    assert ei.value.status == 404
    win = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "notepad.exe")
    with pytest.raises(RuleError) as ei:
        env.ac.create_rule({"path": win})
    assert ei.value.code == "protected_path"
    with pytest.raises(RuleError) as ei:
        env.ac.create_rule({"path": sys.executable})
    assert ei.value.code == "protected_path"
    with pytest.raises(RuleError):
        env.ac.create_rule("not a dict")


def test_host_names_are_normalised(env):
    r = mk(env, network="allowlist", allow_hosts=["Example.COM."], allow_ports=[443, 443, 80])
    assert r["allow_hosts"] == ["example.com"] and r["allow_ports"] == [80, 443]


# ------------------------------------------------------------------------------------------ create / enforce / undo
def test_block_rule_adds_one_firewall_rule_and_records_hash(env):
    r = mk(env)
    assert r["enforcement"]["status"] == "applied"
    assert fw_names(env.netsh) == [f"name=AegisShield:AppControl r{r['id']} g1 block all"[5:]]
    rule = list(env.netsh.rules.values())[0]
    assert rule["dir"] == "out" and rule["action"] == "block" and rule["program"] == env.exe
    assert len(r["sha256"]) == 64 and env.icacls.calls == []
    assert any(e["message"] == "Restrict rule created" for e in env.db.query("SELECT message FROM events"))


def test_allow_mode_adds_nothing(env):
    r = mk(env, network="allow")
    assert env.netsh.rules == {} and r["enforcement"]["status"] == "applied"


def test_low_integrity_apply_and_undo(env):
    r = mk(env, network="allow", file_access="low_integrity")
    assert r["enforcement"]["integrity"] == "low" and env.icacls.levels() == ["low"]
    assert env.icacls.calls[0][:3] == ["icacls", env.exe, "/setintegritylevel"]
    res = env.ac.undo(r["id"])
    assert res["ok"] and "integrity:low" in res["removed"]
    assert env.icacls.levels() == ["low", "medium"]
    assert env.ac.get_rule(r["id"])["enforcement"]["integrity"] is None


def test_icacls_access_denied_reports_needs_admin_partial(env):
    env.icacls.fail = DENIED
    r = mk(env, file_access="low_integrity")
    enf = r["enforcement"]
    assert enf["needs_admin"] is True and enf["status"] == "partial" and enf["integrity"] is None
    assert len(enf["firewall_rules"]) == 1          # the firewall part still got applied
    assert any("integrity" in e for e in enf["errors"])


def test_firewall_needs_admin_is_reported_and_nothing_added(env):
    env.admin.value = False
    r = mk(env)
    assert r["enforcement"]["needs_admin"] is True and r["enforcement"]["status"] == "failed"
    assert env.netsh.rules == {}


def test_firewall_unavailable(env):
    env.core.firewall = None
    env.ac._firewall = None
    r = mk(env)
    assert r["enforcement"]["status"] == "failed" and "unavailable" in r["enforcement"]["errors"][0]


def test_allowlist_builds_complement_block_plus_allow(env):
    r = mk(env, network="allowlist", allow_hosts=["cdn.test"], allow_ports=[443])
    enf = r["enforcement"]
    assert enf["allow_ips"] == ["10.1.1.1", "10.1.1.2"] and enf["status"] == "applied"
    names = fw_names(env.netsh)
    assert any("block v4" in n for n in names) and any("block v6" in n for n in names)
    assert any("block ports tcp" in n for n in names) and any("allow tcp" in n for n in names)
    allow = [v for n, v in env.netsh.rules.items() if "allow tcp" in n][0]
    assert allow["action"] == "allow" and allow["remoteport"] == "443" and "10.1.1.1" in allow["remoteip"]
    v4 = [v for n, v in env.netsh.rules.items() if "block v4" in n]
    assert v4 and all("10.1.1.1/32" not in x["remoteip"] for x in v4)
    # a block rule must never be a blanket "any remote ip" for allowlist mode (allow would lose to it)
    assert all(v.get("remoteip") for v in env.netsh.rules.values())


def test_allowlist_with_no_resolvable_host_blocks_everything_with_warning(env):
    env.ac.resolver = lambda h: (_ for _ in ()).throw(OSError("no dns"))
    r = mk(env, network="allowlist", allow_hosts=["example.com"])
    enf = r["enforcement"]
    assert enf["status"] == "applied" and enf["warnings"] and len(enf["firewall_rules"]) == 1
    assert "block all" in enf["firewall_rules"][0]


def test_undo_removes_only_our_rules_and_tolerates_missing(env):
    r = mk(env)
    env.netsh.rules.clear()                          # someone deleted it by hand
    assert env.ac.undo(r["id"])["ok"]
    env.ac._save_enf(r["id"], {"firewall_rules": ["Core Networking - DNS", "AegisShield:ok r1"]})
    env.netsh.rules["name=x"] = {}
    removed, errors, _ = env.ac._del_fw(["Core Networking - DNS"])
    assert removed == [] and errors == [] and not any("Core Networking" in c for call in env.netsh.calls for c in call
                                                      if "delete" in call)


def test_reapply_undoes_previous_generation(env):
    r = mk(env)
    env.ac.apply(r["id"])
    assert len(env.netsh.rules) == 1
    assert "g2" in fw_names(env.netsh)[0]


def test_update_rule_switches_mode_and_cleans_old_rules(env):
    r = mk(env, network="allowlist", allow_hosts=["example.com"])
    assert len(env.netsh.rules) >= 3
    r2 = env.ac.update_rule(r["id"], {"network": "block"})
    assert r2["network"] == "block" and len(env.netsh.rules) == 1
    assert "block all" in fw_names(env.netsh)[0]
    with pytest.raises(RuleError):
        env.ac.update_rule(r["id"], {"network": "bogus"})
    with pytest.raises(KeyError):
        env.ac.update_rule(999, {"network": "block"})


def test_update_fails_cleanly_when_old_rules_cannot_be_removed(env):
    r = mk(env)
    env.admin.value = False
    with pytest.raises(RuleError) as ei:
        env.ac.update_rule(r["id"], {"network": "allow"})
    assert ei.value.code == "needs_admin" and ei.value.status == 403
    assert env.ac.get_rule(r["id"])["network"] == "block"


def test_delete_rule_removes_rules_label_and_row(env):
    r = mk(env, file_access="low_integrity")
    res = env.ac.delete_rule(r["id"])
    assert res["ok"] and env.netsh.rules == {} and env.icacls.levels() == ["low", "medium"]
    assert env.ac.list_rules() == []
    with pytest.raises(KeyError):
        env.ac.get_rule(r["id"])


def test_delete_keeps_rule_if_undo_fails(env):
    r = mk(env)
    env.admin.value = False
    with pytest.raises(RuleError) as ei:
        env.ac.delete_rule(r["id"])
    assert ei.value.code == "needs_admin"
    assert len(env.ac.list_rules()) == 1


def test_undo_skips_label_for_deleted_file(env):
    r = mk(env, network="allow", file_access="low_integrity")
    os.remove(env.exe)
    assert env.ac.undo(r["id"])["ok"] and env.icacls.levels() == ["low"]


# ------------------------------------------------------------------------------------------ allowlist re-resolve
def test_refresh_unchanged_does_nothing(env):
    r = mk(env, network="allowlist", allow_hosts=["cdn.test"])
    before = dict(env.netsh.rules)
    diff = env.ac.refresh_allowlists()
    assert diff == [{"rule_id": r["id"], "added": [], "removed": [], "changed": False}]
    assert env.netsh.rules == before


def test_refresh_changed_adds_new_generation_then_removes_old(env):
    r = mk(env, network="allowlist", allow_hosts=["cdn.test"])
    old = set(env.netsh.rules)
    env.dns["cdn.test"] = ["10.1.1.2", "10.9.9.9"]
    d = env.ac.refresh_allowlists()[0]
    assert d["changed"] and d["added"] == ["10.9.9.9"] and d["removed"] == ["10.1.1.1"]
    now = set(env.netsh.rules)
    assert now and not (now & old) and all(" g2 " in n for n in now)
    # add happened before delete (no unprotected gap)
    kinds = [c[3] for c in env.netsh.calls if c[3] in ("add", "delete")]
    first_delete = kinds.index("delete", kinds.index("add", len(old)))
    assert "add" in kinds[len(old):first_delete]
    enf = env.ac.get_rule(r["id"])["enforcement"]
    assert enf["allow_ips"] == ["10.1.1.2", "10.9.9.9"] and enf["gen"] == 2


def test_refresh_keeps_old_rules_if_new_ones_fail(env):
    mk(env, network="allowlist", allow_hosts=["cdn.test"])
    old = set(env.netsh.rules)
    env.dns["cdn.test"] = ["10.5.5.5"]
    env.admin.value = False
    d = env.ac.refresh_allowlists()[0]
    assert d["changed"] is False and d["errors"] and set(env.netsh.rules) == old


# ------------------------------------------------------------------------------------------ monitor
def running(env, pid=900, exe=None, name="app.exe"):
    env.proc.procs.append({"pid": pid, "ppid": 1, "name": name, "exe": exe or env.exe})
    return pid


def test_tick_logs_start_and_flags_network_violation_in_block_mode(env):
    r = mk(env)
    pid = running(env)
    env.proc.conns[pid] = [{"ip": "8.8.8.8", "port": 443, "status": "ESTABLISHED"},
                           {"ip": "127.0.0.1", "port": 5000, "status": "ESTABLISHED"}]
    out = env.ac.tick()
    assert out == [{"rule_id": r["id"], "kind": "network", "target": "8.8.8.8:443"}]
    ev = env.bus.of("appcontrol.blocked")[0]
    assert ev["app"] == "app.exe" and ev["kind"] == "network" and ev["enforced"] is True and ev["suspended"] is False
    kinds = [a["kind"] for a in env.ac.activity(r["id"])]
    assert "start" in kinds and "network" in kinds
    assert env.proc.suspended == []                 # suspend_on_violation is off by default
    assert env.ac.status()["rules"] == 1


def test_violation_not_repeated_until_window_passes(env):
    r = mk(env)
    pid = running(env)
    env.proc.conns[pid] = [{"ip": "8.8.8.8", "port": 443, "status": "E"}]
    assert len(env.ac.tick()) == 1
    assert env.ac.tick() == []
    assert len(env.bus.of("appcontrol.blocked")) == 1
    assert sum(1 for a in env.ac.activity(r["id"]) if a["violation"]) == 2     # still recorded in the log
    env.now[0] += 700
    assert len(env.ac.tick()) == 1


def test_allowlist_connection_allowed_vs_violation(env):
    r = mk(env, network="allowlist", allow_hosts=["cdn.test"], allow_ports=[443])
    pid = running(env)
    env.proc.conns[pid] = [{"ip": "10.1.1.1", "port": 443, "status": "E"}]
    assert env.ac.tick() == []
    assert any(a["kind"] == "network" and not a["violation"] for a in env.ac.activity(r["id"]))
    env.proc.conns[pid] = [{"ip": "10.1.1.1", "port": 22, "status": "E"}, {"ip": "1.2.3.4", "port": 443, "status": "E"}]
    assert {o["target"] for o in env.ac.tick()} == {"10.1.1.1:22", "1.2.3.4:443"}


def test_network_allow_mode_is_never_a_violation(env):
    mk(env, network="allow")
    pid = running(env)
    env.proc.conns[pid] = [{"ip": "8.8.8.8", "port": 443, "status": "E"}]
    assert env.ac.tick() == []


def test_child_process_and_watched_file_violations(env):
    r = mk(env, watched_folders=[str(env.docs)])
    pid = running(env)
    env.proc.kids[pid] = [{"pid": 901, "name": "cmd.exe", "exe": "C:\\Tools\\cmd.exe"}]
    env.proc.files[pid] = [str(env.docs / "taxes.docx"), str(env.tmp / "elsewhere.txt")]
    kinds = sorted(o["kind"] for o in env.ac.tick())
    assert kinds == ["file", "process"]
    blocked = {p["kind"]: p for p in env.bus.of("appcontrol.blocked")}
    assert blocked["file"]["target"].endswith("taxes.docx") and blocked["file"]["rule_id"] == r["id"]


def test_suspend_on_violation_when_enabled(env):
    mk(env)
    env.settings["appcontrol"] = {"suspend_on_violation": True}
    pid = running(env, pid=900)
    env.proc.conns[pid] = [{"ip": "8.8.8.8", "port": 443, "status": "E"}]
    env.ac.tick()
    assert env.proc.suspended == [900] and env.bus.of("appcontrol.blocked")[0]["suspended"] is True


def test_never_suspend_system_or_self(env):
    mk(env, watched_folders=[str(env.docs)])
    env.settings["appcontrol"] = {"suspend_on_violation": True}
    pid = running(env, pid=900)
    win = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "cmd.exe")
    env.proc.kids[pid] = [{"pid": 4321, "name": "cmd.exe", "exe": win},                   # system binary
                          {"pid": os.getpid(), "name": "python.exe", "exe": sys.executable},   # Aegis itself
                          {"pid": 4, "name": "System", "exe": ""},
                          {"pid": 777, "name": "lsass.exe", "exe": "C:\\x\\lsass.exe"}]
    env.ac.tick()
    assert env.proc.suspended == []
    assert len(env.bus.of("appcontrol.blocked")) == 4
    assert ac.is_self_or_system(os.getpid()) and ac.is_self_or_system(None) and ac.is_self_or_system(3)
    assert not ac.is_self_or_system(99999, "app.exe", "D:\\apps\\app.exe")


def test_copy_of_the_same_program_elsewhere_matches_by_hash(env):
    r = mk(env)
    copy = env.tmp / "renamed.exe"
    copy.write_bytes(open(env.exe, "rb").read())
    other = env.tmp / "other.exe"
    other.write_bytes(b"MZ pretend progran")            # same size, different content
    running(env, pid=1001, exe=str(copy))
    running(env, pid=1002, exe=str(other))
    env.ac.tick()
    assert env.ac.get_rule(r["id"])["running_pids"] == [1001]


def test_file_events_are_logged_unattributed_only_while_running(env):
    r = mk(env, watched_folders=[str(env.docs)])
    env.ac.on_file_event(str(env.docs / "a.txt"))
    assert env.ac.activity(r["id"]) == []
    running(env)
    env.ac.tick()
    env.ac.on_file_event(str(env.docs / "a.txt"), "modified")
    env.ac.on_file_event(str(env.tmp / "outside.txt"))
    ev = [a for a in env.ac.activity(r["id"]) if a["kind"] == "file_event"]
    assert len(ev) == 1 and ev[0]["detail"]["attributed"] is False and not ev[0]["violation"]


def test_no_rules_clears_state_and_monitor_survives_process_listing_failure(env):
    env.ac._known_pids[5] = {1}
    assert env.ac.tick() == [] and env.ac._known_pids == {}
    mk(env)
    env.proc.processes = lambda: (_ for _ in ()).throw(RuntimeError("boom"))
    assert env.ac.tick() == []


def test_activity_limit_and_filter(env):
    r = mk(env)
    for i in range(5):
        env.ac.record(r["id"], "network", f"1.1.1.{i}:1")
    assert len(env.ac.activity(r["id"], 3)) == 3 and env.ac.activity(999) == []


# ------------------------------------------------------------------------------------------ response modes
def finding(verdict=Verdict.MALICIOUS, sig=True, path="D:\\dl\\bad.exe", sha="a" * 64):
    return SimpleNamespace(verdict=verdict, layers={"signature": {"hit": sig}} if sig else {"heuristic": {"hit": True}},
                           path=path, sha256=sha, threat_name="Eicar", score=100, reasons=["r"], action="reported")


def test_response_mode_default_and_invalid():
    assert ac.response_mode({}) == "signature"
    assert ac.response_mode({"response": {"auto_quarantine": "never"}}) == "never"
    assert ac.response_mode({"response": {"auto_quarantine": "banana"}}) == "signature"
    assert ac.response_mode(None) == "signature"


def test_auto_quarantine_allowed_matrix():
    core = SimpleNamespace(settings={})
    assert ac.auto_quarantine_allowed(core, finding(), False)
    assert not ac.auto_quarantine_allowed(core, finding(), True)                    # system / Program Files
    assert not ac.auto_quarantine_allowed(core, finding(sig=False), False)          # heuristic hit only
    assert not ac.auto_quarantine_allowed(core, finding(Verdict.SUSPICIOUS), False)
    never = SimpleNamespace(settings={"response": {"auto_quarantine": "never"}})
    assert not ac.auto_quarantine_allowed(never, finding(), False)
    off = SimpleNamespace(settings={"scan.auto_quarantine_signatures": False, "response": {}})
    assert ac.auto_quarantine_allowed(off, finding(), False)                        # nested dict form ignores dotted key
    obj = SimpleNamespace(verdict=Verdict.MALICIOUS, layers={"signature": SimpleNamespace(hit=True)})
    assert ac.auto_quarantine_allowed(core, obj, False)


def test_update_response_settings_validates_and_clamps(env):
    out = env.ac.update_response_settings({"auto_quarantine": "never", "suspend_on_violation": True,
                                           "monitor_interval_s": 0.1, "resolve_interval_s": 10**9})
    assert out["auto_quarantine"] == "never" and out["suspend_on_violation"] is True
    assert out["monitor_interval_s"] == 1 and out["resolve_interval_s"] == 86400
    for bad in ({"auto_quarantine": "sometimes"}, {"suspend_on_violation": "yes"}, {"monitor_interval_s": "fast"}):
        with pytest.raises(RuleError):
            env.ac.update_response_settings(bad)
    assert env.ac.response_settings()["auto_quarantine"] == "never"


def test_publish_detection_events(env):
    f = Finding(path="D:\\x\\bad.exe", sha256="b" * 64, verdict=Verdict.MALICIOUS, score=99, threat_name="T",
                reasons=["why"], action="quarantined")
    p = ac.publish_detection(env.core, 7, f, "q1", "scan")
    assert env.bus.topics() == ["detection.quarantined"] and p["actions"] == ["restore", "restore_and_restrict"]
    f.action = "reported"
    ac.publish_detection(env.core, 8, f, None, "realtime")
    last = env.bus.of("detection.action_needed")[0]
    assert last["mode"] == "signature" and "restrict" in last["actions"] and last["verdict"] == "MALICIOUS"
    f.action = "restricted"
    assert ac.publish_detection(env.core, 9, f, None, "scan") is None
    assert len(env.bus.events) == 2


# ------------------------------------------------------------------------------------------ exemptions and detections
@pytest.fixture
def det(env, tmp_path):
    """A detection whose file is quarantined in a real (tmp) vault."""
    from aegis.quarantine import Quarantine
    env.core.quarantine = Quarantine(env.db, tmp_path / "vault")
    env.core.detection_row = lambda i: (env.db.query("SELECT * FROM detections WHERE id=?", (int(i),)) or [None])[0]
    env.core.detection_view = lambda r: {"id": r["id"], "action": r["action"]}
    bad = tmp_path / "dl" / "tool.exe"
    bad.parent.mkdir()
    bad.write_bytes(b"MZ suspicious tool")
    sha = ac.sha256_file(str(bad))

    def add(action="reported"):
        return env.db.execute("INSERT INTO detections(path,sha256,verdict,score,threat_name,action,ts) "
                              "VALUES(?,?,?,?,?,?,?)", (str(bad), sha, "malicious", 90, "Test", action, 1.0)).lastrowid
    env.bad, env.sha, env.add_det = bad, sha, add
    return env


def test_restrict_from_detection_keeps_file_in_place(det):
    did = det.add_det()
    res = det.ac.restrict_detection(did, {"network": "block"})
    rule = res["rule"]
    assert res["ok"] and res["restored_to"] is None and rule["detection_id"] == did
    assert rule["file_access"] == "low_integrity" and det.icacls.levels() == ["low"]
    assert len(det.netsh.rules) == 1
    assert det.db.query("SELECT action FROM detections WHERE id=?", (did,))[0]["action"] == "restricted"
    assert det.ac.exemption(det.sha, str(det.bad)) == "restricted"
    assert det.ac._pending_exempt == set()
    assert "Restricting reduces risk" in res["note"]


def test_restrict_from_quarantine_restores_then_restricts(det):
    did = det.add_det()
    f = Finding(path=str(det.bad), sha256=det.sha, verdict=Verdict.MALICIOUS, score=90, threat_name="Test")
    qid = det.core.quarantine.add(f)
    det.db.execute("UPDATE detections SET action='quarantined' WHERE id=?", (did,))
    assert not det.bad.exists()
    res = det.ac.restrict_detection(did)
    assert det.bad.exists() and res["restored_to"] == str(det.bad)
    assert det.core.quarantine._row(qid)["state"] != "quarantined"
    assert res["rule"]["network"] == "block" and len(det.netsh.rules) == 1
    assert "quarantine" in det.bus.topics()
    assert det.ac._pending_exempt == set()


def test_restrict_refuses_changed_file_and_missing_file(det):
    did = det.add_det()
    det.bad.write_bytes(b"MZ changed since the scan")
    with pytest.raises(ValueError):
        det.ac.restrict_detection(did)
    assert det.ac.list_rules() == [] and det.ac._pending_exempt == set()
    det.bad.unlink()
    with pytest.raises(FileNotFoundError):
        det.ac.restrict_detection(did)
    with pytest.raises(KeyError):
        det.ac.restrict_detection(4242)


def test_allow_once_is_session_only_and_restores(det):
    did = det.add_det()
    f = Finding(path=str(det.bad), sha256=det.sha, verdict=Verdict.MALICIOUS, score=90, threat_name="Test")
    det.core.quarantine.add(f)
    det.db.execute("UPDATE detections SET action='quarantined' WHERE id=?", (did,))
    res = det.ac.allow_once_detection(did)
    assert res["until"] == "restart" and det.bad.exists()
    assert det.ac.exemption(det.sha) == "allowed_once"
    assert det.db.query("SELECT action FROM detections WHERE id=?", (did,))[0]["action"] == "allowed_once"
    assert ac.exempt_action(det.core, SimpleNamespace(sha256=det.sha, path=str(det.bad))) is None   # no core.appcontrol
    det.core.appcontrol = det.ac
    assert ac.exempt_action(det.core, SimpleNamespace(sha256=det.sha, path=str(det.bad))) == "allowed_once"
    fresh = AppControl(det.core, firewall=det.fw, icacls_runner=det.icacls, proc_api=det.proc)   # "restart"
    assert fresh.exemption(det.sha) is None and fresh.exemption("") is None
    with pytest.raises(KeyError):
        det.ac.allow_once_detection(31337)


def test_start_stop_lifecycle_with_fake_observer(env):
    class Obs:
        def __init__(self):
            self.sched, self.started, self.stopped = [], False, False

        def schedule(self, h, path, recursive=False):
            self.sched.append(path)

        def start(self):
            self.started = True

        def stop(self):
            self.stopped = True

        def join(self, t=None):
            pass
    obs = Obs()
    env.ac._observer_factory = lambda: obs
    env.settings["appcontrol"] = {"monitor_interval_s": 60}
    mk(env, network="allow", watched_folders=[str(env.docs)])
    env.ac.start()
    try:
        env.ac.create_rule({"path": env.exe, "network": "allow", "watched_folders": [str(env.docs)]})
        assert obs.started and obs.sched == [str(env.docs)] and env.ac.status()["running"] is True
    finally:
        env.ac.stop()
    assert obs.stopped and env.ac.status()["running"] is False
