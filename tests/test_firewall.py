from types import SimpleNamespace

import pytest

from aegis.protection.firewall import (PREFIX, FirewallManager, NetworkMonitor, _quote,
                                       parse_profiles, parse_rules)

RULES_TEXT = """
Rule Name:                            Core Networking - DNS (UDP-Out)
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            Out
Profiles:                             Domain,Private,Public
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             UDP
RemotePort:                           53
Program:                              C:\\Windows\\system32\\svchost.exe
Action:                               Allow

Rule Name:                            AegisShield:Block evil.exe out
----------------------------------------------------------------------
Enabled:                              No
Direction:                            Out
Profiles:                             Domain,Private,Public
Program:                              C:\\Temp\\evil.exe
Action:                               Block
Ok.
"""

PROFILES_TEXT = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
Ok.
"""


class FakeRunner:
    def __init__(self, responses=None):
        self.calls = []
        self.responses = responses or {}

    def __call__(self, args):
        self.calls.append(args)
        for key, resp in self.responses.items():
            if key in " ".join(args):
                return resp
        return 0, "Ok.\n", ""


def fw(admin=True, responses=None, settings=None):
    runner = FakeRunner(responses)
    core = SimpleNamespace(settings=settings or {}, db=None, bus=None)
    return FirewallManager(core, runner=runner, is_admin=lambda: admin), runner


def test_parse_rules_and_profiles():
    rules = parse_rules(RULES_TEXT)
    assert [r["name"] for r in rules] == ["Core Networking - DNS (UDP-Out)", "AegisShield:Block evil.exe out"]
    assert rules[0]["program"] == "C:\\Windows\\system32\\svchost.exe" and rules[0]["enabled"] is True
    assert rules[1]["ours"] and not rules[0]["ours"] and rules[1]["enabled"] is False
    assert parse_profiles(PROFILES_TEXT) == {"domain": True, "private": True, "public": False}


def test_list_rules_ours_only_and_profiles():
    m, runner = fw(responses={"show rule": (0, RULES_TEXT, ""), "allprofiles": (0, PROFILES_TEXT, "")})
    assert len(m.list_rules()["rules"]) == 2
    assert [r["name"] for r in m.list_rules(ours_only=True)["rules"]] == ["AegisShield:Block evil.exe out"]
    assert m.profiles()["profiles"]["public"] is False
    assert runner.calls[0][:3] == ["netsh", "advfirewall", "firewall"]


def test_add_block_program_rule_uses_prefix():
    m, runner = fw()
    res = m.add_rule("Block bad", "block", "out", program=r"C:\Users\u\Downloads\bad.exe")
    assert res == {"ok": True, "name": "AegisShield:Block bad"}
    args = runner.calls[-1]
    assert "name=AegisShield:Block bad" in args and "action=block" in args and "dir=out" in args
    assert r"program=C:\Users\u\Downloads\bad.exe" in args


def test_add_port_ip_rule_and_validation():
    m, runner = fw()
    res = m.add_rule("RDP", "block", "in", protocol="TCP", local_port=3389, remote_ip="203.0.113.0/24,198.51.100.7")
    assert res["ok"]
    assert "localport=3389" in runner.calls[-1] and "remoteip=203.0.113.0/24,198.51.100.7/32" in runner.calls[-1]
    n = len(runner.calls)
    assert m.add_rule("x", local_port=80)["error"] == "port_requires_tcp_or_udp"
    assert m.add_rule("x", protocol="tcp", local_port="70000")["error"] == "invalid_port"
    assert m.add_rule("x", remote_ip="not-an-ip")["error"] == "invalid_ip"
    assert m.add_rule('bad"name', program="C:\\a.exe")["error"] == "invalid_name"
    assert m.add_rule("x", program='C:\\a".exe')["error"] == "invalid_program"
    assert m.add_rule("x", program="relative.exe")["error"] == "invalid_program"
    assert m.add_rule("x")["error"] == "missing_target"
    assert m.add_rule("x", action="drop", program="C:\\a.exe")["error"] == "invalid_action"
    assert len(runner.calls) == n   # nothing invalid reaches netsh


def test_needs_admin_without_running_netsh():
    m, runner = fw(admin=False)
    assert m.add_rule("x", program="C:\\a.exe")["error"] == "needs_admin"
    assert m.delete_rule("x")["error"] == "needs_admin"
    assert runner.calls == []


def test_elevation_error_from_netsh_maps_to_needs_admin():
    m, _ = fw(responses={"add rule": (1, "The requested operation requires elevation (Run as administrator).", "")})
    assert m.add_rule("x", program="C:\\a.exe")["error"] == "needs_admin"


def test_delete_only_touches_our_rules():
    m, runner = fw(responses={"show rule": (0, RULES_TEXT, "")})
    assert m.delete_rule("Old")["ok"]
    assert runner.calls[-1][-1] == f"name={PREFIX}Old"
    res = m.delete_all_ours()
    assert res["ok"] and list(res["results"]) == ["AegisShield:Block evil.exe out"]
    deletes = [c for c in runner.calls if "delete" in c]
    assert all(c[-1].startswith("name=" + PREFIX) for c in deletes)
    assert not any("Core Networking" in " ".join(c) for c in deletes)


def test_profile_changes_are_read_only_by_default():
    m, runner = fw()
    assert m.set_profile_state("public", True)["error"] == "read_only"
    assert runner.calls == []
    assert m.set_profile_state("public", True, confirm=True)["ok"]
    assert runner.calls[-1][-4:] == ["set", "publicprofile", "state", "on"]
    m2, _ = fw(settings={"firewall": {"allow_profile_changes": True}})
    assert m2.set_profile_state("all", False)["ok"]


def test_quote_and_runner_failures():
    assert _quote("name=AegisShield:a b") == 'name="AegisShield:a b"'
    assert _quote("dir=in") == "dir=in"

    def broken(args):
        raise FileNotFoundError
    m = FirewallManager(runner=broken, is_admin=lambda: True)
    assert m.list_rules()["ok"] is False
    assert m.add_rule("x", program="C:\\a.exe")["error"] == "netsh_failed"


# ----------------------------------------------------------------------------- NetworkMonitor
def conns_fixture():
    rows = [
        {"pid": 50, "type": "tcp", "laddr": ("0.0.0.0", 8080), "raddr": None, "status": "LISTEN"},
        {"pid": 60, "type": "tcp", "laddr": ("127.0.0.1", 5000), "raddr": None, "status": "LISTEN"},
        {"pid": 60, "type": "tcp", "laddr": ("10.0.0.2", 50000), "raddr": ("93.184.216.34", 4444), "status": "ESTABLISHED"},
        {"pid": 60, "type": "tcp", "laddr": ("10.0.0.2", 50001), "raddr": ("240.0.0.1", 443), "status": "ESTABLISHED"},
        {"pid": 60, "type": "tcp", "laddr": ("10.0.0.2", 50002), "raddr": ("192.168.1.1", 443), "status": "ESTABLISHED"},
    ]
    return rows


INFO = {50: {"name": "srv.exe", "exe": r"C:\Users\u\AppData\Local\Temp\srv.exe"},
        60: {"name": "app.exe", "exe": r"C:\Program Files\App\app.exe"}}


def test_network_snapshot_flags():
    rows = conns_fixture()
    clock = SimpleNamespace(t=100.0)
    io = [{"eth0": (1000, 2000)}, {"eth0": (3000, 6000)}]
    resolver_calls = []
    nm = NetworkMonitor(conn_lister=lambda: rows, proc_info=lambda pid: INFO.get(pid, {}),
                        io_counters=lambda: io.pop(0), resolver=resolver_calls.append, clock=lambda: clock.t)
    snap = nm.snapshot()
    kinds = {(f["kind"], f["pid"]) for f in snap["flags"]}
    assert ("exposed_listener", 50) in kinds
    assert ("unusual_port", 60) in kinds
    assert ("non_routable_remote", 60) in kinds
    assert not any(f.get("ip") == "192.168.1.1" for f in snap["flags"])   # private LAN is normal
    assert len(snap["listening"]) == 2
    app = next(p for p in snap["processes"] if p["pid"] == 60)
    assert app["remote_ips"] == ["192.168.1.1", "240.0.0.1", "93.184.216.34"]
    assert snap["interfaces"]["eth0"]["rate_sent_bps"] is None
    clock.t = 102.0
    snap2 = nm.snapshot()
    assert snap2["interfaces"]["eth0"]["rate_sent_bps"] == 1000.0
    assert snap2["interfaces"]["eth0"]["rate_recv_bps"] == 2000.0
    assert resolver_calls == []     # reverse DNS off by default


def test_connection_burst_and_alert_dedupe():
    bus = SimpleNamespace(events=[])
    bus.publish = lambda t, p: bus.events.append((t, p))
    core = SimpleNamespace(settings={"network": {"burst_threshold": 1000, "burst_new": 20}}, db=None, bus=bus)
    rows = [{"pid": 70, "type": "tcp", "laddr": ("10.0.0.2", 1000), "raddr": ("8.8.8.8", 443), "status": "ESTABLISHED"}]
    nm = NetworkMonitor(core, conn_lister=lambda: list(rows), proc_info=lambda pid: {"name": "w.exe", "exe": ""},
                        io_counters=dict)
    nm.snapshot()
    rows.extend({"pid": 70, "type": "tcp", "laddr": ("10.0.0.2", 2000 + i), "raddr": (f"8.8.4.{i}", 443),
                 "status": "ESTABLISHED"} for i in range(25))
    snap = nm.snapshot()
    assert any(f["kind"] == "connection_burst" for f in snap["flags"])
    assert len(nm.publish_new_flags(snap)) == 1
    assert nm.publish_new_flags(snap) == []
    assert bus.events[0][0] == "alert" and bus.events[0][1]["module"] == "network"


def test_reverse_dns_optional_and_unsigned_listener():
    core = SimpleNamespace(settings={"network": {"reverse_dns": True}}, db=None, bus=None)
    rows = [{"pid": 80, "type": "tcp", "laddr": ("::", 9000), "raddr": None, "status": "LISTEN"},
            {"pid": 80, "type": "tcp", "laddr": ("10.0.0.2", 1), "raddr": ("1.1.1.1", 443), "status": "ESTABLISHED"}]
    nm = NetworkMonitor(core, conn_lister=lambda: rows, proc_info=lambda pid: {"name": "s.exe", "exe": r"C:\Tools\s.exe"},
                        io_counters=dict, resolver=lambda ip: "one.one.one.one", is_signed=lambda exe: False)
    snap = nm.snapshot()
    assert snap["dns"] == {"1.1.1.1": "one.one.one.one"}
    assert any(f["kind"] == "exposed_listener" and "unsigned" in f["message"] for f in snap["flags"])


def test_network_errors_contained_and_start_stop():
    def boom():
        raise PermissionError("denied")
    core = SimpleNamespace(settings={"network": {"interval_s": 0.01}}, db=None, bus=None)
    nm = NetworkMonitor(core, conn_lister=boom, io_counters=boom)
    snap = nm.snapshot()
    assert snap["connection_count"] == 0 and snap["interfaces"] == {}
    assert nm.start()["running"]
    assert nm.stop()["running"] is False
