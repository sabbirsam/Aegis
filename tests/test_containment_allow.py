"""Behaviour incidents: the "Allow" choices (watch / watch + re-block / with limits / trust fully), trusted
programs not alerted on for mere novelty, the learning window, and the on-demand AI explanation. Fakes only."""
from types import SimpleNamespace

import pytest

from aegis.db import DB
from aegis.protection.behavior_profile import BehaviorProfiles
from aegis.protection.containment import Containment


class FakeBus:
    def __init__(self):
        self.events = []

    def publish(self, topic, payload):
        self.events.append((topic, payload))


class FakeProc:
    def __init__(self):
        self.suspended, self.resumed = [], []

    def suspend(self, pid):
        self.suspended.append(pid)
        return True

    def resume(self, pid):
        self.resumed.append(pid)
        return True

    def kill(self, pid):
        return True

    def children(self, pid):
        return []

    def open_files(self, pid):
        return []

    def connections(self, pid):
        return []


class FakeAI:
    def explain_behavior(self, evidence):
        return {"purpose": "Code editor", "risk": "low", "summary": f"{evidence['app']} looks normal",
                "recommended_action": "allow"}


@pytest.fixture
def env(tmp_path):
    db = DB(tmp_path / "aegis.db")
    exe = tmp_path / "tool.exe"
    exe.write_bytes(b"MZ fake tool")
    settings = {"containment": {"auto": "ask"}}
    core = SimpleNamespace(settings=settings, db=db, bus=FakeBus(), ai=FakeAI())
    proc = FakeProc()
    signed = {}

    def make():
        return Containment(core, proc_api=proc, signer=lambda p: signed.get(p, {"status": "unsigned", "signer": ""}),
                           uninstall_reader=lambda: [], assets=[], dirs={}, sync_ai=True, sleep=lambda s: None)

    yield SimpleNamespace(c=make(), make=make, db=db, exe=str(exe), settings=settings, proc=proc, signed=signed)
    db.close()


def high(c, exe, pid=4242, target="x"):
    return c.add_evidence(pid, "tool.exe", exe, "read", target, "touched a credential store", "high", 80, "area")


def test_incident_in_ask_mode_is_not_contained(env):
    inc = high(env.c, env.exe)
    assert inc and inc["state"] == "open" and not inc["contained"]
    assert env.proc.suspended == []


def test_allow_watch_keeps_watching_without_containing(env):
    inc = high(env.c, env.exe)
    res = env.c.act(inc["id"], "allow", {"mode": "watch"})
    assert res["mode"] == "watch" and res["incident"]["state"] == "allowed"
    assert env.c.program_choices() == {"trusted": [], "strict": []}
    again = high(env.c, env.exe, pid=4243, target="y")       # new suspicious action: new alert, still not contained
    assert again and again["id"] != inc["id"] and not again["contained"]


def test_allow_watch_with_reblock_contains_next_time_even_in_ask_mode(env):
    inc = high(env.c, env.exe)
    env.c.act(inc["id"], "allow", {"mode": "watch", "reblock": True})
    assert [x["path"] for x in env.c.program_choices()["strict"]] == [env.exe]
    again = high(env.c, env.exe, pid=4243, target="y")
    assert again["contained"] and 4243 in env.proc.suspended


def test_allow_full_is_remembered_across_restarts(env):
    inc = high(env.c, env.exe)
    env.c.act(inc["id"], "allow", {"mode": "full"})
    assert [x["path"] for x in env.settings["containment"]["trusted"]] == [env.exe]
    fresh = env.make()                                         # app restarted
    assert high(fresh, env.exe, pid=5000, target="z") is None
    res = fresh.forget_choice("trusted", env.exe)
    assert res["removed"] and res["trusted"] == []
    assert high(fresh, env.exe, pid=5001, target="w") is not None


def test_allow_rejects_unknown_mode(env):
    inc = high(env.c, env.exe)
    with pytest.raises(ValueError):
        env.c.act(inc["id"], "allow", {"mode": "sometimes"})


def test_trusted_install_ignores_novelty_but_not_warning_signs(env, monkeypatch):
    c = env.c
    monkeypatch.setattr(c, "never_contain", lambda pid, name, exe: "verified signature, installed in Program Files")
    for i in range(10):                                         # 10 new destinations: no incident
        assert c.add_evidence(4242, "tool.exe", env.exe, "connect", f"1.2.3.{i}:443", "new destination",
                              "medium", 20, "net") is None
    inc = high(c, env.exe)                                      # a real warning sign still opens one
    assert inc is not None and not inc["contained"]


def test_explain_saves_ai_opinion_on_incident(env):
    inc = high(env.c, env.exe)
    res = env.c.act(inc["id"], "explain")
    assert res["ai"]["summary"] == "tool.exe looks normal"
    assert res["ai"]["source"] == "rules"                       # no provider: the local fallback, not an AI opinion
    env.c.core.ai = SimpleNamespace(explain_behavior=lambda ev: {"summary": "ok", "risk": "low", "provider": "fake"})
    assert env.c.act(inc["id"], "explain")["ai"]["source"] == "ai"
    assert env.c.view(env.c._get(inc["id"]))["id"] == inc["id"]


def test_learning_needs_both_days_and_runs(env):
    now = [1000.0]
    prof = BehaviorProfiles(env.db, {"behavior": {}}, lambda: now[0])
    for _ in range(30):                                         # many quick runs (browser helpers): still learning
        prof.note_run(env.exe, "sha")
    assert prof.observe(env.exe, "sha", "net", "9.9.9.9:443") is None
    now[0] += 4 * 86400                                          # days passed and enough runs: learning over
    an = prof.observe(env.exe, "sha", "net", "8.8.8.8:443")
    assert an and an["kind"] == "net"
