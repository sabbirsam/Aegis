"""Shared fakes for the app-control tests. Nothing here touches the real system: no netsh, icacls, powershell,
auditpol, no real processes. (Not a test module itself; named so the test_appcontrol* group owns it.)"""
from __future__ import annotations

import re
from types import SimpleNamespace

from aegis.protection.firewall import FirewallManager


class FakeNetsh:
    """Stands in for netsh: keeps the rule table in memory, like Windows Firewall would."""

    def __init__(self):
        self.rules: dict[str, dict] = {}
        self.calls: list[list[str]] = []

    @staticmethod
    def _kv(args):
        out = {}
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                out[k] = v
        return out

    def __call__(self, args):
        self.calls.append(list(args))
        kv = self._kv(args)
        if args[3:5] == ["add", "rule"]:
            self.rules[kv["name"]] = kv
            return 0, "Ok.\n", ""
        if args[3:5] == ["delete", "rule"]:
            if kv["name"] in self.rules:
                del self.rules[kv["name"]]
                return 0, "Deleted 1 rule(s).\nOk.\n", ""
            return 1, "No rules match the specified criteria.\n", ""
        return 0, "Ok.\n", ""


class Admin:
    def __init__(self, value=True):
        self.value = value

    def __call__(self):
        return self.value


def make_fw(admin=True):
    netsh = FakeNetsh()
    flag = Admin(admin)
    core = SimpleNamespace(settings={}, db=None, bus=None)
    return FirewallManager(core, runner=netsh, is_admin=flag), netsh, flag


class FakeIcacls:
    """Records icacls calls; ``fail`` can be set to a (rc, stdout, stderr) tuple."""

    def __init__(self):
        self.calls: list[list[str]] = []
        self.fail = None

    def __call__(self, args):
        self.calls.append(list(args))
        if self.fail:
            return self.fail
        return 0, "processed file: x\nSuccessfully processed 1 files; Failed processing 0 files\n", ""

    def levels(self):
        return [c[3] for c in self.calls]


DENIED = (5, "", "Access is denied.\n")


class FakeBus:
    def __init__(self):
        self.events: list[tuple] = []

    def publish(self, topic, payload=None):
        self.events.append((topic, payload))

    def subscribe(self, fn):
        return lambda: None

    def topics(self):
        return [t for t, _ in self.events]

    def of(self, topic):
        return [p for t, p in self.events if t == topic]


class FakeProc:
    """Fake process API (the PsutilApi surface). Suspend/resume/kill only record the pid."""

    def __init__(self):
        self.procs: list[dict] = []
        self.conns: dict[int, list] = {}
        self.kids: dict[int, list] = {}
        self.files: dict[int, list] = {}
        self.suspended: list[int] = []
        self.resumed: list[int] = []
        self.killed: list[int] = []

    def processes(self):
        return list(self.procs)

    def connections(self, pid):
        return list(self.conns.get(pid, []))

    def children(self, pid):
        return list(self.kids.get(pid, []))

    def open_files(self, pid):
        return list(self.files.get(pid, []))

    def suspend(self, pid):
        self.suspended.append(pid)
        return True

    def resume(self, pid):
        self.resumed.append(pid)
        return True

    def kill(self, pid):
        self.killed.append(pid)
        return True


def fw_names(netsh: FakeNetsh) -> list[str]:
    return sorted(netsh.rules)


def rules_matching(netsh: FakeNetsh, pattern: str) -> list[str]:
    return [n for n in netsh.rules if re.search(pattern, n)]
