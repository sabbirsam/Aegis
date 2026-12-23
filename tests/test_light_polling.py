"""Background polls stay cheap however many programs run: containment asks for connections once per poll,
derives children from parent ids, shares a time budget for open-file listing (new programs first, the rest
take turns), and the drive list is only re-read when drives change."""
import itertools
from types import SimpleNamespace

from aegis.db import DB
from aegis.protection.containment import Containment
from aegis.protection.devices import CachedDriveLister


class Bus:
    def publish(self, *a):
        pass


class Proc:
    def __init__(self, procs, cost=0.0, clock=None):
        self.procs, self.cost, self.clock = procs, cost, clock
        self.files_calls, self.conn_all, self.conn_one, self.child_calls = [], 0, 0, 0

    def processes(self):
        return [dict(p) for p in self.procs]

    def all_connections(self):
        self.conn_all += 1
        return {11: [{"ip": "8.8.8.8", "port": 443, "status": "ESTABLISHED"}]}

    def connections(self, pid):
        self.conn_one += 1
        return []

    def children(self, pid):
        self.child_calls += 1
        return []

    def open_files(self, pid):
        self.files_calls.append(pid)
        if self.cost:
            self.clock[0] += self.cost
        return []


def make(tmp_path, procs, budget_ms=150, cost=0.0):
    db = DB(tmp_path / "aegis.db")
    exe = tmp_path / "tool.exe"
    exe.write_bytes(b"MZ tool")
    for p in procs:
        p.setdefault("exe", str(exe))
    settings = {"watch": {"files_budget_ms": budget_ms}}
    core = SimpleNamespace(settings=settings, db=db, bus=Bus(), ai=None)
    t = [0.0]
    proc = Proc(procs, cost, t)
    c = Containment(core, proc_api=proc, signer=lambda p: {"status": "unsigned", "signer": ""},
                    uninstall_reader=lambda: [], assets=[], dirs={}, sync_ai=True, sleep=lambda s: None)
    return c, proc, db, t


def test_connections_and_children_come_from_one_snapshot(tmp_path):
    procs = [{"pid": 10, "ppid": 1, "name": "a.exe"}, {"pid": 11, "ppid": 10, "name": "b.exe"},
             {"pid": 12, "ppid": 11, "name": "c.exe"}]
    c, proc, db, _ = make(tmp_path, procs)
    try:
        c.tick()
        assert proc.conn_all == 1 and proc.conn_one == 0 and proc.child_calls == 0
        c._tick_kids = {10: [procs[1]], 11: [procs[2]]}
        assert sorted(k["pid"] for k in c._children(10)) == [11, 12]
    finally:
        db.close()


def test_open_files_budget_takes_turns(tmp_path, monkeypatch):
    import aegis.protection.containment as cm
    procs = [{"pid": 100 + i, "ppid": 1, "name": f"p{i}.exe"} for i in range(10)]
    c, proc, db, t = make(tmp_path, procs, budget_ms=30, cost=0.01)  # each listing "takes" 10 ms
    monkeypatch.setattr(cm.time, "perf_counter", lambda: t[0])
    try:
        for _ in range(4):
            c.tick()
        per_tick = len(proc.files_calls) / 4
        assert per_tick <= 4                          # budget respected (may overrun by one listing)
        assert set(proc.files_calls) == {p["pid"] for p in procs}   # but everyone got a turn
    finally:
        db.close()


def test_drive_details_reread_only_on_change():
    calls = itertools.count()
    mask = [0b100]
    now = [0.0]

    def lister():
        next(calls)
        return [{"root": "C:\\"}]

    cl = CachedDriveLister(lister, refresh_s=15, mask_fn=lambda: mask[0], clock=lambda: now[0])
    for _ in range(5):
        cl()
    assert next(calls) == 1          # one real read for five polls
    mask[0] = 0b10100                # a USB stick appeared
    cl()
    now[0] = 100
    cl()                             # periodic refresh
    assert next(calls) == 4
