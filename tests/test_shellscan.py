"""Explorer "Scan with Aegis Shield": requests are queued, merged and turned into one scan; Defender view parsing."""
import json
import time
from types import SimpleNamespace

from aegis import shellscan
from aegis.plugins.defender import clean_resource, parse


class Scanner:
    def __init__(self):
        self.busy, self.started = False, []

    def active_ids(self):
        return [1] if self.busy else []

    def start(self, kind, paths):
        self.started.append((kind, list(paths)))
        return len(self.started)


class Bus:
    def __init__(self):
        self.events = []

    def publish(self, t, d):
        self.events.append((t, d))


def make(tmp_path):
    now = [1000.0]
    core = SimpleNamespace(scanner=Scanner(), bus=Bus(), db=SimpleNamespace(log_event=lambda *a, **k: None))
    shown = []
    ib = shellscan.Inbox(core, show=lambda: shown.append(1), inbox=tmp_path / "inbox", clock=lambda: now[0])
    (tmp_path / "inbox").mkdir()
    return ib, core, now, shown


def test_multi_selection_becomes_one_scan(tmp_path, monkeypatch):
    ib, core, now, shown = make(tmp_path)
    monkeypatch.setattr(shellscan.time, "time", lambda: now[0])
    a, b = tmp_path / "a.txt", tmp_path / "dir"
    a.write_text("x")
    b.mkdir()
    shellscan.submit([str(a)], ib.dir)
    shellscan.submit([f'"{b}"'], ib.dir)
    assert ib.step() is None                 # collected, waiting for more
    now[0] += 1.0
    sid = ib.step()
    assert sid == 1 and len(core.scanner.started) == 1 and sorted(core.scanner.started[0][1]) == sorted([str(a), str(b)])
    assert core.bus.events[-1][0] == "scan.requested" and shown == [1]
    assert list(ib.dir.glob("*.json")) == []


def test_waits_for_running_scan_then_starts(tmp_path, monkeypatch):
    ib, core, now, _ = make(tmp_path)
    monkeypatch.setattr(shellscan.time, "time", lambda: now[0])
    core.scanner.busy = True
    shellscan.submit([str(tmp_path)], ib.dir)
    ib.step()
    now[0] += 2
    assert ib.step() is None and core.bus.events[-1][1]["title"] == "Scan queued"
    core.scanner.busy = False
    assert ib.step() == 1


def test_old_or_bad_requests_are_dropped(tmp_path):
    ib, core, now, _ = make(tmp_path)
    (ib.dir / "x.json").write_text(json.dumps({"paths": [str(tmp_path)], "ts": now[0] - 10_000}))
    (ib.dir / "y.json").write_text("not json")
    (ib.dir / "z.json").write_text(json.dumps({"paths": ["relative\\path", str(tmp_path / "missing")], "ts": now[0]}))
    ib.step()
    now[0] += 5
    assert ib.step() is None and core.scanner.started == []


def test_drive_root_quote_quirk():
    assert shellscan._fix('M:"') == "M:\\"
    assert shellscan._fix("C:") == "C:\\"


def test_defender_resources_and_merge():
    assert clean_resource("file:_C:\\x\\a.lnk->[CMDEmbedded]") == "C:\\x\\a.lnk"
    assert clean_resource("regkey:_HKLM\\Run") == "regkey: HKLM\\Run"
    raw = {"ok": True, "rt": False, "av": True, "threats": {"7": {"n": "Trojan:X", "sev": 5, "act": True}},
           "det": [{"id": "7", "t": "2026-12-23T18:25:00Z", "ok": False, "res": ["file:_C:\\nope\\a.exe"]},
                   {"id": "7", "t": "2026-12-23T18:00:00Z", "ok": True, "res": ["file:_C:\\nope\\a.exe"]}]}
    v = parse(raw, {"c:\\nope\\a.exe"})
    assert v["available"] and not v["realtime"] and len(v["items"]) == 1
    it = v["items"][0]
    assert it["times"] == 2 and it["active"] and it["severity"] == "severe" and it["also_aegis"] and it["file_gone"]


def test_defender_reconcile_updates_aegis_list(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    from aegis.service import AegisCore
    core = AegisCore()
    try:
        for i, p in enumerate(["C:\\x\\a.exe", "C:\\x\\b.exe", "C:\\x\\c.exe"]):
            core.db.execute("INSERT INTO detections(path,sha256,verdict,ts) VALUES(?,?,?,?)", (p, f"h{i}", "malicious", 1.0))
        raw = {"ok": True, "threats": {"1": {"n": "T", "sev": 5, "act": False}},
               "det": [{"id": "1", "t": "x", "ok": True, "st": 4, "res": ["file:_C:\\x\\a.exe"]},
                       {"id": "1", "t": "x", "ok": True, "st": 6, "res": ["file:_C:\\x\\b.exe"]}]}
        assert core.defender.reconcile(parse(raw)) == {"quarantined": 1, "allowed": 1}
        st = {d["path"]: d["status"] for d in core.list_detections()}
        assert st == {"C:\\x\\a.exe": "defender", "C:\\x\\b.exe": "defender_allowed", "C:\\x\\c.exe": "open"}
        assert [e["value"] for e in core.list_exclusions()] == ["C:\\x\\b.exe"]
        assert core.settings.get("defender.synced", []) == []   # came from Defender: not pushed back to it
    finally:
        core.close()
