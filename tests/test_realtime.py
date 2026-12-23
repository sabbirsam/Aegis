import os
import sys
from types import SimpleNamespace

import pytest

from aegis.db import DB
from aegis.models import Finding, LayerResult, Verdict
from aegis.protection import realtime as rt_mod
from aegis.protection.realtime import RealtimeProtection, collapse_roots, norm


class FakeBus:
    def __init__(self):
        self.events = []

    def publish(self, topic, payload):
        self.events.append((topic, payload))


class FakeQuarantine:
    def __init__(self):
        self.added = []

    def add(self, finding):
        self.added.append(finding)
        return f"q{len(self.added)}"


def make_settings(**rt):
    base = {"realtime": {"debounce_s": 0, "max_wait_s": 60, "on_execute": False, **rt},
            "scan": {"auto_quarantine_signatures": True},
            "exclusions": {"paths": [], "extensions": [], "hashes": []}}
    return base


class Analyzer:
    """Fake pipeline: name contains 'bad' -> signature MALICIOUS, 'sus' -> SUSPICIOUS."""

    def __init__(self):
        self.calls = []

    def __call__(self, path, settings, sigdb=None):
        self.calls.append(path)
        name = os.path.basename(path)
        f = Finding(path=path)
        if "bad" in name:
            f.verdict, f.score, f.threat_name = Verdict.MALICIOUS, 100, "Test.Signature"
            f.layers = {"signature": LayerResult("signature", 100, True)}
        elif "sus" in name:
            f.verdict, f.score = Verdict.SUSPICIOUS, 60
            f.layers = {"heuristic": LayerResult("heuristic", 60, True)}
        return f


@pytest.fixture
def core(tmp_path):
    db = DB(tmp_path / "aegis.db")
    c = SimpleNamespace(settings=make_settings(), db=db, bus=FakeBus(), quarantine=FakeQuarantine(),
                        data_dir=str(tmp_path / "data"))
    os.makedirs(c.data_dir, exist_ok=True)
    yield c
    db.close()


def write(p, data=b"MZ" + b"\0" * 100):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def test_debounce_then_quarantine_signature_hit(core, tmp_path):
    an = Analyzer()
    rt = RealtimeProtection(core, analyzer=an)
    f = write(tmp_path / "w" / "bad.exe")
    rt.notify(str(f), "created")
    assert rt.tick() == 0            # first look records size/mtime
    assert rt.tick() == 1            # stable -> queued
    out = rt.drain()
    assert len(out) == 1 and out[0].action == "quarantined"
    assert len(core.quarantine.added) == 1
    # response flow (section B): the legacy "threat" event is followed by detection.quarantined
    topic, payload = core.bus.events[-2]
    assert topic == "threat" and payload["needs_approval"] is False and payload["qid"] == "q1"
    topic, payload = core.bus.events[-1]
    assert topic == "detection.quarantined" and payload["quarantine_id"] == "q1" and payload["detection_id"]
    rows = core.db.query("SELECT * FROM detections WHERE source='realtime'")
    assert rows and rows[0]["action"] == "quarantined"


def test_suspicious_is_reported_not_quarantined(core, tmp_path):
    rt = RealtimeProtection(core, analyzer=Analyzer())
    f = write(tmp_path / "w" / "sus.exe")
    res = rt.scan_path(str(f))
    assert res.action == "reported"
    assert core.quarantine.added == []
    assert core.bus.events[-2][1]["needs_approval"] is True
    topic, payload = core.bus.events[-1]  # response flow: toast with choices
    assert topic == "detection.action_needed" and "restrict" in payload["actions"]


def test_signature_malicious_in_system_dir_not_auto_quarantined(core, tmp_path, monkeypatch):
    rt = RealtimeProtection(core, analyzer=Analyzer())
    rt._sys_roots = [norm(tmp_path / "w")]
    f = write(tmp_path / "w" / "bad.exe")
    assert rt.scan_path(str(f)).action == "reported"
    assert core.quarantine.added == []


def test_dedupe_by_path_mtime_size(core, tmp_path):
    an = Analyzer()
    rt = RealtimeProtection(core, analyzer=an)
    f = write(tmp_path / "w" / "a.exe")
    rt.scan_path(str(f))
    rt.scan_path(str(f))
    assert len(an.calls) == 1
    write(f, b"MZ" + b"\1" * 300)
    rt.scan_path(str(f))
    assert len(an.calls) == 2


def test_partial_download_waits_for_rename(core, tmp_path):
    an = Analyzer()
    rt = RealtimeProtection(core, analyzer=an)
    part = write(tmp_path / "dl" / "setup.exe.crdownload")
    rt.notify(str(part), "created")
    assert rt.status()["pending"] == 0
    final = tmp_path / "dl" / "setup.exe"
    part.rename(final)
    rt.notify(str(final), "moved")
    rt.tick(); rt.tick()
    rt.drain()
    assert an.calls == [norm(final)]


def test_growing_file_is_not_scanned_until_stable(core, tmp_path):
    rt = RealtimeProtection(core, analyzer=Analyzer())
    f = write(tmp_path / "w" / "grow.exe")
    rt.notify(str(f))
    rt.tick()
    with open(f, "ab") as fh:
        fh.write(b"x" * 5000)
    assert rt.tick() == 0
    assert rt.tick() == 1


def test_exclusions_and_own_data_dir(core, tmp_path):
    core.settings["exclusions"] = {"paths": [str(tmp_path / "ex")], "extensions": ["iso"], "hashes": []}
    an = Analyzer()
    rt = RealtimeProtection(core, analyzer=an)
    for p in (tmp_path / "ex" / "a.exe", tmp_path / "w" / "b.iso", tmp_path / "data" / "vault.exe",
              tmp_path / "w" / ".git" / "objects" / "x.exe"):
        write(p)
        rt.notify(str(p))
        assert rt.scan_path(str(p)) is None
    assert rt.status()["pending"] == 0
    assert an.calls == []


def test_only_risky_or_mz_files_scanned(core, tmp_path):
    an = Analyzer()
    rt = RealtimeProtection(core, analyzer=an)
    rt.scan_path(str(write(tmp_path / "w" / "plain.dat", b"hello world")))
    rt.scan_path(str(write(tmp_path / "w" / "hidden.dat", b"MZ" + b"\0" * 64)))
    rt.scan_path(str(write(tmp_path / "w" / "doc.ps1", b"Write-Host hi")))
    assert [os.path.basename(c) for c in an.calls] == ["hidden.dat", "doc.ps1"]


def test_queue_drop_oldest_backpressure(core, tmp_path):
    core.settings["realtime"]["max_queue"] = 3
    rt = RealtimeProtection(core, analyzer=Analyzer())
    for i in range(5):
        rt.enqueue(f"C:\\x\\{i}.exe")
    assert rt.status()["queued"] == 3 and rt.status()["dropped"] == 2
    assert [p for p, _ in rt._queue] == ["C:\\x\\2.exe", "C:\\x\\3.exe", "C:\\x\\4.exe"]
    assert core.db.query("SELECT * FROM events WHERE module='realtime' AND level='warning'")


@pytest.mark.skipif(os.name != "nt", reason="NTFS alternate data streams")
def test_mark_of_the_web_boost_and_hints(core, tmp_path):
    f = write(tmp_path / "w" / "sus_dl.exe")
    try:
        with open(str(f) + ":Zone.Identifier", "w") as fh:
            fh.write("[ZoneTransfer]\nZoneId=3\nHostUrl=https://example.invalid/x.exe\n")
    except OSError:
        pytest.skip("ADS not supported on this filesystem")
    rt = RealtimeProtection(core, analyzer=Analyzer())
    res = rt.scan_path(str(f))
    assert res.score == 70  # 60 + motw_boost because analyzer has no 'location' parameter
    assert any("Mark-of-the-Web" in r for r in res.reasons)

    seen = {}

    def loc_analyzer(path, settings, sigdb=None, location=None):
        seen.update(location or {})
        return Finding(path=path, verdict=Verdict.SUSPICIOUS, score=60)

    f2 = write(tmp_path / "w" / "other.exe", b"MZ" + b"\2" * 10)
    with open(str(f2) + ":Zone.Identifier", "w") as fh:
        fh.write("[ZoneTransfer]\nZoneId=3\n")
    res2 = RealtimeProtection(core, analyzer=loc_analyzer).scan_path(str(f2))
    assert seen["motw"] is True and seen["zone_id"] == 3 and seen["source"] == "realtime"
    assert res2.score == 60  # pipeline handled the boost itself


def test_on_execute_queues_new_process_images(core, tmp_path):
    exe = write(tmp_path / "w" / "new.exe")
    procs = [[(1, "C:\\Windows\\a.exe"), (2, None)],
             [(1, "C:\\Windows\\a.exe"), (2, None), (3, str(exe))]]
    rt = RealtimeProtection(core, analyzer=Analyzer(), process_lister=lambda: procs.pop(0))
    assert rt.poll_processes(initial=True) == 0
    rt.enqueue("C:\\other.exe")
    assert rt.poll_processes() == 1
    assert rt._queue[0] == (norm(exe), "execute")  # on-execute jumps the queue


def test_analyzer_errors_never_crash(core, tmp_path):
    def boom(*a, **k):
        raise RuntimeError("engine exploded")
    rt = RealtimeProtection(core, analyzer=boom)
    assert rt.scan_path(str(write(tmp_path / "w" / "x.exe"))) is None
    assert rt.status()["errors"] == 1
    assert core.db.query("SELECT * FROM events WHERE module='realtime' AND level='error'")


def test_missing_pipeline_is_handled(core, tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "aegis.engine.pipeline", None)  # import fails
    rt = RealtimeProtection(core)
    assert rt.scan_path(str(write(tmp_path / "w" / "y.exe"))) is None


class FakeObserver:
    def __init__(self):
        self.scheduled, self.started, self.stopped = [], False, False

    def schedule(self, handler, path, recursive=False):
        self.scheduled.append((path, recursive))
        self.handler = handler

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True

    def join(self, timeout=None):
        pass


def test_start_stop_with_threads_and_watcher_events(core, tmp_path):
    obs = FakeObserver()
    an = Analyzer()
    core.settings["realtime"]["tick_s"] = 0.02
    root = tmp_path / "watch"
    root.mkdir()
    rt = RealtimeProtection(core, analyzer=an, observer_factory=lambda: obs, roots=[str(root)])
    st = rt.start()
    try:
        assert st["running"] and obs.started and obs.scheduled == [(str(root), True)]
        f = write(root / "bad.exe")
        obs.handler.dispatch(SimpleNamespace(event_type="created", src_path=str(f), is_directory=False))
        import time
        deadline = time.time() + 5
        while time.time() < deadline and not core.quarantine.added:
            time.sleep(0.02)
        assert core.quarantine.added
    finally:
        st = rt.stop()
    assert not st["running"] and obs.stopped


def test_collapse_roots_removes_nested(tmp_path):
    (tmp_path / "a" / "b").mkdir(parents=True)
    roots = collapse_roots([str(tmp_path / "a"), str(tmp_path / "a" / "b"), str(tmp_path / "nope")])
    assert roots == [norm(tmp_path / "a")]


def test_cfg_reads_dict_and_settings_object(tmp_path):
    from aegis.config import Settings
    s = Settings(tmp_path / "s.json")
    assert rt_mod.cfg(s, "scan.max_file_mb") == 100
    assert rt_mod.cfg({"a": {"b": 1}}, "a.b") == 1
    assert rt_mod.cfg({"a": {}}, "a.c", 5) == 5
