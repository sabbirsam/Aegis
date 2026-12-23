import hashlib
import os
import time
from types import SimpleNamespace

import pytest

from aegis.config import Settings
from aegis.db import DB
from aegis.engine import scanner as sc
from aegis.models import Finding, LayerResult, Verdict
from aegis.notify import EventBus
from aegis.quarantine import Quarantine


def fake_analyze(path, settings, sigdb=None):
    data = open(path, "rb").read()
    f = Finding(path=path, size=len(data))
    f.sha256 = hashlib.sha256(data).hexdigest()
    if b"FAKE-THREAT-SIG" in data:
        f.verdict, f.score, f.threat_name = Verdict.MALICIOUS, 100, "Test.Sig"
        f.layers["signature"] = LayerResult("signature", 100, True, "sig", ["matched"])
    elif b"FAKE-THREAT" in data:
        f.verdict, f.score, f.threat_name = Verdict.SUSPICIOUS, 60, "Test.Susp"
        f.layers["heuristic"] = LayerResult("heuristic", 60, True, "h", ["odd"])
    return f


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    monkeypatch.setattr(sc, "analyze_file", fake_analyze)
    db = DB(tmp_path / "t.db")
    return SimpleNamespace(settings=Settings(tmp_path / "s.json"), db=db, bus=EventBus(),
                           quarantine=Quarantine(db, tmp_path / "vault"), sigdb=None)


def mk(tmp_path, files):
    root = tmp_path / "tree"
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return str(root)


def run(s, kind, paths=None, timeout=20):
    sid = s.start(kind, paths)
    assert s.wait(sid, timeout)
    return sid, s.get_status(sid)


def slow_analyze(delay):
    def slow(path, settings, sigdb=None):
        time.sleep(delay)
        return fake_analyze(path, settings, sigdb)
    return slow


def test_custom_scan_quarantines_signature_only(ctx, tmp_path):
    root = mk(tmp_path, {"a.txt": b"hello", "b/sig.bin": b"xx FAKE-THREAT-SIG xx", "c/susp.bin": b"FAKE-THREAT"})
    s = sc.Scanner(ctx)
    sid, st = run(s, "custom", [root])
    assert st["status"] == "completed" and st["files_scanned"] == 3 and st["threats"] == 2
    assert not os.path.exists(os.path.join(root, "b", "sig.bin"))
    assert os.path.exists(os.path.join(root, "c", "susp.bin"))
    acts = {r["threat_name"]: r["action"] for r in ctx.db.query("SELECT * FROM detections WHERE scan_id=?", (sid,))}
    assert acts == {"Test.Sig": "quarantined", "Test.Susp": "reported"}
    assert len(ctx.quarantine.list()) == 1
    assert s.history(5)[0]["id"] == sid


def test_auto_quarantine_disabled(ctx, tmp_path):
    ctx.settings.update({"scan": {"auto_quarantine_signatures": False}})
    root = mk(tmp_path, {"sig.bin": b"FAKE-THREAT-SIG"})
    _, st = run(sc.Scanner(ctx), "custom", [root])
    assert st["threats"] == 1 and os.path.exists(os.path.join(root, "sig.bin"))


def test_protected_path_never_auto_acted(ctx, tmp_path, monkeypatch):
    root = mk(tmp_path, {"sig.bin": b"FAKE-THREAT-SIG"})
    monkeypatch.setenv("SystemRoot", root)
    _, st = run(sc.Scanner(ctx), "custom", [root])
    assert st["threats"] == 1 and st["quarantined"] == 0
    assert os.path.exists(os.path.join(root, "sig.bin"))


def test_exclusions(ctx, tmp_path):
    root = mk(tmp_path, {"skip/x.bin": b"FAKE-THREAT", "y.skipme": b"FAKE-THREAT", "z.bin": b"FAKE-THREAT"})
    ctx.settings.update({"exclusions": {"paths": [os.path.join(root, "skip")], "extensions": ["skipme"]}})
    _, st = run(sc.Scanner(ctx), "custom", [root])
    assert st["files_scanned"] == 1 and st["threats"] == 1


def test_hash_exclusion(ctx, tmp_path):
    root = mk(tmp_path, {"z.bin": b"FAKE-THREAT"})
    ctx.settings.update({"exclusions": {"hashes": [hashlib.sha256(b"FAKE-THREAT").hexdigest()]}})
    _, st = run(sc.Scanner(ctx), "custom", [root])
    assert st["threats"] == 0


def test_symlink_loop_and_errors_do_not_fail(ctx, tmp_path, monkeypatch):
    root = mk(tmp_path, {"d/a.bin": b"ok", "bad.bin": b"boom"})
    try:
        os.symlink(root, os.path.join(root, "d", "loop"), target_is_directory=True)
    except (OSError, NotImplementedError):
        pass

    def flaky(path, settings, sigdb=None):
        if path.endswith("bad.bin"):
            raise PermissionError("denied")
        return fake_analyze(path, settings, sigdb)
    monkeypatch.setattr(sc, "analyze_file", flaky)
    _, st = run(sc.Scanner(ctx), "custom", [root])
    assert st["status"] == "completed" and st["files_scanned"] == 1 and st["errors"] == 1


def test_cancel(ctx, tmp_path, monkeypatch):
    root = mk(tmp_path, {f"f{i}.bin": b"x" for i in range(200)})
    monkeypatch.setattr(sc, "analyze_file", slow_analyze(0.05))
    s = sc.Scanner(ctx)
    sid = s.start("custom", [root])
    time.sleep(0.3)
    assert s.cancel(sid) and s.wait(sid, 10)
    st = s.get_status(sid)
    assert st["status"] == "cancelled" and st["files_scanned"] < 200


def test_pause_resume_and_progress_events(ctx, tmp_path, monkeypatch):
    root = mk(tmp_path, {f"f{i}.bin": b"x" for i in range(160)})
    monkeypatch.setattr(sc, "analyze_file", slow_analyze(0.05))
    s = sc.Scanner(ctx)
    sid = s.start("custom", [root])
    time.sleep(0.2)
    assert s.pause(sid)
    time.sleep(0.3)
    a = s.get_status(sid)["files_scanned"]
    time.sleep(0.3)
    assert s.get_status(sid)["status"] == "paused"
    assert s.get_status(sid)["files_scanned"] - a <= 8  # only in-flight work drains
    assert s.resume(sid) and s.wait(sid, 20)
    st = s.get_status(sid)
    assert st["status"] == "completed" and st["files_scanned"] == 160 and st["percent"] == 100.0
    types = {e["type"] for e in ctx.bus.history()}
    assert {"scan.started", "scan.progress", "scan.finished"} <= types


def test_quick_scan_uses_plan(ctx, tmp_path, monkeypatch):
    root = mk(tmp_path, {"t.bin": b"FAKE-THREAT"})
    monkeypatch.setattr(sc, "quick_roots", lambda: [(root, {"max_depth": 2})])
    _, st = run(sc.Scanner(ctx), "quick")
    assert st["kind"] == "quick" and st["threats"] == 1


def test_validation_and_unknown_status(ctx):
    s = sc.Scanner(ctx)
    with pytest.raises(ValueError):
        s.start("bogus")
    with pytest.raises(ValueError):
        s.start("custom")
    assert s.get_status(9999) is None


def test_discovery_helpers_do_not_crash():
    assert isinstance(sc.run_key_targets(), list)
    assert isinstance(sc.running_process_exes(), list)
    assert isinstance(sc.fixed_drives(), list)
    assert sc.is_protected(os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "x.dll"))


def test_gentle_scan_waits_for_files_being_written(ctx, tmp_path, monkeypatch):
    """Removable drives: one reader, and a file still changing is checked only once it settles."""
    monkeypatch.setattr(sc, "STABLE_S", 0.6)
    root = mk(tmp_path, {"old.txt": b"a", "new.txt": b"b"})
    past = time.time() - 60
    os.utime(os.path.join(root, "old.txt"), (past, past))
    seen = []
    monkeypatch.setattr(sc, "analyze_file", lambda p, s, sigdb=None: (seen.append((os.path.basename(p), time.time())),
                                                                      fake_analyze(p, s, sigdb))[1])
    s = sc.Scanner(ctx)
    t0 = time.time()
    sid = s.start("custom", [root], gentle=True)
    assert s.wait(sid, 20)
    names = [n for n, _ in seen]
    assert sorted(names) == ["new.txt", "old.txt"]          # nothing is skipped for good
    assert names[0] == "old.txt"                             # the settled file first
    new_at = dict(seen)["new.txt"]
    assert new_at - os.path.getmtime(os.path.join(root, "new.txt")) >= 0.6  # checked only after it settled
    assert s.get_status(sid)["files_scanned"] == 2 and time.time() - t0 < 10
