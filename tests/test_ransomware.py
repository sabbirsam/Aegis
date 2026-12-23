import os
import time
from types import SimpleNamespace

import pytest

from aegis.db import DB
from aegis.protection.ransomware import (RansomwareShield, is_ransom_note, shannon_entropy)
from aegis.protection.realtime import norm


class FakeBus:
    def __init__(self):
        self.events = []

    def publish(self, topic, payload):
        self.events.append((topic, payload))


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def env(tmp_path):
    db = DB(tmp_path / "aegis.db")
    settings = {"ransomware": {}, "protected_folders": []}
    core = SimpleNamespace(settings=settings, db=db, bus=FakeBus())
    docs = tmp_path / "Documents"
    docs.mkdir()
    yield SimpleNamespace(core=core, tmp=tmp_path, docs=docs, settings=settings)
    db.close()


def shield(env, procs=None, open_files=None, suspended=None, clock=None, **kw):
    procs = procs if procs is not None else []
    open_files = open_files or {}
    suspended = suspended if suspended is not None else []
    return RansomwareShield(env.core, process_lister=lambda: procs,
                            open_files_fn=lambda pid: open_files.get(pid, []),
                            suspender=suspended.append, resumer=lambda pid: None,
                            canary_dirs=[str(env.docs)], state_dir=str(env.tmp / "state"),
                            clock=clock or Clock(), **kw)


def test_entropy_and_note_helpers():
    assert shannon_entropy(b"") == 0
    assert shannon_entropy(b"aaaa") == 0
    assert shannon_entropy(os.urandom(4096)) > 7.8
    assert is_ransom_note("HOW_TO_RECOVER_FILES.txt")
    assert is_ransom_note(r"C:\x\README-DECRYPT.html")
    assert is_ransom_note("!!!READ_ME!!!.txt")
    assert not is_ransom_note("README.md")
    assert not is_ransom_note("report.txt")


def test_canary_deploy_modify_delete_alerts(env):
    clock = Clock()
    rs = shield(env, clock=clock)
    paths = rs.deploy_canaries()
    assert len(paths) == 1 and os.path.exists(paths[0])
    assert os.path.basename(paths[0]).startswith("~")
    if os.name == "nt":
        import ctypes
        assert ctypes.windll.kernel32.GetFileAttributesW(paths[0]) & 0x02
    clock.t += 10
    # metadata-only touch (same content) is ignored
    assert rs.on_file_event("modified", paths[0]) is None
    with open(paths[0], "r+b") as fh:
        fh.write(b"ENCRYPTED")
    alert = rs.on_file_event("modified", paths[0])
    assert alert and alert["kind"] == "canary" and alert["severity"] == "critical"
    assert env.core.bus.events[-1][0] == "alert"
    # tripping again does not re-alert
    assert rs.status()["canaries_tripped"] == 1
    n = len(rs.alerts)
    rs.on_file_event("deleted", paths[0])
    assert len(rs.alerts) == n


def test_canary_grace_and_verify(env):
    clock = Clock()
    rs = shield(env, clock=clock)
    p = rs.deploy_canaries()[0]
    os.remove(p)
    assert rs.on_file_event("deleted", p) is None     # within self-deploy grace window
    clock.t += 10
    assert rs.verify_canaries() == [norm(p)]
    assert rs.alerts[-1]["kind"] == "canary"


def test_canaries_reused_after_restart(env):
    p1 = shield(env).deploy_canaries()
    p2 = shield(env).deploy_canaries()
    assert p1 == p2


def _burst_rename(env, rs, clock, n=30, ext=".locked"):
    alert = None
    for i in range(n):
        src = env.docs / f"file{i}.txt"
        src.write_bytes(os.urandom(4096))
        dst = env.docs / f"file{i}.txt{ext}"
        src.rename(dst)
        clock.t += 0.05
        a = rs.on_file_event("moved", str(src), str(dst))
        alert = alert or a
    return alert


def test_mass_encrypt_rename_burst_alerts(env):
    clock = Clock()
    rs = shield(env, clock=clock)
    alert = _burst_rename(env, rs, clock)
    assert alert and alert["kind"] == "burst"
    assert alert["confidence"] >= 60
    assert any("new extension" in r for r in alert["reasons"])
    assert alert["suspended"] is False
    # cooldown: no flood of alerts
    assert sum(1 for a in rs.alerts if a["kind"] == "burst") == 1


def test_legit_git_checkout_does_not_alert(env):
    clock = Clock()
    rs = shield(env, clock=clock)
    for i in range(80):
        f = env.docs / f"src{i}.py"
        f.write_text("def f():\n    return %d\n" % i * 50)
        clock.t += 0.01
        assert rs.on_file_event("modified", str(f)) is None
    assert rs.score_window()["confidence"] < 60


def test_zip_extraction_of_compressed_files_does_not_alert(env):
    clock = Clock()
    rs = shield(env, clock=clock)
    for i in range(60):
        f = env.docs / f"photo{i}.jpg"
        f.write_bytes(b"\xff\xd8\xff\xe0" + os.urandom(5000))   # valid magic, high entropy is normal
        clock.t += 0.01
        assert rs.on_file_event("created", str(f)) is None


def test_trusted_bulk_tool_is_discounted(env):
    clock = Clock()
    procs = [{"pid": 500, "name": "7z.exe", "exe": "C:\\Program Files\\7-Zip\\7z.exe", "create_time": clock.t}]
    rs = shield(env, procs=procs, open_files={500: [str(env.docs / "file0.txt.locked")]}, clock=clock)
    assert _burst_rename(env, rs, clock) is None


def test_attribution_and_auto_suspend(env):
    clock = Clock()
    procs = [{"pid": 900, "name": "evil.exe", "exe": "C:\\Users\\u\\AppData\\Local\\Temp\\evil.exe",
              "create_time": clock.t - 5, "username": "PC\\u"}]
    suspended = []
    env.settings["ransomware"]["auto_suspend"] = False
    rs = shield(env, procs=procs, open_files={900: [str(env.docs / "file3.txt.locked")]},
                suspended=suspended, clock=clock)
    alert = _burst_rename(env, rs, clock)
    assert alert["process"]["pid"] == 900 and alert["process"]["confidence"] == 90
    assert alert["can_suspend"] is True and suspended == []

    env.settings["ransomware"]["auto_suspend"] = True
    for f in env.docs.iterdir():
        f.unlink()
    rs2 = shield(env, procs=procs, open_files={900: [str(env.docs / "file3.txt.locked")]},
                 suspended=suspended, clock=clock)
    alert2 = _burst_rename(env, rs2, clock)
    assert alert2["suspended"] is True and suspended == [900]


def test_suspend_refuses_system_and_self(env):
    procs = [{"pid": 4, "name": "System"}, {"pid": 700, "name": "svchost.exe", "exe": "C:\\Windows\\System32\\svchost.exe"},
             {"pid": os.getpid(), "name": "python.exe"}, {"pid": 800, "name": "AegisShield.exe"},
             {"pid": 801, "name": "app.exe", "exe": "C:\\Windows\\System32\\app.exe"},
             {"pid": 802, "name": "x.exe", "exe": "C:\\x.exe", "username": "NT AUTHORITY\\SYSTEM"}]
    suspended = []
    rs = shield(env, procs=procs, suspended=suspended)
    for pid in (4, 700, os.getpid(), 800, 801, 802):
        assert rs.suspend_process(pid)["error"] == "protected_process"
    assert rs.suspend_process(12345)["error"] == "not_found"
    assert suspended == []


def test_ransom_note_alone_is_info_not_alert(env):
    rs = shield(env)
    note = env.docs / "HOW_TO_DECRYPT_FILES.txt"
    note.write_text("pay")
    assert rs.on_file_event("created", str(note)) is None
    assert rs.score_window()["notes"]


def test_protected_folder_untrusted_writer(env):
    clock = Clock()
    prot = env.tmp / "Vault"
    prot.mkdir()
    env.settings["protected_folders"] = [str(prot)]
    target = prot / "secret.txt"
    target.write_text("hello")
    procs = [{"pid": 321, "name": "weird.exe", "exe": "C:\\Users\\u\\Downloads\\weird.exe", "create_time": clock.t}]
    rs = shield(env, procs=procs, open_files={321: [str(target)]}, clock=clock)
    a = rs.on_file_event("modified", str(target))
    assert a and a["kind"] == "protected_folder" and a["process"]["name"] == "weird.exe"

    procs[0].update(name="notepad.exe")
    clock.t += 100
    rs2 = shield(env, procs=procs, open_files={321: [str(target)]}, clock=clock)
    assert rs2.on_file_event("modified", str(target)) is None


def test_safe_copy_versions_and_prune(env):
    clock = Clock()
    prot = env.tmp / "Prot"
    prot.mkdir()
    env.settings["protected_folders"] = [str(prot)]
    env.settings["ransomware"]["safe_copy"] = {"enabled": True, "max_versions": 2, "min_interval_s": 0,
                                               "max_age_days": 1, "max_total_mb": 100, "max_file_mb": 1}
    f = prot / "notes.txt"
    rs = shield(env, clock=clock, vault_dir=str(env.tmp / "vault"))
    for i in range(4):
        f.write_text(f"version {i}")
        clock.t += 1
        rs.on_file_event("modified", str(f))
    copies = rs.list_safe_copies()
    assert len(copies) == 2 and copies[0]["orig_path"] == norm(f)
    assert open(copies[-1]["copy"]).read() == "version 3"
    big = prot / "big.bin"
    big.write_bytes(b"a" * (2 * 1024 * 1024))
    assert rs.safe_copy(norm(big)) is None          # over max_file_mb
    clock.t += 2 * 86400
    assert rs.prune_vault() == 2
    assert rs.list_safe_copies() == []


class FakeObserver:
    def __init__(self):
        self.paths = []

    def schedule(self, handler, path, recursive=False):
        self.paths.append(path)
        self.handler = handler

    def start(self):
        pass

    def stop(self):
        pass

    def join(self, timeout=None):
        pass


def test_start_stop_and_handler(env):
    obs = FakeObserver()
    clock = Clock()
    rs = shield(env, observer_factory=lambda: obs, watch_paths=[str(env.docs)], clock=clock)
    st = rs.start()
    try:
        assert st["running"] and st["canaries"] == 1
        assert norm(env.docs) in obs.paths
        clock.t += 10
        canary = next(iter(rs.canaries))
        os.remove(canary)
        obs.handler.dispatch(SimpleNamespace(event_type="deleted", src_path=canary, is_directory=False))
        assert rs.alerts and rs.alerts[-1]["kind"] == "canary"
    finally:
        assert rs.stop()["running"] is False
    rs.remove_canaries()
    assert rs.canaries == {}


def test_event_errors_do_not_crash(env):
    rs = shield(env)
    rs._process_lister = lambda: (_ for _ in ()).throw(RuntimeError("x"))
    assert rs.identify_process(["C:\\a"]) is None
    assert rs.on_file_event("modified", None) is None   # bad input is logged, not raised
