"""Device guard: scan new USB/external drives, hold their programs until scanned. Fakes only."""
import threading
from types import SimpleNamespace

import pytest

from aegis.db import DB
from aegis.protection.devices import DeviceGuard


def drive(letter, kind="removable", external=True, serial="1234ABCD", label="STICK"):
    return {"root": f"{letter}:\\", "letter": letter, "kind": kind, "bus": "USB" if external else "", "external": external,
            "label": label, "serial": serial, "fs": "FAT32", "total": 16 * 10**9, "ready": True}


class FakeScanner:
    def __init__(self, db):
        self.db, self.started, self.gate, self.threats = db, [], threading.Event(), 0

    def start(self, kind, paths):
        cur = self.db.execute("INSERT INTO scans(kind,started,status,paths) VALUES(?,?,?,?)", (kind, 0, "running", "[]"))
        self.started.append((kind, paths))
        self._id = cur.lastrowid
        return self._id

    def wait(self, sid, timeout=None):
        self.gate.wait(5)
        self.db.execute("UPDATE scans SET status='completed', files_scanned=42, threats=? WHERE id=?", (self.threats, sid))
        return True


class FakeProc:
    def __init__(self):
        self.procs, self.suspended, self.resumed, self.killed = [], [], [], []

    def processes(self):
        return list(self.procs)

    def suspend(self, pid):
        self.suspended.append(pid)
        return True

    def resume(self, pid):
        self.resumed.append(pid)
        return True

    def kill(self, pid):
        self.killed.append(pid)
        return True


class Bus:
    def __init__(self):
        self.events = []

    def publish(self, t, d):
        self.events.append((t, d))


@pytest.fixture
def env(tmp_path):
    db = DB(tmp_path / "a.db")
    drives = [drive("C", "fixed", False, "AAAA0000", "")]
    core = SimpleNamespace(settings={}, db=db, bus=Bus())
    core.scanner = FakeScanner(db)
    proc = FakeProc()
    ejected = []
    g = DeviceGuard(core, drive_lister=lambda: list(drives), proc_api=proc,
                    ejector=lambda r: ejected.append(r) or True)
    g.tick()  # drives present at start: listed, not scanned
    yield SimpleNamespace(g=g, core=core, drives=drives, proc=proc, ejected=ejected, db=db)
    db.close()


def wait_status(g, root, want):
    for _ in range(200):
        if g.drives[root]["status"] == want:
            return True
        threading.Event().wait(0.02)
    return False


def topics(env):
    return [t for t, _ in env.core.bus.events]


def test_internal_drive_is_ignored_and_start_does_not_scan(env):
    assert env.g.drives["C:\\"]["status"] == "internal" and env.core.scanner.started == []


def test_new_usb_stick_is_scanned_and_programs_held_until_clean(env):
    env.drives.append(drive("E"))
    env.proc.procs = [{"pid": 900, "name": "setup.exe", "exe": "E:\\setup.exe"},
                      {"pid": 901, "name": "notepad.exe", "exe": "C:\\Windows\\notepad.exe"}]
    env.g.tick()
    assert env.core.scanner.started == [("custom", ["E:\\"])]
    assert env.g.drives["E:\\"]["status"] == "scanning"
    assert env.proc.suspended == [900]                      # only the program from the stick
    env.core.scanner.gate.set()
    assert wait_status(env.g, "E:\\", "clean")
    assert env.proc.resumed == [900] and env.g.blocked == {}
    assert "device.clean" in topics(env)


def test_threats_keep_programs_held_until_user_decides(env):
    env.core.scanner.threats = 3
    env.drives.append(drive("F"))
    env.proc.procs = [{"pid": 77, "name": "game.exe", "exe": "F:\\games\\game.exe"}]
    env.g.tick()
    env.core.scanner.gate.set()
    assert wait_status(env.g, "F:\\", "threats")
    assert env.proc.resumed == [] and 77 in env.g.blocked
    assert "device.threats" in topics(env)
    assert env.g.eject("f")["ok"] and env.proc.killed == [77] and env.ejected == ["F:\\"]


def test_block_programs_off_scans_without_holding(env):
    env.core.settings["devices"] = {"block_programs": False}
    env.drives.append(drive("E"))
    env.proc.procs = [{"pid": 900, "name": "setup.exe", "exe": "E:\\setup.exe"}]
    env.g.tick()
    assert env.core.scanner.started and env.proc.suspended == []


def test_autoscan_off_only_lists_the_drive(env):
    env.g.update_settings({"autoscan": False})
    env.drives.append(drive("E"))
    env.g.tick()
    assert env.core.scanner.started == [] and env.g.drives["E:\\"]["status"] == "not_scanned"
    assert "device.connected" in topics(env)


def test_trusted_and_excluded_drives_are_not_scanned(env):
    env.drives.append(drive("E", serial="CAFEF00D"))
    env.g.update_settings({"autoscan": False})
    env.g.tick()
    env.g.trust("E")
    env.g.update_settings({"autoscan": True})
    env.drives.remove(env.drives[-1])
    env.g.tick()                                            # unplugged
    env.drives.append(drive("G", serial="CAFEF00D"))        # same stick, new letter
    env.core.settings["exclusions"] = {"paths": ["H:\\"]}
    env.drives.append(drive("H", serial="0000BEEF"))
    env.g.tick()
    assert env.g.drives["G:\\"]["status"] == "trusted" and env.g.drives["H:\\"]["status"] == "excluded"
    assert env.core.scanner.started == []


def test_release_and_stop_on_shutdown(env):
    env.drives.append(drive("E"))
    env.proc.procs = [{"pid": 900, "name": "setup.exe", "exe": "E:\\setup.exe"}]
    env.g.tick()
    env.g.stop()                                            # Aegis closing never leaves programs suspended
    assert env.proc.resumed == [900]
    env.core.scanner.gate.set()


def test_bad_drive_names(env):
    for bad in ("", "EE", "1", "../"):
        with pytest.raises(KeyError):
            env.g.release(bad)
    with pytest.raises(KeyError):
        env.g.scan("Q")
