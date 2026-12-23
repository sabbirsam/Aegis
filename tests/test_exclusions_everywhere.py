"""User exclusions (dev folders, data drives, pen drives) apply to every protection layer, not only scans."""
from types import SimpleNamespace

from aegis.db import DB
from aegis.engine.pipeline import is_excluded_path
from aegis.protection.containment import Containment

DEV = "C:\\\\dev\\\\my-plugin"


def settings():
    return {"exclusions": {"paths": [DEV, "E:\\\\"]}, "containment": {"auto": "high_confidence"}}


def test_is_excluded_folder_and_drive():
    s = settings()
    assert is_excluded_path(DEV + "\\\\build\\\\plugin.dll", s)
    assert is_excluded_path("E:\\\\anything\\\\setup.exe", s)
    assert not is_excluded_path("C:\\\\dev\\\\my-plugin-other\\\\a.exe", s)   # prefix of a name is not "inside"
    assert not is_excluded_path("D:\\\\x.exe", s)


class Proc:
    def suspend(self, pid):
        raise AssertionError("must not suspend an excluded program")

    def children(self, pid):
        return []


def test_behaviour_protection_ignores_programs_and_work_in_excluded_folders(tmp_path):
    db = DB(tmp_path / "a.db")
    try:
        core = SimpleNamespace(settings=settings(), db=db, bus=SimpleNamespace(publish=lambda *a: None))
        c = Containment(core, proc_api=Proc(), signer=lambda p: {"status": "unsigned", "signer": ""},
                        uninstall_reader=lambda: [], assets=[], dirs={}, sync_ai=True)
        exe = DEV + "\\\\dist\\\\tool.exe"
        assert c.add_evidence(10, "tool.exe", exe, "read", "x", "credential store", "high", 80, "area") is None
        node = str(tmp_path / "node.exe")
        open(node, "wb").write(b"MZ")
        # a build tool outside the folder writing inside it: ignored
        assert c.add_evidence(11, "node.exe", node, "file", DEV + "\\\\out\\\\a.js", "new area", "high", 40, "area") is None
    finally:
        db.close()
