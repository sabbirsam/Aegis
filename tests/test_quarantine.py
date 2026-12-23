import os
import time

import pytest

from aegis.db import DB
from aegis.models import Finding, Verdict
from aegis.quarantine import Quarantine, QuarantineError


@pytest.fixture
def env(tmp_path):
    db = DB(tmp_path / "q.db")
    return db, Quarantine(db, tmp_path / "vault"), tmp_path


def make(tmp_path, data=b"FAKE-THREAT payload" * 10000, name="evil.bin"):
    p = tmp_path / "src" / name
    p.parent.mkdir(exist_ok=True)
    p.write_bytes(data)
    return Finding(path=str(p), verdict=Verdict.MALICIOUS, score=99, threat_name="T", reasons=["r1"])


def test_add_obfuscates_and_restore_roundtrip(env):
    db, q, tp = env
    f = make(tp)
    orig = open(f.path, "rb").read()
    qid = q.add(f)
    assert not os.path.exists(f.path)
    vault_bytes = (q.vault / f"{qid}.qvt").read_bytes()
    assert vault_bytes != orig and b"FAKE-THREAT" not in vault_bytes and len(vault_bytes) == len(orig)
    assert (q.vault / f"{qid}.json").exists()
    assert [r["id"] for r in q.list()] == [qid]
    assert q.restore(qid) == f.path
    assert open(f.path, "rb").read() == orig
    assert q.list() == []
    assert not (q.vault / f"{qid}.qvt").exists()
    msgs = [e["message"] for e in db.query("SELECT message FROM events")]
    assert "file quarantined" in msgs and "file restored" in msgs


def test_restore_refuses_overwrite_and_custom_dest(env):
    _, q, tp = env
    f = make(tp)
    qid = q.add(f)
    open(f.path, "wb").write(b"other")
    with pytest.raises(FileExistsError):
        q.restore(qid)
    assert open(f.path, "rb").read() == b"other"
    dest = tp / "new" / "dir" / "r.bin"
    q.restore(qid, dest=str(dest))
    assert dest.exists()


def test_restore_overwrite_flag(env):
    _, q, tp = env
    f = make(tp, b"abc")
    qid = q.add(f)
    open(f.path, "wb").write(b"other")
    q.restore(qid, overwrite=True)
    assert open(f.path, "rb").read() == b"abc"


def test_tamper_detected(env):
    _, q, tp = env
    f = make(tp)
    qid = q.add(f)
    v = q.vault / f"{qid}.qvt"
    b = bytearray(v.read_bytes())
    b[5] ^= 0xFF
    v.write_bytes(bytes(b))
    with pytest.raises(QuarantineError):
        q.restore(qid)
    assert not os.path.exists(f.path)


def test_delete_and_audit(env):
    db, q, tp = env
    f = make(tp)
    qid = q.add(f)
    q.delete(qid)
    assert q.list() == [] and not (q.vault / f"{qid}.qvt").exists()
    assert db.query("SELECT state FROM quarantine WHERE id=?", (qid,))[0]["state"] == "deleted"
    assert any(e["message"] == "quarantined item deleted" for e in db.query("SELECT message FROM events"))


def test_locked_file_keeps_original(env, monkeypatch):
    db, q, tp = env
    f = make(tp, b"data")

    def boom(p):
        raise PermissionError("locked")
    monkeypatch.setattr(os, "remove", boom)
    with pytest.raises(QuarantineError):
        q.add(f)
    monkeypatch.undo()
    assert open(f.path, "rb").read() == b"data"
    assert q.list() == [] and list(q.vault.iterdir()) == []


def test_missing_file(env):
    _, q, tp = env
    with pytest.raises(QuarantineError):
        q.add(Finding(path=str(tp / "nope.bin")))


def test_purge_older_than(env):
    db, q, tp = env
    a = q.add(make(tp, b"a", "a.bin"))
    b = q.add(make(tp, b"b", "b.bin"))
    db.execute("UPDATE quarantine SET ts=? WHERE id=?", (time.time() - 40 * 86400, a))
    assert q.purge_older_than(30) == 1
    assert [r["id"] for r in q.list()] == [b]


def test_crash_leftover_tmp_cleaned(tmp_path):
    db = DB(tmp_path / "q.db")
    v = tmp_path / "vault"
    v.mkdir()
    (v / "abc.tmp").write_bytes(b"junk")
    Quarantine(db, v)
    assert not (v / "abc.tmp").exists()


def test_empty_file(env):
    _, q, tp = env
    f = make(tp, b"")
    qid = q.add(f)
    q.restore(qid)
    assert open(f.path, "rb").read() == b""
