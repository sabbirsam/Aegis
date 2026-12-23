"""Signature layer tests. The EICAR string is only ever assembled at runtime and written to tmp_path."""
from __future__ import annotations

import hashlib
import json

import pytest

from aegis import config
from aegis.engine.signatures import SignatureDB, compile_hex_pattern, split_detail


def eicar() -> bytes:
    parts = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-", "TEST-FILE!$H+H*"]
    return "".join(parts).encode()


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "userdata"))
    return SignatureDB()


def write_eicar(path):
    """Write the runtime-built EICAR file into tmp_path; skip if the host AV blocks it."""
    try:
        path.write_bytes(eicar())
        with open(path, "rb") as fh:
            fh.read()
    except OSError as exc:
        pytest.skip(f"EICAR file blocked by the host antivirus ({exc.__class__.__name__}); "
                    "in-memory EICAR tests still run")
    return path


def test_eicar_detected_in_memory(db):
    r = db.match(eicar())
    assert r.hit and r.detail == "test-file/EICAR-Test-File"


def test_eicar_detected_from_file(tmp_path, db):
    p = write_eicar(tmp_path / "eicar.com")
    r = db.match(p)
    assert r.hit and r.score == 100
    cat, name = split_detail(r.detail)
    assert (cat, name) == ("test-file", "EICAR-Test-File")
    assert "EICAR" in r.reasons[0]


def test_eicar_with_trailing_whitespace_and_bytes(db):
    assert db.match(eicar() + b"\r\n").hit
    assert db.match(b"  " + eicar()).hit


def test_eicar_inside_large_file_not_matched(db):
    # spec: EICAR test file must be the whole (short) file
    assert not db.match(b"A" * 10000 + eicar()).hit


def test_clean_bytes(db):
    r = db.match(b"just a harmless text file\n")
    assert not r.hit and r.score == 0


def test_no_contiguous_eicar_in_sources():
    """Guard: neither the engine source nor bundled data may contain the contiguous test string."""
    root = config.bundled_data_dir().parent
    needle = eicar()
    for p in list((root / "src").rglob("*.py")) + list((root / "data").rglob("*.json")) + \
            list((root / "tests").rglob("*.py")):
        assert needle not in p.read_bytes(), p


def test_bundled_rules_load(db):
    assert not db.errors, db.errors
    assert db.version != "builtin"
    assert "Aegis-SelfTest-Marker" in db.patterns
    assert "PUA.Packed.UPX.CorruptHeader" not in db.patterns  # disabled example


def test_bundled_hash_rule(db):
    r = db.match(b"AEGIS-HASH-SELFTEST")
    assert r.hit and "Aegis-Hash-SelfTest" in r.detail


def test_bundled_pattern_with_jump(db):
    assert db.match(b"xx AEGIS-SHIELD-" + b"--" + b"SIGNATURE-SELFTEST yy").hit
    assert not db.match(b"AEGIS-SHIELD-" + b"-" * 20 + b"SIGNATURE-SELFTEST").hit


def test_bundled_rules_file_does_not_match_itself(db):
    data = (config.bundled_data_dir() / "rules" / "aegis_core.json").read_bytes()
    assert not db.match(data).hit


def test_hex_pattern_compiler():
    rx = compile_hex_pattern("4D 5A ?? 00 [1-2] FF")
    assert rx.search(b"MZ\x90\x00\x01\xff")
    assert rx.search(b"MZ\x90\x00\x01\x02\xff")
    assert not rx.search(b"MZ\x90\x01\x01\xff")
    with pytest.raises(ValueError):
        compile_hex_pattern("4G")
    with pytest.raises(ValueError):
        compile_hex_pattern("")


def _write_rules(d, doc):
    d.mkdir(parents=True, exist_ok=True)
    (d / "user.json").write_text(json.dumps(doc), "utf-8")


def test_user_rules_override_and_disable(tmp_path, monkeypatch):
    user = tmp_path / "userdata"
    monkeypatch.setenv("AEGIS_DATA_DIR", str(user))
    blob = b"harmless custom marker 1234"
    sha = hashlib.sha256(blob).hexdigest()
    _write_rules(user / "rules", {
        "version": "2099.1.1",
        "hashes": [{"sha256": sha, "name": "Custom.Hash", "category": "pua", "severity": "low"}],
        "patterns": [{"name": "Aegis-SelfTest-Marker", "disabled": True},
                     {"name": "Custom.Any", "condition": "any", "patterns": ["DE AD BE EF", "CA FE BA BE"]},
                     {"name": "Custom.Offset", "offset": 2, "patterns": ["AA BB"]}],
        "strings": [{"name": "Custom.Str", "strings": ["ALPHA-TOKEN", "BETA-TOKEN"], "condition": "all",
                     "nocase": True, "category": "pua"}],
    })
    db = SignatureDB()
    assert db.version == "2099.1.1"
    assert "Aegis-SelfTest-Marker" not in db.patterns
    r = db.match(blob)
    assert r.hit and r.detail == "pua/Custom.Hash" and r.score == 70
    assert db.match(b"..\xca\xfe\xba\xbe..").hit
    assert db.match(b"\x00\x00\xaa\xbb").hit
    assert not db.match(b"\x00\xaa\xbb\x00").hit
    assert db.match(b"alpha-token and Beta-Token").hit
    assert not db.match(b"alpha-token only").hit
    # sha256 passed explicitly (pipeline streams it) takes precedence
    assert db.match(b"different bytes", sha256=sha).hit


def test_broken_rule_files_are_reported_not_fatal(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "bad.json").write_text("{not json", "utf-8")
    (d / "bad2.json").write_text(json.dumps({"patterns": [{"name": "X", "patterns": ["ZZ"]}]}), "utf-8")
    db = SignatureDB([d])
    assert len(db.errors) == 2
    assert db.match(eicar()).hit  # builtin still works


def test_file_hit_via_selftest_hash(db, tmp_path):
    # same file-based code path as EICAR, with a marker no AV product knows about
    p = tmp_path / "selftest.bin"
    p.write_bytes(b"AEGIS-HASH-SELFTEST")
    assert db.match(p).hit


def test_unreadable_path(db, tmp_path):
    r = db.match(tmp_path / "missing.bin")
    assert not r.hit and "error" in r.detail
