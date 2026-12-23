"""Safe recursive unpacking (engine/unpack.py + pipeline integration).

Every sample is generated here. The "malware" inside archives is the bundled hash-rule self-test
string (unknown to other AV products), so no EICAR is needed for archive tests.
"""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import random
import shutil
import struct
import subprocess
import tarfile
import zipfile
import zlib

import pytest

from aegis.config import Settings
from aegis.engine import pipeline, unpack
from aegis.engine.signatures import SignatureDB
from aegis.models import Verdict

SELFTEST = b"AEGIS-HASH-SELFTEST"  # bundled hash rule -> MALICIOUS "Aegis-Hash-SelfTest"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "userdata"))
    return Settings(tmp_path / "settings.json"), SignatureDB()


def make_zip(entries, method=zipfile.ZIP_DEFLATED) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return b.getvalue()


def make_tar(entries) -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        for name, data in entries:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return b.getvalue()


def make_7z(entries, password=None, header_encryption=False) -> bytes:
    py7zr = pytest.importorskip("py7zr")
    b = io.BytesIO()
    kw = {"password": password} if password else {}
    if header_encryption:
        kw["header_encryption"] = True
    with py7zr.SevenZipFile(b, "w", **kw) as a:
        for name, data in entries:
            a.writestr(data, name)
    return b.getvalue()


def make_cab(entries, mszip: bool = True) -> bytes:
    """Minimal single-folder cabinet (MS-CAB), stored or MSZIP, built from scratch."""
    folder = b"".join(d for _, d in entries)
    blocks, prev = [], b""
    for i in range(0, max(1, len(folder)), 32768):
        chunk = folder[i:i + 32768]
        if mszip:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=prev[-32768:]) if prev else \
                zlib.compressobj(9, zlib.DEFLATED, -15)
            payload = b"CK" + c.compress(chunk) + c.flush()
        else:
            payload = chunk
        blocks.append(struct.pack("<IHH", 0, len(payload), len(chunk)) + payload)
        prev += chunk
    files, off = b"", 0
    for name, data in entries:
        files += struct.pack("<IIHHHH", len(data), off, 0, 0, 0, 0x20) + name.encode() + b"\0"
        off += len(data)
    hdr_len = 36
    coff_files = hdr_len + 8
    cab_start = coff_files + len(files)
    body = b"".join(blocks)
    total = cab_start + len(body)
    hdr = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, total, 0, coff_files, 0, 3, 1, 1, len(entries), 0, 0, 0)
    folder_entry = struct.pack("<IHH", cab_start, len(blocks), 1 if mszip else 0)
    return hdr + folder_entry + files + body


def _skip_if_blocked(f):
    """The host antivirus may block a generated sample (it only has the *shape* of a threat)."""
    if f.verdict is Verdict.ERROR and f.reasons and f.reasons[0].startswith("Cannot read file"):
        pytest.skip(f"sample blocked by the host antivirus: {f.reasons[0][:80]}")
    return f


def scan_bytes(tmp_path, env, name, data, **settings_over):
    settings, db = env
    for k, v in settings_over.items():
        section, key = k.split("__", 1)
        settings.update({section: {key: v}})
    p = tmp_path / name
    p.write_bytes(data)
    return _skip_if_blocked(pipeline.analyze_file(p, settings, db))


# ----------------------------------------------------------------------------- detection + formats
def test_detect_kinds():
    assert unpack.detect(make_zip([("a", b"x")])) == "zip"
    assert unpack.detect(gzip.compress(b"x")) == "gzip"
    assert unpack.detect(bz2.compress(b"x")) == "bzip2"
    assert unpack.detect(lzma.compress(b"x")) == "xz"
    assert unpack.detect(make_tar([("a", b"x")])) == "tar"
    assert unpack.detect(make_cab([("a.txt", b"x")])) == "cab"
    assert unpack.detect(b"MZ\x90\x00") is None and unpack.detect(b"") is None


def _members(kind, data, label="t", limits=None):
    b = unpack.Budget(limits or unpack.Limits())
    out = [(m.name, m.data, m.complete) for m in unpack.iter_members(kind, io.BytesIO(data), label, b)]
    return out, b


@pytest.mark.parametrize("builder,kind", [
    (lambda e: make_zip(e), "zip"),
    (lambda e: make_zip(e, zipfile.ZIP_STORED), "zip"),
    (lambda e: make_zip(e, zipfile.ZIP_BZIP2), "zip"),
    (lambda e: make_zip(e, zipfile.ZIP_LZMA), "zip"),
    (lambda e: make_tar(e), "tar"),
    (lambda e: make_7z(e), "7z"),
    (lambda e: make_cab(e, mszip=True), "cab"),
    (lambda e: make_cab(e, mszip=False), "cab"),
])
def test_formats_roundtrip(builder, kind):
    big = bytes(random.Random(1).getrandbits(8) for _ in range(70000))  # spans several CAB blocks
    entries = [("dir/a.txt", b"hello archive " * 100), ("b.bin", big), ("c.ps1", b"Write-Host hi")]
    got, budget = _members(kind, builder(entries))
    assert {n: d for n, d, _ in got} == dict(entries)
    assert all(c for _, _, c in got) and not budget.notes


@pytest.mark.parametrize("compress,kind,name", [(gzip.compress, "gzip", "x.txt.gz"), (bz2.compress, "bzip2", "x.txt.bz2"),
                                                (lzma.compress, "xz", "x.txt.xz")])
def test_single_stream_formats(compress, kind, name):
    got, _ = _members(kind, compress(b"payload " * 1000), label=name)
    assert got == [("x.txt", b"payload " * 1000, True)]


def test_multi_member_gzip_and_tgz_naming():
    got, _ = _members("gzip", gzip.compress(b"one ") + gzip.compress(b"two"), label="f.gz")
    assert got[0][1] == b"one two"
    got, _ = _members("gzip", gzip.compress(make_tar([("in.txt", b"x")])), label="pkg.tgz")
    assert got[0][0] == "pkg.tar" and unpack.detect(got[0][1]) == "tar"


def test_cab_with_makecab_if_available(tmp_path):
    exe = shutil.which("makecab")
    if not exe:
        pytest.skip("makecab not available")
    src = tmp_path / "data.txt"
    payload = b"".join(b"line %d of a cabinet test file\r\n" % i for i in range(5000))
    src.write_bytes(payload)
    out = tmp_path / "data.cab"
    r = subprocess.run([exe, str(src), str(out)], capture_output=True, cwd=tmp_path, timeout=60)
    if r.returncode != 0 or not out.exists():
        pytest.skip("makecab failed")
    got, budget = _members("cab", out.read_bytes())
    assert got == [("data.txt", payload, True)], budget.notes


def test_cab_lzx_reported_not_scanned():
    cab = bytearray(make_cab([("a.exe", b"MZ" + b"\0" * 100)], mszip=False))
    struct.pack_into("<H", cab, 36 + 6, 3)  # folder compression type -> LZX
    got, budget = _members("cab", bytes(cab))
    assert got == [] and any("LZX" in n for n in budget.notes) and budget.incomplete


# ----------------------------------------------------------------------------- pipeline: findings
def test_member_hit_reports_outer_file_with_chain(tmp_path, env):
    data = make_zip([("readme.txt", b"hello"), ("tools/payload.bin", SELFTEST)])
    f = scan_bytes(tmp_path, env, "archive.zip", data)
    assert f.verdict is Verdict.MALICIOUS and f.threat_name == "Aegis-Hash-SelfTest"
    assert f.path == str(tmp_path / "archive.zip")
    assert f.reasons[0] == "Threat found inside the archive: archive.zip > tools/payload.bin"
    assert "archive" in f.layers and f.size == len(data)


def test_nested_archives_report_deepest_member(tmp_path, env):
    inner = make_7z([("deep/payload.dat", SELFTEST)])
    mid = gzip.compress(make_tar([("inner.7z", inner)]))
    outer = make_zip([("mid.tar.gz", mid)])
    f = scan_bytes(tmp_path, env, "outer.zip", outer)
    assert f.verdict is Verdict.MALICIOUS
    assert f.reasons[0] == ("Threat found inside the archive: outer.zip > mid.tar.gz > mid.tar > inner.7z > "
                            "deep/payload.dat")


def test_clean_archive_is_clean(tmp_path, env):
    f = scan_bytes(tmp_path, env, "clean.zip", make_zip([("a.txt", b"hello " * 100), ("b.py", b"print(1)\n")]))
    assert f.verdict is Verdict.CLEAN and not f.reasons


def test_scan_archives_setting_off(tmp_path, env):
    f = scan_bytes(tmp_path, env, "a.zip", make_zip([("p.bin", SELFTEST)]), scan__scan_archives=False)
    assert f.verdict is Verdict.CLEAN


def test_depth_limit(tmp_path, env):
    data = make_zip([("p.bin", SELFTEST)])
    for i in range(7):
        data = make_zip([(f"level{i}.zip", data)])
    f = scan_bytes(tmp_path, env, "deep.zip", data)
    assert f.verdict is Verdict.CLEAN
    assert any("nested deeper than 5 levels" in r for r in f.reasons)


def test_member_name_suspicious_double_extension(tmp_path, env):
    # member name tricks are analysed on the member name, location on the outer file
    f = scan_bytes(tmp_path, env, "mail.zip", make_zip([("invoice.pdf.exe", b"MZ" + b"\0" * 200)]))
    assert f.verdict in (Verdict.CLEAN, Verdict.SUSPICIOUS)  # never an error
    assert f.verdict is not Verdict.ERROR


# ----------------------------------------------------------------------------- bombs and limits
def test_zip_bomb_stopped_and_flagged(tmp_path, env):
    data = make_zip([("zeros.bin", b"\0" * (60 * 1024 * 1024))])
    assert len(data) < 200_000
    f = scan_bytes(tmp_path, env, "bomb.zip", data)
    assert f.verdict is Verdict.SUSPICIOUS
    assert any("decompression bomb" in r for r in f.reasons)


def test_gzip_bomb_bounded_memory():
    data = gzip.compress(b"\0" * (40 * 1024 * 1024))
    got, budget = _members("gzip", data, label="b.gz")
    assert got == [] and budget.bomb and budget.bytes_out < 12 * 1024 * 1024


def test_total_and_member_limits():
    lim = unpack.Limits(max_member_bytes=1000, ratio=1e9)
    got, budget = _members("zip", make_zip([("big.bin", bytes(range(256)) * 20)]), limits=lim)
    assert got[0][2] is False and len(got[0][1]) == 1000 and budget.incomplete
    lim = unpack.Limits(max_total_bytes=3000, ratio=1e9)
    b = unpack.Budget(lim)
    with pytest.raises(unpack.BudgetExceeded):
        list(unpack.iter_members("zip", io.BytesIO(make_zip([(f"{i}.bin", b"x" * 1000) for i in range(10)])), "t", b))
    assert any("expanded" in n for n in b.notes)


def test_member_count_limit():
    lim = unpack.Limits(max_members_per_container=5)
    got, budget = _members("zip", make_zip([(f"{i}.txt", b"x") for i in range(20)]), limits=lim)
    assert len(got) == 5 and any("only the first 5" in n for n in budget.notes)


def test_time_budget(tmp_path, env):
    lim = unpack.Limits(time_budget=0.0)
    b = unpack.Budget(lim)
    b.deadline -= 1
    with pytest.raises(unpack.BudgetExceeded):
        list(unpack.iter_members("zip", io.BytesIO(make_zip([("a", b"x")])), "t", b))
    f = scan_bytes(tmp_path, env, "t.zip", make_zip([("a.bin", SELFTEST)]), scan__archive_time_budget=0)
    assert f.verdict is not Verdict.ERROR and any("time budget" in r for r in f.reasons)


# ----------------------------------------------------------------------------- encryption, traversal, links
def _encrypt_flag(zip_bytes: bytes) -> bytes:
    """Set the 'encrypted' flag on every entry (local + central headers); content stays as is."""
    b = bytearray(zip_bytes)
    i = 0
    while (i := b.find(b"PK\x03\x04", i)) >= 0:
        b[i + 6] |= 1
        i += 4
    i = 0
    while (i := b.find(b"PK\x01\x02", i)) >= 0:
        b[i + 8] |= 1
        i += 4
    return bytes(b)


def test_encrypted_zip_with_executable_is_suspicious(tmp_path, env):
    data = _encrypt_flag(make_zip([("invoice.exe", b"MZ" + b"\0" * 64)], zipfile.ZIP_STORED))
    f = scan_bytes(tmp_path, env, "invoice.zip", data)
    assert f.verdict is Verdict.SUSPICIOUS
    assert any("Password-protected archive" in r for r in f.reasons)


def test_encrypted_zip_without_executables_is_reported_only(tmp_path, env):
    data = _encrypt_flag(make_zip([("notes.txt", b"secret")], zipfile.ZIP_STORED))
    f = scan_bytes(tmp_path, env, "notes.zip", data)
    assert f.verdict is Verdict.CLEAN and any("Encrypted content could not be inspected" in r for r in f.reasons)


def test_encrypted_7z(tmp_path, env):
    f = scan_bytes(tmp_path, env, "e.7z", make_7z([("setup.exe", b"MZ" + b"\0" * 64)], password="pw"))
    assert f.verdict is Verdict.SUSPICIOUS
    f = scan_bytes(tmp_path, env, "h.7z", make_7z([("setup.exe", b"MZ")], password="pw", header_encryption=True))
    assert f.verdict is Verdict.CLEAN and any("encrypted file names" in r for r in f.reasons)


def test_path_traversal_names_are_display_only(tmp_path, env):
    data = make_zip([("../../../../Windows/evil.txt", b"x"), ("C:/abs.txt", b"y")])
    got, budget = _members("zip", data)
    assert [n for n, _, _ in got] == ["Windows/evil.txt", "C:/abs.txt"]
    assert any("path traversal" in n for n in budget.notes)
    def files():
        return {p for p in tmp_path.rglob("*") if "userdata" not in p.parts}
    before = files()
    f = scan_bytes(tmp_path, env, "trav.zip", data)
    assert files() - before == {tmp_path / "trav.zip"}  # nothing is ever written out
    assert not (tmp_path.parent / "Windows").exists()
    assert any("path traversal" in r for r in f.reasons)


def test_tar_links_and_devices_skipped():
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        ti = tarfile.TarInfo("link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
        ti = tarfile.TarInfo("real.txt")
        ti.size = 2
        tf.addfile(ti, io.BytesIO(b"ok"))
    got, _ = _members("tar", b.getvalue())
    assert got == [("real.txt", b"ok", True)]


def test_safe_name():
    assert unpack.safe_name("a\x00b\r\n/../c") == "a?b??/c"
    assert unpack.safe_name("") == "(unnamed)"
    assert len(unpack.safe_name("x" * 1000)) == 120


# ----------------------------------------------------------------------------- malformed input never crashes
def _corruptions(data: bytes, seed: int):
    rnd = random.Random(seed)
    yield data[: len(data) // 2]
    yield data[:30]
    for _ in range(12):
        b = bytearray(data)
        for _ in range(rnd.randint(1, 20)):
            b[rnd.randrange(len(b))] = rnd.getrandbits(8)
        yield bytes(b)


@pytest.mark.parametrize("name,builder", [
    ("z.zip", lambda: make_zip([("a.txt", b"hello" * 500), ("p.bin", SELFTEST)])),
    ("t.tar.gz", lambda: gzip.compress(make_tar([("a.txt", b"hello" * 500)]))),
    ("s.7z", lambda: make_7z([("a.txt", b"hello" * 500)])),
    ("c.cab", lambda: make_cab([("a.txt", b"hello" * 5000)])),
    ("x.xz", lambda: lzma.compress(b"hello" * 500)),
])
def test_malformed_archives_never_crash(tmp_path, env, name, builder):
    for i, bad in enumerate(_corruptions(builder(), seed=len(name))):
        f = scan_bytes(tmp_path, env, f"{i}_{name}", bad)
        assert f.verdict in (Verdict.CLEAN, Verdict.SUSPICIOUS, Verdict.MALICIOUS), (i, f.reasons)


def test_overlapping_zip_entries_reported(tmp_path, env):
    # two central-directory entries pointing at the same local header (classic overlap bomb shape)
    base = make_zip([("a.txt", b"A" * 1000)], zipfile.ZIP_STORED)
    cd = base.index(b"PK\x01\x02")
    eocd = base.index(b"PK\x05\x06")
    entry = base[cd:eocd]
    entry2 = entry.replace(b"a.txt", b"b.txt")
    new_cd = entry + entry2
    eocd_rec = bytearray(base[eocd:])
    struct.pack_into("<HHII", eocd_rec, 8, 2, 2, len(new_cd), cd)
    data = base[:cd] + new_cd + bytes(eocd_rec)
    f = scan_bytes(tmp_path, env, "overlap.zip", data)
    assert f.verdict is not Verdict.ERROR
