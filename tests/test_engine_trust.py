"""Regression tests for the signer-spoofing bug: certificate bytes must never earn trust.

All tests use a fake verifier (no WinVerifyTrust calls), except one Windows-only smoke test.
"""
from __future__ import annotations

import sys

import pytest

from aegis.engine import features, heuristics, trust
from aegis.engine.verdict import decide
from aegis.models import LayerResult, Verdict

from test_engine_heuristics import CODE, NORMAL_IMPORTS, RWX, DATA, _low_entropy_code, _random_bytes, build_pe

FAKE_MS_CERT = b"\x30\x82\x01\x00" + b"\x00" * 16 + b"Microsoft Corporation" + b"\x00" * 8 + \
    b"Microsoft Windows" + b"\x00" * 64


@pytest.fixture
def fake_verifier():
    calls = []

    def install(result: dict):
        def fn(path):
            calls.append(path)
            return dict(result)
        trust.set_verifier(fn)
        return calls

    yield install
    trust.set_verifier(None)


def _packed_with_fake_ms_cert(tmp_path):
    data = build_pe([(b"UPX0", b"", RWX), (b"UPX1", _random_bytes(0x6000), RWX), (b".rsrc", b"\0" * 0x200, DATA)],
                    imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect"]},
                    ep_section=1, timestamp=0, cert=FAKE_MS_CERT)
    p = tmp_path / "spoofed.exe"
    p.write_bytes(data)
    return p


def test_fake_microsoft_bytes_do_not_downgrade(tmp_path, fake_verifier):
    fake_verifier({"status": "invalid", "signer": "Microsoft Corporation", "method": "embedded", "code": 0x80096010})
    p = _packed_with_fake_ms_cert(tmp_path)
    f = features.extract(p)
    assert f["cert_present"] == 1 and f["is_signed"] == 0 and f["signer_microsoft"] == 0
    assert f["signature_invalid"] == 1
    h = heuristics.analyze(f)
    assert not any("Microsoft" in r for r in h.reasons)
    assert any("fails verification" in r for r in h.reasons)
    sig = LayerResult(name="signature")
    ml = LayerResult(name="ml", score=99.0, hit=True)
    v = decide(str(p), "s", sig, LayerResult(name="heuristic", score=90, hit=True, detail="pe:Packed"), ml,
               location="other", features=f)
    assert v.verdict is Verdict.MALICIOUS
    assert not any("Downgraded" in r for r in v.reasons)


def test_invalid_signature_raises_suspicion(tmp_path, fake_verifier):
    p = _packed_with_fake_ms_cert(tmp_path)
    fake_verifier({"status": "unsigned", "signer": "", "method": "embedded"})
    base = heuristics.analyze(features.extract(p)).score
    fake_verifier({"status": "invalid", "signer": "", "method": "embedded"})
    assert heuristics.analyze(features.extract(p)).score > base


def test_valid_signature_with_fake_microsoft_name_needs_microsoft_root(tmp_path, fake_verifier):
    # a real (valid) certificate from some CA, with "Microsoft Corporation" stuffed into the blob:
    # the chain root decides, not the bytes
    p = _packed_with_fake_ms_cert(tmp_path)
    fake_verifier({"status": "valid", "signer": "Microsoft Corporation", "method": "embedded",
                   "root": "Evil Root CA"})
    f = features.extract(p)
    assert f["is_signed"] == 1 and f["signer_microsoft"] == 0


def test_verified_microsoft_signature_counts(tmp_path, fake_verifier):
    p = _packed_with_fake_ms_cert(tmp_path)
    fake_verifier({"status": "valid", "signer": "Microsoft Windows", "method": "embedded",
                   "root": "Microsoft Root Certificate Authority 2010"})
    f = features.extract(p)
    assert f["is_signed"] == 1 and f["signer_microsoft"] == 1
    h = heuristics.analyze(f)
    assert any("Verified Microsoft signature" in r for r in h.reasons)
    v = decide(str(p), "s", LayerResult(name="signature"), LayerResult(name="heuristic", score=90, hit=True,
               detail="pe:Packed"), LayerResult(name="ml", score=99.0, hit=True), location="other", features=f)
    assert v.verdict is Verdict.SUSPICIOUS and any("verified Microsoft" in r for r in v.reasons)


def test_catalog_microsoft_and_unknown_status(fake_verifier, tmp_path):
    assert trust.is_microsoft("Microsoft Windows", "catalog", "")
    assert not trust.is_microsoft("Contoso Ltd", "catalog", "")
    assert not trust.is_microsoft("Microsoft Corporation", "embedded", "")
    p = tmp_path / "x.bin"
    p.write_bytes(b"abc")
    fake_verifier({"status": "weird"})
    t = trust.check(p)
    assert t.status == "unknown" and not t.verified and not t.microsoft


def test_cache_by_path_mtime_size(tmp_path, fake_verifier):
    calls = fake_verifier({"status": "unsigned"})
    p = tmp_path / "a.exe"
    p.write_bytes(b"MZ1")
    trust.check(p)
    trust.check(p)
    assert len(calls) == 1
    p.write_bytes(b"MZ12")  # size changes -> re-verified
    trust.check(p)
    assert len(calls) == 2


def test_verifier_exception_is_unknown(tmp_path):
    def boom(path):
        raise RuntimeError("x")
    trust.set_verifier(boom)
    try:
        p = tmp_path / "a.exe"
        p.write_bytes(b"MZ")
        assert trust.check(p).status == "unknown"
    finally:
        trust.set_verifier(None)


def test_unsigned_pe_never_calls_verifier(tmp_path, fake_verifier):
    calls = fake_verifier({"status": "valid", "signer": "Microsoft Windows", "method": "catalog"})
    data = build_pe([(b".text", _low_entropy_code(0x1000), CODE)], imports=NORMAL_IMPORTS)
    p = tmp_path / "plain.exe"
    p.write_bytes(data)
    f = features.extract(p)
    assert calls == [] and f["is_signed"] == 0 and f["signer_microsoft"] == 0


@pytest.mark.skipif(sys.platform != "win32", reason="WinVerifyTrust is Windows-only")
def test_real_windows_signature_smoke(tmp_path):
    trust.set_verifier(None)
    t = trust.check(sys.executable)
    assert t.status in ("valid", "unsigned", "unknown")
    if t.status == "valid":
        assert not t.microsoft  # python.org builds are signed by the PSF, not Microsoft
    # a copy of a signed PE with one byte changed must not verify
    src = open(sys.executable, "rb").read()
    if t.status == "valid":
        bad = bytearray(src)
        bad[0x400] ^= 0xFF
        q = tmp_path / "tampered.exe"
        q.write_bytes(bytes(bad))
        assert trust.check(q).status == "invalid"
