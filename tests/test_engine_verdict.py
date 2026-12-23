"""Verdict policy tests: signature wins, layers must agree, single layers are capped."""
from __future__ import annotations

import itertools

import pytest

from aegis.engine.verdict import DEFAULT_THRESHOLDS, decide
from aegis.models import LayerResult, Verdict

NO_SIG = LayerResult(name="signature")
SIG = LayerResult(name="signature", score=100, hit=True, detail="test-file/EICAR-Test-File",
                  reasons=["File is the EICAR anti-malware test file"])


def H(score, detail="pe:Packed"):
    return LayerResult(name="heuristic", score=score, hit=score >= 50, detail=detail,
                       reasons=[f"High entropy (7.8) in section .text suggests packing (+{score})"])


def M(prob):
    return LayerResult(name="ml", score=prob * 100, hit=prob >= 0.6, detail="model 0.1.0 (pe) p=x",
                       reasons=["ML: very high entropy in a PE section (value 7.8, weight +2.00)"])


def test_signature_hit_is_malicious_regardless_of_other_layers():
    f = decide("x.com", "ab", SIG, H(0), M(0.01))
    assert f.verdict is Verdict.MALICIOUS
    assert f.threat_name == "EICAR-Test-File" and f.category == "test-file"
    assert f.score >= 90 and f.reasons


def test_signature_hit_in_system_path_flags_manual_review():
    f = decide(r"C:\Windows\x.exe", "ab", SIG, None, None, location="system")
    assert f.verdict is Verdict.MALICIOUS
    assert any("manual" in r for r in f.reasons)


def test_strong_agreement_is_malicious():
    f = decide("a.exe", "s", NO_SIG, H(85), M(0.95))
    assert f.verdict is Verdict.MALICIOUS
    assert f.threat_name.startswith("Aegis:Win32/Packed")
    assert any("agree" in r for r in f.reasons)
    assert any("High entropy" in r for r in f.reasons) and any(r.startswith("ML:") for r in f.reasons)


def test_moderate_agreement_is_suspicious():
    f = decide("a.exe", "s", NO_SIG, H(55), M(0.7))
    assert f.verdict is Verdict.SUSPICIOUS
    assert f.threat_name.startswith("Heur:") and f.category


def test_low_scores_are_clean():
    f = decide("a.txt", "s", NO_SIG, H(5, "data"), M(0.05))
    assert f.verdict is Verdict.CLEAN and f.threat_name == "" and f.score < 50


@pytest.mark.parametrize("h", [0, 30, 49, 50, 70, 80, 100])
@pytest.mark.parametrize("p", [0.0, 0.3, 0.59])
def test_heuristic_alone_never_malicious(h, p):
    f = decide("a.exe", "s", NO_SIG, H(h), M(p))
    assert f.verdict is not Verdict.MALICIOUS
    if h < DEFAULT_THRESHOLDS["heuristic_alone"]:
        assert f.verdict is Verdict.CLEAN


@pytest.mark.parametrize("p", [0.0, 0.6, 0.9, 0.97, 0.999, 1.0])
@pytest.mark.parametrize("h", [0, 20, 49])
def test_ml_alone_never_malicious(h, p):
    f = decide("a.exe", "s", NO_SIG, H(h), M(p))
    assert f.verdict is not Verdict.MALICIOUS
    if p < DEFAULT_THRESHOLDS["ml_alone"]:
        assert f.verdict is Verdict.CLEAN


@pytest.mark.parametrize("h", [0, 50, 79, 80, 100])
def test_ml_unavailable_heuristic_caps_at_suspicious(h):
    f = decide("a.exe", "s", NO_SIG, H(h), None)
    assert f.verdict is not Verdict.MALICIOUS
    assert (f.verdict is Verdict.SUSPICIOUS) == (h >= DEFAULT_THRESHOLDS["heuristic_alone"])


def test_ml_only_layer_without_heuristics():
    for p in (0.5, 0.99, 1.0):
        assert decide("a.exe", "s", NO_SIG, None, M(p)).verdict is not Verdict.MALICIOUS


def test_exhaustive_no_malicious_without_agreement():
    for h, p in itertools.product(range(0, 101, 5), [i / 20 for i in range(21)]):
        f = decide("a.exe", "s", NO_SIG, H(h), M(p))
        if f.verdict is Verdict.MALICIOUS:
            assert h >= DEFAULT_THRESHOLDS["heuristic_strong"] and p >= DEFAULT_THRESHOLDS["ml_strong"]


def test_protected_location_downgrades():
    f = decide(r"C:\Windows\System32\x.dll", "s", NO_SIG, H(90), M(0.99), location="system")
    assert f.verdict is Verdict.SUSPICIOUS
    assert any("Downgraded" in r for r in f.reasons)
    f = decide(r"C:\Windows\System32\x.dll", "s", NO_SIG, H(60), M(0.7), location="system")
    assert f.verdict is Verdict.CLEAN


def test_microsoft_signed_downgrades():
    feats = {"is_signed": 1.0, "signer_microsoft": 1.0}
    f = decide(r"D:\tools\x.exe", "s", NO_SIG, H(90), M(0.99), location="other", features=feats)
    assert f.verdict is Verdict.SUSPICIOUS


def test_thresholds_tunable_via_settings():
    settings = {"engine": {"thresholds": {"heuristic_strong": 95, "ml_strong": 0.99}}}
    assert decide("a.exe", "s", NO_SIG, H(85), M(0.95), settings).verdict is Verdict.SUSPICIOUS
    settings = {"engine": {"thresholds": {"heuristic_suspicious": 20, "ml_suspicious": 0.2}}}
    assert decide("a.exe", "s", NO_SIG, H(25), M(0.25), settings).verdict is Verdict.SUSPICIOUS


def test_script_threat_naming():
    f = decide("a.ps1", "s", NO_SIG, H(80, "script:Downloader"), M(0.95))
    assert f.threat_name == "Aegis:Script/Downloader.Gen" and f.category == "downloader"


def test_finding_serialises():
    d = decide("a.exe", "s", NO_SIG, H(85), M(0.95)).to_dict()
    assert d["verdict"] == "malicious" and "heuristic" in d["layers"] and "ml" in d["layers"]
