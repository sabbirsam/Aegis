"""Verdict engine: combine layer results into one explainable :class:`Finding`.

Policy (docs/ARCHITECTURE.md):

* Signature hit -> ``MALICIOUS`` (the only verdict eligible for auto-quarantine).
* Otherwise heuristic and ML must **agree** to reach ``MALICIOUS``:
    - both above their *strong* thresholds          -> MALICIOUS
    - both above their *suspicious* thresholds      -> SUSPICIOUS
    - a single layer alone (incl. ML unavailable)   -> at most SUSPICIOUS, and only above a
      stricter *alone* threshold; otherwise CLEAN with an informational note.
* Files in protected system locations, or with a **verified** Microsoft signature (WinVerifyTrust,
  see ``engine/trust.py``; certificate bytes alone never count), are downgraded one level for
  non-signature verdicts (and signature hits there are flagged for manual review).

All thresholds are tunable via ``settings["engine"]["thresholds"]``.
"""
from __future__ import annotations

from ..models import Finding, LayerResult, Verdict
from .signatures import split_detail

DEFAULT_THRESHOLDS: dict[str, float] = {
    "heuristic_suspicious": 50.0,   # heuristic score (0-100) counting as a "vote"
    "heuristic_strong": 70.0,       # heuristic score for MALICIOUS when ML agrees
    "heuristic_alone": 80.0,        # heuristic alone -> SUSPICIOUS
    "ml_suspicious": 0.60,          # ML probability counting as a "vote"
    "ml_strong": 0.90,              # ML probability for MALICIOUS when heuristic agrees
    "ml_alone": 0.97,               # ML alone -> SUSPICIOUS
}

_ORDER = [Verdict.CLEAN, Verdict.SUSPICIOUS, Verdict.MALICIOUS]


def _setting(settings, dotted: str, default=None):
    if settings is None:
        return default
    try:
        if isinstance(settings, dict):
            cur = settings
            for part in dotted.split("."):
                if not isinstance(cur, dict) or part not in cur:
                    return default
                cur = cur[part]
            return cur
        return settings.get(dotted, default)
    except Exception:
        return default


def thresholds(settings=None) -> dict[str, float]:
    t = dict(DEFAULT_THRESHOLDS)
    over = _setting(settings, "engine.thresholds")
    if isinstance(over, dict):
        for k, v in over.items():
            if k in t:
                try:
                    t[k] = float(v)
                except (TypeError, ValueError):
                    pass
    return t


def _downgrade(v: Verdict) -> Verdict:
    if v in _ORDER and v is not Verdict.CLEAN:
        return _ORDER[_ORDER.index(v) - 1]
    return v


_FAMILY_CATEGORY = {"Packed": "suspicious-packed", "Injector": "trojan", "Spy": "spyware",
                    "Crypt": "ransomware", "Downloader": "downloader", "Obfuscated": "script",
                    "Deceptive": "trojan", "Generic": "suspicious",
                    "Exploit": "exploit", "Dropper": "trojan", "Encrypted": "suspicious", "Bomb": "suspicious"}


def _threat_name(heur: LayerResult | None, ml: LayerResult | None, verdict: Verdict) -> tuple[str, str]:
    kind, family = "file", "Generic"
    if heur and heur.detail:
        kind, _, fam = heur.detail.partition(":")
        family = fam or "Generic"
    elif ml and ml.detail and "(" in ml.detail:
        kind = ml.detail.split("(", 1)[1].split(")", 1)[0]
    prefix = "Heur" if verdict is Verdict.SUSPICIOUS else "Aegis"
    kind_tag = {"pe": "Win32", "script": "Script", "document": "Doc", "pdf": "PDF", "lnk": "LNK",
                "archive": "Archive"}.get(kind, "File")
    category = _FAMILY_CATEGORY.get(family, "suspicious")
    if kind == "script" and category in ("suspicious", "suspicious-packed"):
        category = "script"
    return f"{prefix}:{kind_tag}/{family}.Gen", category


def decide(path: str, sha256: str, sig: LayerResult | None, heur: LayerResult | None,
           ml: LayerResult | None, settings=None, location: str | None = None, *,
           features: dict | None = None, size: int = 0, yara: LayerResult | None = None) -> Finding:
    """Combine layer results into a Finding.

    ``location`` is a class from :func:`features.classify_location` (``system``, ``program_files``,
    ``temp``, ...). ``features`` (optional) enables the signed-by-Microsoft safeguard.
    ``yara`` is the YARA layer (``yara_rules.YaraResult.layer``): a *hit* (a rule with
    ``confidence = "high"``) counts like a signature hit; softer matches already reached the score
    through the heuristic layer and are only recorded here.
    """
    t = thresholds(settings)
    feats = features or {}
    layers: dict[str, LayerResult] = {}
    for lr in (sig, heur, ml, yara):
        if lr is not None:
            layers[lr.name] = lr
    reasons: list[str] = []
    protected = location in ("system", "program_files")
    # is_signed / signer_microsoft are set only from a WinVerifyTrust-verified result (trust.py)
    ms_signed = (bool(feats.get("is_signed")) and bool(feats.get("signer_microsoft"))
                 and not feats.get("signature_invalid"))

    # ---- 1. signature layer wins
    if sig is not None and sig.hit:
        category, name = split_detail(sig.detail)
        reasons.extend(sig.reasons or [f"Signature match: {name}"])
        if protected:
            reasons.append("File is in a protected system location: automatic action is disabled, review manually")
        return Finding(path=str(path), sha256=sha256, size=size, verdict=Verdict.MALICIOUS,
                       score=max(90.0, float(sig.score)), threat_name=name, category=category,
                       layers=layers, reasons=reasons)

    if yara is not None and yara.hit:
        category, name = split_detail(yara.detail)
        reasons.extend(yara.reasons or [f"YARA rule match: {name}"])
        if protected:
            reasons.append("File is in a protected system location: automatic action is disabled, review manually")
        return Finding(path=str(path), sha256=sha256, size=size, verdict=Verdict.MALICIOUS,
                       score=max(90.0, float(yara.score)), threat_name=name, category=category,
                       layers=layers, reasons=reasons)

    # ---- 2. heuristic + ML agreement
    h = float(heur.score) if heur is not None else 0.0
    m = float(ml.score) / 100.0 if ml is not None else None
    h_vote = heur is not None and h >= t["heuristic_suspicious"]
    m_vote = m is not None and m >= t["ml_suspicious"]

    verdict = Verdict.CLEAN
    if m is None:
        if heur is not None and h >= t["heuristic_alone"]:
            verdict = Verdict.SUSPICIOUS
            reasons.append(f"Heuristic score {h:.0f}/100 is high; no ML opinion for this file (model unavailable or "
                           "not trained for this file type), so the verdict is capped at suspicious")
        elif h_vote:
            reasons.append(f"Heuristic score {h:.0f}/100 noted, but without a second layer it is not flagged")
    elif h_vote and m_vote:
        if h >= t["heuristic_strong"] and m >= t["ml_strong"]:
            verdict = Verdict.MALICIOUS
            reasons.append(f"Heuristic ({h:.0f}/100) and ML ({m * 100:.0f}%) layers strongly agree")
        else:
            verdict = Verdict.SUSPICIOUS
            reasons.append(f"Heuristic ({h:.0f}/100) and ML ({m * 100:.0f}%) layers agree")
    elif h_vote:
        if h >= t["heuristic_alone"]:
            verdict = Verdict.SUSPICIOUS
            reasons.append(f"Heuristic score {h:.0f}/100 is high but ML ({m * 100:.0f}%) disagrees; capped at suspicious")
        else:
            reasons.append(f"Heuristic score {h:.0f}/100 noted, but ML ({m * 100:.0f}%) disagrees")
    elif m_vote:
        if m >= t["ml_alone"]:
            verdict = Verdict.SUSPICIOUS
            reasons.append(f"ML probability {m * 100:.0f}% is very high but heuristics disagree; capped at suspicious")
        else:
            reasons.append(f"ML probability {m * 100:.0f}% noted, but heuristics disagree")

    # ---- 3. false-positive safeguards
    if verdict is not Verdict.CLEAN and (protected or ms_signed):
        before = verdict
        verdict = _downgrade(verdict)
        why = "protected system location" if protected else "verified Microsoft signature"
        reasons.append(f"Downgraded from {before.value} to {verdict.value}: {why}")

    if m is None:
        score = h
    else:
        score = round(0.5 * h + 0.5 * m * 100.0, 1)
    if verdict is Verdict.MALICIOUS:
        score = max(score, 75.0)
    elif verdict is Verdict.SUSPICIOUS:
        score = min(max(score, 40.0), 89.0)
    else:
        score = min(score, 49.0)

    threat_name, category = ("", "")
    if verdict is not Verdict.CLEAN:
        threat_name, category = _threat_name(heur, ml, verdict)
        # explain *why*: the concrete indicators from each layer
        if heur is not None:
            reasons.extend(r for r in heur.reasons if not r.startswith("Safeguard"))
        if ml is not None:
            reasons.extend(ml.reasons)
        if heur is not None:
            reasons.extend(r for r in heur.reasons if r.startswith("Safeguard"))

    return Finding(path=str(path), sha256=sha256, size=size, verdict=verdict, score=float(score),
                   threat_name=threat_name, category=category, layers=layers, reasons=reasons)


__all__ = ["decide", "thresholds", "DEFAULT_THRESHOLDS"]
