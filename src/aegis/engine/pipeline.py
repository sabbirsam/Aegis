"""Single-file analysis pipeline used by the scanner and the real-time monitor.

    finding = analyze_file(path, settings)            # default rule DB + model, cached

Steps: exclusions -> size limit -> streaming SHA-256/MD5 (+ head buffer) -> hash exclusions ->
signature layer (JSON rules + bulk hash store) -> feature extraction -> content analysers (Office, PDF,
LNK, script deobfuscation; ``content.py``) -> YARA-X rules -> archive members (``unpack.py``; each
member goes through the same steps, recursively and within limits) -> heuristic layer -> ML layer ->
verdict. A threat inside an archive is reported on the outer file, with the member chain
("archive.zip > inner.exe") in the reasons. The file is only
ever read, never executed. Any unexpected failure yields a ``Verdict.ERROR`` finding instead of an
exception.
"""
from __future__ import annotations

import fnmatch
import hashlib
import io
import logging
import os
import threading
from dataclasses import dataclass

from ..models import Finding, LayerResult, Verdict
from . import content as _content
from . import features as _features
from . import heuristics as _heuristics
from . import unpack as _unpack
from . import yara_rules as _yara
from .ml import MLModel, get_default_model
from .signatures import DEFAULT_MAX_SCAN_BYTES, KNOWN_GOOD, SignatureDB
from .verdict import _setting, decide

log = logging.getLogger(__name__)

CHUNK = 1024 * 1024
FEATURE_MAX_BYTES = _features.DEFAULT_MAX_BYTES

_lock = threading.Lock()
_default_sigdb: SignatureDB | None = None


def get_default_sigdb(reload: bool = False) -> SignatureDB:
    global _default_sigdb
    with _lock:
        if _default_sigdb is None or reload:
            _default_sigdb = SignatureDB()
        return _default_sigdb


def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(str(p)))


def is_excluded_path(path: str, settings) -> str | None:
    """Return the matching exclusion (path/pattern/extension) or None."""
    np_ = _norm(path)
    for ex in _setting(settings, "exclusions.paths", []) or []:
        if not ex:
            continue
        ne = _norm(os.path.expandvars(str(ex)))
        if any(c in str(ex) for c in "*?["):
            if fnmatch.fnmatch(np_, ne):
                return str(ex)
        elif np_ == ne or np_.startswith(ne.rstrip("\\/") + os.sep):
            return str(ex)
    ext = os.path.splitext(np_)[1].lower()
    for e in _setting(settings, "exclusions.extensions", []) or []:
        e = str(e).lower().strip()
        if e and ext == (e if e.startswith(".") else "." + e):
            return str(e)
    return None


def hash_file(path: str, head_bytes: int = DEFAULT_MAX_SCAN_BYTES) -> tuple[str, str, bytes, int]:
    """Stream the file once: (sha256, md5, first ``head_bytes`` bytes, total size read)."""
    sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    head = bytearray()
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            sha.update(chunk)
            md5.update(chunk)
            if len(head) < head_bytes:
                head += chunk[: head_bytes - len(head)]
            total += len(chunk)
    return sha.hexdigest(), md5.hexdigest(), bytes(head), total


def _info(path: str, size: int, reason: str, sha256: str = "") -> Finding:
    return Finding(path=path, sha256=sha256, size=size, verdict=Verdict.CLEAN, score=0.0, reasons=[reason])


def analyze_file(path: str | os.PathLike, settings=None, sigdb: SignatureDB | None = None,
                 model: MLModel | None = None, *, use_ml: bool | None = None,
                 use_heuristics: bool | None = None) -> Finding:
    """Analyse one file and return a :class:`Finding` (never raises for file problems)."""
    path = str(path)
    try:
        return _analyze(path, settings, sigdb, model, use_ml, use_heuristics)
    except Exception as exc:  # last-resort guard: a scanner must keep going
        log.exception("analysis failed for %s", path)
        return Finding(path=path, verdict=Verdict.ERROR, reasons=[f"Analysis error: {exc}"])


def _analyze(path, settings, sigdb, model, use_ml, use_heuristics) -> Finding:
    excl = is_excluded_path(path, settings)
    if excl:
        return _info(path, 0, f"Excluded by user setting ({excl})")
    try:
        if not os.path.isfile(path):
            return Finding(path=path, verdict=Verdict.ERROR, reasons=["Not a regular file or does not exist"])
        size = os.path.getsize(path)
    except OSError as exc:
        return Finding(path=path, verdict=Verdict.ERROR, reasons=[f"Cannot access file: {exc}"])

    max_mb = _setting(settings, "scan.max_file_mb", 100)
    try:
        max_bytes = int(float(max_mb) * 1024 * 1024) if max_mb else 0
    except (TypeError, ValueError):
        max_bytes = 100 * 1024 * 1024
    if max_bytes and size > max_bytes:
        return _info(path, size, f"Skipped: file larger than the {max_mb} MB scan limit")
    if size == 0:
        return _info(path, 0, "Empty file")

    try:
        sha256, md5, head, total = hash_file(path)
    except OSError as exc:  # locked / permission denied
        return Finding(path=path, size=size, verdict=Verdict.ERROR, reasons=[f"Cannot read file: {exc}"])

    excluded_hashes = {str(h).lower() for h in (_setting(settings, "exclusions.hashes", []) or [])}
    if sha256 in excluded_hashes:
        return _info(path, total, "Excluded by user setting (hash allowlist)", sha256)

    sigdb = sigdb or get_default_sigdb()
    sig = sigdb.match(head, sha256, md5=md5, size=total)
    location = _features.classify_location(path)
    if sig.hit:
        return decide(path, sha256, sig, None, None, settings, location, size=total)
    if sig.detail == KNOWN_GOOD:
        return Finding(path=path, sha256=sha256, size=total, verdict=Verdict.CLEAN, score=0.0,
                       layers={"signature": sig}, reasons=list(sig.reasons))

    if use_heuristics is None:
        use_heuristics = bool(_setting(settings, "scan.heuristics", True))
    if use_ml is None:
        use_ml = bool(_setting(settings, "protection.ml", True))
    ctx = _Ctx(settings=settings, sigdb=sigdb, model=model, use_ml=use_ml, use_heuristics=use_heuristics,
               location=location, archives=bool(_setting(settings, "scan.scan_archives", True)))

    def open_outer():
        return open(path, "rb")

    finding = _analyze_content(path, path, os.path.basename(path), head, total, sha256, sig, ctx, open_outer,
                               verify_signature=True, depth=0)
    if ctx.budget is not None:
        finding.reasons.extend(n for n in ctx.budget.notes if n not in finding.reasons)
    return finding


# ----------------------------------------------------------------------------- content + containers
_RANK = {Verdict.CLEAN: 0, Verdict.SUSPICIOUS: 1, Verdict.MALICIOUS: 2}


@dataclass
class _Ctx:
    settings: object
    sigdb: SignatureDB
    model: MLModel | None
    use_ml: bool
    use_heuristics: bool
    location: str
    archives: bool = True
    budget: _unpack.Budget | None = None


def _add_signal(feats, key: str, text: str, mult: float = 1.0, tag: str | None = None) -> None:
    sig = {"key": key, "text": text, "mult": mult}
    if tag:
        sig["tag"] = tag
    feats.meta.setdefault("signals", []).append(sig)


def _analyze_content(finding_path: str, pseudo_path: str, label: str, data: bytes, total: int, sha256: str,
                     sig: LayerResult, ctx: _Ctx, open_container, *, verify_signature: bool,
                     depth: int) -> Finding:
    """Features -> content analysers -> YARA -> archive members -> heuristics -> ML -> verdict."""
    feats = _features.extract(pseudo_path, FEATURE_MAX_BYTES, data=data[:FEATURE_MAX_BYTES], file_size=total,
                              verify_signature=verify_signature)
    notes: list[str] = []
    derived: list[tuple[str, bytes]] = []
    try:
        derived = _content.analyze(pseudo_path, data, feats, ctx.settings)
    except Exception as exc:  # a parser bug must never stop the scan
        log.debug("content analysis failed for %s", label, exc_info=True)
        notes.append(f"Content analysis error ({exc.__class__.__name__}); file only partly analysed")
    notes.extend(feats.meta.get("notes", []) or [])

    yres = None
    try:
        yres = _yara.scan(data, derived, ctx.settings)
    except Exception as exc:
        log.debug("YARA scan failed for %s", label, exc_info=True)
        notes.append(f"YARA rules could not run ({exc.__class__.__name__})")
    if yres is not None:
        if yres.hit:
            f = decide(finding_path, sha256, sig, None, None, ctx.settings, ctx.location, size=total,
                       yara=yres.layer)
            f.reasons.extend(notes)
            return f
        for m in yres.soft:
            _add_signal(feats, "yara", m.text, mult=m.score, tag=m.tag)

    worst: Finding | None = None
    kind = _unpack.detect(data[:4096], pseudo_path) if ctx.archives else None
    if kind and not (kind == "zip" and feats.get("is_document")):
        worst = _scan_container(kind, label, pseudo_path, open_container, feats, ctx, depth)

    heur = _heuristics.analyze(feats, ctx.settings) if ctx.use_heuristics else None
    ml: LayerResult | None = None
    if ctx.use_ml:
        model = ctx.model or get_default_model()
        ml = model.layer_result(feats)
    f = decide(finding_path, sha256, sig, heur, ml, ctx.settings, ctx.location, features=feats, size=total,
               yara=yres.layer if yres is not None and yres.matches else None)
    if worst is not None and _RANK.get(worst.verdict, 0) > _RANK.get(f.verdict, 0):
        f = _merge_member(f, worst)
    f.reasons.extend(n for n in notes if n not in f.reasons)
    return f


def _scan_container(kind: str, label: str, pseudo_path: str, open_container, feats, ctx: _Ctx,
                    depth: int) -> Finding | None:
    if ctx.budget is None:
        ctx.budget = _unpack.Budget(_unpack.Limits.from_settings(ctx.settings))
    budget = ctx.budget
    if depth >= budget.limits.max_depth:
        budget.note(f"{label}: nested deeper than {budget.limits.max_depth} levels; not scanned")
        return None
    enc_before, exec_before, bomb_before = len(budget.encrypted), len(budget.encrypted_exec), len(budget.bomb)
    worst: Finding | None = None
    try:
        with open_container() as fh:
            for member in _unpack.iter_members(kind, fh, label, budget):
                mf = _analyze_member(member, label, pseudo_path, ctx, depth + 1)
                if worst is None or _RANK.get(mf.verdict, 0) > _RANK.get(worst.verdict, 0):
                    worst = mf
                if worst.verdict is Verdict.MALICIOUS:
                    break  # enough to act on the outer file
    except _unpack.BudgetExceeded:
        pass
    except OSError as exc:
        budget.note(f"{label}: could not be read for unpacking ({exc.__class__.__name__})")
    except Exception as exc:  # defensive: unpacking problems never cost the outer file its verdict
        log.debug("unpacking failed for %s", label, exc_info=True)
        budget.note(f"{label}: unpacking error ({exc.__class__.__name__}); not fully scanned")
    enc_exec = budget.encrypted_exec[exec_before:]
    enc = budget.encrypted[enc_before:]
    if enc_exec:
        _add_signal(feats, "archive_encrypted_exec",
                    f"Password-protected archive hides executable content that cannot be inspected "
                    f"({', '.join(enc_exec[:3])})", tag="Encrypted")
    elif enc:
        budget.note(f"Encrypted content could not be inspected: {', '.join(enc[:3])}")
    bombs = budget.bomb[bomb_before:]
    if bombs:
        name, ratio = max(bombs, key=lambda b: b[1])
        # 100:1 stops unpacking; only an extreme ratio (typical of crafted bombs) is flagged on its own
        _add_signal(feats, "archive_bomb", f"Archive expands to an abnormal size (possible decompression bomb: "
                                           f"{name}, over {ratio:.0f}:1)", tag="Bomb",
                    mult=1.0 if ratio >= 500 else 0.5)
    return worst


def _analyze_member(member: _unpack.Member, parent_label: str, parent_pseudo: str, ctx: _Ctx,
                    depth: int) -> Finding:
    shown = f"{parent_label} > {member.name}"
    data = member.data
    try:
        sha = hashlib.sha256(data).hexdigest()
        md5 = hashlib.md5(data, usedforsecurity=False).hexdigest() if member.complete else None
        sig = ctx.sigdb.match(data[: ctx.sigdb.max_scan_bytes], sha if member.complete else None, md5=md5,
                              size=len(data))
        if sig.hit:
            return decide(shown, sha, sig, None, None, ctx.settings, ctx.location, size=len(data))
        if sig.detail == KNOWN_GOOD:
            return Finding(path=shown, sha256=sha, size=len(data), verdict=Verdict.CLEAN)
        pseudo = os.path.join(os.path.dirname(parent_pseudo), os.path.basename(member.name))
        return _analyze_content(shown, pseudo, shown, data, len(data), sha, sig, ctx, lambda: io.BytesIO(data),
                                verify_signature=False, depth=depth)
    except Exception as exc:
        log.debug("member analysis failed for %s", shown, exc_info=True)
        return Finding(path=shown, verdict=Verdict.CLEAN, reasons=[f"{shown}: analysis error ({exc})"])


def _merge_member(outer: Finding, member: Finding) -> Finding:
    chain, inner = member.path, list(member.reasons)
    deeper = member.layers.get("archive")
    if deeper is not None and inner and inner[0].startswith("Threat found inside the archive"):
        chain, inner = deeper.detail, list(deeper.reasons)  # nested archive: report the deepest member
    reasons = [f"Threat found inside the archive: {chain}"] + [f"{chain}: {r}" for r in inner]
    layers = dict(outer.layers)
    layers["archive"] = LayerResult(name="archive", score=member.score, hit=member.verdict is Verdict.MALICIOUS,
                                    detail=chain, reasons=inner)
    return Finding(path=outer.path, sha256=outer.sha256, size=outer.size, verdict=member.verdict,
                   score=member.score, threat_name=member.threat_name, category=member.category,
                   layers=layers, reasons=reasons)


__all__ = ["analyze_file", "get_default_sigdb", "hash_file", "is_excluded_path"]
