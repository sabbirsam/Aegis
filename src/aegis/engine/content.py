"""Content analysers dispatcher: picks the analysers for one file by its bytes (gated by kind, so
ordinary files pay only for a few ``startswith`` checks).

``analyze(path, data, feats, settings)`` adds heuristic signals to ``feats.meta["signals"]``, sets the
``is_lnk`` / ``is_pdf`` / ``is_document`` kind flags, merges features revealed by deobfuscation, and
returns *derived* buffers ``[(label, bytes)]`` (macro source, decoded scripts, PDF JavaScript,
shortcut command lines) for the YARA layer. Each analyser is isolated: an exception is caught and
reported in ``feats.meta["notes"]``; the file still gets a verdict.
"""
from __future__ import annotations

import logging
import os

from . import deobfuscate as _deob
from . import documents as _docs
from . import lnk as _lnk
from .features import FeatureDict, SCRIPT_EXTENSIONS, _script_features

log = logging.getLogger(__name__)

OFFICE_EXTENSIONS = {".doc", ".dot", ".docx", ".docm", ".dotm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlam", ".xla",
                     ".ppt", ".pptx", ".pptm", ".potm", ".ppsm", ".rtf", ".pub", ".vsd", ".vsdm", ".msg"}
_SCRIPT_FEATURES = ("download_exec", "download_only", "hidden_window", "encoded_command")


def _note(feats, text: str) -> None:
    notes = feats.meta.setdefault("notes", [])
    if text not in notes:
        notes.append(text)


def _add(feats, signals: list[dict]) -> None:
    feats.meta.setdefault("signals", []).extend(signals)


def analyze(path: str, data: bytes, feats, settings=None) -> list[tuple[str, bytes]]:
    derived: list[tuple[str, bytes]] = []
    if feats.get("is_pe") or not data:
        return derived
    ext = os.path.splitext(path)[1].lower()

    # ---- Windows shortcut
    if _lnk.is_lnk(data):
        feats["is_lnk"] = 1.0
        try:
            sc = _lnk.parse(data)
            feats.meta["lnk_target"] = sc.command_line[:500]
            _add(feats, _lnk.signals(sc))
            if sc.command_line:
                derived.append(("shortcut command line", sc.command_line.encode("utf-8", "replace")))
                derived += _deobfuscate_into(feats, sc.command_line, "shortcut command line")
        except Exception as exc:
            log.debug("LNK analysis failed", exc_info=True)
            _note(feats, f"Shortcut analysis error ({exc.__class__.__name__})")
        return derived

    # ---- documents
    dkind = None
    if data.startswith((_docs.OLE_MAGIC, b"{\\rt", b"PK\x03\x04")) or b"%PDF-" in data[:1024]:
        dkind = _docs.kind_of(data, ext)
    if dkind == "pdf":
        feats["is_pdf"] = 1.0
        _run(feats, derived, lambda: _docs.analyze_pdf(data), "PDF")
        for label, buf in list(derived):
            if label == "PDF JavaScript":
                derived += _deobfuscate_into(feats, _deob.to_text(buf), "PDF JavaScript", script_kind=False)
        return derived
    if dkind in ("ole", "ooxml", "rtf"):
        if dkind == "ole" and ext not in OFFICE_EXTENSIONS and not _ole_is_office(data):
            return derived  # MSI, thumbs.db, ... : not a document
        feats["is_document"] = 1.0
        _run(feats, derived, lambda: _docs.analyze_office(data, dkind), "Office document")
        for label, buf in list(derived):
            if label == "VBA macro source":
                derived += _deobfuscate_into(feats, _deob.to_text(buf), "VBA macro", script_kind=False)
        return derived

    # ---- scripts (by extension, as features.py decided) and HTA/WSF blocks
    if feats.get("is_script") or ext in SCRIPT_EXTENSIONS:
        try:
            derived += _deobfuscate_into(feats, _deob.to_text(data), "script")
        except Exception as exc:
            log.debug("deobfuscation failed", exc_info=True)
            _note(feats, f"Script decoding error ({exc.__class__.__name__})")
    return derived


def _ole_is_office(data: bytes) -> bool:
    head = data[:512 * 1024]
    return any(m in head for m in (b"W\x00o\x00r\x00d\x00D\x00o\x00c\x00", b"W\x00o\x00r\x00k\x00b\x00o\x00o\x00k\x00",
                                   b"P\x00o\x00w\x00e\x00r\x00P\x00o\x00i\x00n\x00t\x00",
                                   b"_\x00V\x00B\x00A\x00_\x00P\x00R\x00O\x00J\x00E\x00C\x00T\x00",
                                   b"\x01\x00O\x00l\x00e\x001\x000\x00N\x00a\x00t\x00i\x00v\x00e\x00"))


def _run(feats, derived, fn, what: str) -> None:
    try:
        signals, more, notes = fn()
    except Exception as exc:
        log.debug("%s analysis failed", what, exc_info=True)
        _note(feats, f"{what} analysis error ({exc.__class__.__name__}); file only partly analysed")
        return
    _add(feats, signals)
    derived += more
    for n in notes:
        _note(feats, n)


def _deobfuscate_into(feats, text: str, label: str, script_kind: bool = True) -> list[tuple[str, bytes]]:
    """Deobfuscate ``text``; when that reveals behaviour the raw text hid, merge it into ``feats``."""
    decoded, used = _deob.deobfuscate(text)
    if not used or decoded == text:
        return []
    raw = decoded.encode("utf-8", "replace")
    tmp = FeatureDict()
    _script_features(raw, tmp)
    revealed = [k for k in _SCRIPT_FEATURES if tmp.get(k) and not feats.get(k)]
    if script_kind:
        for k in revealed:
            feats[k] = tmp[k]
        if feats.get("download_exec"):
            feats["download_only"] = 0.0
    if revealed:
        what = {"download_exec": "download-and-run", "download_only": "download", "hidden_window": "hidden window",
                "encoded_command": "encoded command"}
        feats.meta.setdefault("signals", []).append({
            "key": "decoded_payload", "tag": "Obfuscated",
            "text": f"Decoding the {label} ({', '.join(used[:3])}) revealed hidden "
                    f"{', '.join(what[k] for k in revealed)} commands"})
    return [(f"decoded {label}", raw[: _deob.MAX_OUTPUT])]


__all__ = ["analyze", "OFFICE_EXTENSIONS"]
