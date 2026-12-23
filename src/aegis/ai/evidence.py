"""What leaves the PC: a metadata-only packet. File bytes are added only for an explicit user click."""
from __future__ import annotations

import base64
import os
import re

from ..engine import features as _features
from ..engine import heuristics as _heuristics
from ..engine.pipeline import hash_file

MAX_STRINGS = 60
MAX_STRING_LEN = 80
STRING_SCAN_BYTES = 2 * 1024 * 1024
CONTENT_BYTES = 32 * 1024
MAX_TIMELINE = 60

_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
_INTERESTING = re.compile(r"https?://|\.onion|powershell|cmd\.exe|currentversion|password|wallet|token|cookie|"
                          r"vssadmin|schtasks|\.exe|\.dll|ransom|bitcoin|decrypt|inject|keylog|webhook", re.I)
_USER_DIR = re.compile(r"([a-z]:[\\/]+users[\\/]+)[^\\/\"'\s]+", re.I)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


def redact(text) -> str:
    """Remove the Windows user name and e-mail addresses."""
    return _EMAIL.sub("<email>", _USER_DIR.sub(r"\1<user>", str(text)))


def printable_strings(data: bytes) -> list[str]:
    seen: dict[str, None] = {}
    data = data[:STRING_SCAN_BYTES]
    for rx, enc in ((_ASCII, "ascii"), (_WIDE, "utf-16-le")):
        for n, m in enumerate(rx.finditer(data)):
            if n >= 4000:
                break
            seen.setdefault(redact(m.group().decode(enc, "replace").strip())[:MAX_STRING_LEN], None)
    ordered = sorted(seen, key=lambda s: not _INTERESTING.search(s))  # stable: interesting ones first
    return [s for s in ordered if s][:MAX_STRINGS]


def file_evidence(path: str, *, detection: dict | None = None, include_content: bool = False,
                  settings=None, verify_signature=None) -> tuple[dict, str]:
    """(evidence, sha256). ``detection`` is a detection view; its file may be gone."""
    det = detection or {}
    sha256 = det.get("sha256") or ""
    ev: dict = {"file_name": os.path.basename(path), "location": _features.classify_location(path)}
    if det:
        ev["local_detection"] = {k: det.get(k) for k in ("verdict", "score", "threat_name", "category")}
        ev["local_detection"]["reasons"] = [redact(r)[:200] for r in det.get("reasons") or []][:20]
    if os.path.isfile(path):
        sha256, md5, head, size = hash_file(path, _features.DEFAULT_MAX_BYTES)
        feats = _features.extract(path, data=head, file_size=size)
        kind = _features.file_kind(feats)
        heur = _heuristics.analyze(feats, settings)
        ev.update(md5=md5, size=size, kind=kind,
                  facts={k: v for k, v in feats.items() if v and not k.startswith("in_")},
                  imports=feats.meta.get("suspicious_apis", {}),
                  packer_sections=feats.meta.get("packer_section_names", []),
                  heuristic={"score": heur.score, "reasons": [redact(r)[:200] for r in heur.reasons][:20]})
        if verify_signature and kind == "pe":
            sig = verify_signature(path)
            ev["authenticode"] = {"status": sig.get("status"), "signer": str(sig.get("signer", ""))[:120]}
        if kind in ("pe", "script"):  # never pull text out of documents
            ev["strings"] = printable_strings(head)
        if include_content:
            chunk = head[:CONTENT_BYTES]
            try:
                text, encoding = chunk.decode("utf-8"), "utf-8"
            except UnicodeDecodeError:
                text, encoding = base64.b64encode(chunk).decode(), "base64"
            ev["content"] = {"encoding": encoding, "data": text, "truncated": size > len(chunk)}
    if sha256:
        ev["sha256"] = sha256
    return ev, sha256


def behavior_evidence(raw: dict) -> dict:
    def s(v, n=200) -> str:
        if isinstance(v, dict):  # signer / owner records: only the identifying fields
            v = ", ".join(str(v[k]) for k in ("name", "signer", "publisher", "status") if v.get(k))
        return redact(v if v is not None else "")[:n]

    timeline = [t for t in (raw.get("timeline") or []) if isinstance(t, dict)][-MAX_TIMELINE:]
    out = {k: s(raw.get(k)) for k in ("app", "path", "sha256", "signer", "owner")}
    out["app"] = out["app"] or s(raw.get("app_name") or raw.get("name"))
    out["owner"] = out["owner"] or s(raw.get("owner_software") or raw.get("software"))
    out["timeline"] = [{k: s(t.get(k)) for k in ("time", "action", "target", "why", "severity")} for t in timeline]
    return out
