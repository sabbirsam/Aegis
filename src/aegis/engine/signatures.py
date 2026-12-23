"""Signature layer: hash sets, byte-pattern rules and simple string rules (YARA-like JSON).

Rule files (``*.json``) are loaded from the bundled ``data/rules`` directory first and then from
``config.data_dir()/rules`` (updates / user rules). A later rule with the same ``name`` (or the same
hash) replaces an earlier one; ``"disabled": true`` removes it.

JSON format::

    {
      "version": "2026.11.1",
      "hashes":   [{"sha256": "<hex>", "name": "...", "category": "...", "severity": "high"},
                   {"md5": "<hex>", ...}],
      "patterns": [{"name": "...", "category": "...", "severity": "high",
                    "patterns": ["4D 5A ?? ?? [0-16] 50 45", ...],   # hex, ?? = any byte,
                                                                     # [n-m] = gap of n..m bytes
                    "condition": "all" | "any",
                    "offset": 0,          # optional: pattern must start at this offset
                    "max_offset": 4096,   # optional: only search the first N bytes
                    "min_size": 0, "max_size": 1048576}],
      "strings":  [{"name": "...", "category": "...", "severity": "medium",
                    "strings": ["text", ...], "nocase": true, "condition": "any" | "all",
                    "min_matches": 2}]
    }

The EICAR anti-malware test file is detected by a built-in rule. Its string is assembled at runtime
from fragments so that no source/data file ever contains the contiguous test string (which would make
other security products quarantine Aegis' own sources).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..models import LayerResult

log = logging.getLogger(__name__)

DEFAULT_MAX_SCAN_BYTES = 32 * 1024 * 1024
SEVERITY_SCORE = {"low": 70.0, "medium": 85.0, "high": 100.0, "critical": 100.0}


def _eicar_bytes() -> bytes:
    """Return the standard EICAR test string, built from fragments at runtime."""
    frags = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-", "FILE!$H+H*"]
    return "".join(frags).encode("ascii")


EICAR_RULE_NAME = "EICAR-Test-File"
KNOWN_GOOD = "known-good"   # LayerResult.detail for a known-good hash-store entry
EICAR_CATEGORY = "test-file"


# ----------------------------------------------------------------------------- rule objects
@dataclass
class _Rule:
    name: str
    category: str = "malware"
    severity: str = "high"
    source: str = ""

    @property
    def score(self) -> float:
        return SEVERITY_SCORE.get(self.severity.lower(), 100.0)


@dataclass
class PatternRule(_Rule):
    regexes: list[re.Pattern] = field(default_factory=list)
    condition: str = "all"
    offset: int | None = None
    max_offset: int | None = None
    min_size: int = 0
    max_size: int | None = None

    def matches(self, data: bytes, size: int) -> bool:
        if size < self.min_size or (self.max_size is not None and size > self.max_size):
            return False
        window = data
        if self.max_offset is not None:
            window = data[: self.max_offset + 4096]
        results = []
        for rx in self.regexes:
            if self.offset is not None:
                ok = rx.match(window, self.offset) is not None
            else:
                ok = rx.search(window) is not None
            if ok and self.condition == "any":
                return True
            if not ok and self.condition == "all":
                return False
            results.append(ok)
        return bool(results) and (all(results) if self.condition == "all" else any(results))


@dataclass
class StringRule(_Rule):
    needles: list[bytes] = field(default_factory=list)
    nocase: bool = False
    condition: str = "any"
    min_matches: int = 1

    def matches(self, data: bytes, size: int) -> bool:
        hay = data.lower() if self.nocase else data
        hits = sum(1 for n in self.needles if n in hay)
        if self.condition == "all":
            return bool(self.needles) and hits == len(self.needles)
        return hits >= max(1, self.min_matches)


@dataclass
class HashRule(_Rule):
    digest: str = ""
    algo: str = "sha256"


class EicarRule(_Rule):
    """Built-in EICAR detection (file starts with the test string, optional trailing whitespace,
    total length <= 128 per the EICAR spec; we tolerate leading whitespace/BOM too)."""

    def __init__(self):
        super().__init__(name=EICAR_RULE_NAME, category=EICAR_CATEGORY, severity="high", source="builtin")
        self._needle = _eicar_bytes()

    def matches(self, data: bytes, size: int) -> bool:
        if size > 4096:
            return False
        head = data[:4096].lstrip(b" \t\r\n\x00").removeprefix(b"\xef\xbb\xbf")
        return head.startswith(self._needle) or self._needle in data[:512]


def compile_hex_pattern(text: str) -> re.Pattern:
    """Compile 'DE AD ?? BE [2-4] EF' into a bytes regex. Raises ValueError on bad syntax."""
    s = re.sub(r"\s+", "", text)
    out = []
    i = 0
    while i < len(s):
        if s[i:i + 2] == "??":
            out.append(b".")
            i += 2
        elif s[i] == "[":
            j = s.index("]", i)
            m = re.fullmatch(r"(\d+)(?:-(\d+))?", s[i + 1:j])
            if not m:
                raise ValueError(f"bad jump {s[i:j + 1]!r}")
            lo, hi = m.group(1), m.group(2)
            out.append(b".{%d,%d}" % (int(lo), int(hi)) if hi else b".{%d}" % int(lo))
            i = j + 1
        else:
            pair = s[i:i + 2]
            if len(pair) != 2 or not re.fullmatch(r"[0-9A-Fa-f]{2}", pair):
                raise ValueError(f"bad hex byte {pair!r} in pattern")
            out.append(re.escape(bytes.fromhex(pair)))
            i += 2
    if not out:
        raise ValueError("empty pattern")
    return re.compile(b"".join(out), re.DOTALL)


# ----------------------------------------------------------------------------- database
class SignatureDB:
    def __init__(self, dirs: list[Path] | None = None, *, include_user: bool = True,
                 max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES, hashstore=None):
        """``hashstore``: a :class:`hashstore.HashStore`, or None to use the user's default store
        (``data_dir()/hashes/hashes.sqlite``, only when ``dirs`` is None and ``include_user``; it is
        picked up once it exists), or False for none."""
        self.max_scan_bytes = max_scan_bytes
        self._store = hashstore or None
        self._store_path: Path | None = None
        self._store_checked = 0.0
        if hashstore is None and dirs is None and include_user:
            try:
                from .hashstore import default_path
                self._store_path = default_path()
            except Exception:
                self._store_path = None
        if dirs is None:
            dirs = self.default_dirs(include_user=include_user)
        self.dirs = [Path(d) for d in dirs]
        self.reload()

    @property
    def hashstore(self):
        """The bulk hash store in use (opened lazily once the default file exists), or None."""
        if self._store is not None or self._store_path is None:
            return self._store
        now = time.monotonic()
        if now - self._store_checked < 30:
            return None
        self._store_checked = now
        try:
            if self._store_path.is_file():
                from .hashstore import HashStore
                self._store = HashStore(self._store_path)
        except Exception as exc:  # a broken store must never break scanning
            log.warning("hash store unavailable: %s", exc)
        return self._store

    @staticmethod
    def default_dirs(include_user: bool = True) -> list[Path]:
        from .. import config
        dirs = [config.bundled_data_dir() / "rules"]
        if include_user:
            try:
                dirs.append(config.data_dir() / "rules")
            except OSError:
                pass
        return dirs

    # -- loading
    def reload(self) -> None:
        self.hashes: dict[str, HashRule] = {}
        self.patterns: dict[str, PatternRule] = {}
        self.strings: dict[str, StringRule] = {}
        self.versions: list[str] = []
        self.errors: list[str] = []
        self.builtin = [EicarRule()]
        for d in self.dirs:
            if not d.is_dir():
                continue
            for f in sorted(d.glob("*.json")):
                self.load_file(f)

    def load_file(self, path: Path) -> None:
        try:
            doc = json.loads(Path(path).read_text("utf-8"))
        except (OSError, ValueError) as exc:
            self.errors.append(f"{path}: {exc}")
            log.warning("signature file %s unreadable: %s", path, exc)
            return
        self.load_dict(doc, source=str(path))

    def load_dict(self, doc: dict, source: str = "inline") -> None:
        if not isinstance(doc, dict):
            self.errors.append(f"{source}: root must be an object")
            return
        if doc.get("version"):
            self.versions.append(str(doc["version"]))
        for h in doc.get("hashes", []) or []:
            try:
                for algo in ("sha256", "md5"):
                    if h.get(algo):
                        digest = str(h[algo]).lower().strip()
                        if h.get("disabled"):
                            self.hashes.pop(digest, None)
                            continue
                        self.hashes[digest] = HashRule(
                            name=h.get("name", f"Hash.{digest[:12]}"), category=h.get("category", "malware"),
                            severity=h.get("severity", "high"), source=source, digest=digest, algo=algo)
            except Exception as exc:
                self.errors.append(f"{source}: hash entry {h!r}: {exc}")
        for r in doc.get("patterns", []) or []:
            name = r.get("name")
            if not name:
                self.errors.append(f"{source}: pattern rule without name")
                continue
            if r.get("disabled"):
                self.patterns.pop(name, None)
                continue
            try:
                pats = r.get("patterns") or ([r["hex"]] if r.get("hex") else [])
                self.patterns[name] = PatternRule(
                    name=name, category=r.get("category", "malware"), severity=r.get("severity", "high"),
                    source=source, regexes=[compile_hex_pattern(p) for p in pats],
                    condition=str(r.get("condition", "all")).lower(), offset=r.get("offset"),
                    max_offset=r.get("max_offset"), min_size=int(r.get("min_size", 0)),
                    max_size=r.get("max_size"))
                if not pats:
                    raise ValueError("no patterns")
            except Exception as exc:
                self.patterns.pop(name, None)
                self.errors.append(f"{source}: pattern rule {name!r}: {exc}")
        for r in doc.get("strings", []) or []:
            name = r.get("name")
            if not name:
                self.errors.append(f"{source}: string rule without name")
                continue
            if r.get("disabled"):
                self.strings.pop(name, None)
                continue
            nocase = bool(r.get("nocase", False))
            needles = [s.encode("utf-8") for s in r.get("strings", []) if s]
            needles += [bytes.fromhex(re.sub(r"\s+", "", s)) for s in r.get("strings_hex", []) if s]
            if nocase:
                needles = [n.lower() for n in needles]
            if not needles:
                self.errors.append(f"{source}: string rule {name!r} has no strings")
                continue
            self.strings[name] = StringRule(
                name=name, category=r.get("category", "malware"), severity=r.get("severity", "medium"),
                source=source, needles=needles, nocase=nocase,
                condition=str(r.get("condition", "any")).lower(), min_matches=int(r.get("min_matches", 1)))

    @property
    def version(self) -> str:
        return max(self.versions) if self.versions else "builtin"

    @property
    def rule_count(self) -> int:
        return len(self.hashes) + len(self.patterns) + len(self.strings) + len(self.builtin)

    # -- matching
    def match(self, target: str | os.PathLike | bytes, sha256: str | None = None, *,
              md5: str | None = None, size: int | None = None) -> LayerResult:
        """Match a path or a bytes buffer. ``sha256``/``md5`` of the *whole* file may be passed
        (the pipeline computes them while streaming); otherwise they are computed from the buffer
        when it is the complete file."""
        try:
            if isinstance(target, (bytes, bytearray, memoryview)):
                data = bytes(target)
                total = size if size is not None else len(data)
            else:
                total = os.path.getsize(target)
                with open(target, "rb") as fh:
                    data = fh.read(min(total, self.max_scan_bytes))
                if size is not None:
                    total = size
        except OSError as exc:
            return LayerResult(name="signature", detail=f"error: {exc}", reasons=[f"Could not read file: {exc}"])

        complete = len(data) >= total
        if sha256 is None and complete:
            sha256 = hashlib.sha256(data).hexdigest()
        if md5 is None and complete and any(h.algo == "md5" for h in self.hashes.values()):
            md5 = hashlib.md5(data, usedforsecurity=False).hexdigest()

        for digest in (sha256, md5):
            if digest and digest.lower() in self.hashes:
                rule = self.hashes[digest.lower()]
                return self._hit(rule, f"{rule.algo.upper()} hash matches known threat '{rule.name}'")
        store = self.hashstore if sha256 else None
        if store is not None:
            known = store.lookup(sha256.lower())
            if known is not None:
                kind, name = known
                if kind == "bad":
                    rule = HashRule(name=name or "Known-Malware", category="malware", severity="high",
                                    source="hashstore", digest=sha256.lower())
                    return self._hit(rule, f"SHA256 hash is in the known-malware hash list ('{rule.name}')")
                if kind == "good":
                    return LayerResult(name="signature", score=0.0, hit=False, detail=KNOWN_GOOD,
                                       reasons=["File is in the known-good hash list"])
        for rule in self.builtin:
            if rule.matches(data, total):
                return self._hit(rule, "File is the EICAR anti-malware test file (harmless test signature)")
        for rule in self.patterns.values():
            try:
                if rule.matches(data, total):
                    return self._hit(rule, f"Byte pattern rule '{rule.name}' matched")
            except Exception as exc:  # a broken user rule must never break scanning
                log.debug("pattern rule %s failed: %s", rule.name, exc)
        for rule in self.strings.values():
            if rule.matches(data, total):
                return self._hit(rule, f"String rule '{rule.name}' matched")
        return LayerResult(name="signature", score=0.0, hit=False, detail="",
                           reasons=[])

    @staticmethod
    def _hit(rule: _Rule, reason: str) -> LayerResult:
        return LayerResult(
            name="signature", score=rule.score, hit=True,
            detail=f"{rule.category}/{rule.name}",
            reasons=[f"{reason} [category: {rule.category}, severity: {rule.severity}]"])


def split_detail(detail: str) -> tuple[str, str]:
    """Inverse of the ``LayerResult.detail`` encoding used for hits: 'category/name'."""
    if "/" in detail:
        cat, name = detail.split("/", 1)
        return cat, name
    return "malware", detail


__all__ = ["SignatureDB", "compile_hex_pattern", "split_detail", "EICAR_RULE_NAME", "EICAR_CATEGORY", "KNOWN_GOOD"]
