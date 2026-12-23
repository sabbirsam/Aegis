"""YARA-X rule layer.

Rule sources (``*.yar`` / ``*.yara``):

1. bundled ``data/rules/yara/`` (shipped, curated),
2. ``data_dir()/rules/yara/**`` (user rules and downloaded community rules).

Each file is compiled on its own first; a file that fails (YARA-X is not 100 % compatible with
classic YARA) is skipped and listed in :attr:`RuleSet.errors` instead of breaking the whole set.
The working files are then compiled together (one namespace per file) and the result is cached in
``data_dir()/cache/yara-<key>.bin`` with ``Rules.serialize_into``; the key covers every file's
path, size and mtime plus the YARA-X version. Only caches written by Aegis itself are loaded.

Verdict tiers (see ``verdict.decide``):

* meta ``confidence = "high"`` -> counts like a signature hit (MALICIOUS),
* any other match adds its meta ``score`` (default 20) to the heuristic score (capped).

Meta keys read: ``score``, ``confidence``, ``category``, ``threat_name``, ``description``,
``author``, ``tag`` (heuristic family, e.g. ``Downloader``).
"""
from __future__ import annotations

import hashlib
import io
import logging
import os
import threading
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from ..models import LayerResult

log = logging.getLogger(__name__)

try:
    import yara_x as _yx
except Exception:  # pragma: no cover - optional dependency
    _yx = None

YARAFORGE_CORE_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
SCAN_TIMEOUT_S = 5
DEFAULT_SOFT_SCORE = 20.0
MAX_DERIVED_BYTES = 4 * 1024 * 1024
RULE_EXTENSIONS = (".yar", ".yara")


@dataclass
class YaraMatch:
    rule: str
    namespace: str
    score: float
    confidence: str
    category: str
    threat_name: str
    description: str
    author: str
    tag: str | None
    where: str = ""          # "" = the file itself, else the derived content's label

    @property
    def text(self) -> str:
        what = self.description or self.rule
        src = f" in {self.where}" if self.where else ""
        by = f", rule by {self.author}" if self.author else ""
        return f"YARA rule {self.rule}{src}: {what}{by}"


@dataclass
class YaraResult:
    matches: list[YaraMatch] = field(default_factory=list)

    @property
    def hard(self) -> list[YaraMatch]:
        return [m for m in self.matches if m.confidence == "high"]

    @property
    def soft(self) -> list[YaraMatch]:
        return [m for m in self.matches if m.confidence != "high"]

    @property
    def hit(self) -> bool:
        return bool(self.hard)

    @property
    def layer(self) -> LayerResult:
        if self.hard:
            m = self.hard[0]
            return LayerResult(name="yara", score=100.0, hit=True, detail=f"{m.category}/{m.threat_name}",
                               reasons=[m.text + f" [category: {m.category}, high confidence]"])
        score = min(100.0, sum(m.score for m in self.soft))
        return LayerResult(name="yara", score=score, hit=False, detail=",".join(m.rule for m in self.soft),
                           reasons=[m.text for m in self.soft])


def _meta(rule) -> dict:
    try:
        return {str(k): v for k, v in rule.metadata}
    except Exception:
        return {}


def _to_match(rule, where: str) -> YaraMatch:
    md = _meta(rule)
    try:
        score = float(md.get("score", DEFAULT_SOFT_SCORE))
    except (TypeError, ValueError):
        score = DEFAULT_SOFT_SCORE
    conf = str(md.get("confidence", "")).lower()
    return YaraMatch(rule=rule.identifier, namespace=rule.namespace, score=max(0.0, min(100.0, score)),
                     confidence=conf, category=str(md.get("category", "malware")),
                     threat_name=str(md.get("threat_name") or rule.identifier),
                     description=str(md.get("description", ""))[:200], author=str(md.get("author", ""))[:80],
                     tag=(str(md["tag"]) if md.get("tag") else None), where=where)


# ----------------------------------------------------------------------------- rule set
class RuleSet:
    def __init__(self, dirs: list[Path] | None = None, *, cache_dir: Path | None = None, use_cache: bool = True):
        self.dirs = [Path(d) for d in (dirs if dirs is not None else default_dirs())]
        self.cache_dir = cache_dir
        self.use_cache = use_cache
        self.errors: list[str] = []
        self.files: list[Path] = []
        self.rules = None
        self._local = threading.local()
        self._load()

    # -- loading
    def _rule_files(self) -> list[Path]:
        out: list[Path] = []
        for d in self.dirs:
            if not d.is_dir():
                continue
            for p in sorted(d.rglob("*")):
                if p.suffix.lower() in RULE_EXTENSIONS and p.is_file():
                    out.append(p)
        return out

    def _key(self, files: list[Path]) -> str:
        h = hashlib.sha256(str(getattr(_yx, "__version__", "yara-x")).encode())
        for p in files:
            try:
                st = p.stat()
                h.update(f"{p}|{st.st_size}|{st.st_mtime_ns}\n".encode("utf-8", "replace"))
            except OSError:
                pass
        return h.hexdigest()[:32]

    def _cache_path(self, key: str) -> Path | None:
        d = self.cache_dir
        if d is None:
            try:
                from .. import config
                d = config.data_dir() / "cache"
            except Exception:
                return None
        return Path(d) / f"yara-{key}.bin"

    def _load(self) -> None:
        if _yx is None:
            self.errors.append("yara-x is not installed; YARA rules are disabled")
            return
        files = self._rule_files()
        if not files:
            return
        key = self._key(files)
        cache = self._cache_path(key) if self.use_cache else None
        if cache is not None and cache.is_file():
            try:
                with open(cache, "rb") as fh:
                    self.rules = _yx.Rules.deserialize_from(fh)
                self.files = files
                meta = cache.with_suffix(".errors")
                if meta.is_file():
                    self.errors = [ln for ln in meta.read_text("utf-8").splitlines() if ln]
                return
            except Exception as exc:  # stale/corrupt cache: rebuild
                log.debug("YARA cache unusable (%s); recompiling", exc)
        good: list[tuple[Path, str]] = []
        for p in files:
            try:
                src = p.read_text("utf-8", errors="replace")
                c = _yx.Compiler()
                c.add_source(src, origin=str(p))
                c.build()
                good.append((p, src))
            except Exception as exc:
                self.errors.append(f"{p.name}: {str(exc).splitlines()[0][:200] if str(exc) else exc.__class__.__name__}")
        if not good:
            return
        c = _yx.Compiler()
        used: set[str] = set()
        for p, src in good:
            ns = "".join(ch if ch.isalnum() else "_" for ch in p.stem) or "rules"
            base, i = ns, 1
            while ns in used:
                i += 1
                ns = f"{base}_{i}"
            used.add(ns)
            c.new_namespace(ns)
            try:
                c.add_source(src, origin=str(p))
            except Exception as exc:  # pragma: no cover - compiled alone, so unlikely together
                self.errors.append(f"{p.name}: {exc}")
        try:
            self.rules = c.build()
        except Exception as exc:  # pragma: no cover
            self.errors.append(f"build failed: {exc}")
            return
        self.files = [p for p, _ in good]
        if cache is not None:
            try:
                cache.parent.mkdir(parents=True, exist_ok=True)
                tmp = cache.with_suffix(".tmp")
                with open(tmp, "wb") as fh:
                    self.rules.serialize_into(fh)
                os.replace(tmp, cache)
                cache.with_suffix(".errors").write_text("\n".join(self.errors), "utf-8")
                for old in cache.parent.glob("yara-*.bin"):
                    if old != cache:
                        try:
                            old.unlink()
                            old.with_suffix(".errors").unlink(missing_ok=True)
                        except OSError:
                            pass
            except OSError as exc:
                log.debug("could not write YARA cache: %s", exc)

    @property
    def available(self) -> bool:
        return self.rules is not None

    # -- scanning
    def _scanner(self):
        sc = getattr(self._local, "scanner", None)
        if sc is None:
            sc = _yx.Scanner(self.rules)
            sc.set_timeout(SCAN_TIMEOUT_S)
            self._local.scanner = sc
        return sc

    def scan(self, data: bytes, derived: list[tuple[str, bytes]] | None = None) -> YaraResult:
        res = YaraResult()
        if not self.available:
            return res
        seen: set[str] = set()
        sc = self._scanner()
        buffers = [("", data)] + [(lbl, buf[:MAX_DERIVED_BYTES]) for lbl, buf in (derived or []) if buf]
        for where, buf in buffers:
            try:
                results = sc.scan(buf)
            except Exception as exc:  # timeout or engine error on this buffer only
                log.debug("YARA scan error: %s", exc)
                continue
            for rule in results.matching_rules:
                key = f"{rule.namespace}.{rule.identifier}"
                if key in seen:
                    continue
                seen.add(key)
                res.matches.append(_to_match(rule, where))
        return res


def default_dirs() -> list[Path]:
    from .. import config
    dirs = [config.bundled_data_dir() / "rules" / "yara"]
    try:
        dirs.append(config.data_dir() / "rules" / "yara")
    except OSError:
        pass
    return dirs


_lock = threading.Lock()
_default: RuleSet | None = None


def get_default_rules(reload: bool = False) -> RuleSet:
    global _default
    with _lock:
        if _default is None or reload:
            _default = RuleSet()
        return _default


def scan(data: bytes, derived: list[tuple[str, bytes]] | None = None, settings=None,
         rules: RuleSet | None = None) -> YaraResult | None:
    """Scan ``data`` (and decoded/derived buffers). None when YARA is disabled or has no rules."""
    from .verdict import _setting
    if not _setting(settings, "engine.yara", True):
        return None
    rs = rules or get_default_rules()
    if not rs.available:
        return None
    return rs.scan(data, derived)


# ----------------------------------------------------------------------------- community rules
def download_community_rules(dest: Path | None = None, *, http_get=None, url: str = YARAFORGE_CORE_URL,
                             max_bytes: int = 64 * 1024 * 1024) -> dict:
    """Fetch the YARA-Forge *core* package into ``data_dir()/rules/yara/community`` (user action).

    ``http_get(url) -> bytes`` is injectable for tests; the default uses httpx. Every rule file is
    test-compiled; failures are reported. The default rule set is reloaded afterwards.
    """
    if dest is None:
        from .. import config
        dest = config.data_dir() / "rules" / "yara" / "community"
    dest = Path(dest)
    if http_get is None:
        def http_get(u):  # pragma: no cover - network
            import httpx
            r = httpx.get(u, follow_redirects=True, timeout=60)
            r.raise_for_status()
            return r.content
    blob = http_get(url)
    if not blob or len(blob) > max_bytes:
        return {"ok": False, "error": "download empty or too large", "files": [], "errors": []}
    written, errors = [], []
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile:
        return {"ok": False, "error": "not a zip file", "files": [], "errors": []}
    dest.mkdir(parents=True, exist_ok=True)
    with zf:
        for info in zf.infolist()[:200]:
            name = os.path.basename(info.filename.replace("\\", "/"))
            if info.is_dir() or not name.lower().endswith(RULE_EXTENSIONS) or info.file_size > max_bytes:
                continue
            with zf.open(info) as fh:
                src = fh.read(max_bytes + 1)[:max_bytes]
            target = dest / name
            if _yx is not None:
                try:
                    c = _yx.Compiler()
                    c.add_source(src.decode("utf-8", "replace"), origin=name)
                    c.build()
                except Exception as exc:
                    errors.append(f"{name}: {str(exc).splitlines()[0][:200] if str(exc) else exc}")
                    continue
            target.write_bytes(src)
            written.append(str(target))
    get_default_rules(reload=True)
    return {"ok": bool(written), "files": written, "errors": errors, "source": url}


__all__ = ["RuleSet", "YaraMatch", "YaraResult", "scan", "get_default_rules", "default_dirs",
           "download_community_rules", "YARAFORGE_CORE_URL"]
