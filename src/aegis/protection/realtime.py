"""Real-time file protection.

watchdog (ReadDirectoryChangesW on Windows) watches user-relevant roots. File events are
debounced until the file stops growing and is no longer locked, deduplicated by
(path, mtime, size), then pushed through a bounded, drop-oldest queue consumed by low-priority
worker threads that call ``aegis.engine.pipeline.analyze_file``.

Policy: only a MALICIOUS verdict backed by a signature hit is auto-quarantined; everything else
is published on the bus as a ``threat`` event that the UI asks the user to approve.

Config keys (all optional, under ``realtime.``): paths, extra_paths, include_user_profile,
whole_drives, ignore_dir_names, scan_all_files, debounce_s, max_wait_s, max_queue, max_pending,
workers, max_file_mb, on_execute, exec_poll_s, scan_running_on_start, auto_quarantine,
motw_boost, tick_s.
"""
from __future__ import annotations

import collections
import inspect
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from ..models import Finding, Verdict

MODULE = "realtime"

DEFAULTS: dict[str, Any] = {
    "paths": [],                 # override the default root list entirely when non-empty
    "extra_paths": [],
    "include_user_profile": True,
    "whole_drives": False,       # watch every fixed drive root (heavier)
    "ignore_dir_names": [".git", "node_modules", "__pycache__", ".venv", "venv", ".tox",
                         "Code Cache", "GPUCache", "ShaderCache"],
    "scan_all_files": False,     # False: risky extensions + MZ-header files only
    "debounce_s": 1.0,
    "max_wait_s": 300.0,         # give up on files that never settle (still growing/locked)
    "max_queue": 500,
    "max_pending": 5000,
    "workers": 1,
    "max_file_mb": 100,
    "on_execute": True,
    "exec_poll_s": 2.0,
    "scan_running_on_start": False,
    "auto_quarantine": True,
    "motw_boost": 10,
    "tick_s": 0.5,
}

PARTIAL_EXT = {".crdownload", ".part", ".partial", ".download", ".opdownload", ".!ut",
               ".filepart", ".!qb"}
RISKY_EXT = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".msi", ".msp", ".ocx", ".drv",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".lnk", ".url", ".jar", ".py", ".pyw", ".reg", ".inf", ".chm", ".iso", ".img", ".vhd",
    ".zip", ".rar", ".7z", ".cab", ".gz", ".tar", ".doc", ".docm", ".docx", ".xls", ".xlsm",
    ".xlsx", ".xlsb", ".ppt", ".pptm", ".pptx", ".rtf", ".pdf", ".one", ".html", ".htm",
    ".svg", ".appx", ".msix", ".application", ".appref-ms",
}
_EVENT_PREFIX_LIMIT = 50


# ----------------------------------------------------------------------------- helpers
def cfg(settings: Any, dotted: str, default: Any = None) -> Any:
    """Read a dotted key from a ``Settings`` object or a plain dict."""
    try:
        if settings is None:
            return default
        if not isinstance(settings, dict) and hasattr(settings, "get"):
            return settings.get(dotted, default)
        cur: Any = settings
        for part in dotted.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return default
            cur = cur[part]
        return cur
    except Exception:
        return default


def norm(p: str | os.PathLike) -> str:
    return os.path.normcase(os.path.abspath(os.fspath(p)))


def is_under(path: str, root: str) -> bool:
    """Both arguments must already be normalized."""
    root = root.rstrip("\\/")
    return path == root or path.startswith(root + os.sep)


def lower_thread_priority() -> None:
    """Best effort: lower the calling thread's scheduling priority on Windows."""
    if os.name != "nt":
        return
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.SetThreadPriority(k32.GetCurrentThread(), -2)  # THREAD_PRIORITY_LOWEST
    except Exception:
        pass


def read_motw(path: str) -> dict:
    """Parse the Zone.Identifier alternate data stream (Mark-of-the-Web)."""
    info: dict[str, Any] = {"motw": False, "zone_id": None, "host_url": "", "referrer_url": ""}
    if os.name != "nt":
        return info
    try:
        with open(path + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(4096)
    except OSError:
        return info
    for line in text.splitlines():
        key, _, val = line.partition("=")
        key = key.strip().lower()
        val = val.strip()
        if key == "zoneid":
            try:
                info["zone_id"] = int(val)
            except ValueError:
                pass
        elif key == "hosturl":
            info["host_url"] = val[:512]
        elif key == "referrerurl":
            info["referrer_url"] = val[:512]
    info["motw"] = (info["zone_id"] or 0) >= 3  # 3 = Internet, 4 = Restricted
    return info


def _known_folders() -> dict[str, Path]:
    home = Path(os.environ.get("USERPROFILE") or Path.home())
    appdata = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
    progdata = Path(os.environ.get("PROGRAMDATA") or "C:/ProgramData")
    return {
        "home": home,
        "downloads": home / "Downloads",
        "desktop": home / "Desktop",
        "temp": Path(tempfile.gettempdir()),
        "startup": appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
        "startup_common": progdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp",
    }


def fixed_drives() -> list[str]:
    try:
        import psutil
        return [p.mountpoint for p in psutil.disk_partitions(all=False)
                if "fixed" in (p.opts or "").lower()]
    except Exception:
        return []


def collapse_roots(paths: Iterable[str]) -> list[str]:
    """Remove duplicates and roots nested inside other roots (watches are recursive)."""
    uniq = sorted({norm(p) for p in paths if p and os.path.isdir(p)}, key=len)
    out: list[str] = []
    for p in uniq:
        if not any(is_under(p, r) for r in out):
            out.append(p)
    return out


def default_roots(settings: Any) -> list[str]:
    override = cfg(settings, "realtime.paths", DEFAULTS["paths"]) or []
    if override:
        return collapse_roots(override)
    kf = _known_folders()
    roots = [kf["downloads"], kf["desktop"], kf["temp"], kf["startup"], kf["startup_common"]]
    if cfg(settings, "realtime.include_user_profile", DEFAULTS["include_user_profile"]):
        roots.append(kf["home"])
    if cfg(settings, "realtime.whole_drives", DEFAULTS["whole_drives"]):
        roots.extend(Path(d) for d in fixed_drives())
    roots.extend(Path(p) for p in (cfg(settings, "realtime.extra_paths", []) or []))
    return collapse_roots(str(r) for r in roots)


def system_protected_roots() -> list[str]:
    env = os.environ
    roots = [env.get("SystemRoot", "C:\\Windows"), env.get("ProgramFiles", "C:\\Program Files"),
             env.get("ProgramFiles(x86)", "C:\\Program Files (x86)")]
    return [norm(r) for r in roots if r]


def _layer_hit(finding: Finding, name: str) -> bool:
    layer = (finding.layers or {}).get(name)
    if layer is None:
        return False
    if isinstance(layer, dict):
        return bool(layer.get("hit"))
    return bool(getattr(layer, "hit", False))


class _SafeLog:
    """Rate-limited logging to db events that never raises."""

    def __init__(self, core: Any, module: str):
        self.core, self.module = core, module
        self._counts: dict[str, int] = collections.Counter()
        self._lock = threading.Lock()

    def __call__(self, level: str, message: str, data: dict | None = None, key: str | None = None) -> None:
        key = key or message
        with self._lock:
            self._counts[key] += 1
            n = self._counts[key]
        if n > _EVENT_PREFIX_LIMIT and n % 100:
            return
        try:
            db = getattr(self.core, "db", None)
            if db is not None:
                db.log_event(level, self.module, message, data or {})
        except Exception:
            pass

    def publish(self, topic: str, payload: dict) -> None:
        try:
            bus = getattr(self.core, "bus", None)
            if bus is not None:
                bus.publish(topic, payload)
        except Exception:
            pass


# ----------------------------------------------------------------------------- watcher
class _Handler:
    """Minimal watchdog-compatible handler (dispatch() is what watchdog calls)."""

    def __init__(self, owner: "RealtimeProtection"):
        self.owner = owner

    def dispatch(self, event: Any) -> None:
        try:
            if getattr(event, "is_directory", False):
                return
            et = getattr(event, "event_type", "")
            if et in ("created", "modified", "closed"):
                self.owner.notify(event.src_path, et)
            elif et == "moved":
                self.owner.notify(getattr(event, "dest_path", "") or event.src_path, "moved")
        except Exception:
            pass


class RealtimeProtection:
    def __init__(self, core: Any, *, analyzer: Callable[..., Finding] | None = None,
                 observer_factory: Callable[[], Any] | None = None,
                 process_lister: Callable[[], Iterable[tuple[int, str | None]]] | None = None,
                 roots: list[str] | None = None, skip_dirs: list[str] | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.core = core
        self.settings = getattr(core, "settings", None)
        self._analyzer = analyzer
        self._analyzer_takes_location: bool | None = None
        self._observer_factory = observer_factory
        self._process_lister = process_lister or self._default_process_lister
        self._roots_override = roots
        self._clock = clock
        self.log = _SafeLog(core, MODULE)

        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._pending: dict[str, dict] = {}
        self._queue: collections.deque[tuple[str, str]] = collections.deque()
        self._queued: set[str] = set()
        self._seen: collections.OrderedDict[tuple, str] = collections.OrderedDict()
        self._seen_pids: set[int] = set()
        self._running = False
        self._threads: list[threading.Thread] = []
        self._observer: Any = None
        self._roots: list[str] = []
        self._last_drop_warn = 0.0
        self.stats = collections.Counter()
        # Extra consumers of raw file events (app control watches folders through this); callables(path, kind).
        self.listeners: list[Callable[[str, str], None]] = []

        skip = list(skip_dirs or [])
        for attr in ("data_dir",):
            val = getattr(core, attr, None)
            if val:
                skip.append(str(val() if callable(val) else val))
        q = getattr(core, "quarantine", None)
        for attr in ("vault_dir", "vault", "root"):
            val = getattr(q, attr, None)
            if isinstance(val, (str, os.PathLike)):
                skip.append(str(val))
        if not skip:
            try:
                from ..config import data_dir
                skip.append(str(data_dir()))
            except Exception:
                pass
        self._skip_dirs = [norm(s) for s in skip]
        self._sys_roots = system_protected_roots()

    # ------------------------------------------------------------------ config helpers
    def _c(self, key: str) -> Any:
        return cfg(self.settings, f"realtime.{key}", DEFAULTS[key])

    def _excluded(self, path: str) -> bool:
        """``path`` is normalized."""
        for d in self._skip_dirs:
            if is_under(path, d):
                return True
        ex_paths = cfg(self.settings, "exclusions.paths", []) or []
        for p in ex_paths:
            try:
                if is_under(path, norm(p)):
                    return True
            except Exception:
                continue
        ext = os.path.splitext(path)[1].lower()
        ex_ext = {(e if e.startswith(".") else "." + e).lower()
                  for e in (cfg(self.settings, "exclusions.extensions", []) or [])}
        if ext and ext in ex_ext:
            return True
        ignore = {n.lower() for n in (self._c("ignore_dir_names") or [])}
        if ignore:
            parts = path.split(os.sep)[:-1]
            if any(part in ignore for part in parts):
                return True
        return False

    # ------------------------------------------------------------------ event intake
    def notify(self, path: str, kind: str = "modified") -> None:
        """Called by the watcher (or other modules) for a file that may need scanning."""
        for cb in list(self.listeners):  # app control: file events in watched folders
            try:
                cb(path, kind)
            except Exception:
                pass
        try:
            p = norm(path)
        except Exception:
            return
        ext = os.path.splitext(p)[1].lower()
        if ext in PARTIAL_EXT:
            self.stats["partial_deferred"] += 1   # scanned once it is renamed to its final name
            return
        if self._excluded(p):
            self.stats["excluded"] += 1
            return
        now = self._clock()
        with self._lock:
            entry = self._pending.get(p)
            if entry is None:
                if len(self._pending) >= int(self._c("max_pending")):
                    oldest = min(self._pending, key=lambda k: self._pending[k]["first"])
                    self._pending.pop(oldest, None)
                    self.stats["pending_dropped"] += 1
                self._pending[p] = {"first": now, "last": now, "sig": None, "kind": kind}
            else:
                entry["last"] = now
                if kind == "moved":
                    entry["kind"] = kind
            self.stats["events"] += 1

    def tick(self, now: float | None = None) -> int:
        """Promote settled pending files to the scan queue. Returns number enqueued."""
        now = self._clock() if now is None else now
        debounce = float(self._c("debounce_s"))
        max_wait = float(self._c("max_wait_s"))
        with self._lock:
            due = [(p, dict(e)) for p, e in self._pending.items() if now - e["last"] >= debounce]
        promoted = 0
        for p, e in due:
            try:
                st = os.stat(p)
            except OSError:
                with self._lock:
                    self._pending.pop(p, None)
                continue
            sig = (st.st_size, st.st_mtime_ns)
            if e["sig"] != sig:                       # still growing / first look: wait again
                with self._lock:
                    if p in self._pending:
                        self._pending[p]["sig"] = sig
                        self._pending[p]["last"] = now
                continue
            if self._is_locked(p):
                if now - e["first"] > max_wait:
                    with self._lock:
                        self._pending.pop(p, None)
                    self.log("warning", "File never became readable; skipped", {"path": p},
                             key="locked_timeout")
                continue
            with self._lock:
                self._pending.pop(p, None)
            self.enqueue(p, e["kind"])
            promoted += 1
        return promoted

    @staticmethod
    def _is_locked(path: str) -> bool:
        try:
            with open(path, "rb") as fh:
                fh.read(1)
            return False
        except PermissionError:
            return True
        except OSError:
            return True

    def enqueue(self, path: str, origin: str = "modified", front: bool = False) -> None:
        with self._cond:
            if path in self._queued:
                return
            maxq = max(1, int(self._c("max_queue")))
            while len(self._queue) >= maxq:
                old, _ = self._queue.popleft()          # drop-oldest backpressure
                self._queued.discard(old)
                self.stats["dropped"] += 1
                now = time.monotonic()
                if now - self._last_drop_warn > 10:
                    self._last_drop_warn = now
                    self.log("warning", "Real-time queue full; dropping oldest pending scans",
                             {"dropped_total": self.stats["dropped"], "example": old}, key="drop")
            if front:
                self._queue.appendleft((path, origin))
            else:
                self._queue.append((path, origin))
            self._queued.add(path)
            self._cond.notify()

    def drain(self, limit: int | None = None) -> list[Finding]:
        """Synchronously process queued items (used by tests and on-demand flushes)."""
        out: list[Finding] = []
        while limit is None or len(out) < limit:
            with self._lock:
                if not self._queue:
                    break
                path, origin = self._queue.popleft()
                self._queued.discard(path)
            f = self.scan_path(path, origin)
            if f is not None:
                out.append(f)
        return out

    # ------------------------------------------------------------------ scanning
    def _should_scan_content(self, path: str) -> bool:
        if self._c("scan_all_files"):
            return True
        if os.path.splitext(path)[1].lower() in RISKY_EXT:
            return True
        try:
            with open(path, "rb") as fh:
                return fh.read(2) == b"MZ"
        except OSError:
            return False

    def location_hints(self, path: str, origin: str) -> dict:
        hints: dict[str, Any] = {"source": MODULE, "origin": origin}
        hints.update(read_motw(path))
        kf = _known_folders()
        kind = "other"
        for name in ("downloads", "desktop", "startup", "startup_common", "temp"):
            try:
                if is_under(path, norm(kf[name])):
                    kind = "startup" if name.startswith("startup") else name
                    break
            except Exception:
                continue
        hints["dir_kind"] = kind
        return hints

    def _call_analyzer(self, path: str, hints: dict) -> Finding | None:
        fn = self._analyzer
        if fn is None:
            try:
                from ..engine.pipeline import analyze_file as fn  # type: ignore
            except Exception as exc:
                self.log("error", "Detection pipeline unavailable", {"error": str(exc)}, key="no_pipeline")
                return None
            self._analyzer = fn
        if self._analyzer_takes_location is None:
            try:
                params = inspect.signature(fn).parameters
                self._analyzer_takes_location = "location" in params or any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
            except (TypeError, ValueError):
                self._analyzer_takes_location = False
        sigdb = getattr(self.core, "sigdb", None)
        if self._analyzer_takes_location:
            return fn(path, self.settings, sigdb, location=hints)
        return fn(path, self.settings, sigdb)

    def scan_path(self, path: str, origin: str = "manual") -> Finding | None:
        """Scan one file now (dedupe, size and type filters apply). Never raises."""
        try:
            p = norm(path)
            if self._excluded(p):
                return None
            st = os.stat(p)
            key = (p, st.st_mtime_ns, st.st_size)
            with self._lock:
                if key in self._seen:
                    self._seen.move_to_end(key)
                    self.stats["deduped"] += 1
                    return None
            if st.st_size > float(self._c("max_file_mb")) * 1024 * 1024:
                self._remember(key, "skipped")
                return None
            if not self._should_scan_content(p):
                self._remember(key, "skipped")
                return None
            hints = self.location_hints(p, origin)
            finding = self._call_analyzer(p, hints)
            if finding is None:
                return None
            self.stats["scanned"] += 1
            if hints.get("motw") and finding.verdict in (Verdict.SUSPICIOUS, Verdict.MALICIOUS):
                zone = hints.get("zone_id")
                finding.reasons.append(f"Downloaded from the internet (Mark-of-the-Web zone {zone})"
                                       + (f" from {hints['host_url']}" if hints.get("host_url") else ""))
                if not self._analyzer_takes_location:
                    finding.score = min(100.0, float(finding.score) + float(self._c("motw_boost")))
            self._remember(key, finding.verdict.value)
            self.handle_finding(finding, hints)
            return finding
        except FileNotFoundError:
            return None
        except Exception as exc:
            self.stats["errors"] += 1
            self.log("error", "Real-time scan failed", {"path": str(path), "error": repr(exc)},
                     key="scan_error")
            return None

    def _remember(self, key: tuple, verdict: str) -> None:
        with self._lock:
            self._seen[key] = verdict
            while len(self._seen) > 20000:
                self._seen.popitem(last=False)

    def _is_system_protected(self, path: str) -> bool:
        return any(is_under(path, r) for r in self._sys_roots)

    def handle_finding(self, finding: Finding, hints: dict | None = None) -> None:
        if finding.verdict not in (Verdict.SUSPICIOUS, Verdict.MALICIOUS):
            return
        p = norm(finding.path)
        qid = None
        # Response flow (docs/CONTRACTS_V3.md section B, protection/appcontrol.py): response.auto_quarantine
        # ("signature" | "never"); restricted / allowed-once files are recorded but never auto-actioned.
        from . import appcontrol as _resp
        exempt = _resp.exempt_action(self.core, finding)
        auto = (not exempt and self._c("auto_quarantine")
                and _resp.auto_quarantine_allowed(self.core, finding, self._is_system_protected(p)))
        quarantine = getattr(self.core, "quarantine", None)
        if exempt:
            finding.action = exempt
        elif auto and quarantine is not None:
            try:
                qid = quarantine.add(finding)
                finding.action = "quarantined"
            except Exception as exc:
                self.log("error", "Auto-quarantine failed", {"path": p, "error": repr(exc)})
        if finding.action not in ("quarantined", "restricted", "allowed_once"):
            finding.action = "reported"
        self.stats["threats"] += 1
        db = getattr(self.core, "db", None)
        det_id = None
        if db is not None:
            try:
                import json
                d = finding.to_dict()
                det_id = db.execute(
                    "INSERT INTO detections(scan_id,path,sha256,verdict,score,threat_name,category,"
                    "reasons,layers,action,ts,source) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (None, finding.path, finding.sha256, d["verdict"], finding.score, finding.threat_name,
                     finding.category, json.dumps(finding.reasons), json.dumps(d.get("layers", {}), default=str),
                     finding.action, finding.timestamp, MODULE)).lastrowid
            except Exception:
                pass
        payload = {"source": MODULE, "finding": finding.to_dict(), "qid": qid,
                   "needs_approval": finding.action == "reported", "hints": hints or {}}
        self.log.publish("threat", payload)
        _resp.publish_detection(self.core, det_id, finding, qid, MODULE)  # response flow toast with choices
        self.log("warning", f"Threat {finding.action}: {finding.threat_name or finding.verdict.value}",
                 {"path": finding.path, "qid": qid, "score": finding.score}, key=f"threat:{p}")

    # ------------------------------------------------------------------ on-execute
    @staticmethod
    def _default_process_lister() -> list[tuple[int, str | None]]:
        import psutil
        out = []
        for proc in psutil.process_iter(["pid", "exe"]):
            try:
                out.append((proc.info["pid"], proc.info.get("exe")))
            except Exception:
                continue
        return out

    def poll_processes(self, initial: bool = False) -> int:
        """Queue image files of newly seen processes. Returns count queued."""
        try:
            procs = list(self._process_lister())
        except Exception as exc:
            self.log("error", "Process enumeration failed", {"error": repr(exc)}, key="proc_enum")
            return 0
        current = {pid for pid, _ in procs}
        queued = 0
        scan_existing = initial and self._c("scan_running_on_start")
        for pid, exe in procs:
            if pid in self._seen_pids or not exe:
                continue
            if initial and not scan_existing:
                continue
            p = norm(exe)
            if self._excluded(p):
                continue
            self.enqueue(p, "execute", front=True)
            queued += 1
        self._seen_pids = current
        return queued

    # ------------------------------------------------------------------ threads
    def _worker(self) -> None:
        lower_thread_priority()
        while True:
            with self._cond:
                while self._running and not self._queue:
                    self._cond.wait(timeout=1.0)
                if not self._running:
                    return
                path, origin = self._queue.popleft()
                self._queued.discard(path)
            self.scan_path(path, origin)

    def _ticker(self) -> None:
        lower_thread_priority()
        while self._running:
            try:
                self.tick()
            except Exception as exc:
                self.log("error", "Debounce loop error", {"error": repr(exc)}, key="tick")
            time.sleep(float(self._c("tick_s")))

    def _exec_loop(self) -> None:
        lower_thread_priority()
        self.poll_processes(initial=True)
        while self._running:
            time.sleep(float(self._c("exec_poll_s")))
            if self._running:
                self.poll_processes()

    def _make_observer(self) -> Any:
        if self._observer_factory is not None:
            return self._observer_factory()
        from watchdog.observers import Observer
        return Observer()

    def start(self) -> dict:
        with self._lock:
            if self._running:
                return self.status()
            self._running = True
        try:
            self._roots = self._roots_override or default_roots(self.settings)
            obs = self._make_observer()
            handler = _Handler(self)
            for r in self._roots:
                try:
                    obs.schedule(handler, r, recursive=True)
                except Exception as exc:
                    self.log("warning", "Cannot watch path", {"path": r, "error": repr(exc)})
            obs.start()
            self._observer = obs
        except Exception as exc:
            self.log("error", "Failed to start file watcher", {"error": repr(exc)})
        targets: list[Callable[[], None]] = [self._ticker]
        targets += [self._worker] * max(1, int(self._c("workers")))
        if self._c("on_execute"):
            targets.append(self._exec_loop)
        for i, t in enumerate(targets):
            th = threading.Thread(target=t, name=f"aegis-rt-{i}", daemon=True)
            th.start()
            self._threads.append(th)
        self.log("info", "Real-time protection started", {"roots": self._roots})
        return self.status()

    def stop(self, timeout: float = 5.0) -> dict:
        with self._cond:
            if not self._running:
                return self.status()
            self._running = False
            self._cond.notify_all()
        obs, self._observer = self._observer, None
        if obs is not None:
            try:
                obs.stop()
                obs.join(timeout)
            except Exception:
                pass
        for th in self._threads:
            th.join(timeout)
        self._threads = []
        self.log("info", "Real-time protection stopped", {})
        return self.status()

    def status(self) -> dict:
        with self._lock:
            return {
                "running": self._running,
                "roots": list(self._roots),
                "pending": len(self._pending),
                "queued": len(self._queue),
                "scanned": self.stats["scanned"],
                "threats": self.stats["threats"],
                "dropped": self.stats["dropped"],
                "deduped": self.stats["deduped"],
                "errors": self.stats["errors"],
                "events": self.stats["events"],
                "on_execute": bool(self._c("on_execute")),
            }
