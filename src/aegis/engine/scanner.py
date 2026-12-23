"""Scan orchestration: quick / full / custom scans with pause, resume and cancel."""
from __future__ import annotations

import json
import logging
import os
import queue
import re
import stat as statmod
import threading
import time
from dataclasses import asdict
from pathlib import Path
from typing import Iterator

from ..models import Finding, Verdict
from ..notify import toast

log = logging.getLogger("aegis.scanner")

REPARSE = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT
EXEC_EXTS = {".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".drv", ".cpl", ".bat", ".cmd", ".ps1", ".vbs", ".js"}
QUEUE_MAX = 512
PROGRESS_INTERVAL = 0.25


def analyze_file(path: str, settings, sigdb=None) -> Finding:
    """Late-bound wrapper around the detection pipeline (also the monkeypatch point for tests)."""
    from .pipeline import analyze_file as _impl
    return _impl(path, settings, sigdb)


def scan_file(path: str, settings, sigdb=None) -> Finding:
    return analyze_file(path, settings, sigdb)


def _norm(p: str) -> str:
    return os.path.normcase(os.path.normpath(p))


def protected_roots() -> list[str]:
    roots = []
    for var in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        v = os.environ.get(var)
        if v:
            roots.append(_norm(v))
    return sorted(set(roots))


def is_protected(path: str) -> bool:
    n = _norm(path)
    for r in protected_roots():
        if n == r or n.startswith(r + os.sep):
            return True
    return False


def _is_reparse(entry: os.DirEntry) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        return bool(getattr(st, "st_file_attributes", 0) & REPARSE)
    except OSError:
        return True


def walk_files(root: str, max_depth: int | None = None, recent_exec_days: float | None = None,
               cancel: threading.Event | None = None) -> Iterator[str]:
    """Iterative, memory-bounded walk. Skips reparse points/symlinks; tolerates permission errors."""
    try:
        rst = os.lstat(root)
    except OSError:
        return
    if statmod.S_ISREG(rst.st_mode):
        yield root
        return
    cutoff = time.time() - recent_exec_days * 86400 if recent_exec_days else None
    stack = [(root, 0)]
    while stack:
        if cancel is not None and cancel.is_set():
            return
        d, depth = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            while True:
                try:
                    e = next(it)
                except StopIteration:
                    break
                except OSError:
                    break
                try:
                    if _is_reparse(e):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if max_depth is None or depth < max_depth:
                            stack.append((e.path, depth + 1))
                    elif e.is_file(follow_symlinks=False):
                        if cutoff is not None:
                            if os.path.splitext(e.name)[1].lower() not in EXEC_EXTS:
                                continue
                            if e.stat(follow_symlinks=False).st_mtime < cutoff:
                                continue
                        yield e.path
                except OSError:
                    continue


# ---- location discovery -------------------------------------------------------------

def _env(name: str) -> str:
    return os.environ.get(name, "")


def _exe_from_command(cmd: str) -> str | None:
    cmd = os.path.expandvars(cmd.strip())
    if not cmd:
        return None
    m = re.match(r'^"([^"]+)"', cmd)
    if m:
        return m.group(1)
    m = re.match(r"^(.+?\.(?:exe|dll|bat|cmd|ps1|vbs|js|scr|com))(?:\s|$)", cmd, re.I)
    if m:
        return m.group(1)
    return cmd.split(" ")[0]


def run_key_targets() -> list[str]:
    out: list[str] = []
    try:
        import winreg
    except ImportError:
        return out
    keys = [(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")]
    for hive, sub in keys:
        try:
            with winreg.OpenKey(hive, sub) as k:
                i = 0
                while True:
                    try:
                        _, val, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    if isinstance(val, str):
                        exe = _exe_from_command(val)
                        if exe and os.path.isfile(exe):
                            out.append(exe)
        except OSError:
            continue
    return out


def running_process_exes() -> list[str]:
    out: list[str] = []
    try:
        import psutil
        for p in psutil.process_iter(["exe"]):
            exe = p.info.get("exe")
            if exe and os.path.isfile(exe):
                out.append(exe)
    except Exception:
        pass
    return sorted(set(out))


def startup_roots() -> list[tuple[str, dict]]:
    """Persistence locations scanned first by both quick and full scans."""
    roots: list[tuple[str, dict]] = []
    for base in (_env("APPDATA"), _env("ProgramData")):
        if base:
            roots.append((os.path.join(base, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"), {}))
    for f in run_key_targets():
        roots.append((f, {}))
    for f in running_process_exes():
        roots.append((f, {}))
    return roots


def quick_roots() -> list[tuple[str, dict]]:
    roots = startup_roots()
    tmp = os.environ.get("TEMP") or os.environ.get("TMP")
    local = _env("LOCALAPPDATA")
    home = str(Path.home())
    if tmp:
        roots.append((tmp, {"max_depth": 6}))
    if local:
        roots.append((os.path.join(local, "Temp"), {"max_depth": 6}))
    if _env("APPDATA"):
        roots.append((_env("APPDATA"), {"max_depth": 4}))
    roots.append((os.path.join(home, "Downloads"), {"max_depth": 6}))
    roots.append((os.path.join(home, "Desktop"), {"max_depth": 4}))
    sysroot = _env("SystemRoot")
    if sysroot:
        s32 = os.path.join(sysroot, "System32")
        roots.append((os.path.join(s32, "drivers"), {"max_depth": 1, "recent_exec_days": 30}))
        roots.append((os.path.join(s32, "Tasks"), {"max_depth": 3, "recent_exec_days": 30}))
    return roots


def fixed_drives(include_removable: bool = False, include_network: bool = False) -> list[str]:
    drives: list[str] = []
    try:
        import ctypes
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        for i in range(26):
            if mask & (1 << i):
                root = f"{chr(65 + i)}:\\"
                t = ctypes.windll.kernel32.GetDriveTypeW(root)
                if t == 3 or (t == 2 and include_removable) or (t == 4 and include_network):
                    drives.append(root)
    except Exception:
        try:
            import psutil
            drives = [p.mountpoint for p in psutil.disk_partitions(all=False)]
        except Exception:
            drives = [os.path.abspath(os.sep)]
    return drives


# ---- scan job -----------------------------------------------------------------------

STABLE_S = 5.0          # gentle scans: a file changed this recently is probably still being copied
STABLE_WAIT_MAX_S = 120.0


def background_thread() -> bool:
    """Put the calling thread in Windows background mode: low CPU *and* low disk I/O priority, so a user's own copy
    to the same drive always goes first. No-op elsewhere."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        k = ctypes.windll.kernel32
        k.GetCurrentThread.restype = ctypes.c_void_p
        k.SetThreadPriority.argtypes = [ctypes.c_void_p, ctypes.c_int]
        return bool(k.SetThreadPriority(k.GetCurrentThread(), 0x00010000))  # THREAD_MODE_BACKGROUND_BEGIN
    except Exception:
        return False


def _recently_changed(path: str) -> bool:
    try:
        return time.time() - os.stat(path).st_mtime < STABLE_S
    except OSError:
        return False


class _Job:
    def __init__(self, scan_id: int, kind: str, paths: list[str], gentle: bool = False):
        self.id = scan_id
        self.kind = kind
        self.paths = paths
        self.gentle = gentle  # removable drives: one reader, background I/O priority, skip files being written
        self.status = "running"
        self.started = time.time()
        self.t0 = time.monotonic()
        self.finished: float | None = None
        self.elapsed_final: float | None = None
        self.files_scanned = 0
        self.files_skipped = 0
        self.errors = 0
        self.bytes_scanned = 0
        self.est_bytes = 0
        self.discovered = 0
        self.walk_done = False
        self.threats = 0
        self.current = ""
        self.quarantined = 0
        self.detections: list[dict] = []
        self.lock = threading.Lock()
        self.run = threading.Event()
        self.run.set()
        self.cancel = threading.Event()
        self.done = threading.Event()
        self.last_emit = 0.0

    def percent(self) -> float:
        if self.status in ("completed",):
            return 100.0
        if self.est_bytes > 0:
            p = 100.0 * self.bytes_scanned / self.est_bytes
        elif self.discovered:
            p = 100.0 * (self.files_scanned + self.files_skipped) / self.discovered
        else:
            p = 0.0
        return round(min(p, 100.0 if self.walk_done else 99.0), 1)

    def snapshot(self) -> dict:
        el = self.elapsed_final if self.elapsed_final is not None else time.monotonic() - self.t0
        return {"id": self.id, "scan_id": self.id, "kind": self.kind, "status": self.status,
                "started": self.started, "finished": self.finished,
                "files_scanned": self.files_scanned, "files_skipped": self.files_skipped,
                "errors": self.errors, "threats": self.threats, "quarantined": self.quarantined,
                "current": self.current, "percent": self.percent(), "elapsed": round(el, 2),
                "paths": self.paths, "detections": list(self.detections[-50:])}


class Scanner:
    def __init__(self, ctx):
        self.ctx = ctx
        self._jobs: dict[int, _Job] = {}
        self._lock = threading.Lock()
        try:  # scans that were running when Aegis last stopped can never finish: say so instead of "running"
            self.ctx.db.execute("UPDATE scans SET status='interrupted', finished=COALESCE(finished, started) "
                                "WHERE status IN ('running','paused')")
        except Exception:
            log.debug("could not close stale scans", exc_info=True)

    # -- ctx accessors
    @property
    def settings(self):
        return self.ctx.settings

    @property
    def db(self):
        return self.ctx.db

    def _publish(self, type_: str, data: dict) -> None:
        bus = getattr(self.ctx, "bus", None)
        if bus is not None:
            try:
                bus.publish(type_, data)
            except Exception:
                log.exception("publish failed")

    # -- public API
    def start(self, kind: str, paths: list[str] | None = None, gentle: bool = False) -> int:
        if kind not in ("quick", "full", "custom"):
            raise ValueError(f"unknown scan kind {kind!r}")
        if kind == "custom" and not paths:
            raise ValueError("custom scan requires paths")
        cur = self.db.execute("INSERT INTO scans(kind,started,status,paths) VALUES(?,?,?,?)",
                              (kind, time.time(), "running", json.dumps(paths or [])))
        job = _Job(cur.lastrowid, kind, list(paths or []), gentle=gentle)
        with self._lock:
            self._jobs[job.id] = job
        t = threading.Thread(target=self._run, args=(job,), name=f"aegis-scan-{job.id}", daemon=True)
        t.start()
        return job.id

    def pause(self, scan_id: int) -> bool:
        j = self._jobs.get(scan_id)
        if j and j.status == "running":
            j.run.clear()
            j.status = "paused"
            self._publish("scan.paused", {"scan_id": scan_id})
            return True
        return False

    def resume(self, scan_id: int) -> bool:
        j = self._jobs.get(scan_id)
        if j and j.status == "paused":
            j.status = "running"
            j.run.set()
            self._publish("scan.resumed", {"scan_id": scan_id})
            return True
        return False

    def cancel(self, scan_id: int) -> bool:
        j = self._jobs.get(scan_id)
        if j and not j.done.is_set():
            j.cancel.set()
            j.run.set()  # release paused workers
            return True
        return False

    def wait(self, scan_id: int, timeout: float | None = None) -> bool:
        j = self._jobs.get(scan_id)
        return True if j is None else j.done.wait(timeout)

    def is_running(self) -> bool:
        return any(not j.done.is_set() for j in list(self._jobs.values()))

    def active_ids(self) -> list[int]:
        return [j.id for j in list(self._jobs.values()) if not j.done.is_set()]

    def get_status(self, scan_id: int) -> dict | None:
        j = self._jobs.get(scan_id)
        if j:
            return j.snapshot()
        rows = self.db.query("SELECT * FROM scans WHERE id=?", (scan_id,))
        if not rows:
            return None
        return self._row_status(rows[0])

    def _row_status(self, r: dict) -> dict:
        try:
            paths = json.loads(r.get("paths") or "[]")
        except ValueError:
            paths = []
        el = (r["finished"] or r["started"]) - r["started"] if r.get("started") else 0
        return {"id": r["id"], "scan_id": r["id"], "kind": r["kind"], "status": r["status"],
                "started": r["started"], "finished": r["finished"], "files_scanned": r["files_scanned"],
                "threats": r["threats"], "paths": paths, "elapsed": round(el, 2),
                "percent": 100.0 if r["status"] == "completed" else 0.0, "current": ""}

    def history(self, limit: int = 50) -> list[dict]:
        rows = self.db.query("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (int(limit),))
        out = []
        for r in rows:
            j = self._jobs.get(r["id"])
            out.append(j.snapshot() if j and not j.done.is_set() else self._row_status(r))
        return out

    # -- exclusions
    def _exclusions(self) -> tuple[list[str], set[str], set[str]]:
        ex = self.settings.get("exclusions", {}) or {}
        paths = [_norm(p) for p in ex.get("paths", []) if p]
        exts = {("." + e.lstrip(".")).lower() for e in ex.get("extensions", []) if e}
        hashes = {h.lower() for h in ex.get("hashes", []) if h}
        return paths, exts, hashes

    @staticmethod
    def _excluded(path: str, paths: list[str], exts: set[str]) -> bool:
        if exts and os.path.splitext(path)[1].lower() in exts:
            return True
        n = _norm(path)
        for p in paths:
            if n == p or n.startswith(p.rstrip("\\/") + os.sep):
                return True
        return False

    # -- plan + run
    def _plan(self, job: _Job) -> list[tuple[str, dict]]:
        if job.kind == "quick":
            return quick_roots()
        scan_cfg = self.settings.get("scan", {}) or {}
        if job.kind == "full":
            roots = startup_roots()
            for d in fixed_drives(bool(scan_cfg.get("include_removable")), bool(scan_cfg.get("include_network"))):
                roots.append((d, {}))
            return roots
        return [(p, {}) for p in job.paths]

    def _estimate_bytes(self, job: _Job) -> int:
        if job.kind != "full":
            return 0
        try:
            import psutil
            total = 0
            scan_cfg = self.settings.get("scan", {}) or {}
            for d in fixed_drives(bool(scan_cfg.get("include_removable")), bool(scan_cfg.get("include_network"))):
                try:
                    total += psutil.disk_usage(d).used
                except OSError:
                    pass
            return total
        except Exception:
            return 0

    def _run(self, job: _Job) -> None:
        self._publish("scan.started", {"scan_id": job.id, "kind": job.kind, "paths": job.paths})
        try:
            self._run_inner(job)
            job.status = "cancelled" if job.cancel.is_set() else "completed"
        except Exception as e:  # never let a bug kill the thread silently
            log.exception("scan failed")
            job.status = "failed"
            try:
                self.db.log_event("error", "scanner", "scan failed", {"scan_id": job.id, "error": str(e)})
            except Exception:
                pass
        finally:
            job.finished = time.time()
            job.elapsed_final = time.monotonic() - job.t0
            job.current = ""
            self._persist(job)
            self.db.log_event("info", "scanner", f"scan {job.status}",
                              {"scan_id": job.id, "files": job.files_scanned, "threats": job.threats})
            snap = job.snapshot()
            self._publish("scan.finished", snap)
            if job.threats and (self.settings.get("notifications.toast", True)):
                toast("Aegis Shield", f"Scan finished: {job.threats} threat(s) found")
            elif self.settings.get("notifications.on_clean_scan", False) and job.status == "completed":
                toast("Aegis Shield", "Scan finished: no threats found")
            job.done.set()

    def _persist(self, job: _Job) -> None:
        try:
            self.db.execute("UPDATE scans SET finished=?, status=?, files_scanned=?, threats=? WHERE id=?",
                            (job.finished, job.status, job.files_scanned, job.threats, job.id))
        except Exception:
            log.exception("persist scan failed")

    def _emit_progress(self, job: _Job, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - job.last_emit < PROGRESS_INTERVAL:
            return
        job.last_emit = now
        d = job.snapshot()
        d.pop("detections", None)
        self._publish("scan.progress", d)

    def _run_inner(self, job: _Job) -> None:
        job.est_bytes = self._estimate_bytes(job)
        ex_paths, ex_exts, ex_hashes = self._exclusions()
        max_bytes = int((self.settings.get("scan.max_file_mb", 100) or 100) * 1024 * 1024)
        q: queue.Queue = queue.Queue(maxsize=QUEUE_MAX)
        # several parallel readers are fast on an SSD but stall a USB stick that the user is also copying to
        nworkers = 1 if job.gentle else max(2, min(8, (os.cpu_count() or 2)))
        seen: set[str] = set()
        busy: list[str] = []  # gentle: files still being written when first seen; checked once they settle

        def producer() -> None:
            if job.gentle:
                background_thread()
            try:
                for root, opts in self._plan(job):
                    if job.cancel.is_set():
                        break
                    if self._excluded(root, ex_paths, set()):
                        continue
                    for f in walk_files(root, opts.get("max_depth"), opts.get("recent_exec_days"), job.cancel):
                        if job.cancel.is_set():
                            break
                        if self._excluded(f, ex_paths, ex_exts):
                            with job.lock:
                                job.files_skipped += 1
                            continue
                        key = _norm(f)
                        if len(seen) < 200_000:
                            if key in seen:
                                continue
                            seen.add(key)
                        with job.lock:
                            job.discovered += 1
                        while not job.cancel.is_set():
                            try:
                                q.put(f, timeout=0.2)
                                break
                            except queue.Full:
                                continue
            except Exception:
                log.exception("walker failed")
            finally:
                job.walk_done = True
                for _ in range(nworkers):
                    while True:
                        try:
                            q.put(None, timeout=0.2)
                            break
                        except queue.Full:
                            if job.cancel.is_set():
                                try:
                                    q.get_nowait()
                                except queue.Empty:
                                    pass

        def worker() -> None:
            if job.gentle:
                background_thread()
            while True:
                f = q.get()
                if f is None:
                    return
                if job.cancel.is_set():
                    continue  # drain
                job.run.wait()
                if job.cancel.is_set():
                    continue
                if job.gentle and _recently_changed(f):
                    busy.append(f)  # do not open a file in the middle of the user's copy
                    continue
                self._scan_one(job, f, max_bytes, ex_hashes)
                self._emit_progress(job)

        pt = threading.Thread(target=producer, daemon=True, name=f"aegis-walk-{job.id}")
        workers = [threading.Thread(target=worker, daemon=True, name=f"aegis-w{job.id}-{i}")
                   for i in range(nworkers)]
        pt.start()
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        pt.join(timeout=5)
        if busy and not job.cancel.is_set():
            background_thread() if job.gentle else None
            deadline = time.monotonic() + STABLE_WAIT_MAX_S
            pending = list(busy)
            while pending and not job.cancel.is_set():
                ready = [f for f in pending if not _recently_changed(f)]
                for f in ready:
                    job.run.wait()
                    if job.cancel.is_set():
                        break
                    self._scan_one(job, f, max_bytes, ex_hashes)
                    self._emit_progress(job)
                pending = [f for f in pending if f not in ready]
                if pending:
                    if time.monotonic() >= deadline:
                        for f in pending:  # still changing after two minutes: check it as it is now
                            self._scan_one(job, f, max_bytes, ex_hashes)
                        break
                    job.cancel.wait(1.0)
        self._emit_progress(job, force=True)

    def _scan_one(self, job: _Job, path: str, max_bytes: int, ex_hashes: set[str]) -> None:
        job.current = path
        try:
            size = os.path.getsize(path)
        except OSError:
            with job.lock:
                job.errors += 1
            return
        if size > max_bytes:
            with job.lock:
                job.files_skipped += 1
            return
        try:
            finding = analyze_file(path, self.settings, getattr(self.ctx, "sigdb", None))
        except PermissionError:
            with job.lock:
                job.errors += 1
            return
        except Exception as e:
            log.debug("analyze failed for %s: %s", path, e)
            with job.lock:
                job.errors += 1
            return
        with job.lock:
            job.files_scanned += 1
            job.bytes_scanned += size
        if finding is None or finding.verdict in (Verdict.CLEAN, Verdict.ERROR):
            if finding is not None and finding.verdict == Verdict.ERROR:
                with job.lock:
                    job.errors += 1
            return
        if finding.sha256 and finding.sha256.lower() in ex_hashes:
            return
        self._handle_threat(job, finding)

    def _handle_threat(self, job: _Job, finding: Finding) -> None:
        # Response flow (docs/CONTRACTS_V3.md section B, protection/appcontrol.py): auto-quarantine only a
        # signature-backed MALICIOUS hit when response.auto_quarantine == "signature"; files the user keeps under a
        # restrict rule or allowed once are recorded but never auto-actioned.
        from ..protection import appcontrol as _resp
        finding.action = "reported"
        qid = None
        exempt = _resp.exempt_action(self.ctx, finding)
        if exempt:
            finding.action = exempt
        elif (_resp.auto_quarantine_allowed(self.ctx, finding, is_protected(finding.path))
                and getattr(self.ctx, "quarantine", None) is not None):
            try:
                qid = self.ctx.quarantine.add(finding)
                finding.action = "quarantined"
            except Exception as e:
                finding.action = "reported"
                finding.reasons = list(finding.reasons) + [f"auto-quarantine failed: {e}"]
        self._record(job, finding, qid)

    def _record(self, job: _Job, f: Finding, qid: str | None) -> None:
        layers = {k: asdict(v) for k, v in f.layers.items()}
        det_id = None
        try:
            det_id = self.db.execute(
                "INSERT INTO detections(scan_id,path,sha256,verdict,score,threat_name,category,reasons,layers,action,ts,source)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (job.id, f.path, f.sha256, f.verdict.value, f.score, f.threat_name, f.category,
                 json.dumps(f.reasons), json.dumps(layers), f.action, f.timestamp, "scan")).lastrowid
        except Exception:
            log.exception("persist detection failed")
        with job.lock:
            job.threats += 1
            if f.action == "quarantined":
                job.quarantined += 1
            job.detections.append({"path": f.path, "verdict": f.verdict.value, "score": f.score,
                                   "threat_name": f.threat_name, "action": f.action, "qid": qid})
        self._publish("scan.threat", {"scan_id": job.id, "path": f.path, "verdict": f.verdict.value,
                                      "score": f.score, "threat_name": f.threat_name, "action": f.action})
        # Response flow: detection.quarantined or detection.action_needed (toast with choices in the UI)
        from ..protection import appcontrol as _resp
        _resp.publish_detection(self.ctx, det_id, f, qid, "scan")
