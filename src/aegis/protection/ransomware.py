"""Ransomware shield.

Layers:
  (a) canary/decoy files (hidden, innocuous names, random content) - any change is an alert;
  (b) sliding-window burst detector over file events: mass modification, renames to a new
      extension, high-entropy rewrites (first 4 KB), magic-byte mismatches, ransom-note names;
  (c) best-effort identification of the responsible process; suspension only when
      ``ransomware.auto_suspend`` is true (never kill, never system processes or Aegis);
  (d) protected folders (``settings['protected_folders']``) - alert on untrusted writers;
  (e) optional 'safe copy' versioned backup of protected-folder files, with size/age caps.

Alerts are published on the bus topic ``alert`` with ``module='ransomware'`` and logged to db.
"""
from __future__ import annotations

import collections
import hashlib
import json
import math
import os
import random
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from .realtime import _SafeLog, cfg, is_under, norm

MODULE = "ransomware"

DEFAULTS: dict[str, Any] = {
    "canaries": True,
    "canary_dirs": [],                 # default: Documents, Desktop, Pictures
    "canary_check_interval_s": 30.0,
    "watch_paths": [],                 # default: Documents, Desktop, Pictures, Music, Videos, Downloads
    "window_s": 10.0,
    "mass_threshold": 25,              # distinct files touched in window
    "rename_threshold": 10,            # renames to a new extension in window
    "entropy_threshold": 8,            # encrypted-looking rewrites in window
    "entropy_bits": 7.2,               # bits/byte on a 4 KB sample
    "alert_threshold": 60,             # burst confidence 0-100
    "trusted_discount": 0.3,           # multiply confidence when the writer is a trusted bulk tool
    "alert_cooldown_s": 60.0,
    "max_samples_per_window": 200,     # cap on entropy reads per window (CPU/IO bound)
    "auto_suspend": False,
    "recent_process_s": 600.0,
    "trusted_processes": [],           # extra names, added to the built-in allowlist
    "allowed_apps": [],                # full exe paths allowed to write to protected folders
    "safe_copy": {"enabled": False, "max_file_mb": 20, "max_total_mb": 1024,
                  "max_age_days": 7, "max_versions": 5, "min_interval_s": 30.0},
}

TRUSTED_PROCESSES = {
    # archivers / VCS / sync & backup / installers / IDEs / office / shell
    "7z.exe", "7zg.exe", "7zfm.exe", "winrar.exe", "rar.exe", "unrar.exe", "tar.exe", "bandizip.exe",
    "peazip.exe", "git.exe", "git-remote-https.exe", "svn.exe", "hg.exe", "robocopy.exe", "xcopy.exe",
    "onedrive.exe", "dropbox.exe", "googledrivefs.exe", "box.exe", "msiexec.exe", "trustedinstaller.exe",
    "tiworker.exe", "code.exe", "devenv.exe", "idea64.exe", "pycharm64.exe", "node.exe", "npm.exe",
    "python.exe", "pythonw.exe", "pip.exe", "dotnet.exe", "msbuild.exe", "winword.exe", "excel.exe",
    "powerpnt.exe", "onenote.exe", "outlook.exe", "notepad.exe", "notepad++.exe", "mspaint.exe",
    "photos.exe", "explorer.exe", "searchindexer.exe", "veeam.agent.exe", "backup.exe", "sdclt.exe",
    "wbengine.exe", "acrobat.exe", "acrord32.exe", "steam.exe",
}
NEVER_SUSPEND = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "explorer.exe",
    "dwm.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe", "msmpeng.exe",
    "securityhealthservice.exe", "spoolsv.exe", "audiodg.exe", "conhost.exe", "runtimebroker.exe",
}
TEMP_EXT = {".tmp", ".temp", ".crdownload", ".part", ".partial", ".download", ".bak", ".swp",
            ".~tmp", ".lock", ".git", ".orig", ""}
LOW_ENTROPY_EXT = {".txt", ".csv", ".log", ".md", ".rtf", ".html", ".htm", ".xml", ".json", ".ini",
                   ".cfg", ".sql", ".py", ".js", ".ts", ".css", ".c", ".cpp", ".h", ".java", ".cs",
                   ".ps1", ".bat", ".svg", ".bmp", ".yaml", ".yml", ".tex", ".doc", ".xls"}
MAGIC = {
    ".pdf": [b"%PDF"], ".png": [b"\x89PNG"], ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"],
    ".gif": [b"GIF8"], ".bmp": [b"BM"], ".zip": [b"PK"], ".docx": [b"PK"], ".xlsx": [b"PK"],
    ".pptx": [b"PK"], ".odt": [b"PK"], ".ods": [b"PK"], ".jar": [b"PK"], ".7z": [b"7z\xbc\xaf"],
    ".rar": [b"Rar!"], ".exe": [b"MZ"], ".dll": [b"MZ"], ".doc": [b"\xd0\xcf\x11\xe0"],
    ".xls": [b"\xd0\xcf\x11\xe0"], ".ppt": [b"\xd0\xcf\x11\xe0"], ".msi": [b"\xd0\xcf\x11\xe0"],
    ".rtf": [b"{\\rtf"], ".gz": [b"\x1f\x8b"],
}
KNOWN_RANSOM_EXT = {
    ".locked", ".encrypted", ".crypt", ".crypted", ".cry", ".locky", ".zepto", ".cerber", ".wncry",
    ".wnry", ".wcry", ".lockbit", ".ryk", ".ryuk", ".conti", ".basta", ".akira", ".royal", ".hive",
    ".blackcat", ".phobos", ".djvu", ".stop", ".makop", ".medusa", ".rhysida", ".pay2key", ".cuba",
}
_NOTE_RE = re.compile(
    r"(?:^!+.*\.(?:txt|hta|html?)$)"
    r"|(?:(?:read[_\-\s.]?me|how[_\-\s]?to|help|restore|recover|decrypt|ransom|attention)"
    r"[^\\/]*(?:decrypt|restore|recover|files?|instructions?|data|unlock)[^\\/]*"
    r"\.(?:txt|html?|hta|rtf|url|png|bmp)$)",
    re.IGNORECASE)
_DECOY_NAMES = [("Budget_Summary", ".xlsx"), ("Family_Photos_Index", ".docx"), ("Tax_Records", ".pdf"),
                ("Insurance_Policy", ".docx"), ("Passwords_Old", ".txt"), ("Invoice_Archive", ".xlsx"),
                ("Contract_Signed", ".pdf"), ("Notes_Personal", ".txt")]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_ransom_note(name: str) -> bool:
    return bool(_NOTE_RE.search(os.path.basename(name)))


def _set_hidden(path: str) -> None:
    if os.name != "nt":
        return
    try:
        import ctypes
        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x02)  # FILE_ATTRIBUTE_HIDDEN
    except Exception:
        pass


def _sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _user_dirs() -> dict[str, Path]:
    home = Path(os.environ.get("USERPROFILE") or Path.home())
    return {n: home / n for n in ("Documents", "Desktop", "Pictures", "Music", "Videos", "Downloads")}


from .appcontrol import _parent_pid  # noqa: E402


class RansomwareShield:
    def __init__(self, core: Any, *, process_lister: Callable[[], list[dict]] | None = None,
                 open_files_fn: Callable[[int], Iterable[str]] | None = None,
                 suspender: Callable[[int], None] | None = None,
                 resumer: Callable[[int], None] | None = None,
                 observer_factory: Callable[[], Any] | None = None,
                 canary_dirs: list[str] | None = None, watch_paths: list[str] | None = None,
                 state_dir: str | None = None, vault_dir: str | None = None,
                 clock: Callable[[], float] = time.time):
        self.core = core
        self.settings = getattr(core, "settings", None)
        self.log = _SafeLog(core, MODULE)
        self._process_lister = process_lister or self._default_process_lister
        self._open_files = open_files_fn or self._default_open_files
        self._suspender = suspender or (lambda pid: __import__("psutil").Process(pid).suspend())
        self._resumer = resumer or (lambda pid: __import__("psutil").Process(pid).resume())
        self._observer_factory = observer_factory
        self._clock = clock
        self._canary_dirs_override = canary_dirs
        self._watch_override = watch_paths
        if state_dir is None:
            try:
                from ..config import data_dir
                state_dir = str(data_dir())
            except Exception:
                state_dir = os.path.join(os.path.expanduser("~"), ".aegis")
        self.state_dir = state_dir
        self.vault_dir = vault_dir or os.path.join(state_dir, "safecopy")
        self._own_dirs = [norm(state_dir)]

        self._lock = threading.RLock()
        self._events: collections.deque[dict] = collections.deque(maxlen=5000)
        self.canaries: dict[str, str] = {}          # normalized path -> sha256
        self._canary_grace_until = 0.0
        self._tripped: set[str] = set()
        self._last_alert: dict[str, float] = {}
        self._last_copy: dict[str, float] = {}
        self._samples_in_window: collections.deque[float] = collections.deque()
        self.alerts: collections.deque[dict] = collections.deque(maxlen=200)
        self.suspended: dict[int, dict] = {}
        self._running = False
        self._thread: threading.Thread | None = None
        self._stop_evt = threading.Event()
        self._observer: Any = None
        self.stats = collections.Counter()

    # ------------------------------------------------------------------ config
    def _c(self, key: str) -> Any:
        return cfg(self.settings, f"ransomware.{key}", DEFAULTS[key])

    def _sc(self, key: str) -> Any:
        return cfg(self.settings, f"ransomware.safe_copy.{key}", DEFAULTS["safe_copy"][key])

    def protected_folders(self) -> list[str]:
        out = []
        for p in cfg(self.settings, "protected_folders", []) or []:
            try:
                out.append(norm(p))
            except Exception:
                continue
        return out

    def trusted_names(self) -> set[str]:
        return TRUSTED_PROCESSES | {n.lower() for n in (self._c("trusted_processes") or [])}

    def _is_trusted(self, proc: dict | None) -> bool:
        if not proc:
            return False
        if (proc.get("name") or "").lower() in self.trusted_names():
            return True
        exe = proc.get("exe")
        if exe:
            allowed = {norm(a) for a in (self._c("allowed_apps") or [])}
            if norm(exe) in allowed:
                return True
        return False

    # ------------------------------------------------------------------ canaries
    def canary_dirs(self) -> list[str]:
        dirs = self._canary_dirs_override or self._c("canary_dirs") or []
        if not dirs:
            ud = _user_dirs()
            dirs = [str(ud["Documents"]), str(ud["Desktop"]), str(ud["Pictures"])]
        return [d for d in dirs if os.path.isdir(d)]

    def _state_file(self) -> str:
        return os.path.join(self.state_dir, "ransomware_canaries.json")

    def deploy_canaries(self) -> list[str]:
        """Create (or reuse persisted) decoy files. Returns their paths."""
        self._canary_grace_until = self._clock() + 3.0
        persisted: dict[str, str] = {}
        try:
            with open(self._state_file(), "r", encoding="utf-8") as fh:
                persisted = json.load(fh)
        except (OSError, ValueError):
            pass
        rng = random.SystemRandom()
        canaries: dict[str, str] = {}
        for d in self.canary_dirs():
            nd = norm(d)
            existing = [p for p in persisted if os.path.dirname(p) == nd]
            reuse = [p for p in existing if p not in self._tripped and _sha256(p) == persisted[p]]
            if reuse:
                canaries[reuse[0]] = persisted[reuse[0]]
                continue
            base, ext = rng.choice(_DECOY_NAMES)
            path = norm(os.path.join(d, f"~{base}_{rng.randrange(16**4):04x}{ext}"))
            try:
                size = rng.randrange(8 * 1024, 48 * 1024)
                if ext == ".txt":
                    words = ["account", "meeting", "invoice", "summary", "reminder", "family", "travel"]
                    data = " ".join(rng.choice(words) for _ in range(size // 7)).encode()
                else:
                    data = os.urandom(size)
                with open(path, "wb") as fh:
                    fh.write(data)
                _set_hidden(path)
                canaries[path] = hashlib.sha256(data).hexdigest()
            except OSError as exc:
                self.log("warning", "Could not place canary", {"dir": d, "error": repr(exc)})
        with self._lock:
            self.canaries = canaries
            self._tripped.clear()
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            with open(self._state_file(), "w", encoding="utf-8") as fh:
                json.dump(canaries, fh)
        except OSError:
            pass
        return list(canaries)

    def remove_canaries(self) -> None:
        with self._lock:
            paths = list(self.canaries)
            self.canaries = {}
        for p in paths:
            try:
                os.remove(p)
            except OSError:
                pass
        try:
            os.remove(self._state_file())
        except OSError:
            pass

    def verify_canaries(self) -> list[str]:
        """Periodic integrity check (catches events the watcher missed). Returns tripped paths."""
        tripped = []
        with self._lock:
            items = list(self.canaries.items())
        for path, digest in items:
            if path in self._tripped:
                continue
            if _sha256(path) != digest:
                tripped.append(path)
                self._canary_tripped(path, "modified or deleted (integrity check)")
        return tripped

    def _canary_tripped(self, path: str, how: str, dest: str | None = None) -> None:
        with self._lock:
            if path in self._tripped:
                return
            self._tripped.add(path)
        proc = self.identify_process([path, dest] if dest else [path])
        self._alert("canary", "critical", f"Decoy file {how}: possible ransomware activity",
                    {"path": path, "dest": dest, "process": proc}, proc=proc, force=True)

    # ------------------------------------------------------------------ event intake
    def on_file_event(self, kind: str, src: str, dest: str | None = None, ts: float | None = None) -> dict | None:
        """Feed one file event (created|modified|deleted|moved). Returns an alert if raised."""
        try:
            return self._on_file_event(kind, norm(src), norm(dest) if dest else None, ts)
        except Exception as exc:
            self.log("error", "Ransomware event handling failed", {"error": repr(exc)}, key="evt_err")
            return None

    def _on_file_event(self, kind: str, src: str, dest: str | None, ts: float | None) -> dict | None:
        now = self._clock() if ts is None else ts
        if any(is_under(src, d) for d in self._own_dirs):
            return None
        self.stats["events"] += 1
        # (a) canaries first: always alert, never discounted
        with self._lock:
            canary_hit = src if src in self.canaries else (dest if dest in self.canaries else None)
        if canary_hit and now >= self._canary_grace_until:
            if kind == "modified" and _sha256(canary_hit) == self.canaries.get(canary_hit):
                return None  # attribute/metadata touch only
            how = {"deleted": "deleted", "moved": "renamed/moved"}.get(kind, "modified")
            self._canary_tripped(canary_hit, how, dest)
            return self.alerts[-1] if self.alerts else None
        if canary_hit:
            return None
        # user exclusions (e.g. a development folder where builds rewrite thousands of files): decoys above still count
        from ..engine.pipeline import is_excluded_path
        st = getattr(self.core, "settings", None)
        if is_excluded_path(dest or src, st) and is_excluded_path(src, st):
            return None

        target = dest or src
        rec = {"ts": now, "kind": kind, "path": target, "new_ext": False, "enc": False,
               "note": False, "known_ext": False, "ext": os.path.splitext(target)[1].lower()}
        if kind == "moved" and dest:
            s_ext = os.path.splitext(src)[1].lower()
            d_ext = rec["ext"]
            if d_ext != s_ext and s_ext not in TEMP_EXT and d_ext not in TEMP_EXT:
                rec["new_ext"] = True
        if rec["ext"] in KNOWN_RANSOM_EXT and kind in ("moved", "created", "modified"):
            rec["known_ext"] = True
        if kind in ("created", "moved") and is_ransom_note(target):
            rec["note"] = True
        if kind in ("modified", "created", "moved") and self._may_sample(now):
            rec["enc"] = self._looks_encrypted(target, rec)
        protected = [f for f in self.protected_folders() if is_under(target, f) or is_under(src, f)]
        with self._lock:
            self._events.append(rec)
        alert = self.evaluate(now)
        if protected and not alert:
            alert = self._protected_write(protected[0], target, kind, now)
        if protected and kind in ("created", "modified", "moved") and self._sc("enabled") and not rec["enc"]:
            self.safe_copy(target, now)
        return alert

    def _may_sample(self, now: float) -> bool:
        window = float(self._c("window_s"))
        with self._lock:
            while self._samples_in_window and now - self._samples_in_window[0] > window:
                self._samples_in_window.popleft()
            if len(self._samples_in_window) >= int(self._c("max_samples_per_window")):
                return False
            self._samples_in_window.append(now)
            return True

    def _looks_encrypted(self, path: str, rec: dict) -> bool:
        try:
            with open(path, "rb") as fh:
                head = fh.read(4096)
        except OSError:
            return False
        if len(head) < 256:
            return False
        ent = shannon_entropy(head)
        rec["entropy"] = round(ent, 3)
        ext = rec["ext"]
        bits = float(self._c("entropy_bits"))
        if ext in LOW_ENTROPY_EXT and ent > bits:
            return True
        magic = MAGIC.get(ext)
        if magic and not any(head.startswith(m) for m in magic) and ent > bits - 0.2:
            rec["magic_mismatch"] = True
            return True
        if (rec["new_ext"] or rec["known_ext"]) and ent > bits + 0.3:
            return True
        return False

    # ------------------------------------------------------------------ burst scoring
    def score_window(self, now: float | None = None) -> dict:
        now = self._clock() if now is None else now
        window = float(self._c("window_s"))
        with self._lock:
            while self._events and now - self._events[0]["ts"] > window:
                self._events.popleft()
            evs = list(self._events)
        distinct = {e["path"] for e in evs if e["kind"] in ("modified", "moved", "deleted", "created")}
        renames = [e for e in evs if e["new_ext"]]
        enc = {e["path"] for e in evs if e["enc"]}
        notes = sorted({e["path"] for e in evs if e["note"]})
        known = {e["path"] for e in evs if e["known_ext"]}
        conf, reasons = 0.0, []
        if len(distinct) >= int(self._c("mass_threshold")):
            conf += 20
            reasons.append(f"{len(distinct)} files changed within {window:.0f}s")
        if len(renames) >= int(self._c("rename_threshold")):
            conf += 30
            top_ext, top_n = collections.Counter(e["ext"] for e in renames).most_common(1)[0]
            reasons.append(f"{len(renames)} files renamed to a new extension")
            if top_n >= 0.7 * len(renames):
                conf += 10
                reasons.append(f"uniform new extension '{top_ext}'")
        if len(enc) >= int(self._c("entropy_threshold")):
            conf += 30
            reasons.append(f"{len(enc)} files rewritten with encrypted-looking content")
        if notes:
            conf += 30
            reasons.append(f"ransom-note-like file: {os.path.basename(notes[0])}")
        if len(known) >= 3:
            conf += 25
            reasons.append(f"{len(known)} files with known ransomware extensions")
        return {"confidence": min(100.0, conf), "reasons": reasons, "files": len(distinct),
                "renames": len(renames), "encrypted": len(enc), "notes": notes[:5],
                "sample": sorted(distinct)[:10]}

    def evaluate(self, now: float | None = None) -> dict | None:
        now = self._clock() if now is None else now
        result = self.score_window(now)
        threshold = float(self._c("alert_threshold"))
        if result["confidence"] < threshold:
            if result["notes"] and result["confidence"] >= 30:
                self.log("info", "Ransom-note-like file seen", {"files": result["notes"]},
                         key=f"note:{result['notes'][0]}")
            return None
        if now - self._last_alert.get("burst", -1e18) < float(self._c("alert_cooldown_s")):
            return None
        proc = self.identify_process(result["sample"])
        conf = result["confidence"]
        if self._is_trusted(proc):
            conf *= float(self._c("trusted_discount"))
            result["reasons"].append(f"writer '{proc.get('name')}' is a trusted bulk tool (discounted)")
            if conf < threshold:
                self.log("info", "Bulk file activity by trusted process", {"process": proc, **result},
                         key="trusted_burst")
                return None
        result["confidence"] = round(conf, 1)
        return self._alert("burst", "critical" if conf >= 85 else "high",
                           "Ransomware-like file activity detected", result, proc=proc)

    # ------------------------------------------------------------------ protected folders
    def _protected_write(self, folder: str, path: str, kind: str, now: float) -> dict | None:
        key = f"pf:{folder}"
        if now - self._last_alert.get(key + ":probe", -1e18) < 5.0:
            return None       # rate-limit expensive process identification per folder
        self._last_alert[key + ":probe"] = now
        proc = self.identify_process([path])
        if proc is None or self._is_trusted(proc):
            return None
        akey = f"{key}:{proc.get('pid')}"
        if now - self._last_alert.get(akey, -1e18) < float(self._c("alert_cooldown_s")):
            return None
        self._last_alert[akey] = now
        return self._alert("protected_folder", "high",
                           f"Untrusted process '{proc.get('name')}' wrote to a protected folder",
                           {"folder": folder, "path": path, "event": kind}, proc=proc, key=akey)

    # ------------------------------------------------------------------ process attribution
    @staticmethod
    def _default_process_lister() -> list[dict]:
        import psutil
        out = []
        for p in psutil.process_iter(["pid", "ppid", "name", "exe", "create_time", "username"]):
            try:
                out.append(dict(p.info))
            except Exception:
                continue
        return out

    @staticmethod
    def _default_open_files(pid: int) -> list[str]:
        import psutil
        try:
            return [f.path for f in psutil.Process(pid).open_files()]
        except Exception:
            return []

    def is_protected_process(self, proc: dict | None) -> bool:
        if not proc:
            return True
        pid = proc.get("pid") or 0
        name = (proc.get("name") or "").lower()
        exe = norm(proc.get("exe")) if proc.get("exe") else ""
        if pid in (0, 4) or pid == os.getpid():
            return True
        try:
            if pid == _parent_pid():
                return True
        except Exception:
            pass
        if name in NEVER_SUSPEND or "aegis" in name:
            return True
        windir = norm(os.environ.get("SystemRoot", "C:\\Windows"))
        if exe and is_under(exe, windir):
            return True
        user = (proc.get("username") or "").upper()
        return user.endswith("\\SYSTEM") or user in ("SYSTEM", "NT AUTHORITY\\LOCAL SERVICE",
                                                     "NT AUTHORITY\\NETWORK SERVICE")

    def identify_process(self, paths: Iterable[str | None]) -> dict | None:
        """Best-effort guess of which process is writing ``paths``."""
        try:
            procs = [p for p in self._process_lister() if p.get("pid") not in (0, 4, os.getpid())]
        except Exception:
            return None
        if not procs:
            return None
        targets = [norm(p) for p in paths if p]
        dirs = {os.path.dirname(t) for t in targets}
        now = self._clock()
        recent_s = float(self._c("recent_process_s"))
        procs.sort(key=lambda p: p.get("create_time") or 0, reverse=True)
        for p in procs[:40]:
            try:
                files = [norm(f) for f in self._open_files(p["pid"])]
            except Exception:
                continue
            if any(f in targets or os.path.dirname(f) in dirs for f in files):
                return self._proc_view(p, 90, "has the affected files open")
        trusted = self.trusted_names()
        for p in procs:
            ct = p.get("create_time") or 0
            if now - ct > recent_s:
                break
            if (p.get("name") or "").lower() not in trusted:
                return self._proc_view(p, 40, "recently started untrusted process")
        return None

    @staticmethod
    def _proc_view(p: dict, confidence: int, reason: str) -> dict:
        return {"pid": p.get("pid"), "name": p.get("name"), "exe": p.get("exe"),
                "confidence": confidence, "reason": reason}

    def suspend_process(self, pid: int, reason: str = "user request") -> dict:
        """Suspend (never kill) a process. Refuses system processes and Aegis itself."""
        info = next((p for p in self._safe_list() if p.get("pid") == pid), None)
        if info is None:
            return {"ok": False, "error": "not_found"}
        if self.is_protected_process(info):
            return {"ok": False, "error": "protected_process"}
        try:
            self._suspender(pid)
        except Exception as exc:
            return {"ok": False, "error": "failed", "message": repr(exc)}
        self.suspended[pid] = {"name": info.get("name"), "exe": info.get("exe"), "reason": reason,
                               "ts": self._clock()}
        self.log("warning", f"Suspended process {info.get('name')} ({pid})", {"pid": pid, "reason": reason})
        return {"ok": True, "pid": pid}

    def resume_process(self, pid: int) -> dict:
        try:
            self._resumer(pid)
        except Exception as exc:
            return {"ok": False, "error": "failed", "message": repr(exc)}
        self.suspended.pop(pid, None)
        self.log("info", f"Resumed process {pid}", {"pid": pid})
        return {"ok": True, "pid": pid}

    def _safe_list(self) -> list[dict]:
        try:
            return list(self._process_lister())
        except Exception:
            return []

    # ------------------------------------------------------------------ alerts
    def _alert(self, kind: str, severity: str, message: str, data: dict, *, proc: dict | None = None,
               force: bool = False, key: str | None = None) -> dict | None:
        now = self._clock()
        key = key or kind
        if not force and kind == "burst":
            self._last_alert["burst"] = now
        can_suspend = bool(proc) and not self.is_protected_process(proc)
        suspended = False
        min_conf = 40 if kind == "canary" else 90   # auto action needs strong attribution
        if can_suspend and self._c("auto_suspend") and (proc or {}).get("confidence", 0) >= min_conf:
            suspended = self.suspend_process(proc["pid"], reason=f"auto: {kind}").get("ok", False)
        alert = {"module": MODULE, "kind": kind, "severity": severity, "message": message, "ts": now,
                 "process": proc, "can_suspend": can_suspend and not suspended, "suspended": suspended,
                 **{k: v for k, v in data.items() if k != "process"}}
        with self._lock:
            self.alerts.append(alert)
        self.stats["alerts"] += 1
        self.log.publish("alert", alert)
        self.log("critical" if severity == "critical" else "warning", message, alert, key=f"alert:{key}")
        return alert

    # ------------------------------------------------------------------ safe copy
    def safe_copy(self, path: str, now: float | None = None) -> str | None:
        now = self._clock() if now is None else now
        try:
            if now - self._last_copy.get(path, -1e18) < float(self._sc("min_interval_s")):
                return None
            st = os.stat(path)
            if st.st_size > float(self._sc("max_file_mb")) * 1024 * 1024:
                return None
            sub = os.path.join(self.vault_dir, hashlib.sha1(path.encode("utf-8")).hexdigest()[:16])
            os.makedirs(sub, exist_ok=True)
            meta = os.path.join(sub, "meta.json")
            if not os.path.exists(meta):
                with open(meta, "w", encoding="utf-8") as fh:
                    json.dump({"orig_path": path}, fh)
            dst = os.path.join(sub, f"{int(now * 1000)}_{os.path.basename(path)}")
            shutil.copy2(path, dst)
            self._last_copy[path] = now
            versions = sorted(f for f in os.listdir(sub) if f != "meta.json")
            for old in versions[:-int(self._sc("max_versions"))]:
                os.remove(os.path.join(sub, old))
            self.stats["safe_copies"] += 1
            return dst
        except OSError as exc:
            self.log("warning", "Safe copy failed", {"path": path, "error": repr(exc)}, key="safecopy")
            return None

    def prune_vault(self, now: float | None = None) -> int:
        """Enforce age and total-size caps (oldest first). Returns files removed."""
        now = self._clock() if now is None else now
        if not os.path.isdir(self.vault_dir):
            return 0
        entries = []
        for sub in os.listdir(self.vault_dir):
            d = os.path.join(self.vault_dir, sub)
            if not os.path.isdir(d):
                continue
            for f in os.listdir(d):
                if f == "meta.json":
                    continue
                fp = os.path.join(d, f)
                try:
                    ts = int(f.split("_", 1)[0]) / 1000.0
                    entries.append((ts, os.path.getsize(fp), fp))
                except (ValueError, OSError):
                    continue
        entries.sort()
        removed = 0
        max_age = float(self._sc("max_age_days")) * 86400
        total = sum(e[1] for e in entries)
        cap = float(self._sc("max_total_mb")) * 1024 * 1024
        for ts, size, fp in entries:
            if now - ts > max_age or total > cap:
                try:
                    os.remove(fp)
                    removed += 1
                    total -= size
                except OSError:
                    pass
        return removed

    def list_safe_copies(self) -> list[dict]:
        out = []
        if not os.path.isdir(self.vault_dir):
            return out
        for sub in os.listdir(self.vault_dir):
            d = os.path.join(self.vault_dir, sub)
            try:
                with open(os.path.join(d, "meta.json"), "r", encoding="utf-8") as fh:
                    orig = json.load(fh).get("orig_path")
            except (OSError, ValueError):
                continue
            for f in sorted(os.listdir(d)):
                if f != "meta.json":
                    out.append({"orig_path": orig, "copy": os.path.join(d, f)})
        return out

    # ------------------------------------------------------------------ lifecycle
    def watch_paths(self) -> list[str]:
        paths = list(self._watch_override or self._c("watch_paths") or [])
        if not paths:
            paths = [str(p) for p in _user_dirs().values()]
        paths += self.canary_dirs() + list(cfg(self.settings, "protected_folders", []) or [])
        from .realtime import collapse_roots
        return collapse_roots(paths)

    def _loop(self) -> None:
        last_prune = 0.0
        interval = float(self._c("canary_check_interval_s"))
        while not self._stop_evt.wait(interval):
            try:
                self.verify_canaries()
                now = self._clock()
                if self._sc("enabled") and now - last_prune > 3600:
                    last_prune = now
                    self.prune_vault(now)
            except Exception as exc:
                self.log("error", "Ransomware maintenance loop error", {"error": repr(exc)}, key="loop")

    def start(self) -> dict:
        with self._lock:
            if self._running:
                return self.status()
            self._running = True
            self._stop_evt.clear()
        if self._c("canaries"):
            try:
                self.deploy_canaries()
            except Exception as exc:
                self.log("error", "Canary deployment failed", {"error": repr(exc)})
        try:
            if self._observer_factory is not None:
                obs = self._observer_factory()
            else:
                from watchdog.observers import Observer
                obs = Observer()
            handler = _RansomHandler(self)
            for p in self.watch_paths():
                try:
                    obs.schedule(handler, p, recursive=True)
                except Exception as exc:
                    self.log("warning", "Cannot watch path", {"path": p, "error": repr(exc)})
            obs.start()
            self._observer = obs
        except Exception as exc:
            self.log("error", "Ransomware watcher failed to start", {"error": repr(exc)})
        self._thread = threading.Thread(target=self._loop, name="aegis-ransom", daemon=True)
        self._thread.start()
        self.log("info", "Ransomware shield started", {"canaries": len(self.canaries)})
        return self.status()

    def stop(self, timeout: float = 5.0) -> dict:
        with self._lock:
            if not self._running:
                return self.status()
            self._running = False
        self._stop_evt.set()
        obs, self._observer = self._observer, None
        if obs is not None:
            try:
                obs.stop()
                obs.join(timeout)
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout)
            self._thread = None
        self.log("info", "Ransomware shield stopped", {})
        return self.status()

    def status(self) -> dict:
        with self._lock:
            return {"running": self._running, "canaries": len(self.canaries),
                    "canaries_tripped": len(self._tripped), "alerts": self.stats["alerts"],
                    "events": self.stats["events"], "suspended": dict(self.suspended),
                    "protected_folders": self.protected_folders(),
                    "auto_suspend": bool(self._c("auto_suspend")),
                    "safe_copy": bool(self._sc("enabled")), "safe_copies": self.stats["safe_copies"]}


class _RansomHandler:
    def __init__(self, owner: RansomwareShield):
        self.owner = owner

    def dispatch(self, event: Any) -> None:
        if getattr(event, "is_directory", False):
            return
        et = getattr(event, "event_type", "")
        if et in ("created", "modified", "deleted"):
            self.owner.on_file_event(et, event.src_path)
        elif et == "moved":
            self.owner.on_file_event("moved", event.src_path, getattr(event, "dest_path", None))
