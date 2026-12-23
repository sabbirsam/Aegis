"""Behavior monitor (user mode, read-only).

Periodically walks the process table (psutil) and scores new processes against explainable
rules: suspicious parent/child chains (Office/browser -> script host), execution from
temp/downloads/appdata, living-off-the-land binary misuse, PowerShell obfuscation and download
cradles, system-binary masquerading. Separately diffs autorun persistence locations (Run/RunOnce
keys, Startup folders, scheduled task names) against a baseline persisted in db ``events``.

Never kills, hooks or injects. Alerts go to bus topic ``alert`` with ``module='behavior'``.

Config keys (``behavior.``): interval_s, persistence_interval_s, alert_threshold, info_threshold,
max_alerts_per_min, analyze_existing.
"""
from __future__ import annotations

import collections
import json
import os
import re
import threading
import time
from typing import Any, Callable

from .realtime import _SafeLog, cfg

MODULE = "behavior"

DEFAULTS: dict[str, Any] = {
    "interval_s": 3.0,
    "persistence_interval_s": 60.0,
    "alert_threshold": 50,
    "info_threshold": 30,
    "max_alerts_per_min": 20,
    "analyze_existing": True,     # score processes already running at start
}

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe",
          "onenote.exe", "visio.exe", "eqnedt32.exe", "wordpad.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "opera.exe", "brave.exe",
            "vivaldi.exe", "acrord32.exe", "acrobat.exe", "foxitreader.exe"}
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
LOLBINS = {"rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe",
           "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe", "forfiles.exe",
           "hh.exe", "msiexec.exe", "odbcconf.exe", "schtasks.exe", "curl.exe"}
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
                "wininit.exe", "spoolsv.exe", "taskhostw.exe", "explorer.exe", "dllhost.exe",
                "conhost.exe", "lsm.exe", "rundll32.exe", "searchindexer.exe"}

_URL = r"(?:https?|ftp)://"
LOLBIN_RULES: list[tuple[str, str, int, str, str]] = [
    # (process name, regex on lowercase cmdline, score, reason, MITRE id)
    ("regsvr32.exe", r"/i:\s*" + _URL + r"|scrobj\.dll", 45, "regsvr32 remote scriptlet (Squiblydoo)", "T1218.010"),
    ("mshta.exe", _URL + r"|javascript:|vbscript:", 40, "mshta executing remote/inline script", "T1218.005"),
    ("rundll32.exe", r"javascript:|" + _URL + r"|\\appdata\\|\\temp\\|\\downloads\\|,#\d+",
     35, "rundll32 loading script/URL/user-writable DLL", "T1218.011"),
    ("certutil.exe", r"-urlcache|-decode|-decodehex|verifyctl.*" + _URL, 40,
     "certutil used to download/decode payload", "T1140"),
    ("bitsadmin.exe", r"/transfer|/addfile|/setnotifycmdline", 35, "bitsadmin file transfer", "T1197"),
    ("wmic.exe", r"process\s+call\s+create|/format:\s*['\"]?" + _URL, 30, "wmic process creation / remote XSL", "T1047"),
    ("msbuild.exe", r"\\(?:appdata|temp|downloads|users\\public)\\", 30, "msbuild compiling from user-writable path", "T1127.001"),
    ("installutil.exe", r"/u\b|/logfile=", 30, "installutil proxy execution", "T1218.004"),
    ("cmstp.exe", r"/s\b.*\.inf|/au\b", 35, "cmstp INF proxy execution", "T1218.003"),
    ("odbcconf.exe", r"regsvr|/a\s*\{", 30, "odbcconf DLL registration", "T1218.008"),
    ("hh.exe", _URL, 30, "hh.exe opening remote CHM", "T1218.001"),
    ("msiexec.exe", r"/q.*" + _URL + "|" + _URL + r".*/q", 30, "silent msiexec install from URL", "T1218.007"),
    ("schtasks.exe", r"/create.*(?:\\appdata\\|\\temp\\|powershell|mshta|" + _URL + ")", 30,
     "scheduled task pointing at script/user-writable path", "T1053.005"),
    ("curl.exe", _URL + r".*(?:-o|--output)\s+\S*\\(?:appdata|temp|public)\\", 20, "curl download to user-writable path", "T1105"),
]
PS_RULES: list[tuple[str, int, str]] = [
    (r"(?:^|\s)[-/]e(?:n[a-z]*|c)?\s+[a-z0-9+/=]{16,}", 35,
     "PowerShell encoded command"),
    (r"[-/]w(?:indowstyle|in|i)?\s+h(?:idden)?\b", 15, "PowerShell hidden window"),
    (r"[-/](?:ep|exec|executionpolicy)\s+bypass", 10, "execution policy bypass"),
    (r"[-/]nop(?:rofile)?\b", 5, "no profile"),
    (r"iex\b|invoke-expression|downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|"
     r"\biwr\b|start-bitstransfer|invoke-restmethod|\birm\b.*\|\s*iex|frombase64string|"
     r"reflection\.assembly|::load\(", 30, "download cradle / in-memory execution"),
    (r"-noni(?:nteractive)?\b", 3, "non-interactive"),
]


def user_writable_kind(path: str) -> str | None:
    p = (path or "").lower()
    if not p:
        return None
    for marker, kind in (("\\appdata\\local\\temp\\", "temp"), ("\\windows\\temp\\", "temp"),
                         ("\\downloads\\", "downloads"), ("\\appdata\\", "appdata"),
                         ("\\users\\public\\", "public"), ("\\programdata\\", "programdata")):
        if marker in p:
            return kind
    return None


def _cmdline_str(cmd: Any) -> str:
    if isinstance(cmd, (list, tuple)):
        return " ".join(str(c) for c in cmd)
    return str(cmd or "")


def score_process(proc: dict, parent: dict | None, windir: str | None = None) -> tuple[int, list[str], list[str]]:
    """Pure scoring function. Returns (score 0-100, reasons, mitre ids)."""
    windir = (windir or os.environ.get("SystemRoot") or "C:\\Windows").lower()
    name = (proc.get("name") or "").lower()
    exe = (proc.get("exe") or "")
    exe_l = exe.lower()
    cmd = _cmdline_str(proc.get("cmdline")).lower()
    pname = ((parent or {}).get("name") or "").lower()
    score, reasons, mitre = 0, [], []

    def add(pts: int, why: str, tid: str | None = None) -> None:
        nonlocal score
        score += pts
        reasons.append(why)
        if tid and tid not in mitre:
            mitre.append(tid)

    child_is_shell = name in SCRIPT_HOSTS or name in LOLBINS
    if pname in OFFICE and child_is_shell:
        add(45, f"Office application '{pname}' spawned '{name}'", "T1204.002")
    elif pname in BROWSERS and child_is_shell:
        add(35, f"Browser/reader '{pname}' spawned '{name}'", "T1189")
    elif pname in ("wscript.exe", "cscript.exe", "mshta.exe") and name in ("powershell.exe", "pwsh.exe", "cmd.exe"):
        add(25, f"Script host '{pname}' spawned '{name}'", "T1059")

    wk = user_writable_kind(exe_l)
    if wk:
        add(10, f"Running from user-writable location ({wk})")
        if pname in OFFICE | BROWSERS | SCRIPT_HOSTS:
            add(25, f"Dropped payload executed by '{pname}' from {wk}", "T1204")
        if re.search(r"\.(?:pdf|docx?|xlsx?|jpg|png|txt)\.exe$", exe_l):
            add(30, "Double extension executable", "T1036.007")

    if name in ("powershell.exe", "pwsh.exe"):
        for rx, pts, why in PS_RULES:
            if re.search(rx, cmd):
                add(pts, why, "T1059.001")
    for lname, rx, pts, why, tid in LOLBIN_RULES:
        if name == lname and re.search(rx, cmd):
            add(pts, why, tid)
    if name == "cmd.exe" and re.search(r"/c.*(?:powershell|mshta|certutil|bitsadmin).*" + _URL, cmd):
        add(25, "cmd chaining LOLBin with URL", "T1059.003")

    # injection-like / masquerading traits observable from user mode
    if name in SYSTEM_NAMES and exe_l and not exe_l.startswith(windir):
        add(50, f"System process name '{name}' running outside Windows directory", "T1036.005")
    if name == "svchost.exe" and parent and pname not in ("services.exe", "svchost.exe", ""):
        add(30, f"svchost.exe with unexpected parent '{pname}'", "T1055")
    if name in ("lsass.exe", "csrss.exe", "winlogon.exe") and pname in OFFICE | BROWSERS | SCRIPT_HOSTS:
        add(40, f"Critical system process started by '{pname}'", "T1055")
    if exe and proc.get("exe_exists") is False:
        add(20, "Image file no longer exists on disk (possible hollowing/self-delete)", "T1070.004")
    return min(score, 100), reasons, mitre


# ----------------------------------------------------------------------------- autoruns
def read_autoruns() -> dict[str, str]:
    """Snapshot of persistence locations: {location_key: value}. Read-only."""
    entries: dict[str, str] = {}
    if os.name == "nt":
        try:
            import winreg
            hives = [("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)]
            keys = [r"Software\Microsoft\Windows\CurrentVersion\Run",
                    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"]
            for hname, hive in hives:
                for sub in keys:
                    try:
                        with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ) as k:
                            i = 0
                            while True:
                                try:
                                    vname, val, _ = winreg.EnumValue(k, i)
                                except OSError:
                                    break
                                entries[f"reg:{hname}\\{sub}\\{vname}"] = str(val)[:1024]
                                i += 1
                    except OSError:
                        continue
        except Exception:
            pass
    appdata = os.environ.get("APPDATA", "")
    progdata = os.environ.get("PROGRAMDATA", "C:\\ProgramData")
    for folder in (os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"),
                   os.path.join(progdata, r"Microsoft\Windows\Start Menu\Programs\StartUp")):
        try:
            for f in os.listdir(folder):
                if f.lower() != "desktop.ini":
                    entries[f"startup:{os.path.join(folder, f)}"] = f
        except OSError:
            continue
    tasks = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "Tasks")
    try:
        for root, _dirs, files in os.walk(tasks):
            for f in files:
                rel = os.path.relpath(os.path.join(root, f), tasks)
                entries[f"task:\\{rel}"] = rel
    except OSError:
        pass
    return entries


def score_autorun(key: str, value: str) -> tuple[int, list[str]]:
    v = (value or "").lower()
    score, reasons = 30, [f"New persistence entry: {key}"]
    if user_writable_kind(v):
        score += 20
        reasons.append("points to a user-writable location")
    if re.search(r"powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|cmd(?:\.exe)? /c", v):
        score += 20
        reasons.append("launches a script host / LOLBin")
    if re.search(r"-enc|frombase64|" + _URL, v):
        score += 20
        reasons.append("contains encoded command or URL")
    return min(score, 100), reasons


class BehaviorMonitor:
    def __init__(self, core: Any, *, process_lister: Callable[[], list[dict]] | None = None,
                 autorun_reader: Callable[[], dict[str, str]] | None = None,
                 clock: Callable[[], float] = time.time):
        self.core = core
        self.settings = getattr(core, "settings", None)
        self.log = _SafeLog(core, MODULE)
        self._process_lister = process_lister or self._default_process_lister
        self._autorun_reader = autorun_reader or read_autoruns
        self._clock = clock
        self._lock = threading.RLock()
        self._seen: set[tuple[int, float]] = set()
        self._first_tick = True
        self._baseline: dict[str, str] | None = None
        self._alert_times: collections.deque[float] = collections.deque()
        self.alerts: collections.deque[dict] = collections.deque(maxlen=300)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._last_persist_check = 0.0
        self.stats = collections.Counter()

    def _c(self, key: str) -> Any:
        return cfg(self.settings, f"behavior.{key}", DEFAULTS[key])

    def _default_process_lister(self) -> list[dict]:
        """Cheap facts for every process; command line and user (slow: they open each process) only for
        processes this monitor has not analysed yet, since only those are analysed."""
        import psutil
        out = []
        seen = self._seen
        for p in psutil.process_iter(["pid", "ppid", "name", "exe", "create_time"]):
            try:
                info = dict(p.info)
                if (info.get("pid"), info.get("create_time") or 0.0) not in seen:
                    try:
                        info["cmdline"] = p.cmdline()
                    except Exception:
                        info["cmdline"] = None
                    try:
                        info["username"] = p.username()
                    except Exception:
                        info["username"] = None
                out.append(info)
            except Exception:
                continue
        return out

    # ------------------------------------------------------------------ processes
    def tick(self) -> list[dict]:
        """One scan of the process table. Returns alerts raised."""
        try:
            procs = list(self._process_lister())
        except Exception as exc:
            self.log("error", "Process enumeration failed", {"error": repr(exc)}, key="enum")
            return []
        by_pid = {p.get("pid"): p for p in procs}
        current: set[tuple[int, float]] = set()
        raised: list[dict] = []
        analyze = not self._first_tick or self._c("analyze_existing")
        for p in procs:
            key = (p.get("pid"), p.get("create_time") or 0.0)
            current.add(key)
            if key in self._seen or not analyze:
                continue
            try:
                a = self.analyze(p, by_pid.get(p.get("ppid")))
                if a:
                    raised.append(a)
            except Exception as exc:
                self.log("error", "Process analysis failed", {"pid": p.get("pid"), "error": repr(exc)},
                         key="analyze")
        with self._lock:
            self._seen = current
            self._first_tick = False
        self.stats["ticks"] += 1
        return raised

    def analyze(self, proc: dict, parent: dict | None) -> dict | None:
        if proc.get("pid") in (0, 4) or proc.get("pid") == os.getpid():
            return None
        from ..engine.pipeline import is_excluded_path
        if proc.get("exe") and is_excluded_path(proc["exe"], getattr(self.core, "settings", None)):
            return None  # program lives in a folder the user excluded (e.g. their own builds)
        score, reasons, mitre = score_process(proc, parent)
        self.stats["analyzed"] += 1
        if score < int(self._c("info_threshold")):
            return None
        data = {"pid": proc.get("pid"), "name": proc.get("name"), "exe": proc.get("exe"),
                "cmdline": _cmdline_str(proc.get("cmdline"))[:2000],
                "parent": {"pid": (parent or {}).get("pid"), "name": (parent or {}).get("name"),
                           "exe": (parent or {}).get("exe")},
                "user": proc.get("username"), "score": score, "reasons": reasons, "mitre": mitre}
        if score < int(self._c("alert_threshold")):
            self.log("info", f"Low-confidence behavior: {proc.get('name')}", data,
                     key=f"info:{proc.get('name')}")
            return None
        severity = "critical" if score >= 85 else "high" if score >= 65 else "medium"
        return self._alert("process", severity, f"Suspicious behavior: {proc.get('name')}", data)

    # ------------------------------------------------------------------ persistence
    def load_baseline(self) -> dict[str, str] | None:
        db = getattr(self.core, "db", None)
        if db is None:
            return None
        try:
            rows = db.query("SELECT data FROM events WHERE module=? AND message=? ORDER BY id DESC LIMIT 1",
                            (MODULE, "autorun_baseline"))
            if rows:
                return json.loads(rows[0]["data"]).get("entries")
        except Exception:
            return None
        return None

    def save_baseline(self, entries: dict[str, str]) -> None:
        self._baseline = dict(entries)
        db = getattr(self.core, "db", None)
        if db is not None:
            try:
                db.log_event("info", MODULE, "autorun_baseline", {"entries": entries, "count": len(entries)})
            except Exception:
                pass

    def check_persistence(self) -> list[dict]:
        try:
            snap = dict(self._autorun_reader())
        except Exception as exc:
            self.log("error", "Autorun snapshot failed", {"error": repr(exc)}, key="autorun")
            return []
        if self._baseline is None:
            self._baseline = self.load_baseline()
        if self._baseline is None:
            self.save_baseline(snap)
            return []
        raised = []
        added = {k: v for k, v in snap.items() if k not in self._baseline or self._baseline[k] != v}
        removed = [k for k in self._baseline if k not in snap]
        for k, v in added.items():
            score, reasons = score_autorun(k, v)
            if k in self._baseline:
                reasons[0] = f"Persistence entry changed: {k}"
            severity = "high" if score >= 65 else "medium"
            a = self._alert("persistence", severity, "New autorun persistence detected",
                            {"location": k, "value": v, "score": score, "reasons": reasons,
                             "mitre": ["T1547.001" if k.startswith(("reg:", "startup:")) else "T1053.005"]})
            if a:
                raised.append(a)
        if removed:
            self.log("info", "Autorun entries removed", {"removed": removed[:50]}, key="autorun_removed")
        if added or removed:
            self.save_baseline(snap)
        return raised

    # ------------------------------------------------------------------ alerts
    def _alert(self, kind: str, severity: str, message: str, data: dict) -> dict | None:
        now = self._clock()
        with self._lock:
            while self._alert_times and now - self._alert_times[0] > 60:
                self._alert_times.popleft()
            if len(self._alert_times) >= int(self._c("max_alerts_per_min")):
                self.stats["suppressed"] += 1
                return None
            self._alert_times.append(now)
        alert = {"module": MODULE, "kind": kind, "severity": severity, "message": message, "ts": now, **data}
        self.alerts.append(alert)
        self.stats["alerts"] += 1
        self.log.publish("alert", alert)
        self.log("warning", message, alert, key=f"alert:{kind}:{data.get('name') or data.get('location')}")
        return alert

    # ------------------------------------------------------------------ lifecycle
    def _loop(self) -> None:
        interval = float(self._c("interval_s"))
        pinterval = float(self._c("persistence_interval_s"))
        while not self._stop.is_set():
            try:
                self.tick()
                now = time.monotonic()
                if now - self._last_persist_check >= pinterval:
                    self._last_persist_check = now
                    self.check_persistence()
            except Exception as exc:
                self.log("error", "Behavior loop error", {"error": repr(exc)}, key="loop")
            self._stop.wait(interval)

    def start(self) -> dict:
        with self._lock:
            if self._running:
                return self.status()
            self._running = True
            self._stop.clear()
            self._last_persist_check = 0.0
        self._thread = threading.Thread(target=self._loop, name="aegis-behavior", daemon=True)
        self._thread.start()
        self.log("info", "Behavior monitor started", {})
        return self.status()

    def stop(self, timeout: float = 5.0) -> dict:
        with self._lock:
            if not self._running:
                return self.status()
            self._running = False
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
            self._thread = None
        self.log("info", "Behavior monitor stopped", {})
        return self.status()

    def status(self) -> dict:
        return {"running": self._running, "tracked_processes": len(self._seen),
                "alerts": self.stats["alerts"], "suppressed": self.stats["suppressed"],
                "analyzed": self.stats["analyzed"],
                "baseline_entries": len(self._baseline or {})}
