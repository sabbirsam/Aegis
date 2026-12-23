"""Running processes: signer status, lazy SHA-256, local reputation, risk score, scan and guarded terminate."""
from __future__ import annotations

import hashlib
import logging
import os
import sys
import threading
import time
from typing import Any, Callable

from ..engine import features as feats_mod, heuristics
from ..engine.features import classify_location
from .authenticode import verify as _verify_trust
from .common import ToolError, clamp, ensure_schema, needs_admin

log = logging.getLogger("aegis.tools.processes")

# Never terminated through the API (lower-case image names).
PROTECTED_NAMES = {"system", "system idle process", "registry", "memcompression", "secure system", "csrss.exe",
                   "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "smss.exe", "lsm.exe",
                   "fontdrvhost.exe", "dwm.exe"}
# Security products are never terminated: Aegis runs alongside them and must not tamper with them.
SECURITY_PRODUCTS = {"msmpeng.exe", "mpdefendercoreservice.exe", "nissrv.exe", "mpcmdrun.exe", "mssense.exe",
                     "securityhealthservice.exe", "securityhealthsystray.exe", "smartscreen.exe", "sgrmbroker.exe",
                     "avastsvc.exe", "avastui.exe", "avgsvc.exe", "avgui.exe", "ekrn.exe", "egui.exe", "avp.exe",
                     "avpui.exe", "mbamservice.exe", "mbam.exe", "mcshield.exe", "nortonsecurity.exe",
                     "bdservicehost.exe", "vsserv.exe", "sophosfs.exe", "savservice.exe", "ntrtscan.exe",
                     "avguard.exe", "fshoster32.exe", "wrsa.exe", "cmdagent.exe", "csfalconservice.exe"}
MAX_HASH_BYTES = 256 * 1024 * 1024
LIST_BUDGET_S = 2.5          # time spent computing hashes/signatures per listing; the rest fills in next call


def _psutil_lister() -> list[dict]:
    import psutil
    out = []
    attrs = ["pid", "name", "username", "exe", "cmdline", "create_time", "memory_info", "cpu_percent"]
    for p in psutil.process_iter(attrs):
        i = p.info
        mem = i.get("memory_info")
        out.append({"pid": i["pid"], "name": i.get("name") or "", "user": i.get("username") or "",
                    "exe": i.get("exe") or "", "cmdline": i.get("cmdline") or [],
                    "create_time": i.get("create_time"), "cpu": i.get("cpu_percent") or 0.0,
                    "mem_mb": round((mem.rss if mem else 0) / 1048576, 1)})
    return out


def _psutil_terminate(pid: int) -> None:
    import psutil
    try:
        p = psutil.Process(pid)
        p.terminate()
        _, alive = psutil.wait_procs([p], timeout=3)
        if alive:
            p.kill()
    except psutil.NoSuchProcess:
        raise ProcessLookupError(pid)
    except psutil.AccessDenied:
        raise PermissionError(pid)


def short_cmdline(cmdline: list[str] | str, limit: int = 140) -> str:
    s = cmdline if isinstance(cmdline, str) else " ".join(cmdline or [])
    return s if len(s) <= limit else s[:limit - 1] + "\u2026"


class ProcessTools:
    def __init__(self, core, *, lister: Callable[[], list[dict]] | None = None,
                 verifier: Callable[[str], dict] | None = None, terminator: Callable[[int], None] | None = None,
                 analyzer: Callable[[str], Any] | None = None, self_pid: int | None = None,
                 sysroot: str | None = None, budget_s: float = LIST_BUDGET_S):
        self.core = core
        self.db = core.db
        self.lister = lister or _psutil_lister
        self.verifier = verifier or _verify_trust
        self.terminator = terminator or _psutil_terminate
        self.analyzer = analyzer
        self.self_pid = self_pid if self_pid is not None else os.getpid()
        self.sysroot = (sysroot or os.environ.get("SystemRoot", "C:\\Windows")).lower().rstrip("\\/")
        self.budget_s = budget_s
        self._lock = threading.RLock()
        self._cache: dict[tuple[str, float], dict] = {}     # (path, mtime) -> {sha256, trust, heur, feats}
        self._seen_keys: set[tuple] = set()                 # (sha, pid, create_time) already counted
        self._warmer: threading.Thread | None = None
        ensure_schema(self.db)

    # ------------------------------------------------------------------ per-file info (cached by path+mtime)
    def _file_info(self, path: str, deadline: float | None) -> dict | None:
        try:
            st = os.stat(path)
        except OSError:
            return {"missing": True}
        key = (path, st.st_mtime)
        with self._lock:
            hit = self._cache.get(key)
        if hit is not None:
            return hit
        if deadline is not None and time.monotonic() > deadline:
            return None  # budget spent: fill in on a later call
        info: dict[str, Any] = {"missing": False, "size": st.st_size}
        if st.st_size <= MAX_HASH_BYTES:
            try:
                h = hashlib.sha256()
                with open(path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                info["sha256"] = h.hexdigest()
            except OSError:
                info["sha256"] = ""
        else:
            info["sha256"] = ""
        try:
            info["trust"] = self.verifier(path) or {"status": "unknown", "signer": ""}
        except Exception:
            info["trust"] = {"status": "unknown", "signer": ""}
        try:
            f = feats_mod.extract(path, max_bytes=4 * 1024 * 1024)
            # "certificate present" (engine v3: is_signed means verified, cert_present means a certificate exists)
            info["is_signed_presence"] = bool(f.get("cert_present", f.get("is_signed")))
            info["heur"] = heuristics.analyze(f, self.core.settings)
        except Exception:
            info["is_signed_presence"], info["heur"] = False, None
        with self._lock:
            if len(self._cache) > 4000:
                self._cache.clear()
            self._cache[key] = info
        return info

    # ------------------------------------------------------------------ reputation (SQLite)
    def _reputation(self, sha: str, path: str, count_key: tuple | None) -> dict:
        now = time.time()
        rows = self.db.query("SELECT * FROM reputation WHERE sha256=?", (sha,))
        if not rows:
            self.db.execute("INSERT OR IGNORE INTO reputation(sha256,first_seen,last_seen,seen_count,path) VALUES(?,?,?,?,?)",
                            (sha, now, now, 1, path))
            if count_key:
                self._seen_keys.add(count_key)
            return {"first_seen": now, "seen_count": 1, "last_verdict": None}
        r = rows[0]
        if count_key and count_key not in self._seen_keys:
            self._seen_keys.add(count_key)
            self.db.execute("UPDATE reputation SET seen_count=seen_count+1, last_seen=?, path=? WHERE sha256=?",
                            (now, path, sha))
            r["seen_count"] += 1
        return r

    def _set_verdict(self, sha: str, verdict: str) -> None:
        if sha:
            self.db.execute("UPDATE reputation SET last_verdict=? WHERE sha256=?", (verdict, sha))

    # ------------------------------------------------------------------ risk
    def _risk(self, path: str, info: dict | None, name: str, seen_count: int) -> tuple[int, list[str]]:
        reasons: list[str] = []
        if not path:
            return 0, ["The program file could not be read (protected or system process)"]
        loc = classify_location(path)
        trust = (info or {}).get("trust", {}) if info else {}
        status = trust.get("status", "unknown")
        if status == "unknown" and info and not info.get("missing"):
            status = "present" if info.get("is_signed_presence") else "unsigned"
        score = 0.0
        heur = (info or {}).get("heur")
        if heur is not None:
            score += float(heur.score) * 0.5
            reasons += list(heur.reasons or [])[:3]
        if info and info.get("missing"):
            score += 30
            reasons.append("The program file no longer exists on disk")
        if loc == "temp":
            score += 25
            reasons.append("Runs from a Temp folder")
        elif loc == "downloads":
            score += 15
            reasons.append("Runs from the Downloads folder")
        elif loc == "appdata":
            score += 10
            reasons.append("Runs from the AppData folder")
        if status == "invalid":
            score += 40
            reasons.append("The digital signature is present but not valid")
        elif status == "unsigned":
            score += 10 if loc in ("system", "program_files") else 15
            reasons.append("Not digitally signed")
        elif status == "valid":
            score -= 25
        if loc == "system" and status == "valid":
            score = 0
        if info and seen_count <= 1 and status in ("unsigned", "invalid", "present"):
            score += 5
            reasons.append("Seen for the first time on this computer")
        return clamp(score), reasons

    # ------------------------------------------------------------------ listing
    def list(self) -> list[dict]:
        deadline = time.monotonic() + self.budget_s
        rows: list[dict] = []
        pending: list[str] = []
        for p in self.lister():
            path = p.get("exe") or ""
            if not os.path.isabs(path):
                path = ""  # kernel pseudo-processes report a bare name such as "MemCompression"
            info = self._file_info(path, deadline) if path else None
            if path and info is None:
                pending.append(path)
            sha, first_seen, seen, verdict = None, None, None, None
            if info and not info.get("missing") and info.get("sha256"):
                sha = info["sha256"]
                rep = self._reputation(sha, path, (sha, p["pid"], p.get("create_time")))
                first_seen, seen, verdict = rep.get("first_seen"), rep.get("seen_count"), rep.get("last_verdict")
            trust = (info or {}).get("trust") or {}
            status = trust.get("status", "unknown") if info else "unknown"
            signed: bool | None
            if status in ("valid", "unsigned", "invalid"):
                signed = status == "valid"
            elif info and not info.get("missing"):
                signed = bool(info.get("is_signed_presence"))
            else:
                signed = None
            risk, reasons = self._risk(path, info, p.get("name", ""), seen or 1)
            rows.append({
                "pid": p["pid"], "name": p.get("name", ""), "user": p.get("user", ""), "path": path,
                "cmdline_short": short_cmdline(p.get("cmdline") or ""), "started": _iso(p.get("create_time")),
                "cpu": round(float(p.get("cpu") or 0), 1), "mem_mb": p.get("mem_mb", 0),
                "signed": signed, "signature": status, "signer": trust.get("signer", "") or "",
                "sha256": sha, "first_seen": _iso(first_seen), "seen_count": seen or 0, "last_verdict": verdict,
                "risk": risk, "risk_score": risk,
                "risk_level": "high" if risk >= 70 else "medium" if risk >= 35 else "low", "reasons": reasons, "pending": bool(path and info is None),
            })
        rows.sort(key=lambda r: (-r["risk"], r["name"].lower()))
        self._warm(pending)
        return rows

    def _warm(self, paths: list[str]) -> None:
        """Finish hashing and signature checks in the background so the next listing is complete."""
        with self._lock:
            if not paths or (self._warmer is not None and self._warmer.is_alive()):
                return

            def work():
                for path in dict.fromkeys(paths):
                    try:
                        self._file_info(path, None)
                    except Exception:
                        log.debug("could not inspect %s", path, exc_info=True)

            self._warmer = threading.Thread(target=work, name="aegis-proc-info", daemon=True)
            self._warmer.start()

    # ------------------------------------------------------------------ actions
    def _find(self, pid: int) -> dict:
        for p in self.lister():
            if p["pid"] == pid:
                return p
        raise ToolError(404, "not_found", "That process is no longer running.")

    def scan(self, pid: int) -> dict:
        proc = self._find(pid)
        path = proc.get("exe") or ""
        if not path or not os.path.isfile(path):
            raise ToolError(409, "no_image", "The program file of this process cannot be read.")
        if self.analyzer is not None:
            finding = self.analyzer(path)
        else:
            from ..engine.pipeline import analyze_file
            finding = analyze_file(path, self.core.settings, self.core.sigdb)
        d = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        d["verdict"] = str(d.get("verdict") or "").upper()
        self._set_verdict(d.get("sha256") or "", d["verdict"])
        return d

    def check_terminable(self, proc: dict, force: bool = False) -> None:
        pid, name = proc["pid"], str(proc.get("name") or "").lower()
        path = str(proc.get("exe") or "").lower().replace("/", "\\")
        if pid in (0, 4):
            raise ToolError(403, "protected_process", "This is a core Windows process and cannot be terminated.")
        frozen_self = bool(getattr(sys, "frozen", False)) and path and os.path.normcase(path) == os.path.normcase(os.path.abspath(sys.executable))
        args = [str(a).lower() for a in proc.get("cmdline") or []] if isinstance(proc.get("cmdline"), list) else []
        runs_aegis = any(a == "-m" and b.split(".")[0] == "aegis" for a, b in zip(args, args[1:]))
        if pid == self.self_pid or frozen_self or runs_aegis or name.startswith("aegis"):
            raise ToolError(403, "protected_process", "Aegis Shield cannot terminate itself here. Close it from its window.")
        if name in SECURITY_PRODUCTS:
            raise ToolError(403, "protected_process", "This belongs to a security product. Aegis never stops it.")
        if name in PROTECTED_NAMES:
            raise ToolError(403, "protected_process", "This is a critical Windows process. Terminating it can crash Windows.")
        if name == "svchost.exe" and (not path or path.startswith(self.sysroot + "\\")):
            raise ToolError(403, "protected_process", "This is a Windows service host and cannot be terminated here.")
        if name == "explorer.exe" and not force:
            raise ToolError(409, "needs_force", "Terminating Windows Explorer closes your desktop and taskbar. "
                                                "Send force=true if you really want that.")

    def terminate(self, pid: int, confirm: Any, force: bool = False) -> dict:
        if confirm is not True:
            raise ToolError(422, "confirm_required", "Send {\"confirm\": true} to terminate a process.")
        if pid in (0, 4):
            raise ToolError(403, "protected_process", "This is a core Windows process and cannot be terminated.")
        proc = self._find(pid)
        self.check_terminable(proc, force=bool(force))
        try:
            self.terminator(pid)
        except PermissionError:
            raise needs_admin()
        except ProcessLookupError:
            raise ToolError(404, "not_found", "That process is no longer running.")
        self.db.log_event("warning", "tools", "Process terminated by user",
                          {"pid": pid, "name": proc.get("name"), "path": proc.get("exe")})
        return {"ok": True, "pid": pid, "name": proc.get("name")}


def _iso(ts) -> str | None:
    if not ts:
        return None
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(float(ts)))
    except (OSError, ValueError, OverflowError):
        return None
