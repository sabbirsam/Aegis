"""Microsoft Defender side by side with Aegis: its status and what it found, shown inside Aegis.

Windows turns Defender's real-time scanning off by itself only for antivirus products registered with Windows
Security Center, which needs Microsoft's MVI membership and a Microsoft-signed early-launch (ELAM) driver. Until
Aegis has that, both run together. This module reads (never changes) Defender's state so the user sees in one place
which threats each product handled, and which ones both caught.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from typing import Any

from fastapi import APIRouter, Body

NAME = "defender"
SEVERITY = {0: "unknown", 1: "low", 2: "moderate", 4: "high", 5: "severe"}
# MSFT_MpThreatDetection.ThreatStatusID
REMOVED_IDS = {3, 4, 5}      # cleaned, quarantined, removed
ALLOWED_IDS = {6}            # allowed by the user in Windows Security
STATUS_TEXT = {1: "unknown", 2: "detected", 3: "cleaned", 4: "quarantined", 5: "removed", 6: "allowed", 7: "blocked",
               102: "quarantine failed", 103: "remove failed", 104: "allow failed", 105: "abandoned", 107: "block failed"}

_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$s = Get-MpComputerStatus
$names = @{}
Get-MpThreat | ForEach-Object { $names[[string]$_.ThreatID] = @{ n = $_.ThreatName; sev = [int]$_.SeverityID; act = [bool]$_.IsActive } }
$det = @(Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 100 | ForEach-Object {
  @{ id = [string]$_.ThreatID; t = $_.InitialDetectionTime.ToUniversalTime().ToString('o'); ok = [bool]$_.ActionSuccess; st = [int]$_.ThreatStatusID; res = @($_.Resources) } })
@{ ok = [bool]$s; rt = [bool]$s.RealTimeProtectionEnabled; av = [bool]$s.AntivirusEnabled; mode = [string]$s.AMRunningMode;
   tamper = [bool]$s.IsTamperProtected; sig = if ($s) { $s.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } else { '' };
   threats = $names; det = $det } | ConvertTo-Json -Depth 6 -Compress
"""


def _run_ps(script: str, timeout: float = 30) -> str:
    flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                       capture_output=True, text=True, timeout=timeout, creationflags=flags)
    return r.stdout


def clean_resource(r: str) -> str | None:
    """'file:_C:\\x\\a.lnk->[CMDEmbedded]' -> 'C:\\x\\a.lnk'. Registry, process and other kinds are kept as-is."""
    if not isinstance(r, str) or not r:
        return None
    kind, _, rest = r.partition(":_")
    if not rest:
        return r
    rest = rest.split("->", 1)[0]
    return rest if kind in ("file", "containerfile") else f"{kind}: {rest}"


def parse(raw: dict, aegis_paths: set[str] | None = None) -> dict:
    aegis_paths = aegis_paths or set()
    names = raw.get("threats") or {}
    items = []
    for d in raw.get("det") or []:
        info = names.get(str(d.get("id"))) or {}
        paths = []
        for r in d.get("res") or []:
            p = clean_resource(r)
            if p and p not in paths:
                paths.append(p)
        items.append({"time": d.get("t") or "", "threat": info.get("n") or f"Threat {d.get('id')}",
                      "severity": SEVERITY.get(int(info.get("sev") or 0), "unknown"),
                      "active": bool(info.get("act")) and not d.get("ok"), "handled": bool(d.get("ok")),
                      "status_id": int(d.get("st") or 0), "status": STATUS_TEXT.get(int(d.get("st") or 0), ""),
                      "paths": paths[:20],
                      "file_gone": bool(paths) and all(":" in p[:3] and not os.path.exists(p) for p in paths),
                      "also_aegis": any(p.lower() in aegis_paths for p in paths)})
    merged: dict[tuple, dict] = {}
    for it in items:  # newest first: the first of each threat+files pair is kept, later repeats are counted
        key = (it["threat"], tuple(sorted(it["paths"])))
        if key in merged:
            merged[key]["times"] += 1
            merged[key]["active"] = merged[key]["active"] or it["active"]
        else:
            it["times"] = 1
            merged[key] = it
    items = list(merged.values())
    return {"available": bool(raw.get("ok")), "realtime": bool(raw.get("rt")), "enabled": bool(raw.get("av")),
            "mode": raw.get("mode") or "", "tamper_protected": bool(raw.get("tamper")),
            "signatures_updated": raw.get("sig") or "", "items": items,
            "active": sum(1 for i in items if i["active"])}


def _ps_list(items: list[str]) -> str:
    return "@(" + ",".join("'" + i.replace("'", "''") + "'" for i in items) + ")"


def sync_script(add_paths, add_exts, rm_paths, rm_exts, restore) -> str:
    """PowerShell run as administrator: Defender exclusions in step with Aegis, and files Defender took back."""
    lines = ["$ErrorActionPreference = 'Stop'", "$rc = 0"]
    for cmd, arg, items in (("Add", "ExclusionPath", add_paths), ("Add", "ExclusionExtension", add_exts),
                            ("Remove", "ExclusionPath", rm_paths), ("Remove", "ExclusionExtension", rm_exts)):
        if items:
            lines.append(f"try {{ {cmd}-MpPreference -{arg} {_ps_list(items)} }} catch {{ $rc = 1 }}")
    if restore:
        lines.append("$mp = Join-Path $env:ProgramFiles 'Windows Defender\\MpCmdRun.exe'")
        lines.append(f"foreach ($p in {_ps_list(restore)}) {{ if (-not (Test-Path -LiteralPath $p)) "
                     "{ try { & $mp -Restore -FilePath $p | Out-Null } catch { } } }")
    lines.append("exit $rc")
    return "\n".join(lines)


def run_elevated(script: str, timeout: float = 180) -> str:
    """Run ``script`` as administrator (UAC prompt when Aegis itself is not elevated).
    Returns 'ok', 'failed', 'cancelled' (the user said no) or 'error'."""
    import base64
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    args = f"-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand {enc}"
    try:
        import ctypes
        from ctypes import wintypes
        if ctypes.windll.shell32.IsUserAnAdmin():
            r = subprocess.run(["powershell", *args.split(" ")], capture_output=True, timeout=timeout,
                               creationflags=0x08000000)
            return "ok" if r.returncode == 0 else "failed"

        class SEI(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                        ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                        ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                        ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                        ("dwHotKey", wintypes.DWORD), ("hIcon", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]
        sei = SEI()
        sei.cbSize = ctypes.sizeof(SEI)
        sei.fMask = 0x00000040  # SEE_MASK_NOCLOSEPROCESS
        sei.lpVerb, sei.lpFile, sei.lpParameters, sei.nShow = "runas", "powershell.exe", args, 0
        if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(sei)):
            return "cancelled" if ctypes.GetLastError() == 1223 else "error"
        k32 = ctypes.windll.kernel32
        k32.WaitForSingleObject(sei.hProcess, int(timeout * 1000))
        code = wintypes.DWORD()
        k32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
        k32.CloseHandle(sei.hProcess)
        return "ok" if code.value == 0 else "failed"
    except Exception:
        return "error"


class DefenderView:
    TTL = 120
    DEBOUNCE_S = 1.5

    def __init__(self, core: Any, runner=_run_ps, elevated=run_elevated):
        self.core, self.runner, self.elevated = core, runner, elevated
        self._cache: tuple[float, dict] | None = None
        self._lock = threading.Lock()
        self._q_lock = threading.Lock()
        self._queue: dict[str, list] = {"add_paths": [], "add_exts": [], "rm_paths": [], "rm_exts": [], "restore": []}
        self._timer: threading.Timer | None = None

    # ---- "safe in Aegis" = "safe in Defender"
    def sync_enabled(self) -> bool:
        if os.name != "nt" or os.environ.get("AEGIS_NO_DEFENDER_SYNC"):
            return False
        st = getattr(self.core, "settings", None)
        return bool(st.get("defender.sync_exclusions", True)) if st is not None else False

    def _synced(self) -> list[dict]:
        return list(self.core.settings.get("defender.synced", []) or [])

    def on_exclusion(self, op: str, kind: str, value: str, paths: list[str] | None = None) -> bool:
        """Called by the core when an exclusion is added or removed. Returns True if queued for Defender."""
        if not self.sync_enabled() or kind not in ("path", "extension", "hash"):
            return False
        items = [value] if kind != "hash" else [p for p in (paths or []) if p]
        dkind = "extension" if kind == "extension" else "path"
        if not items:
            return False
        synced = self._synced()
        with self._q_lock:
            for v in items:
                if op == "add":
                    self._queue["add_exts" if dkind == "extension" else "add_paths"].append(v)
                    if dkind == "path":
                        self._queue["restore"].append(v)
                    if not any(x["kind"] == dkind and x["value"].lower() == v.lower() for x in synced):
                        synced.append({"kind": dkind, "value": v, "ts": time.time()})
                else:  # only remove what Aegis itself added
                    if any(x["kind"] == dkind and x["value"].lower() == v.lower() for x in synced):
                        self._queue["rm_exts" if dkind == "extension" else "rm_paths"].append(v)
                        synced = [x for x in synced if not (x["kind"] == dkind and x["value"].lower() == v.lower())]
            self.core.settings.update({"defender": {"synced": synced}})
            if self._timer is None:
                self._timer = threading.Timer(self.DEBOUNCE_S, self.flush)
                self._timer.daemon = True
                self._timer.start()
        return True

    def flush(self) -> str | None:
        with self._q_lock:
            q = {k: list(dict.fromkeys(v)) for k, v in self._queue.items()}
            for v in self._queue.values():
                v.clear()
            self._timer = None
        if not any(q.values()):
            return None
        res = self.elevated(sync_script(q["add_paths"], q["add_exts"], q["rm_paths"], q["rm_exts"], q["restore"]))
        n = len(q["add_paths"]) + len(q["add_exts"])
        bus = getattr(self.core, "bus", None)
        msg = {"ok": ("info", "Microsoft Defender updated",
                      f"{n} item{'s' if n != 1 else ''} you marked safe will not be flagged by Defender either." if n
                      else "Removed from Microsoft Defender exclusions."),
               "cancelled": ("warn", "Microsoft Defender was not updated",
                             "Windows asked for permission and it was not given, so Defender may still flag this file."),
               }.get(res, ("warn", "Microsoft Defender was not updated",
                           "Aegis could not change Defender's settings (an organisation policy may control them)."))
        try:
            self.core.db.log_event("info" if res == "ok" else "warning", "defender", msg[1],
                                   {"result": res, "add": q["add_paths"] + q["add_exts"],
                                    "remove": q["rm_paths"] + q["rm_exts"]})
        except Exception:
            pass
        if bus is not None:
            try:
                bus.publish("defender", {"level": msg[0], "title": msg[1], "message": msg[2]})
            except Exception:
                pass
        return res

    def _aegis_paths(self) -> set[str]:
        try:
            rows = self.core.db.query("SELECT path FROM detections ORDER BY id DESC LIMIT 5000")
            return {str(r["path"]).lower() for r in rows if r.get("path")}
        except Exception:
            return set()

    def status(self, refresh: bool = False) -> dict:
        if os.name != "nt":
            return {"available": False, "items": [], "active": 0}
        with self._lock:
            if not refresh and self._cache and time.time() - self._cache[0] < self.TTL:
                return self._cache[1]
            try:
                out = self.runner(_PS)
                raw = json.loads(out.strip().splitlines()[-1]) if out and out.strip() else {}
            except (subprocess.TimeoutExpired, ValueError, OSError, IndexError):
                raw = {}
            view = parse(raw, self._aegis_paths())
            self._cache = (time.time(), view)
            return view

    # ---- Defender -> Aegis: what Defender quarantined or allowed is reflected in Aegis's own list
    def reconcile(self, view: dict | None = None) -> dict:
        """Open Aegis detections whose file Defender quarantined/removed become "Quarantined by Defender"; files the
        user allowed in Windows Security become "Allowed in Defender" and are excluded in Aegis too."""
        out = {"quarantined": 0, "allowed": 0}
        try:
            rows = self.core.db.query("SELECT id, path FROM detections WHERE action IS NULL OR action IN ('none','reported')")
        except Exception:
            return out
        if not rows:
            return out
        view = view or self.status(refresh=True)
        latest: dict[str, int] = {}
        for it in view.get("items") or []:  # newest first: the first status seen for a file is its current one
            for p in it.get("paths") or []:
                latest.setdefault(p.lower(), int(it.get("status_id") or 0))
        allowed_paths = []
        for r in rows:
            st = latest.get(str(r.get("path") or "").lower())
            if st in REMOVED_IDS:
                self.core.db.execute("UPDATE detections SET action='defender_quarantined' WHERE id=?", (r["id"],))
                out["quarantined"] += 1
            elif st in ALLOWED_IDS:
                self.core.db.execute("UPDATE detections SET action='defender_allowed' WHERE id=?", (r["id"],))
                allowed_paths.append(r["path"])
                out["allowed"] += 1
        for p in dict.fromkeys(allowed_paths):
            try:
                self.core.add_exclusion("path", p, sync_defender=False)
            except Exception:
                pass
        if out["quarantined"] or out["allowed"]:
            parts = []
            if out["quarantined"]:
                parts.append(f"{out['quarantined']} quarantined by Microsoft Defender")
            if out["allowed"]:
                parts.append(f"{out['allowed']} allowed in Microsoft Defender (now excluded in Aegis too)")
            try:
                self.core.db.log_event("info", "defender", "Updated from Microsoft Defender", out)
                self.core.bus.publish("defender.sync", {"level": "info", "title": "Updated from Microsoft Defender",
                                                        "message": "; ".join(parts) + "."})
            except Exception:
                pass
        return out

    def _watch(self) -> None:
        while not self._stop.wait(5):
            due = self._kick and time.time() >= self._kick
            if not due and time.time() - self._last_rec < 120:
                continue
            self._kick = 0.0
            self._last_rec = time.time()
            try:
                if self.core.db.query("SELECT COUNT(*) AS n FROM detections WHERE action IS NULL "
                                      "OR action IN ('none','reported')")[0]["n"]:
                    self.reconcile()
            except Exception:
                pass

    def _on_bus(self, ev: dict) -> None:
        if str(ev.get("type") or ev.get("topic") or "").startswith(("detection", "threat")):
            self._kick = time.time() + 8  # give Defender a moment to act on the same file

    def start(self) -> None:
        if os.name != "nt" or os.environ.get("AEGIS_NO_DEFENDER_SYNC") or getattr(self, "_thread", None) is not None:
            return
        self._stop, self._kick, self._last_rec = threading.Event(), 0.0, 0.0
        bus = getattr(self.core, "bus", None)
        if bus is not None:
            try:
                self._unsub = bus.subscribe(self._on_bus)
            except Exception:
                self._unsub = None
        self._thread = threading.Thread(target=self._watch, name="aegis-defender", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if getattr(self, "_thread", None) is not None:
            self._stop.set()
            self._thread = None
        if getattr(self, "_unsub", None):
            self._unsub()
            self._unsub = None

    def open_security(self) -> dict:
        try:
            os.startfile("windowsdefender://threat")  # type: ignore[attr-defined]
            return {"ok": True}
        except Exception:
            return {"ok": False}


def setup(core):
    return DefenderView(core)


def router(core) -> APIRouter:
    r = APIRouter()

    @r.get("/defender")
    def defender(refresh: bool = False):
        return core.defender.status(refresh)

    @r.get("/defender/settings")
    def get_settings():
        return {"sync_exclusions": core.defender.sync_enabled(), "synced": core.defender._synced()}

    @r.put("/defender/settings")
    def put_settings(body: dict = Body(default={})):
        if isinstance(body, dict) and isinstance(body.get("sync_exclusions"), bool):
            core.settings.update({"defender": {"sync_exclusions": body["sync_exclusions"]}})
        return get_settings()

    @r.post("/defender/reconcile")
    def reconcile():
        return core.defender.reconcile()

    @r.post("/defender/open")
    def open_security():
        return core.defender.open_security()

    return r
