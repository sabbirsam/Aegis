"""Vulnerability check: outdated apps (winget), Windows version and risky settings. Report only."""
from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any

from ..tools.common import default_registry
from .common import Runner, powershell, run_utf8

TRUNCATION = ("\u2026", "\u0393\u00c7\u00aa", "\u00e2\u20ac\u00a6")  # ellipsis, also mis-decoded
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
WINGET_ARGS = ["winget", "upgrade", "--include-unknown", "--disable-interactivity"]


def _truncated(s: str) -> bool:
    return s.endswith(TRUNCATION)


def parse_winget(text: str) -> list[dict]:
    """Parse ``winget upgrade`` tables.

    Rows are read from the right (Source, Available, Version, Id are single tokens), so column widths,
    truncated cells, wide characters and localised headers do not matter.
    """
    lines = [ANSI.sub("", ln.rstrip().split("\r")[-1]).rstrip() for ln in text.replace("\r\n", "\n").split("\n")]
    out: list[dict] = []
    columns = 0  # >0 while inside a table
    for i, line in enumerate(lines):
        if re.fullmatch(r"-{10,}", line.strip()):
            columns = len(lines[i - 1].split()) if i else 0
            columns = columns if columns in (4, 5) else 5
            continue
        if not columns:
            continue
        tokens = line.split()
        need = columns
        if len(tokens) < need:
            columns = 0  # blank line or footer ends the table
            continue
        source = tokens.pop() if columns == 5 else ""
        available = tokens.pop()
        if tokens and tokens[-1] in ("<", ">"):
            available = f"{tokens.pop()} {available}"
        version = tokens.pop() if tokens else ""
        if tokens and tokens[-1] in ("<", ">"):
            version = f"{tokens.pop()} {version}"
        if len(tokens) < 2:
            continue
        app_id = tokens.pop()
        ok = lambda v: any(c.isdigit() for c in v) or v == "Unknown" or _truncated(v)
        if not (ok(version) and ok(available)):
            continue  # footer sentence such as "3 upgrades available."
        name = " ".join(tokens)
        cut = any(_truncated(v) for v in (name, app_id, version, available))
        clean = lambda v: re.sub("(" + "|".join(TRUNCATION) + ")$", "", v).strip()
        safe_id = not _truncated(app_id) and re.fullmatch(r"[\w.+\-{}\\]+", app_id)
        out.append({"name": clean(name), "id": clean(app_id), "current": clean(version),
                    "available": clean(available), "source": source, "truncated": cut,
                    "update_command": f"winget upgrade --id {app_id} --exact" if safe_id else None})
    return out


NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
DEFENDER_PS = ("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AMRunningMode | "
               "ConvertTo-Json -Compress")
PENDING_PS = ("$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $s.Online=$false; "
              "$s.Search('IsInstalled=0 and IsHidden=0').Updates.Count")
DEFENDER_FIX = ("Turn Microsoft Defender on in Windows Security > Virus & threat protection. "
                "Aegis Shield runs alongside it, not instead of it.")


def _check(cid: str, title: str, status: str, detail: str, advice: str = "") -> dict:
    return {"id": cid, "title": title, "status": status, "detail": detail, "recommendation": advice}


class VulnScanner:
    def __init__(self, db, *, runner: Runner = run_utf8, registry: Any = None, windows: bool | None = None):
        self.db, self.runner = db, runner
        self.registry = registry if registry is not None else default_registry()
        self.windows = os.name == "nt" if windows is None else windows
        self.last: dict | None = None
        self._busy = threading.Lock()

    def _reg(self, path: str, name: str):
        try:
            got = self.registry.get("HKLM", path, name)
        except OSError:
            return None
        return got[0] if got else None

    def apps(self) -> dict:
        rc, text = self.runner(WINGET_ARGS, 120.0) if self.windows else (1, "")
        items = parse_winget(text)
        if rc != 0 and not items and not re.search(r"(?i)no (installed package|applicable)", text):
            return {"available": False, "items": [], "message": "winget is not available or needs to be set up. "
                    "Run \"winget upgrade\" once in a terminal."}
        return {"available": True, "items": items, "message": ""}

    def windows_info(self) -> dict:
        build = str(self._reg(NT, "CurrentBuild") or "")
        ubr = self._reg(NT, "UBR")
        product = str(self._reg(NT, "ProductName") or "Windows")
        if build.isdigit() and int(build) >= 22000:
            product = product.replace("Windows 10", "Windows 11")  # registry still says 10
        try:
            keys = self.registry.subkeys("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update")
        except OSError:
            keys = []
        pending = None
        if self.windows:
            rc, text = powershell(self.runner, PENDING_PS)
            pending = int(text.strip()) if rc == 0 and text.strip().isdigit() else None
        return {"product": product, "version": str(self._reg(NT, "DisplayVersion") or ""),
                "build": f"{build}.{ubr}" if build and ubr is not None else build,
                "pending_updates": pending, "reboot_required": any(k.lower() == "rebootrequired" for k in keys)}

    def check_smb1(self) -> dict:
        server = self._reg(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
        client = self._reg(r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start")
        if server == 1 or (client is not None and client != 4):
            return _check("smb1", "SMBv1 file sharing", "risk", "The old SMBv1 protocol is enabled.",
                          "Turn off \"SMB 1.0/CIFS File Sharing Support\" in Windows Features.")
        return _check("smb1", "SMBv1 file sharing", "ok", "SMBv1 is not enabled.")

    def check_rdp(self) -> dict:
        deny = self._reg(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
        if deny == 0:
            return _check("rdp", "Remote Desktop", "warning", "This PC accepts Remote Desktop connections.",
                          "Turn it off in Settings > System > Remote Desktop unless you use it.")
        if deny == 1:
            return _check("rdp", "Remote Desktop", "ok", "Remote Desktop is off.")
        return _check("rdp", "Remote Desktop", "unknown", "The setting could not be read.")

    def check_defender(self) -> dict:
        title = "Microsoft Defender"
        rc, text = powershell(self.runner, DEFENDER_PS) if self.windows else (1, "")
        try:
            data = json.loads(text) if rc == 0 else None
            av, rt = data["AntivirusEnabled"], data["RealTimeProtectionEnabled"]
        except (ValueError, TypeError, KeyError):
            return _check("defender", title, "unknown", "Defender status could not be read.", DEFENDER_FIX)
        if av and rt:
            return _check("defender", title, "ok", "Defender and its real-time protection are on.")
        mode = str(data.get("AMRunningMode") or "")
        detail = "Defender real-time protection is off." if av else "Defender antivirus is off."
        if "passive" in mode.lower():
            detail += " It is in passive mode, usually because another antivirus is registered."
        return _check("defender", title, "risk", detail, DEFENDER_FIX)

    def scan(self) -> dict:
        with self._busy:
            apps = self.apps()
            win = self.windows_info()
            checks = [self.check_defender(), self.check_smb1(), self.check_rdp()]
            if win["pending_updates"]:
                checks.append(_check("updates", "Windows updates", "warning",
                                     f"{win['pending_updates']} update(s) waiting.", "Open Windows Update and install them."))
            if win["reboot_required"]:
                checks.append(_check("reboot", "Restart needed", "warning", "Updates finish after a restart.",
                                     "Restart the PC."))
            risks = sum(1 for c in checks if c["status"] in ("risk", "warning"))
            self.last = {"checked_at": time.time(), "windows": win, "apps": apps, "checks": checks,
                         "summary": {"outdated_apps": len(apps["items"]), "issues": risks}}
            self.db.log_event("info", "vuln", "Vulnerability check finished", self.last["summary"])
            return self.last
