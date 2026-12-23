"""Shared helpers: ToolError, command runner, registry access (real + in-memory fake), schema, risk helpers."""
from __future__ import annotations

import os
import subprocess
import sys
from typing import Any, Callable

REG_SZ, REG_EXPAND_SZ, REG_DWORD = 1, 2, 4


class ToolError(Exception):
    """Expected, user-presentable failure. ``status`` is the HTTP status the API maps it to."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def needs_admin() -> ToolError:
    return ToolError(403, "needs_admin", "Administrator rights are required for this change. "
                                         "Restart Aegis Shield as administrator.")


Runner = Callable[..., "tuple[int, str]"]


def run_cmd(args: list[str], timeout: float = 30.0) -> tuple[int, str]:
    """Run a command without a window and return (returncode, decoded stdout). Never raises."""
    kwargs: dict[str, Any] = {"capture_output": True, "timeout": timeout}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(args, **kwargs)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    enc = "oem" if os.name == "nt" else "utf-8"
    return proc.returncode, proc.stdout.decode(enc, "replace")


def is_admin() -> bool:
    if os.name != "nt":
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def clamp(n: float, lo: int = 0, hi: int = 100) -> int:
    return int(max(lo, min(hi, round(n))))


def ensure_schema(db) -> None:
    """Tables owned by the tools (idempotent)."""
    for sql in (
        "CREATE TABLE IF NOT EXISTS reputation(sha256 TEXT PRIMARY KEY, first_seen REAL, last_seen REAL, "
        "seen_count INTEGER DEFAULT 0, last_verdict TEXT, path TEXT)",
        "CREATE TABLE IF NOT EXISTS netdevices(mac TEXT PRIMARY KEY, ip TEXT, vendor TEXT, hostname TEXT, "
        "first_seen REAL, last_seen REAL)",
        "CREATE TABLE IF NOT EXISTS scan_dismissed(scan_id INTEGER PRIMARY KEY, ts REAL)",
    ):
        db.execute(sql)


# ----------------------------------------------------------------------------- registry
class WinRegistry:
    """Thin winreg wrapper. Hives are the strings 'HKCU' / 'HKLM'. Raises PermissionError when denied."""

    def __init__(self):
        import winreg
        self._w = winreg

    def _hive(self, h: str):
        return {"HKCU": self._w.HKEY_CURRENT_USER, "HKLM": self._w.HKEY_LOCAL_MACHINE}[h]

    def _open(self, hive: str, path: str, write: bool = False):
        access = self._w.KEY_READ | self._w.KEY_WOW64_64KEY
        if write:
            access |= self._w.KEY_SET_VALUE
        return self._w.OpenKey(self._hive(hive), path, 0, access)

    def get(self, hive: str, path: str, name: str):
        try:
            with self._open(hive, path) as k:
                v, t = self._w.QueryValueEx(k, name)
                return v, t
        except FileNotFoundError:
            return None

    def values(self, hive: str, path: str) -> list[tuple[str, Any, int]]:
        out = []
        try:
            with self._open(hive, path) as k:
                i = 0
                while True:
                    try:
                        out.append(self._w.EnumValue(k, i))
                    except OSError:
                        break
                    i += 1
        except FileNotFoundError:
            pass
        return out

    def subkeys(self, hive: str, path: str) -> list[str]:
        out = []
        try:
            with self._open(hive, path) as k:
                i = 0
                while True:
                    try:
                        out.append(self._w.EnumKey(k, i))
                    except OSError:
                        break
                    i += 1
        except FileNotFoundError:
            pass
        return out

    def set(self, hive: str, path: str, name: str, value: Any, kind: int = REG_SZ) -> None:
        with self._open(hive, path, write=True) as k:
            self._w.SetValueEx(k, name, 0, kind, value)

    def delete(self, hive: str, path: str, name: str) -> None:
        try:
            with self._open(hive, path, write=True) as k:
                self._w.DeleteValue(k, name)
        except FileNotFoundError:
            pass


class MemoryRegistry:
    """In-memory fake with the same API (tests). ``deny_hklm`` makes HKLM writes raise PermissionError."""

    def __init__(self, data: dict | None = None, deny_hklm: bool = False):
        # data: {(hive, path): {name: value | (value, kind)}}
        self.data: dict[tuple[str, str], dict[str, tuple[Any, int]]] = {}
        self.deny_hklm = deny_hklm
        self.writes: list[tuple] = []
        for (h, p), vals in (data or {}).items():
            self.data[(h, p.lower())] = {
                n: (v if isinstance(v, tuple) else (v, REG_DWORD if isinstance(v, int) else REG_SZ))
                for n, v in vals.items()}

    def get(self, hive, path, name):
        return self.data.get((hive, path.lower()), {}).get(name)

    def values(self, hive, path):
        return [(n, v, t) for n, (v, t) in self.data.get((hive, path.lower()), {}).items()]

    def subkeys(self, hive, path):
        pre = path.lower().rstrip("\\") + "\\"
        out = []
        for (h, p) in self.data:
            if h == hive and p.startswith(pre):
                out.append(p[len(pre):].split("\\")[0])
        return sorted(set(out))

    def _check(self, hive):
        if hive == "HKLM" and self.deny_hklm:
            raise PermissionError(5, "Access is denied")

    def set(self, hive, path, name, value, kind=REG_SZ):
        self._check(hive)
        self.writes.append(("set", hive, path, name, value))
        self.data.setdefault((hive, path.lower()), {})[name] = (value, kind)

    def delete(self, hive, path, name):
        self._check(hive)
        self.writes.append(("delete", hive, path, name))
        self.data.get((hive, path.lower()), {}).pop(name, None)


def default_registry():
    if sys.platform == "win32":
        try:
            return WinRegistry()
        except Exception:
            pass
    return MemoryRegistry()


# ----------------------------------------------------------------------------- risk helpers
SCRIPT_HOSTS = ("powershell", "pwsh", "wscript", "cscript", "mshta", "cmd.exe", "rundll32", "regsvr32",
                "msiexec", "bitsadmin", "certutil")
SUSPECT_DIRS = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\users\\public\\", "\\$recycle.bin\\")


def exe_from_command(cmd: str) -> str:
    """First path-like token of a command line (quoted or not)."""
    cmd = (cmd or "").strip()
    if not cmd:
        return ""
    if cmd[0] == '"':
        end = cmd.find('"', 1)
        return os.path.expandvars(cmd[1:end] if end > 0 else cmd[1:])
    low = cmd.lower()
    for ext in (".exe", ".bat", ".cmd", ".com", ".scr", ".ps1", ".vbs", ".js", ".dll", ".sys", ".lnk"):
        i = low.find(ext)
        if i > 0:
            return os.path.expandvars(cmd[:i + len(ext)])
    return os.path.expandvars(cmd.split()[0])


def command_risk(command: str, exists: bool | None = None) -> tuple[int, list[str]]:
    """Heuristic risk for an autorun/service/task command line. Returns (0-100, reasons)."""
    score, reasons = 0, []
    cmd = (command or "").lower().replace("/", "\\")
    exe = exe_from_command(command).lower().replace("/", "\\")
    sysroot = os.environ.get("SystemRoot", "C:\\Windows").lower().rstrip("\\") + "\\"
    in_system = exe.startswith(sysroot) or exe.startswith("c:\\program files")
    if any(d in exe or d in cmd for d in SUSPECT_DIRS):
        score += 40
        reasons.append("Runs from a temporary, Downloads or other user-writable folder")
    elif "\\appdata\\" in exe:
        score += 20
        reasons.append("Runs from the AppData folder")
    elif "\\programdata\\" in exe and not in_system:
        score += 10
        reasons.append("Runs from ProgramData")
    if not in_system and any(h in cmd for h in SCRIPT_HOSTS):
        score += 20
        reasons.append("Uses a script host or system tool to run something")
    if any(t in cmd for t in ("-enc ", "-encodedcommand", "frombase64string", "downloadstring", "iex ",
                              "invoke-expression", "http://", "https://", "-windowstyle hidden", "-w hidden")):
        score += 30
        reasons.append("Command line downloads, hides or obfuscates what it runs")
    if exists is False:
        score += 10
        reasons.append("The target file does not exist")
    return clamp(score), reasons
