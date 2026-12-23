"""System cleaner: Windows settings that malware often changes. Read only until the user resets one item;
every reset writes a JSON backup first and can be undone. Windows Defender policies are report-only."""
from __future__ import annotations

import base64
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable

from .common import REG_DWORD, ToolError, default_registry, needs_admin
from .hostsfile import flag_entry, hosts_path, parse_hosts

POLICY_SYSTEM = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
POLICY_CMD = r"Software\Policies\Microsoft\Windows\System"
POLICY_EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
EXPLORER_ADVANCED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
IFEO = (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
DEFENDER_VALUES = (
    (r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware"),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiVirus"),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender\UX Configuration", "UILockdown"),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Virus and threat protection", "UILockdown"),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Systray", "HideSystray"),
)

CHECKS = {
    "taskmgr": ("Task Manager", "Task Manager must not be disabled by policy.", "Enabled"),
    "regedit": ("Registry Editor", "Registry Editor must not be disabled by policy.", "Enabled"),
    "cmd": ("Command Prompt", "Command Prompt must not be disabled by policy.", "Enabled"),
    "defender-ui": ("Windows Security app", "Policies that switch off or hide Windows Defender. Aegis only reports "
                    "these and never changes Defender.", "No Defender policies"),
    "hosts": ("Hosts file", "The hosts file should not redirect or block security and banking sites.",
              "Only local entries"),
    "proxy": ("Proxy", "A proxy that you did not set can redirect your traffic.", "Not set"),
    "explorer": ("Explorer file name extensions",
                 "Extensions should be visible so that invoice.pdf.exe is obvious.", "Visible"),
    "ifeo": ("Image File Execution Options", "Debugger entries here can hijack a program.", "No debugger entries"),
}
REPORT_ONLY = {"defender-ui"}


def _wininet_refresh() -> None:
    try:
        import ctypes
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)  # settings changed
        wininet.InternetSetOptionW(0, 37, 0, 0)  # refresh
    except Exception:
        pass


def _enc(v: Any) -> Any:
    return {"b64": base64.b64encode(v).decode()} if isinstance(v, bytes) else v


def _dec(v: Any) -> Any:
    return base64.b64decode(v["b64"]) if isinstance(v, dict) and "b64" in v else v


class Cleaner:
    def __init__(self, *, backup_dir: Path, registry=None, hosts_file: str | None = None, db=None,
                 notify_proxy: Callable[[], None] | None = None, own_proxy: Callable[[str], bool] | None = None):
        self.backup_dir = Path(backup_dir)
        self.registry = registry or default_registry()
        self.hosts_file = hosts_file or hosts_path()
        self.db = db
        self.notify_proxy = notify_proxy or _wininet_refresh
        self.own_proxy = own_proxy or (lambda _server: False)

    # ------------------------------------------------------------------ detection
    def _get(self, hive: str, path: str, name: str):
        try:
            return self.registry.get(hive, path, name)
        except OSError:
            return None

    def _nonzero(self, pairs) -> list[tuple[str, str, str, Any]]:
        out = []
        for hive, path, name in pairs:
            got = self._get(hive, path, name)
            if got is not None and got[0] not in (0, "0", ""):
                out.append((hive, path, name, got[0]))
        return out

    def _hosts_flagged(self) -> list[tuple[dict, list[str]]]:
        try:
            with open(self.hosts_file, "rb") as fh:
                text = fh.read().decode("latin-1").removeprefix("\xef\xbb\xbf")
        except OSError:
            return []
        return [(e, r) for e in parse_hosts(text) if (r := flag_entry(e))]

    def _ifeo(self) -> list[tuple[str, str, str, Any]]:
        out = []
        for base in IFEO:
            try:
                names = self.registry.subkeys("HKLM", base)
            except OSError:
                continue
            for exe in names:
                got = self._get("HKLM", f"{base}\\{exe}", "Debugger")
                if got and got[0] and not re.search(r"\\system32\\vsjitdebugger\.exe", str(got[0]), re.I):
                    out.append(("HKLM", f"{base}\\{exe}", "Debugger", got[0]))
        return out

    def findings(self, check: str) -> dict:
        """{values: registry values to change, current: text, hosts: flagged hosts entries}."""
        values: list = []
        hosts: list = []
        current = CHECKS[check][2]
        if check in ("taskmgr", "regedit", "cmd"):
            path, name = {"taskmgr": (POLICY_SYSTEM, "DisableTaskMgr"),
                          "regedit": (POLICY_SYSTEM, "DisableRegistryTools"),
                          "cmd": (POLICY_CMD, "DisableCMD")}[check]
            values = self._nonzero([("HKLM", path, name), ("HKCU", path, name)])
            if values:
                current = "Disabled (" + ", ".join(f"{h} {n} = {v}" for h, _p, n, v in values) + ")"
        elif check == "defender-ui":
            values = self._nonzero([("HKLM", p, n) for p, n in DEFENDER_VALUES])
            if values:
                current = "Policy set: " + ", ".join(f"{n} = {v}" for _h, _p, n, v in values)
        elif check == "hosts":
            hosts = self._hosts_flagged()
            if hosts:
                names = ", ".join(e["hosts"][0] for e, _r in hosts[:3])
                current = f"{len(hosts)} entr{'y' if len(hosts) == 1 else 'ies'} tampered: {names}"
        elif check == "proxy":
            enabled = self._nonzero([("HKCU", INTERNET_SETTINGS, "ProxyEnable")])
            server = str((self._get("HKCU", INTERNET_SETTINGS, "ProxyServer") or ("",))[0])
            pac = self._nonzero([("HKCU", INTERNET_SETTINGS, "AutoConfigURL")])
            if enabled and server and self.own_proxy(server):
                current, enabled = "Set by the Aegis private connection", []
            values = enabled + pac
            if values:
                current = "; ".join(([f"Proxy {server or '(no address)'}"] if enabled else [])
                                    + [f"PAC script {v[3]}" for v in pac])
        elif check == "explorer":
            values = self._nonzero([("HKCU", EXPLORER_ADVANCED, "HideFileExt"),
                                    ("HKCU", POLICY_EXPLORER, "NoFolderOptions"),
                                    ("HKLM", POLICY_EXPLORER, "NoFolderOptions")])
            if values:
                current = "Hidden" if any(v[2] == "HideFileExt" for v in values) else "Folder options disabled"
                current += " (" + ", ".join(f"{h} {n} = {v}" for h, _p, n, v in values) + ")"
        elif check == "ifeo":
            values = self._ifeo()
            if values:
                current = "; ".join(f"{p.split(chr(92))[-1]} runs {v}" for _h, p, _n, v in values[:3])
                if len(values) > 3:
                    current += f" and {len(values) - 3} more"
        return {"values": values, "hosts": hosts, "current": current}

    def _backups(self, check: str) -> list[Path]:
        return sorted(self.backup_dir.glob(f"{check}.*.json"))

    def item(self, check: str) -> dict:
        title, description, expected = CHECKS[check]
        f = self.findings(check)
        changed = bool(f["values"] or f["hosts"])
        report_only = check in REPORT_ONLY
        return {"id": check, "title": title, "description": description,
                "status": "changed" if changed else "ok", "current": f["current"], "expected": expected,
                "can_undo": bool(self._backups(check)), "can_reset": changed and not report_only,
                "report_only": report_only}

    def items(self) -> list[dict]:
        return [self.item(c) for c in CHECKS]

    # ------------------------------------------------------------------ reset / undo
    def _known(self, check: str) -> None:
        if check not in CHECKS:
            raise ToolError(404, "not_found", "Unknown check.")
        if check in REPORT_ONLY:
            raise ToolError(409, "report_only", "Aegis only reports Windows Defender policies and never changes them. "
                                                "Review them in Windows Security or with your administrator.")

    def _write_backup(self, check: str, data: dict) -> Path:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        path = self.backup_dir / f"{check}.{time.time_ns():020d}.json"
        path.write_text(json.dumps({"id": check, "ts": time.time(), **data}, indent=2), "utf-8")
        return path

    def _write_hosts(self, raw: bytes) -> None:
        try:
            with open(self.hosts_file, "wb") as fh:
                fh.write(raw)
        except PermissionError:
            raise needs_admin()
        except OSError as exc:
            raise ToolError(409, "write_failed", f"The hosts file could not be written: {exc.strerror or exc}")

    def _audit(self, message: str, data: dict) -> None:
        if self.db is not None:
            self.db.log_event("warning", "cleaner", message, data)

    def reset(self, check: str) -> dict:
        self._known(check)
        f = self.findings(check)
        if not f["values"] and not f["hosts"]:
            raise ToolError(409, "nothing_to_reset", "This setting is already as expected.")
        if f["hosts"]:
            self._reset_hosts(check, f["hosts"])
        else:
            self._reset_values(check, f["values"])
        self._audit(f"System cleaner reset: {CHECKS[check][0]}", {"check": check, "was": f["current"]})
        return self.item(check)

    def _reset_hosts(self, check: str, flagged: list) -> None:
        with open(self.hosts_file, "rb") as fh:
            raw = fh.read()
        lines = raw.decode("latin-1").splitlines(keepends=True)
        bad = {e["line_no"] for e, _r in flagged}
        removed = [[n, lines[n - 1]] for n in sorted(bad)]
        backup = self._write_backup(check, {"hosts": {"original_b64": base64.b64encode(raw).decode(),
                                                      "removed": removed}})
        try:
            self._write_hosts("".join(l for n, l in enumerate(lines, 1) if n not in bad).encode("latin-1"))
        except ToolError:
            backup.unlink(missing_ok=True)
            raise

    def _reset_values(self, check: str, found: list) -> None:
        saved = []
        for hive, path, name, _v in found:
            value, kind = self._get(hive, path, name)
            saved.append({"hive": hive, "path": path, "name": name, "value": _enc(value), "kind": kind})
        backup = self._write_backup(check, {"registry": saved})
        done = []
        try:
            for s in sorted(saved, key=lambda s: s["hive"] != "HKLM"):  # most likely to be refused first
                if s["name"] == "ProxyEnable":
                    self.registry.set(s["hive"], s["path"], s["name"], 0, REG_DWORD)
                elif s["name"] == "HideFileExt":
                    self.registry.set(s["hive"], s["path"], s["name"], 0, REG_DWORD)
                else:
                    self.registry.delete(s["hive"], s["path"], s["name"])
                done.append(s)
        except OSError as exc:
            for s in done:
                self.registry.set(s["hive"], s["path"], s["name"], _dec(s["value"]), s["kind"])
            backup.unlink(missing_ok=True)
            if isinstance(exc, PermissionError):
                raise needs_admin()
            raise ToolError(409, "write_failed", "Windows did not allow that change.")
        if check == "proxy":
            self.notify_proxy()

    def undo(self, check: str) -> dict:
        self._known(check)
        backups = self._backups(check)
        if not backups:
            raise ToolError(409, "nothing_to_undo", "There is no reset to undo.")
        data = json.loads(backups[-1].read_text("utf-8"))
        if "hosts" in data:
            with open(self.hosts_file, "rb") as fh:
                lines = fh.read().decode("latin-1").splitlines(keepends=True)
            for n, line in data["hosts"]["removed"]:  # ascending original line numbers
                if line in lines:
                    continue
                pos = min(n - 1, len(lines))
                if pos and not lines[pos - 1].endswith(("\n", "\r")):
                    lines[pos - 1] += "\r\n"
                lines.insert(pos, line)
            self._write_hosts("".join(lines).encode("latin-1"))
        else:
            try:
                for s in sorted(data["registry"], key=lambda s: s["hive"] != "HKLM"):
                    self.registry.set(s["hive"], s["path"], s["name"], _dec(s["value"]), s["kind"])
            except PermissionError:
                raise needs_admin()
            except OSError:
                raise ToolError(409, "write_failed", "Windows did not allow that change.")
            if check == "proxy":
                self.notify_proxy()
        os.replace(backups[-1], backups[-1].with_suffix(".undone"))
        self._audit(f"System cleaner undo: {CHECKS[check][0]}", {"check": check})
        return self.item(check)
