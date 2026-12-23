"""System inspector: a local, risk-ranked report of OS, hardware, autoruns, services, drivers, tasks,
hosts file and proxy settings, exportable as HTML or JSON. Read only; nothing leaves the PC."""
from __future__ import annotations

import csv
import html
import io
import json
import os
import platform
import time
from typing import Any, Callable

from .authenticode import verify as _verify_trust
from .common import clamp, command_risk, default_registry, exe_from_command, run_cmd
from .hostsfile import flag_entry, hosts_path, parse_hosts
from .scrub import scrub

RUN_KEYS = (("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
            ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
            ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"))
SERVICES = r"SYSTEM\CurrentControlSet\Services"
CURRENT_VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
VERIFY_BUDGET_S = 8.0
_RANK = {"high": 0, "medium": 1, "low": 2}


def level(score: int) -> str:
    return "high" if score >= 50 else "medium" if score >= 20 else "low"


def item(name: str, detail: str, risk: str = "low") -> dict:
    return {"name": name, "detail": detail, "risk": risk}


def _psutil_hardware() -> dict:
    import psutil
    disks = []
    for p in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(p.mountpoint)
        except OSError:
            continue
        disks.append((p.mountpoint, u.total, u.free))
    vm = psutil.virtual_memory()
    return {"cpu": platform.processor() or "Unknown", "cores": psutil.cpu_count(False) or psutil.cpu_count(),
            "mem_total": vm.total, "mem_pct": vm.percent, "disks": disks, "boot": psutil.boot_time()}


def _startup_folders() -> list[str]:
    return [os.path.join(b, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
            for b in (os.environ.get("APPDATA"), os.environ.get("ProgramData")) if b]


class SysInspector:
    def __init__(self, *, registry=None, runner: Callable | None = None, hardware: Callable[[], dict] | None = None,
                 verifier: Callable[[str], dict] | None = None, hosts_file: str | None = None,
                 startup_dirs: list[str] | None = None, budget_s: float = VERIFY_BUDGET_S):
        self.registry = registry or default_registry()
        self.runner = runner or run_cmd
        self.hardware = hardware or _psutil_hardware
        self.verifier = verifier or _verify_trust
        self.hosts_file = hosts_file or hosts_path()
        self.startup_dirs = _startup_folders() if startup_dirs is None else startup_dirs
        self.budget_s = budget_s
        self.last: dict | None = None
        self._trust: dict[str, dict] = {}
        self._deadline = 0.0

    def _reg(self, hive, path, name, default=None):
        try:
            v = self.registry.get(hive, path, name)
        except OSError:
            return default
        return default if v is None else v[0]

    def _values(self, hive, path):
        try:
            return self.registry.values(hive, path)
        except OSError:
            return []

    def _command_item(self, name: str, command: str, where: str) -> dict:
        exe = exe_from_command(command)
        if exe.lower().startswith("\\systemroot\\"):
            exe = os.environ.get("SystemRoot", "C:\\Windows") + exe[11:]
        exe = exe.removeprefix("\\??\\")
        if exe.lower().startswith("system32\\"):
            exe = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), exe)
        exists = os.path.isfile(exe) if os.path.isabs(exe) else None
        score, reasons = command_risk(command, exists)
        trust = self._trust.get(exe)
        if trust is None and exists and time.monotonic() < self._deadline:
            try:
                trust = self._trust[exe] = self.verifier(exe)
            except Exception:
                trust = {"status": "unknown", "signer": ""}
        status = (trust or {}).get("status")
        parts = [where, command]
        if status == "valid":
            score = clamp(score - 25)
            parts.append("signed" + (f" by {trust['signer']}" if trust.get("signer") else ""))
        elif status in ("unsigned", "invalid"):
            score = clamp(score + (15 if status == "unsigned" else 40))
            parts.append("unsigned" if status == "unsigned" else "invalid signature")
        return item(name, ", ".join(parts + reasons), level(score))

    # ------------------------------------------------------------------ sections
    def _os_items(self, hw: dict) -> list[dict]:
        name = self._reg("HKLM", CURRENT_VERSION, "ProductName", f"{platform.system()} {platform.release()}")
        build = self._reg("HKLM", CURRENT_VERSION, "CurrentBuild", platform.version())
        if str(build).isdigit() and int(build) >= 22000:
            name = str(name).replace("Windows 10", "Windows 11")
        out = [item(str(name), f"Build {build}, {platform.machine()}")]
        sb = self._reg("HKLM", r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
        if sb is not None:
            out.append(item("Secure Boot", "Enabled" if sb else "Disabled", "low" if sb else "medium"))
        uac = self._reg("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
        if uac is not None:
            out.append(item("User Account Control", "Enabled" if uac else "Disabled", "low" if uac else "high"))
        if hw.get("boot"):
            out.append(item("Last boot", time.strftime("%Y-%m-%d %H:%M", time.localtime(hw["boot"]))))
        return out

    @staticmethod
    def _hardware_items(hw: dict) -> list[dict]:
        gb = 1024 ** 3
        out = []
        if hw.get("cpu"):
            out.append(item("CPU", f"{hw['cpu']}, {hw.get('cores') or '?'} cores"))
        if hw.get("mem_total"):
            out.append(item("Memory", f"{hw['mem_total'] / gb:.0f} GB, {hw.get('mem_pct', 0):.0f}% in use"))
        for mount, total, free in hw.get("disks", []):
            pct = 100 * free / total if total else 0
            out.append(item(f"Disk {mount}", f"{total / gb:.0f} GB, {pct:.0f}% free", "medium" if pct < 10 else "low"))
        return out

    def _autoruns(self) -> list[dict]:
        out = []
        for hive, path in RUN_KEYS:
            for name, value, _kind in self._values(hive, path):
                out.append(self._command_item(name or "(default)", str(value), f"{hive} {path.split(chr(92))[-1]} key"))
        for folder in self.startup_dirs:
            try:
                names = os.listdir(folder)
            except OSError:
                continue
            for n in names:
                if n.lower() != "desktop.ini":
                    out.append(self._command_item(n, f'"{os.path.join(folder, n)}"', "Startup folder"))
        return out

    def _services(self) -> tuple[list[dict], list[dict]]:
        services, drivers = [], []
        try:
            names = self.registry.subkeys("HKLM", SERVICES)
        except OSError:
            names = []
        for name in names:
            vals = {n: v for n, v, _t in self._values("HKLM", f"{SERVICES}\\{name}")}
            kind, start, image = vals.get("Type"), vals.get("Start"), str(vals.get("ImagePath") or "")
            if not isinstance(kind, int) or not isinstance(start, int) or start > 2 or not image:
                continue  # only what starts automatically with Windows
            if kind & 0x30:
                services.append(self._command_item(name, image, "Starts automatically"))
            elif kind & 0x3:
                drivers.append(self._command_item(name, image, "Driver"))
        return services, drivers

    def _tasks(self) -> list[dict]:
        rc, out = self.runner(["schtasks", "/query", "/fo", "CSV", "/v"], timeout=30)
        if rc != 0 or not out:
            return []
        rows = [r for r in csv.reader(io.StringIO(out)) if len(r) > 8]
        if not rows:
            return []
        header, seen, items = rows[0], set(), []
        for r in rows[1:]:
            name, command = r[1], r[8]
            # columns are read by position because their titles are localised
            if name == header[1] or name in seen or "\\" not in command or name.startswith("\\Microsoft\\Windows\\"):
                continue
            seen.add(name)
            items.append(self._command_item(name.lstrip("\\"), command, "Scheduled task"))
        return items

    def _hosts(self) -> list[dict]:
        try:
            with open(self.hosts_file, "r", encoding="utf-8-sig", errors="replace") as fh:
                entries = parse_hosts(fh.read())
        except OSError:
            return [item("hosts", "The hosts file could not be read", "medium")]
        out = []
        for e in entries[:500]:
            reasons = flag_entry(e)
            out.append(item(f"{e['ip']} {' '.join(e['hosts'])}", "; ".join(reasons) or "Local entry",
                            "high" if reasons else "low"))
        return out or [item("No entries", "The hosts file has no active entries")]

    def _proxy(self) -> list[dict]:
        on = self._reg("HKCU", INTERNET_SETTINGS, "ProxyEnable", 0)
        server = self._reg("HKCU", INTERNET_SETTINGS, "ProxyServer", "")
        pac = self._reg("HKCU", INTERNET_SETTINGS, "AutoConfigURL", "")
        return [item("WinINET proxy", str(server) if on and server else "Not set", "medium" if on and server else "low"),
                item("PAC script", str(pac) if pac else "Not set", "medium" if pac else "low")]

    # ------------------------------------------------------------------ report
    def collect(self) -> dict:
        self._deadline = time.monotonic() + self.budget_s
        self._trust = {}
        try:
            hw = self.hardware()
        except Exception:
            hw = {}
        sections = []

        def add(sid: str, title: str, build: Callable[[], list[dict]]) -> None:
            try:
                items = build()
            except Exception as exc:  # one broken source must not lose the whole report
                items = [item("Not available", f"Could not be collected ({type(exc).__name__})")]
            items.sort(key=lambda i: _RANK[i["risk"]])
            sections.append({"id": sid, "title": title, "items": items})

        services, drivers = [], []
        try:
            services, drivers = self._services()
        except Exception:
            pass
        add("os", "Operating system", lambda: self._os_items(hw))
        add("hardware", "Hardware", lambda: self._hardware_items(hw))
        add("autoruns", "Startup items", self._autoruns)
        add("services", "Services", lambda: services)
        add("drivers", "Drivers", lambda: drivers)
        add("tasks", "Scheduled tasks", self._tasks)
        add("hosts", "Hosts file", self._hosts)
        add("proxy", "Proxy settings", self._proxy)
        self.last = scrub({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "sections": sections})
        return self.last

    def export(self, fmt: str = "html") -> tuple[str, str]:
        rep = self.last or self.collect()
        if fmt == "json":
            return json.dumps(rep, indent=2), "application/json"
        e = html.escape
        body = []
        for s in rep["sections"]:
            rows = "".join(f"<tr><td>{e(i['name'])}</td><td>{e(i['detail'])}</td>"
                           f"<td class='{i['risk']}'>{i['risk']}</td></tr>" for i in s["items"])
            body.append(f"<h2>{e(s['title'])}</h2><table><tr><th>Item</th><th>Details</th><th>Risk</th></tr>"
                        f"{rows}</table>")
        page = ("<!doctype html><html><head><meta charset='utf-8'><title>System report</title><style>"
                "body{font:14px system-ui,sans-serif;margin:24px;color:#222}table{border-collapse:collapse;width:100%}"
                "td,th{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-all}"
                ".high{color:#c62828}.medium{color:#a66f00}.low{color:#2e7d32}</style></head><body>"
                f"<h1>System report</h1><p>Aegis Shield, collected {e(rep['generated_at'])}</p>{''.join(body)}"
                "</body></html>")
        return page, "text/html"
