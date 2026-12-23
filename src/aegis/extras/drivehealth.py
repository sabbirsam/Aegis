"""Drive health: physical disk status, SMART failure prediction and free space."""
from __future__ import annotations

import json
import os
import shutil
import time
from typing import Any, Callable

from .common import Runner, powershell, run_utf8

DISKS_PS = ("Get-PhysicalDisk | ForEach-Object { [pscustomobject]@{Name=$_.FriendlyName;Media=[string]$_.MediaType;"
            "Health=[string]$_.HealthStatus;Operational=[string]($_.OperationalStatus -join ',');Size=$_.Size;"
            "Id=[string]$_.DeviceId} } | ConvertTo-Json -Compress")
SMART_PS = ("$ErrorActionPreference='Stop'; Get-CimInstance -Namespace root\\wmi -ClassName "
            "MSStorageDriver_FailurePredictStatus | Select-Object InstanceName,PredictFailure | ConvertTo-Json -Compress")
HEALTH_CODES = {"0": "Healthy", "1": "Warning", "2": "Unhealthy", "5": "Unknown"}
RANK = {"ok": 0, "unknown": 1, "warning": 2, "critical": 3}


def parse_json_list(text: str) -> list[dict]:
    """PowerShell emits an object for one item and an array for several."""
    try:
        data = json.loads(text.strip().lstrip("\ufeff"))
    except ValueError:
        return []
    items = data if isinstance(data, list) else [data]
    return [i for i in items if isinstance(i, dict)]


def parse_disks(text: str) -> list[dict]:
    out = []
    for d in parse_json_list(text):
        health = str(d.get("Health") or "Unknown")
        health = HEALTH_CODES.get(health, health)
        status = {"healthy": "ok", "warning": "warning", "unhealthy": "critical"}.get(health.lower(), "unknown")
        out.append({"id": str(d.get("Id") or ""), "name": d.get("Name") or "Disk",
                    "media_type": d.get("Media") or "Unspecified", "size_bytes": int(d.get("Size") or 0),
                    "health": health, "operational_status": str(d.get("Operational") or ""),
                    "predict_failure": None, "status": status})
    return out


def _volumes() -> list[tuple[str, str]]:
    import psutil
    return [(p.mountpoint, p.fstype) for p in psutil.disk_partitions(all=False)
            if p.fstype and "cdrom" not in p.opts]


class DriveHealth:
    def __init__(self, *, runner: Runner = run_utf8, volumes: Callable = _volumes,
                 usage: Callable = shutil.disk_usage, clock: Callable[[], float] = time.monotonic,
                 windows: bool | None = None):
        self.runner, self.volumes, self.usage, self.clock = runner, volumes, usage, clock
        self.windows = os.name == "nt" if windows is None else windows
        self._cache: tuple[float, dict] | None = None

    def report(self) -> dict:
        if self._cache and self.clock() - self._cache[0] < 60:
            return self._cache[1]
        notes: list[str] = []
        disks: list[dict] = []
        smart: list[dict] = []
        if self.windows:
            rc, text = powershell(self.runner, DISKS_PS)
            disks = parse_disks(text) if rc == 0 else []
            rc, text = powershell(self.runner, SMART_PS)
            smart = parse_json_list(text) if rc == 0 else []
        if not disks:
            notes.append("Physical disk status could not be read.")
        if not smart:
            notes.append("SMART failure prediction needs administrator rights or is not supported by this drive.")
        failing = [s for s in smart if s.get("PredictFailure") is True]
        # SMART instance names cannot be mapped reliably to disks, so only an unambiguous case is assigned.
        if len(disks) == 1 and smart:
            disks[0]["predict_failure"] = bool(failing)
            if failing:
                disks[0]["status"] = "critical"
        for d in disks:
            d["advice"] = {"ok": "No problems reported.", "unknown": "Windows does not report health for this drive.",
                           "warning": "Back up your files and check this drive.",
                           "critical": "This drive may fail soon. Back up your files now and replace it."}[d["status"]]
        volumes = []
        for mount, fstype in self.volumes():
            try:
                u = self.usage(mount)
            except OSError:
                continue
            if not u.total:
                continue
            pct = round(100 * u.free / u.total, 1)
            volumes.append({"mount": mount, "fstype": fstype, "total_bytes": u.total, "free_bytes": u.free,
                            "free_pct": pct, "status": "critical" if pct < 5 else "warning" if pct < 10 else "ok"})
        states = [d["status"] for d in disks] + [v["status"] for v in volumes]
        if failing:
            states.append("critical")
            notes.append("A drive is predicting its own failure. Back up your files now.")
        overall = max(states, key=RANK.get) if disks or failing else "unknown"
        if not disks and states and max(states, key=RANK.get) in ("warning", "critical"):
            overall = max(states, key=RANK.get)
        out = {"overall": overall, "disks": disks, "volumes": volumes, "smart_available": bool(smart),
               "failure_predicted": bool(failing), "notes": notes, "checked_at": time.time()}
        self._cache = (self.clock(), out)
        return out
