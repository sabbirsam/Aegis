"""Paths and persistent settings (JSON)."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

APP_NAME = "AegisShield"


def data_dir() -> Path:
    override = os.environ.get("AEGIS_DATA_DIR")
    if override:
        base = Path(override)
    else:
        base = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / APP_NAME
        try:
            base.mkdir(parents=True, exist_ok=True)
            (base / ".w").write_text("x"); (base / ".w").unlink()
        except OSError:  # no admin rights: fall back to per-user location
            base = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / APP_NAME
    base.mkdir(parents=True, exist_ok=True)
    return base


def bundled_data_dir() -> Path:
    """Read-only rules/models shipped with the app (PyInstaller aware)."""
    import sys
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    return root / "data"


DEFAULTS: dict = {
    "protection": {
        "realtime": True, "ransomware": True, "behavior": True,
        "web": True, "firewall_monitor": True, "ml": True,
    },
    "scan": {
        "scan_archives": True, "max_file_mb": 100, "heuristics": True,
        "auto_quarantine_signatures": True, "pua_detection": False,
    },
    "exclusions": {"paths": [], "extensions": [], "hashes": []},
    "notifications": {"toast": True, "on_clean_scan": False},
    "update": {"auto": True, "interval_hours": 6, "manifest_url": "", "channel": "stable"},
    "cloud": {"enabled": False, "ask_before_upload": True},
    "schedules": [],
    "protected_folders": [],
}


def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


class Settings:
    def __init__(self, path: Path | None = None):
        self.path = path or data_dir() / "settings.json"
        self._lock = threading.RLock()
        self.data = self._load()

    def _load(self) -> dict:
        try:
            return _merge(DEFAULTS, json.loads(self.path.read_text("utf-8")))
        except (OSError, ValueError):
            return json.loads(json.dumps(DEFAULTS))

    def get(self, dotted: str, default=None):
        cur = self.data
        for part in dotted.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return default
            cur = cur[part]
        return cur

    def update(self, patch: dict) -> dict:
        with self._lock:
            self.data = _merge(self.data, patch)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=2), "utf-8")
            os.replace(tmp, self.path)
            return self.data
