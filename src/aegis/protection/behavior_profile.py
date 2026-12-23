"""Per-app behaviour baselines.

Each program (keyed by executable path + sha256) gets a profile of what it normally does:
network destinations (host/IP:port), file areas it touches (as categories), child processes and autoruns it
creates. During the learning window (default: at least 3 days and at least 10 runs; both must pass, because browsers
and editors start dozens of helper processes within minutes) everything is simply learned. After that, anything new scores an anomaly. A changed binary (new sha256) starts a new profile.

This is a heuristic, not proof: legitimate updates and new features also look like "new behaviour".
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .realtime import cfg, is_under, norm

KINDS = ("net", "area", "child", "autorun")
DEFAULTS = {"learning_days": 3.0, "learning_runs": 10, "max_items": 500}

# category -> anomaly weight once learning is over
AREA_WEIGHTS = {
    "own_folder": 0, "temp": 5, "other": 5, "documents": 20, "desktop": 20, "system": 25,
    "browser_profile": 60, "credential_store": 70, "crypto_wallet": 70, "ssh_keys": 70, "chat_tokens": 60,
}
KIND_WEIGHTS = {"net": 20, "child": 25, "autorun": 50}
SENSITIVE_AREAS = {"browser_profile", "credential_store", "crypto_wallet", "ssh_keys", "chat_tokens"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS behavior_profiles(id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT, sha256 TEXT,
  first_seen REAL, last_seen REAL, runs INTEGER DEFAULT 0, data TEXT, UNIQUE(path, sha256));
"""


def known_dirs(env: dict | None = None) -> dict[str, list[str]]:
    """Folder prefixes per category (normalized)."""
    env = env if env is not None else dict(os.environ)
    home = env.get("USERPROFILE") or str(Path.home())
    appdata = env.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    local = env.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    sysroot = env.get("SystemRoot") or "C:\\Windows"
    j = os.path.join
    d = {
        "browser_profile": [j(local, "Google", "Chrome", "User Data"), j(local, "Microsoft", "Edge", "User Data"),
                            j(local, "BraveSoftware", "Brave-Browser", "User Data"), j(appdata, "Mozilla", "Firefox"),
                            j(appdata, "Opera Software")],
        "credential_store": [j(appdata, "Microsoft", "Credentials"), j(local, "Microsoft", "Credentials"),
                             j(appdata, "Microsoft", "Protect"), j(local, "Microsoft", "Vault")],
        "crypto_wallet": [j(appdata, "Exodus"), j(appdata, "Electrum"), j(appdata, "Ethereum"), j(appdata, "atomic"),
                          j(appdata, "Bitcoin"), j(appdata, "Armory"), j(appdata, "Zcash"), j(appdata, "Monero")],
        "ssh_keys": [j(home, ".ssh")],
        "chat_tokens": [j(appdata, "discord"), j(appdata, "discordcanary"), j(appdata, "Telegram Desktop"),
                        j(appdata, "Signal")],
        "documents": [j(home, "Documents"), j(home, "OneDrive", "Documents")],
        "desktop": [j(home, "Desktop"), j(home, "OneDrive", "Desktop")],
        "temp": [env.get("TEMP") or tempfile.gettempdir(), j(home, "Downloads")],
        "system": [sysroot],
    }
    return {k: [norm(x) for x in v if x] for k, v in d.items()}


_ORDER = ["browser_profile", "credential_store", "crypto_wallet", "ssh_keys", "chat_tokens",
          "documents", "desktop", "temp", "system"]


def categorize(path: str, exe: str | None = None, dirs: dict[str, list[str]] | None = None) -> str:
    try:
        p = norm(path)
    except Exception:
        return "other"
    if exe:
        try:
            if is_under(p, norm(os.path.dirname(exe))):
                return "own_folder"
        except Exception:
            pass
    dirs = dirs or known_dirs()
    for cat in _ORDER:
        if any(is_under(p, r) for r in dirs.get(cat, [])):
            return cat
    return "other"


class BehaviorProfiles:
    def __init__(self, db: Any, settings: Any = None, clock: Callable[[], float] = time.time):
        self.db, self.settings, self.clock = db, settings, clock
        self._lock = threading.RLock()
        self._cache: dict[tuple[str, str], dict] = {}
        for stmt in SCHEMA.strip().split(";"):
            if stmt.strip():
                db.execute(stmt)

    def _c(self, key: str) -> Any:
        return cfg(self.settings, f"baseline.{key}", DEFAULTS[key])

    def _load(self, path: str, sha: str) -> dict:
        key = (norm(path), (sha or "").lower())
        with self._lock:
            if key in self._cache:
                return self._cache[key]
            rows = self.db.query("SELECT * FROM behavior_profiles WHERE path=? AND sha256=?", key)
            if rows:
                r = rows[0]
                prof = {"id": r["id"], "path": r["path"], "sha256": r["sha256"], "first_seen": r["first_seen"],
                        "last_seen": r["last_seen"], "runs": r["runs"],
                        "data": {k: set(v) for k, v in (json.loads(r["data"] or "{}")).items()}}
            else:
                now = self.clock()
                cur = self.db.execute("INSERT INTO behavior_profiles(path,sha256,first_seen,last_seen,runs,data) "
                                      "VALUES(?,?,?,?,0,'{}')", (key[0], key[1], now, now))
                prof = {"id": cur.lastrowid, "path": key[0], "sha256": key[1], "first_seen": now, "last_seen": now,
                        "runs": 0, "data": {}}
            for k in KINDS:
                prof["data"].setdefault(k, set())
            self._cache[key] = prof
            return prof

    def _save(self, prof: dict) -> None:
        data = {k: sorted(v)[: int(self._c("max_items"))] for k, v in prof["data"].items()}
        self.db.execute("UPDATE behavior_profiles SET last_seen=?, runs=?, data=? WHERE id=?",
                        (prof["last_seen"], prof["runs"], json.dumps(data), prof["id"]))

    def learning(self, prof: dict) -> bool:
        age = self.clock() - prof["first_seen"]
        return age < float(self._c("learning_days")) * 86400 or prof["runs"] < int(self._c("learning_runs"))

    def note_run(self, path: str, sha: str) -> dict:
        with self._lock:
            prof = self._load(path, sha)
            prof["runs"] += 1
            prof["last_seen"] = self.clock()
            self._save(prof)
            return prof

    def observe(self, path: str, sha: str, kind: str, value: str) -> dict | None:
        """Record one observation. Returns an anomaly ``{kind, value, weight, why}`` after learning, else None."""
        if kind not in KINDS or not value:
            return None
        value = str(value).lower()[:300]
        with self._lock:
            prof = self._load(path, sha)
            seen = prof["data"][kind]
            if value in seen:
                return None
            learning = self.learning(prof)
            if learning or len(seen) < int(self._c("max_items")):
                seen.add(value)
                prof["last_seen"] = self.clock()
                self._save(prof)
            if learning:
                return None
        weight = AREA_WEIGHTS.get(value, 5) if kind == "area" else KIND_WEIGHTS[kind]
        if weight <= 0:
            return None
        why = {"net": "connected to a destination it never used before",
               "area": f"touched {value.replace('_', ' ')} for the first time",
               "child": "started a program it never started before",
               "autorun": "added itself (or something) to start with Windows"}[kind]
        return {"kind": kind, "value": value, "weight": weight, "why": why, "profile_id": prof["id"]}

    def learn(self, path: str, sha: str, items: list[tuple[str, str]]) -> None:
        """Teach a profile values the user accepted (used by "allow")."""
        with self._lock:
            prof = self._load(path, sha)
            for kind, value in items:
                if kind in KINDS and value:
                    prof["data"][kind].add(str(value).lower()[:300])
            self._save(prof)

    def view(self, prof: dict) -> dict:
        return {"id": prof["id"], "path": prof["path"], "app": os.path.basename(prof["path"]),
                "sha256": prof["sha256"], "first_seen": prof["first_seen"], "last_seen": prof["last_seen"],
                "runs": prof["runs"], "learning": self.learning(prof),
                "baseline": {k: sorted(v) for k, v in prof["data"].items()}}

    def list(self) -> list[dict]:
        out = []
        for r in self.db.query("SELECT path, sha256 FROM behavior_profiles ORDER BY last_seen DESC LIMIT 500"):
            out.append(self.view(self._load(r["path"], r["sha256"])))
        return out

    def reset(self, pid: int) -> dict:
        rows = self.db.query("SELECT path, sha256 FROM behavior_profiles WHERE id=?", (int(pid),))
        if not rows:
            raise KeyError(pid)
        now = self.clock()
        with self._lock:
            self._cache.pop((rows[0]["path"], rows[0]["sha256"]), None)
            self.db.execute("UPDATE behavior_profiles SET first_seen=?, last_seen=?, runs=0, data='{}' WHERE id=?",
                            (now, now, int(pid)))
        self.db.log_event("info", "behavior", "Behaviour baseline reset", {"profile_id": pid, "path": rows[0]["path"]})
        return self.view(self._load(rows[0]["path"], rows[0]["sha256"]))
