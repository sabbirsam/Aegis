"""SQLite persistence."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from .config import data_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, started REAL, finished REAL,
  status TEXT, files_scanned INTEGER DEFAULT 0, threats INTEGER DEFAULT 0, paths TEXT);
CREATE TABLE IF NOT EXISTS detections(id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, path TEXT, sha256 TEXT,
  verdict TEXT, score REAL, threat_name TEXT, category TEXT, reasons TEXT, layers TEXT, action TEXT, ts REAL, source TEXT);
CREATE TABLE IF NOT EXISTS quarantine(id TEXT PRIMARY KEY, orig_path TEXT, sha256 TEXT, size INTEGER, threat_name TEXT,
  verdict TEXT, score REAL, reasons TEXT, ts REAL, state TEXT DEFAULT 'quarantined', vault_file TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, level TEXT, module TEXT, message TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS ix_det_ts ON detections(ts);
CREATE INDEX IF NOT EXISTS ix_evt_ts ON events(ts);
"""


class DB:
    def __init__(self, path: Path | None = None):
        self.path = path or data_dir() / "aegis.db"
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def log_event(self, level: str, module: str, message: str, data: dict | None = None) -> None:
        self.execute("INSERT INTO events(ts,level,module,message,data) VALUES(?,?,?,?,?)",
                     (time.time(), level, module, message, json.dumps(data or {})))

    def close(self) -> None:
        with self._lock:
            self._conn.close()
