""""Scan with Aegis Shield" from the Explorer right-click menu.

Explorer starts ``AegisShield.exe --scan-path "<item>"`` once per selected file, folder or drive. Each of those
processes only drops a small request file into ``<data dir>/inbox`` and exits (or, when Aegis is not running yet,
becomes Aegis). The running app collects the requests (several arriving together, from a multi-selection, become
one scan), starts a custom scan and brings its window forward on the Scan page.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger("aegis.shellscan")

MAX_PATHS = 50
MAX_AGE_S = 600          # requests older than this (Aegis was not running for a long time) are dropped
QUIET_S = 0.8            # wait this long without new requests before starting (multi-selection)
POLL_S = 0.7


def inbox_dir() -> Path:
    from .config import data_dir
    d = data_dir() / "inbox"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _fix(raw: str) -> str:
    # A drive root arrives as  M:"  because Windows reads the backslash in  "M:\"  as escaping the quote.
    p = raw.strip().strip('"').strip()
    if len(p) == 2 and p[1] == ":" and p[0].isalpha():
        p += "\\"
    return os.path.abspath(p)


def submit(paths: list[str], inbox: Path | None = None) -> Path | None:
    """Queue a scan request for the running app. Returns the request file, or None if nothing valid."""
    clean = [_fix(p) for p in paths if isinstance(p, str) and p.strip().strip('"')]
    clean = [p for p in clean if len(p) < 1024 and "\x00" not in p]
    if not clean:
        return None
    d = inbox or inbox_dir()
    tmp = d / f".{uuid.uuid4().hex}.tmp"
    tmp.write_text(json.dumps({"paths": clean, "ts": time.time()}), encoding="utf-8")
    final = d / f"{uuid.uuid4().hex}.json"
    os.replace(tmp, final)
    return final


def submit_show(inbox: Path | None = None) -> Path:
    """Ask the running app to show its window (Aegis was started again while it sat in the tray)."""
    d = inbox or inbox_dir()
    tmp = d / f".{uuid.uuid4().hex}.tmp"
    tmp.write_text(json.dumps({"show": True, "ts": time.time()}), encoding="utf-8")
    final = d / f"{uuid.uuid4().hex}.json"
    os.replace(tmp, final)
    return final


class Inbox:
    """Watches the inbox and turns requests into scans. ``show`` brings the app window forward."""

    def __init__(self, core: Any, show: Callable[[], None] | None = None, inbox: Path | None = None,
                 clock: Callable[[], float] = time.time):
        self.core, self.show, self.clock = core, show, clock
        self.dir = inbox or inbox_dir()
        self.pending: list[str] = []
        self._last_new = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # one step; returns the scan id started, if any
    def step(self) -> int | None:
        self._show_req = False
        new = self._collect()
        now = self.clock()
        if self._show_req and self.show:
            try:
                self.show()
            except Exception:
                pass
        if new:
            for p in new:
                if p not in self.pending:
                    self.pending.append(p)
            self._last_new = now
            return None
        if not self.pending or now - self._last_new < QUIET_S:
            return None
        scanner = getattr(self.core, "scanner", None)
        if scanner is None:
            self.pending.clear()
            return None
        if scanner.active_ids():
            if not getattr(self, "_told_busy", False):
                self._told_busy = True
                self._publish("toast", {"level": "info", "title": "Scan queued",
                                        "message": "Another scan is running. Aegis will scan your selection right after it."})
            return None  # try again when the current scan ends
        paths, self.pending = self.pending[:MAX_PATHS], self.pending[MAX_PATHS:]
        self._told_busy = False
        try:
            sid = scanner.start("custom", paths)
        except Exception as exc:
            log.warning("right-click scan failed: %r", exc)
            self._publish("toast", {"level": "bad", "title": "Could not start the scan", "message": str(exc)})
            return None
        try:
            self.core.db.log_event("info", "scan", "Scan started from the Explorer menu", {"paths": paths[:10]})
        except Exception:
            pass
        self._publish("scan.requested", {"scan_id": sid, "paths": paths})
        if self.show:
            try:
                self.show()
            except Exception:
                pass
        return sid

    def _publish(self, topic: str, data: dict) -> None:
        bus = getattr(self.core, "bus", None)
        if bus is not None:
            try:
                bus.publish(topic, data)
            except Exception:
                pass

    def _collect(self) -> list[str]:
        out: list[str] = []
        try:
            files = sorted(self.dir.glob("*.json"), key=lambda f: f.stat().st_mtime)
        except OSError:
            return out
        for f in files[:200]:
            try:
                req = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                req = None
            try:
                f.unlink()
            except OSError:
                continue  # another reader took it
            if not isinstance(req, dict) or self.clock() - float(req.get("ts") or 0) > MAX_AGE_S:
                continue
            if req.get("show"):
                self._show_req = True
            for p in req.get("paths") or []:
                if isinstance(p, str) and os.path.isabs(p) and os.path.exists(p):
                    out.append(os.path.normpath(p))
        return out

    def _loop(self) -> None:
        from .protection.realtime import lower_thread_priority
        lower_thread_priority()
        while not self._stop.wait(POLL_S):
            try:
                self.step()
            except Exception as exc:
                log.warning("inbox error: %r", exc)

    def start(self) -> None:
        if self._thread is None:
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="aegis-shellscan", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread = None
