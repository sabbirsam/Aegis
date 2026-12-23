"""Temporary protection pause with automatic resume.

State lives in SQLite so a crash or restart can never leave a module paused by accident: "until restart"
pauses and expired timed pauses are resumed when the app starts.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable

from .common import ToolError

log = logging.getLogger("aegis.tools.pause")
MAX_MINUTES = 24 * 60


def _timer(seconds: float, fn: Callable[[], None]):
    t = threading.Timer(seconds, fn)
    t.daemon = True
    t.start()
    return t


class PauseManager:
    def __init__(self, core, *, clock: Callable[[], float] = time.time, timer_factory=_timer):
        self.core, self.db, self.clock, self.timer_factory = core, core.db, clock, timer_factory
        self._lock = threading.RLock()
        self._timers: dict[str, Any] = {}
        self._own = threading.local()
        self.db.execute("CREATE TABLE IF NOT EXISTS tool_pauses(module TEXT PRIMARY KEY, until REAL)")
        self._unsub = core.bus.subscribe(self._on_event)

    def records(self) -> dict[str, float | None]:
        return {r["module"]: r["until"] for r in self.db.query("SELECT * FROM tool_pauses")}

    def _on_event(self, ev: dict) -> None:
        # someone else switched the module (on, or off permanently): the pause no longer applies
        if ev.get("type") == "protection" and not getattr(self._own, "active", False):
            name = (ev.get("data") or {}).get("module")
            if name:
                self.cancel(name)

    def _toggle(self, name: str, on: bool) -> None:
        self._own.active = True
        try:
            self.core.toggle(name, on)
        finally:
            self._own.active = False

    def cancel(self, name: str) -> None:
        with self._lock:
            t = self._timers.pop(name, None)
            if t is not None:
                t.cancel()
            self.db.execute("DELETE FROM tool_pauses WHERE module=?", (name,))

    def pause(self, module: str, minutes: Any = None, until_restart: Any = False) -> dict:
        name = self.core.canonical_module(module)
        if name is None:
            raise ToolError(404, "not_found", "Unknown protection module.")
        if until_restart is True or minutes is None:
            until = None
        else:
            if isinstance(minutes, bool) or not isinstance(minutes, (int, float)) or not 1 <= minutes <= MAX_MINUTES:
                raise ToolError(422, "invalid_minutes", f"minutes must be between 1 and {MAX_MINUTES}.")
            until = self.clock() + minutes * 60
        with self._lock:
            if not self.core.module_enabled(name) and name not in self.records():
                raise ToolError(409, "not_enabled", "That protection is already turned off.")
            self.cancel(name)
            self.db.execute("INSERT INTO tool_pauses(module, until) VALUES(?,?)", (name, until))
            self._toggle(name, False)
            if until is not None:
                self._arm(name, until)
        return {"module": name, "enabled": False, "paused_until": self.label(until)}

    def _arm(self, name: str, until: float) -> None:
        self._timers[name] = self.timer_factory(max(0.0, until - self.clock()), lambda: self.resume(name, until))

    def resume(self, name: str, expected: float | None = None) -> None:
        with self._lock:
            rec = self.records()
            if name not in rec or (expected is not None and rec[name] != expected):
                return
            self.cancel(name)
            try:
                self._toggle(name, True)
            except Exception:
                log.exception("could not resume %s", name)

    def drop_enabled(self) -> None:
        """Forget pauses for modules that were switched back on some other way (e.g. a settings save)."""
        for name in self.records():
            if self.core.module_enabled(name):
                self.cancel(name)

    def start(self) -> None:
        for name, until in self.records().items():
            if until is None or until <= self.clock():
                self.resume(name)
            else:
                self._arm(name, until)

    def stop(self) -> None:
        with self._lock:
            for t in self._timers.values():
                t.cancel()
            self._timers.clear()

    @staticmethod
    def label(until: float | None) -> str:
        if until is None:
            return "restart"
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(until))

    def decorate(self, status: dict) -> dict:
        for name, until in self.records().items():
            m = (status.get("modules") or {}).get(name)
            if isinstance(m, dict) and not m.get("enabled"):
                m["paused_until"] = self.label(until)
        return status
