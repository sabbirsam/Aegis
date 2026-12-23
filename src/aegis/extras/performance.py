"""Low system impact mode ("quiet").

Quiet turns on for a full-screen app, sustained high CPU, or on demand. Consumers ask
``core.performance.should_defer(kind)``. Signature checks are never deferred.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Callable

from .common import ExtraError, int_setting

log = logging.getLogger("aegis.performance")

DEFERRABLE = ("scheduled_scan", "realtime_noncritical", "maintenance")
DEFAULTS = {"mode": "auto", "fullscreen_detect": True, "cpu_detect": True, "cpu_threshold": 85,
            "cpu_sustain_s": 15, "poll_s": 5, "lower_priority": True}
EXIT_MARGIN = 10      # CPU must drop this far below the threshold
EXIT_HOLD_S = 10      # and conditions stay clear this long before quiet ends


def is_quiet(core: Any) -> bool:
    """Safe helper for other modules: False when the feature is missing or broken."""
    try:
        return bool(core.performance.quiet)
    except Exception:
        return False


def covers(window: tuple, monitor: tuple) -> bool:
    """(left, top, right, bottom) of the window covers the whole monitor."""
    return window[0] <= monitor[0] and window[1] <= monitor[1] and window[2] >= monitor[2] and window[3] >= monitor[3]


def foreground_fullscreen() -> bool:
    """True when the foreground window covers its monitor. Reads no window titles or contents."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes as w

    class MonitorInfo(ctypes.Structure):
        _fields_ = [("cbSize", w.DWORD), ("rcMonitor", w.RECT), ("rcWork", w.RECT), ("dwFlags", w.DWORD)]

    u = ctypes.WinDLL("user32")
    u.GetForegroundWindow.restype = w.HWND
    u.GetShellWindow.restype = w.HWND
    u.GetDesktopWindow.restype = w.HWND
    u.MonitorFromWindow.argtypes, u.MonitorFromWindow.restype = [w.HWND, w.DWORD], w.HANDLE
    u.GetMonitorInfoW.argtypes = [w.HANDLE, ctypes.POINTER(MonitorInfo)]
    u.GetWindowRect.argtypes = [w.HWND, ctypes.POINTER(w.RECT)]
    u.GetClassNameW.argtypes = [w.HWND, w.LPWSTR, ctypes.c_int]
    u.IsZoomed.argtypes = [w.HWND]
    u.GetWindowLongW.argtypes = [w.HWND, ctypes.c_int]
    hwnd = u.GetForegroundWindow()
    if not hwnd or hwnd in (u.GetShellWindow(), u.GetDesktopWindow()):
        return False
    cls = ctypes.create_unicode_buffer(256)
    u.GetClassNameW(hwnd, cls, 256)
    if cls.value in ("Progman", "WorkerW", "Shell_TrayWnd"):
        return False
    if u.IsZoomed(hwnd):
        # maximised is not full screen: browsers, editors and this app draw their own title bar, so a style check
        # alone mistook every maximised Chrome or VS Code window for a game or film
        return False
    pid = w.DWORD()
    u.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
    u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    if pid.value == os.getpid():
        return False  # Aegis's own window
    rect, info = w.RECT(), MonitorInfo()
    info.cbSize = ctypes.sizeof(MonitorInfo)
    if not u.GetWindowRect(hwnd, ctypes.byref(rect)):
        return False
    if not u.GetMonitorInfoW(u.MonitorFromWindow(hwnd, 2), ctypes.byref(info)):
        return False
    m = info.rcMonitor
    return covers((rect.left, rect.top, rect.right, rect.bottom), (m.left, m.top, m.right, m.bottom))


class CpuSampler:
    """System CPU percent used by *other* programs since the previous call (own counters)."""

    def __init__(self):
        self._prev: tuple[float, float, float] | None = None

    def __call__(self) -> float:
        import psutil
        t = psutil.cpu_times()
        total = sum(t)
        idle = t.idle + getattr(t, "iowait", 0.0)
        me = psutil.Process().cpu_times()
        own = me.user + me.system
        prev, self._prev = self._prev, (total, idle, own)
        if not prev or total <= prev[0]:
            return 0.0
        busy = (total - prev[0]) - (idle - prev[1]) - (own - prev[2])
        return max(0.0, min(100.0, 100.0 * busy / (total - prev[0])))


class ProcessPriority:
    """Lower the Aegis process priority while quiet and restore the previous value afterwards."""

    def __init__(self):
        self._previous = None

    def lower(self) -> None:
        import psutil
        p = psutil.Process()
        if self._previous is None:
            self._previous = p.nice()
            p.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS if os.name == "nt" else 10)

    def restore(self) -> None:
        import psutil
        if self._previous is not None:
            previous, self._previous = self._previous, None
            psutil.Process().nice(previous)


class PerformanceMode:
    def __init__(self, settings, bus, *, fullscreen: Callable[[], bool] = foreground_fullscreen,
                 cpu: Callable[[], float] | None = None, priority: Any = None,
                 clock: Callable[[], float] = time.monotonic):
        self.settings, self.bus, self.clock = settings, bus, clock
        self.fullscreen, self.cpu = fullscreen, cpu or CpuSampler()
        self.priority = priority or ProcessPriority()
        self._lock = threading.RLock()
        self._quiet = False
        self._reasons: list[str] = []
        self._since: float | None = None
        self._cpu_high_since: float | None = None
        self._cpu_active = False
        self._clear_since: float | None = None
        self._override: bool | None = None
        self._override_until: float | None = None
        self.last_cpu = 0.0
        self._deferred: dict[str, Callable[[], Any]] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def config(self) -> dict:
        return {**DEFAULTS, **(self.settings.get("performance", {}) or {})}

    def set_config(self, patch: dict) -> dict:
        out: dict = {}
        for k, v in patch.items():
            if k == "mode":
                if v not in ("auto", "off"):
                    raise ExtraError(422, "invalid_settings", "mode must be auto or off.")
                out[k] = v
            elif k in ("fullscreen_detect", "cpu_detect", "lower_priority"):
                if not isinstance(v, bool):
                    raise ExtraError(422, "invalid_settings", f"{k} must be true or false.")
                out[k] = v
            elif k in ("cpu_threshold", "cpu_sustain_s", "poll_s"):
                lo, hi = {"cpu_threshold": (30, 100), "cpu_sustain_s": (0, 600), "poll_s": (1, 60)}[k]
                out[k] = int_setting(v, lo, hi, k)
        if out:
            self.settings.update({"performance": out})
            self.evaluate()
        return self.config()

    @property
    def quiet(self) -> bool:
        return self._quiet

    def should_defer(self, kind: str) -> bool:
        return self._quiet and kind in DEFERRABLE

    def run_or_defer(self, key: str, fn: Callable[[], Any], kind: str = "realtime_noncritical") -> bool:
        """Run ``fn`` now, or queue it (one per key, bounded) until quiet ends. True when run now."""
        with self._lock:
            if self.should_defer(kind) and (key in self._deferred or len(self._deferred) < 2000):
                self._deferred[key] = fn
                return False
        fn()
        return True

    def set_manual(self, enabled: bool | None, minutes: int | None = None) -> dict:
        """True/False forces quiet on/off (optionally for some minutes); None returns to automatic."""
        if enabled is not None and not isinstance(enabled, bool):
            raise ExtraError(422, "invalid_request", "enabled must be true, false or null.")
        if minutes is not None:
            minutes = int_setting(minutes, 1, 1440, "minutes")
        with self._lock:
            self._override = enabled
            self._override_until = self.clock() + minutes * 60 if enabled is not None and minutes else None
        self.evaluate()
        return self.status()

    def evaluate(self) -> bool:
        cfg, now = self.config(), self.clock()
        with self._lock:
            if self._override_until is not None and now >= self._override_until:
                self._override = self._override_until = None
            auto = cfg["mode"] == "auto"
            full = bool(auto and cfg["fullscreen_detect"] and self._probe(self.fullscreen, False))
            high = False
            if auto and cfg["cpu_detect"]:
                self.last_cpu = float(self._probe(self.cpu, 0.0))
                limit = cfg["cpu_threshold"] - (EXIT_MARGIN if self._cpu_active else 0)
                if self.last_cpu >= limit:
                    if self._cpu_high_since is None:
                        self._cpu_high_since = now
                    high = self._cpu_active or now - self._cpu_high_since >= cfg["cpu_sustain_s"]
                else:
                    self._cpu_high_since = None
            else:
                self._cpu_high_since = None
            self._cpu_active = high
            reasons = [r for r, on in (("fullscreen", full), ("high_cpu", high)) if on]
            if self._override is True:
                reasons = ["manual"] + reasons
            want = bool(reasons)
            if self._override is False:
                want, reasons = False, []
            if want:
                self._clear_since = None
            elif self._quiet and self._override is None and auto and "manual" not in self._reasons:
                if self._clear_since is None:
                    self._clear_since = now
                if now - self._clear_since < EXIT_HOLD_S:
                    want, reasons = True, self._reasons
            changed = want != self._quiet
            self._reasons = reasons
            if not changed:
                return self._quiet
            self._quiet = want
            self._since = time.time() if want else None
            pending = [] if want else list(self._deferred.values())
            if not want:
                self._deferred.clear()
        self._apply_priority(want and cfg["lower_priority"])
        self.bus.publish("performance.mode", {
            "quiet": want, "reasons": reasons,
            "message": "Quiet mode on: background work is postponed. Threat signature checks stay active." if want
                       else "Quiet mode off: background work resumed."})
        if pending:
            threading.Thread(target=self._drain, args=(pending,), daemon=True, name="aegis-deferred").start()
        return want

    @staticmethod
    def _probe(fn, default):
        try:
            return fn()
        except Exception:
            log.debug("probe failed", exc_info=True)
            return default

    def _apply_priority(self, low: bool) -> None:
        try:
            self.priority.lower() if low else self.priority.restore()
        except Exception:
            log.debug("could not change priority", exc_info=True)

    @staticmethod
    def _drain(pending: list) -> None:
        for fn in pending:
            try:
                fn()
            except Exception:
                log.exception("deferred task failed")

    def status(self) -> dict:
        with self._lock:
            left = None
            if self._override_until is not None:
                left = max(0, int(self._override_until - self.clock()))
            return {"quiet": self._quiet, "reasons": list(self._reasons), "since": self._since,
                    "manual": self._override, "manual_remaining_s": left, "cpu_pct": round(self.last_cpu, 1),
                    "deferred": len(self._deferred), "settings": self.config()}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop():
            while not self._stop.wait(self.config()["poll_s"]):
                try:
                    self.evaluate()
                except Exception:
                    log.exception("performance check failed")
        self._thread = threading.Thread(target=loop, name="aegis-performance", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._apply_priority(False)
