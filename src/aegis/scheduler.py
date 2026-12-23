"""Background scheduler for daily / weekly / interval scans."""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta

log = logging.getLogger("aegis.scheduler")


def _parse_hhmm(s: str | None) -> tuple[int, int]:
    try:
        h, m = str(s or "02:00").split(":")[:2]
        return max(0, min(23, int(h))), max(0, min(59, int(m)))
    except ValueError:
        return 2, 0


def _prev_next(item: dict, now: datetime, last_run: datetime | None) -> tuple[datetime | None, datetime | None]:
    """Return (most recent due time <= now, next due time > now)."""
    kind = item.get("kind")
    if kind == "interval":
        iv = timedelta(minutes=max(1, int(item.get("interval_minutes") or 60)))
        base = last_run or now
        nxt = base + iv
        if nxt <= now:
            return nxt, now + iv
        return None, nxt
    h, m = _parse_hhmm(item.get("time"))
    if kind == "daily":
        cand = now.replace(hour=h, minute=m, second=0, microsecond=0)
        if cand > now:
            return cand - timedelta(days=1), cand
        return cand, cand + timedelta(days=1)
    if kind == "weekly":
        wd = int(item.get("weekday", 0)) % 7  # 0=Monday
        cand = now.replace(hour=h, minute=m, second=0, microsecond=0) + timedelta(days=wd - now.weekday())
        if cand > now:
            return cand - timedelta(days=7), cand
        return cand, cand + timedelta(days=7)
    return None, None


class Scheduler:
    def __init__(self, settings, scanner, tick: float = 15.0, clock=datetime.now, defer=None):
        self.settings = settings
        self.defer = defer  # callable -> True while quiet mode holds scheduled scans back
        self.scanner = scanner
        self.tick = tick
        self.clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last: dict[str, datetime] = {}
        self._lock = threading.Lock()
        self._started_at: datetime | None = None

    def _items(self) -> list[dict]:
        return [s for s in (self.settings.get("schedules", []) or []) if isinstance(s, dict)]

    # -- lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._started_at = self.clock()
        self._catch_up()
        self._thread = threading.Thread(target=self._loop, name="aegis-scheduler", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        t = self._thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout)

    def _loop(self) -> None:
        while not self._stop.wait(self.tick):
            try:
                self.run_due()
            except Exception:
                log.exception("scheduler tick failed")

    # -- logic
    def _catch_up(self) -> None:
        """At startup, run one missed occurrence (daily/weekly) if it was due within the last period."""
        now = self.clock()
        for item in self._items():
            if not item.get("enabled", True) or item.get("kind") not in ("daily", "weekly"):
                continue
            last = self._persisted_last(item)
            prev, _ = _prev_next(item, now, None)
            if prev and last is not None and last < prev:
                self._fire(item, now)

    def _persisted_last(self, item: dict) -> datetime | None:
        ts = item.get("last_run")
        if ts:
            try:
                return datetime.fromtimestamp(float(ts))
            except (TypeError, ValueError, OSError):
                pass
        return self._last.get(str(item.get("id")))

    def run_due(self) -> list[str]:
        """Fire all schedules that are due now. Returns ids fired (also used by tests)."""
        now = self.clock()
        fired: list[str] = []
        for item in self._items():
            if not item.get("enabled", True):
                continue
            sid = str(item.get("id"))
            last = self._persisted_last(item)
            if item.get("kind") == "interval" and last is None:
                with self._lock:  # first sighting: interval starts counting now
                    self._last[sid] = self._started_at or now
                continue
            prev, _ = _prev_next(item, now, last)
            if prev is None:
                continue
            if last is None:
                # never ran: only run if the due time occurred after we started
                if self._started_at and prev < self._started_at:
                    with self._lock:
                        self._last[sid] = self._started_at
                    continue
            elif last >= prev:
                continue
            if self._deferred():  # quiet mode: keep last_run unchanged so the scan starts when quiet ends
                continue
            if self._fire(item, now):
                fired.append(sid)
        return fired

    def _deferred(self) -> bool:
        try:
            return bool(self.defer and self.defer())
        except Exception:
            log.warning("quiet-mode check failed", exc_info=True)
            return False

    def _fire(self, item: dict, now: datetime) -> bool:
        sid = str(item.get("id"))
        with self._lock:
            self._last[sid] = now
        try:
            if hasattr(self.scanner, "is_running") and self.scanner.is_running():
                log.info("schedule %s skipped: scan already running", sid)
                return False
            self.settings_note_run(sid, now)
            self.scanner.start(item.get("scan_kind", "quick"), item.get("paths") or None)
            return True
        except Exception:
            log.exception("schedule %s failed to start", sid)
            return False

    def settings_note_run(self, sid: str, now: datetime) -> None:
        """Persist last_run so catch-up works across restarts."""
        try:
            items = [dict(s) for s in self._items()]
            for s in items:
                if str(s.get("id")) == sid:
                    s["last_run"] = now.timestamp()
            self.settings.update({"schedules": items})
        except Exception:
            log.exception("could not persist last_run")

    def next_runs(self) -> list[dict]:
        now = self.clock()
        out = []
        for item in self._items():
            sid = str(item.get("id"))
            nxt = None
            if item.get("enabled", True):
                _, nxt = _prev_next(item, now, self._persisted_last(item) or self._started_at or now)
            out.append({"id": item.get("id"), "enabled": item.get("enabled", True), "kind": item.get("kind"),
                        "scan_kind": item.get("scan_kind", "quick"),
                        "next_run": nxt.timestamp() if nxt else None,
                        "next_run_iso": nxt.isoformat(timespec="minutes") if nxt else None})
        return out
