"""Event bus (thread-safe pub/sub with history) and best-effort toast notifications."""
from __future__ import annotations

import asyncio
import itertools
import logging
import threading
import time
from collections import deque
from typing import Any, Callable

log = logging.getLogger("aegis.notify")


class EventBus:
    def __init__(self, history: int = 500):
        self._lock = threading.RLock()
        self._subs: dict[int, Callable[[dict], None]] = {}
        self._ids = itertools.count(1)
        self._seq = itertools.count(1)
        self._history: deque[dict] = deque(maxlen=max(1, history))

    def subscribe(self, callback: Callable[[dict], None]) -> Callable[[], None]:
        """Register callback(event). Returns an unsubscribe function."""
        with self._lock:
            sid = next(self._ids)
            self._subs[sid] = callback

        def unsub() -> None:
            with self._lock:
                self._subs.pop(sid, None)
        return unsub

    def publish(self, type_: str, data: dict | None = None) -> dict:
        ev = {"seq": 0, "type": type_, "ts": time.time(), "data": data or {}}
        with self._lock:
            ev["seq"] = next(self._seq)
            self._history.append(ev)
            subs = list(self._subs.values())
        for cb in subs:
            try:
                cb(ev)
            except Exception:  # a bad subscriber must never break the publisher
                log.exception("event subscriber failed")
        return ev

    def history(self, limit: int | None = None, since_seq: int = 0, type_: str | None = None) -> list[dict]:
        with self._lock:
            items = [e for e in self._history if e["seq"] > since_seq and (type_ is None or e["type"] == type_)]
        return items[-limit:] if limit else items

    async def stream(self, since_seq: int = 0, replay: bool = False, heartbeat: float = 15.0):
        """Async iterator of events. Yields None on heartbeat timeout (caller emits an SSE comment)."""
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)

        def push(ev: dict) -> None:
            def _put() -> None:
                try:
                    q.put_nowait(ev)
                except asyncio.QueueFull:
                    pass
            try:
                loop.call_soon_threadsafe(_put)
            except RuntimeError:
                pass

        unsub = self.subscribe(push)
        try:
            last = since_seq
            if replay:
                for ev in self.history(since_seq=since_seq):
                    last = ev["seq"]
                    yield ev
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=heartbeat)
                except asyncio.TimeoutError:
                    yield None
                    continue
                if ev["seq"] > last:
                    last = ev["seq"]
                    yield ev
        finally:
            unsub()

    @staticmethod
    def to_sse(ev: dict) -> str:
        import json
        return f"id: {ev['seq']}\nevent: {ev['type']}\ndata: {json.dumps(ev)}\n\n"


def toast(title: str, msg: str) -> bool:
    """Best-effort Windows notification. Never raises; returns True if one was shown."""
    try:
        import os
        import subprocess
        import sys
        if sys.platform != "win32" or os.environ.get("AEGIS_NO_TOAST"):
            log.info("toast: %s - %s", title, msg)
            return False

        def esc(s: str) -> str:
            return str(s).replace("'", "''").replace("\n", " ")[:250]
        script = (
            "Add-Type -AssemblyName System.Windows.Forms;"
            "$n=New-Object System.Windows.Forms.NotifyIcon;"
            "$n.Icon=[System.Drawing.SystemIcons]::Shield;$n.Visible=$true;"
            f"$n.ShowBalloonTip(5000,'{esc(title)}','{esc(msg)}',[System.Windows.Forms.ToolTipIcon]::Warning);"
            "Start-Sleep -Seconds 6;$n.Dispose()"
        )
        subprocess.Popen(
            ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return True
    except Exception:
        try:
            log.info("toast unavailable: %s - %s", title, msg)
        except Exception:
            pass
        return False
