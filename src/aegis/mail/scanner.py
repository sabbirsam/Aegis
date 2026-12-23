"""Scan saved mail (.eml): attachments with core.scan_file in a temp folder, links with web protection."""
from __future__ import annotations

import logging
import os
import re
import tempfile
import threading
import time
from pathlib import Path

from . import parser

log = logging.getLogger("aegis.mail")

MAX_MAIL = 100 * 1024 * 1024
MAX_FILES = 500
RANK = {"clean": 0, "unknown": 1, "suspicious": 2, "malicious": 3}
PROGRAM_EXT = {".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
               ".jar", ".lnk", ".com", ".pif", ".cpl", ".iso", ".img", ".dll", ".docm", ".xlsm", ".pptm"}

NOTES = [
    "Saved .eml messages are scanned. Outlook .msg/.pst files and Thunderbird mailbox files are not read.",
    "Aegis Shield does not connect to your mail account; save a message or attachment to have it checked.",
    "Password-protected or encrypted attachments cannot be inspected.",
]


def _worst(a: str, b: str) -> str:
    return a if RANK[a] >= RANK[b] else b


class MailScanner:
    def __init__(self, core):
        self.core = core
        self._lock = threading.RLock()
        self._observer = None
        self.watched: list[str] = []
        self.scanned = 0
        self.threats = 0
        self.recent: list[dict] = []
        self._pending: set[str] = set()

    # ------------------------------------------------------------------ scanning
    def scan_bytes(self, data: bytes) -> dict:
        mail = parser.parse(data)
        verdict, reasons = "clean", []
        attachments, links = [], []
        with tempfile.TemporaryDirectory(prefix="aegis-mail-") as td:
            for i, (name, payload) in enumerate(mail.attachments):
                res = self._scan_attachment(Path(td), i, name, payload)
                attachments.append(res)
                verdict = _worst(verdict, res["verdict"])
                if res["verdict"] != "clean":
                    reasons.append(f"Attachment {res['name']}: {res['reasons'][0] if res['reasons'] else res['verdict']}")
        checked: dict[str, dict] = {}
        web = self.core.web
        for link in mail.links:
            res = checked.get(link.url)
            if res is None:
                if web is None:
                    res = {"verdict": "unknown", "reasons": ["Web protection is not available."]}
                else:
                    res = web.check_url(link.url)
                checked[link.url] = res
                if res["verdict"] != "clean":
                    links.append({"url": link.url, "verdict": res["verdict"], "reasons": res["reasons"][:3]})
                    verdict = _worst(verdict, res["verdict"])
                    reasons.append(f"Link to {res.get('host') or 'a site'} looks {res['verdict']}.")
            warn = parser.mismatch(link)
            if warn and warn not in reasons:
                reasons.append(warn)
                verdict = _worst(verdict, "suspicious")
        if mail.truncated:
            reasons.append("The message is very large; some parts were not checked.")
            verdict = _worst(verdict, "unknown")
        return {"verdict": verdict, "subject": mail.subject, "from": mail.sender, "reasons": reasons[:20],
                "attachments": attachments, "links": links, "links_checked": len(checked)}

    def _scan_attachment(self, tmp: Path, i: int, name: str, payload: bytes) -> dict:
        shown = re.split(r"[\\/]", str(name))[-1][:120] or "attachment.bin"
        safe = re.sub(r"[^A-Za-z0-9._ -]", "_", shown).rstrip(". ") or "attachment.bin"
        path = tmp / f"{i}_{safe[-80:]}"
        verdict, reasons = "unknown", []
        try:
            path.write_bytes(payload)
            f = self.core.scan_file(str(path))
            v = f.verdict.value
            verdict = v if v in RANK else "unknown"
            reasons = list(f.reasons)[:5]
            if v == "error":
                reasons = reasons or ["This attachment could not be scanned."]
        except OSError:
            reasons = ["This attachment could not be opened. Another security product may have blocked it."]
        ext = os.path.splitext(safe.lower())[1]
        if ext in PROGRAM_EXT:
            double = safe.lower().count(".") > 1
            reasons.insert(0, f"It is a '{ext}' file that can run programs"
                              + (" and its name has a second, misleading extension." if double else "."))
            verdict = _worst(verdict, "suspicious")
        return {"name": shown, "size": len(payload), "verdict": verdict, "reasons": reasons}

    def scan_file(self, path: str) -> dict:
        if os.path.getsize(path) > MAX_MAIL:
            return {"path": path, "verdict": "unknown", "reasons": ["The message file is too large to inspect."],
                    "attachments": [], "links": [], "links_checked": 0}
        with open(path, "rb") as fh:
            res = self.scan_bytes(fh.read())
        res["path"] = path
        with self._lock:
            self.scanned += 1
            if res["verdict"] in ("suspicious", "malicious"):
                self.threats += 1
                self.recent = ([{"path": path, "verdict": res["verdict"], "ts": time.time()}] + self.recent)[:20]
        if res["verdict"] in ("suspicious", "malicious"):
            self.core.db.log_event("warning", "mail", f"Mail flagged as {res['verdict']}", {"path": path})
            self.core.bus.publish("mail.threat", {"path": path, "verdict": res["verdict"], "title": "Mail warning",
                                                  "message": os.path.basename(path),
                                                  "level": "bad" if res["verdict"] == "malicious" else "warn"})
        return res

    def scan_path(self, path: str) -> dict:
        if os.path.isfile(path):
            files = [path]
        else:
            files = []
            for root, _dirs, names in os.walk(path):
                files += [os.path.join(root, n) for n in names if n.lower().endswith(".eml")]
                if len(files) >= MAX_FILES:
                    break
        items, verdict = [], "clean"
        for f in files[:MAX_FILES]:
            try:
                res = self.scan_file(f)
            except Exception:
                log.exception("mail scan failed")
                res = {"path": f, "verdict": "unknown", "reasons": ["This message could not be read."],
                       "attachments": [], "links": [], "links_checked": 0}
            items.append(res)
            verdict = _worst(verdict, res["verdict"])
        return {"verdict": verdict, "scanned": len(items), "items": items}

    # ------------------------------------------------------------------ watching for new .eml files
    def folders(self) -> list[str]:
        extra = self.core.settings.get("mail.watch_folders", []) or []
        return [str(p) for p in [Path.home() / "Downloads", *map(Path, extra)] if p.is_dir()]

    def _queue(self, path: str) -> None:
        if not path.lower().endswith(".eml"):
            return
        if not (self.core.settings.get("mail.realtime", True) and self.core.settings.get("protection.realtime", True)):
            return
        with self._lock:
            if path in self._pending:
                return
            self._pending.add(path)
        t = threading.Timer(2.0, self._scan_queued, args=(path,))  # let the writer finish
        t.daemon = True
        t.start()

    def _scan_queued(self, path: str) -> None:
        try:
            if os.path.isfile(path):
                self.scan_file(path)
        except Exception:
            log.warning("could not scan %s", path, exc_info=True)
        finally:
            with self._lock:
                self._pending.discard(path)

    def start(self) -> None:
        if self._observer is not None or not self.core.settings.get("mail.realtime", True):
            return
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer
        queue = self._queue

        class Handler(FileSystemEventHandler):
            def on_created(self, event):
                if not event.is_directory:
                    queue(os.fsdecode(event.src_path))

            def on_moved(self, event):
                if not event.is_directory:
                    queue(os.fsdecode(event.dest_path))

        obs = Observer()
        watched = []
        for folder in self.folders():
            try:
                obs.schedule(Handler(), folder, recursive=False)
                watched.append(folder)
            except OSError:
                log.warning("cannot watch %s", folder)
        if watched:
            obs.daemon = True
            obs.start()
            self._observer, self.watched = obs, watched

    def stop(self) -> None:
        obs, self._observer = self._observer, None
        if obs is not None:
            obs.stop()
            obs.join(5)
        self.watched = []

    def status(self) -> dict:
        with self._lock:
            return {"realtime": self._observer is not None, "watched": list(self.watched), "scanned": self.scanned,
                    "threats": self.threats, "recent": list(self.recent), "notes": list(NOTES)}
