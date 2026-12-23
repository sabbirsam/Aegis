"""Junk cleanup: preview sizes first, delete only the previewed files after an explicit confirm."""
from __future__ import annotations

import glob
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .common import ExtraError, is_admin, is_link, is_under, needs_admin

MAX_FILES = 100_000
PREVIEW_TTL = 1800


@dataclass
class Category:
    id: str
    label: str
    roots: list[str] = field(default_factory=list)
    processes: tuple[str, ...] = ()   # must not be running
    requires_admin: bool = False
    min_age_s: float = 0.0
    kind: str = "files"               # or "recycle_bin"


def default_categories() -> list[Category]:
    env = os.environ.get
    local, win = env("LOCALAPPDATA", ""), env("SystemRoot", "C:\\Windows")
    temp = env("TEMP", "")

    def chromium(base: str) -> list[str]:
        if not local:
            return []
        data = os.path.join(local, base, "User Data")
        out = []
        for sub in ("Cache", "Code Cache", "GPUCache"):
            out += glob.glob(os.path.join(glob.escape(data), "Default", sub))
            out += glob.glob(os.path.join(glob.escape(data), "Profile *", sub))
        return out

    firefox = glob.glob(os.path.join(glob.escape(local), "Mozilla", "Firefox", "Profiles", "*", "cache2")) if local else []
    return [
        Category("user_temp", "Temporary files", [temp] if temp else [], min_age_s=86400),
        Category("windows_temp", "Windows temporary files", [os.path.join(win, "Temp")],
                 requires_admin=True, min_age_s=86400),
        Category("chrome_cache", "Google Chrome cache", chromium("Google\\Chrome"), ("chrome.exe",)),
        Category("edge_cache", "Microsoft Edge cache", chromium("Microsoft\\Edge"), ("msedge.exe",)),
        Category("brave_cache", "Brave cache", chromium("BraveSoftware\\Brave-Browser"), ("brave.exe",)),
        Category("firefox_cache", "Firefox cache", firefox, ("firefox.exe",)),
        Category("windows_update", "Windows Update download cache",
                 [os.path.join(win, "SoftwareDistribution", "Download")], requires_admin=True),
        Category("recycle_bin", "Recycle Bin", kind="recycle_bin"),
    ]


class RecycleBin:
    def query(self) -> tuple[int, int]:
        """(bytes, items) across all drives."""
        if os.name != "nt":
            return 0, 0
        import ctypes
        from ctypes import wintypes

        class Info(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD), ("i64Size", ctypes.c_int64), ("i64NumItems", ctypes.c_int64)]
        info = Info()
        info.cbSize = ctypes.sizeof(Info)
        if ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info)) != 0:
            return 0, 0
        return int(info.i64Size), int(info.i64NumItems)

    def empty(self) -> bool:
        if os.name != "nt":
            return False
        import ctypes
        # no shell confirmation, progress or sound: the app has already asked the user
        return ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x7) == 0


def _running_processes() -> set[str]:
    import psutil
    return {(p.info.get("name") or "").lower() for p in psutil.process_iter(["name"])}


class Cleaner:
    def __init__(self, db, *, categories: list[Category] | None = None, recycle_bin: Any = None,
                 processes: Callable[[], Iterable[str]] = _running_processes,
                 admin: Callable[[], bool] = is_admin, protected: Iterable[str] = (),
                 clock: Callable[[], float] = time.time):
        self.db, self.clock, self.admin, self.processes = db, clock, admin, processes
        self._categories = categories
        self.recycle_bin = recycle_bin or RecycleBin()
        self.protected = [str(p) for p in protected]
        self._previews: dict[str, dict] = {}
        self._lock = threading.Lock()

    def categories(self) -> list[Category]:
        return self._categories if self._categories is not None else default_categories()

    def _blocked(self, c: Category, running: set[str]) -> str | None:
        if any(p in running for p in c.processes):
            return "browser_open"
        if c.requires_admin and not self.admin():
            return "needs_admin"
        return None

    def _walk(self, c: Category) -> Iterable[tuple[str, str, int, float]]:
        now = self.clock()
        # resolve protected folders once and track each directory's real path: realpath() per file is very slow
        prot = [os.path.normcase(os.path.realpath(p)).rstrip("\\/") for p in self.protected]
        for root in c.roots:
            stack = [(root, os.path.realpath(root))]
            while stack:
                cur, real = stack.pop()
                try:
                    with os.scandir(cur) as it:
                        entries = list(it)
                except OSError:
                    continue
                for e in entries:
                    try:
                        st = e.stat(follow_symlinks=False)
                        if is_link(st):
                            continue
                        er = os.path.normcase(os.path.join(real, e.name))
                        if any(er == p or er.startswith(p + os.sep) for p in prot):
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if not e.name.startswith("_MEI"):  # a running packaged app unpacks here
                                stack.append((e.path, os.path.join(real, e.name)))
                        elif not c.min_age_s or now - st.st_mtime >= c.min_age_s:  # fresh mtimes can lead time.time()
                            yield root, e.path, st.st_size, st.st_mtime
                    except OSError:
                        continue

    def preview(self) -> dict:
        running = {p.lower() for p in self.processes()}
        out, files = [], {}
        for c in self.categories():
            sample: list[dict] = []
            truncated = False
            if c.kind == "recycle_bin":
                size, count = self.recycle_bin.query()
            else:
                found = []
                for item in self._walk(c):
                    if len(found) >= MAX_FILES:
                        truncated = True
                        break
                    found.append(item)
                files[c.id] = found
                size, count = sum(f[2] for f in found), len(found)
                sample = [{"path": f[1], "size_bytes": f[2]} for f in sorted(found, key=lambda f: -f[2])[:10]]
            reason = self._blocked(c, running)
            out.append({"id": c.id, "label": c.label, "size_bytes": size, "file_count": count,
                        "deletable": reason is None and count > 0, "blocked_reason": reason,
                        "requires_admin": c.requires_admin, "permanent": True, "truncated": truncated,
                        "sample": sample})
        pid = uuid.uuid4().hex
        now = self.clock()
        with self._lock:
            self._previews = {k: v for k, v in self._previews.items() if now - v["ts"] < PREVIEW_TTL}
            self._previews[pid] = {"ts": now, "files": files}
        return {"preview_id": pid, "expires_in_s": PREVIEW_TTL,
                "total_bytes": sum(c["size_bytes"] for c in out if c["deletable"]), "categories": out}

    def run(self, preview_id: Any, categories: Any, confirm: Any) -> dict:
        if confirm is not True:
            raise ExtraError(422, "confirm_required", "Confirm the deletion first.")
        by_id = {c.id: c for c in self.categories()}
        if not isinstance(categories, list) or not categories or any(c not in by_id for c in categories):
            raise ExtraError(422, "invalid_categories", "Choose what to clean.")
        with self._lock:
            prev = self._previews.get(str(preview_id))
        if not prev or self.clock() - prev["ts"] >= PREVIEW_TTL:
            raise ExtraError(409, "preview_expired", "Scan again before cleaning.")
        if any(by_id[c].requires_admin for c in categories) and not self.admin():
            raise needs_admin()
        with self._lock:
            if self._previews.pop(str(preview_id), None) is None:  # one preview, one run
                raise ExtraError(409, "preview_expired", "Scan again before cleaning.")
        running = {p.lower() for p in self.processes()}
        results = []
        for cid in dict.fromkeys(categories):
            c = by_id[cid]
            reason = self._blocked(c, running)
            res = {"id": cid, "deleted": 0, "freed_bytes": 0, "skipped": 0, "blocked_reason": reason}
            results.append(res)
            if reason:
                continue
            if c.kind == "recycle_bin":
                size, count = self.recycle_bin.query()
                if count and self.recycle_bin.empty():
                    res.update(deleted=count, freed_bytes=size)
                continue
            for root, path, size, mtime in prev["files"].get(cid, []):
                try:
                    st = os.lstat(path)
                    # skip anything changed since the preview or redirected outside its folder
                    if is_link(st) or st.st_mtime != mtime or st.st_size != size or not is_under(path, root):
                        res["skipped"] += 1
                        continue
                    os.remove(path)
                    res["deleted"] += 1
                    res["freed_bytes"] += size
                except OSError:
                    res["skipped"] += 1  # in use or already gone
        summary = {"deleted": sum(r["deleted"] for r in results),
                   "freed_bytes": sum(r["freed_bytes"] for r in results),
                   "skipped": sum(r["skipped"] for r in results)}
        self.db.log_event("info", "cleanup", "Junk cleanup run", {**summary, "categories": categories})
        return {**summary, "results": results}
