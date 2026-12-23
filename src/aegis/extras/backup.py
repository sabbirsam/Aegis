"""Versioned copies of chosen folders.

Layout matches the ransomware safe-copy vault: ``<destination>/AegisBackup/<sha1(path)>/`` holds
``meta.json`` plus ``<milliseconds>_<name>`` versions, so it can be read without a database.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import time
from typing import Any, Callable, Iterable

from .common import ExtraError, int_setting, is_link, is_under, local_path

FOLDER = "AegisBackup"
DEFAULTS = {"sources": [], "destination": "", "max_versions": 10, "max_file_mb": 200, "max_total_mb": 5120}
VERSION = re.compile(r"^(\d{10,16})_.+")


class BackupManager:
    def __init__(self, db, settings, *, protected: Iterable[str] = (), clock: Callable[[], float] = time.time):
        self.db, self.settings, self.clock = db, settings, clock
        self.protected = [str(p) for p in protected]
        self._busy = threading.Lock()
        self._cancel = threading.Event()
        self.progress: dict = {"running": False, "copied": 0, "current": ""}
        self.last: dict | None = None

    # ------------------------------------------------------------------ settings
    def config(self) -> dict:
        return {**DEFAULTS, **(self.settings.get("backup", {}) or {})}

    def set_config(self, patch: dict) -> dict:
        cur = self.config()
        out: dict = {}
        if "sources" in patch:
            if not isinstance(patch["sources"], list) or len(patch["sources"]) > 50:
                raise ExtraError(422, "invalid_settings", "sources must be a list of folders.")
            out["sources"] = list(dict.fromkeys(local_path(p) for p in patch["sources"]))
        if "destination" in patch:
            out["destination"] = local_path(patch["destination"]) if patch["destination"] else ""
        for k, hi in (("max_versions", 100), ("max_file_mb", 102400), ("max_total_mb", 10_000_000)):
            if k in patch:
                out[k] = int_setting(patch[k], 1, hi, k)
        merged = {**cur, **out}
        dest = merged["destination"]
        for src in merged["sources"]:
            if dest and (is_under(dest, src) or is_under(src, dest)):
                raise ExtraError(422, "overlap", "The destination and the backed up folders must not contain each other.")
        self.settings.update({"backup": out})
        return self.config()

    def _root(self, create: bool = False) -> str:
        dest = self.config()["destination"]
        if not dest:
            raise ExtraError(409, "not_configured", "Choose a backup destination first.")
        if not os.path.isdir(dest):
            raise ExtraError(409, "destination_missing", "The destination is not available. Is the drive connected?")
        root = os.path.join(dest, FOLDER)
        if create:
            os.makedirs(root, exist_ok=True)
        return root

    # ------------------------------------------------------------------ reading the store
    @staticmethod
    def file_id(path: str) -> str:
        return hashlib.sha1(path.encode("utf-8", "surrogatepass")).hexdigest()[:16]

    @staticmethod
    def _versions(folder: str) -> list[dict]:
        out = []
        try:
            names = os.listdir(folder)
        except OSError:
            return out
        for name in names:
            m = VERSION.match(name)
            if not m or name.endswith(".part"):
                continue
            try:
                st = os.lstat(os.path.join(folder, name))
            except OSError:
                continue
            if not is_link(st):
                out.append({"version": name, "ts": int(m.group(1)) / 1000.0, "size_bytes": st.st_size,
                            "mtime": st.st_mtime})
        return sorted(out, key=lambda v: v["ts"])

    def _entries(self) -> Iterable[tuple[str, str, str, list[dict]]]:
        """(file_id, folder, original path, versions)."""
        root = self._root()
        if not os.path.isdir(root):
            return
        for fid in os.listdir(root):
            folder = os.path.join(root, fid)
            try:
                with open(os.path.join(folder, "meta.json"), encoding="utf-8") as fh:
                    orig = str(json.load(fh)["orig_path"])
            except (OSError, ValueError, KeyError, TypeError):
                continue
            versions = self._versions(folder)
            if versions:
                yield fid, folder, orig, versions

    def files(self, q: str = "", limit: int = 200, offset: int = 0) -> dict:
        q = q.lower()
        items = [{"id": fid, "path": orig, "versions": len(vs), "latest_ts": vs[-1]["ts"],
                  "size_bytes": vs[-1]["size_bytes"]}
                 for fid, _, orig, vs in self._entries() if q in orig.lower()]
        items.sort(key=lambda i: i["path"].lower())
        limit, offset = max(1, min(limit, 1000)), max(0, offset)
        return {"total": len(items), "items": items[offset:offset + limit]}

    def _entry(self, fid: str) -> tuple[str, str, list[dict]]:
        root = self._root()
        folder = os.path.join(root, str(fid))
        if re.fullmatch(r"[0-9a-f]{16}", str(fid)):
            try:
                with open(os.path.join(folder, "meta.json"), encoding="utf-8") as fh:
                    orig = str(json.load(fh)["orig_path"])
                versions = self._versions(folder)
                if versions:
                    return folder, orig, versions
            except (OSError, ValueError, KeyError, TypeError):
                pass
        raise ExtraError(404, "not_found", "That backed up file does not exist.")

    def versions(self, fid: str) -> dict:
        _, orig, versions = self._entry(fid)
        return {"id": fid, "path": orig,
                "versions": [{k: v[k] for k in ("version", "ts", "size_bytes")} for v in reversed(versions)]}

    # ------------------------------------------------------------------ backing up
    def _walk(self, source: str, skip: list[str]) -> Iterable[tuple[str, os.stat_result]]:
        stack = [source]
        while stack:
            try:
                with os.scandir(stack.pop()) as it:
                    entries = list(it)
            except OSError:
                continue
            for e in entries:
                try:
                    st = e.stat(follow_symlinks=False)
                    if is_link(st) or any(is_under(e.path, s) for s in skip):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                    else:
                        yield e.path, st
                except OSError:
                    continue

    def _store(self, root: str, path: str) -> str:
        folder = os.path.join(root, self.file_id(path))
        os.makedirs(folder, exist_ok=True)
        meta = os.path.join(folder, "meta.json")
        if not os.path.exists(meta):
            with open(meta, "w", encoding="utf-8") as fh:
                json.dump({"orig_path": path}, fh)
        stamp = int(self.clock() * 1000)
        existing = self._versions(folder)
        if existing:
            stamp = max(stamp, int(round(existing[-1]["ts"] * 1000)) + 1)
        dst = os.path.join(folder, f"{stamp}_{os.path.basename(path)}")
        try:
            shutil.copy2(path, dst + ".part")
            os.replace(dst + ".part", dst)
        finally:
            if os.path.exists(dst + ".part"):
                os.remove(dst + ".part")
        return dst

    def run(self) -> dict:
        """Back up now (blocking). Only one run at a time."""
        cfg = self.config()
        root = self._root(create=True)
        if not cfg["sources"]:
            raise ExtraError(409, "not_configured", "Choose at least one folder to back up.")
        if not self._busy.acquire(blocking=False):
            raise ExtraError(409, "already_running", "A backup is already running.")
        try:
            return self._run(cfg, root)
        finally:
            self.progress["running"] = False
            self._busy.release()

    def _run(self, cfg: dict, root: str) -> dict:
        self._cancel.clear()
        self.progress = {"running": True, "copied": 0, "current": ""}
        res = {"copied": 0, "unchanged": 0, "too_large": 0, "over_cap": 0, "errors": 0, "pruned": 0,
               "missing_sources": [], "cancelled": False, "copied_bytes": 0}
        cap, file_cap = cfg["max_total_mb"] * 1048576, cfg["max_file_mb"] * 1048576
        stored = {fid: vs for fid, _, _, vs in self._entries()}
        total = sum(v["size_bytes"] for vs in stored.values() for v in vs)
        skip = [cfg["destination"], *self.protected]
        for source in cfg["sources"]:
            if not os.path.isdir(source):
                res["missing_sources"].append(source)
                continue
            for path, st in self._walk(source, skip):
                if self._cancel.is_set():
                    res["cancelled"] = True
                    break
                fid = self.file_id(path)
                versions = stored.get(fid, [])
                if versions and versions[-1]["size_bytes"] == st.st_size and abs(versions[-1]["mtime"] - st.st_mtime) < 2:
                    res["unchanged"] += 1
                    continue
                if st.st_size > file_cap:
                    res["too_large"] += 1
                    continue
                if total + st.st_size > cap:
                    freed = self._prune(root, stored, total + st.st_size - cap)
                    total -= freed[0]
                    res["pruned"] += freed[1]
                    if total + st.st_size > cap:
                        res["over_cap"] += 1
                        continue
                    versions = stored.get(fid, [])
                self.progress["current"] = path
                try:
                    self._store(root, path)
                except OSError:
                    res["errors"] += 1
                    continue
                total += st.st_size
                res["copied"] += 1
                res["copied_bytes"] += st.st_size
                self.progress["copied"] = res["copied"]
                folder = os.path.join(root, fid)
                versions = self._versions(folder)
                for old in versions[:-cfg["max_versions"]]:
                    try:
                        os.remove(os.path.join(folder, old["version"]))
                        total -= old["size_bytes"]
                        versions.remove(old)
                        res["pruned"] += 1
                    except OSError:
                        pass
                stored[fid] = versions
        res.update(finished_at=self.clock(), total_bytes=total)
        self.last = res
        self.db.log_event("info", "backup", "Backup finished",
                          {k: res[k] for k in ("copied", "errors", "over_cap", "pruned", "cancelled")})
        return res

    def _prune(self, root: str, stored: dict, need: int) -> tuple[int, int]:
        """Remove the oldest superseded versions. The newest copy of a file is never removed."""
        old = sorted(((v["ts"], fid, v) for fid, vs in stored.items() for v in vs[:-1]), key=lambda x: x[0])
        freed = count = 0
        for _, fid, v in old:
            if freed >= need:
                break
            try:
                os.remove(os.path.join(root, fid, v["version"]))
            except OSError:
                continue
            stored[fid].remove(v)
            freed += v["size_bytes"]
            count += 1
        return freed, count

    def start_run(self) -> dict:
        cfg = self.config()
        self._root(create=True)
        if not cfg["sources"]:
            raise ExtraError(409, "not_configured", "Choose at least one folder to back up.")
        if self._busy.locked():
            raise ExtraError(409, "already_running", "A backup is already running.")
        self.progress = {"running": True, "copied": 0, "current": ""}

        def work():
            try:
                self.run()
            except Exception as exc:
                self.progress["running"] = False
                self.db.log_event("warning", "backup", "Backup failed", {"error": str(exc)})
        threading.Thread(target=work, name="aegis-backup", daemon=True).start()
        return {"started": True}

    def status(self) -> dict:
        cfg = self.config()
        return {"settings": cfg, "destination_available": bool(cfg["destination"]) and os.path.isdir(cfg["destination"]),
                "progress": dict(self.progress), "last": self.last}

    def stop(self) -> None:
        self._cancel.set()

    # ------------------------------------------------------------------ restore
    def restore(self, fid: str, version: str, *, target_dir: str | None = None, overwrite: bool = False,
                confirm: bool = False) -> dict:
        folder, orig, versions = self._entry(fid)
        if version not in [v["version"] for v in versions]:
            raise ExtraError(404, "not_found", "That version does not exist.")
        name = re.split(r"[\\/]", orig)[-1]
        if target_dir:
            base = local_path(target_dir)
            if not os.path.isdir(base):
                raise ExtraError(422, "bad_path", "Choose an existing folder to restore into.")
            target = os.path.join(base, name)
        else:
            target = local_path(orig)
            # the record sits on a removable drive: only write back inside folders the user chose
            if not any(is_under(target, s) for s in self.config()["sources"]):
                raise ExtraError(409, "choose_folder", "Choose a folder to restore this file into.")
        if any(is_under(target, p) for p in self.protected):
            raise ExtraError(403, "protected_path", "That folder is managed by Aegis Shield.")
        exists = os.path.lexists(target)
        if exists and overwrite:
            if confirm is not True:
                raise ExtraError(422, "confirm_required", "Confirm that the current file may be replaced.")
            if is_link(os.lstat(target)):
                raise ExtraError(409, "bad_target", "The target is a link and will not be overwritten.")
        elif exists:
            stem, ext = os.path.splitext(target)
            stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(self.clock()))
            target, n = f"{stem} (restored {stamp}){ext}", 2
            while os.path.lexists(target):
                target, n = f"{stem} (restored {stamp} {n}){ext}", n + 1
        source = os.path.join(folder, version)
        saved = None
        try:
            with open(source, "rb") as probe:
                probe.read(1)
            if exists and overwrite:  # keep what is being replaced
                saved = os.path.basename(self._store(os.path.dirname(folder), orig if not target_dir else target))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(source, target)
        except OSError as exc:
            raise ExtraError(500, "restore_failed", "The file could not be restored.") from exc
        self.db.log_event("info", "backup", "File restored from backup", {"path": target, "version": version})
        return {"ok": True, "restored_to": target, "replaced": bool(exists and overwrite), "previous_saved_as": saved}
