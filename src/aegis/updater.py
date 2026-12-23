"""Signed, offline-first updater (Ed25519). Updates rules/ and models/ data only; never replaces the exe."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import random
import shutil
import tempfile
import threading
import time
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from .config import bundled_data_dir, data_dir

ALLOWED_DIRS = ("rules", "models")
ALLOWED_SUFFIXES = {".json", ".txt"}
MAX_MANIFEST = 1 * 1024 * 1024
MAX_FILE = 100 * 1024 * 1024
MAX_TOTAL = 200 * 1024 * 1024
MAX_FILES = 500
KEEP_BACKUPS = 3
USER_AGENT = "AegisShield-Updater/1"


class UpdateError(Exception):
    pass


def canonical(manifest: dict) -> bytes:
    body = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def load_public_keys(pem_data: bytes | str | None = None) -> list:
    if pem_data is None:
        p = bundled_data_dir() / "keys" / "update_pubkey.pem"
        try:
            pem_data = p.read_bytes()
        except OSError:
            return []
    if isinstance(pem_data, str):
        pem_data = pem_data.encode()
    keys = []
    marker = b"-----END PUBLIC KEY-----"
    for chunk in pem_data.split(marker):
        if b"BEGIN PUBLIC KEY" in chunk:
            try:
                keys.append(load_pem_public_key(chunk + marker + b"\n"))
            except ValueError:
                continue
    return keys


def verify_manifest(manifest: dict, keys: list) -> None:
    sig = manifest.get("signature")
    if not sig or not keys:
        raise UpdateError("Update is not signed or no trusted key is installed.")
    try:
        raw = base64.b64decode(sig, validate=True)
    except Exception:
        raise UpdateError("Signature is malformed.")
    data = canonical(manifest)
    for k in keys:
        try:
            k.verify(raw, data)
            return
        except InvalidSignature:
            continue
        except Exception:
            continue
    raise UpdateError("Signature check failed: this update was not signed by a trusted key.")


def safe_member(name: str) -> str:
    """Validate a payload path; return normalised posix path or raise."""
    if not name or "\\" in name or "\x00" in name or ":" in name:
        raise UpdateError(f"Unsafe path in update: {name!r}")
    p = PurePosixPath(name)
    if p.is_absolute() or any(part in ("..", "", ".") for part in p.parts) or len(p.parts) < 2:
        raise UpdateError(f"Unsafe path in update: {name!r}")
    if p.parts[0] not in ALLOWED_DIRS:
        raise UpdateError(f"Path outside allowed folders: {name!r}")
    if p.suffix.lower() not in ALLOWED_SUFFIXES:
        raise UpdateError(f"File type not allowed in update: {name!r}")
    return str(p)


def _ver_tuple(v: str) -> tuple:
    out = []
    for p in str(v).split("."):
        out.append(int(p) if p.isdigit() else 0)
    return tuple(out)


class Updater:
    def __init__(self, core=None, pubkey_pem: bytes | str | None = None):
        self.core = core
        self._pem = pubkey_pem
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---------------------------------------------------------- paths / state
    @property
    def root(self) -> Path:
        return data_dir() / "updates"

    @property
    def _state_path(self) -> Path:
        return self.root / "state.json"

    def _load_state(self) -> dict:
        try:
            return json.loads(self._state_path.read_text("utf-8"))
        except (OSError, ValueError):
            return {}

    def _save_state(self, st: dict) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self._state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=2), "utf-8")
        os.replace(tmp, self._state_path)

    def _setting(self, key, default=None):
        s = getattr(self.core, "settings", None)
        try:
            return s.get(key, default) if s else default
        except Exception:
            return default

    def _log(self, level: str, msg: str, data: dict | None = None) -> None:
        db = getattr(self.core, "db", None)
        try:
            if db:
                db.log_event(level, "updater", msg, data)
        except Exception:
            pass

    def _record(self, result: dict) -> dict:
        st = self._load_state()
        st["last_result"] = result
        if result.get("action") in ("check", "apply", "import", "rollback"):
            st["last_check"] = time.time()
        self._save_state(st)
        self._log("info" if result.get("ok") else "warning", result.get("message", ""), result)
        return result

    def status(self) -> dict:
        st = self._load_state()
        return {
            "installed_version": int(st.get("installed_version", 0)),
            "installed_released": st.get("installed_released", ""),
            "last_check": st.get("last_check"),
            "last_result": st.get("last_result"),
            "available": st.get("available"),
            "app_update": st.get("app_update"),
            "can_rollback": bool(st.get("backups")),
            "backups": [b["version"] for b in st.get("backups", [])],
            "manifest_url": self._setting("update.manifest_url", ""),
            "auto": bool(self._setting("update.auto", True)),
        }

    # ---------------------------------------------------------- verification
    def _keys(self) -> list:
        return load_public_keys(self._pem)

    def _validate_manifest(self, manifest: dict, installed: int) -> list[dict]:
        verify_manifest(manifest, self._keys())
        if manifest.get("format") != 1:
            raise UpdateError("Unsupported update format.")
        ver = manifest.get("version")
        if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
            raise UpdateError("Update has an invalid version number.")
        if ver <= installed:
            raise UpdateError(f"Update version {ver} is not newer than installed version {installed} (rollback protection).")
        files = manifest.get("files")
        if not isinstance(files, list) or not files or len(files) > MAX_FILES:
            raise UpdateError("Update file list is empty or too large.")
        seen, total, out = set(), 0, []
        for f in files:
            if not isinstance(f, dict):
                raise UpdateError("Bad file entry.")
            path = safe_member(str(f.get("path", "")))
            if path in seen:
                raise UpdateError(f"Duplicate file entry: {path}")
            seen.add(path)
            size, sha = f.get("size"), str(f.get("sha256", "")).lower()
            if not isinstance(size, int) or size < 0 or size > MAX_FILE:
                raise UpdateError(f"File too large or bad size: {path}")
            if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
                raise UpdateError(f"Bad hash for {path}")
            total += size
            out.append({"path": path, "size": size, "sha256": sha})
        if total > MAX_TOTAL:
            raise UpdateError("Update is larger than the allowed limit.")
        return out

    # ---------------------------------------------------------- sources
    def _read_zip(self, zpath: Path) -> tuple[dict, dict[str, bytes]]:
        try:
            zf = zipfile.ZipFile(zpath)
        except zipfile.BadZipFile:
            raise UpdateError("Update file is not a valid zip archive.")
        with zf:
            infos = {i.filename: i for i in zf.infolist() if not i.is_dir()}
            for n, i in infos.items():
                if n != "manifest.json":
                    safe_member(n)  # zip-slip / allowed dir check on every member
                if i.file_size > MAX_FILE:
                    raise UpdateError(f"Member too large: {n}")
            if sum(i.file_size for i in infos.values()) > MAX_TOTAL:
                raise UpdateError("Update is larger than the allowed limit.")
            if "manifest.json" not in infos:
                raise UpdateError("manifest.json is missing from the update.")
            if infos["manifest.json"].file_size > MAX_MANIFEST:
                raise UpdateError("manifest.json is too large.")
            manifest = self._parse_manifest(zf.read("manifest.json"))
            blobs = {}
            for n, i in infos.items():
                if n != "manifest.json":
                    data = zf.read(n)
                    if len(data) != i.file_size:
                        raise UpdateError("Size mismatch in archive.")
                    blobs[n] = data
        return manifest, blobs

    def _read_folder(self, folder: Path) -> tuple[dict, dict[str, bytes]]:
        mp = folder / "manifest.json"
        if not mp.is_file():
            raise UpdateError("manifest.json is missing from the folder.")
        manifest = self._parse_manifest(mp.read_bytes())
        blobs = {}
        root = folder.resolve()
        for f in manifest.get("files", []):
            rel = safe_member(str(f.get("path", "")))
            fp = folder / rel
            if fp.is_symlink() or not fp.is_file() or root not in fp.resolve().parents:
                raise UpdateError(f"Missing or unsafe file in folder: {rel}")
            if fp.stat().st_size > MAX_FILE:
                raise UpdateError(f"File too large: {rel}")
            blobs[rel] = fp.read_bytes()
        return manifest, blobs

    @staticmethod
    def _parse_manifest(raw: bytes) -> dict:
        if len(raw) > MAX_MANIFEST:
            raise UpdateError("manifest.json is too large.")
        try:
            m = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise UpdateError("manifest.json is not valid JSON.")
        if not isinstance(m, dict):
            raise UpdateError("manifest.json has the wrong structure.")
        return m

    def _http_get(self, url: str, limit: int) -> bytes:
        if urlsplit(url).scheme.lower() != "https":
            raise UpdateError("Update downloads must use HTTPS.")
        req = Request(url, headers={"User-Agent": USER_AGENT})
        with urlopen(req, timeout=20) as r:
            buf = io.BytesIO()
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                buf.write(chunk)
                if buf.tell() > limit:
                    raise UpdateError("Download exceeds the size limit.")
            return buf.getvalue()

    # ---------------------------------------------------------- public ops
    def check(self) -> dict:
        """Fetch + verify the remote manifest. Silent skip if no URL; never raises."""
        url = (self._setting("update.manifest_url", "") or "").strip()
        if not url:
            return {"ok": True, "action": "check", "skipped": True, "message": "No update server configured."}
        try:
            man = self._parse_manifest(self._http_get(url, MAX_MANIFEST))
            installed = int(self._load_state().get("installed_version", 0))
            verify_manifest(man, self._keys())
            st = self._load_state()
            self._note_app_update(man, st)
            ver = man.get("version")
            avail = isinstance(ver, int) and ver > installed
            st["available"] = {"version": ver, "released": man.get("released", ""), "notes": man.get("notes", "")} if avail else None
            self._save_state(st)
            res = {"ok": True, "action": "check", "update_available": avail, "version": ver,
                   "app_update": st.get("app_update"),
                   "message": f"Update {ver} is available." if avail else "Protection data is up to date."}
            res["_manifest"] = man
            out = self._record({k: v for k, v in res.items() if k != "_manifest"})
            out["_manifest"] = man
            return out
        except Exception as e:
            return self._record({"ok": False, "action": "check", "message": f"Update check failed (offline-safe): {e}"})

    def check_and_apply(self) -> dict:
        res = self.check()
        if res.get("skipped") or not res.get("ok") or not res.get("update_available"):
            res.pop("_manifest", None)
            return res
        man = res.pop("_manifest")
        try:
            bundle_url = urljoin(self._setting("update.manifest_url", ""), str(man.get("bundle_url", "")))
            if not man.get("bundle_url"):
                raise UpdateError("Manifest does not name a bundle_url.")
            data = self._http_get(bundle_url, MAX_TOTAL)
            with tempfile.TemporaryDirectory(prefix="aegis-upd-") as td:
                zp = Path(td) / "bundle.zip"
                zp.write_bytes(data)
                return self.apply_source(zp, action="apply")
        except Exception as e:
            return self._record({"ok": False, "action": "apply", "message": f"Update failed: {e}"})

    def import_offline(self, path: str | Path) -> dict:
        """Offline import from a bundle zip or an unpacked folder."""
        return self.apply_source(Path(path), action="import")

    def apply_source(self, path: Path, action: str = "import") -> dict:
        with self._lock:
            try:
                path = Path(path)
                manifest, blobs = self._read_folder(path) if path.is_dir() else self._read_zip(path)
                st = self._load_state()
                installed = int(st.get("installed_version", 0))
                entries = self._validate_manifest(manifest, installed)
                listed = {e["path"] for e in entries}
                if set(blobs) != listed:
                    raise UpdateError("Archive contents do not match the signed file list.")
                for e in entries:
                    data = blobs[e["path"]]
                    if len(data) != e["size"] or hashlib.sha256(data).hexdigest() != e["sha256"]:
                        raise UpdateError(f"Integrity check failed for {e['path']} (file was modified).")
                self._apply(manifest, entries, blobs, installed)
                st = self._load_state()
                self._note_app_update(manifest, st)
                self._save_state(st)
                return self._record({"ok": True, "action": action, "version": manifest["version"],
                                     "files": len(entries),
                                     "message": f"Installed protection data version {manifest['version']} ({len(entries)} files)."})
            except Exception as e:
                msg = str(e) if isinstance(e, UpdateError) else f"{e.__class__.__name__}: {e}"
                return self._record({"ok": False, "action": action, "message": f"Update rejected: {msg}"})

    def _note_app_update(self, manifest: dict, st: dict) -> None:
        av = manifest.get("app_version")
        if not av:
            return
        try:
            from . import __version__ as cur
        except Exception:
            cur = "0"
        if _ver_tuple(av) > _ver_tuple(cur):
            st["app_update"] = {"version": str(av), "url": str(manifest.get("app_url", "")),
                                "notice": "A new version of Aegis Shield is available. Download it manually; it is never installed automatically."}
        else:
            st["app_update"] = None

    # ---------------------------------------------------------- apply / rollback
    @staticmethod
    def _rmtree(p: Path) -> None:
        shutil.rmtree(p, ignore_errors=True)

    def _apply(self, manifest: dict, entries: list[dict], blobs: dict[str, bytes], prev_version: int) -> None:
        dd = data_dir()
        root = self.root
        work = root / f"work-{os.getpid()}-{int(time.time()*1000)}"
        merged, trash = work / "merged", work / "trash"
        merged.mkdir(parents=True); trash.mkdir()
        backup = root / "backup" / f"v{prev_version}-{int(time.time())}"
        swapped: list[str] = []
        try:
            # 1. backup of current state
            backup.mkdir(parents=True)
            had = []
            for sub in ALLOWED_DIRS:
                cur = dd / sub
                if cur.is_dir():
                    shutil.copytree(cur, backup / sub)
                    had.append(sub)
            (backup / "meta.json").write_text(json.dumps({"version": prev_version, "subs": had}), "utf-8")
            # 2. merged copy (current + overlay)
            for sub in ALLOWED_DIRS:
                cur = dd / sub
                if cur.is_dir():
                    shutil.copytree(cur, merged / sub)
                else:
                    (merged / sub).mkdir()
            for e in entries:
                dest = merged / e["path"]
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(blobs[e["path"]])
            # 3. swap
            for sub in ALLOWED_DIRS:
                cur = dd / sub
                if cur.exists():
                    os.rename(cur, trash / sub)
                swapped.append(sub)
                os.rename(merged / sub, cur)
            # 4. post-verify
            for e in entries:
                if hashlib.sha256((dd / e["path"]).read_bytes()).hexdigest() != e["sha256"]:
                    raise UpdateError(f"Post-install verification failed for {e['path']}")
            st = self._load_state()
            st["installed_version"] = manifest["version"]
            st["installed_released"] = manifest.get("released", "")
            st["available"] = None
            backups = st.get("backups", [])
            backups.append({"version": prev_version, "dir": backup.name})
            for old in backups[:-KEEP_BACKUPS]:
                self._rmtree(root / "backup" / old["dir"])
            st["backups"] = backups[-KEEP_BACKUPS:]
            self._save_state(st)
        except Exception:
            # roll back swaps
            for sub in reversed(swapped):
                cur = dd / sub
                try:
                    if cur.exists():
                        self._rmtree(cur)
                    if (trash / sub).exists():
                        os.rename(trash / sub, cur)
                except OSError:
                    pass
            self._rmtree(backup)
            raise
        finally:
            self._rmtree(work)

    def rollback(self) -> dict:
        with self._lock:
            try:
                st = self._load_state()
                backups = st.get("backups") or []
                if not backups:
                    raise UpdateError("There is no earlier version to roll back to.")
                entry = backups[-1]
                bdir = self.root / "backup" / entry["dir"]
                meta = json.loads((bdir / "meta.json").read_text("utf-8"))
                dd = data_dir()
                trash = self.root / f"rb-trash-{int(time.time()*1000)}"
                trash.mkdir(parents=True)
                for sub in ALLOWED_DIRS:
                    cur = dd / sub
                    if cur.exists():
                        os.rename(cur, trash / sub)
                    if sub in meta["subs"]:
                        shutil.copytree(bdir / sub, cur)
                self._rmtree(trash)
                self._rmtree(bdir)
                st["installed_version"] = entry["version"]
                st["backups"] = backups[:-1]
                st["available"] = None
                self._save_state(st)
                return self._record({"ok": True, "action": "rollback", "version": entry["version"],
                                     "message": f"Rolled back to protection data version {entry['version']}."})
            except Exception as e:
                return self._record({"ok": False, "action": "rollback", "message": f"Rollback failed: {e}"})

    # ---------------------------------------------------------- background
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="aegis-updater", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        if self._stop.wait(random.uniform(30, 120)):  # initial delay so startup is never slowed
            return
        while not self._stop.is_set():
            try:
                if self._setting("update.auto", True) and (self._setting("update.manifest_url", "") or "").strip():
                    self.check_and_apply()
            except Exception:
                pass
            hours = max(1.0, float(self._setting("update.interval_hours", 6) or 6))
            wait = hours * 3600 * random.uniform(0.9, 1.1)
            if self._stop.wait(wait):
                return
