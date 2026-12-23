"""Password vault.

Master password -> scrypt -> AES-256-GCM. Every entry is encrypted on its own with a fresh nonce and
its id as associated data. The whole document is additionally wrapped with Windows DPAPI (current
user) and stored as one database row, so writes are atomic. The master password is never stored;
the derived key lives in memory only while the vault is unlocked.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import string
import threading
import time
import uuid
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .common import Dpapi, ExtraError, int_setting

SCRYPT = {"n": 2 ** 16, "r": 8, "p": 1}  # ~64 MiB, a fraction of a second per guess
MIN_MASTER = 10
FIELDS = {"site": 512, "username": 512, "password": 4096, "notes": 16384}
MAX_ENTRIES = 5000
FREE_TRIES = 3
MAX_DELAY = 300
VERIFIER = b"aegis-vault-v1"
AMBIGUOUS = set("Il1O0o|`'\"")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def generate_password(length: int = 20, upper: bool = True, lower: bool = True, digits: bool = True,
                      symbols: bool = True, avoid_ambiguous: bool = True) -> str:
    length = int_setting(length, 8, 128, "length")
    pools = [p for on, p in ((upper, string.ascii_uppercase), (lower, string.ascii_lowercase),
                             (digits, string.digits), (symbols, "!@#$%^&*()-_=+[]{};:,.?/")) if on]
    if avoid_ambiguous:
        pools = ["".join(c for c in p if c not in AMBIGUOUS) for p in pools]
    if not pools:
        raise ExtraError(422, "invalid_options", "Pick at least one kind of character.")
    chars = [secrets.choice(p) for p in pools]
    every = "".join(pools)
    chars += [secrets.choice(every) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


class Clipboard:
    """Win32 clipboard. Marks secrets so Windows keeps them out of clipboard history and cloud sync."""

    def _api(self):
        if os.name != "nt":
            raise OSError("clipboard is only available on Windows")
        import ctypes
        from ctypes import wintypes as w
        u, k = ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32")
        u.OpenClipboard.argtypes = [w.HWND]
        u.SetClipboardData.argtypes, u.SetClipboardData.restype = [w.UINT, w.HANDLE], w.HANDLE
        u.GetClipboardData.argtypes, u.GetClipboardData.restype = [w.UINT], w.HANDLE
        u.RegisterClipboardFormatW.argtypes = [w.LPCWSTR]
        k.GlobalAlloc.argtypes, k.GlobalAlloc.restype = [w.UINT, ctypes.c_size_t], w.HGLOBAL
        k.GlobalLock.argtypes, k.GlobalLock.restype = [w.HGLOBAL], ctypes.c_void_p
        k.GlobalUnlock.argtypes = [w.HGLOBAL]
        return ctypes, u, k

    def _open(self, u) -> None:
        for _ in range(10):
            if u.OpenClipboard(None):
                return
            time.sleep(0.02)
        raise OSError("clipboard is busy")

    def set(self, text: str) -> None:
        ctypes, u, k = self._api()

        def put(fmt: int, data: bytes) -> None:
            handle = k.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
            ptr = k.GlobalLock(handle)
            ctypes.memmove(ptr, data, len(data))
            k.GlobalUnlock(handle)
            if not u.SetClipboardData(fmt, handle):
                raise OSError("SetClipboardData failed")

        self._open(u)
        try:
            u.EmptyClipboard()
            put(13, (text + "\0").encode("utf-16-le"))  # CF_UNICODETEXT
            for name in ("ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory",
                         "CanUploadToCloudClipboard"):
                put(u.RegisterClipboardFormatW(name), b"\0\0\0\0")
        finally:
            u.CloseClipboard()

    def get(self) -> str | None:
        ctypes, u, k = self._api()
        self._open(u)
        try:
            handle = u.GetClipboardData(13)
            if not handle:
                return None
            ptr = k.GlobalLock(handle)
            try:
                return ctypes.wstring_at(ptr)
            finally:
                k.GlobalUnlock(handle)
        finally:
            u.CloseClipboard()

    def clear(self) -> None:
        _, u, _ = self._api()
        self._open(u)
        try:
            u.EmptyClipboard()
        finally:
            u.CloseClipboard()


class Vault:
    def __init__(self, db, settings, *, protector: Any = None, clipboard: Any = None,
                 clock: Callable[[], float] = time.time, kdf: dict | None = None):
        self.db, self.settings, self.clock = db, settings, clock
        self.protector = protector or Dpapi()
        self.clipboard = clipboard or Clipboard()
        self.kdf = dict(kdf or SCRYPT)
        self._lock = threading.RLock()
        self._key: bytes | None = None
        self._last_used = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._clip_timer: threading.Timer | None = None
        self._clip_value: str | None = None
        db.execute("CREATE TABLE IF NOT EXISTS vault_store(id INTEGER PRIMARY KEY, doc BLOB)")
        db.execute("CREATE TABLE IF NOT EXISTS vault_attempts(id INTEGER PRIMARY KEY, fails INTEGER, until REAL)")

    # ------------------------------------------------------------------ storage
    def exists(self) -> bool:
        return bool(self.db.query("SELECT 1 FROM vault_store WHERE id=1"))

    def _load(self) -> dict:
        rows = self.db.query("SELECT doc FROM vault_store WHERE id=1")
        if not rows:
            raise ExtraError(409, "no_vault", "Create the vault first.")
        try:
            return json.loads(self.protector.unprotect(bytes(rows[0]["doc"])))
        except (OSError, ValueError) as exc:
            raise ExtraError(500, "vault_unreadable", "The vault can only be opened by the Windows account "
                                                      "that created it.") from exc

    def _save(self, doc: dict) -> None:
        try:
            blob = self.protector.protect(json.dumps(doc).encode("utf-8"))
        except OSError as exc:
            raise ExtraError(500, "dpapi_failed", "Windows could not protect the vault. Nothing was saved.") from exc
        self.db.execute("INSERT OR REPLACE INTO vault_store(id, doc) VALUES(1, ?)", (blob,))

    # ------------------------------------------------------------------ crypto
    @staticmethod
    def _derive(password: str, salt: bytes, kdf: dict) -> bytes:
        return Scrypt(salt=salt, length=32, n=kdf["n"], r=kdf["r"], p=kdf["p"]).derive(password.encode("utf-8"))

    @staticmethod
    def _seal(key: bytes, data: bytes, aad: str) -> dict:
        nonce = os.urandom(12)
        return {"nonce": _b64(nonce), "ct": _b64(AESGCM(key).encrypt(nonce, data, aad.encode()))}

    @staticmethod
    def _open(key: bytes, box: dict, aad: str) -> bytes:
        return AESGCM(key).decrypt(base64.b64decode(box["nonce"]), base64.b64decode(box["ct"]), aad.encode())

    def _new_doc(self, password: str, entries: list[dict]) -> tuple[dict, bytes]:
        if not isinstance(password, str) or not MIN_MASTER <= len(password) <= 1024:
            raise ExtraError(422, "weak_password", f"The master password needs at least {MIN_MASTER} characters.")
        salt = os.urandom(16)
        key = self._derive(password, salt, self.kdf)
        doc = {"version": 1, "kdf": self.kdf, "salt": _b64(salt), "verifier": self._seal(key, VERIFIER, "verifier"),
               "entries": [{"id": e["id"], **self._seal(key, json.dumps(e).encode(), e["id"])} for e in entries]}
        return doc, key

    # ------------------------------------------------------------------ lockout
    def _attempts(self) -> tuple[int, float]:
        rows = self.db.query("SELECT fails, until FROM vault_attempts WHERE id=1")
        return (rows[0]["fails"], rows[0]["until"]) if rows else (0, 0.0)

    def _retry_after(self) -> int:
        left = self._attempts()[1] - self.clock()
        return int(left) + 1 if left > 0 else 0

    def _check_password(self, password: Any) -> tuple[dict, bytes]:
        wait = self._retry_after()
        if wait:
            raise ExtraError(429, "locked_out", f"Too many wrong attempts. Try again in {wait} s.", retry_after_s=wait)
        doc = self._load()
        if not isinstance(password, str) or len(password) > 1024:
            password = ""
        key = self._derive(password, base64.b64decode(doc["salt"]), doc["kdf"])
        try:
            self._open(key, doc["verifier"], "verifier")
        except InvalidTag:
            fails = self._attempts()[0] + 1
            delay = 0 if fails < FREE_TRIES else min(MAX_DELAY, 5 * 2 ** min(fails - FREE_TRIES, 10))
            self.db.execute("INSERT OR REPLACE INTO vault_attempts(id,fails,until) VALUES(1,?,?)",
                            (fails, self.clock() + delay if delay else 0.0))
            self.db.log_event("warning", "vault", "Wrong vault master password", {"attempts": fails})
            raise ExtraError(403, "wrong_password", "That master password is not correct.", retry_after_s=delay)
        self.db.execute("DELETE FROM vault_attempts")
        return doc, key

    # ------------------------------------------------------------------ session
    def auto_lock_minutes(self) -> int:
        return int(self.settings.get("vault.auto_lock_minutes", 5))

    def clipboard_clear_s(self) -> int:
        return int(self.settings.get("vault.clipboard_clear_s", 30))

    def _expire(self) -> None:
        with self._lock:
            if self._key and self.clock() - self._last_used >= self.auto_lock_minutes() * 60:
                self.lock()

    def _require_key(self) -> bytes:
        self._expire()
        if self._key is None:
            raise ExtraError(423, "vault_locked", "Unlock the vault first.")
        self._last_used = self.clock()
        return self._key

    def status(self) -> dict:
        with self._lock:
            self._expire()
            unlocked = self._key is not None
            left = None
            if unlocked:
                left = max(0, int(self.auto_lock_minutes() * 60 - (self.clock() - self._last_used)))
            return {"exists": self.exists(), "unlocked": unlocked, "locks_in_s": left,
                    "retry_after_s": self._retry_after(), "auto_lock_minutes": self.auto_lock_minutes(),
                    "clipboard_clear_s": self.clipboard_clear_s(), "min_password_length": MIN_MASTER,
                    "entries": len(self._load()["entries"]) if unlocked else None}

    def create(self, password: str) -> dict:
        with self._lock:
            if self.exists():
                raise ExtraError(409, "vault_exists", "A vault already exists.")
            doc, key = self._new_doc(password, [])
            self._save(doc)
            self._key, self._last_used = key, self.clock()
            self.db.log_event("info", "vault", "Password vault created", {})
            return self.status()

    def unlock(self, password: str) -> dict:
        with self._lock:
            _, self._key = self._check_password(password)
            self._last_used = self.clock()
            return self.status()

    def lock(self) -> dict:
        with self._lock:
            self._key = None
            return {"ok": True, "unlocked": False}

    def change_password(self, old: str, new: str) -> dict:
        with self._lock:
            doc, key = self._check_password(old)
            doc, new_key = self._new_doc(new, self._decrypt_all(doc, key))
            self._save(doc)
            self._key, self._last_used = new_key, self.clock()
            self.db.log_event("info", "vault", "Vault master password changed", {})
            return self.status()

    # ------------------------------------------------------------------ entries
    def _decrypt_all(self, doc: dict, key: bytes) -> list[dict]:
        try:
            return [json.loads(self._open(key, box, box["id"])) for box in doc["entries"]]
        except (InvalidTag, ValueError, KeyError) as exc:
            raise ExtraError(500, "vault_corrupt", "A vault entry is damaged.") from exc

    def all_entries(self) -> list[dict]:
        """Decrypted entries including passwords. For in-process use (breach check)."""
        with self._lock:
            key = self._require_key()
            return self._decrypt_all(self._load(), key)

    def list_entries(self, q: str = "") -> list[dict]:
        q = q.lower().strip()
        out = [{"id": e["id"], "site": e["site"], "username": e["username"], "has_password": bool(e["password"]),
                "has_notes": bool(e["notes"]), "updated": e["updated"]}
               for e in self.all_entries() if not q or q in e["site"].lower() or q in e["username"].lower()]
        return sorted(out, key=lambda e: (e["site"].lower(), e["username"].lower()))

    def get_entry(self, entry_id: str) -> dict:
        for e in self.all_entries():
            if e["id"] == entry_id:
                return e
        raise ExtraError(404, "not_found", "Unknown vault entry.")

    @staticmethod
    def _fields(data: dict) -> dict:
        out = {}
        for name, cap in FIELDS.items():
            if name in data:
                v = data[name]
                if not isinstance(v, str) or len(v) > cap:
                    raise ExtraError(422, "invalid_entry", f"{name} must be text of at most {cap} characters.")
                out[name] = v
        return out

    def add(self, data: dict) -> dict:
        with self._lock:
            key = self._require_key()
            doc = self._load()
            fields = self._fields(data)
            if not fields.get("site", "").strip():
                raise ExtraError(422, "invalid_entry", "Give the site or app name.")
            if len(doc["entries"]) >= MAX_ENTRIES:
                raise ExtraError(422, "vault_full", "The vault is full.")
            now = self.clock()
            entry = {"id": uuid.uuid4().hex, "site": "", "username": "", "password": "", "notes": "",
                     **fields, "created": now, "updated": now}
            doc["entries"].append({"id": entry["id"], **self._seal(key, json.dumps(entry).encode(), entry["id"])})
            self._save(doc)
            return entry

    def update(self, entry_id: str, data: dict) -> dict:
        with self._lock:
            entry = {**self.get_entry(entry_id), **self._fields(data), "updated": self.clock()}
            key, doc = self._require_key(), self._load()
            doc["entries"] = [{"id": entry_id, **self._seal(key, json.dumps(entry).encode(), entry_id)}
                              if b["id"] == entry_id else b for b in doc["entries"]]
            self._save(doc)
            return entry

    def delete(self, entry_id: str) -> dict:
        with self._lock:
            self.get_entry(entry_id)
            doc = self._load()
            doc["entries"] = [b for b in doc["entries"] if b["id"] != entry_id]
            self._save(doc)
            self.db.log_event("info", "vault", "Vault entry deleted", {"id": entry_id})
            return {"ok": True}

    # ------------------------------------------------------------------ clipboard
    def copy(self, entry_id: str, field: str = "password") -> dict:
        if field not in ("password", "username"):
            raise ExtraError(422, "invalid_field", "Only the username or password can be copied.")
        value = self.get_entry(entry_id)[field]
        try:
            self.clipboard.set(value)
        except OSError as exc:
            raise ExtraError(503, "clipboard_unavailable", "The clipboard is not available right now.") from exc
        with self._lock:
            if self._clip_timer:
                self._clip_timer.cancel()
            self._clip_value = value
            self._clip_timer = threading.Timer(self.clipboard_clear_s(), self.clear_clipboard)
            self._clip_timer.daemon = True
            self._clip_timer.start()
        return {"ok": True, "clears_in_s": self.clipboard_clear_s()}

    def clear_clipboard(self) -> None:
        """Clear only if the clipboard still holds what we put there."""
        with self._lock:
            value, self._clip_value = self._clip_value, None
            if value is None:
                return
            try:
                if self.clipboard.get() == value:
                    self.clipboard.clear()
            except OSError:
                pass

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop():
            while not self._stop.wait(15):
                self._expire()
        self._thread = threading.Thread(target=loop, name="aegis-vault-autolock", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._clip_timer:
            self._clip_timer.cancel()
        self.clear_clipboard()
        self.lock()
