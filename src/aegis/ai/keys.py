"""The key pool: SQLite storage (DPAPI-encrypted secrets), usage counters, selection order."""
from __future__ import annotations

import threading
import time
from urllib.parse import urlsplit

from . import dpapi

PROVIDERS = ("anthropic", "gemini", "openai", "openrouter", "xai", "local")
# OpenAI-compatible services with a fixed address. "local" (Ollama, LM Studio...) takes the address the user types.
PRESET_URLS = {"openai": "https://api.openai.com/v1", "openrouter": "https://openrouter.ai/api/v1",
               "xai": "https://api.x.ai/v1"}
LOCAL_DEFAULT_URL = "http://127.0.0.1:11434/v1"
NO_KEY = "no-key-local"  # local servers usually need no key

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS ai_keys(id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT, label TEXT, secret BLOB,"
    " masked TEXT, model TEXT DEFAULT '', base_url TEXT DEFAULT '', priority INTEGER DEFAULT 100,"
    " enabled INTEGER DEFAULT 1, invalid INTEGER DEFAULT 0, cooldown_until REAL DEFAULT 0, uses INTEGER DEFAULT 0,"
    " failures INTEGER DEFAULT 0, last_error TEXT DEFAULT '', last_used REAL DEFAULT 0, created REAL)",
    "CREATE TABLE IF NOT EXISTS ai_usage(key_id INTEGER, day TEXT, requests INTEGER DEFAULT 0,"
    " ok INTEGER DEFAULT 0, failures INTEGER DEFAULT 0, PRIMARY KEY(key_id, day))",
)


def mask(key: str) -> str:
    key = str(key or "")
    return f"{key[:3]}…{key[-4:]}" if len(key) > 11 else "…"


def clean_key(key) -> str:
    key = str(key or "").strip()
    if not 4 <= len(key) <= 512 or any(c.isspace() or ord(c) > 126 for c in key):
        raise ValueError("That does not look like an API key.")
    return key


def check_base_url(url: str) -> str:
    """https anywhere, plain http only on this PC (local model servers), so keys are not sent in clear."""
    url = str(url or "").strip().rstrip("/")
    if not url:
        return ""
    u = urlsplit(url)
    local = u.hostname in ("127.0.0.1", "localhost", "::1")
    if not u.hostname or u.username or u.password or u.query or u.fragment \
            or not (u.scheme == "https" or (u.scheme == "http" and local)):
        raise ValueError("The base URL must start with https:// (http:// is allowed for this PC only).")
    return url


def today() -> str:
    return time.strftime("%Y-%m-%d")


class KeyStore:
    def __init__(self, db, protect=dpapi.protect, unprotect=dpapi.unprotect, clock=time.time):
        self.db, self._protect, self._unprotect, self.clock = db, protect, unprotect, clock
        self._lock = threading.Lock()
        self._last_rr = 0
        for sql in SCHEMA:
            db.execute(sql)

    # ---- CRUD
    def add(self, provider: str, key: str, label: str = "", model: str = "", base_url: str = "",
            priority: int = 100, enabled: bool = True) -> dict:
        if provider not in PROVIDERS:
            raise ValueError("provider must be one of: " + ", ".join(PROVIDERS) + ".")
        key = clean_key(key)
        cur = self.db.execute(
            "INSERT INTO ai_keys(provider,label,secret,masked,model,base_url,priority,enabled,created)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (provider, str(label or provider)[:80], self._protect(key.encode()), mask(key), str(model or "")[:120],
             check_base_url(base_url), int(priority), int(bool(enabled)), self.clock()))
        return self.view(self.row(cur.lastrowid))

    def update(self, key_id: int, patch: dict) -> dict | None:
        row = self.row(key_id)
        if row is None:
            return None
        sets: dict = {}
        if "label" in patch:
            sets["label"] = str(patch["label"])[:80]
        if "model" in patch:
            sets["model"] = str(patch["model"] or "")[:120]
            if sets["model"] != row["model"]:  # a new model deserves a fresh try
                sets.update(cooldown_until=0, last_error="")
        if "base_url" in patch:
            sets["base_url"] = check_base_url(patch["base_url"])
        if "priority" in patch:
            sets["priority"] = int(patch["priority"])
        if "enabled" in patch:
            sets["enabled"] = int(bool(patch["enabled"]))
        new_key = str(patch.get("key") or "")
        if new_key and "…" not in new_key:  # a masked value echoed back by the UI is not a new key
            key = clean_key(new_key)
            sets.update(secret=self._protect(key.encode()), masked=mask(key), invalid=0, cooldown_until=0,
                        last_error="")
        elif sets.get("base_url", row["base_url"]) != row["base_url"]:
            # a stored key must never be redirected to another server without being typed again
            raise ValueError("Enter the API key again when changing the server address.")
        if sets:
            cols = ",".join(f"{c}=?" for c in sets)  # column names are fixed above
            self.db.execute(f"UPDATE ai_keys SET {cols} WHERE id=?", (*sets.values(), int(key_id)))
        return self.view(self.row(key_id))

    def delete(self, key_id: int) -> bool:
        self.db.execute("DELETE FROM ai_usage WHERE key_id=?", (int(key_id),))
        return self.db.execute("DELETE FROM ai_keys WHERE id=?", (int(key_id),)).rowcount > 0

    def row(self, key_id: int) -> dict | None:
        rows = self.db.query("SELECT * FROM ai_keys WHERE id=?", (int(key_id),))
        return rows[0] if rows else None

    def rows(self) -> list[dict]:
        return self.db.query("SELECT * FROM ai_keys ORDER BY priority, id")

    def secret(self, row: dict) -> str:
        return self._unprotect(bytes(row["secret"])).decode()

    def view(self, r: dict) -> dict:
        now = self.clock()
        status = "disabled" if not r["enabled"] else "invalid" if r["invalid"] else \
            "cooling" if r["cooldown_until"] > now else "ready"
        use = self.db.query("SELECT requests,ok,failures FROM ai_usage WHERE key_id=? AND day=?", (r["id"], today()))
        return {"id": r["id"], "provider": r["provider"], "label": r["label"], "key": r["masked"],
                "model": r["model"], "base_url": r["base_url"], "priority": r["priority"],
                "enabled": bool(r["enabled"]), "status": status,
                "cooldown_until": r["cooldown_until"] if status == "cooling" else None,
                "uses": r["uses"], "failures": r["failures"], "last_error": r["last_error"],
                "last_used": r["last_used"] or None,
                "today": use[0] if use else {"requests": 0, "ok": 0, "failures": 0}}

    # ---- selection and accounting
    def candidates(self, strategy: str) -> list[dict]:
        now = self.clock()
        rows = [r for r in self.rows() if r["enabled"] and not r["invalid"] and r["cooldown_until"] <= now]
        if strategy == "round_robin" and rows:
            rows.sort(key=lambda r: r["id"])
            with self._lock:
                start = next((i for i, r in enumerate(rows) if r["id"] > self._last_rr), 0)
                rows = rows[start:] + rows[:start]
                self._last_rr = rows[0]["id"]
        # keys whose last call worked go first, so one slow or broken key does not delay every request
        rows.sort(key=lambda r: bool(r["last_error"]))
        return rows

    def record(self, key_id: int, ok: bool, error: str = "") -> None:
        self.db.execute("INSERT OR IGNORE INTO ai_usage(key_id,day) VALUES(?,?)", (key_id, today()))
        self.db.execute("UPDATE ai_usage SET requests=requests+1, ok=ok+?, failures=failures+? WHERE key_id=? AND day=?",
                        (int(ok), int(not ok), key_id, today()))
        self.db.execute("UPDATE ai_keys SET uses=uses+1, failures=failures+?, last_error=?, last_used=? WHERE id=?",
                        (int(not ok), "" if ok else error[:300], self.clock(), key_id))

    def cool_down(self, key_id: int, seconds: float) -> float:
        until = self.clock() + seconds
        self.db.execute("UPDATE ai_keys SET cooldown_until=? WHERE id=?", (until, key_id))
        return until

    def set_invalid(self, key_id: int) -> None:
        self.db.execute("UPDATE ai_keys SET invalid=1 WHERE id=?", (key_id,))

    def clear_limits(self, key_id: int) -> None:
        self.db.execute("UPDATE ai_keys SET invalid=0, cooldown_until=0, last_error='' WHERE id=?", (key_id,))
