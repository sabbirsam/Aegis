"""Breach alerts using Have I Been Pwned.

Passwords: the range API with k-anonymity. Only the first 5 characters of the SHA-1 hash are sent;
matching happens on this PC. Email: the account API, only when the user adds their own HIBP key.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any, Callable
from urllib.parse import quote

from .common import Dpapi, ExtraError

RANGE_URL = "https://api.pwnedpasswords.com/range/"
ACCOUNT_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/"


def _http_get(url: str, headers: dict) -> tuple[int, str, dict]:
    import httpx
    r = httpx.get(url, headers=headers, timeout=15.0)
    return r.status_code, r.text, {k.lower(): v for k, v in r.headers.items()}


class BreachChecker:
    def __init__(self, db, bus, vault_getter: Callable[[], Any], *, http_get: Callable = _http_get,
                 protector: Any = None, clock: Callable[[], float] = time.time):
        self.db, self.bus, self.vault_getter, self.clock = db, bus, vault_getter, clock
        self.http_get = http_get
        self.protector = protector or Dpapi()
        self.last_vault_check: dict | None = None
        db.execute("CREATE TABLE IF NOT EXISTS extras_secrets(name TEXT PRIMARY KEY, blob BLOB)")

    def _get(self, url: str, headers: dict) -> tuple[int, str, dict]:
        try:
            return self.http_get(url, {"User-Agent": "AegisShield", **headers})
        except Exception as exc:
            raise ExtraError(502, "breach_service_unreachable",
                             "The breach service could not be reached. Try again later.") from exc

    # ------------------------------------------------------------------ passwords
    def _range(self, prefix: str) -> dict[str, int]:
        status, text, _ = self._get(RANGE_URL + prefix, {"Add-Padding": "true"})
        if status != 200:
            raise ExtraError(502, "breach_service_error", f"The breach service answered {status}.")
        out = {}
        for line in text.splitlines():
            suffix, _, count = line.strip().partition(":")
            if count.isdigit() and int(count) > 0:  # padding rows have count 0
                out[suffix.upper()] = int(count)
        return out

    def pwned_count(self, password: str, cache: dict | None = None) -> int:
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]
        cache = {} if cache is None else cache
        if prefix not in cache:
            cache[prefix] = self._range(prefix)
        return cache[prefix].get(suffix, 0)

    def check_password(self, password: Any) -> dict:
        if not isinstance(password, str) or not password or len(password) > 4096:
            raise ExtraError(422, "invalid_password", "Type a password to check.")
        count = self.pwned_count(password)
        return {"breached": count > 0, "count": count,
                "advice": "This password appears in known data leaks. Do not use it." if count
                          else "Not found in known leaks. That does not prove it is strong."}

    def check_vault(self) -> dict:
        entries = self.vault_getter().all_entries()
        cache: dict = {}
        found, checked = [], 0
        for e in entries:
            if not e["password"]:
                continue
            checked += 1
            count = self.pwned_count(e["password"], cache)
            if count:
                found.append({"id": e["id"], "site": e["site"], "username": e["username"], "count": count})
        self.last_vault_check = {"checked": checked, "breached": len(found), "ts": self.clock()}
        self.db.log_event("warning" if found else "info", "breach", "Vault passwords checked",
                          {"checked": checked, "breached": len(found)})
        if found:
            self.bus.publish("vault.breach_found", {
                "count": len(found), "entries": [{"id": f["id"], "site": f["site"]} for f in found],
                "message": f"{len(found)} saved password(s) appear in known data leaks. Change them."})
        return {**self.last_vault_check, "results": found}

    # ------------------------------------------------------------------ email (user's own key)
    def api_key(self) -> str | None:
        rows = self.db.query("SELECT blob FROM extras_secrets WHERE name='hibp'")
        if not rows:
            return None
        try:
            return self.protector.unprotect(bytes(rows[0]["blob"])).decode("utf-8")
        except (OSError, ValueError):
            return None

    def set_api_key(self, key: Any) -> dict:
        if key in ("", None):
            self.db.execute("DELETE FROM extras_secrets WHERE name='hibp'")
            return self.status()
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9-]{16,80}", key.strip()):
            raise ExtraError(422, "invalid_key", "That does not look like a Have I Been Pwned API key.")
        try:
            blob = self.protector.protect(key.strip().encode())
        except OSError as exc:
            raise ExtraError(500, "dpapi_failed", "Windows could not protect the key. Nothing was saved.") from exc
        self.db.execute("INSERT OR REPLACE INTO extras_secrets(name, blob) VALUES('hibp', ?)", (blob,))
        self.db.log_event("info", "breach", "Breach service key saved", {})
        return self.status()

    def status(self) -> dict:
        key = self.api_key()
        return {"has_key": bool(key), "key_masked": f"…{key[-4:]}" if key else None,
                "last_vault_check": self.last_vault_check}

    def check_email(self, email: Any) -> dict:
        if not isinstance(email, str) or len(email) > 254 or not re.fullmatch(r"[^@\s/]+@[^@\s/]+\.[^@\s/]+", email.strip()):
            raise ExtraError(422, "invalid_email", "Type a valid email address.")
        key = self.api_key()
        if not key:
            raise ExtraError(409, "no_api_key", "Email checks need your own Have I Been Pwned API key.")
        url = ACCOUNT_URL + quote(email.strip(), safe="") + "?truncateResponse=false"
        status, text, headers = self._get(url, {"hibp-api-key": key})
        if status == 404:
            return {"breached": False, "count": 0, "breaches": []}
        if status == 401:
            raise ExtraError(403, "invalid_key", "Have I Been Pwned rejected the API key.")
        if status == 429:
            wait = int(headers.get("retry-after", "6") or 6)
            raise ExtraError(429, "rate_limited", f"Too many checks. Try again in {wait} s.", retry_after_s=wait)
        if status != 200:
            raise ExtraError(502, "breach_service_error", f"The breach service answered {status}.")
        try:
            items = json.loads(text)
            out = [{"name": b.get("Title") or b.get("Name"), "domain": b.get("Domain", ""),
                    "date": b.get("BreachDate"), "data": b.get("DataClasses", [])} for b in items]
        except (ValueError, AttributeError, TypeError) as exc:
            raise ExtraError(502, "breach_service_error", "The breach service sent an unexpected answer.") from exc
        return {"breached": bool(out), "count": len(out), "breaches": out}
