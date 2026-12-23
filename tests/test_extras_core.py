"""Extras: vault, breach, cleanup. Fakes only: no network, no DPAPI, no real clipboard."""
from __future__ import annotations

import hashlib
import os

import pytest

from aegis.config import Settings
from aegis.db import DB
from aegis.extras.breach import BreachChecker
from aegis.extras.cleanup import Category, Cleaner
from aegis.extras.common import ExtraError
from aegis.extras.vault import Vault, generate_password
from aegis.notify import EventBus

FAST = {"n": 2 ** 10, "r": 8, "p": 1}
MASTER = "correct horse battery"


class FakeProtector:
    def protect(self, data):
        return b"P" + data[::-1]

    def unprotect(self, data):
        assert data[:1] == b"P"
        return data[1:][::-1]


class FakeClipboard:
    value = None

    def set(self, text):
        self.value = text

    def get(self):
        return self.value

    def clear(self):
        self.value = None


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def db(tmp_path):
    d = DB(tmp_path / "t.db")
    yield d
    d.close()


@pytest.fixture
def vault(db, tmp_path):
    return Vault(db, Settings(tmp_path / "s.json"), protector=FakeProtector(), clipboard=FakeClipboard(),
                 clock=Clock(), kdf=FAST)


def code(fn, *a, **kw):
    with pytest.raises(ExtraError) as e:
        fn(*a, **kw)
    return e.value.code


def test_vault_encrypts_locks_and_reopens(vault, db):
    vault.create(MASTER)
    added = vault.add({"site": "example-site", "username": "sam", "password": "s3cret-value", "notes": "hi"})
    blob = bytes(db.query("SELECT doc FROM vault_store")[0]["doc"])
    for plain in (b"example-site", b"s3cret-value", MASTER.encode()):
        assert plain not in blob and plain not in FakeProtector().unprotect(blob)
    assert "password" not in vault.list_entries()[0]
    vault.lock()
    assert code(vault.list_entries) == "vault_locked"
    vault.unlock(MASTER)
    assert vault.get_entry(added["id"])["password"] == "s3cret-value"
    vault.update(added["id"], {"password": "new-one"})
    vault.change_password(MASTER, "another long master")
    vault.lock()
    assert code(vault.unlock, MASTER) == "wrong_password"
    vault.unlock("another long master")
    assert vault.get_entry(added["id"])["password"] == "new-one"
    vault.delete(added["id"])
    assert vault.list_entries() == []


def test_vault_entry_nonces_differ_and_weak_master_refused(vault):
    assert code(vault.create, "short") == "weak_password"
    vault.create(MASTER)
    for _ in range(3):
        vault.add({"site": "a", "password": "same"})
    assert len({b["nonce"] for b in vault._load()["entries"]}) == 3


def test_vault_lockout_and_autolock(vault):
    vault.create(MASTER)
    vault.lock()
    for _ in range(3):
        assert code(vault.unlock, "wrong password!") == "wrong_password"
    assert code(vault.unlock, MASTER) == "locked_out"
    assert vault.status()["retry_after_s"] > 0
    vault.clock.now += 10
    vault.unlock(MASTER)
    vault.clock.now += 4 * 60
    vault.list_entries()
    vault.clock.now += 4 * 60
    assert vault.status()["unlocked"]  # activity reset the timer, status does not
    vault.clock.now += 61
    assert not vault.status()["unlocked"]


def test_clipboard_cleared_only_if_unchanged(vault):
    vault.create(MASTER)
    e = vault.add({"site": "a", "password": "pw-value"})
    vault.copy(e["id"])
    assert vault.clipboard.value == "pw-value"
    vault.clipboard.value = "something the user copied"
    vault.clear_clipboard()
    assert vault.clipboard.value == "something the user copied"
    vault.copy(e["id"])
    vault.stop()
    assert vault.clipboard.value is None


def test_generator():
    p = generate_password(32)
    assert len(p) == 32 and any(c.isupper() for c in p) and any(c.isdigit() for c in p)
    assert generate_password(12, upper=False, lower=False, symbols=False).isdigit()
    assert code(generate_password, 4) == "invalid_settings"


def test_breach_k_anonymity(db, vault):
    digest = hashlib.sha1(b"password1").hexdigest().upper()
    calls = []

    def http_get(url, headers):
        calls.append(url)
        return 200, f"{'0' * 35}:0\r\n{digest[5:]}:42\r\n", {}

    bus, events = EventBus(), []
    bus.subscribe(events.append)
    checker = BreachChecker(db, bus, lambda: vault, http_get=http_get, protector=FakeProtector())
    assert checker.check_password("password1") == {**checker.check_password("password1"), "count": 42}
    assert checker.check_password("something else")["breached"] is False
    for url in calls:
        assert url.startswith("https://api.pwnedpasswords.com/range/") and len(url.rsplit("/", 1)[1]) == 5
    assert calls[0].endswith(digest[:5]) and all(digest[5:] not in u for u in calls)

    vault.create(MASTER)
    vault.add({"site": "shop", "username": "u", "password": "password1"})
    res = checker.check_vault()
    assert res["breached"] == 1 and res["results"][0]["site"] == "shop" and "password" not in res["results"][0]
    assert any(e["type"] == "vault.breach_found" for e in events)


def test_breach_email_needs_own_key(db, vault):
    seen = {}

    def http_get(url, headers):
        seen.update(headers, url=url)
        return 200, '[{"Name":"X","BreachDate":"2020-01-01","DataClasses":["Passwords"]}]', {}

    c = BreachChecker(db, EventBus(), lambda: vault, http_get=http_get, protector=FakeProtector())
    assert code(c.check_email, "a@b.example") == "no_api_key" and not seen
    st = c.set_api_key("0123456789abcdef0123456789abcdef")
    assert st["has_key"] and st["key_masked"] == "…cdef" and "0123456789" not in str(st)
    assert b"0123456789" not in bytes(db.query("SELECT blob FROM extras_secrets")[0]["blob"])
    assert c.check_email("a@b.example")["count"] == 1
    assert seen["hibp-api-key"].endswith("cdef") and "a%40b.example" in seen["url"]
    assert not c.set_api_key("")["has_key"]


class FakeBin:
    emptied = 0

    def query(self):
        return 500, 2

    def empty(self):
        self.emptied += 1
        return True


def make_cleaner(db, tmp_path, running=(), admin=False):
    root, cache = tmp_path / "junk", tmp_path / "cache"
    for d in (root, root / "sub", cache):
        d.mkdir(parents=True, exist_ok=True)
    (root / "a.tmp").write_bytes(b"x" * 100)
    (root / "sub" / "b.tmp").write_bytes(b"y" * 50)
    (cache / "c").write_bytes(b"z" * 10)
    cats = [Category("temp", "Temp", [str(root)]), Category("chrome", "Chrome", [str(cache)], ("chrome.exe",)),
            Category("wu", "Update", [str(cache)], requires_admin=True),
            Category("recycle_bin", "Bin", kind="recycle_bin")]
    return Cleaner(db, categories=cats, recycle_bin=FakeBin(), processes=lambda: running, admin=lambda: admin), root, cache


def test_cleanup_preview_then_delete_only_listed(db, tmp_path):
    cleaner, root, cache = make_cleaner(db, tmp_path, running=("Chrome.exe",))
    prev = cleaner.preview()
    cats = {c["id"]: c for c in prev["categories"]}
    assert cats["temp"]["size_bytes"] == 150 and cats["temp"]["file_count"] == 2
    assert cats["chrome"]["blocked_reason"] == "browser_open" and cats["wu"]["blocked_reason"] == "needs_admin"
    assert (root / "a.tmp").exists() and cleaner.recycle_bin.emptied == 0
    pid = prev["preview_id"]
    assert code(cleaner.run, pid, ["temp"], False) == "confirm_required"
    assert code(cleaner.run, pid, ["wu"], True) == "needs_admin"
    (root / "new.tmp").write_text("made after the preview")
    (root / "sub" / "b.tmp").write_bytes(b"changed since preview")
    res = cleaner.run(pid, ["temp", "chrome"], True)
    assert res["deleted"] == 1 and res["freed_bytes"] == 100 and res["skipped"] == 1
    assert not (root / "a.tmp").exists()
    assert (root / "new.tmp").exists() and (root / "sub" / "b.tmp").exists() and (cache / "c").exists()
    assert code(cleaner.run, pid, ["temp"], True) == "preview_expired"


def test_cleanup_recycle_bin_and_protected(db, tmp_path):
    cleaner, root, _ = make_cleaner(db, tmp_path)
    cleaner.protected = [str(root / "sub")]
    prev = cleaner.preview()
    assert next(c for c in prev["categories"] if c["id"] == "temp")["file_count"] == 1
    res = cleaner.run(prev["preview_id"], ["recycle_bin"], True)
    assert res["freed_bytes"] == 500 and cleaner.recycle_bin.emptied == 1 and os.path.exists(root / "a.tmp")
