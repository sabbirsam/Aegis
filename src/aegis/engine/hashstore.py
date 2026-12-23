"""Bulk SHA-256 hash store (known-bad and known-good) in SQLite.

One ``WITHOUT ROWID`` table keyed by the 32-byte digest, so a lookup is a single B-tree probe and a
million hashes take roughly 50 MB on disk. Lives in ``data_dir()/hashes/hashes.sqlite``.

* ``kind = 'bad'``  -> a signature hit (MALICIOUS), named by the list's own threat name.
* ``kind = 'good'`` -> a known-good file: :meth:`SignatureDB.match` reports it clean without the
  heuristic and ML layers (never overrides an explicit bad entry for the same digest).

``import_hash_list`` reads plain text (one hash per line, ``#`` comments, optional ``hash name``),
CSV (MalwareBazaar export: columns ``sha256_hash`` and ``signature``; generic ``sha256``/``name``),
and ZIP files holding either. Hash lists from abuse.ch are fetched by each user with their own key
and are never bundled (see docs/THIRD_PARTY_NOTICES.md).
"""
from __future__ import annotations

import csv
import io
import logging
import os
import re
import sqlite3
import threading
import time
import zipfile
from pathlib import Path

log = logging.getLogger(__name__)

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
BATCH = 20000
MAX_IMPORT_BYTES = 2 * 1024 * 1024 * 1024


def default_path() -> Path:
    from .. import config
    return config.data_dir() / "hashes" / "hashes.sqlite"


class HashStore:
    def __init__(self, path: str | os.PathLike | None = None, *, readonly: bool = False):
        self.path = Path(path) if path is not None else default_path()
        self.readonly = readonly
        self._local = threading.local()
        self._write_lock = threading.Lock()
        if not readonly:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._conn() as c:
                c.execute("CREATE TABLE IF NOT EXISTS hashes (sha256 BLOB PRIMARY KEY, kind TEXT NOT NULL, "
                          "name TEXT, source TEXT, added REAL) WITHOUT ROWID")
                c.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")

    def _conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            if self.readonly:
                c = sqlite3.connect(f"file:{self.path.as_posix()}?mode=ro", uri=True, check_same_thread=False)
            else:
                c = sqlite3.connect(str(self.path), check_same_thread=False, timeout=30)
                c.execute("PRAGMA journal_mode=WAL")
            self._local.conn = c
        return c

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    # -- queries
    def lookup(self, sha256: str) -> tuple[str, str] | None:
        """(kind, name) for a hex SHA-256, or None."""
        if not sha256 or not _HEX64.match(sha256):
            return None
        try:
            row = self._conn().execute("SELECT kind, name FROM hashes WHERE sha256 = ?",
                                       (bytes.fromhex(sha256),)).fetchone()
        except sqlite3.Error as exc:
            log.debug("hash store lookup failed: %s", exc)
            return None
        return (row[0], row[1] or "") if row else None

    def count(self, kind: str | None = None) -> int:
        q = "SELECT COUNT(*) FROM hashes" + (" WHERE kind = ?" if kind else "")
        return int(self._conn().execute(q, (kind,) if kind else ()).fetchone()[0])

    # -- updates
    def add_many(self, items, kind: str = "bad", source: str = "") -> int:
        """Insert ``(sha256_hex, name)`` pairs. A 'good' entry never replaces a 'bad' one."""
        if kind not in ("bad", "good"):
            raise ValueError("kind must be 'bad' or 'good'")
        n = 0
        now = time.time()
        batch: list[tuple] = []
        with self._write_lock:
            c = self._conn()

            def flush():
                if not batch:
                    return
                if kind == "bad":
                    c.executemany("INSERT OR REPLACE INTO hashes VALUES (?,?,?,?,?)", batch)
                else:
                    c.executemany("INSERT OR IGNORE INTO hashes VALUES (?,?,?,?,?)", batch)
                c.commit()
                batch.clear()
            for digest, name in items:
                d = str(digest).strip().lower()
                if not _HEX64.match(d):
                    continue
                batch.append((bytes.fromhex(d), kind, (name or "")[:200] or None, source[:200], now))
                n += 1
                if len(batch) >= BATCH:
                    flush()
            flush()
        return n

    def remove(self, sha256: str) -> bool:
        with self._write_lock:
            c = self._conn()
            cur = c.execute("DELETE FROM hashes WHERE sha256 = ?", (bytes.fromhex(sha256),))
            c.commit()
            return cur.rowcount > 0


# ----------------------------------------------------------------------------- import
def _iter_text(text: str):
    sample = text[:8192].lstrip("\ufeff")
    data_lines = [ln for ln in sample.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    first = data_lines[0] if data_lines else ""
    if "," in first or '"' in first or "sha256_hash" in sample.lower():
        yield from _iter_csv(text)
        return
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        parts = line.split(None, 1)
        yield parts[0], (parts[1].strip() if len(parts) > 1 else "")


def _iter_csv(text: str):
    # MalwareBazaar exports start with '#'-comment lines and quote every field
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, ln in enumerate(lines[:50]):
        low = ln.lower()
        if "sha256" in low:
            header_idx = i
            break
    if header_idx is not None:
        hdr_line = lines[header_idx].lstrip("#").strip()
        body = [hdr_line] + [ln for ln in lines[header_idx + 1:] if not ln.lstrip().startswith("#")]
        reader = csv.reader(io.StringIO("\n".join(body)), skipinitialspace=True)
        header = [h.strip().strip('"').lower() for h in next(reader)]
        hi = next((header.index(k) for k in ("sha256_hash", "sha256", "hash") if k in header), None)
        ni = next((header.index(k) for k in ("signature", "name", "threat", "malware") if k in header), None)
        if hi is None:
            return
        for row in reader:
            if len(row) > hi:
                name = row[ni].strip() if ni is not None and len(row) > ni else ""
                yield row[hi].strip().strip('"'), ("" if name.lower() in ("n/a", "null") else name)
        return
    for row in csv.reader(io.StringIO("\n".join(ln for ln in lines if not ln.startswith("#")))):
        for i, cell in enumerate(row):
            cell = cell.strip().strip('"')
            if _HEX64.match(cell):
                yield cell, ""
                break


def iter_hash_file(path: str | os.PathLike):
    """Yield ``(sha256, name)`` from a txt/csv file or a zip of them (bounded)."""
    p = Path(path)
    with open(p, "rb") as fh:
        head = fh.read(4)
    if head.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(p) as zf:
            for info in zf.infolist()[:100]:
                if info.is_dir() or info.file_size > MAX_IMPORT_BYTES:
                    continue
                if not info.filename.lower().endswith((".txt", ".csv")):
                    continue
                with zf.open(info) as fh:
                    text = fh.read(MAX_IMPORT_BYTES).decode("utf-8", "replace")
                yield from _iter_text(text)
        return
    text = p.read_bytes()[:MAX_IMPORT_BYTES].decode("utf-8", "replace")
    yield from _iter_text(text)


def import_hash_list(path: str | os.PathLike, kind: str = "bad", *, store: HashStore | None = None,
                     source: str | None = None, default_name: str = "Known-Malware") -> int:
    """Import a hash list into the store; returns the number of hashes added or updated."""
    st = store or get_default_store()
    src = source or Path(path).name
    items = ((h, n or (default_name if kind == "bad" else "")) for h, n in iter_hash_file(path))
    n = st.add_many(items, kind=kind, source=src)
    return n


_lock = threading.Lock()
_default: HashStore | None = None
_checked = 0.0


def get_default_store(create: bool = True) -> HashStore | None:
    """The user's store; None when it does not exist yet and ``create`` is false."""
    global _default, _checked
    with _lock:
        if _default is not None:
            return _default
        try:
            p = default_path()
        except OSError:
            return None
        if not create:
            now = time.monotonic()
            if now - _checked < 30:  # avoid a stat per scanned file
                return None
            _checked = now
            if not p.is_file():
                return None
        _default = HashStore(p)
        return _default


def reset_default() -> None:
    global _default, _checked
    with _lock:
        if _default is not None:
            _default.close()
        _default = None
        _checked = 0.0


__all__ = ["HashStore", "import_hash_list", "iter_hash_file", "get_default_store", "reset_default", "default_path"]
