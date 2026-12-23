"""Reversible quarantine vault: XOR-obfuscated, hash-verified, crash-safe, audited."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
import uuid
from pathlib import Path

from .models import Finding

KEY_LEN = 64 * 1024  # chunk size == key length so whole-chunk XOR can use big-int math


class QuarantineError(Exception):
    pass


def _xor(chunk: bytes, key: bytes) -> bytes:
    n = len(chunk)
    if n == 0:
        return b""
    k = key if n == len(key) else key[:n]
    return (int.from_bytes(chunk, "little") ^ int.from_bytes(k, "little")).to_bytes(n, "little")


class Quarantine:
    def __init__(self, db, vault_dir):
        self.db = db
        self.vault = Path(vault_dir)
        self.vault.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._recover()

    # ---- helpers -------------------------------------------------------
    def _audit(self, level: str, msg: str, data: dict | None = None) -> None:
        try:
            self.db.log_event(level, "quarantine", msg, data)
        except Exception:
            pass

    def _recover(self) -> None:
        """Remove half-written temp files left by a crash (originals are only deleted after verify)."""
        for p in self.vault.glob("*.tmp"):
            try:
                p.unlink()
            except OSError:
                pass

    def _paths(self, qid: str) -> tuple[Path, Path]:
        return self.vault / f"{qid}.qvt", self.vault / f"{qid}.json"

    def _row(self, qid: str) -> dict:
        rows = self.db.query("SELECT * FROM quarantine WHERE id=?", (qid,))
        if not rows:
            raise KeyError(f"unknown quarantine id {qid}")
        return rows[0]

    def _key(self, qid: str) -> bytes:
        _, side = self._paths(qid)
        try:
            return bytes.fromhex(json.loads(side.read_text("utf-8"))["key"])
        except (OSError, ValueError, KeyError) as e:
            raise QuarantineError(f"sidecar for {qid} missing or corrupt: {e}")

    @staticmethod
    def _cleanup_tmp(tmp: Path) -> None:
        try:
            tmp.unlink()
        except OSError:
            pass

    @staticmethod
    def _hash_vault(vfile: Path, key: bytes) -> str:
        h = hashlib.sha256()
        with open(vfile, "rb") as f:
            while True:
                c = f.read(KEY_LEN)
                if not c:
                    break
                h.update(_xor(c, key))
        return h.hexdigest()

    # ---- API -----------------------------------------------------------
    def add(self, finding: Finding) -> str:
        """Move the file into the vault. Raises QuarantineError on failure (original is left intact)."""
        src = Path(finding.path)
        qid = uuid.uuid4().hex[:16]
        vfile, side = self._paths(qid)
        tmp = vfile.with_suffix(".tmp")
        key = secrets.token_bytes(KEY_LEN)
        try:
            h = hashlib.sha256()
            size = 0
            with open(src, "rb") as fin, open(tmp, "wb") as fout:
                while True:
                    chunk = fin.read(KEY_LEN)
                    if not chunk:
                        break
                    h.update(chunk)
                    size += len(chunk)
                    fout.write(_xor(chunk, key))
                fout.flush()
                os.fsync(fout.fileno())
            sha = h.hexdigest()
            if self._hash_vault(tmp, key) != sha:
                raise QuarantineError("verification of vault copy failed")
            os.replace(tmp, vfile)
            meta = {"id": qid, "orig_path": str(src), "sha256": sha, "size": size, "key": key.hex(),
                    "threat_name": finding.threat_name, "verdict": finding.verdict.value,
                    "score": finding.score, "reasons": finding.reasons, "ts": time.time()}
            side.write_text(json.dumps(meta), "utf-8")
            try:
                os.remove(src)
            except OSError as e:  # locked / permission: keep original, drop vault copy -> nothing lost
                for p in (vfile, side):
                    try:
                        p.unlink()
                    except OSError:
                        pass
                raise QuarantineError(f"could not remove original (locked?): {e}")
            self.db.execute(
                "INSERT INTO quarantine(id,orig_path,sha256,size,threat_name,verdict,score,reasons,ts,state,vault_file)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (qid, str(src), sha, size, finding.threat_name, finding.verdict.value, finding.score,
                 json.dumps(finding.reasons), meta["ts"], "quarantined", vfile.name))
            self._audit("warning", "file quarantined",
                        {"qid": qid, "path": str(src), "sha256": sha, "threat": finding.threat_name})
            return qid
        except QuarantineError as e:
            self._cleanup_tmp(tmp)
            self._audit("error", "quarantine failed", {"path": str(src), "error": str(e)})
            raise
        except OSError as e:
            self._cleanup_tmp(tmp)
            self._audit("error", "quarantine failed", {"path": str(src), "error": str(e)})
            raise QuarantineError(str(e)) from e

    def restore(self, qid: str, dest: str | None = None, overwrite: bool = False) -> str:
        with self._lock:
            row = self._row(qid)
            if row["state"] != "quarantined":
                raise QuarantineError(f"item {qid} is {row['state']}")
            target = Path(dest or row["orig_path"])
            if target.exists() and not overwrite:
                raise FileExistsError(str(target))
            vfile, _ = self._paths(qid)
            key = self._key(qid)
            if not vfile.exists():
                raise QuarantineError("vault file missing")
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(target.name + f".aegis-{qid}.tmp")
            try:
                h = hashlib.sha256()
                with open(vfile, "rb") as fin, open(tmp, "wb") as fout:
                    while True:
                        c = fin.read(KEY_LEN)
                        if not c:
                            break
                        d = _xor(c, key)
                        h.update(d)
                        fout.write(d)
                if h.hexdigest() != row["sha256"]:
                    raise QuarantineError("sha256 mismatch: vault item corrupted, refusing to restore")
                os.replace(tmp, target)
            except Exception as e:
                self._cleanup_tmp(tmp)
                self._audit("error", "restore failed", {"qid": qid, "error": str(e)})
                if isinstance(e, (QuarantineError, FileExistsError)):
                    raise
                raise QuarantineError(str(e)) from e
            self._remove_vault(qid, secure=False)
            self.db.execute("UPDATE quarantine SET state='restored' WHERE id=?", (qid,))
            self._audit("info", "file restored", {"qid": qid, "dest": str(target)})
            return str(target)

    def _remove_vault(self, qid: str, secure: bool) -> None:
        vfile, side = self._paths(qid)
        if secure and vfile.exists():
            try:
                size = vfile.stat().st_size
                with open(vfile, "r+b") as f:
                    for _ in range(2):
                        f.seek(0)
                        left = size
                        while left > 0:
                            n = min(left, 1 << 20)
                            f.write(secrets.token_bytes(n))
                            left -= n
                        f.flush()
                        os.fsync(f.fileno())
            except OSError:
                pass
        for p in (vfile, side):
            try:
                p.unlink()
            except OSError:
                pass

    def delete(self, qid: str) -> None:
        with self._lock:
            row = self._row(qid)
            self._remove_vault(qid, secure=True)
            self.db.execute("UPDATE quarantine SET state='deleted' WHERE id=?", (qid,))
            self._audit("warning", "quarantined item deleted",
                        {"qid": qid, "orig_path": row["orig_path"], "sha256": row["sha256"]})

    def list(self, include_inactive: bool = False) -> list[dict]:
        sql = ("SELECT * FROM quarantine" + ("" if include_inactive else " WHERE state='quarantined'")
               + " ORDER BY ts DESC")
        rows = self.db.query(sql)
        for r in rows:
            try:
                r["reasons"] = json.loads(r["reasons"] or "[]")
            except ValueError:
                r["reasons"] = []
        return rows

    def purge_older_than(self, days: float) -> int:
        cutoff = time.time() - days * 86400
        n = 0
        for r in self.list():
            if r["ts"] < cutoff:
                self.delete(r["id"])
                n += 1
        return n
