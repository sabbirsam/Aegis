"""Safe, bounded, in-memory unpacking of archive containers.

Formats: ZIP (incl. JAR/APK; not OOXML, which :mod:`.documents` handles), 7z (py7zr), TAR, gzip,
bzip2, xz and Microsoft CAB (stored and MSZIP folders; own parser, LZX/Quantum are reported as
"cannot inspect").

Nothing is ever written to disk and member names are never used as paths: they are only sanitised
for display. Every byte of output is counted *while it is produced* against a :class:`Budget`
(member size, total size, compression ratio, member count, time), so header sizes are never trusted.
Encrypted, truncated, malformed and over-limit content is reported in ``Budget.notes`` as "not fully
scanned" and never silently treated as clean.

Usage (the pipeline drives the recursion)::

    budget = Budget(Limits())
    kind = detect(head, name)
    for member in iter_members(kind, fileobj, name, budget):
        ...  # member.name, member.data, member.complete
"""
from __future__ import annotations

import bz2
import io
import lzma
import os
import struct
import tarfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator

CHUNK = 64 * 1024
MB = 1024 * 1024

EXEC_MEMBER_EXTENSIONS = {".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".msi", ".bat", ".cmd", ".ps1",
                          ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".jar", ".sys",
                          ".docm", ".xlsm", ".pptm", ".iso", ".img", ".vhd", ".vhdx"}


@dataclass
class Limits:
    max_depth: int = 5                      # nesting levels below the scanned file
    max_members_per_container: int = 2000
    max_members_total: int = 10000          # per top-level file
    max_member_bytes: int = 100 * MB        # one member, counted while decompressing
    max_total_bytes: int = 500 * MB         # everything expanded from one top-level file
    ratio: float = 100.0                    # expansion ratio flagged as a bomb ...
    ratio_min_output: int = 10 * MB         # ... once a member/container produced this much
    held_7z_bytes: int = 256 * MB           # 7z members are decompressed together; cap what is held
    time_budget: float = 30.0               # seconds per top-level file

    @classmethod
    def from_settings(cls, settings) -> "Limits":
        from .verdict import _setting
        lim = cls()
        for key, attr, conv in (("scan.archive_max_depth", "max_depth", int),
                                ("scan.archive_max_members", "max_members_total", int),
                                ("scan.archive_time_budget", "time_budget", float)):
            v = _setting(settings, key)
            if v is not None:
                try:
                    setattr(lim, attr, conv(v))
                except (TypeError, ValueError):
                    pass
        v = _setting(settings, "scan.archive_max_mb")
        if v is not None:
            try:
                lim.max_total_bytes = int(float(v) * MB)
            except (TypeError, ValueError):
                pass
        return lim


class BudgetExceeded(Exception):
    """A global limit (total bytes, member count, time) was reached: stop unpacking this file."""


class _MemberTooBig(Exception):
    pass


class _Bomb(Exception):
    pass


@dataclass
class Budget:
    limits: Limits = field(default_factory=Limits)
    deadline: float = 0.0
    members: int = 0
    bytes_out: int = 0
    notes: list[str] = field(default_factory=list)
    encrypted: list[str] = field(default_factory=list)       # display names of encrypted members/containers
    encrypted_exec: list[str] = field(default_factory=list)  # ... of which look executable
    bomb: list[tuple[str, float]] = field(default_factory=list)  # (display name, ratio when stopped)
    incomplete: bool = False
    stopped: str = ""

    def __post_init__(self):
        if not self.deadline:
            self.deadline = time.monotonic() + self.limits.time_budget

    def note(self, text: str, incomplete: bool = True) -> None:
        if len(self.notes) < 50 and text not in self.notes:
            self.notes.append(text)
        if incomplete:
            self.incomplete = True

    def check(self) -> None:
        if self.stopped:
            raise BudgetExceeded(self.stopped)
        if time.monotonic() >= self.deadline:
            self._stop(f"time budget of {self.limits.time_budget:.0f} s used up")
        if self.members > self.limits.max_members_total:
            self._stop(f"more than {self.limits.max_members_total} archive members")
        if self.bytes_out > self.limits.max_total_bytes:
            self._stop(f"more than {self.limits.max_total_bytes // MB} MB expanded")

    def _stop(self, why: str) -> None:
        self.stopped = why
        self.note(f"Archive not fully scanned: {why}")
        raise BudgetExceeded(why)

    def count(self, n: int) -> None:
        self.bytes_out += n
        if self.bytes_out > self.limits.max_total_bytes:
            self.check()


@dataclass
class Member:
    name: str            # sanitised display name (never a filesystem path)
    data: bytes
    complete: bool = True


# ----------------------------------------------------------------------------- helpers
def safe_name(name: str, limit: int = 120) -> str:
    """Display-only member name: no control characters, no drive/parent parts, bounded length."""
    s = "".join(ch if ch.isprintable() and ch not in "\r\n\t" else "?" for ch in str(name))
    s = s.replace("\\", "/")
    parts = [p for p in s.split("/") if p not in ("", ".", "..")]
    s = "/".join(parts) or "(unnamed)"
    if len(s) > limit:
        s = "..." + s[-(limit - 3):]
    return s


def is_traversal(name: str) -> bool:
    """Member name that would escape the extraction folder (absolute, drive or '..' parts)."""
    s = str(name).replace("\\", "/")
    return s.startswith("/") or (len(s) > 1 and s[1] == ":") or ".." in s.split("/")


def is_exec_name(name: str) -> bool:
    return os.path.splitext(name.lower())[1] in EXEC_MEMBER_EXTENSIONS


def detect(head: bytes, name: str = "") -> str | None:
    """Container kind from magic bytes (extension only breaks ties for tar)."""
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh") and len(head) > 10 and head[3:4].isdigit() and head[4:10] == b"\x31\x41\x59\x26\x53\x59":
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"MSCF\x00\x00\x00\x00"):
        return "cab"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    return None


def _check_ratio(produced: int, consumed: int, budget: Budget, label: str) -> None:
    lim = budget.limits
    if produced > lim.ratio_min_output and produced > lim.ratio * max(1, consumed):
        budget.bomb.append((label, produced / max(1, consumed)))
        budget.note(f"{label}: expands more than {lim.ratio:.0f}:1 (possible decompression bomb); "
                    "not fully scanned")
        raise _Bomb(label)


def _read_stream(read, budget: Budget, label: str, consumed_hint: int) -> tuple[bytes, bool]:
    """Read a decompressing stream in chunks, counting against the budget. Returns (data, complete)."""
    lim = budget.limits
    out = bytearray()
    while True:
        budget.check()
        chunk = read(CHUNK)
        if not chunk:
            return bytes(out), True
        out += chunk
        budget.count(len(chunk))
        _check_ratio(len(out), consumed_hint, budget, label)
        if len(out) > lim.max_member_bytes:
            budget.note(f"{label}: larger than {lim.max_member_bytes // MB} MB; only the start was scanned")
            return bytes(out[: lim.max_member_bytes]), False


def _decompress_stream(dec_factory, fileobj: BinaryIO, budget: Budget, label: str,
                       multi: bool = False) -> tuple[bytes, bool]:
    """Bounded decompression with an incremental zlib/bz2/lzma decompressor (``max_length`` based)."""
    lim = budget.limits
    out = bytearray()
    consumed = 0
    dec = dec_factory()
    is_zlib = hasattr(dec, "unconsumed_tail")
    data_in = b""
    while True:
        budget.check()
        room = lim.max_member_bytes - len(out) + 1
        if is_zlib:
            if not data_in:
                data_in = fileobj.read(CHUNK)
                consumed += len(data_in)
                if not data_in:
                    break
            piece = dec.decompress(data_in, min(room, 4 * CHUNK))
            data_in = dec.unconsumed_tail
        else:
            if dec.needs_input:
                data_in = fileobj.read(CHUNK)
                consumed += len(data_in)
                if not data_in:
                    break
            else:
                data_in = b""
            piece = dec.decompress(data_in, min(room, 4 * CHUNK))
        out += piece
        budget.count(len(piece))
        _check_ratio(len(out), consumed, budget, label)
        if len(out) > lim.max_member_bytes:
            budget.note(f"{label}: larger than {lim.max_member_bytes // MB} MB; only the start was scanned")
            return bytes(out[: lim.max_member_bytes]), False
        if dec.eof:
            if not multi:
                return bytes(out), True
            rest = dec.unused_data
            if not rest:
                rest = fileobj.read(CHUNK)
                consumed += len(rest)
            if rest[:2] != b"\x1f\x8b":
                return bytes(out), True  # trailing bytes after the last member are ignored
            dec = dec_factory()
            data_in = rest
    budget.note(f"{label}: compressed stream is truncated; not fully scanned")
    return bytes(out), False


# ----------------------------------------------------------------------------- formats
def _iter_zip(fileobj: BinaryIO, label: str, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    try:
        zf = zipfile.ZipFile(fileobj)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError, EOFError) as exc:
        budget.note(f"{label}: malformed ZIP archive ({exc.__class__.__name__}); not scanned")
        return
    with zf:
        infos = zf.infolist()
        if len(infos) > lim.max_members_per_container:
            budget.note(f"{label}: {len(infos)} members; only the first {lim.max_members_per_container} were scanned")
            infos = infos[: lim.max_members_per_container]
        container_size = _size_of(fileobj)
        for info in infos:
            budget.check()
            if info.is_dir():
                continue
            name = safe_name(info.filename)
            shown = f"{label} > {name}"
            if is_traversal(info.filename):
                budget.note(f"{shown}: member name tries to escape the extraction folder (path traversal)",
                            incomplete=False)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                budget.note(f"{shown}: symbolic link skipped", incomplete=False)
                continue
            if info.flag_bits & 0x1:
                budget.encrypted.append(shown)
                if is_exec_name(name):
                    budget.encrypted_exec.append(shown)
                continue
            budget.members += 1
            consumed = min(max(1, info.compress_size), max(1, container_size))
            # zipfile never returns more than the declared size, so a declared size far above the
            # compressed size is caught before decompressing anything
            try:
                _check_ratio(info.file_size, consumed, budget, shown)
            except _Bomb:
                continue
            try:
                with zf.open(info) as fh:
                    data, complete = _read_stream(fh.read, budget, shown, consumed)
            except _Bomb:
                continue
            except NotImplementedError:
                budget.note(f"{shown}: unsupported ZIP compression method {info.compress_type}; not scanned")
                continue
            except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError, lzma.LZMAError) as exc:
                budget.note(f"{shown}: damaged member ({str(exc)[:80]}); not fully scanned")
                continue
            yield Member(name, data, complete)


def _size_of(fileobj) -> int:
    try:
        pos = fileobj.tell()
        fileobj.seek(0, os.SEEK_END)
        n = fileobj.tell()
        fileobj.seek(pos)
        return n
    except (OSError, ValueError):
        return 0


def _iter_tar(fileobj: BinaryIO, label: str, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    try:
        tf = tarfile.open(fileobj=fileobj, mode="r:")  # plain tar only: compression is a separate layer
    except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
        budget.note(f"{label}: malformed TAR archive ({exc.__class__.__name__}); not scanned")
        return
    n = 0
    with tf:
        while True:
            budget.check()
            try:
                info = tf.next()
            except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
                budget.note(f"{label}: damaged TAR header ({exc.__class__.__name__}); not fully scanned")
                return
            if info is None:
                return
            if not info.isfile():
                continue  # dirs, links, devices: nothing to scan, never followed
            n += 1
            if n > lim.max_members_per_container:
                budget.note(f"{label}: more than {lim.max_members_per_container} members; the rest were not scanned")
                return
            budget.members += 1
            shown = f"{label} > {safe_name(info.name)}"
            if is_traversal(info.name):
                budget.note(f"{shown}: member name tries to escape the extraction folder (path traversal)",
                            incomplete=False)
            try:
                fh = tf.extractfile(info)
                if fh is None:
                    continue
                data, complete = _read_stream(fh.read, budget, shown, max(1, info.size))
            except _Bomb:
                continue
            except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
                budget.note(f"{shown}: damaged member ({exc.__class__.__name__}); not fully scanned")
                continue
            yield Member(safe_name(info.name), data, complete)


def _single_name(label: str, kind: str) -> str:
    base = os.path.basename(label.rsplit(" > ", 1)[-1])
    low = base.lower()
    for ext, repl in ((".tgz", ".tar"), (".tbz2", ".tar"), (".tbz", ".tar"), (".txz", ".tar"),
                      (".gz", ""), (".bz2", ""), (".xz", "")):
        if low.endswith(ext) and len(base) > len(ext):
            return base[: -len(ext)] + repl
    return base + ".unpacked"


def _iter_single(kind: str, fileobj: BinaryIO, label: str, budget: Budget) -> Iterator[Member]:
    factory = {"gzip": lambda: zlib.decompressobj(wbits=31),
               "bzip2": bz2.BZ2Decompressor,
               "xz": lzma.LZMADecompressor}[kind]
    name = _single_name(label, kind)
    budget.members += 1
    try:
        data, complete = _decompress_stream(factory, fileobj, budget, f"{label} > {name}", multi=(kind == "gzip"))
    except _Bomb:
        return
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as exc:
        budget.note(f"{label}: damaged {kind} stream ({str(exc)[:80]}); not scanned")
        return
    if data:
        yield Member(name, data, complete)


def _iter_7z(fileobj: BinaryIO, label: str, budget: Budget) -> Iterator[Member]:
    try:
        import py7zr
        from py7zr.io import Py7zIO, WriterFactory
    except Exception:  # pragma: no cover - optional dependency
        budget.note(f"{label}: 7z support is not installed; not scanned")
        return
    lim = budget.limits

    class _Abort(Exception):
        pass

    held = {"bytes": 0}

    class _Writer(Py7zIO):
        def __init__(self, name):
            self.name = name
            self.buf = bytearray()
            self.truncated = False

        def write(self, s):
            n = len(s)
            budget.count(n)
            if time.monotonic() > budget.deadline:
                raise _Abort("time")
            room = lim.max_member_bytes - len(self.buf)
            if room > 0:
                self.buf += s[:room]
                held["bytes"] += min(n, room)
            if n > room:
                self.truncated = True
            if held["bytes"] > lim.held_7z_bytes:
                raise _Abort("held")
            return n

        def read(self, size=None):
            return b""

        def seek(self, offset, whence=0):
            return 0

        def flush(self):
            return None

        def size(self):
            return len(self.buf)

    class _Factory(WriterFactory):
        def __init__(self):
            self.products: dict[str, _Writer] = {}

        def create(self, filename):
            w = _Writer(filename)
            self.products[filename] = w
            return w

    try:
        archive = py7zr.SevenZipFile(fileobj, mode="r")
    except py7zr.PasswordRequired:
        budget.encrypted.append(label)
        budget.note(f"{label}: 7z archive with encrypted file names; contents cannot be inspected")
        return
    except Exception as exc:
        budget.note(f"{label}: malformed 7z archive ({exc.__class__.__name__}); not scanned")
        return
    with archive:
        try:
            infos = [i for i in archive.list() if not i.is_directory]
        except Exception as exc:
            budget.note(f"{label}: malformed 7z archive ({exc.__class__.__name__}); not scanned")
            return
        if archive.needs_password():
            for i in infos[: lim.max_members_per_container]:
                shown = f"{label} > {safe_name(i.filename)}"
                budget.encrypted.append(shown)
                if is_exec_name(i.filename):
                    budget.encrypted_exec.append(shown)
            if not infos:
                budget.encrypted.append(label)
            return
        if len(infos) > lim.max_members_per_container:
            budget.note(f"{label}: {len(infos)} members; only the first {lim.max_members_per_container} were scanned")
            infos = infos[: lim.max_members_per_container]
        budget.check()
        start_out = budget.bytes_out
        factory = _Factory()
        try:
            archive.extract(targets=[i.filename for i in infos], factory=factory)
        except BudgetExceeded:
            raise
        except _Abort:
            budget.note(f"{label}: too much data to unpack at once; not fully scanned")
        except Exception as exc:
            budget.note(f"{label}: damaged 7z data ({exc.__class__.__name__}); not fully scanned")
        produced = budget.bytes_out - start_out
        try:
            _check_ratio(produced, _size_of(fileobj), budget, label)
        except _Bomb:
            return
        for w in factory.products.values():
            budget.check()
            budget.members += 1
            shown = f"{label} > {safe_name(w.name)}"
            if w.truncated:
                budget.note(f"{shown}: larger than {lim.max_member_bytes // MB} MB; only the start was scanned")
            yield Member(safe_name(w.name), bytes(w.buf), not w.truncated)


# --- Microsoft Cabinet (MS-CAB). Own parser: stored and MSZIP folders only.
_CAB_HDR = struct.Struct("<4sIIIIIBBHHHHH")
_CAB_FOLDER = struct.Struct("<IHH")
_CAB_FILE = struct.Struct("<IIHHHH")
_CAB_DATA = struct.Struct("<IHH")


def _read_cstr(buf: bytes, off: int, limit: int = 512) -> tuple[str, int]:
    end = buf.find(b"\x00", off, off + limit)
    if end < 0:
        raise ValueError("unterminated string")
    return buf[off:end].decode("latin-1", "replace"), end + 1


def _iter_cab(fileobj: BinaryIO, label: str, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    fileobj.seek(0)
    buf = fileobj.read(lim.max_member_bytes + 1)  # a cabinet's folders are bounded by its own size
    try:
        (sig, _r1, cb_cab, _r2, coff_files, _r3, _vmin, _vmaj, n_folders, n_files, flags,
         _set_id, _icab) = _CAB_HDR.unpack_from(buf, 0)
        if sig != b"MSCF":
            raise ValueError("bad signature")
        off = _CAB_HDR.size
        cb_folder_res = cb_data_res = 0
        if flags & 0x4:
            cb_hdr_res, cb_folder_res, cb_data_res = struct.unpack_from("<HBB", buf, off)
            off += 4 + cb_hdr_res
        if flags & 0x1:
            _, off = _read_cstr(buf, off)
            _, off = _read_cstr(buf, off)
        if flags & 0x2:
            _, off = _read_cstr(buf, off)
            _, off = _read_cstr(buf, off)
        if n_folders > 1024 or n_files > 65535:
            raise ValueError("implausible counts")
        folders = []
        for _ in range(n_folders):
            start, n_data, comp = _CAB_FOLDER.unpack_from(buf, off)
            off += _CAB_FOLDER.size + cb_folder_res
            folders.append((start, n_data, comp))
        files = []
        off = coff_files
        for _ in range(n_files):
            cb_file, uoff, ifolder, _d, _t, _attr = _CAB_FILE.unpack_from(buf, off)
            name, off = _read_cstr(buf, off + _CAB_FILE.size)
            files.append((safe_name(name), cb_file, uoff, ifolder))
    except (struct.error, ValueError) as exc:
        budget.note(f"{label}: malformed CAB archive ({str(exc)[:60]}); not scanned")
        return
    if len(files) > lim.max_members_per_container:
        budget.note(f"{label}: {len(files)} members; only the first {lim.max_members_per_container} were scanned")
        files = files[: lim.max_members_per_container]
    if flags & 0x3:
        budget.note(f"{label}: part of a multi-cabinet set; files spanning cabinets were not scanned")
    for fi, (start, n_data, comp) in enumerate(folders):
        wanted = [f for f in files if f[3] == fi]
        if not wanted:
            continue
        ctype = comp & 0x0F
        if ctype not in (0, 1):
            kind = {2: "Quantum", 3: "LZX"}.get(ctype, f"type {ctype}")
            budget.note(f"{label}: {kind}-compressed CAB folder cannot be inspected ({len(wanted)} file(s))")
            continue
        need = max(u + c for _, c, u, _ in wanted)
        try:
            folder = _cab_folder(buf, start, n_data, ctype, cb_data_res, need, budget, label)
        except _Bomb:
            continue
        except (struct.error, ValueError, zlib.error) as exc:
            budget.note(f"{label}: damaged CAB data ({str(exc)[:60]}); not fully scanned")
            folder = b""
        for name, cb, uoff, _ in wanted:
            budget.check()
            budget.members += 1
            data = folder[uoff: uoff + cb]
            complete = len(data) == cb
            if not complete:
                budget.note(f"{label} > {name}: truncated in the cabinet; not fully scanned")
            if data:
                yield Member(name, data, complete)


def _cab_folder(buf: bytes, off: int, n_data: int, ctype: int, res: int, need: int,
                budget: Budget, label: str) -> bytes:
    lim = budget.limits
    out = bytearray()
    consumed = 0
    for _ in range(n_data):
        budget.check()
        if len(out) >= need:
            break
        _csum, cb, cb_un = _CAB_DATA.unpack_from(buf, off)
        off += _CAB_DATA.size + res
        block = buf[off: off + cb]
        if len(block) != cb:
            raise ValueError("truncated data block")
        off += cb
        consumed += cb
        if cb_un > 32768 + 6144:
            raise ValueError("oversized block")
        if ctype == 0:
            piece = block
        else:
            if block[:2] != b"CK":
                raise ValueError("bad MSZIP block")
            dec = zlib.decompressobj(-15, zdict=bytes(out[-32768:])) if out else zlib.decompressobj(-15)
            piece = dec.decompress(block[2:], 32768 + 6144)
        out += piece
        budget.count(len(piece))
        _check_ratio(len(out), consumed, budget, label)
        if len(out) > lim.max_member_bytes:
            budget.note(f"{label}: CAB folder larger than {lim.max_member_bytes // MB} MB; only the start was scanned")
            break
    return bytes(out)


_ITERS = {"zip": _iter_zip, "tar": _iter_tar, "7z": _iter_7z, "cab": _iter_cab}


def iter_members(kind: str, fileobj: BinaryIO, label: str, budget: Budget) -> Iterator[Member]:
    """Yield the members of one container (no recursion). ``label`` is the display chain so far.

    Raises :class:`BudgetExceeded` when a global limit stops the whole unpacking; every other
    problem is recorded in ``budget.notes`` and ends this container only.
    """
    try:
        fileobj.seek(0)
    except (OSError, ValueError):
        pass
    if kind in ("gzip", "bzip2", "xz"):
        try:
            yield from _iter_single(kind, fileobj, label, budget)
        except (BudgetExceeded, GeneratorExit):
            raise
        except Exception as exc:
            budget.note(f"{label}: damaged {kind} stream ({exc.__class__.__name__}); not fully scanned")
        return
    it = _ITERS.get(kind)
    if it is None:
        return
    try:
        yield from it(fileobj, label, budget)
    except (BudgetExceeded, GeneratorExit):
        raise
    except _Bomb:
        return
    except Exception as exc:  # any parser failure on hostile input ends this container only
        budget.note(f"{label}: malformed {kind} archive ({exc.__class__.__name__}); not fully scanned")


def is_ooxml(fileobj: BinaryIO) -> bool:
    """True for a ZIP that is an Office Open XML / OpenDocument file (handled by documents.py)."""
    try:
        fileobj.seek(0)
        with zipfile.ZipFile(fileobj) as zf:
            names = set(zf.namelist()[:4000])
        return "[Content_Types].xml" in names or "mimetype" in names and "content.xml" in names
    except Exception:
        return False
    finally:
        try:
            fileobj.seek(0)
        except Exception:
            pass


__all__ = ["Limits", "Budget", "BudgetExceeded", "Member", "detect", "iter_members", "safe_name",
           "is_exec_name", "is_ooxml", "is_traversal"]
