"""Authenticode verification through WinVerifyTrust (wintrust.dll via ctypes), embedded and catalog signatures.

``verify(path)`` returns ``{"status": valid|invalid|unsigned|unknown, "signer": str, "method": str, "code": int}``.
It never raises and never touches the network (revocation checks are off, cache-only URL retrieval).
``unknown`` means the check could not run (not Windows, ctypes failure); callers then fall back to the
engine's signature-presence feature (``is_signed``).
"""
from __future__ import annotations

import logging
import os
import re
import struct
import sys

log = logging.getLogger("aegis.tools.authenticode")

TRUST_E_NOSIGNATURE = 0x800B0100
UNSIGNED_CODES = {TRUST_E_NOSIGNATURE, 0x800B0001, 0x800B0003, 0x80092026}  # no sig, provider/subject unknown
_CN_OID = b"\x55\x04\x03"
_CA_LIKE = re.compile(r"root|\bCA\d*\b|\bPCA\b|time.?stamp|certificate authority|\bG\d\b", re.I)
_STR_TAGS = {0x0C: "utf-8", 0x13: "ascii", 0x14: "latin-1", 0x16: "ascii", 0x1E: "utf-16-be"}


def signer_from_pkcs7(blob: bytes) -> str:
    """Best-effort signer common name from a DER PKCS#7 blob (subject CN of the first certificate)."""
    names: list[str] = []
    pos = 0
    while len(names) < 40:
        i = blob.find(_CN_OID, pos)
        if i < 0:
            break
        pos = i + 3
        j = i + 3
        if j + 2 > len(blob) or blob[j] not in _STR_TAGS:
            continue
        ln = blob[j + 1]
        k = j + 2
        if ln & 0x80:
            n = ln & 0x7F
            if n > 2 or k + n > len(blob):
                continue
            ln = int.from_bytes(blob[k:k + n], "big")
            k += n
        raw = blob[k:k + ln]
        if not 0 < len(raw) <= 128:
            continue
        try:
            names.append(raw.decode(_STR_TAGS[blob[j]]).strip())
        except UnicodeDecodeError:
            continue
    if not names:
        return ""
    for n in names:  # first name that does not look like a CA or a time-stamping service
        if not _CA_LIKE.search(n):
            return n
    return names[1] if len(names) > 1 else names[0]


def pe_security_blob(path: str) -> bytes:
    """Raw certificate table (PKCS#7) of a PE file, or b''."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
            if head[:2] != b"MZ":
                return b""
            pe = struct.unpack_from("<I", head, 0x3C)[0]
            if pe + 24 > len(head):
                fh.seek(pe)
                head = fh.read(512)
                pe = 0
            if head[pe:pe + 4] != b"PE\0\0":
                return b""
            magic = struct.unpack_from("<H", head, pe + 24)[0]
            dd = pe + 24 + (96 if magic == 0x10B else 112) + 4 * 8
            off, size = struct.unpack_from("<II", head, dd)
            if not off or not size or size > 1 << 20:
                return b""
            fh.seek(off)
            data = fh.read(size)
            return data[8:] if len(data) > 8 else b""
    except (OSError, struct.error):
        return b""


def _read_head(path: str, n: int = 256 * 1024) -> str:
    with open(path, 'rb') as fh:
        return signer_from_pkcs7(fh.read(n))


def verify(path: str) -> dict:
    if sys.platform != "win32":
        return {"status": "unknown", "signer": "", "method": "none", "code": 0}
    try:
        return _verify_windows(os.path.abspath(path))
    except Exception:  # ctypes problems must never break a listing
        log.debug("WinVerifyTrust failed for %s", path, exc_info=True)
        return {"status": "unknown", "signer": "", "method": "error", "code": 0}


def _classify(code: int) -> str:
    code &= 0xFFFFFFFF
    if code == 0:
        return "valid"
    if code in UNSIGNED_CODES:
        return "unsigned"
    return "invalid"


def _verify_windows(path: str) -> dict:
    import ctypes
    from ctypes import POINTER, Structure, byref, c_ubyte, c_ulong, c_ushort, c_void_p, c_wchar_p, c_long, sizeof, wintypes

    class GUID(Structure):
        _fields_ = [("Data1", c_ulong), ("Data2", c_ushort), ("Data3", c_ushort), ("Data4", c_ubyte * 8)]

    class FILE_INFO(Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", c_wchar_p), ("hFile", c_void_p),
                    ("pgKnownSubject", c_void_p)]

    class CATALOG_INFO(Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszCatalogFilePath", c_wchar_p), ("pcwszMemberTag", c_wchar_p),
                    ("pcwszMemberFilePath", c_wchar_p), ("hMemberFile", c_void_p),
                    ("pbCalculatedFileHash", c_void_p), ("cbCalculatedFileHash", wintypes.DWORD),
                    ("pcCatalogContext", c_void_p), ("hCatAdmin", c_void_p)]

    class WDATA(Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", c_void_p), ("pSIPClientData", c_void_p),
                    ("dwUIChoice", wintypes.DWORD), ("fdwRevocationChecks", wintypes.DWORD),
                    ("dwUnionChoice", wintypes.DWORD), ("pUnion", c_void_p), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", c_void_p), ("pwszURLReference", c_wchar_p), ("dwProvFlags", wintypes.DWORD),
                    ("dwUIContext", wintypes.DWORD), ("pSignatureSettings", c_void_p)]

    class CATINFO(Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("wszCatalogFile", ctypes.c_wchar * 260)]

    wt = ctypes.WinDLL("wintrust.dll", use_last_error=True)
    wt.WinVerifyTrust.restype = c_long
    wt.WinVerifyTrust.argtypes = [c_void_p, POINTER(GUID), c_void_p]
    for fn, args, res in (
        ("CryptCATAdminAcquireContext", [POINTER(c_void_p), c_void_p, wintypes.DWORD], wintypes.BOOL),
        ("CryptCATAdminReleaseContext", [c_void_p, wintypes.DWORD], wintypes.BOOL),
        ("CryptCATAdminCalcHashFromFileHandle", [c_void_p, POINTER(wintypes.DWORD), c_void_p, wintypes.DWORD], wintypes.BOOL),
        ("CryptCATAdminEnumCatalogFromHash", [c_void_p, c_void_p, wintypes.DWORD, wintypes.DWORD, c_void_p], c_void_p),
        ("CryptCATAdminReleaseCatalogContext", [c_void_p, c_void_p, wintypes.DWORD], wintypes.BOOL),
        ("CryptCATCatalogInfoFromContext", [c_void_p, POINTER(CATINFO), wintypes.DWORD], wintypes.BOOL),
    ):
        f = getattr(wt, fn)
        f.argtypes, f.restype = args, res

    action = GUID(0x00AAC56B, 0xCD44, 0x11D0, (c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    flags = 0x10 | 0x1000  # WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL

    def run(union_choice: int, union_ptr) -> int:
        d = WDATA()
        d.cbStruct = sizeof(WDATA)
        d.dwUIChoice = 2            # WTD_UI_NONE
        d.fdwRevocationChecks = 0   # WTD_REVOKE_NONE
        d.dwUnionChoice = union_choice
        d.pUnion = ctypes.cast(union_ptr, c_void_p)
        d.dwStateAction = 0
        d.dwProvFlags = flags
        return int(wt.WinVerifyTrust(None, byref(action), byref(d))) & 0xFFFFFFFF

    fi = FILE_INFO(sizeof(FILE_INFO), path, None, None)
    code = run(1, byref(fi))
    if code == 0:
        return {"status": "valid", "signer": signer_from_pkcs7(pe_security_blob(path)), "method": "embedded", "code": 0}
    if code not in UNSIGNED_CODES:
        return {"status": "invalid", "signer": signer_from_pkcs7(pe_security_blob(path)), "method": "embedded", "code": code}

    # no embedded signature: try catalog signing (most Windows system files)
    try:
        fh = open(path, "rb")
    except OSError:
        return {"status": "unsigned", "signer": "", "method": "embedded", "code": code}
    with fh:
        import msvcrt
        handle = msvcrt.get_osfhandle(fh.fileno())
        hadmin = c_void_p()
        if not wt.CryptCATAdminAcquireContext(byref(hadmin), None, 0):
            return {"status": "unsigned", "signer": "", "method": "embedded", "code": code}
        try:
            size = wintypes.DWORD(0)
            wt.CryptCATAdminCalcHashFromFileHandle(handle, byref(size), None, 0)
            if not size.value:
                return {"status": "unsigned", "signer": "", "method": "embedded", "code": code}
            buf = (c_ubyte * size.value)()
            if not wt.CryptCATAdminCalcHashFromFileHandle(handle, byref(size), buf, 0):
                return {"status": "unsigned", "signer": "", "method": "embedded", "code": code}
            hcat = wt.CryptCATAdminEnumCatalogFromHash(hadmin, buf, size.value, 0, None)
            if not hcat:
                return {"status": "unsigned", "signer": "", "method": "embedded", "code": code}
            try:
                ci = CATINFO()
                ci.cbStruct = sizeof(CATINFO)
                if not wt.CryptCATCatalogInfoFromContext(hcat, byref(ci), 0):
                    return {"status": "unsigned", "signer": "", "method": "catalog", "code": code}
                tag = "".join(f"{b:02X}" for b in bytes(buf)[:size.value])
                cat = CATALOG_INFO()
                cat.cbStruct = sizeof(CATALOG_INFO)
                cat.pcwszCatalogFilePath = ci.wszCatalogFile
                cat.pcwszMemberTag = tag
                cat.pcwszMemberFilePath = path
                cat.hMemberFile = None
                cat.pbCalculatedFileHash = ctypes.cast(buf, c_void_p)
                cat.cbCalculatedFileHash = size.value
                cat.pcCatalogContext = None
                cat.hCatAdmin = hadmin
                code2 = run(2, byref(cat))
                signer = ""
                if code2 == 0:
                    try:
                        signer = _read_head(ci.wszCatalogFile)
                    except OSError:
                        signer = ""
                return {"status": _classify(code2), "signer": signer, "method": "catalog", "code": code2}
            finally:
                wt.CryptCATAdminReleaseCatalogContext(hadmin, hcat, 0)
        finally:
            wt.CryptCATAdminReleaseContext(hadmin, 0)


