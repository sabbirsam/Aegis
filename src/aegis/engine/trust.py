"""Code-signing trust for the engine: real Authenticode verification, never byte matching.

The old engine trusted any file whose certificate table *contained the bytes* "Microsoft Corporation".
Malware can append such a blob, so this module asks Windows instead:

* ``check(path)`` runs WinVerifyTrust (embedded signature, then the Windows catalog) through
  :mod:`aegis.tools.authenticode` and caches the answer by (path, mtime, size).
* For a valid embedded signature the signer name is read from the certificate chain that Windows
  built (leaf and root), not from the first name found in the PKCS#7 blob: a signer can stuff
  unrelated certificates (for example a self-made "Microsoft Corporation" one) into that blob.
* Only a *verified* signature may lower scores. Only a verified signer whose chain ends in a
  Microsoft root, or a valid Windows catalog signed by Microsoft, counts as Microsoft.
* A certificate table that is present but fails verification is reported as ``invalid``, which the
  heuristic layer treats as a small extra suspicion (tampered or forged signature).

Tests replace the verifier with :func:`set_verifier` (no WinVerifyTrust calls in unit tests).
"""
from __future__ import annotations

import logging
import os
import sys
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

log = logging.getLogger(__name__)

MS_ROOT_PREFIXES = ("microsoft root",)
MS_SIGNER_PREFIXES = ("microsoft corporation", "microsoft windows")
CACHE_MAX = 4096


@dataclass(frozen=True)
class Trust:
    status: str = "unsigned"      # valid | invalid | unsigned | unknown
    signer: str = ""
    method: str = "none"          # embedded | catalog | none | error
    microsoft: bool = False
    root: str = ""

    @property
    def verified(self) -> bool:
        return self.status == "valid"

    def describe(self) -> str:
        if self.status == "valid":
            who = self.signer or "an unnamed publisher"
            src = "Windows catalog" if self.method == "catalog" else "embedded signature"
            return f"Verified digital signature from {who} ({src})"
        if self.status == "invalid":
            return "Has a code-signing certificate, but Windows says the signature is not valid (tampered or forged)"
        if self.status == "unknown":
            return "Signature could not be checked on this system"
        return "Not digitally signed"


Verifier = Callable[[str], dict]


def is_microsoft(signer: str, method: str, root: str) -> bool:
    """Decide Microsoft trust from a *verified* result only."""
    s = (signer or "").strip().lower()
    if not s.startswith(MS_SIGNER_PREFIXES):
        return False
    if method == "catalog":
        return True   # system catalogs live in CatRoot, which only administrators can change
    r = (root or "").strip().lower()
    return r.startswith(MS_ROOT_PREFIXES)


# ----------------------------------------------------------------------------- default verifier
def _default_verifier(path: str) -> dict:
    from ..tools import authenticode
    res = dict(authenticode.verify(path))
    if res.get("status") == "valid" and res.get("method") == "embedded":
        leaf, root = _chain_names(path)
        # never fall back to the blob-derived name: it can be spoofed with extra certificates
        res["signer"], res["root"] = leaf, root
    return res


def _chain_names(path: str) -> tuple[str, str]:
    """(leaf subject, root subject) of the chain WinVerifyTrust built for an embedded signature."""
    if sys.platform != "win32":
        return "", ""
    try:
        return _chain_names_windows(os.path.abspath(path))
    except Exception:
        log.debug("signer chain lookup failed for %s", path, exc_info=True)
        return "", ""


def _chain_names_windows(path: str) -> tuple[str, str]:
    import ctypes
    from ctypes import POINTER, Structure, byref, c_long, c_ubyte, c_ulong, c_ushort, c_void_p, c_wchar_p, sizeof
    from ctypes import wintypes

    class GUID(Structure):
        _fields_ = [("Data1", c_ulong), ("Data2", c_ushort), ("Data3", c_ushort), ("Data4", c_ubyte * 8)]

    class FILE_INFO(Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", c_wchar_p), ("hFile", c_void_p),
                    ("pgKnownSubject", c_void_p)]

    class WDATA(Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", c_void_p), ("pSIPClientData", c_void_p),
                    ("dwUIChoice", wintypes.DWORD), ("fdwRevocationChecks", wintypes.DWORD),
                    ("dwUnionChoice", wintypes.DWORD), ("pUnion", c_void_p), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", c_void_p), ("pwszURLReference", c_wchar_p), ("dwProvFlags", wintypes.DWORD),
                    ("dwUIContext", wintypes.DWORD), ("pSignatureSettings", c_void_p)]

    class FILETIME(Structure):
        _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]

    class SGNR(Structure):   # CRYPT_PROVIDER_SGNR (leading fields only)
        _fields_ = [("cbStruct", wintypes.DWORD), ("sftVerifyAsOf", FILETIME), ("csCertChain", wintypes.DWORD),
                    ("pasCertChain", c_void_p)]

    class PCERT(Structure):  # CRYPT_PROVIDER_CERT (leading fields only)
        _fields_ = [("cbStruct", wintypes.DWORD), ("pCert", c_void_p)]

    wt = ctypes.WinDLL("wintrust.dll")
    c32 = ctypes.WinDLL("crypt32.dll")
    wt.WinVerifyTrust.restype = c_long
    wt.WinVerifyTrust.argtypes = [c_void_p, POINTER(GUID), c_void_p]
    wt.WTHelperProvDataFromStateData.restype = c_void_p
    wt.WTHelperProvDataFromStateData.argtypes = [c_void_p]
    wt.WTHelperGetProvSignerFromChain.restype = POINTER(SGNR)
    wt.WTHelperGetProvSignerFromChain.argtypes = [c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    wt.WTHelperGetProvCertFromChain.restype = POINTER(PCERT)
    wt.WTHelperGetProvCertFromChain.argtypes = [POINTER(SGNR), wintypes.DWORD]
    c32.CertGetNameStringW.restype = wintypes.DWORD
    c32.CertGetNameStringW.argtypes = [c_void_p, wintypes.DWORD, wintypes.DWORD, c_void_p, c_wchar_p, wintypes.DWORD]

    action = GUID(0x00AAC56B, 0xCD44, 0x11D0, (c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    fi = FILE_INFO(sizeof(FILE_INFO), path, None, None)
    d = WDATA()
    d.cbStruct = sizeof(WDATA)
    d.dwUIChoice = 2                     # WTD_UI_NONE
    d.fdwRevocationChecks = 0
    d.dwUnionChoice = 1                  # WTD_CHOICE_FILE
    d.pUnion = ctypes.cast(byref(fi), c_void_p)
    d.dwStateAction = 1                  # WTD_STATEACTION_VERIFY
    d.dwProvFlags = 0x10 | 0x1000        # no revocation, cache-only URL retrieval (never network)

    def name_of(cert_ptr) -> str:
        buf = ctypes.create_unicode_buffer(256)
        c32.CertGetNameStringW(cert_ptr, 4, 0, None, buf, 256)   # CERT_NAME_SIMPLE_DISPLAY_TYPE
        return buf.value.strip()

    code = int(wt.WinVerifyTrust(None, byref(action), byref(d))) & 0xFFFFFFFF
    try:
        if code != 0 or not d.hWVTStateData:
            return "", ""
        prov = wt.WTHelperProvDataFromStateData(d.hWVTStateData)
        if not prov:
            return "", ""
        sg = wt.WTHelperGetProvSignerFromChain(prov, 0, False, 0)
        if not sg:
            return "", ""
        n = int(sg.contents.csCertChain)
        if n <= 0:
            return "", ""
        leaf = wt.WTHelperGetProvCertFromChain(sg, 0)
        root = wt.WTHelperGetProvCertFromChain(sg, n - 1)
        leaf_name = name_of(leaf.contents.pCert) if leaf else ""
        root_name = name_of(root.contents.pCert) if root else ""
        return leaf_name, root_name
    finally:
        d.dwStateAction = 2              # WTD_STATEACTION_CLOSE
        wt.WinVerifyTrust(None, byref(action), byref(d))


# ----------------------------------------------------------------------------- cache + API
_verifier: Verifier = _default_verifier
_cache: "OrderedDict[tuple, Trust]" = OrderedDict()
_lock = threading.Lock()


def set_verifier(fn: Verifier | None) -> None:
    """Replace the verifier (tests). ``None`` restores WinVerifyTrust. Clears the cache."""
    global _verifier
    with _lock:
        _verifier = fn or _default_verifier
        _cache.clear()


def clear_cache() -> None:
    with _lock:
        _cache.clear()


def _from_result(res: dict) -> Trust:
    status = str(res.get("status") or "unknown")
    if status not in ("valid", "invalid", "unsigned", "unknown"):
        status = "unknown"
    signer = str(res.get("signer") or "")
    method = str(res.get("method") or "none")
    root = str(res.get("root") or "")
    ms = status == "valid" and is_microsoft(signer, method, root)
    return Trust(status=status, signer=signer if status in ("valid", "invalid") else "", method=method,
                 microsoft=ms, root=root)


def check(path: str | os.PathLike) -> Trust:
    """Verified trust for ``path`` (cached by path, mtime and size). Never raises."""
    p = os.path.normcase(os.path.abspath(str(path)))
    try:
        st = os.stat(p)
        key = (p, st.st_mtime_ns, st.st_size)
    except OSError:
        return Trust(status="unknown", method="error")
    with _lock:
        hit = _cache.get(key)
        if hit is not None:
            _cache.move_to_end(key)
            return hit
        fn = _verifier
    try:
        t = _from_result(fn(p) or {})
    except Exception:
        log.debug("verifier failed for %s", p, exc_info=True)
        t = Trust(status="unknown", method="error")
    with _lock:
        _cache[key] = t
        while len(_cache) > CACHE_MAX:
            _cache.popitem(last=False)
    return t


__all__ = ["Trust", "check", "set_verifier", "clear_cache", "is_microsoft"]
