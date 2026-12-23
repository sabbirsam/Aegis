"""Windows DPAPI (current user) through ctypes: CryptProtectData / CryptUnprotectData."""
from __future__ import annotations

import sys


class DPAPIError(RuntimeError):
    pass


def _crypt(data: bytes, protect_data: bool) -> bytes:
    if sys.platform != "win32":
        raise DPAPIError("API keys can only be stored on Windows: they are encrypted with Windows DPAPI.")
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buf = ctypes.create_string_buffer(data, len(data))
    src = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = BLOB()
    fn = crypt32.CryptProtectData if protect_data else crypt32.CryptUnprotectData
    # 0x1 = CRYPTPROTECT_UI_FORBIDDEN; no LOCAL_MACHINE flag, so the key is bound to this user
    if not fn(ctypes.byref(src), None, None, None, None, 0x1, ctypes.byref(out)):
        raise DPAPIError(f"Windows could not {'encrypt' if protect_data else 'decrypt'} the key "
                         f"(error {ctypes.get_last_error()}).")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def protect(data: bytes) -> bytes:
    return _crypt(data, True)


def unprotect(data: bytes) -> bytes:
    return _crypt(data, False)
