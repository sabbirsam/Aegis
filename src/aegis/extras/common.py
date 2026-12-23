"""Shared helpers for the extras: errors, DPAPI, admin check, command runner, path checks."""
from __future__ import annotations

import os
import stat
import subprocess
from typing import Any, Callable

from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from ..tools.common import is_admin  # noqa: F401  (re-exported)


class ExtraError(Exception):
    """Expected, user-presentable failure. Rendered as ``{error, message}`` JSON."""

    def __init__(self, status: int, code: str, message: str, **extra: Any):
        super().__init__(message)
        self.status, self.code, self.message, self.extra = status, code, message, extra


def needs_admin() -> ExtraError:
    return ExtraError(403, "needs_admin", "Administrator rights are required for this. "
                                          "Restart Aegis Shield as administrator.")


class ExtraRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handler(request):
            try:
                return await original(request)
            except ExtraError as e:
                return JSONResponse({"error": e.code, "code": e.code, "message": e.message,
                                     "detail": e.message, **e.extra}, status_code=e.status)
        return handler


# ----------------------------------------------------------------------------- DPAPI
class Dpapi:
    """Windows DPAPI for the current user. Fails closed: never falls back to plain text."""

    def protect(self, data: bytes) -> bytes:
        return self._call("CryptProtectData", data)

    def unprotect(self, data: bytes) -> bytes:
        return self._call("CryptUnprotectData", data)

    @staticmethod
    def _call(name: str, data: bytes) -> bytes:
        if os.name != "nt":
            raise OSError("DPAPI is only available on Windows")
        import ctypes
        from ctypes import wintypes

        class Blob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.c_void_p)]

        buf = ctypes.create_string_buffer(data, len(data))
        src = Blob(len(data), ctypes.cast(buf, ctypes.c_void_p))
        out = Blob()
        fn = getattr(ctypes.WinDLL("crypt32", use_last_error=True), name)
        # flag 0x1 = CRYPTPROTECT_UI_FORBIDDEN
        if not fn(ctypes.byref(src), None, None, None, None, 0x1, ctypes.byref(out)):
            raise OSError(ctypes.get_last_error(), f"{name} failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            free = ctypes.WinDLL("kernel32").LocalFree
            free.argtypes = [ctypes.c_void_p]
            free(out.pbData)


# ----------------------------------------------------------------------------- commands
Runner = Callable[..., "tuple[int, str]"]


def run_utf8(args: list[str], timeout: float = 60.0) -> tuple[int, str]:
    """Run a command without a window; (returncode, stdout). Never raises."""
    kwargs: dict[str, Any] = {"capture_output": True, "timeout": timeout, "stdin": subprocess.DEVNULL}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(args, **kwargs)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def powershell(runner: Runner, script: str, timeout: float = 60.0) -> tuple[int, str]:
    pre = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; "
    return runner(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", pre + script], timeout)


# ----------------------------------------------------------------------------- paths
def is_link(st: os.stat_result) -> bool:
    """Symlink or Windows reparse point (junction): never followed."""
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


def is_under(path: str, root: str) -> bool:
    p, r = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(root))
    return p == r or p.startswith(r.rstrip("\\/") + os.sep)


def local_path(raw: Any) -> str:
    """Validate a user supplied local path (no UNC/device paths, '..' or alternate streams)."""
    bad = ExtraError(422, "bad_path", "Use a full local folder path such as C:\\Users\\Name\\Documents.")
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 1024 or "\x00" in raw:
        raise bad
    p = raw.strip()
    if p.startswith(("\\\\", "//")) or ".." in p.replace("\\", "/").split("/"):
        raise bad
    if not os.path.isabs(p) or any(c in p for c in '*?<>|"') or (os.name == "nt" and ":" in p[2:]):
        raise bad
    return os.path.normpath(p)


def int_setting(value: Any, lo: int, hi: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not lo <= value <= hi:
        raise ExtraError(422, "invalid_settings", f"{name} must be a number from {lo} to {hi}.")
    return int(value)
