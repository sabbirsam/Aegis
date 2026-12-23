"""Notification-area (system tray) icon, like Windows Security's: shows protection status at a glance and keeps
Aegis running when its window is closed. Plain Win32 through ctypes; runs on its own thread with its own message
loop. Left click opens the window; right click shows Open / Quick scan / Exit.
"""
from __future__ import annotations

import ctypes
import logging
import os
import threading
from ctypes import wintypes
from pathlib import Path
from typing import Callable

log = logging.getLogger("aegis.tray")

IMG = Path(__file__).resolve().parent / "ui" / "img"
STATES = {  # status state -> (icon file, tooltip)
    "protected": ("tray-ok.ico", "Aegis Shield: protected"),
    "attention": ("tray-warn.ico", "Aegis Shield: needs attention"),
    "threat": ("tray-bad.ico", "Aegis Shield: action needed"),
    "off": ("tray-off.ico", "Aegis Shield: real-time protection is off"),
}

WM_DESTROY, WM_CLOSE, WM_COMMAND, WM_TIMER, WM_NULL = 0x0002, 0x0010, 0x0111, 0x0113, 0x0000
WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_CONTEXTMENU = 0x0202, 0x0203, 0x0205, 0x007B
WM_APP_TRAY = 0x8000 + 1
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO, NIF_SHOWTIP = 0x1, 0x2, 0x4, 0x10, 0x80
NIIF_INFO, NIIF_WARNING = 0x1, 0x2
ID_OPEN, ID_SCAN, ID_EXIT = 1001, 1002, 1003

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH), ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR)]


class GUID(ctypes.Structure):
    _fields_ = [("a", ctypes.c_ulong), ("b", ctypes.c_ushort), ("c", ctypes.c_ushort), ("d", ctypes.c_ubyte * 8)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT), ("uFlags", wintypes.UINT),
                ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HICON), ("szTip", wintypes.WCHAR * 128),
                ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD), ("szInfo", wintypes.WCHAR * 256),
                ("uTimeoutOrVersion", wintypes.UINT), ("szInfoTitle", wintypes.WCHAR * 64),
                ("dwInfoFlags", wintypes.DWORD), ("guidItem", GUID), ("hBalloonIcon", wintypes.HICON)]


def _api():
    u32, s32, k32 = ctypes.windll.user32, ctypes.windll.shell32, ctypes.windll.kernel32
    u32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u32.DefWindowProcW.restype = LRESULT
    u32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int,
                                    ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU,
                                    wintypes.HINSTANCE, wintypes.LPVOID]
    u32.CreateWindowExW.restype = wintypes.HWND
    u32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int,
                               wintypes.UINT]
    u32.LoadImageW.restype = wintypes.HANDLE
    u32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                   wintypes.HWND, wintypes.LPVOID]
    u32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u32.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, wintypes.LPVOID]
    u32.DestroyIcon.argtypes = [wintypes.HICON]
    s32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    k32.GetModuleHandleW.restype = wintypes.HMODULE
    return u32, s32, k32


class Tray:
    def __init__(self, status: Callable[[], str], on_open: Callable[[], None], on_scan: Callable[[], None],
                 on_exit: Callable[[], None], refresh_s: float = 5.0):
        self.status, self.on_open, self.on_scan, self.on_exit = status, on_open, on_scan, on_exit
        self.refresh_ms = int(refresh_s * 1000)
        self.hwnd = None
        self.state: str | None = None
        self._icons: dict[str, int] = {}
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._proc = WNDPROC(self._wndproc)  # keep a reference: the window calls it

    # ---- public
    def start(self) -> bool:
        if os.name != "nt" or self._thread is not None:
            return False
        self._thread = threading.Thread(target=self._run, name="aegis-tray", daemon=True)
        self._thread.start()
        self._ready.wait(5)
        return self.hwnd is not None

    def stop(self) -> None:
        if self.hwnd:
            ctypes.windll.user32.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)

    def notify(self, title: str, message: str, warning: bool = False) -> None:
        """Balloon / Windows notification from the tray icon."""
        if not self.hwnd:
            return
        nid = self._nid(NIF_INFO)
        nid.szInfoTitle = title[:63]
        nid.szInfo = message[:255]
        nid.dwInfoFlags = NIIF_WARNING if warning else NIIF_INFO
        ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    # ---- internals
    def _icon(self, state: str) -> int:
        if state not in self._icons:
            u32 = ctypes.windll.user32
            size = u32.GetSystemMetrics(49) or 16  # SM_CXSMICON (follows display scaling)
            self._icons[state] = u32.LoadImageW(None, str(IMG / STATES[state][0]), 1, size, size, 0x10) or 0
        return self._icons[state]

    def _nid(self, flags: int) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd, nid.uID, nid.uFlags = self.hwnd, 1, flags
        return nid

    def _apply(self, state: str, op: int = NIM_MODIFY) -> None:
        state = state if state in STATES else "attention"
        nid = self._nid(NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP)
        nid.uCallbackMessage = WM_APP_TRAY
        nid.hIcon = self._icon(state)
        nid.szTip = STATES[state][1]
        if ctypes.windll.shell32.Shell_NotifyIconW(op, ctypes.byref(nid)) or op == NIM_MODIFY:
            self.state = state

    def _refresh(self) -> None:
        try:
            st = self.status()
        except Exception:
            st = "attention"
        if st != self.state:
            self._apply(st)

    def _menu(self) -> None:
        u32 = ctypes.windll.user32
        m = u32.CreatePopupMenu()
        u32.AppendMenuW(m, 0, ID_OPEN, "Open Aegis Shield")
        u32.AppendMenuW(m, 0, ID_SCAN, "Run quick scan")
        u32.AppendMenuW(m, 0x800, 0, None)  # separator
        u32.AppendMenuW(m, 0, ID_EXIT, "Exit (turns protection off)")
        u32.SetMenuDefaultItem(m, ID_OPEN, 0)
        pt = wintypes.POINT()
        u32.GetCursorPos(ctypes.byref(pt))
        u32.SetForegroundWindow(self.hwnd)
        cmd = u32.TrackPopupMenu(m, 0x0100 | 0x0002, pt.x, pt.y, 0, self.hwnd, None)  # RETURNCMD | RIGHTBUTTON
        u32.PostMessageW(self.hwnd, WM_NULL, 0, 0)
        u32.DestroyMenu(m)
        self._command(cmd)

    def _command(self, cmd: int) -> None:
        fn = {ID_OPEN: self.on_open, ID_SCAN: self.on_scan, ID_EXIT: self.on_exit}.get(cmd)
        if fn:
            threading.Thread(target=self._safe, args=(fn,), daemon=True).start()

    @staticmethod
    def _safe(fn) -> None:
        try:
            fn()
        except Exception:
            log.exception("tray action failed")

    def _wndproc(self, hwnd, msg, wparam, lparam):
        u32 = ctypes.windll.user32
        try:
            if msg == WM_APP_TRAY:
                ev = lparam & 0xFFFF
                if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self._command(ID_OPEN)
                elif ev in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    self._menu()
                return 0
            if msg == WM_TIMER:
                self._refresh()
                return 0
            if msg == self._taskbar_created:  # Explorer restarted: add the icon again
                self._apply(self.state or "attention", NIM_ADD)
                return 0
            if msg == WM_CLOSE:
                ctypes.windll.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid(0)))
                u32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                u32.PostQuitMessage(0)
                return 0
        except Exception:
            log.exception("tray message %s failed", msg)
        return u32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _run(self) -> None:
        try:
            u32, _s32, k32 = _api()
            hinst = k32.GetModuleHandleW(None)
            wc = WNDCLASSW()
            wc.lpfnWndProc = self._proc
            wc.hInstance = hinst
            wc.lpszClassName = "AegisShieldTray"
            u32.RegisterClassW(ctypes.byref(wc))
            self._taskbar_created = u32.RegisterWindowMessageW("TaskbarCreated")
            self.hwnd = u32.CreateWindowExW(0, "AegisShieldTray", "Aegis Shield tray", 0, 0, 0, 0, 0, None, None,
                                            hinst, None)
            if not self.hwnd:
                raise OSError("CreateWindowExW failed")
            try:
                first = self.status()
            except Exception:
                first = "attention"
            self._apply(first, NIM_ADD)
            u32.SetTimer(self.hwnd, 1, self.refresh_ms, None)
        except Exception:
            log.exception("tray icon unavailable")
            self.hwnd = None
            self._ready.set()
            return
        self._ready.set()
        msg = wintypes.MSG()
        while u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            u32.TranslateMessage(ctypes.byref(msg))
            u32.DispatchMessageW(ctypes.byref(msg))
        self.hwnd = None
