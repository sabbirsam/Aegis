"""Windows (WinINET) system proxy: set it, and always be able to put it back.

The previous values are written to a backup file *before* anything is changed. ``restore()`` is run on
disconnect, when tor exits, on app stop and at the next app start, so a crash cannot lose them.
"""
from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path

log = logging.getLogger("aegis.privacy.proxy")

KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
REG_SZ, REG_DWORD = 1, 4
VALUES = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")


class WinRegistry:
    """HKCU Internet Settings."""

    def get(self, name: str):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY) as k:
                return winreg.QueryValueEx(k, name)  # (value, type)
        except FileNotFoundError:
            return None

    def set(self, name: str, value, kind: int) -> None:
        import winreg
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, kind, value)

    def delete(self, name: str) -> None:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
        except FileNotFoundError:
            pass

    def refresh(self) -> None:
        import ctypes
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH


def server_string(http_port: int, socks_port: int) -> str:
    # http/https go through Tor's CONNECT tunnel so names are resolved inside Tor. Plain http:// then
    # fails instead of leaking. SOCKS is for programs that only read the socks entry.
    return f"http=127.0.0.1:{http_port};https=127.0.0.1:{http_port};socks=127.0.0.1:{socks_port}"


class SystemProxy:
    def __init__(self, backup_path: Path, registry=None):
        self.backup_path = Path(backup_path)
        self.registry = registry if registry is not None else (WinRegistry() if os.name == "nt" else None)
        self._lock = threading.RLock()

    @property
    def supported(self) -> bool:
        return self.registry is not None

    def pending(self) -> bool:
        return self.backup_path.is_file()

    def enable(self, http_port: int, socks_port: int) -> None:
        with self._lock:
            ours = server_string(http_port, socks_port)
            if not self.pending():  # never overwrite the user's original with our own values
                previous = {n: list(v) if (v := self.registry.get(n)) is not None else None for n in VALUES}
                tmp = self.backup_path.with_suffix(".tmp")
                self.backup_path.parent.mkdir(parents=True, exist_ok=True)
                tmp.write_text(json.dumps({"ours": ours, "previous": previous}), "utf-8")
                os.replace(tmp, self.backup_path)
            try:
                self.registry.set("ProxyServer", ours, REG_SZ)
                self.registry.set("ProxyOverride", "localhost;127.*;<local>", REG_SZ)
                self.registry.delete("AutoConfigURL")
                self.registry.set("ProxyEnable", 1, REG_DWORD)
                self.registry.refresh()
            except Exception:
                self.restore()
                raise

    def restore(self) -> bool:
        """Put the previous settings back. Returns True if something was restored. Settings the user
        changed by hand after we set ours are left alone."""
        with self._lock:
            if not self.pending() or not self.supported:
                return False
            try:
                doc = json.loads(self.backup_path.read_text("utf-8"))
                previous, ours = doc["previous"], doc["ours"]
            except (OSError, ValueError, KeyError):
                log.error("proxy backup unreadable; turning the proxy off")
                cur = self.registry.get("ProxyServer")
                if cur and "127.0.0.1" in str(cur[0]):
                    self.registry.set("ProxyEnable", 0, REG_DWORD)
                    self.registry.refresh()
                self.backup_path.unlink(missing_ok=True)
                return True
            cur = self.registry.get("ProxyServer")
            saved = previous.get("ProxyServer")
            changed_by_user = cur is not None and cur[0] not in (ours, saved[0] if saved else None)
            if not changed_by_user:
                for name in VALUES:
                    old = previous.get(name)
                    if old is None:
                        if name == "ProxyEnable":
                            self.registry.set(name, 0, REG_DWORD)
                        else:
                            self.registry.delete(name)
                    else:
                        self.registry.set(name, old[0], old[1])
                self.registry.refresh()
            self.backup_path.unlink(missing_ok=True)
            return not changed_by_user
