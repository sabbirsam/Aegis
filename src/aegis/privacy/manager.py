"""Tor process lifecycle and the status the UI shows."""
from __future__ import annotations

import collections
import logging
import os
import re
import socket
import subprocess
import threading
from pathlib import Path

from . import PrivacyError, tor, vpn
from .countries import COUNTRIES
from .proxy import SystemProxy

log = logging.getLogger("aegis.privacy")

BOOTSTRAP_TIMEOUT = 150
_BOOT = re.compile(r"Bootstrapped (\d+)%")

NOTES = [
    "Tor is slower than a normal connection, especially for video and large downloads.",
    "Only programs that use the Windows proxy, or that you point at the SOCKS port, go through Tor. "
    "Games, many apps and all UDP traffic (including some browser video calls) still use your real connection.",
    "Plain http:// pages do not load while the system proxy is on; https:// pages do.",
    "Some websites block or challenge visitors coming from Tor.",
    "Choosing a country limits the available exits: it can be slower, less private, or fail to connect.",
    "Tor hides your IP address. It does not block malware or phishing, and it does not make you anonymous "
    "if you sign in to your accounts or your browser is identifiable. For that use Tor Browser.",
    "The download is checked against torproject.org's SHA-256 list; its PGP signature is not verified.",
]


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _exit_info(http_port: int) -> dict:
    import httpx
    with httpx.Client(proxy=f"http://127.0.0.1:{http_port}", timeout=30.0, trust_env=False) as c:
        d = c.get("https://check.torproject.org/api/ip").json()
    return {"ip": str(d.get("IP", "")), "is_tor": bool(d.get("IsTor"))}


def _spawn(fn) -> None:
    threading.Thread(target=fn, name="aegis-privacy", daemon=True).start()


class PrivacyManager:
    def __init__(self, core, *, base_dir: Path | None = None, popen=subprocess.Popen, proxy: SystemProxy | None = None,
                 fetch=tor.http_fetch, exit_info=_exit_info, port_free=_port_free, spawn=_spawn,
                 vpn_detect=vpn.detect, timeout: float = BOOTSTRAP_TIMEOUT):
        self.core = core
        self.base = Path(base_dir or core.data_dir / "privacy")
        self.root = self.base / "tor"
        self.proxy = proxy or SystemProxy(self.base / "proxy_backup.json")
        self.popen, self.fetch, self.exit_info, self.port_free = popen, fetch, exit_info, port_free
        self.spawn, self.vpn_detect, self.timeout = spawn, vpn_detect, timeout
        self._lock = threading.RLock()
        self._proc = None
        self._timer: threading.Timer | None = None
        self._installing = False
        self._log: collections.deque[str] = collections.deque(maxlen=20)
        self._reset()

    def _reset(self, error: str = "") -> None:
        self.state = "error" if error else "disconnected"
        self.error = error
        self.bootstrap = 0
        self.country = ""
        self.want_proxy = False
        self.exit_ip = self.exit_country = ""
        self.is_tor: bool | None = None

    def _setting(self, key: str, default):
        return self.core.settings.get(f"privacy.{key}", default)

    @property
    def ports(self) -> tuple[int, int]:
        return int(self._setting("socks_port", 9150)), int(self._setting("http_port", 9151))

    def installed(self) -> bool:
        return tor.tor_exe(self.root).is_file()

    def version(self) -> str:
        try:
            return (self.root / "VERSION").read_text("utf-8").strip()
        except OSError:
            return ""

    def _publish(self, message: str, level: str = "info") -> None:
        self.core.bus.publish("privacy.state", {"state": self.state, "title": "Privacy connection",
                                                "message": message, "level": level})

    def status(self) -> dict:
        socks, http = self.ports
        with self._lock:
            state = "installing" if self._installing else self.state
            if state == "disconnected" and not self.installed():
                state = "not_installed"
            return {"state": state, "installed": self.installed(), "version": self.version(),
                    "bootstrap": self.bootstrap, "country": self.country,
                    "system_proxy": self.proxy.pending(), "system_proxy_requested": self.want_proxy,
                    "system_proxy_supported": self.proxy.supported,
                    "socks": f"127.0.0.1:{socks}", "http_proxy": f"127.0.0.1:{http}",
                    "exit_ip": self.exit_ip, "exit_country": self.exit_country,
                    "exit_country_name": COUNTRIES.get(self.exit_country, ""), "is_tor": self.is_tor,
                    "error": self.error, "notes": list(NOTES), "vpn": self.vpn_detect()}

    # ------------------------------------------------------------------ install
    def install(self) -> dict:
        """Runs only on an explicit user click (POST /privacy/install)."""
        with self._lock:
            if self._installing:
                return {"ok": True, "state": "installing"}
            if self._proc is not None:
                raise PrivacyError(409, "connected", "Disconnect before reinstalling Tor.")
            self._installing = True
            self.error = ""
        self.spawn(self._do_install)
        return {"ok": True, "state": "installing"}

    def _do_install(self) -> None:
        try:
            self.base.mkdir(parents=True, exist_ok=True)
            version = tor.install(self.root, self.fetch, str(self._setting("bundle_url", "") or ""))
            with self._lock:
                self._installing = False
                self._reset()
            self.core.db.log_event("info", "privacy", "Tor installed", {"version": version})
            self._publish(f"Tor {version} is installed.", "ok")
        except Exception as exc:
            message = exc.message if isinstance(exc, PrivacyError) else "The download failed. Check your connection."
            log.warning("tor install failed: %r", exc)
            with self._lock:
                self._installing = False
                self._reset(message)
            self.core.db.log_event("warning", "privacy", "Tor install failed", {"error": message})
            self._publish(message, "bad")

    # ------------------------------------------------------------------ connect / disconnect
    def connect(self, country: str = "", system_proxy: bool = False) -> dict:
        country = str(country or "").lower()
        if country and country not in COUNTRIES:
            raise PrivacyError(422, "invalid_country", "Choose a country from the list.")
        if not isinstance(system_proxy, bool):
            raise PrivacyError(422, "invalid_request", "system_proxy must be true or false.")
        if system_proxy and not self.proxy.supported:
            raise PrivacyError(422, "unsupported", "The system proxy can only be set on Windows.")
        if not self.installed():
            raise PrivacyError(409, "not_installed", "Install Tor first.")
        self.disconnect(quiet=True)
        with self._lock:
            if self._installing or self._proc is not None:
                raise PrivacyError(409, "busy", "Tor is busy. Try again in a moment.")
            socks, http = self.ports
            for p in (socks, http):
                if not self.port_free(p):
                    raise PrivacyError(409, "port_in_use", f"Port {p} is already in use. Close Tor Browser or "
                                                           "other Tor programs and try again.")
            state_dir = self.base / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            torrc = self.base / "torrc"
            torrc.write_text(tor.build_torrc(self.root, state_dir, country=country, socks_port=socks,
                                             http_port=http, owner_pid=os.getpid()), "utf-8")
            exe = tor.tor_exe(self.root)
            self._reset()
            try:
                proc = self.popen([str(exe), "-f", str(torrc)], cwd=str(exe.parent), stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  creationflags=0x08000000 if os.name == "nt" else 0)
            except OSError:
                self._reset("Windows could not start tor.exe. Security software may have blocked it.")
                raise PrivacyError(500, "start_failed", self.error)
            self._proc = proc
            self.state, self.country, self.want_proxy = "connecting", country, system_proxy
            self._log.clear()
            self._timer = threading.Timer(self.timeout, self._on_timeout, args=(proc,))
            self._timer.daemon = True
            self._timer.start()
        self.core.db.log_event("info", "privacy", "Tor connection started",
                               {"country": country, "system_proxy": system_proxy})
        self._publish("Connecting to the Tor network.")
        self.spawn(lambda: self._watch(proc))
        return {"ok": True, "state": "connecting"}

    def _watch(self, proc) -> None:
        for raw in iter(proc.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").strip()
            self._log.append(line)
            m = _BOOT.search(line)
            if not m:
                continue
            with self._lock:
                if proc is not self._proc:
                    return
                self.bootstrap = int(m.group(1))
                ready = self.bootstrap >= 100 and self.state == "connecting"
            if ready:
                self._on_ready(proc)
        # EOF: tor exited. Intentional disconnects have already cleared self._proc.
        with self._lock:
            if proc is not self._proc:
                return
            log.warning("tor exited unexpectedly: %s", " | ".join(list(self._log)[-5:]))
            self._teardown("Tor stopped unexpectedly. Your normal connection settings were restored.")
        self._publish(self.error, "bad")

    def _on_ready(self, proc) -> None:
        socks, http = self.ports
        with self._lock:
            if proc is not self._proc:
                return
            if self._timer:
                self._timer.cancel()
            if self.want_proxy:  # only now, so the internet keeps working while Tor starts
                try:
                    self.proxy.enable(http, socks)
                    self.core.db.log_event("info", "privacy", "System proxy set to Tor", {})
                except Exception:
                    log.exception("could not set the system proxy")
                    self.error = "Connected, but Windows did not accept the proxy settings."
            self.state = "connected"
        self.refresh_exit(proc)
        self._publish("Connected through Tor.", "ok")

    def refresh_exit(self, proc=None) -> None:
        try:
            info = self.exit_info(self.ports[1])
        except Exception as exc:
            log.info("exit IP check failed: %r", exc)
            return
        with self._lock:
            if proc is not None and proc is not self._proc:
                return
            self.exit_ip, self.is_tor = info["ip"], info["is_tor"]
            self.exit_country = tor.geoip_country(self.root, self.exit_ip)

    def _on_timeout(self, proc) -> None:
        with self._lock:
            if proc is not self._proc or self.state != "connecting":
                return
            where = " Try another country or Automatic." if self.country else " Your network may block Tor."
            self._teardown("Could not connect to Tor in time." + where)
        self._publish(self.error, "bad")

    def _teardown(self, error: str = "") -> None:
        """Caller holds the lock. Proxy first, so the PC is never left pointing at a dead port."""
        proc, self._proc = self._proc, None
        if self._timer:
            self._timer.cancel()
            self._timer = None
        try:
            if self.proxy.restore():
                self.core.db.log_event("info", "privacy", "System proxy restored", {})
        except Exception:
            log.exception("proxy restore failed")
            error = "Windows proxy settings could not be restored. Turn the proxy off in Windows Settings."
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
        self._reset(error)

    def disconnect(self, quiet: bool = False) -> dict:
        with self._lock:
            had = self._proc is not None or self.proxy.pending()
            self._teardown()
        if had and not quiet:
            self.core.db.log_event("info", "privacy", "Tor disconnected", {})
            self._publish("Disconnected. Your normal connection is back.")
        return {"ok": True, "state": "disconnected"}

    # ------------------------------------------------------------------ app lifecycle
    def start(self) -> None:
        """App start: undo a proxy left over from a crash or power cut."""
        try:
            if self.proxy.restore():
                self.core.db.log_event("warning", "privacy", "System proxy restored after an unclean shutdown", {})
                self._publish("Windows proxy settings were restored after an unclean shutdown.", "warn")
        except Exception:
            log.exception("proxy restore at start failed")

    def stop(self) -> None:
        self.disconnect(quiet=True)

    def open_vpn(self, client_id: str) -> dict:
        return vpn.open_client(client_id, self.vpn_detect(), self.popen)
