"""Aegis Shield entry point.

    python -m aegis                 start core + API + window
    python -m aegis --headless      service-like: no window, quiet
    python -m aegis --no-window     start and print the local URL (open it in a browser yourself)
    python -m aegis --scan PATH     one-shot custom scan, JSON result, exit 1 if threats were found
    python -m aegis --selftest      end-to-end self test with built-in test payloads, prints PASS/FAIL JSON
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import shutil
import signal
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import __version__

log = logging.getLogger("aegis")
_MUTEX = None  # keep the handle alive for the process lifetime


def _fix_stdio() -> bool:
    """Windowed PyInstaller builds have no stdout/stderr; give libraries something to write to."""
    had_console = sys.stdout is not None
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")
    return had_console


def _setup_logging(verbose: bool = False) -> None:
    handlers: list[logging.Handler] = []
    try:
        from .config import data_dir
        handlers.append(logging.FileHandler(data_dir() / "aegis.log", encoding="utf-8"))
    except Exception:
        pass
    if not handlers:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def _single_instance() -> bool:
    """True if we are the only instance (named mutex). Non-Windows: always True."""
    global _MUTEX
    if os.name != "nt":
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.CreateMutexW.restype = ctypes.c_void_p
        _MUTEX = k32.CreateMutexW(None, False, "Local\\AegisShield.SingleInstance")
        return ctypes.get_last_error() != 183 and k32.GetLastError() != 183  # ERROR_ALREADY_EXISTS
    except Exception:
        return True


def _msgbox(text: str) -> None:
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, "Aegis Shield", 0x40)
    except Exception:
        pass


# ----------------------------------------------------------------------------- selftest
def selftest(out_file: str | None = None) -> int:
    os.environ["AEGIS_NO_DEFENDER_SYNC"] = "1"  # the self test must not change Defender's settings
    from .service import selftest_payloads
    checks: dict[str, object] = {}
    tmp = Path(tempfile.mkdtemp(prefix="aegis-selftest-"))
    old_env = {k: os.environ.get(k) for k in ("AEGIS_DATA_DIR", "AEGIS_NO_TOAST")}
    os.environ["AEGIS_DATA_DIR"] = str(tmp / "data")
    os.environ["AEGIS_NO_TOAST"] = "1"
    core = None
    ok = False
    try:
        from .service import AegisCore
        core = AegisCore()
        pl = selftest_payloads()
        tree = tmp / "tree"
        tree.mkdir()
        (tree / "hash_probe.bin").write_bytes(pl["hash"])
        (tree / "pattern_probe.bin").write_bytes(pl["pattern"])
        (tree / "benign.txt").write_text("Hello from Aegis Shield self test.\n" * 20)
        checks["modules_ok"] = not core.errors
        checks["signatures_loaded"] = core.sigdb is not None and core.sigdb.rule_count > 0
        sid = core.scanner.start("custom", [str(tree)])
        checks["scan_finished"] = core.scanner.wait(sid, 60)
        st = core.scanner.get_status(sid) or {}
        dets = core.list_detections(scan_id=sid)
        checks["files_scanned"] = st.get("files_scanned")
        checks["detected"] = len(dets) == 2 and all(d["verdict"] == "MALICIOUS" for d in dets)
        checks["benign_untouched"] = (tree / "benign.txt").exists()
        checks["auto_quarantined"] = (not (tree / "hash_probe.bin").exists()
                                      and not (tree / "pattern_probe.bin").exists())
        items = core.quarantine.list()
        checks["quarantine_items"] = len(items)
        by_path = {Path(i["orig_path"]).name: i for i in items}
        if "hash_probe.bin" in by_path:
            dest = tmp / "restored" / "elsewhere.bin"
            out = core.quarantine.restore(by_path["hash_probe.bin"]["id"], str(dest))
            checks["restored_elsewhere"] = Path(out) == dest and dest.read_bytes() == pl["hash"]
        if "pattern_probe.bin" in by_path:
            qid = by_path["pattern_probe.bin"]["id"]
            core.quarantine.delete(qid)
            checks["deleted"] = (not (core.quarantine.vault / f"{qid}.qvt").exists()
                                 and not any(i["id"] == qid for i in core.quarantine.list()))
        events = core.db.query("SELECT COUNT(*) AS n FROM events WHERE module='quarantine'")[0]["n"]
        checks["audit_events"] = events >= 3
        ok = all(v for k, v in checks.items() if isinstance(v, bool)) and checks.get("quarantine_items") == 2
    except Exception as exc:  # report, never crash
        checks["error"] = repr(exc)
    finally:
        try:
            if core:
                core.close()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    text = json.dumps({"result": "PASS" if ok else "FAIL", "version": __version__, "checks": checks})
    if out_file:  # windowed builds have no console: let callers read the result from a file
        try:
            Path(out_file).write_text(text, "utf-8")
        except OSError:
            pass
    try:
        print(text)
    except OSError:  # invalid stdout handle in a windowed process
        pass
    return 0 if ok else 1


# ----------------------------------------------------------------------------- CLI scan
def cli_scan(path: str) -> int:
    p = os.path.abspath(path)
    if not os.path.exists(p):
        print(json.dumps({"error": "path does not exist", "path": p}))
        return 2
    from .service import AegisCore
    core = AegisCore()
    try:
        sid = core.scanner.start("custom", [p])
        core.scanner.wait(sid)
        st = core.scanner.get_status(sid) or {}
        dets = core.list_detections(scan_id=sid)
        print(json.dumps({"scan_id": sid, "status": st.get("status"), "files_scanned": st.get("files_scanned"),
                          "threats": len(dets), "detections": [
                              {k: d[k] for k in ("path", "verdict", "score", "threat_name", "action", "reasons")}
                              for d in dets]}, indent=2))
        return 1 if dets else 0
    finally:
        core.close()


# ----------------------------------------------------------------------------- app
class JsApi:
    """Exposed to the page as window.pywebview.api."""

    def pick_paths(self):
        try:
            import webview
            win = webview.windows[0]
            kind = getattr(getattr(webview, "FileDialog", None), "FOLDER", None) or webview.FOLDER_DIALOG
            res = win.create_file_dialog(kind, allow_multiple=True)
            return [str(x) for x in (res or [])]
        except Exception:
            return []

    def _win(self):
        import webview
        return webview.windows[0]

    def minimize(self):
        try:
            self._win().minimize()
        except Exception:
            pass

    def toggle_maximize(self):
        try:
            w = self._win()
            if getattr(self, "_maxed", False):
                w.restore()
            else:
                w.maximize()
            self._maxed = not getattr(self, "_maxed", False)
            return self._maxed
        except Exception:
            return False

    def close(self):
        """The window's X: keep protecting from the tray (like other antivirus); Exit is in the tray menu."""
        try:
            if _TRAY.get("tray") is not None:
                _hide_window()
                _hint_tray_once()
            else:
                self._win().destroy()
        except Exception:
            pass

    def is_frameless(self):
        return True

    def open_url(self, url):
        """Open an https link in the user's default browser (never inside the app window)."""
        try:
            from urllib.parse import urlsplit
            u = urlsplit(str(url))
            if u.scheme != "https" or not u.netloc:
                return False
            import webbrowser
            return bool(webbrowser.open(u.geturl(), new=2))
        except Exception:
            return False


def _bind(port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    return s


_TRAY: dict = {}


def _hint_tray_once() -> None:
    t = _TRAY.get("tray")
    if t is not None and not _TRAY.get("hinted"):
        _TRAY["hinted"] = True
        t.notify("Aegis Shield is still protecting your PC",
                 "It keeps running in the notification area. Right-click the shield icon to exit.")


def _tray_state(core) -> str:
    try:
        if not core.module_enabled("realtime"):
            return "off"
        return core.status().get("state") or "attention"
    except Exception:
        return "attention"


def _own_window_handle():
    """HWND of our visible-or-hidden top-level "Aegis Shield" window (pure Win32, safe from any thread)."""
    import ctypes
    from ctypes import wintypes
    u32 = ctypes.windll.user32
    pid = os.getpid()
    found = []
    PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(hwnd, _):
        owner = wintypes.DWORD()
        u32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid:
            buf = ctypes.create_unicode_buffer(256)
            u32.GetWindowTextW(hwnd, buf, 256)
            if buf.value == "Aegis Shield":
                found.append(hwnd)
                return False
        return True
    u32.EnumWindows(PROC(cb), 0)
    return found[0] if found else None


def _hide_window() -> None:
    """Hide to the tray with Win32 (safe from any thread, never waits for the GUI thread)."""
    try:
        import ctypes
        hwnd = _own_window_handle()
        if hwnd:
            ctypes.windll.user32.ShowWindowAsync(hwnd, 0)  # SW_HIDE
    except Exception:
        log.debug("could not hide the window", exc_info=True)


def _close_window() -> None:
    try:
        import ctypes
        hwnd = _own_window_handle()
        if hwnd:
            ctypes.windll.user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE (asynchronous)
    except Exception:
        log.debug("could not close the window", exc_info=True)


def _bring_to_front() -> None:
    """Show the window (restored only if minimized, never un-maximized) and give it focus.

    Runs on its own thread with a time limit. Note: pywebview's on_top setter is not thread-safe on Windows
    (it set TopMost from a worker thread and froze the window), so only Invoke-safe calls and Win32 are used."""
    def work():
        # Win32 only (ctypes releases the GIL; the Async calls never wait for the GUI thread). Calling pywebview /
        # .NET from this thread can hold the GIL while waiting for the GUI thread, which freezes all of Aegis.
        try:
            import ctypes
            u32 = ctypes.windll.user32
            hwnd = _own_window_handle()
            if hwnd:
                if u32.IsIconic(hwnd):
                    u32.ShowWindowAsync(hwnd, 9)   # SW_RESTORE
                elif not u32.IsWindowVisible(hwnd):
                    u32.ShowWindowAsync(hwnd, 5)   # SW_SHOW (was hidden to the tray)
                u32.SetForegroundWindow(hwnd)
        except Exception:
            log.debug("could not bring the window forward", exc_info=True)
    t = threading.Thread(target=work, name="aegis-front", daemon=True)
    t.start()
    t.join(5)


def run_app(args) -> int:
    import uvicorn
    from .api.app import create_app
    from .service import AegisCore

    core = AegisCore()
    token = secrets.token_urlsafe(32)
    app = create_app(core, token)
    sock = _bind(args.port or 0)
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, log_level="warning", access_log=False,
                                           lifespan="off"))
    t = threading.Thread(target=lambda: server.run(sockets=[sock]), name="aegis-api", daemon=True)
    t.start()
    for _ in range(300):
        if server.started:
            break
        time.sleep(0.05)
    else:
        print("API failed to start", file=sys.stderr)
        return 1
    core.start()
    stop = threading.Event()
    from .shellscan import Inbox
    inbox = Inbox(core, show=_bring_to_front)
    inbox.start()
    tray = None
    if not (args.headless or args.no_window):
        from .tray import Tray

        def tray_scan():
            if core.scanner is not None and not core.scanner.active_ids():
                sid = core.scanner.start("quick")
                core.bus.publish("scan.requested", {"scan_id": sid, "paths": []})
            _bring_to_front()

        def tray_exit():
            _TRAY["exiting"] = True
            _close_window()  # the window's closing handler now lets it close; webview.start() then returns
            stop.set()

        tray = Tray(lambda: _tray_state(core), _bring_to_front, tray_scan, tray_exit)
        if tray.start():
            _TRAY["tray"] = tray
        else:
            tray = None
    url = f"http://127.0.0.1:{port}/?token={token}"

    def shutdown(*_):
        stop.set()
    for sig in (signal.SIGINT, getattr(signal, "SIGTERM", None), getattr(signal, "SIGBREAK", None)):
        if sig is not None:
            try:
                signal.signal(sig, shutdown)
            except (ValueError, OSError):
                pass

    try:
        if args.headless or args.no_window:
            if not args.headless:
                print(f"Aegis Shield {__version__} running. Open: {url}", flush=True)
            log.info("running headless on port %s", port)
            while not stop.wait(0.5):
                pass
        else:
            opened = False
            try:
                import webview
                win = webview.create_window("Aegis Shield", url, js_api=JsApi(), width=1280, height=800,
                                            min_size=(1100, 700), frameless=True, easy_drag=False,
                                            hidden=bool(args.tray and tray is not None))

                def on_closing():
                    # Alt+F4 or "Close window" on the taskbar: hide to the tray unless Exit was chosen there
                    if tray is not None and not _TRAY.get("exiting"):
                        threading.Thread(target=lambda: (_hide_window(), _hint_tray_once()), daemon=True).start()
                        return False
                    return True
                try:
                    win.events.closing += on_closing
                except Exception:
                    pass
                webview.start()  # blocks until the window is destroyed (Exit in the tray menu)
                opened = True
            except Exception:
                log.exception("native window unavailable; falling back to the default browser")
            if not opened:
                import webbrowser
                webbrowser.open(url)
                while not stop.wait(0.5):
                    pass
    finally:
        if tray is not None:
            tray.stop()
        inbox.stop()
        server.should_exit = True
        core.close()
        t.join(5)
    return 0


def parse_args(argv=None):
    ap = argparse.ArgumentParser(prog="aegis", description="Aegis Shield antivirus")
    ap.add_argument("--no-window", action="store_true", help="run core and API, print the URL, no window")
    ap.add_argument("--headless", action="store_true", help="service-like mode: no window, no console output")
    ap.add_argument("--port", type=int, default=0, help="API port on 127.0.0.1 (default: random)")
    ap.add_argument("--scan", metavar="PATH", help="one-shot scan of PATH, JSON result, exit 1 if threats found")
    ap.add_argument("--tray", action="store_true", help="start in the notification area without opening the window")
    ap.add_argument("--scan-path", metavar="PATH", action="append",
                    help="scan PATH in the running app (Explorer \"Scan with Aegis Shield\"); starts the app if needed")
    ap.add_argument("--selftest", action="store_true", help="run the built-in self test and print PASS/FAIL JSON")
    ap.add_argument("--out", metavar="FILE", help="with --selftest: also write the JSON result to FILE")
    ap.add_argument("--version", action="version", version=f"Aegis Shield {__version__}")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    had_console = _fix_stdio()
    args = parse_args(argv)
    if args.selftest:
        return selftest(args.out)
    _setup_logging()
    if args.scan:
        return cli_scan(args.scan)
    if args.scan_path or not args.tray:
        try:  # we were started by the user's click: let the running Aegis take the foreground
            import ctypes
            ctypes.windll.user32.AllowSetForegroundWindow(-1)  # ASFW_ANY
        except Exception:
            pass
    if args.scan_path:
        from . import shellscan
        try:
            shellscan.submit(args.scan_path)
        except OSError:
            log.exception("could not queue the scan request")
        if not _single_instance():
            return 0  # the running app picks the request up and shows its window
    elif not _single_instance():
        msg = "Aegis Shield is already running."
        if args.headless:
            return 3
        if had_console:
            print(msg + " Showing its window.", file=sys.stderr)
        if not args.tray:
            from . import shellscan
            try:
                shellscan.submit_show()  # bring the running (maybe hidden) window forward
            except OSError:
                _msgbox(msg)
        return 0
    return run_app(args)


if __name__ == "__main__":
    raise SystemExit(main())
