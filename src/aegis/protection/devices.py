"""Device guard: scan USB sticks and external drives when they are connected.

* Watches for new drive letters (polling, no driver). External = removable, or a fixed disk on a USB / FireWire /
  SD / MMC bus (external hard disks report as "fixed").
* ``devices.autoscan``: start a custom scan of the whole drive as soon as it appears.
* ``devices.block_programs``: until that scan has finished, every program started from the drive is suspended
  (not killed). Clean scan -> resumed. Threats -> they stay suspended and the user decides (stop them, release,
  quarantine, eject).
* Honest limit: without a kernel driver Aegis cannot stop other programs from opening files on the drive while it
  is scanned. It stops what spreads USB malware: running programs from it. Windows itself no longer runs
  autorun.inf from USB sticks.
* A drive the user excluded (Setup > Exclusions) or marked "always trust" (by volume serial) is not scanned.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable

from .realtime import _SafeLog, cfg, is_under, norm

MODULE = "devices"
DEFAULTS = {"devices.autoscan": True, "devices.block_programs": True, "devices.include_optical": False,
            "devices.poll_s": 2.0, "devices.trusted": []}
BUS_EXTERNAL = {4: "FireWire", 7: "USB", 12: "SD card", 13: "MMC"}


# ---------------------------------------------------------------------- Windows drive facts (best effort)
def _volume_info(root: str) -> tuple[str, str, str]:
    """(label, serial as hex, file system)."""
    try:
        import ctypes
        label, fs = ctypes.create_unicode_buffer(261), ctypes.create_unicode_buffer(261)
        serial = ctypes.c_uint32(0)
        if ctypes.windll.kernel32.GetVolumeInformationW(root, label, 261, ctypes.byref(serial), None, None, fs, 261):
            return label.value, f"{serial.value:08X}", fs.value
    except Exception:
        pass
    return "", "", ""


def _bus_type(letter: str) -> int | None:
    """STORAGE_BUS_TYPE of the disk behind a drive letter (IOCTL_STORAGE_QUERY_PROPERTY), or None."""
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = wintypes.HANDLE
        h = k32.CreateFileW(f"\\\\.\\{letter}:", 0, 3, None, 3, 0, None)  # no access rights needed for this query
        if h in (None, wintypes.HANDLE(-1).value):
            return None
        try:
            query = (ctypes.c_uint32 * 3)(0, 0, 0)  # PropertyId=StorageDeviceProperty, QueryType=Standard
            out = ctypes.create_string_buffer(1024)
            got = wintypes.DWORD(0)
            ok = k32.DeviceIoControl(wintypes.HANDLE(h), 0x2D1400, query, ctypes.sizeof(query), out, 1024,
                                     ctypes.byref(got), None)
            if not ok or got.value < 32:
                return None
            return int.from_bytes(out.raw[28:32], "little")  # STORAGE_DEVICE_DESCRIPTOR.BusType
        finally:
            k32.CloseHandle(wintypes.HANDLE(h))
    except Exception:
        return None


def list_drives() -> list[dict]:
    """Every drive letter with its type. ``external`` marks USB sticks, SD cards and external disks."""
    out = []
    try:
        import ctypes
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        get_type = ctypes.windll.kernel32.GetDriveTypeW
    except Exception:
        return out
    for i in range(26):
        if not mask & (1 << i):
            continue
        letter = chr(65 + i)
        root = f"{letter}:\\"
        t = get_type(root)
        kind = {2: "removable", 3: "fixed", 4: "network", 5: "optical", 6: "ramdisk"}.get(t)
        if kind is None:
            continue
        bus = _bus_type(letter) if kind in ("fixed", "removable") else None
        label, serial, fs = _volume_info(root) if kind != "network" else ("", "", "")
        total = None
        try:
            import shutil
            total = shutil.disk_usage(root).total
        except Exception:
            pass
        out.append({"root": root, "letter": letter, "kind": kind, "bus": BUS_EXTERNAL.get(bus or -1, ""),
                    "external": kind == "removable" or bus in BUS_EXTERNAL, "label": label, "serial": serial,
                    "fs": fs, "total": total, "ready": bool(fs) or kind == "network"})
    return out


class CachedDriveLister:
    """``list_drives`` asks each drive for its bus, label and size, which is real I/O on a USB stick in the
    middle of a copy. Ask again only when a drive letter appears or goes away, or every ``refresh_s``
    seconds (so a card inserted into an already-present reader is still noticed)."""

    def __init__(self, lister: Callable[[], list[dict]] = list_drives, refresh_s: float = 15.0,
                 mask_fn: Callable[[], int] | None = None, clock: Callable[[], float] = time.monotonic):
        self.lister, self.refresh_s, self.clock = lister, refresh_s, clock
        self.mask_fn = mask_fn or _logical_drives
        self._mask: int | None = None
        self._at = 0.0
        self._cache: list[dict] = []

    def __call__(self) -> list[dict]:
        mask = self.mask_fn()
        now = self.clock()
        if mask != self._mask or mask is None or now - self._at >= self.refresh_s:
            self._cache = self.lister()
            self._mask, self._at = mask, now
        return [dict(d) for d in self._cache]


def _logical_drives() -> int | None:
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetLogicalDrives())
    except Exception:
        return None


def eject_drive(root: str) -> bool:
    """Ask Windows to eject (same as "Eject" in Explorer). Fails when files on it are open."""
    import subprocess
    letter = root[:1].upper()
    ps = (f"$d=(New-Object -ComObject Shell.Application).Namespace(17).ParseName('{letter}:');"
          f"if($d){{$d.InvokeVerb('Eject')}}; Start-Sleep -Milliseconds 1500;"
          f"if(Test-Path '{letter}:\\'){{exit 1}}else{{exit 0}}")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True,
                           timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.returncode == 0
    except Exception:
        return False


# ---------------------------------------------------------------------- the guard
class DeviceGuard:
    def __init__(self, core: Any, *, drive_lister: Callable[[], list[dict]] | None = None, proc_api: Any = None,
                 ejector: Callable[[str], bool] | None = None, clock: Callable[[], float] = time.time):
        self.core = core
        self.settings = getattr(core, "settings", None)
        self.log = _SafeLog(core, MODULE)
        self.lister = drive_lister or CachedDriveLister()
        if proc_api is None:
            from .appcontrol import PsutilApi
            proc_api = PsutilApi()
        self.proc = proc_api
        self.ejector = ejector or eject_drive
        self.clock = clock
        self._lock = threading.RLock()
        self.drives: dict[str, dict] = {}        # root -> state
        self.pending: set[str] = set()           # roots whose programs are blocked until scanned
        self.blocked: dict[int, dict] = {}       # pid -> {pid, name, exe, root, ts}
        self._first = True
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- settings
    def _c(self, key: str) -> Any:
        return cfg(self.settings, key, DEFAULTS[key])

    def settings_view(self) -> dict:
        return {"autoscan": bool(self._c("devices.autoscan")), "block_programs": bool(self._c("devices.block_programs")),
                "include_optical": bool(self._c("devices.include_optical")),
                "trusted": [x for x in (self._c("devices.trusted") or []) if isinstance(x, dict)]}

    def update_settings(self, body: dict) -> dict:
        patch = {k: bool(body[k]) for k in ("autoscan", "block_programs", "include_optical") if k in body}
        if patch:
            self._put(patch)
            self.log("info", "Device protection settings changed", patch)
            if patch.get("block_programs") is False:
                for root in list(self.pending):
                    self.release(root)
        return self.settings_view()

    def _put(self, patch: dict) -> None:
        if isinstance(self.settings, dict):
            self.settings.setdefault("devices", {}).update(patch)
        else:
            self.settings.update({"devices": patch})

    def _trusted_serials(self) -> set[str]:
        return {str(x.get("serial", "")).upper() for x in self.settings_view()["trusted"] if x.get("serial")}

    # ---- state
    def _watched(self, d: dict) -> bool:
        return d.get("external") or (d.get("kind") == "optical" and self._c("devices.include_optical"))

    def view(self) -> dict:
        with self._lock:
            drives = [dict(v) for v in sorted(self.drives.values(), key=lambda x: x["root"])]
            blocked = [dict(b) for b in self.blocked.values()]
        return {"settings": self.settings_view(), "drives": drives, "blocked": blocked,
                "note": "Programs on a new drive are held until it is scanned. Without a kernel driver Aegis cannot "
                        "stop other programs from opening files on the drive during the scan."}

    def tick(self) -> None:
        """Detect arrivals and removals; hold programs started from drives that are still being scanned."""
        try:
            now = {d["root"]: d for d in self.lister()}
        except Exception as exc:
            self.log("warning", "Could not list drives", {"error": repr(exc)})
            return
        first, self._first = self._first, False
        with self._lock:
            gone = [r for r in self.drives if r not in now]
            for r in gone:
                st = self.drives.pop(r)
                self.pending.discard(r)
                for pid in [p for p, b in self.blocked.items() if b["root"] == r]:
                    self.blocked.pop(pid, None)
                if st.get("watched"):
                    self.log.publish("device.removed", {"root": r, "label": st.get("label", ""),
                                                        "title": "Drive removed", "message": r})
            new = [d for r, d in now.items() if r not in self.drives]
        for d in new:
            self._arrived(d, at_start=first)
        if self.pending:
            self._hold_programs()

    def _arrived(self, d: dict, at_start: bool) -> None:
        from ..engine.pipeline import is_excluded_path
        root = d["root"]
        watched = bool(self._watched(d))
        st = {**d, "watched": watched, "status": "internal" if not watched else "not_scanned", "scan_id": None,
              "threats": 0, "files": 0, "connected": self.clock(), "scanned_at": None}
        with self._lock:
            self.drives[root] = st
        if not watched:
            return
        name = f"{root} {d.get('label') or ''}".strip()
        if is_excluded_path(root, self.settings):
            st["status"] = "excluded"
        elif d.get("serial") and d["serial"].upper() in self._trusted_serials():
            st["status"] = "trusted"
        elif not at_start and d.get("ready", True) and self._c("devices.autoscan"):
            self.scan(root, reason="connected")
            return
        if not at_start:
            self.log.publish("device.connected", {"root": root, "label": d.get("label", ""), "status": st["status"],
                                                  "title": "Drive connected", "message": name, "level": "info"})

    # ---- scanning
    def scan(self, root: str, reason: str = "user") -> dict:
        root = self._root(root)
        with self._lock:
            st = self.drives.get(root)
            if st is None:
                raise KeyError(root)
            if st["status"] == "scanning":
                return dict(st)
            if self._c("devices.block_programs"):
                self.pending.add(root)
            try:  # gentle: one reader at background priority, so copying to the drive is not slowed down
                sid = self.core.scanner.start("custom", [root], gentle=True)
            except TypeError:
                sid = self.core.scanner.start("custom", [root])
            st.update(status="scanning", scan_id=sid, threats=0, files=0)
        self.log("info", f"Scanning drive {root}", {"root": root, "scan_id": sid, "reason": reason})
        self.log.publish("device.scanning", {"root": root, "label": st.get("label", ""), "scan_id": sid,
                                             "blocking": root in self.pending, "level": "info",
                                             "title": f"Scanning {root} {st.get('label') or ''}".strip(),
                                             "message": "Programs on this drive are held until the scan is finished."
                                             if root in self.pending else "The drive is being checked."})
        if self.pending:
            self._hold_programs()
        threading.Thread(target=self._finish, args=(root, sid), name=f"aegis-device-{root[0]}", daemon=True).start()
        return dict(st)

    def _finish(self, root: str, sid: int) -> None:
        try:
            self._finish_inner(root, sid)
        except Exception as exc:  # e.g. the app is shutting down; never leave a thread error behind
            self.log("warning", f"Drive scan follow-up failed for {root}", {"error": repr(exc)})
            try:
                self.release(root, quiet=True)
            except Exception:
                pass

    def _finish_inner(self, root: str, sid: int) -> None:
        sc = self.core.scanner
        sc.wait(sid)
        rows = self.core.db.query("SELECT status, files_scanned, threats FROM scans WHERE id=?", (sid,)) or [{}]
        r = rows[0]
        threats = int(r.get("threats") or 0)
        status = str(r.get("status") or "completed")
        with self._lock:
            st = self.drives.get(root)
            if st is None or st.get("scan_id") != sid:
                return
            st.update(files=int(r.get("files_scanned") or 0), threats=threats, scanned_at=self.clock())
            if status != "completed":
                st["status"] = "error" if status == "failed" else "not_scanned"
            else:
                st["status"] = "threats" if threats else "clean"
            final = st["status"]
        if final == "threats":
            held = [b for b in self.blocked.values() if b["root"] == root]
            self.log("warning", f"Threats on drive {root}", {"root": root, "threats": threats, "scan_id": sid})
            self.log.publish("device.threats", {"root": root, "label": st.get("label", ""), "scan_id": sid,
                                                "threats": threats, "held": len(held), "level": "bad",
                                                "title": f"Threats on drive {root}",
                                                "message": f"{threats} item(s) flagged."
                                                + (f" {len(held)} program(s) from it are held." if held else "")})
            return  # programs stay held until the user decides
        self.release(root, quiet=True)
        if final == "clean":
            self.log.publish("device.clean", {"root": root, "label": st.get("label", ""), "files": st["files"],
                                              "level": "ok", "title": f"Drive {root} is clean",
                                              "message": f"{st['files']} files checked."})
        else:
            self.log.publish("device.scan_stopped", {"root": root, "level": "warn", "title": f"Scan of {root} stopped",
                                                     "message": "The drive was not fully checked."})

    # ---- holding programs
    def _hold_programs(self) -> None:
        from .appcontrol import is_self_or_system
        roots = [norm(r) for r in list(self.pending)]
        if not roots:
            return
        for p in self.proc.processes():
            pid, exe = p.get("pid"), p.get("exe") or ""
            if not exe or pid in self.blocked or is_self_or_system(pid, p.get("name", ""), exe):
                continue
            ne = norm(exe)
            hit = next((r for r in roots if is_under(ne, r.rstrip("\\") )), None)
            if hit is None:
                continue
            root = hit.rstrip("\\").upper() + "\\"
            if self.proc.suspend(pid):
                b = {"pid": pid, "name": p.get("name") or os.path.basename(exe), "exe": exe, "root": root,
                     "ts": self.clock()}
                with self._lock:
                    self.blocked[pid] = b
                self.log("warning", f"Held {b['name']} from {root} until the drive is scanned", b)
                self.log.publish("device.blocked", {**b, "level": "warn", "title": f"Held: {b['name']}",
                                                    "message": f"It runs from {root}, which is still being scanned."})

    def cancel_scan(self, root: str) -> dict:
        """Stop the drive's scan. Its held programs are released (the drive counts as not scanned)."""
        root = self._root(root)
        st = self.drives.get(root)
        if st is None:
            raise KeyError(root)
        if st["status"] == "scanning" and st.get("scan_id"):
            self.core.scanner.cancel(st["scan_id"])
        return {"ok": True}

    def release(self, root: str, quiet: bool = False) -> dict:
        """Let programs from this drive run again."""
        root = self._root(root)
        with self._lock:
            self.pending.discard(root)
            pids = [p for p, b in self.blocked.items() if b["root"] == root]
        for pid in pids:
            self.proc.resume(pid)
            self.blocked.pop(pid, None)
        if pids and not quiet:
            self.log("info", f"Released {len(pids)} program(s) from {root}", {"root": root})
        return {"ok": True, "released": len(pids)}

    def stop_programs(self, root: str) -> dict:
        root = self._root(root)
        with self._lock:
            pids = [p for p, b in self.blocked.items() if b["root"] == root]
        stopped = 0
        for pid in pids:
            if self.proc.kill(pid):
                stopped += 1
            self.blocked.pop(pid, None)
        self.log("info", f"Stopped {stopped} program(s) from {root}", {"root": root})
        return {"ok": True, "stopped": stopped}

    def eject(self, root: str) -> dict:
        root = self._root(root)
        self.stop_programs(root)
        ok = bool(self.ejector(root))
        self.log("info" if ok else "warning", f"Eject {root}: {'done' if ok else 'failed'}", {"root": root})
        if not ok:
            return {"ok": False, "message": "Windows could not eject the drive. Close any window or program using it, "
                                            "then try again."}
        return {"ok": True}

    def trust(self, root: str, on: bool = True) -> dict:
        root = self._root(root)
        st = self.drives.get(root)
        if st is None:
            raise KeyError(root)
        if not st.get("serial"):
            raise ValueError("This drive has no volume serial number, so it cannot be recognised again.")
        items = [x for x in self.settings_view()["trusted"] if str(x.get("serial", "")).upper() != st["serial"].upper()]
        if on:
            items.append({"serial": st["serial"], "label": st.get("label", ""), "ts": self.clock()})
        self._put({"trusted": items})
        if on:
            self.release(root, quiet=True)
            if st["status"] in ("not_scanned", "scanning"):
                st["status"] = "trusted"
        elif st["status"] == "trusted":
            st["status"] = "not_scanned"
        return self.view()

    def _root(self, root: str) -> str:
        r = str(root or "").strip().rstrip("\\/:").upper()
        if len(r) != 1 or not r.isalpha():
            raise KeyError(root)
        return r + ":\\"

    # ---- lifecycle
    def _loop(self) -> None:
        while not self._stop.wait(float(self._c("devices.poll_s") or 2.0)):
            try:
                self.tick()
            except Exception as exc:
                self.log("warning", "Device check failed", {"error": repr(exc)})

    def start(self) -> dict:
        if self._thread is None:
            self._stop.clear()
            self.tick()  # drives present at start are listed, not scanned (use "Scan now")
            self._thread = threading.Thread(target=self._loop, name="aegis-devices", daemon=True)
            self._thread.start()
        return self.status()

    def stop(self, timeout: float = 5.0) -> dict:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None
        for root in list(self.pending):
            self.release(root, quiet=True)  # never leave programs suspended when Aegis stops
        return self.status()

    def status(self) -> dict:
        return {"running": self._thread is not None, "external": sum(1 for d in self.drives.values() if d["watched"]),
                "scanning": sum(1 for d in self.drives.values() if d["status"] == "scanning"),
                "blocked": len(self.blocked)}
