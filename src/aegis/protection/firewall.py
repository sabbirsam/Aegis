"""Windows Defender Firewall management (netsh advfirewall) and a psutil connection monitor.

FirewallManager only ever creates/modifies/deletes rules whose name starts with
``AegisShield:``; all other rules are read-only. Profile on/off changes require an explicit
``confirm=True`` (or ``firewall.allow_profile_changes``). Changes need admin rights; without
them methods return ``{"ok": False, "error": "needs_admin"}`` instead of raising.

Note: netsh output is parsed in its English form; on localized Windows listing may return
fewer fields (rule changes still work because they don't depend on parsing).
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
from typing import Any, Callable

from .realtime import _SafeLog, cfg

PREFIX = "AegisShield:"
MODULE = "firewall"

Runner = Callable[[list[str]], tuple[int, str, str]]

_NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-()#]{1,100}$")
_PORT_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*$")
_ELEVATION = ("requires elevation", "run as administrator", "access is denied")

NETWORK_DEFAULTS: dict[str, Any] = {
    "interval_s": 10.0,
    "burst_threshold": 50,        # established outbound connections for one process
    "burst_new": 30,              # new outbound connections since previous snapshot
    "reverse_dns": False,
    "reverse_dns_max": 20,
    "suspicious_ports": [4444, 1337, 31337, 6666, 6667, 6697, 5555, 9001, 9030, 9050, 9150,
                         12345, 54321, 2323, 8888, 1080],
}


def _default_runner(args: list[str]) -> tuple[int, str, str]:
    cmdline = " ".join(_quote(a) for a in args)
    kwargs: dict[str, Any] = {"capture_output": True, "timeout": 30}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    proc = subprocess.run(cmdline if os.name == "nt" else args, **kwargs)
    enc = "oem" if os.name == "nt" else "utf-8"
    return (proc.returncode, proc.stdout.decode(enc, "replace"), proc.stderr.decode(enc, "replace"))


def _quote(arg: str) -> str:
    """netsh wants key="value with spaces". Values are pre-validated to contain no quotes."""
    if " " not in arg:
        return arg
    key, eq, val = arg.partition("=")
    if eq and " " not in key:
        return f'{key}="{val}"'
    return f'"{arg}"'


def _default_is_admin() -> bool:
    if os.name != "nt":
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def parse_rules(text: str) -> list[dict]:
    """Parse ``netsh advfirewall firewall show rule ... verbose`` output."""
    rules: list[dict] = []
    cur: dict | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or set(line.strip()) == {"-"}:
            continue
        key, sep, val = line.partition(":")
        if not sep:
            continue
        key, val = key.strip(), val.strip()
        if key.lower() == "rule name":
            cur = {"name": val}
            rules.append(cur)
        elif cur is not None:
            cur[key.lower().replace(" ", "_")] = val
    for r in rules:
        r["ours"] = r["name"].startswith(PREFIX)
        if "enabled" in r:
            r["enabled"] = r["enabled"].lower() == "yes"
    return rules


def parse_profiles(text: str) -> dict[str, bool | None]:
    out: dict[str, bool | None] = {"domain": None, "private": None, "public": None}
    current = None
    for line in text.splitlines():
        low = line.strip().lower()
        m = re.match(r"^(domain|private|public) profile settings", low)
        if m:
            current = m.group(1)
            continue
        if current and low.startswith("state"):
            out[current] = low.split()[-1] == "on"
            current = None
    return out


class FirewallManager:
    def __init__(self, core: Any = None, *, runner: Runner | None = None,
                 is_admin: Callable[[], bool] | None = None):
        self.core = core
        self.settings = getattr(core, "settings", None)
        self.log = _SafeLog(core, MODULE)
        self._run = runner or _default_runner
        self._is_admin = is_admin or _default_is_admin
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ low level
    def _netsh(self, *args: str) -> tuple[int, str, str]:
        try:
            with self._lock:
                return self._run(["netsh", "advfirewall", *args])
        except FileNotFoundError:
            return 127, "", "netsh not found"
        except subprocess.TimeoutExpired:
            return 124, "", "netsh timed out"
        except Exception as exc:
            return 1, "", repr(exc)

    def _change(self, *args: str) -> dict:
        if not self._is_admin():
            return {"ok": False, "error": "needs_admin",
                    "message": "Administrator rights are required to change firewall settings."}
        rc, out, err = self._netsh(*args)
        text = f"{out}\n{err}".lower()
        if rc != 0 or "error" in text and "ok." not in text:
            if any(s in text for s in _ELEVATION):
                return {"ok": False, "error": "needs_admin", "message": (out or err).strip()[:500]}
            return {"ok": False, "error": "netsh_failed", "message": (out or err).strip()[:500], "code": rc}
        return {"ok": True}

    @staticmethod
    def full_name(name: str) -> str:
        return name if name.startswith(PREFIX) else PREFIX + name

    # ------------------------------------------------------------------ queries
    def list_rules(self, ours_only: bool = False, name: str | None = None) -> dict:
        target = name if name else "all"
        if '"' in target:
            return {"ok": False, "error": "invalid_name"}
        rc, out, err = self._netsh("firewall", "show", "rule", f"name={target}", "verbose")
        if rc != 0 and "no rules match" in (out + err).lower():
            return {"ok": True, "rules": []}
        if rc != 0:
            return {"ok": False, "error": "netsh_failed", "message": (out or err).strip()[:500]}
        rules = parse_rules(out)
        if ours_only:
            rules = [r for r in rules if r["ours"]]
        return {"ok": True, "rules": rules}

    def profiles(self) -> dict:
        rc, out, err = self._netsh("show", "allprofiles", "state")
        if rc != 0:
            return {"ok": False, "error": "netsh_failed", "message": (out or err).strip()[:500]}
        return {"ok": True, "profiles": parse_profiles(out), "admin": self._is_admin()}

    # ------------------------------------------------------------------ changes (ours only)
    def add_rule(self, name: str, action: str = "block", direction: str = "out", *,
                 program: str | None = None, protocol: str = "any", local_port: str | int | None = None,
                 remote_port: str | int | None = None, remote_ip: str | None = None,
                 profile: str = "any", description: str = "") -> dict:
        short = name[len(PREFIX):] if name.startswith(PREFIX) else name
        if not _NAME_RE.match(short or ""):
            return {"ok": False, "error": "invalid_name"}
        action, direction, protocol = action.lower(), direction.lower(), str(protocol).lower()
        profile = profile.lower()
        if action not in ("block", "allow"):
            return {"ok": False, "error": "invalid_action"}
        if direction not in ("in", "out"):
            return {"ok": False, "error": "invalid_direction"}
        if protocol not in ("any", "tcp", "udp", "icmpv4", "icmpv6"):
            return {"ok": False, "error": "invalid_protocol"}
        if not set(profile.split(",")) <= {"any", "domain", "private", "public"}:
            return {"ok": False, "error": "invalid_profile"}
        if not (program or local_port or remote_port or remote_ip):
            return {"ok": False, "error": "missing_target", "message": "program, port or remote_ip required"}
        args = ["firewall", "add", "rule", f"name={PREFIX}{short}", f"dir={direction}",
                f"action={action}", "enable=yes", f"profile={profile}"]
        if program:
            if '"' in program or not os.path.isabs(program):
                return {"ok": False, "error": "invalid_program"}
            args.append(f"program={program}")
        for label, port in (("localport", local_port), ("remoteport", remote_port)):
            if port is None or port == "":
                continue
            ps = str(port)
            if not _PORT_RE.match(ps) or any(int(x) > 65535 or int(x) < 1 for x in re.split(r"[-,]", ps)):
                return {"ok": False, "error": "invalid_port"}
            if protocol not in ("tcp", "udp"):
                return {"ok": False, "error": "port_requires_tcp_or_udp"}
            args.append(f"{label}={ps}")
        args.append(f"protocol={protocol}")
        if remote_ip:
            try:
                ips = [str(ipaddress.ip_network(x.strip(), strict=False)) for x in remote_ip.split(",")]
            except ValueError:
                return {"ok": False, "error": "invalid_ip"}
            args.append("remoteip=" + ",".join(ips))
        if description:
            desc = re.sub(r'["\r\n]', "", description)[:200]
            args.append(f"description={desc}")
        res = self._change(*args)
        if res["ok"]:
            res["name"] = PREFIX + short
            self.log("info", "Firewall rule added", {"name": res["name"], "args": args[3:]})
        return res

    def delete_rule(self, name: str) -> dict:
        full = self.full_name(name)
        if '"' in full or not _NAME_RE.match(full[len(PREFIX):] or ""):
            return {"ok": False, "error": "invalid_name"}
        res = self._change("firewall", "delete", "rule", f"name={full}")
        if res["ok"]:
            self.log("info", "Firewall rule deleted", {"name": full})
        return res

    def delete_all_ours(self) -> dict:
        listing = self.list_rules(ours_only=True)
        if not listing.get("ok"):
            return listing
        names = sorted({r["name"] for r in listing["rules"]})
        results = {n: self.delete_rule(n) for n in names}
        return {"ok": all(r["ok"] for r in results.values()), "results": results}

    def set_rule_enabled(self, name: str, enabled: bool) -> dict:
        full = self.full_name(name)
        if '"' in full or not _NAME_RE.match(full[len(PREFIX):] or ""):
            return {"ok": False, "error": "invalid_name"}
        return self._change("firewall", "set", "rule", f"name={full}", "new",
                            f"enable={'yes' if enabled else 'no'}")

    def block_program(self, program: str, direction: str = "out") -> dict:
        short = re.sub(r"[^A-Za-z0-9 _.\-()]", "_", os.path.basename(program))[:60] or "program"
        return self.add_rule(f"Block {short} {direction}", "block", direction, program=program)

    def set_profile_state(self, profile: str, enabled: bool, *, confirm: bool = False) -> dict:
        """Turn a firewall profile on/off. Read-only unless explicitly confirmed."""
        if not (confirm or cfg(self.settings, "firewall.allow_profile_changes", False)):
            return {"ok": False, "error": "read_only",
                    "message": "Profile changes require explicit confirmation."}
        profile = profile.lower()
        if profile not in ("domain", "private", "public", "all"):
            return {"ok": False, "error": "invalid_profile"}
        target = "allprofiles" if profile == "all" else f"{profile}profile"
        res = self._change("set", target, "state", "on" if enabled else "off")
        if res["ok"]:
            self.log("warning", f"Firewall profile {profile} set {'on' if enabled else 'off'}", {})
        return res


# ----------------------------------------------------------------------------- network monitor
def _default_conn_lister() -> list[dict]:
    import psutil
    out = []
    for c in psutil.net_connections(kind="inet"):
        out.append({"pid": c.pid, "type": "tcp" if c.type == socket.SOCK_STREAM else "udp",
                    "laddr": tuple(c.laddr) if c.laddr else None,
                    "raddr": tuple(c.raddr) if c.raddr else None, "status": c.status})
    return out


def _default_proc_info(pid: int) -> dict:
    import psutil
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            name = p.name()
            try:
                exe = p.exe()
            except Exception:
                exe = ""
        return {"name": name, "exe": exe}
    except Exception:
        return {"name": "", "exe": ""}


def _default_io() -> dict[str, tuple[int, int]]:
    import psutil
    return {nic: (c.bytes_sent, c.bytes_recv) for nic, c in psutil.net_io_counters(pernic=True).items()}


def _non_routable(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if a.is_loopback or a.is_link_local or a.is_multicast:
        return False
    if a.is_reserved or a.is_unspecified:
        return True
    if any(a in n for n in _LAN_NETS if n.version == a.version):
        return False                      # ordinary LAN traffic
    return not a.is_global


_LAN_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


class NetworkMonitor:
    def __init__(self, core: Any = None, *, conn_lister: Callable[[], list[dict]] | None = None,
                 proc_info: Callable[[int], dict] | None = None,
                 io_counters: Callable[[], dict[str, tuple[int, int]]] | None = None,
                 resolver: Callable[[str], str] | None = None,
                 is_signed: Callable[[str], bool | None] | None = None,
                 clock: Callable[[], float] = time.time):
        self.core = core
        self.settings = getattr(core, "settings", None)
        self.log = _SafeLog(core, "network")
        self._conns = conn_lister or _default_conn_lister
        self._proc_info = proc_info or _default_proc_info
        self._io = io_counters or _default_io
        self._resolver = resolver or (lambda ip: socket.gethostbyaddr(ip)[0])
        self._is_signed = is_signed
        self._clock = clock
        self._lock = threading.Lock()
        self._proc_cache: dict[int, dict] = {}
        self._dns_cache: dict[str, str] = {}
        self._prev_out: dict[int, set] = {}
        self._prev_io: tuple[float, dict] | None = None
        self._alerted: set[tuple] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last: dict | None = None

    def _c(self, key: str) -> Any:
        return cfg(self.settings, f"network.{key}", NETWORK_DEFAULTS[key])

    def _info(self, pid: int | None) -> dict:
        if not pid:
            return {"name": "System" if pid == 4 else "", "exe": ""}
        info = self._proc_cache.get(pid)
        if info is None:
            try:
                info = self._proc_info(pid)
            except Exception:
                info = {"name": "", "exe": ""}
            self._proc_cache[pid] = info
        return info

    def interfaces(self) -> dict:
        now = self._clock()
        try:
            cur = self._io()
        except Exception:
            return {}
        out = {}
        prev = self._prev_io
        for nic, (sent, recv) in cur.items():
            row = {"bytes_sent": sent, "bytes_recv": recv, "rate_sent_bps": None, "rate_recv_bps": None}
            if prev and nic in prev[1] and now > prev[0]:
                dt = now - prev[0]
                row["rate_sent_bps"] = max(0.0, (sent - prev[1][nic][0]) / dt)
                row["rate_recv_bps"] = max(0.0, (recv - prev[1][nic][1]) / dt)
            out[nic] = row
        self._prev_io = (now, cur)
        return out

    def snapshot(self) -> dict:
        with self._lock:
            return self._snapshot()

    def _snapshot(self) -> dict:
        from .behavior import user_writable_kind
        try:
            conns = list(self._conns())
        except Exception as exc:
            self.log("error", "Connection enumeration failed", {"error": repr(exc)}, key="conn_enum")
            conns = []
        sus_ports = {int(p) for p in self._c("suspicious_ports")}
        trusted = {str(n).lower() for n in (cfg(self.settings, "network.trusted_processes", []) or [])}
        procs: dict[int, dict] = {}
        listening: list[dict] = []
        flags: list[dict] = []
        live_pids = set()
        for c in conns:
            pid = c.get("pid") or 0
            live_pids.add(pid)
            info = self._info(pid)
            pr = procs.setdefault(pid, {"pid": pid, "name": info.get("name", ""), "exe": info.get("exe", ""),
                                        "connections": [], "listening": [], "remote_ips": set(),
                                        "flags": [], "_out": set()})
            laddr, raddr = c.get("laddr"), c.get("raddr")
            is_listen = c.get("status") == "LISTEN" or (c.get("type") == "udp" and not raddr)
            if is_listen and laddr:
                entry = {"pid": pid, "name": pr["name"], "ip": laddr[0], "port": laddr[1], "type": c.get("type")}
                pr["listening"].append(entry)
                listening.append(entry)
                if laddr[0] in ("0.0.0.0", "::") and c.get("type") == "tcp" \
                        and (pr["name"] or "").lower() not in trusted:
                    wk = user_writable_kind(pr["exe"])
                    signed = self._is_signed(pr["exe"]) if (self._is_signed and pr["exe"]) else None
                    if wk or signed is False:
                        why = f"user-writable path ({wk})" if wk else "unsigned binary"
                        self._flag(pr, flags, "exposed_listener", "high",
                                   f"Listening on all interfaces port {laddr[1]} from {why}", port=laddr[1])
                continue
            if raddr:
                rip, rport = raddr[0], raddr[1]
                pr["connections"].append({"laddr": laddr, "raddr": raddr, "status": c.get("status"),
                                          "type": c.get("type")})
                pr["remote_ips"].add(rip)
                if c.get("status") in ("ESTABLISHED", "SYN_SENT", None):
                    pr["_out"].add((rip, rport, laddr[1] if laddr else None))
                if rport in sus_ports:
                    self._flag(pr, flags, "unusual_port", "medium",
                               f"Connection to unusual remote port {rport} ({rip})", ip=rip, port=rport)
                if _non_routable(rip):
                    self._flag(pr, flags, "non_routable_remote", "medium",
                               f"Connection to non-routable/reserved address {rip}", ip=rip)
        burst, burst_new = int(self._c("burst_threshold")), int(self._c("burst_new"))
        for pid, pr in procs.items():
            new = pr["_out"] - self._prev_out.get(pid, set())
            if len(pr["_out"]) >= burst or (pid in self._prev_out and len(new) >= burst_new):
                self._flag(pr, flags, "connection_burst", "medium",
                           f"{len(pr['_out'])} outbound connections ({len(new)} new) to "
                           f"{len(pr['remote_ips'])} hosts")
        self._prev_out = {pid: pr.pop("_out") for pid, pr in procs.items()}
        self._proc_cache = {pid: v for pid, v in self._proc_cache.items() if pid in live_pids}
        dns = {}
        if self._c("reverse_dns"):
            budget = int(self._c("reverse_dns_max"))
            for pr in procs.values():
                for ip in pr["remote_ips"]:
                    if ip in self._dns_cache:
                        dns[ip] = self._dns_cache[ip]
                    elif budget > 0:
                        budget -= 1
                        try:
                            self._dns_cache[ip] = self._resolver(ip)
                        except Exception:
                            self._dns_cache[ip] = ""
                        dns[ip] = self._dns_cache[ip]
        for pr in procs.values():
            pr["remote_ips"] = sorted(pr["remote_ips"])
        snap = {"ts": self._clock(), "processes": sorted(procs.values(), key=lambda p: -len(p["connections"])),
                "listening": listening, "flags": flags, "interfaces": self.interfaces(),
                "connection_count": len(conns), "dns": dns}
        self.last = snap
        return snap

    @staticmethod
    def _flag(pr: dict, flags: list, kind: str, severity: str, message: str, **extra: Any) -> None:
        f = {"kind": kind, "severity": severity, "message": message, "pid": pr["pid"],
             "name": pr["name"], "exe": pr["exe"], **extra}
        pr["flags"].append(f)
        flags.append(f)

    def publish_new_flags(self, snap: dict) -> list[dict]:
        new = []
        for f in snap.get("flags", []):
            key = (f["pid"], f["kind"], f.get("ip"), f.get("port"))
            if key in self._alerted:
                continue
            self._alerted.add(key)
            alert = {"module": "network", **f, "ts": snap.get("ts")}
            new.append(alert)
            self.log.publish("alert", alert)
            self.log("warning", f["message"], alert, key=f"net:{f['kind']}:{f['name']}")
        if len(self._alerted) > 5000:
            self._alerted.clear()
        return new

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.publish_new_flags(self.snapshot())
            except Exception as exc:
                self.log("error", "Network monitor loop error", {"error": repr(exc)}, key="loop")
            self._stop.wait(float(self._c("interval_s")))

    def start(self) -> dict:
        if self._thread and self._thread.is_alive():
            return self.status()
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="aegis-net", daemon=True)
        self._thread.start()
        return self.status()

    def stop(self, timeout: float = 5.0) -> dict:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
            self._thread = None
        return self.status()

    def status(self) -> dict:
        last = self.last or {}
        return {"running": bool(self._thread and self._thread.is_alive()),
                "connections": last.get("connection_count", 0), "flags": len(last.get("flags", [])),
                "listening": len(last.get("listening", []))}
