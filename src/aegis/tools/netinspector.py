"""Network inspector: devices from the ARP / neighbour table, listening ports of this PC and an optional,
user-confirmed ping sweep limited to this PC's own private subnet."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any, Callable

from .common import ToolError, ensure_schema, run_cmd

PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MIN_PREFIX = 22
MAX_WORKERS = 32
DNS_TIMEOUT_S = 2.0
NEW_DEVICE_S = 7 * 86400
KEEP_S = 30 * 86400

# A few common prefixes; anything else is shown as unknown.
OUI = {
    "000C29": "VMware", "005056": "VMware", "00155D": "Microsoft Hyper-V", "080027": "VirtualBox",
    "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi", "28CDC1": "Raspberry Pi",
    "F01898": "Apple", "A483E7": "Apple", "3C0754": "Apple", "ACBC32": "Apple", "F0D1A9": "Apple",
    "3C5AB4": "Google", "F4F5D8": "Google", "54600E": "Xiaomi", "64CC2E": "Xiaomi", "F0B429": "Xiaomi",
    "4CEDFB": "ASUSTek", "2C56DC": "ASUSTek", "F07959": "ASUSTek", "A46BB6": "Intel", "3497F6": "ASUSTek",
    "8C1645": "LCFC", "001B21": "Intel", "7CB27D": "Intel", "50C7BF": "TP-Link", "F4F26D": "TP-Link",
    "C006C3": "TP-Link", "A42BB0": "TP-Link", "001E58": "D-Link", "14D64D": "D-Link", "C83A35": "Tenda",
    "00E04C": "Realtek", "525400": "QEMU/KVM", "44650D": "Amazon", "FCA667": "Amazon", "68C63A": "Espressif",
    "240AC4": "Espressif", "30AEA4": "Espressif", "A4CF12": "Espressif", "8C79F5": "Samsung", "5CF370": "Samsung",
    "001A11": "Google", "B0BE76": "TP-Link", "E894F6": "TP-Link", "00408C": "Axis", "3C2AF4": "Brother",
    "001599": "Samsung", "9C8E99": "HP", "3C5282": "HP", "B4B52F": "HP", "F8BC12": "Dell", "D4BED9": "Dell",
}
_ARP = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+((?:[0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2})\b")


def vendor(mac: str) -> str:
    key = mac.replace(":", "").upper()[:6]
    if key in OUI:
        return OUI[key]
    if len(key) == 6 and int(key[:2], 16) & 0x02:
        return "Private (randomised) address"
    return ""


def parse_neighbors(text: str) -> dict[str, str]:
    """{ip: MAC} from ``arp -a`` or ``netsh interface ipv4 show neighbors`` output (any language)."""
    out: dict[str, str] = {}
    for ip, mac in _ARP.findall(text or ""):
        mac = mac.upper().replace("-", ":")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_multicast or addr.is_loopback or addr.is_unspecified or ip.endswith(".255"):
            continue
        if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:  # incomplete, broadcast, multicast
            continue
        out[ip] = mac
    return out


def parse_gateway(route_output: str) -> tuple[str, str] | None:
    """(gateway, interface ip) of the best default route in ``route print -4`` output."""
    best = None
    for m in re.finditer(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)",
                         route_output or "", re.M):
        if best is None or int(m[3]) < best[0]:
            best = (int(m[3]), m[1], m[2])
    return (best[1], best[2]) if best else None


def _interfaces() -> list[dict]:
    import psutil
    out = []
    link = getattr(psutil, "AF_LINK", -1)
    for name, addrs in psutil.net_if_addrs().items():
        mac = next((a.address for a in addrs if a.family == link), "")
        for a in addrs:
            if a.family == socket.AF_INET and a.address and not a.address.startswith("127."):
                out.append({"name": name, "ip": a.address, "netmask": a.netmask or "255.255.255.0",
                            "mac": mac.upper().replace("-", ":")})
    return out


def _listening() -> list[dict]:
    import psutil
    out, names = [], {}
    try:
        conns = psutil.net_connections(kind="tcp")
    except (psutil.AccessDenied, OSError):
        return []
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        if c.pid not in names:
            try:
                names[c.pid] = psutil.Process(c.pid).name() if c.pid else ""
            except (psutil.Error, OSError):
                names[c.pid] = ""
        out.append({"port": c.laddr.port, "proto": "tcp", "process": names[c.pid], "pid": c.pid,
                    "address": c.laddr.ip})
    return out


def _resolve(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""


def _ping(ip: str) -> bool:
    args = ["ping", "-n", "1", "-w", "500", ip] if os.name == "nt" else ["ping", "-c", "1", "-W", "1", ip]
    return run_cmd(args, timeout=5)[0] == 0


class NetInspector:
    def __init__(self, db, *, runner: Callable | None = None, interfaces: Callable[[], list[dict]] | None = None,
                 listening: Callable[[], list[dict]] | None = None, resolver: Callable[[str], str] | None = None,
                 pinger: Callable[[str], bool] | None = None, dns_timeout: float = DNS_TIMEOUT_S,
                 clock: Callable[[], float] = time.time):
        self.db = db
        self.runner = runner or run_cmd
        self.interfaces = interfaces or _interfaces
        self.listening = listening or _listening
        self.resolver = resolver or _resolve
        self.pinger = pinger or _ping
        self.dns_timeout = dns_timeout
        self.clock = clock
        self._scan_lock = threading.Lock()
        ensure_schema(db)
        db.execute("CREATE TABLE IF NOT EXISTS net_scans(id INTEGER PRIMARY KEY CHECK(id=1), ts REAL)")

    def _neighbors(self) -> dict[str, str]:
        found = parse_neighbors(self.runner(["arp", "-a"], timeout=10)[1])
        rc, out = self.runner(["netsh", "interface", "ipv4", "show", "neighbors"], timeout=10)
        for ip, mac in (parse_neighbors(out) if rc == 0 else {}).items():
            found.setdefault(ip, mac)
        return found

    def _route(self) -> tuple[str, str] | None:
        return parse_gateway(self.runner(["route", "print", "-4"], timeout=10)[1])

    def _hostnames(self, ips: list[str]) -> dict[str, str]:
        if not ips:
            return {}
        pool = ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(ips)))
        try:
            futures = {pool.submit(self.resolver, ip): ip for ip in ips}
            done, _ = wait(futures, timeout=self.dns_timeout)
            return {futures[f]: f.result() for f in done if not f.exception() and f.result()}
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _ports(self) -> list[dict]:
        seen, out = set(), []
        try:
            rows = self.listening()
        except Exception:
            return []
        for r in rows:
            key = (r["port"], r["proto"], r["address"], r.get("pid"))
            if key in seen:
                continue
            seen.add(key)
            addr = str(r["address"]).split("%")[0]
            try:
                local = ipaddress.ip_address(addr).is_loopback
            except ValueError:
                local = False
            out.append({**r, "exposed": not local})
        return sorted(out, key=lambda r: (not r["exposed"], r["port"]))

    def snapshot(self) -> dict:
        """Passive: reads the neighbour table only, sends nothing but reverse DNS look-ups."""
        now = self.clock()
        neighbors = self._neighbors()
        ifaces = self.interfaces()
        route = self._route()
        nets = [ipaddress.ip_network(f"{i['ip']}/{i['netmask']}", strict=False) for i in ifaces]
        # drop entries from adapters we are not on (stale) and the subnet broadcast address
        neighbors = {ip: mac for ip, mac in neighbors.items()
                     if not nets or any(ipaddress.ip_address(ip) in n and ipaddress.ip_address(ip)
                                        != n.broadcast_address for n in nets)}
        selves = {i["ip"]: i for i in ifaces if i.get("mac")}
        for ip, i in selves.items():
            neighbors[ip] = i["mac"]
        known = {r["mac"]: r for r in self.db.query("SELECT * FROM netdevices")}
        names = self._hostnames([ip for ip in neighbors])
        for ip, mac in neighbors.items():
            old = known.get(mac)
            host = names.get(ip) or (old or {}).get("hostname") or ""
            first = old["first_seen"] if old else now
            self.db.execute("INSERT OR REPLACE INTO netdevices(mac,ip,vendor,hostname,first_seen,last_seen) "
                            "VALUES(?,?,?,?,?,?)", (mac, ip, vendor(mac), host, first, now))
        rows = self.db.query("SELECT * FROM netdevices WHERE last_seen>=?", (now - KEEP_S,))
        baseline = min((r["first_seen"] for r in rows), default=now)
        own_macs = {i["mac"] for i in selves.values()}
        gateway = route[0] if route else None
        devices = []
        for r in sorted(rows, key=lambda r: _ip_key(r["ip"])):
            is_self = r["mac"] in own_macs
            devices.append({
                "ip": r["ip"], "mac": r["mac"], "vendor": r["vendor"], "hostname": r["hostname"],
                "first_seen": _iso(r["first_seen"]), "last_seen": _iso(r["last_seen"]), "is_self": is_self,
                "is_gateway": r["ip"] == gateway,
                "flagged": not is_self and r["first_seen"] > baseline + 60 and now - r["first_seen"] < NEW_DEVICE_S})
        last = self.db.query("SELECT ts FROM net_scans WHERE id=1")
        return {"devices": devices, "listening_ports": self._ports(),
                "scanned_at": _iso(last[0]["ts"]) if last else None}

    def target_network(self, subnet: Any = None) -> ipaddress.IPv4Network:
        ifaces = self.interfaces()
        route = self._route()
        if route:
            ifaces = sorted(ifaces, key=lambda i: i["ip"] != route[1])
        mine = [i for i in ifaces if any(ipaddress.ip_address(i["ip"]) in n for n in PRIVATE_NETS)]
        if not mine:
            raise ToolError(409, "no_private_network", "This PC is not on a private home or office network.")
        if subnet in (None, ""):
            own = ipaddress.ip_network(f"{mine[0]['ip']}/{mine[0]['netmask']}", strict=False)
            return own if own.prefixlen >= 24 else ipaddress.ip_network(f"{mine[0]['ip']}/24", strict=False)
        try:
            net = ipaddress.ip_network(str(subnet), strict=False)
        except ValueError:
            raise ToolError(422, "invalid_subnet", "That is not a subnet.")
        if net.version != 4 or not any(net.subnet_of(p) for p in PRIVATE_NETS):
            raise ToolError(422, "invalid_subnet", "Only private network ranges can be scanned.")
        if net.prefixlen < MIN_PREFIX:
            raise ToolError(422, "invalid_subnet", f"The range is too large; the limit is /{MIN_PREFIX}.")
        if not any(ipaddress.ip_address(i["ip"]) in net for i in mine):
            raise ToolError(422, "invalid_subnet", "Only the network this PC is connected to can be scanned.")
        return net

    def scan(self, confirm: Any, subnet: Any = None) -> dict:
        if confirm is not True:
            raise ToolError(422, "confirm_required", "Send {\"confirm\": true} to scan the local network.")
        net = self.target_network(subnet)
        if not self._scan_lock.acquire(blocking=False):
            raise ToolError(409, "scan_running", "A network scan is already running.")
        try:
            with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
                list(pool.map(self.pinger, [str(h) for h in net.hosts()]))
            self.db.execute("INSERT OR REPLACE INTO net_scans(id, ts) VALUES(1,?)", (self.clock(),))
            self.db.log_event("info", "netinspector", "Network scan run by user", {"subnet": str(net)})
            return self.snapshot()
        finally:
            self._scan_lock.release()


def _ip_key(ip: str) -> int:
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


def _iso(ts) -> str | None:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts)) if ts else None
