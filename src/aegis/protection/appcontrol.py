"""Response flow and app control ("keep but restrict and monitor").

Two parts, specified in docs/CONTRACTS_V3.md section B:

1. **Response flow** helpers used by the scanner and the real-time module. ``response.auto_quarantine``
   is ``signature`` (default: a MALICIOUS verdict backed by a signature hit is quarantined, outside
   Windows / Program Files) or ``never`` (everything waits for the user). Heuristics, ML or AI alone
   never act. Every finding publishes ``detection.quarantined`` or ``detection.action_needed``.

2. **Restrict rules** for a file the user chose to keep. Honestly scoped to what user-mode Windows can do:
   * network: Windows Defender Firewall outbound rules (``AegisShield:`` prefix only, nothing else is touched);
   * file access: the executable's mandatory integrity label set to Low (icacls), undo sets Medium;
   * tracking: a light monitor (psutil) logs connections, child processes and touches of watched folders and
     publishes ``appcontrol.blocked`` for anything outside the rule.

   Restricting reduces risk; it does not make a malicious program safe. Information stealers often do their
   work within seconds of the first run, before any rule or monitor reacts.

Nothing here disables, pauses or excludes anything in Microsoft Defender or any other product.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Iterable

from .realtime import _SafeLog, cfg, is_under, norm

MODULE = "appcontrol"
ACTIONS = ["quarantine", "restrict", "allow_once", "exclude"]
RESPONSE_MODES = ("signature", "never")
NETWORK_MODES = ("block", "allowlist", "allow")
FILE_MODES = ("normal", "low_integrity")
HONEST_NOTE = ("Restricting reduces risk but does not make a malicious program safe. Information stealers often "
               "act within seconds of their first run, before any rule can react.")

DEFAULTS: dict[str, Any] = {
    "monitor_interval_s": 3.0,
    "resolve_interval_s": 1800.0,     # re-resolve allowlist hosts every 30 min
    "suspend_on_violation": False,
    "violation_repeat_s": 600.0,      # same (rule, kind, target) is reported again only after this
    "max_activity_rows": 20000,
}
_CHUNK = 200                          # remote addresses per firewall rule
_CRITICAL_NAMES = {"system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe",
                   "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "explorer.exe",
                   "fontdrvhost.exe", "memcompression", "secure system", "lsaiso.exe", "msmpeng.exe",
                   "nissrv.exe", "securityhealthservice.exe", "mpdefendercoreservice.exe"}


# ============================================================================ response flow
def response_mode(settings: Any) -> str:
    mode = str(cfg(settings, "response.auto_quarantine", "signature") or "signature").lower()
    return mode if mode in RESPONSE_MODES else "signature"


def _layer_hit(finding: Any, name: str) -> bool:
    layer = (getattr(finding, "layers", None) or {}).get(name)
    if layer is None:
        return False
    return bool(layer.get("hit")) if isinstance(layer, dict) else bool(getattr(layer, "hit", False))


def auto_quarantine_allowed(core: Any, finding: Any, protected_location: bool) -> bool:
    """True only for a signature-backed MALICIOUS finding, in ``signature`` mode, outside system folders.
    AI or heuristics alone never qualify."""
    from ..models import Verdict
    settings = getattr(core, "settings", None)
    return (getattr(finding, "verdict", None) == Verdict.MALICIOUS and _layer_hit(finding, "signature")
            and response_mode(settings) == "signature"
            and bool(cfg(settings, "scan.auto_quarantine_signatures", True))
            and not protected_location)


def exempt_action(core: Any, finding: Any) -> str | None:
    """``restricted`` when the file is kept under an app-control rule, ``allowed_once`` when the user allowed it
    for this session; None otherwise. Such findings are recorded but never auto-quarantined or re-toasted."""
    ac = getattr(core, "appcontrol", None)
    if ac is None or not hasattr(ac, "exemption"):
        return None
    try:
        return ac.exemption(getattr(finding, "sha256", "") or "", getattr(finding, "path", "") or "")
    except Exception:
        return None


def publish_detection(core: Any, det_id: int | None, finding: Any, qid: str | None, source: str) -> dict | None:
    """Publish ``detection.quarantined`` or ``detection.action_needed`` for a recorded finding."""
    bus = getattr(core, "bus", None)
    if bus is None or getattr(finding, "action", "") in ("restricted", "allowed_once"):
        return None
    verdict = getattr(getattr(finding, "verdict", None), "value", str(getattr(finding, "verdict", "")))
    base = {"detection_id": det_id, "path": finding.path, "name": os.path.basename(finding.path or ""),
            "threat_name": finding.threat_name, "verdict": str(verdict).upper(), "score": finding.score,
            "reasons": list(finding.reasons or []), "source": source}
    try:
        if finding.action == "quarantined" and qid:
            payload = {**base, "quarantine_id": qid, "actions": ["restore", "restore_and_restrict"]}
            bus.publish("detection.quarantined", payload)
        else:
            payload = {**base, "actions": list(ACTIONS), "note": HONEST_NOTE,
                       "mode": response_mode(getattr(core, "settings", None))}
            bus.publish("detection.action_needed", payload)
        return payload
    except Exception:
        return None


# ============================================================================ helpers
def _default_runner(args: list[str]) -> tuple[int, str, str]:
    kw: dict[str, Any] = {"capture_output": True, "timeout": 30}
    if os.name == "nt":
        kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    p = subprocess.run(args, **kw)
    enc = "oem" if os.name == "nt" else "utf-8"
    return p.returncode, p.stdout.decode(enc, "replace"), p.stderr.decode(enc, "replace")


def _default_resolver(host: str) -> list[str]:
    out = []
    for fam, _, _, _, sa in socket.getaddrinfo(host, None):
        if fam in (socket.AF_INET, socket.AF_INET6):
            out.append(sa[0].split("%")[0])
    return sorted(set(out))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _system_roots() -> list[str]:
    env = os.environ
    return [norm(r) for r in (env.get("SystemRoot", "C:\\Windows"),) if r]


def is_system_path(path: str) -> bool:
    try:
        p = norm(path)
    except Exception:
        return False
    return any(is_under(p, r) for r in _system_roots())


_PPID: list = []


def _parent_pid() -> int | None:
    # os.getppid() is a slow system call on Windows and our parent never changes: ask once.
    if not _PPID:
        try:
            _PPID.append(os.getppid())
        except Exception:
            _PPID.append(None)
    return _PPID[0]


def is_self_or_system(pid: int | None, name: str = "", exe: str = "") -> bool:
    """Processes that must never be suspended, killed or contained: OS core, security products, Aegis itself."""
    if pid is None or pid <= 4 or pid == os.getpid():
        return True
    try:
        if pid == _parent_pid():
            return True
    except Exception:
        pass
    if (name or "").lower() in _CRITICAL_NAMES:
        return True
    if exe:
        if is_system_path(exe):
            return True
        try:
            if norm(exe) == norm(sys.executable):
                return True
        except Exception:
            pass
    return False


class PsutilApi:
    """Thin psutil wrapper so tests can swap in a fake. Every method is best effort and never raises."""

    def processes(self) -> list[dict]:
        import psutil
        out = []
        for p in psutil.process_iter(["pid", "ppid", "name", "exe"]):
            try:
                out.append(dict(p.info))
            except Exception:
                continue
        return out

    def connections(self, pid: int) -> list[dict]:
        import psutil
        try:
            p = psutil.Process(pid)
            fn = getattr(p, "net_connections", None) or p.connections
            return [{"ip": c.raddr[0], "port": c.raddr[1], "status": c.status} for c in fn(kind="inet") if c.raddr]
        except Exception:
            return []

    def all_connections(self) -> dict[int, list[dict]]:
        """Remote endpoints of every process from ONE system-wide query (about 1 ms, versus
        about 120 ms when asked process by process)."""
        import psutil
        out: dict[int, list[dict]] = {}
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.raddr and c.pid:
                    out.setdefault(c.pid, []).append({"ip": c.raddr[0], "port": c.raddr[1], "status": c.status})
        except Exception:
            pass
        return out

    def children(self, pid: int) -> list[dict]:
        import psutil
        out = []
        try:
            for c in psutil.Process(pid).children(recursive=True):
                try:
                    out.append({"pid": c.pid, "name": c.name(), "exe": c.exe()})
                except Exception:
                    out.append({"pid": c.pid, "name": "", "exe": ""})
        except Exception:
            pass
        return out

    _denied: dict[int, float] = {}   # pid -> create time, for processes Windows will not let us inspect

    def open_files(self, pid: int) -> list[str]:
        """Files ``pid`` has open. Slow (tens to hundreds of ms per process), so callers budget it. A process
        that refused once (protected or elevated) is not asked again: the refusal costs as much as an answer."""
        import psutil
        try:
            p = psutil.Process(pid)
            ct = p.create_time()
        except Exception:
            return []
        if self._denied.get(pid) == ct:
            return []
        try:
            return [f.path for f in p.open_files()]
        except psutil.AccessDenied:
            if len(self._denied) > 2000:
                self._denied.clear()
            self._denied[pid] = ct
            return []
        except Exception:
            return []

    def _do(self, pid: int, what: str) -> bool:
        import psutil
        try:
            getattr(psutil.Process(pid), what)()
            return True
        except Exception:
            return False

    def suspend(self, pid: int) -> bool:
        return self._do(pid, "suspend")

    def resume(self, pid: int) -> bool:
        return self._do(pid, "resume")

    def kill(self, pid: int) -> bool:
        return self._do(pid, "kill")


# ---- address and port arithmetic for the allowlist mode
def complement_networks(allowed: Iterable[str], version: int) -> list[str]:
    """Every address of one IP version except ``allowed`` (and loopback), as CIDR strings."""
    full = ipaddress.ip_network("0.0.0.0/0" if version == 4 else "::/0")
    keep = [ipaddress.ip_network(a, strict=False) for a in allowed]
    keep = [n for n in keep if n.version == version]
    keep.append(ipaddress.ip_network("127.0.0.0/8" if version == 4 else "::1/128"))
    remaining = [full]
    for n in ipaddress.collapse_addresses(keep):
        nxt = []
        for r in remaining:
            if n.subnet_of(r):
                nxt.extend(r.address_exclude(n))
            elif not r.subnet_of(n):
                nxt.append(r)
        remaining = nxt
    return [str(n) for n in ipaddress.collapse_addresses(remaining)]


def complement_ports(ports: Iterable[int]) -> str:
    ps = sorted({int(p) for p in ports if 1 <= int(p) <= 65535})
    ranges, start = [], 1
    for p in ps:
        if p > start:
            ranges.append(f"{start}-{p - 1}" if p - 1 > start else str(start))
        start = p + 1
    if start <= 65535:
        ranges.append(f"{start}-65535" if start < 65535 else "65535")
    return ",".join(ranges)


def _chunks(seq: list[str], n: int) -> list[list[str]]:
    return [seq[i:i + n] for i in range(0, len(seq), n)]


def _host_ok(h: str) -> bool:
    if not isinstance(h, str) or not h or len(h) > 253:
        return False
    try:
        ipaddress.ip_network(h, strict=False)
        return True
    except ValueError:
        pass
    import re
    return bool(re.fullmatch(r"(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)*[A-Za-z0-9-]{1,63}\.?", h))


# ============================================================================ app control
SCHEMA = """
CREATE TABLE IF NOT EXISTS appcontrol_rules(id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT, sha256 TEXT, size INTEGER,
  network TEXT, allow_hosts TEXT, allow_ports TEXT, file_access TEXT, watched_folders TEXT, notes TEXT, created REAL,
  updated REAL, detection_id INTEGER, enforcement TEXT);
CREATE TABLE IF NOT EXISTS appcontrol_activity(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, rule_id INTEGER, pid INTEGER,
  kind TEXT, target TEXT, violation INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_aca_rule ON appcontrol_activity(rule_id, id);
"""


class RuleError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _loads(s: Any, default: Any) -> Any:
    try:
        return json.loads(s) if s else default
    except (TypeError, ValueError):
        return default


class AppControl:
    def __init__(self, core: Any, *, firewall: Any = None, icacls_runner: Callable | None = None,
                 resolver: Callable[[str], list[str]] | None = None, proc_api: Any = None,
                 observer_factory: Callable[[], Any] | None = None, clock: Callable[[], float] = time.time):
        self.core = core
        self.settings = getattr(core, "settings", None)
        self.db = core.db
        self.log = _SafeLog(core, MODULE)
        self._firewall = firewall
        self.icacls = icacls_runner or _default_runner
        self.resolver = resolver or _default_resolver
        self.proc = proc_api or PsutilApi()
        self._observer_factory = observer_factory
        self.clock = clock
        self._lock = threading.RLock()
        self._allow_once: set[str] = set()      # sha256, this session only
        self._pending_exempt: set[str] = set()  # sha256 being restored for a restrict action
        self._hash_cache: dict[tuple, str] = {}
        self._seen: dict[tuple, float] = {}     # (rule, kind, target) -> last report
        self._known_pids: dict[int, set[int]] = {}
        self._last_resolve = clock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._observer: Any = None
        self._watched: list[str] = []
        self._rt_hooked = False
        with self._lock:
            for stmt in SCHEMA.strip().split(";"):
                if stmt.strip():
                    self.db.execute(stmt)

    # ------------------------------------------------------------------ settings
    def _c(self, key: str) -> Any:
        return cfg(self.settings, f"appcontrol.{key}", DEFAULTS[key])

    @property
    def firewall(self):
        return self._firewall if self._firewall is not None else getattr(self.core, "firewall", None)

    def response_settings(self) -> dict:
        return {"auto_quarantine": response_mode(self.settings), "modes": list(RESPONSE_MODES),
                "suspend_on_violation": bool(self._c("suspend_on_violation")),
                "monitor_interval_s": float(self._c("monitor_interval_s")),
                "resolve_interval_s": float(self._c("resolve_interval_s")), "note": HONEST_NOTE}

    def update_response_settings(self, body: dict) -> dict:
        patch: dict = {}
        if "auto_quarantine" in body:
            mode = str(body["auto_quarantine"]).lower()
            if mode not in RESPONSE_MODES:
                raise RuleError(422, "invalid_mode", "auto_quarantine must be signature or never.")
            patch.setdefault("response", {})["auto_quarantine"] = mode
        if "suspend_on_violation" in body:
            if not isinstance(body["suspend_on_violation"], bool):
                raise RuleError(422, "invalid_request", "suspend_on_violation must be true or false.")
            patch.setdefault("appcontrol", {})["suspend_on_violation"] = body["suspend_on_violation"]
        for k, lo, hi in (("monitor_interval_s", 1, 60), ("resolve_interval_s", 300, 86400)):
            if k in body:
                try:
                    v = float(body[k])
                except (TypeError, ValueError):
                    raise RuleError(422, "invalid_request", f"{k} must be a number.")
                patch.setdefault("appcontrol", {})[k] = max(lo, min(hi, v))
        if patch:
            self.settings.update(patch)
            self.db.log_event("info", MODULE, "Response settings changed", patch)
        return self.response_settings()

    # ------------------------------------------------------------------ exemptions (used by response flow)
    def exemption(self, sha256: str, path: str = "") -> str | None:
        sha = (sha256 or "").lower()
        if not sha:
            return None
        if sha in self._pending_exempt:
            return "restricted"
        if self.db.query("SELECT id FROM appcontrol_rules WHERE lower(sha256)=? LIMIT 1", (sha,)):
            return "restricted"
        if sha in self._allow_once:
            return "allowed_once"
        return None

    # ------------------------------------------------------------------ rule model
    def _validate(self, data: dict, existing: dict | None = None) -> dict:
        if not isinstance(data, dict):
            raise RuleError(422, "invalid_request", "Send a JSON object.")
        cur = existing or {}
        path = data.get("path", cur.get("path"))
        if not isinstance(path, str) or not path.strip() or '"' in path or "\x00" in path:
            raise RuleError(422, "invalid_path", "Choose the program file to restrict.")
        path = os.path.normpath(path.strip())
        if not os.path.isabs(path) or path.startswith("\\\\"):
            raise RuleError(422, "invalid_path", "Use a full local path to the program.")
        if is_system_path(path):
            raise RuleError(403, "protected_path", "Windows system files cannot be restricted here.")
        if norm(path) == norm(sys.executable):
            raise RuleError(403, "protected_path", "Aegis Shield cannot restrict itself.")
        if existing is None and not os.path.isfile(path):
            raise RuleError(404, "not_found", "That program file does not exist.")
        network = str(data.get("network", cur.get("network", "block"))).lower()
        if network not in NETWORK_MODES:
            raise RuleError(422, "invalid_network", "network must be block, allowlist or allow.")
        hosts = data.get("allow_hosts", cur.get("allow_hosts", []))
        if not isinstance(hosts, list) or len(hosts) > 50 or not all(_host_ok(h) for h in hosts):
            raise RuleError(422, "invalid_hosts", "allow_hosts must be a list of host names or IP addresses.")
        ports = data.get("allow_ports", cur.get("allow_ports", []))
        try:
            ports = sorted({int(p) for p in ports})
        except (TypeError, ValueError):
            raise RuleError(422, "invalid_ports", "allow_ports must be a list of port numbers.")
        if any(p < 1 or p > 65535 for p in ports) or len(ports) > 50:
            raise RuleError(422, "invalid_ports", "Ports must be between 1 and 65535.")
        fa = str(data.get("file_access", cur.get("file_access", "normal"))).lower()
        if fa not in FILE_MODES:
            raise RuleError(422, "invalid_file_access", "file_access must be normal or low_integrity.")
        folders = data.get("watched_folders", cur.get("watched_folders", []))
        if not isinstance(folders, list) or len(folders) > 20 or not all(
                isinstance(f, str) and os.path.isabs(f) and not f.startswith("\\\\") for f in folders):
            raise RuleError(422, "invalid_folders", "watched_folders must be full local folder paths.")
        notes = str(data.get("notes", cur.get("notes", "")) or "")[:1000]
        return {"path": path, "network": network, "allow_hosts": [h.strip().rstrip(".").lower() for h in hosts],
                "allow_ports": ports, "file_access": fa,
                "watched_folders": [os.path.normpath(f) for f in folders], "notes": notes}

    def _row(self, rid: int) -> dict:
        rows = self.db.query("SELECT * FROM appcontrol_rules WHERE id=?", (int(rid),))
        if not rows:
            raise KeyError(rid)
        r = rows[0]
        for k, d in (("allow_hosts", []), ("allow_ports", []), ("watched_folders", []), ("enforcement", {})):
            r[k] = _loads(r.get(k), d)
        return r

    def view(self, r: dict) -> dict:
        from ..service import iso
        enf = r.get("enforcement") or {}
        return {"id": r["id"], "path": r["path"], "app": os.path.basename(r["path"] or ""), "sha256": r["sha256"],
                "network": r["network"], "allow_hosts": r["allow_hosts"], "allow_ports": r["allow_ports"],
                "file_access": r["file_access"], "watched_folders": r["watched_folders"], "notes": r["notes"] or "",
                "created": iso(r["created"]), "created_ts": r["created"], "detection_id": r.get("detection_id"),
                "enforcement": enf, "running_pids": sorted(self._known_pids.get(r["id"], set())),
                "note": HONEST_NOTE}

    def list_rules(self) -> list[dict]:
        return [self.view(self._row(r["id"])) for r in self.db.query("SELECT id FROM appcontrol_rules ORDER BY id")]

    def get_rule(self, rid: int) -> dict:
        return self.view(self._row(rid))

    def create_rule(self, data: dict, *, detection_id: int | None = None, apply: bool = True) -> dict:
        v = self._validate(data)
        sha = sha256_file(v["path"])
        size = os.path.getsize(v["path"])
        now = self.clock()
        cur = self.db.execute(
            "INSERT INTO appcontrol_rules(path,sha256,size,network,allow_hosts,allow_ports,file_access,watched_folders,"
            "notes,created,updated,detection_id,enforcement) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (v["path"], sha, size, v["network"], json.dumps(v["allow_hosts"]), json.dumps(v["allow_ports"]),
             v["file_access"], json.dumps(v["watched_folders"]), v["notes"], now, now, detection_id, "{}"))
        rid = cur.lastrowid
        self.db.log_event("warning", MODULE, "Restrict rule created",
                          {"rule_id": rid, "path": v["path"], "sha256": sha, "network": v["network"],
                           "file_access": v["file_access"], "detection_id": detection_id})
        if apply:
            self.apply(rid)
        self._refresh_watches()
        return self.get_rule(rid)

    def update_rule(self, rid: int, data: dict) -> dict:
        r = self._row(rid)
        v = self._validate(data, existing=r)
        undo = self.undo(rid)
        if not undo["ok"]:
            raise RuleError(403 if undo.get("needs_admin") else 409, "needs_admin" if undo.get("needs_admin")
                            else "undo_failed", "The old restrictions could not be removed: " + "; ".join(undo["errors"]))
        sha, size = r["sha256"], r["size"]
        if os.path.isfile(v["path"]):
            sha, size = sha256_file(v["path"]), os.path.getsize(v["path"])
        self.db.execute("UPDATE appcontrol_rules SET path=?,sha256=?,size=?,network=?,allow_hosts=?,allow_ports=?,"
                        "file_access=?,watched_folders=?,notes=?,updated=? WHERE id=?",
                        (v["path"], sha, size, v["network"], json.dumps(v["allow_hosts"]), json.dumps(v["allow_ports"]),
                         v["file_access"], json.dumps(v["watched_folders"]), v["notes"], self.clock(), int(rid)))
        self.db.log_event("info", MODULE, "Restrict rule changed", {"rule_id": rid, **v})
        self.apply(rid)
        self._refresh_watches()
        return self.get_rule(rid)

    def delete_rule(self, rid: int) -> dict:
        r = self._row(rid)
        res = self.undo(rid)
        if not res["ok"]:
            raise RuleError(403 if res.get("needs_admin") else 409, "needs_admin" if res.get("needs_admin")
                            else "undo_failed", "Some restrictions could not be removed, so the rule was kept: "
                            + "; ".join(res["errors"]))
        self.db.execute("DELETE FROM appcontrol_rules WHERE id=?", (int(rid),))
        self.db.log_event("info", MODULE, "Restrict rule deleted", {"rule_id": rid, "path": r["path"]})
        self._known_pids.pop(int(rid), None)
        self._refresh_watches()
        return {"ok": True, "id": int(rid), "removed": res["removed"]}

    def _save_enf(self, rid: int, enf: dict) -> None:
        self.db.execute("UPDATE appcontrol_rules SET enforcement=? WHERE id=?", (json.dumps(enf), int(rid)))

    # ------------------------------------------------------------------ enforcement
    def _resolve(self, hosts: list[str]) -> tuple[list[str], list[str]]:
        ips, errors = set(), []
        for h in hosts:
            try:
                ipaddress.ip_network(h, strict=False)
                ips.add(h)
                continue
            except ValueError:
                pass
            try:
                ips.update(self.resolver(h))
            except Exception as exc:
                errors.append(f"{h}: {exc}")
        return sorted(ips), errors

    def _fw_rules_for(self, rid: int, gen: int, r: dict, ips: list[str]) -> list[dict]:
        """Firewall rule specs. Block rules always win over allow rules in Windows Firewall, so the allowlist is a
        block on every address except the allowed ones; matching allow rules are added for systems whose outbound
        default is block."""
        prog = r["path"]
        tag = f"AppControl r{rid} g{gen}"
        if r["network"] == "block" or (r["network"] == "allowlist" and not ips):
            return [{"name": f"{tag} block all", "action": "block", "program": prog}]
        if r["network"] != "allowlist":
            return []
        specs = []
        for ver in (4, 6):
            for i, chunk in enumerate(_chunks(complement_networks(ips, ver), _CHUNK)):
                specs.append({"name": f"{tag} block v{ver} {i}", "action": "block", "program": prog,
                              "remote_ip": ",".join(chunk)})
        ports = r["allow_ports"]
        cports = complement_ports(ports) if ports else ""
        for proto in (("tcp", "udp") if ports else ("any",)):
            if cports:
                specs.append({"name": f"{tag} block ports {proto}", "action": "block", "program": prog,
                              "remote_ip": ",".join(ips), "protocol": proto, "remote_port": cports})
            spec = {"name": f"{tag} allow {proto}", "action": "allow", "program": prog, "remote_ip": ",".join(ips),
                    "protocol": proto}
            if ports:
                spec["remote_port"] = ",".join(str(p) for p in ports)
            specs.append(spec)
        return specs

    def _add_fw(self, specs: list[dict]) -> tuple[list[str], list[str], bool]:
        added, errors, needs_admin = [], [], False
        fw = self.firewall
        if specs and fw is None:
            return [], ["Firewall manager is unavailable"], False
        for s in specs:
            res = fw.add_rule(s["name"], s["action"], "out", program=s["program"], protocol=s.get("protocol", "any"),
                              remote_ip=s.get("remote_ip"), remote_port=s.get("remote_port"),
                              description="Aegis Shield app control")
            if res.get("ok"):
                added.append(res.get("name") or fw.full_name(s["name"]))
            else:
                needs_admin |= res.get("error") == "needs_admin"
                errors.append(f"{s['name']}: {res.get('message') or res.get('error')}")
                break
        return added, errors, needs_admin

    def _del_fw(self, names: list[str]) -> tuple[list[str], list[str], bool]:
        removed, errors, needs_admin = [], [], False
        fw = self.firewall
        for n in names:
            if not str(n).startswith("AegisShield:"):
                continue  # never touch anything that is not ours
            res = fw.delete_rule(n) if fw is not None else {"ok": False, "error": "unavailable"}
            msg = str(res.get("message") or "").lower()
            if res.get("ok") or "no rules match" in msg:
                removed.append(n)
            else:
                needs_admin |= res.get("error") == "needs_admin"
                errors.append(f"{n}: {res.get('message') or res.get('error')}")
        return removed, errors, needs_admin

    def set_integrity(self, path: str, level: str) -> dict:
        try:
            rc, out, err = self.icacls(["icacls", path, "/setintegritylevel", level])
        except FileNotFoundError:
            return {"ok": False, "error": "icacls_missing", "message": "icacls was not found."}
        except Exception as exc:
            return {"ok": False, "error": "icacls_failed", "message": repr(exc)}
        text = f"{out}\n{err}".strip()
        low = " ".join(text.lower().split())
        if rc == 0 and ("failed processing 0" in low or "failed processing" not in low):
            return {"ok": True}
        if "access is denied" in low or rc == 5:
            return {"ok": False, "error": "needs_admin", "message": "Windows refused to change the integrity label "
                    "(administrator rights are needed for this file)."}
        return {"ok": False, "error": "icacls_failed", "message": text[:300]}

    def apply(self, rid: int) -> dict:
        """Apply (or re-apply) a rule's enforcement. Anything already applied is recorded so it can be undone."""
        r = self._row(rid)
        enf = dict(r.get("enforcement") or {})
        if enf.get("firewall_rules") or enf.get("integrity"):
            self.undo(rid)
            r = self._row(rid)
            enf = dict(r.get("enforcement") or {})
        gen = int(enf.get("gen", 0)) + 1
        ips, res_errors = self._resolve(r["allow_hosts"]) if r["network"] == "allowlist" else ([], [])
        added, fw_errors, needs_admin = self._add_fw(self._fw_rules_for(rid, gen, r, ips))
        errors = list(fw_errors)
        integrity = None
        if r["file_access"] == "low_integrity":
            res = self.set_integrity(r["path"], "low")
            if res["ok"]:
                integrity = "low"
            else:
                needs_admin |= res.get("error") == "needs_admin"
                errors.append(f"integrity: {res.get('message')}")
        ok = not errors  # host names that did not resolve are warnings, not failures
        enf = {"gen": gen, "firewall_rules": added, "integrity": integrity, "allow_ips": ips,
               "resolved_at": self.clock() if r["network"] == "allowlist" else None, "errors": errors,
               "warnings": res_errors,
               "needs_admin": needs_admin, "status": "applied" if ok else ("partial" if added or integrity else "failed"),
               "applied_at": self.clock()}
        self._save_enf(rid, enf)
        self.db.log_event("warning" if ok else "error", MODULE, "Restrict rule applied" if ok else
                          "Restrict rule could not be fully applied",
                          {"rule_id": rid, "path": r["path"], "firewall_rules": added, "integrity": integrity,
                           "errors": errors, "needs_admin": needs_admin})
        return enf

    def undo(self, rid: int) -> dict:
        r = self._row(rid)
        enf = dict(r.get("enforcement") or {})
        removed, errors, needs_admin = self._del_fw(list(enf.get("firewall_rules") or []))
        enf["firewall_rules"] = [n for n in enf.get("firewall_rules") or [] if n not in removed]
        if enf.get("integrity") == "low":
            if os.path.exists(r["path"]):
                res = self.set_integrity(r["path"], "medium")
                if res["ok"]:
                    enf["integrity"] = None
                    removed.append("integrity:low")
                else:
                    needs_admin |= res.get("error") == "needs_admin"
                    errors.append(f"integrity: {res.get('message')}")
            else:
                enf["integrity"] = None  # the file is gone; nothing left to label
        enf["status"] = "removed" if not errors else "undo_failed"
        enf["undo_errors"] = errors
        self._save_enf(rid, enf)
        self.db.log_event("info" if not errors else "error", MODULE, "Restrict rule enforcement removed",
                          {"rule_id": rid, "removed": removed, "errors": errors})
        return {"ok": not errors, "removed": removed, "errors": errors, "needs_admin": needs_admin}

    def refresh_allowlists(self) -> list[dict]:
        """Re-resolve allow_hosts; when the address set changed, add the new generation first, then delete the
        old rules (no gap without protection). Returns the diffs."""
        diffs = []
        for row in self.db.query("SELECT id FROM appcontrol_rules WHERE network='allowlist'"):
            rid = row["id"]
            r = self._row(rid)
            enf = dict(r.get("enforcement") or {})
            ips, res_errors = self._resolve(r["allow_hosts"])
            old = set(enf.get("allow_ips") or [])
            if set(ips) == old and enf.get("firewall_rules"):
                enf["resolved_at"] = self.clock()
                self._save_enf(rid, enf)
                diffs.append({"rule_id": rid, "added": [], "removed": [], "changed": False})
                continue
            gen = int(enf.get("gen", 0)) + 1
            added, errors, needs_admin = self._add_fw(self._fw_rules_for(rid, gen, r, ips))
            if errors and not added:
                diffs.append({"rule_id": rid, "added": [], "removed": [], "changed": False, "errors": errors})
                continue
            stale = list(enf.get("firewall_rules") or [])
            removed, del_err, na2 = self._del_fw(stale)
            enf.update({"gen": gen, "firewall_rules": added + [n for n in stale if n not in removed],
                        "allow_ips": ips, "resolved_at": self.clock(), "errors": res_errors + errors + del_err,
                        "needs_admin": needs_admin or na2})
            self._save_enf(rid, enf)
            d = {"rule_id": rid, "added": sorted(set(ips) - old), "removed": sorted(old - set(ips)), "changed": True,
                 "stale_rules_removed": removed}
            self.db.log_event("info", MODULE, "Allowlist addresses refreshed", d)
            diffs.append(d)
        return diffs

    # ------------------------------------------------------------------ detection actions
    def _quarantine_row_for(self, sha: str) -> dict | None:
        rows = self.db.query("SELECT * FROM quarantine WHERE sha256=? AND state='quarantined' ORDER BY ts DESC LIMIT 1",
                             (sha,))
        return rows[0] if rows else None

    def _restore_for_detection(self, row: dict) -> str | None:
        """Restore a detection's file from quarantine (only called from an explicit user click)."""
        if row.get("action") != "quarantined" and os.path.isfile(row["path"]):
            return None
        q = self._quarantine_row_for(row["sha256"]) if row.get("sha256") else None
        if q is None:
            if os.path.isfile(row["path"]):
                return None
            raise FileNotFoundError(row["path"])
        out = self.core.quarantine.restore(q["id"])  # FileExistsError / QuarantineError propagate
        self.db.execute("UPDATE detections SET action='restored' WHERE sha256=? AND action='quarantined'",
                        (row["sha256"],))
        self.core.bus.publish("quarantine", {"message": "File restored", "path": out, "qid": q["id"]})
        return out

    def restrict_detection(self, det_id: int, opts: dict | None = None) -> dict:
        opts = dict(opts or {})
        row = self.core.detection_row(det_id)
        if row is None:
            raise KeyError(det_id)
        sha = (row.get("sha256") or "").lower()
        with self._lock:
            self._pending_exempt.add(sha)  # real-time must not re-quarantine the file while it comes back
        try:
            restored = self._restore_for_detection(row)
            if not os.path.isfile(row["path"]):
                raise FileNotFoundError(row["path"])
            if sha and sha256_file(row["path"]) != sha:
                raise ValueError("The file has changed since it was flagged. Run a new scan first.")
            data = {"path": row["path"], "network": opts.get("network", "block"),
                    "allow_hosts": opts.get("allow_hosts", []), "allow_ports": opts.get("allow_ports", []),
                    "file_access": opts.get("file_access", "low_integrity"),
                    "watched_folders": opts.get("watched_folders", _default_watch_folders()),
                    "notes": opts.get("notes") or f"Kept from detection #{det_id} "
                                                  f"({row.get('threat_name') or row.get('verdict')})"}
            rule = self.create_rule(data, detection_id=int(det_id))
        finally:
            with self._lock:
                self._pending_exempt.discard(sha)
        self.db.execute("UPDATE detections SET action='restricted' WHERE id=?", (int(det_id),))
        self.db.log_event("warning", MODULE, "Detection kept under restrictions by user",
                          {"detection": det_id, "rule_id": rule["id"], "path": row["path"], "restored_to": restored})
        return {"ok": True, "rule": rule, "restored_to": restored,
                "detection": self.core.detection_view(self.core.detection_row(det_id)), "note": HONEST_NOTE}

    def allow_once_detection(self, det_id: int) -> dict:
        row = self.core.detection_row(det_id)
        if row is None:
            raise KeyError(det_id)
        sha = (row.get("sha256") or "").lower()
        if sha:
            self._allow_once.add(sha)
        restored = self._restore_for_detection(row)
        self.db.execute("UPDATE detections SET action='allowed_once' WHERE id=?", (int(det_id),))
        self.db.log_event("warning", MODULE, "Detection allowed once by user (until Aegis restarts)",
                          {"detection": det_id, "path": row["path"], "restored_to": restored})
        return {"ok": True, "restored_to": restored, "until": "restart",
                "detection": self.core.detection_view(self.core.detection_row(det_id))}

    # ------------------------------------------------------------------ activity
    def record(self, rule_id: int, kind: str, target: str, pid: int | None = None, violation: bool = False,
               detail: dict | None = None) -> None:
        self.db.execute("INSERT INTO appcontrol_activity(ts,rule_id,pid,kind,target,violation,detail) "
                        "VALUES(?,?,?,?,?,?,?)", (self.clock(), int(rule_id), pid, kind, str(target)[:500],
                                                  1 if violation else 0, json.dumps(detail or {})))

    def activity(self, rule_id: int | None = None, limit: int = 200) -> list[dict]:
        from ..service import iso
        sql, par = "SELECT * FROM appcontrol_activity", []
        if rule_id is not None:
            sql += " WHERE rule_id=?"
            par.append(int(rule_id))
        sql += " ORDER BY id DESC LIMIT ?"
        par.append(max(1, min(int(limit), 1000)))
        return [{"id": r["id"], "ts": r["ts"], "time": iso(r["ts"]), "rule_id": r["rule_id"], "pid": r["pid"],
                 "kind": r["kind"], "target": r["target"], "violation": bool(r["violation"]),
                 "detail": _loads(r["detail"], {})} for r in self.db.query(sql, tuple(par))]

    def _violation(self, r: dict, kind: str, target: str, pid: int | None, enforced: bool, why: str,
                   proc_name: str = "", proc_exe: str = "") -> bool:
        key = (r["id"], kind, target)
        now = self.clock()
        self.record(r["id"], kind, target, pid, True, {"why": why, "enforced": enforced})
        if now - self._seen.get(key, -1e12) < float(self._c("violation_repeat_s")):
            return False
        self._seen[key] = now
        app = os.path.basename(r["path"])
        payload = {"app": app, "path": r["path"], "kind": kind, "target": target, "rule_id": r["id"], "pid": pid,
                   "enforced": enforced, "why": why}
        suspended = False
        if (self._c("suspend_on_violation") and pid is not None
                and not is_self_or_system(pid, proc_name or app, proc_exe or r["path"])):
            suspended = bool(self.proc.suspend(pid))
        payload["suspended"] = suspended
        self.log.publish("appcontrol.blocked", payload)
        self.db.log_event("warning", MODULE, f"{app}: {kind} activity outside its rule ({target})", payload)
        return True

    # ------------------------------------------------------------------ monitor
    def _matches(self, r: dict, exe: str | None) -> bool:
        if not exe:
            return False
        try:
            if norm(exe) == norm(r["path"]):
                return True
            st = os.stat(exe)
        except Exception:
            return False
        if not r.get("size") or st.st_size != r["size"]:
            return False  # cheap pre-filter: only same-size files are hashed
        key = (norm(exe), st.st_mtime_ns, st.st_size)
        if key not in self._hash_cache:
            try:
                self._hash_cache[key] = sha256_file(exe)
            except OSError:
                return False
            if len(self._hash_cache) > 2000:
                self._hash_cache.pop(next(iter(self._hash_cache)))
        return self._hash_cache[key] == (r["sha256"] or "").lower()

    @staticmethod
    def _ip_allowed(ip: str, allowed: list[str]) -> bool:
        try:
            a = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return False
        if a.is_loopback:
            return True
        for n in allowed:
            try:
                if a in ipaddress.ip_network(n, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def tick(self) -> list[dict]:
        """One monitor pass. Returns the violations published (for tests)."""
        rules = [self._row(x["id"]) for x in self.db.query("SELECT id FROM appcontrol_rules")]
        out: list[dict] = []
        if not rules:
            self._known_pids.clear()
            return out
        try:
            procs = self.proc.processes()
        except Exception:
            return out
        for r in rules:
            pids = {p["pid"]: p for p in procs if self._matches(r, p.get("exe"))}
            prev = self._known_pids.get(r["id"], set())
            for pid in set(pids) - prev:
                self.record(r["id"], "start", r["path"], pid, False, {})
            self._known_pids[r["id"]] = set(pids)
            enf = r.get("enforcement") or {}
            allowed = list(enf.get("allow_ips") or [])
            for pid, p in pids.items():
                for c in self.proc.connections(pid):
                    ip, port = str(c.get("ip")), int(c.get("port") or 0)
                    target = f"{ip}:{port}"
                    if self._ip_allowed(ip, []):
                        continue
                    if r["network"] == "block":
                        bad, why = True, "This app is set to have no network access"
                    elif r["network"] == "allowlist":
                        bad = not self._ip_allowed(ip, allowed) or bool(r["allow_ports"]) and port not in r["allow_ports"]
                        why = "Destination is not on this app's allow list"
                    else:
                        bad, why = False, ""
                    if bad:
                        if self._violation(r, "network", target, pid, bool(enf.get("firewall_rules")), why,
                                           p.get("name", ""), p.get("exe", "")):
                            out.append({"rule_id": r["id"], "kind": "network", "target": target})
                    else:
                        self.record(r["id"], "network", target, pid, False, {"status": c.get("status")})
                for ch in self.proc.children(pid):
                    target = ch.get("exe") or ch.get("name") or str(ch.get("pid"))
                    if self._violation(r, "process", target, ch.get("pid"), False,
                                       "Started another program, which does not inherit this app's firewall rule",
                                       ch.get("name", ""), ch.get("exe", "")):
                        out.append({"rule_id": r["id"], "kind": "process", "target": target})
                for f in self.proc.open_files(pid):
                    try:
                        nf = norm(f)
                    except Exception:
                        continue
                    for wf in r["watched_folders"]:
                        if is_under(nf, norm(wf)):
                            if self._violation(r, "file", f, pid, r["file_access"] == "low_integrity",
                                               "Opened a file in a watched folder", p.get("name", ""), p.get("exe", "")):
                                out.append({"rule_id": r["id"], "kind": "file", "target": f})
                            break
        self._prune()
        return out

    def _prune(self) -> None:
        keep = int(self._c("max_activity_rows"))
        row = self.db.query("SELECT MAX(id) AS m FROM appcontrol_activity")[0]
        if row["m"] and row["m"] > keep and row["m"] % 500 == 0:
            self.db.execute("DELETE FROM appcontrol_activity WHERE id < ?", (row["m"] - keep,))

    def on_file_event(self, path: str, kind: str = "modified") -> None:
        """File event from the real-time watcher or our own observer. Watchdog cannot say which process caused it,
        so it is logged as activity (not a violation) for rules whose app is running."""
        try:
            p = norm(path)
        except Exception:
            return
        for rid, pids in list(self._known_pids.items()):
            if not pids:
                continue
            try:
                r = self._row(rid)
            except KeyError:
                continue
            if any(is_under(p, norm(w)) for w in r["watched_folders"]):
                self.record(rid, "file_event", path, None, False,
                            {"event": kind, "attributed": False, "why": "Changed while this app was running"})

    def _refresh_watches(self) -> None:
        if self._thread is None:
            return
        folders = sorted({w for x in self.db.query("SELECT watched_folders FROM appcontrol_rules")
                          for w in _loads(x["watched_folders"], [])})
        rt = getattr(self.core, "realtime", None)
        if rt is not None and hasattr(rt, "listeners") and not self._rt_hooked:
            rt.listeners.append(self.on_file_event)  # reuse the real-time event source
            self._rt_hooked = True
        rt_roots: list[str] = []
        try:
            st = rt.status() if rt is not None and self._rt_hooked else {}
            rt_roots = [norm(x) for x in (st.get("roots") or [])] if st.get("running") else []
        except Exception:
            pass
        own = [f for f in folders if os.path.isdir(f) and not any(is_under(norm(f), r) for r in rt_roots)]
        if own == self._watched and (self._observer is not None or not own):
            return
        self._stop_observer()
        self._watched = own
        if not own:
            return
        try:
            if self._observer_factory:
                obs = self._observer_factory()
            else:
                from watchdog.observers import Observer
                obs = Observer()
            owner = self

            class _H:
                def dispatch(self, ev):
                    if not getattr(ev, "is_directory", False):
                        owner.on_file_event(getattr(ev, "dest_path", "") or ev.src_path, getattr(ev, "event_type", ""))
            for f in own:
                obs.schedule(_H(), f, recursive=True)
            obs.start()
            self._observer = obs
        except Exception as exc:
            self.log("warning", "Cannot watch app-control folders", {"error": repr(exc)})

    def _stop_observer(self) -> None:
        obs, self._observer = self._observer, None
        if obs is not None:
            try:
                obs.stop()
                obs.join(3)
            except Exception:
                pass

    def _loop(self) -> None:
        from .realtime import lower_thread_priority
        lower_thread_priority()
        while not self._stop.wait(float(self._c("monitor_interval_s"))):
            try:
                self.tick()
                if self.clock() - self._last_resolve >= float(self._c("resolve_interval_s")):
                    self._last_resolve = self.clock()
                    self.refresh_allowlists()
            except Exception as exc:
                self.log("error", "App-control monitor error", {"error": repr(exc)}, key="ac_loop")

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="aegis-appcontrol", daemon=True)
        self._thread.start()
        self._watched = []
        self._refresh_watches()

    def stop(self) -> None:
        self._stop.set()
        th, self._thread = self._thread, None
        if th is not None:
            th.join(5)
        self._stop_observer()
        rt = getattr(self.core, "realtime", None)
        if self._rt_hooked and rt is not None:
            try:
                rt.listeners.remove(self.on_file_event)
            except ValueError:
                pass
            self._rt_hooked = False

    def status(self) -> dict:
        n = self.db.query("SELECT COUNT(*) AS n FROM appcontrol_rules")[0]["n"]
        return {"running": self._thread is not None, "rules": n, "mode": response_mode(self.settings)}


def _default_watch_folders() -> list[str]:
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    return [os.path.join(home, d) for d in ("Documents", "Desktop", "Pictures")]
