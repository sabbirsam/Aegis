"""AegisCore: wires every module together and aggregates state for the API/UI.

Design rules:
* No module failure may take the core down: every module is constructed, started and stopped inside
  a guard, and a failed module simply shows as ``unavailable`` in the dashboard.
* Only signature-backed MALICIOUS findings are ever auto-quarantined (policy lives in the scanner and
  real-time module); everything else stays ``reported`` (= pending) until the user acts.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from . import __version__
from .config import Settings, data_dir
from .db import DB
from .models import Finding, Verdict
from .notify import EventBus, toast
from .quarantine import Quarantine, QuarantineError

log = logging.getLogger("aegis.service")

# UI/API module name -> settings key under ``protection.``
MODULES = {
    "realtime": "realtime",
    "ransomware": "ransomware",
    "behavior": "behavior",
    "web": "web",
    "firewall": "firewall_monitor",
    "ai": "ml",
}
ALIASES = {"firewall_monitor": "firewall", "network": "firewall", "ml": "ai"}
MODULE_LABELS = {
    "realtime": "Real-time protection", "ransomware": "Ransomware protection",
    "behavior": "Behavior monitor", "web": "Web protection",
    "firewall": "Firewall and network monitor", "ai": "AI detection",
}
SCAN_OVERDUE_DAYS = 7
STALE_UPDATE_DAYS = 7

TRUSTED_NETWORK_PROCESSES = [
    "explorer.exe", "svchost.exe", "searchhost.exe", "searchapp.exe", "startmenuexperiencehost.exe",
    "shellexperiencehost.exe", "runtimebroker.exe", "backgroundtaskhost.exe", "applicationframehost.exe",
    "textinputhost.exe", "widgets.exe", "widgetservice.exe", "phoneexperiencehost.exe", "yourphone.exe",
    "msedgewebview2.exe", "spoolsv.exe", "lsass.exe", "services.exe", "wininit.exe", "system",
    "sihost.exe", "ctfmon.exe", "dashost.exe", "onedrive.exe", "ms-teams.exe",
]


def _selftest_fragments() -> dict[str, bytes]:
    """Self-test payloads for the bundled ``aegis_core.json`` rules, assembled at runtime so no source
    file ever contains the contiguous strings (and the literal EICAR file is never needed)."""
    return {
        "hash": ("AEGIS-" + "HASH-" + "SELFTEST").encode(),
        "pattern": ("AEGIS-" + "SHIELD-" + "0123" + "SIGNATURE-" + "SELFTEST").encode(),
    }


def selftest_payloads() -> dict[str, bytes]:
    return _selftest_fragments()


def _is_admin() -> bool:
    if os.name != "nt":
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def iso(ts: float | None) -> str | None:
    if not ts:
        return None
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(float(ts)))
    except (OSError, ValueError, OverflowError):
        return None


def _loads(s: Any, default: Any) -> Any:
    try:
        return json.loads(s) if s else default
    except (TypeError, ValueError):
        return default


class AegisCore:
    """Orchestrator. ``AegisCore()`` only constructs; ``start()`` launches the background protections."""

    def __init__(self, *, settings: Settings | None = None, db: DB | None = None):
        self.version = __version__
        self.started_at = time.time()
        self.data_dir = data_dir()
        self.settings = settings or Settings()
        self._apply_defaults()
        self.db = db or DB()
        self.bus = EventBus()
        try:
            from .tools.common import ensure_schema
            ensure_schema(self.db)
        except Exception:
            log.exception("tool schema failed")
        self.errors: dict[str, str] = {}
        self._lock = threading.RLock()
        self._started = False
        self._started_ts = 0.0
        self._toast_times: dict[str, float] = {}
        self._proc = None
        try:
            import psutil
            self._proc = psutil.Process()
            self._proc.cpu_percent(None)
            psutil.cpu_percent(None)
        except Exception:
            pass

        self.sigdb = self._make("sigdb", self._mk_sigdb)
        self.quarantine = Quarantine(self.db, self.data_dir / "quarantine")
        self.vault_dir = self.quarantine.vault
        self.scanner = self._make("scanner", lambda: __import__("aegis.engine.scanner", fromlist=["x"]).Scanner(self))
        self.realtime = self._make("realtime", lambda: self._cls("protection.realtime", "RealtimeProtection")(self))
        self.ransomware = self._make("ransomware", lambda: self._cls("protection.ransomware", "RansomwareShield")(self))
        self.behavior = self._make("behavior", lambda: self._cls("protection.behavior", "BehaviorMonitor")(self))
        self.network = self._make("network", lambda: self._cls("protection.firewall", "NetworkMonitor")(self))
        self.firewall = self._make("firewall", lambda: self._cls("protection.firewall", "FirewallManager")(self))
        self.web = self._make("web", lambda: self._cls("protection.web", "WebProtection")(self))
        self.updater = self._make("updater", lambda: self._cls("updater", "Updater")(self))
        self.scheduler = self._make("scheduler", self._mk_scheduler)
        from . import plugins as _plugins
        self.plugins = _plugins.load(self)  # feature plugins in aegis/plugins/ (each sets core.<name>)
        self._unsub = self.bus.subscribe(self._on_bus)

    # ------------------------------------------------------------------ construction helpers
    @staticmethod
    def _cls(module: str, name: str):
        import importlib
        return getattr(importlib.import_module(f"aegis.{module}"), name)

    def _make(self, name: str, factory):
        try:
            return factory()
        except Exception as exc:
            log.exception("module %s failed to initialise", name)
            self.errors[name] = repr(exc)
            return None

    def _mk_sigdb(self):
        from .engine.signatures import SignatureDB
        return SignatureDB()

    def _mk_scheduler(self):
        from .scheduler import Scheduler
        def quiet() -> bool:
            perf = getattr(self, "performance", None)
            return bool(perf is not None and perf.should_defer("scheduled_scan"))
        return Scheduler(self.settings, self.scanner, defer=quiet)

    def _apply_defaults(self) -> None:
        """Calmer defaults when keys are absent: limited real-time roots, trusted network processes."""
        patch: dict = {}
        if self.settings.get("realtime.include_user_profile") is None:
            patch.setdefault("realtime", {})["include_user_profile"] = False
        if self.settings.get("network.trusted_processes") is None:
            patch.setdefault("network", {})["trusted_processes"] = list(TRUSTED_NETWORK_PROCESSES)
        if self.settings.get("meta.first_run") is None:
            patch.setdefault("meta", {})["first_run"] = time.time()
        if patch:
            try:
                self.settings.update(patch)
            except OSError:
                log.warning("could not persist default settings")

    # ------------------------------------------------------------------ module access
    def module(self, name: str):
        return {"realtime": self.realtime, "ransomware": self.ransomware, "behavior": self.behavior,
                "firewall": self.network}.get(name)

    @staticmethod
    def canonical_module(name: str) -> str | None:
        name = ALIASES.get(name, name)
        return name if name in MODULES else None

    def module_enabled(self, name: str) -> bool:
        return bool(self.settings.get(f"protection.{MODULES[name]}", True))

    def module_running(self, name: str) -> bool:
        m = self.module(name)
        if m is None:
            return self.module_enabled(name) and name in ("web", "ai")
        try:
            return bool(m.status().get("running"))
        except Exception:
            return False

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True
            self._started_ts = time.time()
        for name in ("realtime", "ransomware", "behavior", "firewall"):
            if self.module_enabled(name):
                self._start_module(name)
        for comp in (self.scheduler, self.updater):
            if comp is not None:
                self._guard(f"start {comp.__class__.__name__}", comp.start)
        from . import plugins as _plugins
        _plugins.call_all(self, self.plugins, "start")
        self.db.log_event("info", "core", "Aegis Shield started", {"version": self.version})

    def stop(self) -> None:
        with self._lock:
            if not self._started:
                return
            self._started = False
        for name in ("realtime", "ransomware", "behavior", "firewall"):
            self._stop_module(name)
        for comp in (self.scheduler, self.updater):
            if comp is not None:
                self._guard(f"stop {comp.__class__.__name__}", comp.stop)
        from . import plugins as _plugins
        _plugins.call_all(self, self.plugins, "stop")
        self._guard("log", lambda: self.db.log_event("info", "core", "Aegis Shield stopped", {}))

    def close(self) -> None:
        self.stop()
        try:
            self._unsub()
        except Exception:
            pass
        self._guard("db close", self.db.close)

    def _guard(self, what: str, fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except Exception as exc:
            log.exception("%s failed", what)
            self.errors[what] = repr(exc)
            return None

    def _start_module(self, name: str) -> None:
        m = self.module(name)
        if m is not None:
            self._guard(f"start {name}", m.start)

    def _stop_module(self, name: str) -> None:
        m = self.module(name)
        if m is not None:
            self._guard(f"stop {name}", m.stop)

    def toggle(self, module: str, on: bool | None = None) -> dict:
        name = self.canonical_module(module)
        if name is None:
            raise KeyError(module)
        on = (not self.module_enabled(name)) if on is None else bool(on)
        self.settings.update({"protection": {MODULES[name]: on}})
        if self._started:
            if on and not self.module_running(name):
                self._stop_module(name)  # clear a dead worker so start() really starts again
            (self._start_module if on else self._stop_module)(name)
        label = MODULE_LABELS[name]
        self.db.log_event("info" if on else "warning", "protection",
                          f"{label} turned {'on' if on else 'off'}", {"module": name, "enabled": on})
        self.bus.publish("protection", {"module": name, "enabled": on,
                                        "message": f"{label} turned {'on' if on else 'off'}"})
        return {"module": name, "enabled": on}

    def apply_settings(self, before: dict | None = None) -> None:
        """Called after a settings change: start/stop modules whose toggle changed."""
        if not self._started:
            return
        for name in ("realtime", "ransomware", "behavior", "firewall"):
            want, running = self.module_enabled(name), self.module_running(name)
            if want and not running:
                self._start_module(name)
            elif not want and running:
                self._stop_module(name)

    # ------------------------------------------------------------------ scanning
    def scan_file(self, path: str) -> Finding:
        """Analyse one file (WebProtection.check_download uses this). Never raises."""
        from .engine.pipeline import analyze_file
        return analyze_file(path, self.settings, self.sigdb)

    # ------------------------------------------------------------------ bus -> events/notifications
    def _toast_ok(self, key: str, every: float = 10.0) -> bool:
        now = time.monotonic()
        if now - self._toast_times.get(key, -1e9) < every:
            return False
        self._toast_times[key] = now
        return bool(self.settings.get("notifications.toast", True)) and \
            bool(self.settings.get("notifications.toasts", True))

    def _on_bus(self, ev: dict) -> None:
        try:
            t, d = ev.get("type"), ev.get("data") or {}
            if t == "threat":
                f = d.get("finding") or {}
                action = f.get("action")
                msg = (f"{f.get('threat_name') or f.get('verdict', 'threat')}: "
                       f"{'quarantined' if action == 'quarantined' else 'needs your decision'}")
                self.db.log_event("warning", "alerts", msg,
                                  {"kind": "threat", "path": f.get("path"), "verdict": f.get("verdict"),
                                   "action": action, "qid": d.get("qid"),
                                   "pending": bool(d.get("needs_approval"))})
                if self._toast_ok("threat:" + str(f.get("path")), 5):
                    toast("Aegis Shield: threat", f"{msg}\n{os.path.basename(str(f.get('path') or ''))}")
            elif t in ("appcontrol.blocked", "behavior.contained"):
                # App control / containment (protection/appcontrol.py, containment.py): OS toast; the module itself
                # already wrote the audit event, and the UI shows the action toast from /api/events.
                if t == "appcontrol.blocked":
                    title, msg = "Aegis Shield: app control", f"{d.get('app')}: {d.get('kind')} activity to {d.get('target')}"
                    key = f"ac:{d.get('rule_id')}:{d.get('kind')}:{d.get('target')}"
                else:
                    title = "Aegis Shield: program contained" if d.get("contained") else "Aegis Shield: unusual behavior"
                    msg, key = f"{d.get('app')}: {d.get('summary') or 'needs your decision'}", f"bc:{d.get('incident_id')}"
                if self._toast_ok(key, 30):
                    toast(title, msg)
            elif t == "alert":
                mod = d.get("module", "?")
                msg = d.get("message") or f"{mod} alert"
                self.db.log_event("warning", "alerts", msg, {"kind": "alert", "source": mod, **{
                    k: v for k, v in d.items() if k in ("severity", "kind", "name", "pid", "reasons", "folder",
                                                         "path", "score", "exe", "port", "ip")}})
                if self._toast_ok(f"alert:{mod}:{d.get('kind')}:{d.get('name')}"):
                    toast(f"Aegis Shield: {mod}", msg)
        except Exception:
            log.exception("bus handler failed")

    # ------------------------------------------------------------------ detections
    def detection_row(self, det_id: int) -> dict | None:
        rows = self.db.query("SELECT * FROM detections WHERE id=?", (int(det_id),))
        return rows[0] if rows else None

    def detection_view(self, r: dict) -> dict:
        action = r.get("action") or "none"
        status = "quarantined" if action == "quarantined" else \
            "restricted" if action == "restricted" else \
            "gone" if action == "gone" else \
            "defender" if action == "defender_quarantined" else \
            "defender_allowed" if action == "defender_allowed" else \
            "ignored" if action in ("ignored", "excluded", "restored", "allowed_once") else "open"  # + app control
        return {"id": r["id"], "scan_id": r.get("scan_id"), "path": r.get("path"), "sha256": r.get("sha256"),
                "verdict": str(r.get("verdict") or "").upper(), "score": r.get("score"),
                "threat_name": r.get("threat_name") or "", "category": r.get("category") or "",
                "layers": _loads(r.get("layers"), {}), "reasons": _loads(r.get("reasons"), []),
                "timestamp": iso(r.get("ts")), "ts": r.get("ts"), "status": status, "action": action,
                "source": r.get("source")}

    def list_detections(self, verdict: str | None = None, status: str | None = None, q: str | None = None,
                        limit: int = 200, offset: int = 0, scan_id: int | None = None) -> list[dict]:
        sql, par = "SELECT * FROM detections WHERE 1=1", []
        if scan_id is not None:
            sql += " AND scan_id=?"; par.append(int(scan_id))
        if verdict:
            sql += " AND lower(verdict)=?"; par.append(verdict.lower())
        if status == "open":
            sql += " AND (action IS NULL OR action IN ('none','reported'))"
        elif status == "quarantined":
            sql += " AND action IN ('quarantined','defender_quarantined')"
        elif status == "ignored":
            sql += " AND action IN ('ignored','excluded','restored','allowed_once','gone','defender_allowed')"
        elif status == "restricted":  # app control: kept under a restrict rule
            sql += " AND action='restricted'"
        if q:
            like = "%" + q.replace("%", "").replace("_", "") + "%"
            sql += " AND (path LIKE ? OR threat_name LIKE ? OR sha256 LIKE ?)"; par += [like, like, like]
        sql += " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        par += [max(1, min(int(limit), 1000)), max(0, int(offset))]
        return [self.detection_view(r) for r in self.db.query(sql, tuple(par))]

    def quarantine_detection(self, det_id: int) -> dict:
        row = self.detection_row(det_id)
        if row is None:
            raise KeyError(det_id)
        if row.get("action") == "quarantined":
            return self.detection_view(row)
        path = row["path"]
        from .engine.pipeline import is_excluded_path
        if is_excluded_path(path, self.settings):
            # the user excluded this location: never move it, also not through "Quarantine all"
            self.db.execute("UPDATE detections SET action='excluded' WHERE id=?", (int(det_id),))
            return {**self.detection_view(self.detection_row(det_id)), "skipped": "excluded"}
        if not os.path.isfile(path):
            # nothing left to move: close the record so it stops waiting for a decision
            self.db.execute("UPDATE detections SET action='gone' WHERE id=?", (int(det_id),))
            return {**self.detection_view(self.detection_row(det_id)), "skipped": "missing"}
        sha = _sha256(path)
        if row.get("sha256") and sha != row["sha256"]:
            raise ValueError("The file has changed since it was flagged. Run a new scan first.")
        f = Finding(path=path, sha256=sha, verdict=Verdict(str(row["verdict"]).lower()),
                    score=row.get("score") or 0, threat_name=row.get("threat_name") or "",
                    category=row.get("category") or "", reasons=_loads(row.get("reasons"), []))
        qid = self.quarantine.add(f)  # QuarantineError propagates
        self.db.execute("UPDATE detections SET action='quarantined' WHERE id=?", (int(det_id),))
        self.db.log_event("warning", "alerts", "Quarantined by user", {"detection": det_id, "qid": qid, "path": path})
        self.bus.publish("quarantine", {"message": "File moved to quarantine", "path": path, "qid": qid})
        return self.detection_view(self.detection_row(det_id))

    # ------------------------------------------------------------------ history cleanup
    FINISHED_INCIDENTS = ("allowed", "restored", "removed")

    def cleanup_history(self, missing: bool = True, resolved: bool = False, quarantine_gone: bool = False,
                        incidents: bool = False, apply: bool = False) -> dict:
        """Records the user no longer needs. Counts only unless apply=True.

        missing: detections waiting for a decision whose file no longer exists (nothing is left to act on).
        resolved: detections already handled (ignored, excluded, restored, allowed once), kept only as history.
        quarantine_gone: quarantined copies whose original folder no longer exists (deleted for good).
        incidents: finished behaviour incidents (allowed, restored, removed) and open ones whose program is gone;
                   a contained program is never touched, so no restriction is left without its record.
        """
        out = {"detections_missing": [], "detections_resolved": [], "quarantine": [], "incidents": []}
        if missing:
            rows = self.db.query("SELECT id, path FROM detections WHERE action IS NULL OR action IN ('none','reported')")
            out["detections_missing"] = [r["id"] for r in rows if r["path"] and not os.path.exists(r["path"])]
        if resolved:
            rows = self.db.query("SELECT id FROM detections WHERE action IN ('ignored','excluded','restored','allowed_once',"
                                 "'gone','defender_quarantined','defender_allowed')")
            out["detections_resolved"] = [r["id"] for r in rows]
        if quarantine_gone:
            out["quarantine"] = [r["id"] for r in self.quarantine.list()
                                 if r.get("orig_path") and not os.path.isdir(os.path.dirname(r["orig_path"]))]
        if incidents:
            try:
                rows = self.db.query("SELECT id, path, state, contained FROM behavior_incidents")
            except Exception:
                rows = []
            out["incidents"] = [r["id"] for r in rows if not r["contained"] and (
                r["state"] in self.FINISHED_INCIDENTS
                or (r["state"] in ("open", "killed") and r["path"] and not os.path.exists(r["path"])))]
        counts = {k: len(v) for k, v in out.items()}
        if apply:
            for ids, table in ((out["detections_missing"] + out["detections_resolved"], "detections"),
                               (out["incidents"], "behavior_incidents")):
                for i in range(0, len(ids), 500):
                    chunk = ids[i:i + 500]
                    self.db.execute(f"DELETE FROM {table} WHERE id IN ({','.join('?' * len(chunk))})", tuple(chunk))
            failed = 0
            for qid in out["quarantine"]:
                try:
                    self.quarantine.delete(qid)
                except Exception:
                    failed += 1
            counts["quarantine_failed"] = failed
            self.db.log_event("info", "maintenance", "History cleaned up", counts)
            self.bus.publish("history.cleaned", {"level": "ok", "title": "History cleaned up", "counts": counts})
        return {"applied": bool(apply), "counts": counts}

    def close_missing(self, ids: list[int] | None = None) -> list[int]:
        """Open detections whose file no longer exists become 'gone' (resolved). ids=None means all open ones."""
        rows = self.db.query("SELECT id, path FROM detections WHERE action IS NULL OR action IN ('none','reported')")
        want = None if ids is None else {int(i) for i in ids}
        gone = [r["id"] for r in rows if (want is None or r["id"] in want) and r["path"]
                and not os.path.exists(r["path"])]
        for i in range(0, len(gone), 500):
            chunk = gone[i:i + 500]
            self.db.execute(f"UPDATE detections SET action='gone' WHERE id IN ({','.join('?' * len(chunk))})",
                            tuple(chunk))
        return gone

    def count_open_detections(self) -> int:
        return self.db.query("SELECT COUNT(*) AS n FROM detections WHERE action IS NULL OR action IN ('none','reported')")[0]["n"]

    def ignore_detection(self, det_id: int) -> dict:
        row = self.detection_row(det_id)
        if row is None:
            raise KeyError(det_id)
        if row.get("action") != "quarantined":
            self.db.execute("UPDATE detections SET action='ignored' WHERE id=?", (int(det_id),))
        self.db.log_event("info", "alerts", "Detection ignored once by user", {"detection": det_id, "path": row["path"]})
        return self.detection_view(self.detection_row(det_id))

    def exclude_detection(self, det_id: int, kind: str = "hash") -> dict:
        row = self.detection_row(det_id)
        if row is None:
            raise KeyError(det_id)
        if kind == "path":
            self.add_exclusion("path", row["path"])
        else:
            self.add_exclusion("hash", row["sha256"])
        if row.get("action") != "quarantined":
            self.db.execute("UPDATE detections SET action='excluded' WHERE id=?", (int(det_id),))
        return self.detection_view(self.detection_row(det_id))

    # ------------------------------------------------------------------ exclusions
    @staticmethod
    def exclusion_id(kind: str, value: str) -> str:
        return f"{kind}:{hashlib.sha1(value.lower().encode('utf-8', 'replace')).hexdigest()[:12]}"

    _EX_KEYS = {"path": "paths", "extension": "extensions", "hash": "hashes"}

    def list_exclusions(self) -> list[dict]:
        ex = self.settings.get("exclusions", {}) or {}
        meta = self.settings.get("meta.exclusion_times", {}) or {}
        out = []
        for kind, key in self._EX_KEYS.items():
            for v in ex.get(key, []) or []:
                eid = self.exclusion_id(kind, str(v))
                out.append({"id": eid, "kind": kind, "value": v, "created_at": iso(meta.get(eid))})
        return out

    def add_exclusion(self, kind: str, value: str, sync_defender: bool = True) -> dict:
        key = self._EX_KEYS[kind]
        cur = list((self.settings.get("exclusions", {}) or {}).get(key, []) or [])
        if value.lower() not in [str(x).lower() for x in cur]:
            cur.append(value)
        eid = self.exclusion_id(kind, value)
        times = dict(self.settings.get("meta.exclusion_times", {}) or {})
        times.setdefault(eid, time.time())
        self.settings.update({"exclusions": {key: cur}, "meta": {"exclusion_times": times}})
        self.db.log_event("info", "settings", "Exclusion added", {"kind": kind, "value": value})
        if kind in ("path", "extension"):
            self._resolve_excluded_detections()
        if sync_defender:
            self._defender_sync("add", kind, value)
        return {"id": eid, "kind": kind, "value": value, "created_at": iso(times[eid])}

    def _defender_sync(self, op: str, kind: str, value: str) -> None:
        """Safe in Aegis = safe in Microsoft Defender (exclusions mirrored; see plugins/defender.py)."""
        d = getattr(self, "defender", None)
        if d is None or not hasattr(d, "on_exclusion"):
            return
        paths = None
        if kind == "hash":  # Defender has no hash exclusions: exclude the file(s) with that hash instead
            try:
                rows = self.db.query("SELECT DISTINCT path FROM detections WHERE sha256=? AND path IS NOT NULL", (value,))
                rows += self.db.query("SELECT DISTINCT orig_path AS path FROM quarantine WHERE sha256=?", (value,))
                paths = list(dict.fromkeys(r["path"] for r in rows if r.get("path")))
            except Exception:
                paths = []
        try:
            d.on_exclusion(op, kind, value, paths)
        except Exception:
            log.exception("defender sync failed")

    def _resolve_excluded_detections(self) -> int:
        """Detections waiting for a decision inside an excluded location are settled as excluded."""
        from .engine.pipeline import is_excluded_path
        rows = self.db.query("SELECT id, path FROM detections WHERE action IS NULL OR action IN ('none','reported')")
        ids = [r["id"] for r in rows if r["path"] and is_excluded_path(r["path"], self.settings)]
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            self.db.execute(f"UPDATE detections SET action='excluded' WHERE id IN ({','.join('?' * len(chunk))})",
                            tuple(chunk))
        return len(ids)

    def remove_exclusion(self, eid: str) -> bool:
        for it in self.list_exclusions():
            if it["id"] == eid:
                key = self._EX_KEYS[it["kind"]]
                cur = [x for x in (self.settings.get("exclusions", {}) or {}).get(key, []) if x != it["value"]]
                self.settings.update({"exclusions": {key: cur}})
                self.db.log_event("info", "settings", "Exclusion removed", {"kind": it["kind"], "value": it["value"]})
                self._defender_sync("remove", it["kind"], it["value"])
                return True
        return False

    # ------------------------------------------------------------------ updates
    def reload_protection_data(self) -> None:
        """After an update/rollback: reload rules, model and blocklist."""
        if self.sigdb is not None:
            self._guard("sigdb reload", self.sigdb.reload)
        try:
            from .engine.ml import get_default_model
            get_default_model(reload=True)
        except Exception:
            log.exception("model reload failed")
        if self.web is not None:
            self._guard("web reload", self.web.reload)
        try:
            from .engine import pipeline
            pipeline.get_default_sigdb(reload=True)
        except Exception:
            pass

    def model_version(self) -> str:
        try:
            from .engine.ml import get_default_model
            m = get_default_model()
            return m.version or ("unavailable" if not m.available else "")
        except Exception:
            return "unavailable"

    # ------------------------------------------------------------------ dashboard
    def last_scan(self) -> dict | None:
        rows = self.db.query("SELECT * FROM scans WHERE status='completed' ORDER BY id DESC LIMIT 1")
        if not rows:
            return None
        r = rows[0]
        return {"id": r["id"], "kind": r["kind"], "finished_at": iso(r["finished"] or r["started"]),
                "finished": r["finished"], "files_scanned": r["files_scanned"], "threats": r["threats"]}

    def status(self) -> dict:
        causes: list[dict] = []
        threat = False
        n_mal = self.db.query("SELECT COUNT(*) AS n FROM detections WHERE lower(verdict)='malicious' "
                              "AND (action IS NULL OR action IN ('none','reported'))")[0]["n"]
        n_open = self.db.query("SELECT COUNT(*) AS n FROM detections WHERE lower(verdict) IN ('malicious','suspicious') "
                               "AND (action IS NULL OR action IN ('none','reported'))")[0]["n"]
        if n_mal:
            threat = True
            causes.append({"code": "threat", "text": f"{n_mal} file{'s' if n_mal != 1 else ''} flagged as malicious "
                           "still need your decision", "fix_label": "Review threats", "fix_action": "threats"})
        for name in MODULES:
            if not self.module_enabled(name):
                if name == "realtime":
                    threat = True
                causes.append({"code": f"off:{name}", "text": f"{MODULE_LABELS[name]} is turned off",
                               "fix_label": "Turn on", "fix_action": f"enable:{name}"})
        # Enabled but not actually running (crashed thread, failed start): never report "protected" then.
        if self._started and time.time() - self._started_ts > 30:
            for name in ("realtime", "ransomware", "behavior"):
                if self.module_enabled(name) and self.module(name) is not None and not self.module_running(name):
                    if name == "realtime":
                        threat = True
                    causes.append({"code": f"stopped:{name}", "text": f"{MODULE_LABELS[name]} stopped unexpectedly",
                                   "fix_label": "Restart", "fix_action": f"enable:{name}"})
        if n_open > n_mal:
            k = n_open - n_mal
            causes.append({"code": "open", "text": f"{k} suspicious file{'s' if k != 1 else ''} waiting for your decision",
                           "fix_label": "Review", "fix_action": "threats"})
        # signatures: only meaningful when an update source is configured
        try:
            us = self.updater.status() if self.updater else {}
        except Exception:
            us = {}
        if us.get("manifest_url"):
            res = us.get("last_result") or {}
            last_ok = us.get("last_check") if res.get("ok") else None
            if not last_ok:
                causes.append({"code": "never_updated", "text": "Signatures have never been updated from your update server",
                               "fix_label": "Update now", "fix_action": "update"})
            elif time.time() - last_ok > STALE_UPDATE_DAYS * 86400:
                causes.append({"code": "stale", "text": f"Signatures were last checked over {STALE_UPDATE_DAYS} days ago",
                               "fix_label": "Update now", "fix_action": "update"})
        ls = self.last_scan()
        ref = (ls or {}).get("finished") or self.settings.get("meta.first_run") or time.time()
        if time.time() - ref > SCAN_OVERDUE_DAYS * 86400:
            causes.append({"code": "scan_overdue",
                           "text": ("No scan has been run in over %d days" % SCAN_OVERDUE_DAYS),
                           "fix_label": "Scan now", "fix_action": "scan"})
        if self.errors and any(k in MODULES or k in ("realtime", "scanner", "sigdb") for k in self.errors):
            causes.append({"code": "module_error", "text": "A protection module failed to start: "
                           + ", ".join(sorted(self.errors)[:3]), "fix_label": "Overview", "fix_action": "#/overview"})
        state = "threat" if threat else ("attention" if causes else "protected")
        mods = {n: {"enabled": self.module_enabled(n), "running": self.module_running(n)} for n in MODULES}
        out = {"state": state, "causes": causes, "modules": mods, "is_admin": _is_admin(), "version": self.version}
        try:
            out.update(self._ui_status(causes))
        except Exception:
            log.exception("ui status failed")
            out.update({"badges": {"overview": len(causes), "scan": 0, "update": 0, "setup": 0},
                        "problems": [], "features": [], "scans": []})
        return out

    # ------------------------------------------------------------------ UI-facing status (badges, problems, tiles, scan cards)
    _PROBLEM_TEXT = {
        "realtime": ("Real-time file system protection", "Files are not checked when you open or download them.",
                     "Enable real-time file system protection"),
        "ransomware": ("Ransomware protection", "Your documents are not watched for ransomware activity.",
                       "Enable ransomware protection"),
        "behavior": ("Behavior monitor", "Suspicious program behavior is not being watched.", "Enable behavior monitor"),
        "web": ("Web protection", "Addresses and downloads are not checked.", "Enable web protection"),
        "firewall": ("Firewall and network monitor", "Unusual network activity is not being watched.",
                     "Enable network monitor"),
        "ai": ("AI detection", "The local AI model is not used to judge files.", "Enable AI detection"),
    }

    def scan_cards(self, limit: int = 10) -> list[dict]:
        rows = self.db.query("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (int(limit),))
        dismissed = {r["scan_id"] for r in self.db.query("SELECT scan_id FROM scan_dismissed")}
        cards = []
        for r in rows:
            cleaned = self.db.query("SELECT COUNT(*) AS n FROM detections WHERE scan_id=? AND action='quarantined'",
                                    (r["id"],))[0]["n"]
            state = {"failed": "error"}.get(r["status"], r["status"])
            if state in ("running", "paused"):
                result = "running"
            elif (r["threats"] or 0) > 0:
                result = "detections"
            else:
                result = "clean" if state == "completed" else state
            cards.append({"id": r["id"], "kind": r["kind"], "title": f"{(r['kind'] or 'scan').capitalize()} scan",
                          "state": state, "result": result, "started": iso(r["started"]),
                          "finished": iso(r["finished"]), "started_at": iso(r["started"]),
                          "finished_at": iso(r["finished"]), "files_scanned": r["files_scanned"],
                          "threats": r["threats"] or 0, "cleaned": cleaned, "dismissed": r["id"] in dismissed})
        return cards

    def dismiss_scan(self, scan_id: int) -> dict:
        if not self.db.query("SELECT id FROM scans WHERE id=?", (int(scan_id),)):
            raise KeyError(scan_id)
        self.db.execute("INSERT OR REPLACE INTO scan_dismissed(scan_id, ts) VALUES(?,?)", (int(scan_id), time.time()))
        return {"ok": True, "scan_id": int(scan_id), "dismissed": True}

    def _ui_status(self, causes: list[dict]) -> dict:
        problems = []
        for c in causes:
            code = c["code"]
            if code.startswith("off:"):
                m = code[4:]
                name, why, fix = self._PROBLEM_TEXT.get(m, (MODULE_LABELS.get(m, m), "", "Turn on"))
                problems.append({"id": code, "title": f"{name} is paused", "text": why or c["text"],
                                 "fix_label": fix, "fix_action": c["fix_action"]})
            else:
                title = {"threat": "Threats need your decision", "open": "Suspicious files are waiting",
                         "never_updated": "Detection engine has never been updated",
                         "stale": "Detection engine is out of date", "scan_overdue": "No recent scan",
                         "module_error": "A protection module failed to start"}.get(code, c["text"])
                problems.append({"id": code, "title": title, "text": c["text"],
                                 "fix_label": c["fix_label"], "fix_action": c["fix_action"]})
        undismissed = self.db.query(
            "SELECT COUNT(*) AS n FROM scans WHERE threats>0 AND id NOT IN (SELECT scan_id FROM scan_dismissed)")[0]["n"]
        disabled = sum(1 for n in MODULES if not self.module_enabled(n))
        out_of_date = any(c["code"] in ("never_updated", "stale") for c in causes)
        badges = {"overview": len(problems), "scan": undismissed, "update": 1 if out_of_date else 0, "setup": disabled}
        used = self.db.query("SELECT COUNT(*) AS n FROM netdevices")[0]["n"]
        features = [
            {"id": "folderguard", "title": "Folder guard", "configured": bool(self.settings.get("protected_folders"))},
            {"id": "web", "title": "Web protection", "configured": self.module_enabled("web")},
            {"id": "firewall", "title": "Firewall", "configured": self.module_enabled("firewall")},
            {"id": "ai", "title": "AI detection", "configured": self.module_enabled("ai")},
            {"id": "netinspector", "title": "Network inspector", "configured": used > 0},
            {"id": "securefiles", "title": "Secure files", "configured": True},
            {"id": "scheduler", "title": "Scheduler", "configured": bool(self.settings.get("schedules"))},
            {"id": "cleaner", "title": "System cleaner", "configured": bool(self.settings.get("meta.cleaner_used"))},
            {"id": "rollback", "title": "Update rollback", "configured": True},
        ]
        return {"badges": badges, "problems": problems, "features": features, "scans": self.scan_cards()}

    def health(self) -> dict:
        h: dict[str, Any] = {"uptime_s": int(time.time() - self.started_at), "db_ok": True}
        try:
            self.db.query("SELECT 1")
        except Exception:
            h["db_ok"] = False
        try:
            import psutil
            h["engine_cpu_pct"] = round(self._proc.cpu_percent(None), 1) if self._proc else 0
            h["engine_mem_mb"] = round(self._proc.memory_info().rss / 1048576, 1) if self._proc else 0
            h["system_cpu_pct"] = psutil.cpu_percent(None)
            h["system_mem_pct"] = psutil.virtual_memory().percent
        except Exception:
            h.setdefault("engine_cpu_pct", 0)
            h.setdefault("engine_mem_mb", 0)
        try:
            du = shutil.disk_usage(self.data_dir)
            h["disk_free_pct"] = round(100 * du.free / du.total, 1)
        except Exception:
            h["disk_free_pct"] = None
        try:
            h["realtime_queue"] = (self.realtime.status().get("queued", 0) if self.realtime else 0)
        except Exception:
            h["realtime_queue"] = 0
        return h

    def dashboard(self) -> dict:
        now = time.time()
        period = 30
        blocked_sql = ("SELECT COUNT(*) AS n FROM detections WHERE action='quarantined' AND ts>=? AND ts<?")
        cur = self.db.query(blocked_sql, (now - period * 86400, now + 60))[0]["n"]
        prev = self.db.query(blocked_sql, (now - 2 * period * 86400, now - period * 86400))[0]["n"]
        status = self.status()
        open_n = self.db.query("SELECT COUNT(*) AS n FROM detections WHERE lower(verdict) IN ('malicious','suspicious') "
                               "AND (action IS NULL OR action IN ('none','reported'))")[0]["n"]
        qn = self.db.query("SELECT COUNT(*) AS n FROM quarantine WHERE state='quarantined'")[0]["n"]
        history = self.scanner.history(10) if self.scanner else []
        return {
            "status": status, "is_admin": status["is_admin"], "version": self.version,
            "last_scan": self.last_scan(),
            "signature_version": getattr(self.sigdb, "version", "") if self.sigdb else "",
            "signature_rules": getattr(self.sigdb, "rule_count", 0) if self.sigdb else 0,
            "model_version": self.model_version(),
            "threats_blocked": cur, "threats_blocked_prev": prev, "period_days": period,
            "open_detections": open_n, "quarantine_count": qn,
            "scan_history": history, "health": self.health(),
            "unavailable_modules": dict(self.errors),
        }


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


__all__ = ["AegisCore", "QuarantineError", "selftest_payloads", "iso", "MODULES"]
