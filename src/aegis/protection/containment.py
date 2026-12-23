"""Behaviour containment: detect running programs that act outside their normal behaviour or reach for sensitive
assets, contain them reversibly, and explain what they were doing.

Detection sources:
* **Default (best effort, no admin):** every ``watch.poll_s`` (1.5 s) psutil looks at open files, connections and
  child processes of running programs. It catches files that are *open at the moment of the poll*; a program that
  opens, copies and closes a browser database between two polls is missed. It also flags unsigned programs running
  from Temp/Downloads and mass reads of Documents, and takes alerts from the behaviour monitor as evidence.
* **Reliable mode (admin, opt-in):** turns on object-access auditing (a SACL) on the watch-list files plus the
  "File System" audit policy and reads Security event 4663, which records every read with the process id. The original
  SACLs and audit policy are backed up and restored when the mode is turned off.

Containment (``containment.auto`` = ``high_confidence`` | ``ask`` (default until live-tested) | ``off``): suspend the process tree,
add an ``AegisShield:`` outbound firewall block for its executable, optionally set the Low integrity label (takes
effect on the next start). Every step is audited and undoable. Never contained: Windows/system processes, security
products, Microsoft-signed binaries, verified-signed binaries from Program Files (alert only), Aegis itself.

AI explanations are advisory (``core.ai.explain_behavior`` when present, else a rule-based summary): AI never removes
anything. "Remove" only happens on the user's click and goes through the normal, reversible quarantine.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import threading
import time
import xml.etree.ElementTree as ET
from typing import Any, Callable

from .appcontrol import PsutilApi, _default_runner, is_self_or_system, sha256_file
from .behavior_profile import SENSITIVE_AREAS, BehaviorProfiles, categorize, known_dirs
from .realtime import _SafeLog, cfg, is_under, norm

MODULE = "behavior"
AUTO_MODES = ("high_confidence", "ask", "off")
OPTIONS = ["keep_contained", "allow", "remove", "restore", "report"]
DEFAULTS = {
    # "ask" until containment has been tested on a real PC (it may misjudge unsigned backup or admin tools).
    # Switch the default back to "high_confidence" after live testing; see docs/PROGRESS_TRACKER.md.
    "containment.auto": "ask",
    "containment.low_integrity": False,
    "containment.trusted": [],            # [{path, sha256, app, ts}]: "Trust fully", never alerted on again
    "containment.strict": [],             # [{path, sha256, app, ts}]: "contain on the next suspicious action"
    "containment.threshold": 60,          # incident when the evidence score reaches this
    "containment.high_confidence": 100,   # or when any high-severity evidence appears
    "watch.poll_s": 1.5,
    "watch.mass_read_threshold": 25,      # distinct Documents files open within 60 s
    "watch.trusted_every": 10,            # signed programs from Program Files are checked every Nth poll
    "watch.reliable_mode": False,
    # Listing a process's open files is by far the most expensive check (psutil walks every handle), so each
    # poll spends at most this much time on it. New programs go first; the rest take turns over later polls.
    "watch.files_budget_ms": 150,
    "watch.new_process_s": 60,
    # The poll never uses more than about 1/(1+N) of a core: after a slow poll it waits N times as long.
    "watch.idle_ratio": 4,
}
FS_AUDIT_GUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"  # "File System" audit subcategory

SCHEMA = """
CREATE TABLE IF NOT EXISTS behavior_incidents(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, updated REAL, pid INTEGER,
  app TEXT, path TEXT, sha256 TEXT, state TEXT, contained INTEGER, severity TEXT, score REAL, evidence TEXT,
  actions TEXT, owner TEXT, signer TEXT, explanation TEXT, qid TEXT);
CREATE TABLE IF NOT EXISTS behavior_sacl_backup(path TEXT PRIMARY KEY, sddl TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS behavior_kv(k TEXT PRIMARY KEY, v TEXT);
"""


# ============================================================================ sensitive assets
def sensitive_assets(env: dict | None = None) -> list[dict]:
    """Watch-list: {category, name, path, owners} (owners = executable names that legitimately use it)."""
    env = env if env is not None else dict(os.environ)
    home = env.get("USERPROFILE") or os.path.expanduser("~")
    appdata = env.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    local = env.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    j = os.path.join
    out: list[dict] = []

    def add(cat, name, path, owners):
        out.append({"category": cat, "name": name, "path": path, "owners": {o.lower() for o in owners}})
    for bname, base, exe in (("Chrome", j(local, "Google", "Chrome", "User Data"), "chrome.exe"),
                             ("Edge", j(local, "Microsoft", "Edge", "User Data"), "msedge.exe"),
                             ("Brave", j(local, "BraveSoftware", "Brave-Browser", "User Data"), "brave.exe")):
        add("browser_profile", f"{bname} Local State", j(base, "Local State"), [exe])
        for prof in ("Default", "Profile 1", "Profile 2", "Profile 3"):
            add("browser_profile", f"{bname} saved passwords", j(base, prof, "Login Data"), [exe])
            add("browser_profile", f"{bname} cookies", j(base, prof, "Network", "Cookies"), [exe])
            add("browser_profile", f"{bname} cookies", j(base, prof, "Cookies"), [exe])
            add("crypto_wallet", f"{bname} wallet extensions", j(base, prof, "Local Extension Settings"), [exe])
    ff = j(appdata, "Mozilla", "Firefox", "Profiles")
    try:
        for d in os.listdir(ff):
            add("browser_profile", "Firefox saved passwords", j(ff, d, "logins.json"), ["firefox.exe"])
            add("browser_profile", "Firefox key database", j(ff, d, "key4.db"), ["firefox.exe"])
            add("browser_profile", "Firefox cookies", j(ff, d, "cookies.sqlite"), ["firefox.exe"])
    except OSError:
        pass
    for name, sub, exe in (("Exodus wallet", "Exodus", "exodus.exe"), ("Electrum wallet", "Electrum", "electrum.exe"),
                           ("Ethereum keystore", j("Ethereum", "keystore"), "geth.exe"),
                           ("Atomic wallet", "atomic", "atomic wallet.exe"), ("Bitcoin wallet", "Bitcoin", "bitcoin-qt.exe")):
        add("crypto_wallet", name, j(appdata, sub), [exe])
    add("ssh_keys", "SSH keys", j(home, ".ssh"), ["ssh.exe", "ssh-agent.exe", "git.exe", "scp.exe", "sftp.exe",
                                                   "code.exe", "putty.exe", "pageant.exe", "winscp.exe"])
    add("chat_tokens", "Discord login token", j(appdata, "discord", "Local Storage"), ["discord.exe"])
    add("chat_tokens", "Telegram session (tdata)", j(appdata, "Telegram Desktop", "tdata"), ["telegram.exe"])
    for p in (j(appdata, "Microsoft", "Credentials"), j(local, "Microsoft", "Credentials"),
              j(appdata, "Microsoft", "Protect"), j(local, "Microsoft", "Vault")):
        add("credential_store", "Windows Credentials", p, ["lsass.exe", "svchost.exe"])
    return out


def classify_asset(path: str, assets: list[dict]) -> dict | None:
    try:
        p = norm(path)
    except Exception:
        return None
    for a in assets:
        if is_under(p, norm(a["path"])):
            return a
    return None


# ============================================================================ installed software
def read_uninstall_entries() -> list[dict]:
    out: list[dict] = []
    try:
        import winreg
    except ImportError:
        return out
    base = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive, sub in ((winreg.HKEY_LOCAL_MACHINE, base), (winreg.HKEY_CURRENT_USER, base),
                      (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")):
        try:
            k = winreg.OpenKey(hive, sub)
        except OSError:
            continue
        with k:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(k, name) as sk:
                        e = {}
                        for f in ("DisplayName", "Publisher", "InstallLocation", "UninstallString", "DisplayIcon"):
                            try:
                                e[f] = str(winreg.QueryValueEx(sk, f)[0])
                            except OSError:
                                e[f] = ""
                        if e["DisplayName"]:
                            out.append(e)
                except OSError:
                    continue
    return out


def owner_software(exe: str, entries: list[dict]) -> dict | None:
    """Installed product whose InstallLocation (or DisplayIcon folder) contains ``exe``; longest match wins."""
    try:
        p = norm(exe)
    except Exception:
        return None
    best, best_len = None, -1
    for e in entries:
        cands = [e.get("InstallLocation") or ""]
        icon = (e.get("DisplayIcon") or "").split(",")[0].strip('"')
        if icon:
            cands.append(os.path.dirname(icon))
        for c in cands:
            c = c.strip().strip('"')
            if len(c) < 4:
                continue
            try:
                nc = norm(c)
            except Exception:
                continue
            if is_under(p, nc) and len(nc) > best_len:
                best, best_len = e, len(nc)
    if best is None:
        return None
    return {"name": best.get("DisplayName", ""), "publisher": best.get("Publisher", ""),
            "install_location": best.get("InstallLocation", ""), "uninstall_string": best.get("UninstallString", "")}


def _default_signer(path: str) -> dict:
    try:
        from ..tools.authenticode import verify
        r = verify(path)
        return {"status": r.get("status", "unknown"), "signer": r.get("signer", "")}
    except Exception:
        return {"status": "unknown", "signer": ""}


def _program_files() -> list[str]:
    env = os.environ
    return [norm(x) for x in (env.get("ProgramFiles"), env.get("ProgramFiles(x86)"), env.get("ProgramW6432")) if x]


# ============================================================================ reliable mode (SACL + 4663)
def _ps_quote(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


class SaclAuditor:
    """Object-access auditing on watch-list files. Needs admin. Fully reversible: original SACLs and the audit
    policy setting are stored in SQLite before anything changes."""

    def __init__(self, db: Any, runner: Callable | None = None, is_admin: Callable[[], bool] | None = None):
        self.db = db
        self.run = runner or _default_runner
        if is_admin is None:
            from .firewall import _default_is_admin as is_admin
        self.is_admin = is_admin

    def _ps(self, script: str) -> tuple[int, str, str]:
        return self.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])

    def _kv(self, k: str, v: str | None = None) -> str | None:
        if v is None:
            rows = self.db.query("SELECT v FROM behavior_kv WHERE k=?", (k,))
            return rows[0]["v"] if rows else None
        self.db.execute("INSERT OR REPLACE INTO behavior_kv(k,v) VALUES(?,?)", (k, v))
        return v

    @staticmethod
    def parse_auditpol(text: str) -> dict:
        try:
            rows = list(csv.DictReader(io.StringIO(text.strip())))
            setting = (rows[0].get("Inclusion Setting") or "") if rows else ""
        except Exception:
            setting = ""
        low = setting.lower()
        return {"success": "success" in low, "failure": "failure" in low, "raw": setting}

    def status(self) -> dict:
        n = self.db.query("SELECT COUNT(*) AS n FROM behavior_sacl_backup")[0]["n"]
        return {"enabled": n > 0 or bool(self._kv("auditpol_backup")), "files": n}

    def enable(self, paths: list[str]) -> dict:
        if not self.is_admin():
            return {"ok": False, "error": "needs_admin",
                    "message": "Reliable mode needs administrator rights (it changes the audit policy and file SACLs)."}
        if self._kv("auditpol_backup") is None:
            rc, out, err = self.run(["auditpol", "/get", f"/subcategory:{FS_AUDIT_GUID}", "/r"])
            if rc != 0:
                return {"ok": False, "error": "auditpol_failed", "message": (out or err)[:300]}
            self._kv("auditpol_backup", json.dumps(self.parse_auditpol(out)))
        rc, out, err = self.run(["auditpol", "/set", f"/subcategory:{FS_AUDIT_GUID}", "/success:enable"])
        if rc != 0:
            return {"ok": False, "error": "auditpol_failed", "message": (out or err)[:300]}
        done, errors = [], []
        for p in paths:
            if not os.path.exists(p) or '"' in p:
                continue
            if self.db.query("SELECT 1 FROM behavior_sacl_backup WHERE path=?", (p,)):
                done.append(p)
                continue
            rc, out, err = self._ps(f"(Get-Acl -Audit -LiteralPath {_ps_quote(p)}).GetSecurityDescriptorSddlForm('Audit')")
            if rc != 0:
                errors.append(f"{p}: {(out or err).strip()[:200]}")
                continue
            self.db.execute("INSERT OR REPLACE INTO behavior_sacl_backup(path,sddl,ts) VALUES(?,?,?)",
                            (p, out.strip(), time.time()))
            script = (f"$p={_ps_quote(p)};$a=Get-Acl -Audit -LiteralPath $p;"
                      "$r=New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone','ReadData',"
                      "'Success');$a.AddAuditRule($r);Set-Acl -LiteralPath $p -AclObject $a")
            rc, out, err = self._ps(script)
            if rc != 0:
                errors.append(f"{p}: {(out or err).strip()[:200]}")
                self.db.execute("DELETE FROM behavior_sacl_backup WHERE path=?", (p,))
                continue
            done.append(p)
        self.db.log_event("warning", MODULE, "Reliable behaviour mode enabled (file auditing)",
                          {"files": len(done), "errors": errors})
        return {"ok": not errors, "files": done, "errors": errors}

    def disable(self) -> dict:
        errors, restored = [], []
        for r in self.db.query("SELECT * FROM behavior_sacl_backup"):
            p, sddl = r["path"], (r["sddl"] or "").strip()
            if sddl and sddl not in ("S:", ""):
                script = (f"$p={_ps_quote(p)};$a=Get-Acl -Audit -LiteralPath $p;"
                          f"$a.SetSecurityDescriptorSddlForm({_ps_quote(sddl)},'Audit');Set-Acl -LiteralPath $p -AclObject $a")
            else:
                script = (f"$p={_ps_quote(p)};$a=Get-Acl -Audit -LiteralPath $p;"
                          "$a.RemoveAuditRuleAll((New-Object System.Security.AccessControl.FileSystemAuditRule("
                          "'Everyone','ReadData','Success')));Set-Acl -LiteralPath $p -AclObject $a")
            if not os.path.exists(p):
                rc, out, err = 0, "", ""
            else:
                rc, out, err = self._ps(script)
            if rc == 0:
                restored.append(p)
                self.db.execute("DELETE FROM behavior_sacl_backup WHERE path=?", (p,))
            else:
                errors.append(f"{p}: {(out or err).strip()[:200]}")
        bk = self._kv("auditpol_backup")
        if bk and not errors:
            orig = json.loads(bk)
            rc, out, err = self.run(["auditpol", "/set", f"/subcategory:{FS_AUDIT_GUID}",
                                     f"/success:{'enable' if orig.get('success') else 'disable'}",
                                     f"/failure:{'enable' if orig.get('failure') else 'disable'}"])
            if rc == 0:
                self.db.execute("DELETE FROM behavior_kv WHERE k='auditpol_backup'")
            else:
                errors.append("auditpol: " + (out or err).strip()[:200])
        self.db.log_event("info" if not errors else "error", MODULE, "Reliable behaviour mode turned off",
                          {"restored": len(restored), "errors": errors})
        return {"ok": not errors, "restored": restored, "errors": errors}

    def read_events(self, max_events: int = 200) -> list[dict]:
        rc, out, err = self.run(["wevtutil", "qe", "Security", "/q:*[System[(EventID=4663)]]", "/f:xml",
                                 f"/c:{int(max_events)}", "/rd:true"])
        if rc != 0 or not out.strip():
            return []
        return self.parse_4663(out)

    @staticmethod
    def parse_4663(text: str) -> list[dict]:
        out = []
        for chunk in re.findall(r"<Event[ >].*?</Event>", text, re.S):
            try:
                root = ET.fromstring(chunk)
            except ET.ParseError:
                continue
            ns = {"e": root.tag.split("}")[0].strip("{")} if root.tag.startswith("{") else {}
            pre = "e:" if ns else ""
            data = {d.get("Name"): (d.text or "") for d in root.iter() if d.tag.endswith("Data")}
            rec = root.find(f".//{pre}EventRecordID", ns)
            tc = root.find(f".//{pre}TimeCreated", ns)
            pid_s = data.get("ProcessId", "0") or "0"
            try:
                pid = int(pid_s, 16) if pid_s.lower().startswith("0x") else int(pid_s)
            except ValueError:
                pid = 0
            out.append({"record": int(rec.text) if rec is not None and rec.text else 0,
                        "time": tc.get("SystemTime") if tc is not None else "", "object": data.get("ObjectName", ""),
                        "process": data.get("ProcessName", ""), "pid": pid})
        return out


# ============================================================================ containment
def _loads(s: Any, d: Any) -> Any:
    try:
        return json.loads(s) if s else d
    except (TypeError, ValueError):
        return d


class Containment:
    def __init__(self, core: Any, *, proc_api: Any = None, firewall: Any = None, icacls_runner: Callable | None = None,
                 signer: Callable[[str], dict] | None = None, uninstall_reader: Callable[[], list[dict]] | None = None,
                 sacl: SaclAuditor | None = None, profiles: BehaviorProfiles | None = None, assets: list[dict] | None = None,
                 dirs: dict | None = None, clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 sync_ai: bool = False):
        self.core = core
        self.settings = getattr(core, "settings", None)
        self.db = core.db
        self.log = _SafeLog(core, MODULE)
        self.proc = proc_api or PsutilApi()
        self._firewall = firewall
        self.icacls = icacls_runner or _default_runner
        self.signer_fn = signer or _default_signer
        self.uninstall_reader = uninstall_reader or read_uninstall_entries
        self.clock, self.sleep, self.sync_ai = clock, sleep, sync_ai
        for stmt in SCHEMA.strip().split(";"):
            if stmt.strip():
                self.db.execute(stmt)
        self.profiles = profiles or BehaviorProfiles(self.db, self.settings, clock)
        self.sacl = sacl or SaclAuditor(self.db)
        self._assets = assets
        self._dirs = dirs
        self._lock = threading.RLock()
        self._sign_cache: dict[tuple, dict] = {}
        self._sha_cache: dict[tuple, str] = {}
        self._uninstall: tuple[float, list[dict]] | None = None
        self._cases: dict[int, dict] = {}       # pid -> {evidence, score, incident_id, ...}
        self._pids_seen: set[int] = set()
        self._allowed: set[tuple[str, str]] = set()  # (path, sha) allowed this session
        self._doc_reads: dict[int, dict[str, float]] = {}
        self._ticks = 0
        self._first_seen: dict[int, float] = {}   # pid -> when first polled
        self._files_turn: dict[int, int] = {}     # pid -> tick when its open files were last listed
        self._tick_conns: dict[int, list[dict]] | None = None
        self._tick_kids: dict[int, list[dict]] | None = None
        self._files_left = 0.0
        self.last_tick_s = 0.0
        self._last_record = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._unsub: Callable | None = None

    # ------------------------------------------------------------------ settings
    def _c(self, key: str) -> Any:
        return cfg(self.settings, key, DEFAULTS[key])

    @property
    def firewall(self):
        return self._firewall if self._firewall is not None else getattr(self.core, "firewall", None)

    @property
    def assets(self) -> list[dict]:
        if self._assets is None:
            self._assets = sensitive_assets()
        return self._assets

    @property
    def dirs(self) -> dict:
        if self._dirs is None:
            self._dirs = known_dirs()
        return self._dirs

    def settings_view(self) -> dict:
        return {"containment": {"auto": self._auto_mode(), "modes": list(AUTO_MODES),
                                "low_integrity": bool(self._c("containment.low_integrity")),
                                "threshold": self._c("containment.threshold"),
                                "high_confidence": self._c("containment.high_confidence")},
                "baseline": {"learning_days": self.profiles._c("learning_days"),
                             "learning_runs": self.profiles._c("learning_runs")},
                "watch": {"poll_s": self._c("watch.poll_s"), "mass_read_threshold": self._c("watch.mass_read_threshold"),
                          "reliable_mode": bool(self._c("watch.reliable_mode")), "reliable": self.sacl.status()},
                "honesty": {
                    "default_mode": "Polls open files and connections every 1-2 seconds. A program that reads a "
                                    "browser or wallet file and closes it between two polls is missed.",
                    "reliable_mode": "Uses Windows file auditing (needs administrator rights) and records every read of "
                                     "the watch-list files with the process id, so short reads are caught too, "
                                     "a moment after they happen.",
                    "limits": "Detection happens after the access started: data may already have been read. Aegis "
                              "runs in user mode without a kernel driver and cannot guarantee a device can never be "
                              "hacked. Keep Microsoft Defender on."}}

    # ------------------------------------------------------------------ per-program choices from "Allow"
    def _plist(self, name: str) -> list[dict]:
        v = self._c(f"containment.{name}")
        return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []

    def _set_plist(self, name: str, items: list[dict]) -> None:
        if isinstance(self.settings, dict):
            self.settings.setdefault("containment", {})[name] = items
        else:
            self.settings.update({"containment": {name: items}})

    def _in_plist(self, name: str, exe: str, sha: str) -> bool:
        p = norm(exe)
        return any(norm(x.get("path", "")) == p and x.get("sha256") == sha for x in self._plist(name))

    def _add_plist(self, name: str, inc: dict) -> None:
        items = [x for x in self._plist(name)
                 if not (norm(x.get("path", "")) == norm(inc["path"]) and x.get("sha256") == inc["sha256"])]
        items.append({"path": inc["path"], "sha256": inc["sha256"], "app": inc["app"], "ts": self.clock()})
        self._set_plist(name, items[-500:])

    def _drop_plist(self, name: str, path: str, sha: str | None = None) -> bool:
        items = self._plist(name)
        keep = [x for x in items if not (norm(x.get("path", "")) == norm(path) and (sha is None or x.get("sha256") == sha))]
        if len(keep) != len(items):
            self._set_plist(name, keep)
            return True
        return False

    def program_choices(self) -> dict:
        return {"trusted": self._plist("trusted"), "strict": self._plist("strict")}

    def forget_choice(self, name: str, path: str, sha: str | None = None) -> dict:
        if name not in ("trusted", "strict"):
            raise ValueError("list must be trusted or strict")
        removed = self._drop_plist(name, path, sha)
        if removed:
            self.db.log_event("info", MODULE, f"Removed from {name} programs: {os.path.basename(path)}", {"path": path})
        return {"ok": True, "removed": removed, **self.program_choices()}

    def _should_contain(self, exe: str, sha: str, high: bool) -> bool:
        """Auto-contain: high confidence in high_confidence mode, or any incident for a program the user put on watch."""
        if self._in_plist("strict", exe, sha):
            return True
        return high and self._auto_mode() == "high_confidence"

    def _forget_cases(self, exe: str) -> None:
        """Start scoring this program from zero (after the user decided on its incident)."""
        p = norm(exe)
        with self._lock:
            for pid in [k for k, c in self._cases.items() if norm(c.get("exe", "")) == p]:
                self._cases.pop(pid, None)

    def _auto_mode(self) -> str:
        m = str(self._c("containment.auto") or "ask").lower()
        return m if m in AUTO_MODES else "ask"

    def update_settings(self, body: dict) -> dict:
        patch: dict = {}
        c = body.get("containment") or {}
        if "auto" in c:
            if c["auto"] not in AUTO_MODES:
                raise ValueError("containment.auto must be high_confidence, ask or off.")
            patch.setdefault("containment", {})["auto"] = c["auto"]
        if "low_integrity" in c:
            patch.setdefault("containment", {})["low_integrity"] = bool(c["low_integrity"])
        for k, lo, hi in (("threshold", 10, 500), ("high_confidence", 20, 1000)):
            if k in c:
                patch.setdefault("containment", {})[k] = max(lo, min(hi, int(c[k])))
        b = body.get("baseline") or {}
        for k, lo, hi in (("learning_days", 0, 60), ("learning_runs", 0, 1000)):
            if k in b:
                patch.setdefault("baseline", {})[k] = max(lo, min(hi, float(b[k]) if k == "learning_days" else int(b[k])))
        w = body.get("watch") or {}
        if "poll_s" in w:
            patch.setdefault("watch", {})["poll_s"] = max(1.0, min(10.0, float(w["poll_s"])))
        if "mass_read_threshold" in w:
            patch.setdefault("watch", {})["mass_read_threshold"] = max(5, min(1000, int(w["mass_read_threshold"])))
        result: dict = {}
        if "reliable_mode" in w:
            want = bool(w["reliable_mode"])
            if want and not self._c("watch.reliable_mode"):
                res = self.sacl.enable([a["path"] for a in self.assets if os.path.isfile(a["path"])])
                result["reliable"] = res
                if not res.get("ok") and res.get("error") == "needs_admin":
                    raise PermissionError(res["message"])
                patch.setdefault("watch", {})["reliable_mode"] = True
            elif not want and self._c("watch.reliable_mode"):
                res = self.sacl.disable()
                result["reliable"] = res
                patch.setdefault("watch", {})["reliable_mode"] = not res.get("ok")
        if patch:
            self.settings.update(patch)
            self.db.log_event("info", MODULE, "Behaviour protection settings changed", patch)
        return {**self.settings_view(), **result}

    # ------------------------------------------------------------------ facts about a program
    def signer(self, exe: str) -> dict:
        try:
            st = os.stat(exe)
            key = (norm(exe), st.st_mtime_ns)
        except OSError:
            return {"status": "unknown", "signer": ""}
        if key not in self._sign_cache:
            self._sign_cache[key] = self.signer_fn(exe)
        return self._sign_cache[key]

    def sha(self, exe: str) -> str:
        try:
            st = os.stat(exe)
            key = (norm(exe), st.st_mtime_ns, st.st_size)
        except OSError:
            return ""
        if key not in self._sha_cache:
            try:
                self._sha_cache[key] = sha256_file(exe) if st.st_size <= 512 * 1024 * 1024 else ""
            except OSError:
                return ""
        return self._sha_cache[key]

    def owner(self, exe: str) -> dict | None:
        now = self.clock()
        if self._uninstall is None or now - self._uninstall[0] > 600:
            try:
                self._uninstall = (now, list(self.uninstall_reader()))
            except Exception:
                self._uninstall = (now, [])
        return owner_software(exe, self._uninstall[1])

    def never_contain(self, pid: int, name: str, exe: str) -> str | None:
        """Reason this process must only be alerted on, or None if it may be contained."""
        if is_self_or_system(pid, name, exe):
            return "Windows, security software or Aegis itself"
        if not exe:
            return "executable path unknown"
        sig = self.signer(exe)
        if sig.get("status") == "valid":
            if "microsoft" in (sig.get("signer") or "").lower():
                return "signed by Microsoft"
            if any(is_under(norm(exe), r) for r in _program_files()):
                return "verified signature, installed in Program Files"
        return None

    def _trusted_install(self, exe: str) -> bool:
        return bool(exe) and self.signer(exe).get("status") == "valid" and any(
            is_under(norm(exe), r) for r in _program_files())

    # ------------------------------------------------------------------ evidence intake
    def add_evidence(self, pid: int, name: str, exe: str, action: str, target: str, why: str, severity: str,
                     weight: float, kind: str = "") -> dict | None:
        """Record one piece of evidence for a process; may open an incident and contain. Returns the incident if one
        was created or updated."""
        if not exe or (norm(exe), self.sha(exe)) in self._allowed or self._in_plist("trusted", exe, self.sha(exe)):
            return None
        # user exclusions: a program in an excluded folder, or work inside an excluded folder (builds, dev servers)
        from ..engine.pipeline import is_excluded_path
        if is_excluded_path(exe, self.settings) or (action == "file" and is_excluded_path(target, self.settings)):
            return None
        # "Something new" alone is not enough for a trusted program (browsers and editors reach new servers all day).
        # Real warning signs (high severity: credential stores, mass reads, other apps' secrets) still count.
        if kind in ("net", "child", "area") and severity != "high" and self.never_contain(pid, name, exe):
            return None
        now = self.clock()
        with self._lock:
            case = self._cases.setdefault(pid, {"pid": pid, "name": name, "exe": exe, "evidence": [], "score": 0.0,
                                                "keys": set(), "incident_id": None})
            key = (action, target)
            if key in case["keys"]:
                return None
            case["keys"].add(key)
            ev = {"ts": now, "time": time.strftime("%H:%M:%S", time.localtime(now)), "action": action,
                  "target": target, "why": why, "severity": severity, "weight": weight, "kind": kind}
            case["evidence"].append(ev)
            case["score"] += weight
            high = severity == "high" or case["score"] >= float(self._c("containment.high_confidence"))
            if case["incident_id"] is not None:
                return self._append(case, ev, high)
            if not high and case["score"] < float(self._c("containment.threshold")):
                return None
            return self._open_incident(case, high)

    def _append(self, case: dict, ev: dict, high: bool) -> dict | None:
        inc = self._get(case["incident_id"])
        if inc is None:
            return None
        inc["evidence"].append(ev)
        inc["score"] = case["score"]
        if high and inc["severity"] != "high":
            inc["severity"] = "high"
        self._save(inc)
        if not inc["contained"] and inc["state"] == "open" and self._should_contain(inc["path"], inc["sha256"], high) \
                and not inc.get("never_contain"):
            self._contain(inc)
            self._publish(inc)
        return inc

    def _open_incident(self, case: dict, high: bool) -> dict:
        exe, pid = case["exe"], case["pid"]
        sha = self.sha(exe)
        now = self.clock()
        never = self.never_contain(pid, case["name"], exe)
        inc = {"ts": now, "updated": now, "pid": pid, "app": os.path.basename(exe), "path": exe, "sha256": sha,
               "state": "open", "contained": False, "severity": "high" if high else "medium", "score": case["score"],
               "evidence": list(case["evidence"]), "actions": [], "owner": self.owner(exe), "signer": self.signer(exe),
               "explanation": None, "qid": None, "never_contain": never}
        cur = self.db.execute("INSERT INTO behavior_incidents(ts,updated,pid,app,path,sha256,state,contained,severity,"
                              "score,evidence,actions,owner,signer,explanation,qid) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (now, now, pid, inc["app"], exe, sha, "open", 0, inc["severity"], inc["score"], "[]", "[]",
                               json.dumps(inc["owner"]), json.dumps(inc["signer"]), "null", None))
        inc["id"] = cur.lastrowid
        case["incident_id"] = inc["id"]
        inc["explanation"] = rule_explanation(inc)
        self.db.log_event("warning", MODULE, f"Unusual behaviour: {inc['app']}",
                          {"incident": inc["id"], "pid": pid, "path": exe, "score": inc["score"],
                           "severity": inc["severity"], "never_contain": never})
        if not never and self._should_contain(exe, sha, high):
            self._contain(inc)
        self._save(inc)
        self._publish(inc)
        self._explain_ai(inc)
        return inc

    # ------------------------------------------------------------------ containment steps
    def _tree(self, pid: int) -> list[dict]:
        kids = [c for c in self.proc.children(pid) if not is_self_or_system(c.get("pid"), c.get("name", ""),
                                                                              c.get("exe", ""))]
        return kids

    def _step(self, inc: dict, action: str, target: str, ok: bool, detail: str = "", undo: dict | None = None) -> None:
        inc["actions"].append({"ts": self.clock(), "action": action, "target": target, "ok": ok, "detail": detail,
                               "undo": undo, "undone": False})
        self.db.log_event("warning" if ok else "error", MODULE, f"Containment: {action} {target}",
                          {"incident": inc.get("id"), "ok": ok, "detail": detail})

    def _contain(self, inc: dict) -> None:
        pid = inc["pid"]
        if inc.get("never_contain") or is_self_or_system(pid, inc["app"], inc["path"]):
            return
        ok = self.proc.suspend(pid)
        self._step(inc, "suspend", f"pid {pid}", ok, undo={"kind": "resume", "pid": pid})
        for c in self._tree(pid):
            okc = self.proc.suspend(c["pid"])
            self._step(inc, "suspend", f"pid {c['pid']} ({c.get('name')})", okc, undo={"kind": "resume", "pid": c["pid"]})
        fw = self.firewall
        if fw is not None:
            res = fw.add_rule(f"Contain i{inc['id']} block", "block", "out", program=inc["path"],
                              description="Aegis Shield containment")
            name = res.get("name") or fw.full_name(f"Contain i{inc['id']} block")
            self._step(inc, "firewall_block", inc["path"], bool(res.get("ok")),
                       "" if res.get("ok") else str(res.get("message") or res.get("error")),
                       undo={"kind": "fw_delete", "name": name} if res.get("ok") else None)
        if self._c("containment.low_integrity"):
            res = self._icacls(inc["path"], "low")
            self._step(inc, "low_integrity", inc["path"], res["ok"], res.get("message", ""),
                       undo={"kind": "integrity_medium", "path": inc["path"]} if res["ok"] else None)
        inc["contained"] = any(a["ok"] for a in inc["actions"] if a["action"] in ("suspend", "firewall_block"))
        inc["state"] = "contained" if inc["contained"] else "open"

    def _icacls(self, path: str, level: str) -> dict:
        try:
            rc, out, err = self.icacls(["icacls", path, "/setintegritylevel", level])
        except Exception as exc:
            return {"ok": False, "message": repr(exc)}
        low = " ".join(f"{out} {err}".lower().split())
        if rc == 0 and ("failed processing 0" in low or "failed processing" not in low):
            return {"ok": True}
        return {"ok": False, "error": "needs_admin" if "access is denied" in low else "icacls_failed",
                "message": (out or err).strip()[:300]}

    def _undo(self, inc: dict, kinds: set[str] | None = None) -> list[str]:
        errors = []
        for a in reversed(inc["actions"]):
            u = a.get("undo")
            if not u or a.get("undone") or (kinds and u["kind"] not in kinds):
                continue
            ok = False
            if u["kind"] == "resume":
                ok = self.proc.resume(u["pid"]) or True  # a process that already exited needs no resume
            elif u["kind"] == "fw_delete":
                fw = self.firewall
                if str(u["name"]).startswith("AegisShield:") and fw is not None:
                    res = fw.delete_rule(u["name"])
                    ok = bool(res.get("ok")) or "no rules match" in str(res.get("message", "")).lower()
                    if not ok:
                        errors.append(f"firewall: {res.get('message') or res.get('error')}")
            elif u["kind"] == "integrity_medium":
                if not os.path.exists(u["path"]):
                    ok = True
                else:
                    res = self._icacls(u["path"], "medium")
                    ok = res["ok"]
                    if not ok:
                        errors.append(f"integrity: {res.get('message')}")
            a["undone"] = ok
            if ok:
                self.db.log_event("info", MODULE, f"Containment undone: {a['action']} {a['target']}",
                                  {"incident": inc["id"]})
        return errors

    # ------------------------------------------------------------------ user options
    def act(self, iid: int, option: str, body: dict | None = None) -> dict:
        inc = self._get(iid)
        if inc is None:
            raise KeyError(iid)
        body = body or {}
        if option == "report":
            return {"ok": True, "report": self.view(inc, full=True)}
        if option == "explain":  # ask the AI now (falls back to the local rules when no key works); waits up to ~15 s
            self._explain_ai(inc, sync=True)
            cur = self._get(iid) or inc
            return {"ok": True, "ai": cur.get("ai"), "incident": self.view(cur)}
        if option == "keep_contained":
            ac = getattr(self.core, "appcontrol", None)
            if ac is None:
                raise RuntimeError("App control is unavailable.")
            if not os.path.isfile(inc["path"]):
                raise FileNotFoundError(inc["path"])
            rule = ac.create_rule({"path": inc["path"], "network": body.get("network", "block"),
                                   "allow_hosts": body.get("allow_hosts", []), "allow_ports": body.get("allow_ports", []),
                                   "file_access": body.get("file_access", "low_integrity"),
                                   "watched_folders": body.get("watched_folders", []),
                                   "notes": f"Track mode from behaviour incident #{iid}"})
            errors = self._undo(inc)  # the restrict rule now carries the limits; let the program run again
            inc.update(state="tracked", contained=False, rule_id=rule["id"])
            self._step(inc, "track_mode", inc["path"], True, f"restrict rule #{rule['id']}")
            if body.get("reblock", True):
                self._add_plist("strict", inc)
                self._step(inc, "watch_closely", inc["path"], True, "contain again on the next suspicious action")
            self._forget_cases(inc["path"])
            self._save(inc)
            return {"ok": not errors, "errors": errors, "rule": rule, "incident": self.view(inc)}
        if option == "allow":
            # mode "watch" (default): accept what it did, keep watching; reblock=True contains it on the next
            # suspicious action even when auto-contain is "ask". mode "full": trust this exact version for good.
            mode = str(body.get("mode") or "watch").lower()
            if mode not in ("watch", "full"):
                raise ValueError("mode must be watch or full")
            errors = self._undo(inc)
            self.profiles.learn(inc["path"], inc["sha256"], [(e["kind"], e["target"]) for e in inc["evidence"]
                                                             if e.get("kind")])
            if mode == "full":
                self._add_plist("trusted", inc)
                self._drop_plist("strict", inc["path"], inc["sha256"])
                self._step(inc, "allowed", inc["path"], True, "trusted fully by user: no more behaviour alerts")
            else:
                if body.get("reblock"):
                    self._add_plist("strict", inc)
                    detail = "allowed, watched closely: contained on the next suspicious action"
                else:
                    detail = "allowed what it did; still watched for anything new"
                self._step(inc, "allowed", inc["path"], True, detail)
            self._forget_cases(inc["path"])
            inc.update(state="allowed", contained=False)
            self._save(inc)
            return {"ok": not errors, "errors": errors, "mode": mode, "incident": self.view(inc)}
        if option == "remove":
            return self._remove(inc)
        if option == "restore":
            restored = None
            if inc.get("qid"):
                restored = self.core.quarantine.restore(inc["qid"])  # QuarantineError / FileExistsError propagate
                self.db.execute("UPDATE detections SET action='restored' WHERE sha256=? AND action='quarantined'",
                                (inc["sha256"],))
            errors = self._undo(inc)
            inc.update(state="restored", contained=False)
            self._step(inc, "restored", restored or inc["path"], True)
            self._save(inc)
            return {"ok": not errors, "errors": errors, "restored_to": restored, "incident": self.view(inc)}
        raise ValueError(f"unknown option {option}")

    def _remove(self, inc: dict) -> dict:
        from ..models import Finding, Verdict
        if inc.get("never_contain"):
            raise PermissionError(f"This program is {inc['never_contain']}; Aegis only alerts on it.")
        pids = [c["pid"] for c in self._tree(inc["pid"])] + [inc["pid"]]
        for p in pids:
            if not is_self_or_system(p, "", ""):
                self._step(inc, "kill", f"pid {p}", bool(self.proc.kill(p)))
        f = Finding(path=inc["path"], sha256=inc["sha256"], verdict=Verdict.SUSPICIOUS, score=min(100.0, inc["score"]),
                    threat_name=f"Behavior:{(inc['evidence'][0]['kind'] or 'anomaly') if inc['evidence'] else 'anomaly'}",
                    category="behavior", reasons=[f"{e['action']} {e['target']}: {e['why']}" for e in inc["evidence"]][:20])
        qid, err = None, ""
        for _ in range(5):
            try:
                qid = self.core.quarantine.add(f)
                break
            except Exception as exc:  # the file may stay locked for a moment after the kill
                err = str(exc)
                self.sleep(0.4)
        self._step(inc, "quarantine", inc["path"], qid is not None, err if qid is None else qid)
        if qid is None:
            inc["state"] = "killed"
            self._save(inc)
            return {"ok": False, "error": "quarantine_failed", "message": err, "incident": self.view(inc)}
        self._undo(inc, {"fw_delete", "integrity_medium"})  # the exe is gone; drop its rules
        inc.update(state="removed", contained=False, qid=qid)
        self._save(inc)
        uninstall = (inc.get("owner") or {}).get("uninstall_string") or ""
        return {"ok": True, "quarantine_id": qid, "uninstall_string": uninstall, "incident": self.view(inc)}

    # ------------------------------------------------------------------ persistence / views
    def _get(self, iid: int) -> dict | None:
        rows = self.db.query("SELECT * FROM behavior_incidents WHERE id=?", (int(iid),))
        if not rows:
            return None
        r = rows[0]
        ex = _loads(r["explanation"], None) or {}
        return {"id": r["id"], "ts": r["ts"], "updated": r["updated"], "pid": r["pid"], "app": r["app"],
                "path": r["path"], "sha256": r["sha256"], "state": r["state"], "contained": bool(r["contained"]),
                "severity": r["severity"], "score": r["score"], "evidence": _loads(r["evidence"], []),
                "actions": _loads(r["actions"], []), "owner": _loads(r["owner"], None),
                "signer": _loads(r["signer"], {}), "explanation": ex.get("explanation"),
                "ai": ex.get("ai"), "never_contain": ex.get("never_contain"), "rule_id": ex.get("rule_id"),
                "qid": r["qid"]}

    def _save(self, inc: dict) -> None:
        inc["updated"] = self.clock()
        self.db.execute("UPDATE behavior_incidents SET updated=?, state=?, contained=?, severity=?, score=?, evidence=?, "
                        "actions=?, explanation=?, qid=? WHERE id=?",
                        (inc["updated"], inc["state"], 1 if inc["contained"] else 0, inc["severity"], inc["score"],
                         json.dumps(inc["evidence"]), json.dumps(inc["actions"]),
                         json.dumps({"explanation": inc.get("explanation"), "ai": inc.get("ai"),
                                     "never_contain": inc.get("never_contain"), "rule_id": inc.get("rule_id")}),
                         inc.get("qid"), inc["id"]))

    def options_for(self, inc: dict) -> list[str]:
        if inc.get("never_contain"):
            return ["allow", "report"]
        if inc["state"] == "removed":
            return ["restore", "report"]
        return list(OPTIONS) if inc["state"] in ("open", "contained", "killed") else ["report"]

    def view(self, inc: dict, full: bool = True) -> dict:
        from ..service import iso
        expl = inc.get("ai") or inc.get("explanation") or {}
        v = {"id": inc["id"], "incident_id": inc["id"], "time": iso(inc["ts"]), "ts": inc["ts"], "pid": inc["pid"],
             "app": inc["app"], "path": inc["path"], "sha256": inc["sha256"], "state": inc["state"],
             "contained": inc["contained"], "severity": inc["severity"], "score": inc["score"],
             "owner_software": inc.get("owner"), "signer": inc.get("signer"), "summary": expl.get("summary", ""),
             "never_contain": inc.get("never_contain"), "options": self.options_for(inc),
             "actions_taken": [{k: a[k] for k in ("action", "target", "ok", "detail", "undone")} for a in inc["actions"]],
             "rule_id": inc.get("rule_id"), "quarantine_id": inc.get("qid")}
        if full:
            v["timeline"] = [{"time": e["time"], "ts": e["ts"], "action": e["action"], "target": e["target"],
                              "why": e["why"], "severity": e["severity"]} for e in inc["evidence"]]
            v["explanation"] = inc.get("explanation")
            v["ai"] = inc.get("ai")
            v["evidence"] = inc["evidence"]
        return v

    def list(self, limit: int = 100) -> list[dict]:
        rows = self.db.query("SELECT id FROM behavior_incidents ORDER BY id DESC LIMIT ?", (int(limit),))
        return [self.view(self._get(r["id"]), full=False) for r in rows]

    def get(self, iid: int) -> dict:
        inc = self._get(iid)
        if inc is None:
            raise KeyError(iid)
        return self.view(inc)

    def _publish(self, inc: dict) -> None:
        self.log.publish("behavior.contained", self.view(inc))

    def _explain_ai(self, inc: dict, sync: bool | None = None) -> None:
        ai = getattr(self.core, "ai", None)
        fn = getattr(ai, "explain_behavior", None)
        if not callable(fn):
            return
        evidence = {"app": inc["app"], "path": inc["path"], "sha256": inc["sha256"], "signer": inc.get("signer"),
                    "owner_software": inc.get("owner"),
                    "timeline": [{k: e[k] for k in ("time", "action", "target", "why", "severity")}
                                 for e in inc["evidence"]]}  # metadata only, never file content

        def run():
            try:
                res = fn(evidence)
                if isinstance(res, dict):
                    cur = self._get(inc["id"])
                    if cur is not None:
                        cur["ai"] = {**{k: res.get(k) for k in ("purpose", "risk", "summary", "recommended_action",
                                                                "confidence", "provider")},
                                     "source": "ai" if res.get("provider") else "rules", "advisory": True}
                        self._save(cur)
                        self.log.publish("behavior.explained", {"incident_id": inc["id"], **cur["ai"]})
            except Exception as exc:
                self.log("warning", "AI explanation failed", {"incident": inc["id"], "error": repr(exc)})
        if self.sync_ai if sync is None else sync:
            run()
        else:
            threading.Thread(target=run, name="aegis-explain", daemon=True).start()

    # ------------------------------------------------------------------ polling
    def tick(self) -> list[dict]:
        """One poll of running programs. Returns incidents opened or updated.

        Costs are kept flat however many programs run: connections come from one system-wide query, children
        from the parent ids already in the process list, and open-file listing (the slow part) has a time
        budget per poll, shared out new programs first, then whoever waited longest."""
        t0 = time.perf_counter()
        self._ticks += 1
        out: list[dict] = []
        try:
            procs = self.proc.processes()
        except Exception:
            return out
        alive = {p["pid"] for p in procs}
        now = self.clock()
        self._tick_conns = None
        allc = getattr(self.proc, "all_connections", None)
        if callable(allc):
            try:
                self._tick_conns = allc()
            except Exception:
                self._tick_conns = None
        self._tick_kids = None
        if procs and all("ppid" in p for p in procs):
            kids: dict[int, list[dict]] = {}
            for p in procs:
                if p.get("ppid") is not None and p.get("ppid") != p.get("pid"):
                    kids.setdefault(p["ppid"], []).append(p)
            self._tick_kids = kids
        todo = []
        every = max(1, int(self._c("watch.trusted_every")))
        for p in procs:
            pid, name, exe = p.get("pid"), p.get("name") or "", p.get("exe") or ""
            if not exe or is_self_or_system(pid, name, exe):
                continue
            first = self._first_seen.setdefault(pid, now)
            trusted = self._trusted_install(exe)
            if trusted and self._ticks % every:
                continue
            todo.append((now - first > float(self._c("watch.new_process_s")), self._files_turn.get(pid, -1), pid, name, exe))
        todo.sort(key=lambda t: (t[0], t[1]))
        self._files_left = max(0.0, float(self._c("watch.files_budget_ms")) / 1000.0)
        for _old, _turn, pid, name, exe in todo:
            sha = self.sha(exe)
            if pid not in self._pids_seen:
                self._pids_seen.add(pid)
                self.profiles.note_run(exe, sha)
                cat = categorize(exe, None, self.dirs)
                if cat == "temp" and self.signer(exe).get("status") != "valid":
                    r = self.add_evidence(pid, name, exe, "started", exe,
                                          "Unsigned program running from Temp or Downloads", "medium", 25)
                    if r:
                        out.append(r)
            for r in self._check_process(pid, name, exe, sha):
                out.append(r)
        self._pids_seen &= alive
        for d in (self._first_seen, self._files_turn):
            for gone in [k for k in d if k not in alive]:
                d.pop(gone, None)
        for gone in [k for k in self._cases if k not in alive]:
            self._cases.pop(gone, None)
            self._doc_reads.pop(gone, None)
        if self._c("watch.reliable_mode"):
            out.extend(self._check_audit_events(procs))
        self._tick_conns = self._tick_kids = None
        self.last_tick_s = time.perf_counter() - t0
        return out

    def _open_files(self, pid: int) -> list[str] | None:
        """Open files of ``pid`` if this poll's budget allows, else None (it gets its turn on a later poll)."""
        if self._files_left <= 0:
            return None
        t = time.perf_counter()
        try:
            files = list(self.proc.open_files(pid))
        except Exception:
            files = []
        self._files_left -= time.perf_counter() - t
        self._files_turn[pid] = self._ticks
        return files

    def _connections(self, pid: int) -> list[dict]:
        if self._tick_conns is not None:
            return self._tick_conns.get(pid, [])
        return self.proc.connections(pid)

    def _children(self, pid: int) -> list[dict]:
        if self._tick_kids is None:
            return self.proc.children(pid)
        out, stack, seen = [], [pid], {pid}
        while stack:
            for c in self._tick_kids.get(stack.pop(), []):
                if c["pid"] not in seen:
                    seen.add(c["pid"])
                    out.append({"pid": c["pid"], "name": c.get("name") or "", "exe": c.get("exe") or ""})
                    stack.append(c["pid"])
        return out

    def _asset_hit(self, pid: int, name: str, exe: str, target: str) -> dict | None:
        a = classify_asset(target, self.assets)
        if a is None or os.path.basename(exe).lower() in a["owners"]:
            return None
        return self.add_evidence(pid, name, exe, "read", target,
                                 f"Opened {a['name']}, which only its own app should touch", "high", 80, "area")

    def _check_process(self, pid: int, name: str, exe: str, sha: str) -> list[dict]:
        out = []
        now = self.clock()
        reads = self._doc_reads.setdefault(pid, {})
        for f in self._open_files(pid) or []:
            r = self._asset_hit(pid, name, exe, f)
            if r:
                out.append(r)
            cat = categorize(f, exe, self.dirs)
            an = self.profiles.observe(exe, sha, "area", cat)
            if an and cat not in SENSITIVE_AREAS:
                r = self.add_evidence(pid, name, exe, "file", f, f"Not seen during learning: {an['why']}",
                                      "medium" if an["weight"] < 30 else "high", an["weight"], "area")
                if r:
                    out.append(r)
            if cat == "documents":
                reads[norm(f)] = now
        for k in [k for k, t in reads.items() if now - t > 60]:
            reads.pop(k, None)
        if len(reads) >= int(self._c("watch.mass_read_threshold")):
            r = self.add_evidence(pid, name, exe, "mass_read", f"{len(reads)} files in Documents",
                                  "Read many documents within a minute (typical of data theft or ransomware)", "high", 60)
            if r:
                out.append(r)
        for c in self._connections(pid):
            ip, port = str(c.get("ip")), c.get("port")
            if ip.startswith("127.") or ip == "::1":
                continue
            target = f"{ip}:{port}"
            an = self.profiles.observe(exe, sha, "net", target)
            if an:
                r = self.add_evidence(pid, name, exe, "connect", target, f"Not seen during learning: {an['why']}",
                                      "medium", an["weight"], "net")
                if r:
                    out.append(r)
        for ch in self._children(pid):
            child = os.path.basename(ch.get("exe") or ch.get("name") or "").lower()
            an = self.profiles.observe(exe, sha, "child", child)
            if an:
                r = self.add_evidence(pid, name, exe, "spawn", child, f"Not seen during learning: {an['why']}",
                                      "medium", an["weight"], "child")
                if r:
                    out.append(r)
        return out

    def _check_audit_events(self, procs: list[dict]) -> list[dict]:
        out = []
        by_pid = {p["pid"]: p for p in procs}
        for ev in self.sacl.read_events():
            if ev["record"] <= self._last_record:
                continue
            self._last_record = max(self._last_record, ev["record"])
            p = by_pid.get(ev["pid"]) or {"name": os.path.basename(ev["process"]), "exe": ev["process"]}
            if is_self_or_system(ev["pid"], p.get("name", ""), p.get("exe", "")):
                continue
            r = self._asset_hit(ev["pid"], p.get("name", ""), p.get("exe", "") or ev["process"], ev["object"])
            if r:
                out.append(r)
        return out

    def on_bus(self, ev: dict) -> None:
        """Behaviour-monitor alerts with a pid become evidence."""
        try:
            if ev.get("type") != "alert":
                return
            d = ev.get("data") or {}
            if d.get("module") != "behavior" or not d.get("pid"):
                return
            exe = d.get("exe") or ""
            if not exe:
                return
            sev = d.get("severity", "medium")
            self.add_evidence(int(d["pid"]), d.get("name", ""), exe, d.get("kind", "behavior"),
                              d.get("name") or exe, d.get("message") or "Behaviour monitor alert",
                              "high" if sev == "high" else "medium", 40 if sev == "high" else 20)
        except Exception:
            pass

    def _loop(self) -> None:
        from .realtime import lower_thread_priority
        lower_thread_priority()
        wait = float(self._c("watch.poll_s"))
        while not self._stop.wait(wait):
            try:
                self.tick()
            except Exception as exc:
                self.log("error", "Behaviour containment loop error", {"error": repr(exc)}, key="bc_loop")
            # Never busy: after a slow poll (many programs, slow disk) wait proportionally longer.
            wait = max(float(self._c("watch.poll_s")), self.last_tick_s * float(self._c("watch.idle_ratio")))

    def start(self) -> None:
        if self._thread is not None:
            return
        bus = getattr(self.core, "bus", None)
        if bus is not None and self._unsub is None:
            self._unsub = bus.subscribe(self.on_bus)
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="aegis-containment", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        th, self._thread = self._thread, None
        if th is not None:
            th.join(5)
        if self._unsub:
            self._unsub()
            self._unsub = None

    def status(self) -> dict:
        n = self.db.query("SELECT COUNT(*) AS n FROM behavior_incidents WHERE state IN ('open','contained')")[0]["n"]
        return {"running": self._thread is not None, "open_incidents": n, "auto": self._auto_mode()}


def rule_explanation(inc: dict) -> dict:
    """Plain-language explanation without AI."""
    cats = [e for e in inc["evidence"]]
    assets = [e["target"] for e in cats if e["severity"] == "high" and e["action"] == "read"]
    nets = [e["target"] for e in cats if e["action"] == "connect"]
    if assets:
        purpose = "Appears to collect saved passwords, cookies, wallets or login tokens (typical of an information stealer)."
        risk, rec = "high", "remove"
    elif any(e["action"] == "mass_read" for e in cats):
        purpose = "Reads many personal documents quickly (typical of data theft or ransomware preparing to encrypt)."
        risk, rec = "high", "remove"
    elif nets:
        purpose = "Talks to network destinations it never used before."
        risk, rec = "medium", "keep_contained"
    else:
        purpose = "Does things it did not do while Aegis was learning its normal behaviour."
        risk, rec = "medium", "keep_contained"
    owner = (inc.get("owner") or {}).get("name")
    summary = f"{inc['app']}{f' (part of {owner})' if owner else ''}: {purpose}"
    if assets:
        summary += f" Touched: {', '.join(os.path.basename(a) for a in assets[:3])}."
    return {"purpose": purpose, "risk": risk, "summary": summary, "recommended_action": rec, "source": "rules"}
