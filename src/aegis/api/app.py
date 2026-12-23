"""Local HTTP API (FastAPI). Loopback only, per-launch bearer token, no CORS, DNS-rebinding defence.

Shapes follow docs/UI.md. Nothing here ever returns a raw traceback; the updater's ``_manifest`` is
never forwarded; the quarantine vault directory is unreachable through any path parameter.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import re
import sys
import tempfile
import time
import uuid
from email.parser import BytesParser
from email.policy import HTTP as HTTP_POLICY
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from fastapi import APIRouter, Body, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.staticfiles import StaticFiles

from .. import __version__, reports as reports_mod
from ..notify import EventBus
from ..quarantine import QuarantineError
from ..service import MODULES, AegisCore, iso

log = logging.getLogger("aegis.api")

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}
MAX_UPLOAD = 210 * 1024 * 1024
FALLBACK_INDEX = ("<!doctype html><meta charset=utf-8><title>Aegis Shield</title>"
                  "<h1>Aegis Shield</h1><p>The user interface files are not installed. "
                  "The API is running.</p>")


def ui_dir() -> Path:
    """UI folder, PyInstaller aware."""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return Path(base) / "aegis" / "ui"
    return Path(__file__).resolve().parents[1] / "ui"


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message


def err_json(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": code, "code": code, "detail": message}, status_code=status)


# ---------------------------------------------------------------------------- guard middleware
class Guard:
    """Pure-ASGI: Host/Origin checks, bearer auth, security headers."""

    def __init__(self, app, token: str):
        self.app = app
        self.token = token.encode()

    def _ok(self, candidate: str | None) -> bool:
        return bool(candidate) and hmac.compare_digest(candidate.encode("utf-8", "replace"), self.token)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            else:
                await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        host = headers.get("host", "")
        hostname = host.rsplit(":", 1)[0] if (host.count(":") == 1 or host.startswith("[") and "]:" in host) else host
        if hostname.lower() not in ALLOWED_HOSTS:
            return await self._reply(scope, receive, send, err_json(400, "bad_host", "Unexpected Host header."))
        origin = headers.get("origin")
        if origin is not None and urlsplit(origin).netloc.lower() != host.lower():
            return await self._reply(scope, receive, send, err_json(403, "cross_origin", "Cross-origin requests are refused."))
        path = scope["path"]
        method = scope["method"]
        query = parse_qs(scope.get("query_string", b"").decode("latin-1"))
        qtoken = (query.get("token") or [None])[0]
        auth = headers.get("authorization", "")
        btoken = auth[7:].strip() if auth[:7].lower() == "bearer " else None
        if path in ("/health", "/api/health"):
            pass
        elif path.startswith("/api/") or path == "/api":
            ok = self._ok(btoken) or (path == "/api/events" and self._ok(qtoken))
            if not ok:
                return await self._reply(scope, receive, send, err_json(401, "unauthorized", "Missing or invalid token."))
        elif path in ("/", "/index.html"):
            if not (self._ok(btoken) or self._ok(qtoken)):
                return await self._reply(scope, receive, send, PlainTextResponse(
                    "Unauthorized. Open Aegis Shield from the application.", status_code=401))
        else:
            if method not in ("GET", "HEAD"):
                return await self._reply(scope, receive, send, err_json(405, "method_not_allowed", "Not allowed."))

        async def send_wrapped(message):
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                names = {k.lower() for k, _ in hdrs}
                extra = [(b"x-content-type-options", b"nosniff"), (b"referrer-policy", b"no-referrer"),
                         (b"x-frame-options", b"DENY")]
                if path.startswith("/api") or path in ("/", "/index.html"):
                    extra.append((b"cache-control", b"no-store"))
                hdrs += [h for h in extra if h[0] not in names]
                message = {**message, "headers": hdrs}
            await send(message)
        await self.app(scope, receive, send_wrapped)

    @staticmethod
    async def _reply(scope, receive, send, response):
        await response(scope, receive, send)


# ---------------------------------------------------------------------------- helpers
def _under(path: str, root: str) -> bool:
    p, r = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(root))
    return p == r or p.startswith(r.rstrip("\\/") + os.sep)


def clean_path(core: AegisCore, raw: Any, *, must_exist: bool = True, allow_glob: bool = False) -> str:
    """Validate a user supplied filesystem path. Rejects UNC/device paths, '..', ADS, the vault."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 1024 or "\x00" in raw:
        raise ApiError(400, "bad_path", "That path is not valid.")
    p = raw.strip()
    if p.startswith("\\\\") or p.startswith("//"):
        raise ApiError(400, "bad_path", "Network (UNC) and device paths are not allowed.")
    if ".." in re.split(r"[\\/]+", p):
        raise ApiError(400, "bad_path", "Paths containing '..' are not allowed.")
    if os.name == "nt":
        if not re.match(r"^[A-Za-z]:[\\/]", p) or ":" in p[2:]:
            raise ApiError(400, "bad_path", "Use a full path such as C:\\Users\\Name\\Downloads.")
    elif not os.path.isabs(p):
        raise ApiError(400, "bad_path", "Use a full path.")
    if not allow_glob and any(c in p for c in "*?<>|\""):
        raise ApiError(400, "bad_path", "That path contains characters that are not allowed.")
    p = os.path.normpath(p)
    if _under(p, str(core.vault_dir)):
        raise ApiError(403, "protected_path", "The quarantine vault is managed by Aegis Shield only.")
    if must_exist and not os.path.exists(p):
        raise ApiError(404, "not_found", "That path does not exist.")
    return p


def _int_id(v: str, what: str = "id") -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        raise ApiError(404, "not_found", f"Unknown {what}.")


def _fw(res: dict) -> dict:
    if res.get("ok"):
        return res
    code = res.get("error", "firewall_error")
    msg = res.get("message") or code
    if code == "needs_admin":
        raise ApiError(403, "needs_admin", "Administrator rights are required for this change. Restart Aegis Shield as administrator.")
    if code.startswith("invalid") or code in ("missing_target", "port_requires_tcp_or_udp"):
        raise ApiError(422, code, {"port_requires_tcp_or_udp": "Choose TCP or UDP when a port is given.",
                                   "missing_target": "Give a program, a port or an address."}.get(code, f"Invalid value ({code})."))
    raise ApiError(502, code, str(msg)[:300])


def _validate_patch(patch: Any, defaults: Any, where: str = "") -> None:
    if not isinstance(patch, dict):
        raise ApiError(422, "invalid_settings", f"{where or 'settings'} must be an object.")
    for k, v in patch.items():
        if not isinstance(k, str) or len(k) > 64:
            raise ApiError(422, "invalid_settings", "Invalid key.")
        d = defaults.get(k) if isinstance(defaults, dict) else None
        if d is None:
            continue
        if isinstance(d, dict):
            _validate_patch(v, d, f"{where}{k}.")
        elif isinstance(d, bool):
            if not isinstance(v, bool):
                raise ApiError(422, "invalid_settings", f"{where}{k} must be true or false.")
        elif isinstance(d, (int, float)):
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
                raise ApiError(422, "invalid_settings", f"{where}{k} must be a non-negative number.")
        elif isinstance(d, str):
            if not isinstance(v, str) or len(v) > 2048:
                raise ApiError(422, "invalid_settings", f"{where}{k} must be text.")
        elif isinstance(d, list):
            if not isinstance(v, list) or len(v) > 5000:
                raise ApiError(422, "invalid_settings", f"{where}{k} must be a list.")


def to_ui_event(ev: dict) -> dict:
    t, d, seq = ev.get("type", "info"), dict(ev.get("data") or {}), ev.get("seq")
    base: dict[str, Any] = {"seq": seq, "ts": ev.get("ts")}
    if t == "scan.progress":
        d.pop("detections", None)
        return {**base, "type": "scan_progress", **d}
    if t in ("scan.started", "scan.paused", "scan.resumed"):
        return {**base, "type": "scan", "level": "info", "silent": True, "title": t.replace("scan.", "Scan "),
                "scan_id": d.get("scan_id")}
    if t == "scan.finished":
        n = d.get("threats", 0)
        st = d.get("status", "completed")
        return {**base, "type": "scan", "level": "warn" if n else "ok", "scan_id": d.get("scan_id"),
                "title": "Scan complete" if st == "completed" else f"Scan {st}",
                "message": f"{d.get('files_scanned', 0)} files checked, {n} item(s) flagged"}
    if t in ("scan.threat", "threat"):
        f = d.get("finding") or d
        v = str(f.get("verdict", "")).upper()
        q = f.get("action") == "quarantined"
        return {**base, "type": "detection", "level": "bad" if v == "MALICIOUS" else "warn", "verdict": v,
                "title": "Threat quarantined" if q else "Needs your decision", "path": f.get("path"),
                "message": f"{f.get('threat_name') or v.title()}: " + ("moved to quarantine." if q else "not touched. Review it in Threats.")}
    if t == "alert":
        sev = str(d.get("severity", "")).lower()
        return {**base, "type": "alert", "level": "bad" if sev in ("critical", "high") else "warn",
                "title": {"ransomware": "Ransomware alert", "behavior": "Suspicious behavior",
                          "network": "Network alert"}.get(d.get("module"), "Alert"),
                "message": d.get("message", ""), "path": d.get("path") or d.get("exe")}
    if t in ("quarantine", "update", "protection", "status"):
        return {**base, "type": t, "level": d.pop("level", "info"), **{k: v for k, v in d.items() if k in ("title", "message", "path")}}
    # v3 feature topics (docs/CONTRACTS_V3.md): passed through whole so the UI can build action toasts.
    if t in V3_TOPIC_LEVELS or t.split(".", 1)[0] in V3_TOPIC_PREFIXES:
        level = d.pop("level", None) or V3_TOPIC_LEVELS.get(t, "info")
        return {**base, "type": t, "level": level, **d}
    return {**base, "type": "info", "silent": True}


V3_TOPIC_LEVELS = {
    "detection.action_needed": "warn", "detection.quarantined": "bad", "appcontrol.blocked": "warn",
    "behavior.contained": "bad", "ai.key_limited": "warn", "ai.all_keys_failed": "warn",
    "privacy.state": "info", "web.blocked": "warn", "mail.threat": "bad",
    "vault.breach_found": "warn", "performance.mode": "info",
}
V3_TOPIC_PREFIXES = {"detection", "appcontrol", "behavior", "ai", "privacy", "web", "mail", "vault", "performance",
                     "incident", "browser", "backup", "cleanup", "vuln"}


def parse_upload(content_type: str, body: bytes) -> bytes | None:
    """Extract the ``file`` field of a multipart/form-data body (no python-multipart needed)."""
    msg = BytesParser(policy=HTTP_POLICY).parsebytes(
        b"Content-Type: " + content_type.encode("latin-1") + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    if not msg.is_multipart():
        return None
    for part in msg.iter_parts():
        if part.get_param("name", header="content-disposition") == "file":
            return part.get_payload(decode=True)
    return None


# ---------------------------------------------------------------------------- app factory
def create_app(core: AegisCore, token: str, ui_path: Path | None = None) -> FastAPI:
    app = FastAPI(title="Aegis Shield API", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.core = core
    app.state.token = token
    api = APIRouter(prefix="/api")
    ui_root = Path(ui_path) if ui_path else ui_dir()

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, e: ApiError):
        return err_json(e.status, e.code, e.message)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, e: StarletteHTTPException):
        return err_json(e.status_code, "http_error", str(e.detail))

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, e: RequestValidationError):
        return err_json(422, "invalid_request", "The request is not valid.")

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, e: Exception):
        log.exception("unhandled error")
        return err_json(500, "internal_error", "Something went wrong. Details were written to the log.")

    # ---- public
    @app.get("/health")
    @api.get("/health")
    def health():
        return {"ok": True, "version": __version__}

    # ---- status
    @api.get("/status")
    def status():
        return core.status()

    @api.get("/dashboard")
    def dashboard():
        return core.dashboard()

    # ---- scans
    def scan_view(sid: int) -> dict:
        if core.scanner is None:
            raise ApiError(503, "unavailable", "The scanner is not available.")
        st = core.scanner.get_status(sid)
        if st is None:
            raise ApiError(404, "not_found", "Unknown scan.")
        state = {"failed": "error"}.get(st.get("status"), st.get("status"))
        return {"id": sid, "scan_id": sid, "kind": st.get("kind"), "state": state, "paths": st.get("paths", []),
                "started": iso(st.get("started")), "finished": iso(st.get("finished")),
                "progress": {"files_scanned": st.get("files_scanned", 0), "files_total": None,
                             "percent": st.get("percent", 0), "current_file": st.get("current", ""),
                             "threats": st.get("threats", 0), "elapsed_s": st.get("elapsed", 0),
                             "quarantined": st.get("quarantined", 0), "errors": st.get("errors", 0)},
                "findings": core.list_detections(scan_id=sid, limit=1000)}

    @api.post("/scan")
    def start_scan(body: dict = Body(...)):
        if core.scanner is None:
            raise ApiError(503, "unavailable", "The scanner is not available.")
        kind = body.get("kind")
        paths = body.get("paths")
        # UI "Advanced scans": removable media and startup items run as custom scans over those locations.
        # ignore_exclusions is accepted but not honoured yet (exclusions always apply, the safer default).
        gentle = False
        if kind == "removable":
            # USB sticks and SD cards, and also USB/Thunderbolt hard disks and SSDs, which Windows calls "fixed".
            from ..protection.devices import list_drives
            paths = [d["root"] for d in list_drives() if d.get("external") and d.get("ready")]
            if not paths:
                raise ApiError(422, "no_removable", "No USB drive, memory card or external disk is connected.")
            kind, gentle = "custom", True  # do not slow down copying to or from the drive
        elif kind == "startup":
            from ..engine.scanner import startup_roots
            paths = [p for p, _meta in startup_roots() if os.path.exists(p)][:50]
            if not paths:
                raise ApiError(422, "invalid_paths", "No startup locations were found.")
            kind = "custom"
        if kind not in ("quick", "full", "custom"):
            raise ApiError(422, "invalid_kind", "Scan kind must be quick, full, custom, removable or startup.")
        if kind == "custom":
            if not isinstance(paths, list) or not paths or len(paths) > 50:
                raise ApiError(422, "invalid_paths", "Choose at least one file or folder (up to 50).")
            paths = [clean_path(core, p) for p in paths]
        else:
            paths = None
        active = core.scanner.active_ids()
        if active:
            raise ApiError(409, "scan_running", f"A scan is already running (#{active[0]}).")
        try:
            sid = core.scanner.start(kind, paths, gentle=True) if gentle else core.scanner.start(kind, paths)
        except ValueError as e:
            raise ApiError(422, "invalid_scan", str(e))
        return {"scan_id": sid, "id": sid}

    @api.get("/scan/{sid}")
    def get_scan(sid: str):
        return scan_view(_int_id(sid, "scan"))

    # ---- scan cards
    @api.post("/scan/{sid}/dismiss")
    def scan_dismiss(sid: str):
        try:
            return core.dismiss_scan(_int_id(sid, "scan"))
        except KeyError:
            raise ApiError(404, "not_found", "Unknown scan.")

    @api.post("/scan/{sid}/{op}")
    def scan_op(sid: str, op: str):
        n = _int_id(sid, "scan")
        fn = {"cancel": "cancel", "pause": "pause", "resume": "resume"}.get(op)
        if fn is None or core.scanner is None:
            raise ApiError(404, "not_found", "Unknown action.")
        scan_view(n)
        getattr(core.scanner, fn)(n)
        time.sleep(0.05)
        return scan_view(n)

    # ---- detections
    @api.get("/detections")
    def detections(verdict: str | None = None, status: str | None = None, q: str | None = None,
                   limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0),
                   scan_id: int | None = Query(None, ge=1)):
        items = core.list_detections(verdict, status, q, limit, offset, scan_id=scan_id)
        return {"items": items, "total": len(items), "open_total": core.count_open_detections()}

    @api.post("/detections/close-missing")
    def det_close_missing(body: dict = Body(default={})):
        ids = body.get("ids")
        if ids is not None and (not isinstance(ids, list) or not all(isinstance(i, int) for i in ids)):
            raise ApiError(422, "invalid_request", "ids must be a list of numbers.")
        closed = core.close_missing(ids)
        return {"closed": closed, "count": len(closed)}

    @api.post("/files/reveal")
    def reveal(body: dict = Body(default={})):
        """Show a file in Windows Explorer (selected), or its folder when the file is gone."""
        raw = body.get("path")
        if not isinstance(raw, str) or not raw.strip() or '"' in raw or len(raw) > 2000:
            raise ApiError(422, "invalid_path", "Give a file or folder path.")
        p = os.path.normpath(os.path.expandvars(raw.strip()))
        if not os.path.isabs(p):
            raise ApiError(422, "invalid_path", "Give a full path.")
        target, select = (p, True) if os.path.exists(p) else (os.path.dirname(p), False)
        while target and not os.path.isdir(target) and os.path.dirname(target) != target and not select:
            target = os.path.dirname(target)  # nearest folder that still exists
        if not target or not os.path.exists(target):
            raise ApiError(404, "not_found", "Neither the file nor its folder exists any more.")
        if os.name == "nt":
            import subprocess
            cmd = f'explorer.exe /select,"{target}"' if select and os.path.isfile(target) else f'explorer.exe "{target}"'
            subprocess.Popen(cmd)
        return {"ok": True, "opened": target, "selected": bool(select and os.path.isfile(target)),
                "exact": target == p}

    def _det_action(did: str, fn, *a):
        try:
            return fn(_int_id(did, "detection"), *a)
        except KeyError:
            raise ApiError(404, "not_found", "Unknown detection.")
        except FileNotFoundError:
            raise ApiError(404, "file_missing", "The file no longer exists.")
        except ValueError as e:
            raise ApiError(409, "changed", str(e))
        except QuarantineError as e:
            raise ApiError(409, "quarantine_failed", f"Could not quarantine the file: {e}")

    @api.post("/detections/{did}/quarantine")
    def det_quarantine(did: str):
        return _det_action(did, core.quarantine_detection)

    @api.post("/detections/{did}/ignore")
    def det_ignore(did: str):
        return _det_action(did, core.ignore_detection)

    @api.post("/detections/{did}/exclude")
    def det_exclude(did: str, body: dict = Body(default={})):
        kind = body.get("kind", "hash")
        if kind not in ("hash", "path"):
            raise ApiError(422, "invalid_kind", "kind must be hash or path.")
        return _det_action(did, core.exclude_detection, kind)

    @api.post("/maintenance/cleanup")
    def cleanup(body: dict = Body(default={})):
        flags = {k: body.get(k, d) for k, d in (("missing", True), ("resolved", False), ("quarantine_gone", False),
                                                ("incidents", False), ("apply", False))}
        if not all(isinstance(v, bool) for v in flags.values()):
            raise ApiError(422, "invalid_request", "Options must be true or false.")
        return core.cleanup_history(**flags)

    # ---- quarantine
    def q_view(r: dict) -> dict:
        det = core.db.query("SELECT id FROM detections WHERE sha256=? AND action='quarantined' ORDER BY id DESC LIMIT 1",
                            (r["sha256"],))
        return {"id": r["id"], "detection_id": det[0]["id"] if det else None, "original_path": r["orig_path"],
                "sha256": r["sha256"], "threat_name": r["threat_name"], "size": r["size"],
                "quarantined_at": iso(r["ts"]), "reason": (r.get("reasons") or [""])[0] if r.get("reasons") else "",
                "verdict": str(r.get("verdict") or "").upper(), "score": r.get("score")}

    @api.get("/quarantine")
    def quarantine_list():
        return {"items": [q_view(r) for r in core.quarantine.list()]}

    @api.post("/quarantine/{qid}/restore")
    def q_restore(qid: str, body: dict = Body(default={})):
        if not re.fullmatch(r"[0-9a-f]{16}", qid):
            raise ApiError(404, "not_found", "Not in quarantine.")
        dest = body.get("dest")
        if dest:
            dest = clean_path(core, dest, must_exist=False)
        try:
            row = core.quarantine._row(qid)
            if body.get("exclude"):
                core.add_exclusion("hash", row["sha256"])
            out = core.quarantine.restore(qid, dest or None)
        except KeyError:
            raise ApiError(404, "not_found", "Not in quarantine.")
        except FileExistsError:
            raise ApiError(409, "exists", "A file already exists at the restore location. Choose another place.")
        except QuarantineError as e:
            raise ApiError(409, "restore_failed", str(e))
        except OSError as e:
            raise ApiError(400, "restore_failed", f"Could not write the file: {e.strerror or e}")
        core.db.execute("UPDATE detections SET action='restored' WHERE sha256=? AND action='quarantined'", (row["sha256"],))
        core.bus.publish("quarantine", {"message": "File restored", "path": out})
        return {"ok": True, "restored_to": out}

    @api.post("/quarantine/{qid}/delete")
    def q_delete(qid: str):
        if not re.fullmatch(r"[0-9a-f]{16}", qid):
            raise ApiError(404, "not_found", "Not in quarantine.")
        try:
            core.quarantine.delete(qid)
        except KeyError:
            raise ApiError(404, "not_found", "Not in quarantine.")
        return {"ok": True}

    # ---- settings / exclusions / schedules
    @api.get("/settings")
    def get_settings():
        data = json.loads(json.dumps(core.settings.data))
        data.pop("meta", None)
        data.pop("schedules", None)
        data.pop("exclusions", None)
        data.setdefault("ransomware", {})["protected_folders"] = list(data.get("protected_folders", []))
        return data

    @api.put("/settings")
    def put_settings(body: dict = Body(...)):
        from ..config import DEFAULTS
        if len(json.dumps(body)) > 256 * 1024:
            raise ApiError(413, "too_large", "Settings are too large.")
        patch = {k: v for k, v in body.items() if k not in ("meta", "schedules", "exclusions")}
        _validate_patch(patch, DEFAULTS)
        rw = patch.get("ransomware")
        if isinstance(rw, dict) and "protected_folders" in rw:
            folders = rw["protected_folders"]
            if not isinstance(folders, list) or len(folders) > 100:
                raise ApiError(422, "invalid_settings", "protected_folders must be a list.")
            patch["protected_folders"] = [clean_path(core, f, must_exist=False) for f in folders]
        for key in ("update",):
            url = (patch.get(key) or {}).get("manifest_url") if isinstance(patch.get(key), dict) else None
            if url and not str(url).lower().startswith("https://"):
                raise ApiError(422, "invalid_settings", "The update server address must start with https://")
        core.settings.update(patch)
        core.apply_settings()
        return get_settings()

    @api.get("/exclusions")
    def exclusions():
        return {"items": core.list_exclusions()}

    @api.post("/exclusions")
    def add_exclusion(body: dict = Body(...)):
        kind, value = body.get("kind"), body.get("value")
        if kind not in ("path", "extension", "hash") or not isinstance(value, str) or not value.strip():
            raise ApiError(422, "invalid_exclusion", "Give a kind (path, extension or hash) and a value.")
        value = value.strip()
        if kind == "hash":
            if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
                raise ApiError(422, "invalid_exclusion", "A hash exclusion must be a 64 character SHA-256.")
            value = value.lower()
        elif kind == "extension":
            if not re.fullmatch(r"\.?[A-Za-z0-9_\-]{1,16}", value):
                raise ApiError(422, "invalid_exclusion", "Enter an extension such as .iso")
            value = "." + value.lstrip(".").lower()
        else:
            if re.fullmatch(r"[A-Za-z]:[\\/]?", value):  # "E:" or "E:/" means the whole drive
                value = value[:2] + "\\"
            value = clean_path(core, value, must_exist=False, allow_glob=True)
            if value in ("/",):
                raise ApiError(422, "invalid_exclusion", "Choose a folder or a drive.")
            if re.fullmatch(r"[A-Za-z]:[\\/]?", value):
                value = value[:2].upper() + "\\"  # whole drive (USB stick, data drive, even the Windows drive:
                # the UI warns strongly before that one; the user decides)
        return core.add_exclusion(kind, value)

    @api.get("/exclusions/drives")
    def exclusion_drives():
        """Drives the user can exclude: local disks, USB sticks/pen drives, network and optical drives."""
        import psutil
        sysdrive = (os.environ.get("SystemDrive") or "C:").rstrip("\\/").upper()
        excluded = {str(p).rstrip("\\/").upper() for p in ((core.settings.get("exclusions", {}) or {}).get("paths") or [])}
        out = []
        for part in psutil.disk_partitions(all=True):
            root = (part.mountpoint or part.device or "").rstrip("\\/")
            if not re.fullmatch(r"[A-Za-z]:", root):
                continue
            opts = (part.opts or "").lower()
            kind = ("removable" if "removable" in opts else "optical" if "cdrom" in opts else
                    "network" if "remote" in opts else "fixed")
            label = ""
            try:
                import ctypes
                buf = ctypes.create_unicode_buffer(261)
                if ctypes.windll.kernel32.GetVolumeInformationW(root + "\\", buf, 261, None, None, None, None, 0):
                    label = buf.value
            except Exception:
                pass
            total = None
            try:
                total = psutil.disk_usage(root + "\\").total
            except Exception:
                pass
            out.append({"root": root.upper() + "\\", "label": label, "kind": kind, "system": root.upper() == sysdrive,
                        "total": total, "excluded": root.upper() in excluded})
        out.sort(key=lambda d: d["root"])
        return {"items": out}

    @api.delete("/exclusions/{eid}")
    def del_exclusion(eid: str):
        if not core.remove_exclusion(eid):
            raise ApiError(404, "not_found", "Unknown exclusion.")
        return {"ok": True}

    def sched_view(s: dict, nxt: dict) -> dict:
        freq = s.get("kind", "daily")
        days = s.get("days")
        if days is None and freq == "weekly":
            days = [(int(s.get("weekday", 0)) + 1) % 7]
        return {"id": s.get("id"), "name": s.get("name", ""), "kind": s.get("scan_kind", "quick"), "frequency": freq,
                "time": s.get("time", ""), "days": days or [],
                "interval_hours": round(int(s.get("interval_minutes") or 0) / 60, 2), "paths": s.get("paths") or [],
                "enabled": bool(s.get("enabled", True)), "next_run": nxt.get(str(s.get("id")))}

    def sched_list() -> list[dict]:
        nxt = {}
        if core.scheduler is not None:
            try:
                nxt = {str(r["id"]): r.get("next_run_iso") for r in core.scheduler.next_runs()}
            except Exception:
                pass
        return [sched_view(s, nxt) for s in (core.settings.get("schedules", []) or []) if isinstance(s, dict)]

    @api.get("/schedules")
    def schedules():
        return {"items": sched_list()}

    @api.get("/schedules/next")
    def schedules_next():
        if core.scheduler is None:
            return {"items": []}
        return {"items": core.scheduler.next_runs()}

    @api.put("/schedules")
    def put_schedules(body: Any = Body(...)):
        items = body.get("items") if isinstance(body, dict) else body
        if not isinstance(items, list) or len(items) > 50:
            raise ApiError(422, "invalid_schedule", "Provide a list of up to 50 schedules.")
        old = {str(s.get("id")): s for s in (core.settings.get("schedules", []) or []) if isinstance(s, dict)}
        out = []
        for it in items:
            if not isinstance(it, dict):
                raise ApiError(422, "invalid_schedule", "Each schedule must be an object.")
            freq = it.get("frequency")
            scan_kind = it.get("kind", "quick")
            if freq not in ("daily", "weekly", "interval") or scan_kind not in ("quick", "full", "custom"):
                raise ApiError(422, "invalid_schedule", "Choose a valid frequency and scan type.")
            sid = str(it.get("id") or uuid.uuid4().hex[:8])
            if not re.fullmatch(r"[A-Za-z0-9_\-]{1,40}", sid):
                sid = uuid.uuid4().hex[:8]
            rec: dict[str, Any] = {"id": sid, "name": str(it.get("name", ""))[:80], "kind": freq,
                                   "scan_kind": scan_kind, "enabled": bool(it.get("enabled", True))}
            if freq in ("daily", "weekly"):
                tm = str(it.get("time", ""))
                if not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", tm):
                    raise ApiError(422, "invalid_schedule", "Time must look like 02:30.")
                rec["time"] = tm
            if freq == "weekly":
                days = it.get("days") or []
                if not isinstance(days, list) or not days or not all(isinstance(d, int) and 0 <= d <= 6 for d in days):
                    raise ApiError(422, "invalid_schedule", "Choose a weekday.")
                rec["days"] = days
                rec["weekday"] = (days[0] - 1) % 7  # UI: 0=Sunday; scheduler: 0=Monday
            if freq == "interval":
                try:
                    hours = float(it.get("interval_hours") or 0)
                except (TypeError, ValueError):
                    hours = 0
                if hours < 0.25 or hours > 24 * 31:
                    raise ApiError(422, "invalid_schedule", "Repeat interval must be between 15 minutes and 31 days.")
                rec["interval_minutes"] = int(round(hours * 60))
            if scan_kind == "custom":
                ps = it.get("paths")
                if not isinstance(ps, list) or not ps or len(ps) > 50:
                    raise ApiError(422, "invalid_schedule", "A custom scan needs at least one path.")
                rec["paths"] = [clean_path(core, p, must_exist=False) for p in ps]
            if sid in old and old[sid].get("last_run"):
                rec["last_run"] = old[sid]["last_run"]
            out.append(rec)
        core.settings.data["schedules"] = []  # replace, not merge (settings.update merges dicts only)
        core.settings.update({"schedules": out})
        return {"items": sched_list()}

    # ---- updates
    def _upd_status() -> dict:
        if core.updater is None:
            raise ApiError(503, "unavailable", "The updater is not available.")
        return core.updater.status()

    def _after_update(res: dict, label: str) -> None:
        if res.get("ok"):
            core.reload_protection_data()
            core.bus.publish("update", {"level": "ok", "title": label, "message": res.get("message", "")})

    @api.get("/update")
    def update_info():
        s = _upd_status()
        lr = s.get("last_result") or {}
        succ = s.get("last_check") if lr.get("ok") and lr.get("action") in ("check", "apply", "import", "rollback") else None
        return {"signature_version": core.sigdb.version if core.sigdb else "", "model_version": core.model_version(),
                "signature_rules": core.sigdb.rule_count if core.sigdb else 0,
                "installed_version": s["installed_version"], "last_check": iso(s.get("last_check")),
                "last_success": iso(succ), "rollback_available": bool(s.get("can_rollback")),
                "pending": s.get("available"), "app_update": s.get("app_update"),
                "update_server_configured": bool(s.get("manifest_url")), "auto": s.get("auto"),
                "last_message": lr.get("message"), "app_version": __version__}

    @api.post("/update/check")
    def update_check():
        _upd_status()
        res = core.updater.check()
        man = res.pop("_manifest", None)  # never forwarded
        size = sum(int(f.get("size", 0)) for f in (man or {}).get("files", []) if isinstance(f, dict))
        avail = bool(res.get("update_available"))
        return {"ok": res.get("ok", False), "available": avail, "message": res.get("message", ""),
                "skipped": bool(res.get("skipped")), "app_update": res.get("app_update"),
                "latest": {"signatures": str(res.get("version")), "model": None, "size": size} if avail else None,
                "current": {"signatures": core.sigdb.version if core.sigdb else "", "model": core.model_version()},
                "checked_at": iso(time.time()), "signature_valid": bool(res.get("ok")) and not res.get("skipped")}

    @api.post("/update/apply")
    def update_apply():
        _upd_status()
        res = core.updater.check_and_apply()
        res.pop("_manifest", None)
        if not res.get("ok"):
            raise ApiError(422, "update_failed", res.get("message", "Update failed. Nothing was changed."))
        applied = res.get("action") == "apply"
        if applied:
            _after_update(res, "Protection data updated")
        return {"ok": True, "applied": applied, "version": res.get("version"), "signature_verified": applied,
                "message": res.get("message", "")}

    @api.post("/update/rollback")
    def update_rollback():
        _upd_status()
        res = core.updater.rollback()
        if not res.get("ok"):
            raise ApiError(409, "rollback_failed", res.get("message", "Rollback failed."))
        _after_update(res, "Rolled back")
        return {"ok": True, "version": res.get("version"), "message": res.get("message", "")}

    @api.post("/update/import")
    async def update_import(request: Request):
        _upd_status()
        ctype = request.headers.get("content-type", "")
        if ctype.startswith("application/json"):
            body = await request.json()
            path = body.get("path") if isinstance(body, dict) else None
            path = clean_path(core, path)
            res = await run_in_threadpool(core.updater.import_offline, path)
        else:
            if int(request.headers.get("content-length") or 0) > MAX_UPLOAD:
                raise ApiError(413, "too_large", "That bundle is too large.")
            chunks, total = [], 0
            async for c in request.stream():
                total += len(c)
                if total > MAX_UPLOAD:
                    raise ApiError(413, "too_large", "That bundle is too large.")
                chunks.append(c)
            raw = b"".join(chunks)
            data = parse_upload(ctype, raw) if ctype.startswith("multipart/form-data") else raw
            if not data:
                raise ApiError(422, "no_file", "Choose a bundle file to import.")
            with tempfile.TemporaryDirectory(prefix="aegis-imp-") as td:
                zp = Path(td) / "bundle.zip"
                zp.write_bytes(data)
                res = await run_in_threadpool(core.updater.import_offline, zp)
        if not res.get("ok"):
            raise ApiError(422, "import_failed", res.get("message", "Import failed. Nothing was applied."))
        _after_update(res, "Update bundle imported")
        return {"ok": True, "version": res.get("version"), "message": res.get("message", "")}

    # ---- firewall / network / web
    def need(mod, name):
        if mod is None:
            raise ApiError(503, "unavailable", f"{name} is not available.")
        return mod

    def fw_view(r: dict) -> dict:
        def val(k):
            v = str(r.get(k, "") or "")
            return "" if v.lower() in ("any", "n/a") else v
        direction = str(r.get("direction", "")).lower()
        return {"id": r["name"], "name": r["name"], "direction": "in" if direction.startswith("in") else "out",
                "action": str(r.get("action", "")).lower(), "program": val("program"), "remote_ip": val("remoteip"),
                "port": val("localport") if direction.startswith("in") else val("remoteport"),
                "protocol": val("protocol").lower() or "any", "enabled": r.get("enabled", True),
                "ours": r.get("ours", False)}

    @api.get("/firewall/rules")
    def fw_rules(all: bool = False):
        res = need(core.firewall, "The firewall manager").list_rules(ours_only=not all)
        if not res.get("ok"):
            raise ApiError(502, res.get("error", "firewall_error"), str(res.get("message", "Could not read rules."))[:300])
        return {"items": [fw_view(r) for r in res["rules"][:500]]}

    @api.get("/firewall/status")
    def fw_status():
        res = need(core.firewall, "The firewall manager").profiles()
        if not res.get("ok"):
            raise ApiError(502, res.get("error", "firewall_error"), str(res.get("message", ""))[:300])
        return res

    @api.post("/firewall/rules")
    def fw_add(body: dict = Body(...)):
        fw = need(core.firewall, "The firewall manager")
        name = str(body.get("name") or "").strip()
        if not name:
            raise ApiError(422, "invalid_name", "Rule needs a name.")
        direction = body.get("direction", "out")
        port = body.get("port") or None
        program = (body.get("program") or "").strip() or None
        if program:
            program = clean_path(core, program, must_exist=False)
        kw = {"program": program, "protocol": str(body.get("protocol") or "any").lower(),
              "remote_ip": (body.get("remote_ip") or "").strip() or None}
        if port:
            kw["local_port" if direction == "in" else "remote_port"] = str(port)
        res = _fw(fw.add_rule(name, str(body.get("action", "block")), direction, **kw))
        return {"id": res.get("name", name), "name": res.get("name", name), "ok": True}

    @api.delete("/firewall/rules/{rid}")
    def fw_delete(rid: str):
        _fw(need(core.firewall, "The firewall manager").delete_rule(rid))
        return {"ok": True}

    @api.get("/network/connections")
    def net_conns():
        snap = need(core.network, "The network monitor").snapshot()
        rows = []
        fmt = lambda a: f"{a[0]}:{a[1]}" if a else ""
        for p in snap.get("processes", []):
            for c in p.get("connections", []):
                rows.append({"pid": p["pid"], "process": p["name"], "local": fmt(c.get("laddr")),
                             "remote": fmt(c.get("raddr")), "state": c.get("status") or "", "proto": c.get("type") or "tcp"})
            for l in p.get("listening", []):
                rows.append({"pid": p["pid"], "process": p["name"], "local": f"{l['ip']}:{l['port']}",
                             "remote": "", "state": "LISTEN", "proto": l.get("type") or "tcp"})
        return {"items": rows[:2000], "flags": snap.get("flags", [])[:100]}

    @api.post("/web/check")
    def web_check(body: dict = Body(...)):
        url = body.get("url")
        if not isinstance(url, str) or not url.strip() or len(url) > 2048:
            raise ApiError(422, "invalid_url", "Enter an address to check.")
        r = need(core.web, "Web protection").check_url(url)
        return {**r, "verdict": str(r.get("verdict", "")).upper()}

    # ---- reports / alerts
    @api.get("/reports")
    def reports_list():
        rows = core.db.query("SELECT * FROM scans ORDER BY id DESC LIMIT 100")
        return {"items": [{"id": r["id"], "kind": r["kind"], "started_at": iso(r["started"]),
                           "duration_s": round((r["finished"] or r["started"]) - r["started"], 1) if r["started"] else 0,
                           "files_scanned": r["files_scanned"], "threats": r["threats"],
                           "state": {"failed": "error"}.get(r["status"], r["status"])} for r in rows]}

    @api.get("/reports/security")
    def reports_security(days: int = 30):
        tools = getattr(core, "tools", None)
        if tools is None or not hasattr(tools, "security_report"):
            return JSONResponse({"error": "next_phase", "code": "next_phase", "message": "Available in the next update"}, status_code=501)
        return tools.security_report(max(1, min(int(days), 365)))

    @api.get("/reports/{rid}")
    def report_get(rid: str, fmt: str = "json"):
        if fmt not in ("json", "html", "csv"):
            raise ApiError(422, "invalid_format", "Format must be json, html or csv.")
        try:
            rep = reports_mod.build_threat_report(core.db) if rid == "threats" else \
                reports_mod.build_scan_report(core.db, _int_id(rid, "report"))
        except KeyError:
            raise ApiError(404, "not_found", "Unknown report.")
        content, mime = reports_mod.export(rep, fmt)
        headers = {"Content-Disposition": f'attachment; filename="aegis-report-{rid}.{fmt}"'}
        if fmt == "html":
            headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
        return Response(content, media_type=mime, headers=headers)

    @api.get("/alerts")
    def alerts(limit: int = Query(100, ge=1, le=500)):
        rows = core.db.query("SELECT * FROM events WHERE module='alerts' ORDER BY id DESC LIMIT ?", (limit,))
        items = []
        for r in rows:
            try:
                d = json.loads(r["data"] or "{}")
            except ValueError:
                d = {}
            items.append({"id": r["id"], "ts": r["ts"], "time": iso(r["ts"]), "level": r["level"],
                          "message": r["message"], "data": d})
        return {"items": items, "pending_threats": core.list_detections(status="open", limit=200)}

    # ---- protection toggles
    @api.post("/protection/{module}/toggle")
    def protection_toggle(module: str, body: dict = Body(default={})):
        enabled = body.get("enabled") if isinstance(body, dict) else None
        if enabled is not None and not isinstance(enabled, bool):
            raise ApiError(422, "invalid_request", "enabled must be true or false.")
        try:
            return core.toggle(module, enabled)
        except KeyError:
            raise ApiError(404, "not_found", "Unknown protection module.")

    # ---- feature plugins (aegis/plugins/*): mounted before the placeholders so real routes win
    from .. import plugins as _plugins
    for _r in _plugins.routers(core, getattr(core, "plugins", {}) or {}):
        api.include_router(_r)

    # ---- next phase: safe placeholders (HTTP 501), see docs/API.md
    def _next_phase():
        return JSONResponse({"error": "next_phase", "code": "next_phase",
                             "message": "Available in the next update"}, status_code=501)

    for _m, _p in [("GET", "/tools/{rest:path}"), ("POST", "/tools/{rest:path}"),
                   ("GET", "/reports/security"), ("GET", "/logs"), ("GET", "/logs/export"),
                   ("POST", "/support/diagnostics"), ("GET", "/settings/export"), ("POST", "/settings/import"),
                   ("POST", "/protection/{module}/pause")]:
        api.add_api_route(_p, _next_phase, methods=[_m], include_in_schema=False)

    # ---- file picker support
    @api.get("/fs/list")
    def fs_list(path: str = ""):
        if not path:
            from ..engine.scanner import fixed_drives
            drives = fixed_drives(include_removable=True)
            return {"path": "", "parent": None, "dirs": drives, "files": [], "drives": drives}
        p = clean_path(core, path)
        if not os.path.isdir(p):
            raise ApiError(400, "not_a_folder", "That is not a folder.")
        dirs, files = [], []
        vault = os.path.normcase(os.path.realpath(str(core.vault_dir)))
        try:
            with os.scandir(p) as it:
                for e in it:
                    try:
                        if os.path.normcase(os.path.realpath(e.path)) == vault:
                            continue
                        (dirs if e.is_dir(follow_symlinks=False) else files).append(e.name)
                    except OSError:
                        continue
                    if len(dirs) + len(files) >= 3000:
                        break
        except PermissionError:
            raise ApiError(403, "access_denied", "Windows does not allow reading that folder.")
        except OSError as e:
            raise ApiError(400, "fs_error", "Could not read that folder.")
        parent = os.path.dirname(p.rstrip("\\/"))
        return {"path": p, "parent": parent if parent and parent != p else None,
                "dirs": sorted(dirs, key=str.lower), "files": sorted(files, key=str.lower)}

    # ---- events (SSE)
    @api.get("/events")
    async def events(request: Request, since: int = 0, replay: bool = False, once: bool = False):
        last = request.headers.get("last-event-id")
        if last and last.isdigit():
            since = max(since, int(last))

        def sse(ev: dict) -> str:
            return f"id: {ev['seq']}\ndata: {json.dumps(to_ui_event(ev), default=str)}\n\n"

        async def gen():
            yield "retry: 3000\n\n"
            if once:
                for ev in core.bus.history(since_seq=since)[-200:]:
                    yield sse(ev)
                return
            async for ev in core.bus.stream(since_seq=since, replay=replay, heartbeat=15.0):
                if await request.is_disconnected():
                    break
                yield ": heartbeat\n\n" if ev is None else sse(ev)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    @api.api_route("/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
    def api_404(rest: str):
        raise ApiError(404, "not_found", "No such endpoint.")

    app.include_router(api)

    # ---- UI
    @app.get("/", include_in_schema=False)
    @app.get("/index.html", include_in_schema=False)
    def index():
        f = ui_root / "index.html"
        try:
            html = f.read_text("utf-8")
        except OSError:
            html = FALLBACK_INDEX
        inject = f"<script>window.__AEGIS_TOKEN__={json.dumps(token)};</script>"
        low = html.lower()
        pos = low.find("</head>")
        html = html[:pos] + inject + html[pos:] if pos >= 0 else inject + html
        csp = ("default-src 'self'; script-src 'self' 'sha256-%s'; style-src 'self' 'unsafe-inline'; "
               "img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
               "frame-ancestors 'none'; form-action 'none'")
        import base64, hashlib
        digest = base64.b64encode(hashlib.sha256(inject[len("<script>"):-len("</script>")].encode()).digest()).decode()
        return HTMLResponse(html, headers={"Content-Security-Policy": csp % digest})

    if ui_root.is_dir():
        app.mount("/", StaticFiles(directory=str(ui_root)), name="ui")
    app.add_middleware(Guard, token=token)
    return app
