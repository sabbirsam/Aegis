"""Browser protection: pairing, URL and download checks for the Aegis Shield extension.

The main API (app.py) refuses every cross-origin request and needs the per-launch app token, so the
extension does not use it. This plugin runs a second, much smaller loopback listener ("the bridge")
on a fixed port (8765, falling back to 8766-8769) that serves only ``/api/browser/*`` and only
accepts paired extensions. Nothing in app.py has to change.

The same routes are also mounted on the main API (app token) so the UI can create pairing codes.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, Body, FastAPI, Request
from fastapi.responses import JSONResponse, Response

from ..config import data_dir

log = logging.getLogger("aegis.browser")

NAME = "browser"
PORTS = (8765, 8766, 8767, 8768, 8769)
CODE_TTL = 300
CODE_ATTEMPTS = 5
MAX_BODY = 64 * 1024
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
EXT_ORIGIN = re.compile(r"^(?:chrome-extension|extension)://([a-p]{32})$")
EXT_ID = re.compile(r"^[a-p]{32}$")


class BrowserError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def extension_dir() -> Path:
    """Folder the user loads as an unpacked extension."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "extension"
    return Path(__file__).resolve().parents[3] / "extension"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


class BrowserProtection:
    def __init__(self, core, ports=PORTS, clock=time.time):
        self.core = core
        self.ports = tuple(ports)
        self.clock = clock
        self.port: int | None = None
        self._lock = threading.RLock()
        self._code: dict | None = None  # {hash, expires, attempts}
        self._server = None
        self._thread = None
        core.db.execute("CREATE TABLE IF NOT EXISTS browser_pairs(extension_id TEXT PRIMARY KEY, "
                        "token_hash TEXT, name TEXT, created REAL, last_seen REAL)")

    # ------------------------------------------------------------------ pairing
    def pair_start(self) -> dict:
        raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
        with self._lock:
            self._code = {"hash": _hash(raw), "expires": self.clock() + CODE_TTL, "attempts": 0}
        return {"code": f"{raw[:4]}-{raw[4:]}", "expires_in": CODE_TTL, "port": self.port}

    def pairing_pending(self) -> bool:
        with self._lock:
            return self._code is not None and self.clock() < self._code["expires"]

    def pair_complete(self, code, extension_id, name="", origin: str | None = None) -> dict:
        if not isinstance(extension_id, str) or not EXT_ID.match(extension_id):
            raise BrowserError(422, "invalid_extension", "The extension id is not valid.")
        if origin is not None:
            m = EXT_ORIGIN.match(origin)
            if not m or m.group(1) != extension_id:
                raise BrowserError(403, "bad_origin", "Pairing is only accepted from the extension itself.")
        norm = re.sub(r"[^A-Z0-9]", "", str(code or "").upper())
        with self._lock:
            c = self._code
            if c is None or self.clock() >= c["expires"]:
                self._code = None
                raise BrowserError(403, "no_code", "There is no active pairing code. Create a new one in Aegis Shield.")
            if not hmac.compare_digest(c["hash"], _hash(norm)):
                c["attempts"] += 1
                if c["attempts"] >= CODE_ATTEMPTS:
                    self._code = None
                raise BrowserError(403, "bad_code", "That code is not correct.")
            self._code = None  # one-time
            token = secrets.token_urlsafe(32)
            now = self.clock()
            self.core.db.execute(
                "INSERT OR REPLACE INTO browser_pairs(extension_id, token_hash, name, created, last_seen) "
                "VALUES(?,?,?,?,?)", (extension_id, _hash(token), str(name or "Browser")[:40], now, now))
        self.core.db.log_event("info", "browser", "Browser extension paired", {"extension_id": extension_id})
        return {"token": token, "extension_id": extension_id}

    def _row(self, extension_id: str) -> dict | None:
        rows = self.core.db.query("SELECT * FROM browser_pairs WHERE extension_id=?", (extension_id,))
        return rows[0] if rows else None

    def is_paired(self, extension_id: str) -> bool:
        return self._row(extension_id) is not None

    def authenticate(self, extension_id: str | None, token: str | None, origin: str | None = None) -> str:
        row = self._row(extension_id or "")
        ok = row is not None and bool(token) and hmac.compare_digest(row["token_hash"], _hash(token))
        if ok and origin is not None:
            m = EXT_ORIGIN.match(origin)
            ok = bool(m) and m.group(1) == extension_id
        if not ok:
            raise BrowserError(401, "unauthorized", "This browser is not paired with Aegis Shield.")
        self.core.db.execute("UPDATE browser_pairs SET last_seen=? WHERE extension_id=?",
                             (self.clock(), extension_id))
        return extension_id

    def unpair(self, extension_id: str) -> bool:
        if not self._row(extension_id):
            return False
        self.core.db.execute("DELETE FROM browser_pairs WHERE extension_id=?", (extension_id,))
        self.core.db.log_event("info", "browser", "Browser extension unpaired", {"extension_id": extension_id})
        return True

    def pairs(self) -> list[dict]:
        rows = self.core.db.query("SELECT extension_id, name, created, last_seen FROM browser_pairs ORDER BY created")
        return [dict(r) for r in rows]

    def ping(self, nonce: str = "", extension_id: str = "") -> dict:
        """Unauthenticated discovery. ``proof`` lets a paired extension check that it is really talking
        to the app that knows its token before it sends the token or any address."""
        from .. import __version__
        out = {"app": "aegis-shield", "version": __version__}
        row = self._row(extension_id) if EXT_ID.match(extension_id or "") else None
        if row and nonce and len(nonce) <= 128:
            out["proof"] = hmac.new(bytes.fromhex(row["token_hash"]), nonce.encode("utf-8", "replace"),
                                    hashlib.sha256).hexdigest()
        return out

    # ------------------------------------------------------------------ checks
    def enabled(self) -> bool:
        return bool(self.core.settings.get("protection.web", True))

    def check_url(self, url) -> dict:
        if not isinstance(url, str) or not url.strip() or len(url) > 4096:
            raise BrowserError(422, "invalid_url", "Enter an address to check.")
        if not self.enabled() or self.core.web is None:
            return {"verdict": "unknown", "score": 0, "host": "", "enabled": False,
                    "reasons": ["Web protection is turned off in Aegis Shield."]}
        r = self.core.web.check_url(url)
        if r["verdict"] == "malicious":  # only the host is recorded, never the full address
            host = r.get("host") or "unknown"
            self.core.db.log_event("warning", "web", "Dangerous site blocked in browser", {"host": host})
            self.core.bus.publish("web.blocked", {"host": host, "title": "Dangerous site blocked",
                                                  "message": host, "level": "warn"})
        return {**r, "enabled": True}

    def check_download(self, path, source_url=None) -> dict:
        path = self._clean_download_path(path)
        name = os.path.basename(path)
        if source_url is not None and (not isinstance(source_url, str) or len(source_url) > 4096):
            source_url = None
        if source_url and not source_url.lower().startswith(("http://", "https://", "ftp://")):
            source_url = None  # blob:/data: addresses say nothing about where the file came from
        if not os.path.isfile(path):
            return {"verdict": "unknown", "score": 0, "name": name, "scanned": False,
                    "reasons": ["The file is no longer there. Aegis Shield may already have quarantined it."]}
        if self.core.web is not None and self.enabled():
            r = self.core.web.check_download(path, source_url)
            verdict, score, reasons, file_res = r["verdict"], r["score"], r["reasons"], r.get("file")
        else:
            f = self.core.scan_file(path)
            file_res = f.to_dict()
            verdict, score, reasons = file_res["verdict"], file_res["score"], list(file_res["reasons"])
        file_verdict = (file_res or {}).get("verdict")
        if file_verdict == "malicious":
            verdict, score = "malicious", max(score, int((file_res or {}).get("score") or 0), 70)
        scanned = file_verdict not in (None, "error")
        if verdict == "clean" and not scanned:
            verdict = "unknown"
        if verdict == "malicious":
            self.core.db.log_event("warning", "web", "Dangerous download detected", {"path": path})
            self.core.bus.publish("web.blocked", {"path": path, "title": "Dangerous download",
                                                  "message": name, "level": "bad"})
        return {"verdict": verdict, "score": score, "name": name, "reasons": reasons[:8], "scanned": scanned}

    def _clean_download_path(self, raw) -> str:
        if not isinstance(raw, str) or not raw or len(raw) > 1024 or "\x00" in raw:
            raise BrowserError(400, "bad_path", "That path is not valid.")
        if raw.startswith(("\\\\", "//")) or ".." in re.split(r"[\\/]+", raw):
            raise BrowserError(400, "bad_path", "That path is not allowed.")
        if os.name == "nt":
            if not re.match(r"^[A-Za-z]:[\\/]", raw) or ":" in raw[2:]:
                raise BrowserError(400, "bad_path", "A full local path is required.")
        elif not os.path.isabs(raw):
            raise BrowserError(400, "bad_path", "A full local path is required.")
        return os.path.normpath(raw)

    def blocklist(self) -> dict:
        web = self.core.web
        if web is None:
            return {"version": "", "domains": [], "urls": [], "trusted": self.trusted()["items"]}
        bl = web.blocklist
        return {"version": bl.version, "domains": sorted(bl.domains)[:50000], "urls": sorted(bl.urls)[:10000],
                "trusted": self.trusted()["items"]}

    # ------------------------------------------------------------------ trusted sites (web.allowlist)
    @staticmethod
    def clean_domain(raw) -> str:
        """'https://Shop.Example.com:8080/x', '*.example.com' or 'example.com.' -> a bare lower-case host name."""
        if not isinstance(raw, str) or not raw.strip() or len(raw) > 2048:
            raise BrowserError(422, "invalid_domain", "Enter a site such as example.com.")
        s = raw.strip().lower()
        if "://" in s:
            from urllib.parse import urlsplit
            try:
                s = urlsplit(s).hostname or ""
            except ValueError:
                s = ""
        s = s.split("/")[0].split(":")[0].strip().strip(".")
        if s.startswith("*."):
            s = s[2:]
        if not re.fullmatch(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", s) \
                and not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", s):
            raise BrowserError(422, "invalid_domain", "Enter a site such as example.com.")
        return s

    def _allowlist(self) -> list[str]:
        v = self.core.settings.get("web.allowlist", []) if not isinstance(self.core.settings, dict) else \
            (self.core.settings.get("web", {}) or {}).get("allowlist", [])
        return [str(x).lower().strip(".") for x in (v or []) if x]

    def _save_allowlist(self, items: list[str]) -> None:
        if isinstance(self.core.settings, dict):
            self.core.settings.setdefault("web", {})["allowlist"] = items
        else:
            self.core.settings.update({"web": {"allowlist": items}})

    def trusted(self) -> dict:
        return {"items": sorted(set(self._allowlist()))}

    def trust(self, raw, source: str = "app") -> dict:
        d = self.clean_domain(raw)
        items = self._allowlist()
        if d not in items:
            items.append(d)
            self._save_allowlist(items)
            self.core.db.log_event("info", "web", f"Trusted site added: {d}", {"domain": d, "from": source})
            self.core.bus.publish("web.trusted", {"domain": d, "title": "Site trusted", "message": d, "level": "ok"})
        return {"ok": True, "domain": d, **self.trusted()}

    def untrust(self, raw, source: str = "app") -> dict:
        d = self.clean_domain(raw)
        items = self._allowlist()
        if d not in items:
            raise BrowserError(404, "not_found", f"{d} is not on the trusted sites list.")
        self._save_allowlist([x for x in items if x != d])
        self.core.db.log_event("info", "web", f"Trusted site removed: {d}", {"domain": d, "from": source})
        return {"ok": True, "domain": d, **self.trusted()}

    def status(self) -> dict:
        return {"enabled": self.enabled(), "listening": self.port is not None, "port": self.port,
                "pairing_pending": self.pairing_pending(), "paired": self.pairs(),
                "extension_dir": str(extension_dir()),
                "blocklist_version": self.core.web.blocklist.version if self.core.web else ""}

    # ------------------------------------------------------------------ listener
    @staticmethod
    def _bind(port: int) -> socket.socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind(("127.0.0.1", port))
            s.listen(32)
        except OSError:
            s.close()
            raise
        return s

    def start(self) -> None:
        if self._server is not None or os.environ.get("AEGIS_NO_BRIDGE"):
            return
        import uvicorn
        sock = None
        for p in self.ports:
            try:
                sock = self._bind(p)
                break
            except OSError:
                continue
        if sock is None:
            log.warning("no free port for the browser bridge (%s)", self.ports)
            self.core.errors["browser_bridge"] = "No free port for the browser extension."
            return
        self.port = sock.getsockname()[1]
        self._server = uvicorn.Server(uvicorn.Config(create_bridge_app(self), log_config=None, access_log=False,
                                                     log_level="warning", lifespan="off"))
        self._thread = threading.Thread(target=self._server.run, kwargs={"sockets": [sock]},
                                        name="aegis-browser-bridge", daemon=True)
        self._thread.start()
        try:  # for the installer / UI / support; holds no secret
            (data_dir() / "browser.json").write_text(json.dumps(
                {"port": self.port, "pid": os.getpid(), "extension_dir": str(extension_dir())}), "utf-8")
        except OSError:
            log.warning("could not write browser.json")

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.should_exit = True
        if self._thread:
            self._thread.join(5)
        self._server = self._thread = None
        self.port = None
        try:
            (data_dir() / "browser.json").unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------- bridge app (extension side)
def _err(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": code, "message": message}, status_code=status)


class BridgeGuard:
    """Host check (DNS rebinding), extension-only Origin and CORS, body size limit."""

    PAIRING_PATHS = ("/api/browser/ping", "/api/browser/pair/complete")

    def __init__(self, app, service: BrowserProtection):
        self.app, self.service = app, service

    def cors_allowed(self, origin: str, path: str) -> bool:
        m = EXT_ORIGIN.match(origin)
        if not m:
            return False
        if self.service.is_paired(m.group(1)):
            return True
        return path in self.PAIRING_PATHS and self.service.pairing_pending()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        host = headers.get("host", "").rsplit(":", 1)[0].lower()
        if host not in ("127.0.0.1", "localhost"):
            return await _err(400, "bad_host", "Unexpected Host header.")(scope, receive, send)
        origin = headers.get("origin")
        if origin is not None and not EXT_ORIGIN.match(origin):
            return await _err(403, "cross_origin", "Only the Aegis Shield extension may use this.")(scope, receive, send)
        length = headers.get("content-length", "0")
        if not length.isdigit() or int(length) > MAX_BODY or "transfer-encoding" in headers:
            return await _err(413, "too_large", "Request is too large.")(scope, receive, send)
        cors = []
        if origin is not None and self.cors_allowed(origin, scope["path"]):
            cors = [(b"access-control-allow-origin", origin.encode("latin-1")), (b"vary", b"Origin")]
        if scope["method"] == "OPTIONS":
            if not cors:
                return await _err(403, "cross_origin", "This extension is not paired.")(scope, receive, send)
            resp = Response(status_code=204, headers={
                "Access-Control-Allow-Methods": "GET, POST",
                "Access-Control-Allow-Headers": "authorization, content-type, x-aegis-extension",
                "Access-Control-Allow-Private-Network": "true", "Access-Control-Max-Age": "600"})
            resp.raw_headers.extend(cors)
            return await resp(scope, receive, send)

        async def send_wrapped(message):
            if message["type"] == "http.response.start":
                message = {**message, "headers": list(message.get("headers", [])) + cors
                           + [(b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")]}
            await send(message)
        await self.app(scope, receive, send_wrapped)


def create_bridge_app(service: BrowserProtection) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(BrowserError)
    async def _browser_error(_: Request, e: BrowserError):
        return _err(e.status, e.code, e.message)

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, e: Exception):
        log.exception("bridge error")
        return _err(500, "internal_error", "Something went wrong.")

    def auth(request: Request) -> str:
        h = request.headers.get("authorization", "")
        token = h[7:].strip() if h[:7].lower() == "bearer " else None
        return service.authenticate(request.headers.get("x-aegis-extension"), token, request.headers.get("origin"))

    @app.get("/api/browser/ping")
    def ping(nonce: str = "", extension_id: str = ""):
        return service.ping(nonce, extension_id)

    @app.post("/api/browser/pair/complete")
    def pair_complete(request: Request, body: dict = Body(...)):
        origin = request.headers.get("origin")
        if origin is None:
            raise BrowserError(403, "bad_origin", "Pairing is only accepted from the extension itself.")
        return service.pair_complete(body.get("code"), body.get("extension_id"), body.get("name"), origin)

    @app.post("/api/browser/check-url")
    def check_url(request: Request, body: dict = Body(...)):
        auth(request)
        return service.check_url(body.get("url"))

    @app.post("/api/browser/check-download")
    def check_download(request: Request, body: dict = Body(...)):
        auth(request)
        return service.check_download(body.get("path"), body.get("url"))

    @app.get("/api/browser/blocklist")
    def blocklist(request: Request):
        auth(request)
        return service.blocklist()

    @app.get("/api/browser/trusted")
    def bridge_trusted(request: Request):
        auth(request)
        return service.trusted()

    @app.post("/api/browser/trust")
    def bridge_trust(request: Request, body: dict = Body(...)):
        auth(request)
        return service.trust(body.get("domain"), "browser")

    @app.post("/api/browser/untrust")
    def bridge_untrust(request: Request, body: dict = Body(...)):
        auth(request)
        return service.untrust(body.get("domain"), "browser")

    @app.get("/api/browser/status")
    def status(request: Request):
        ext = auth(request)
        return {"enabled": service.enabled(), "paired": True, "extension_id": ext}

    app.add_middleware(BridgeGuard, service=service)
    return app


# ---------------------------------------------------------------------- plugin hooks
def setup(core) -> BrowserProtection:
    return BrowserProtection(core)


def router(core) -> APIRouter:
    """Routes on the main API (app token; used by the UI)."""
    from ..api.app import ApiError
    api = APIRouter()
    svc: BrowserProtection = core.browser

    def call(fn, *a):
        try:
            return fn(*a)
        except BrowserError as e:
            raise ApiError(e.status, e.code, e.message)

    @api.post("/browser/pair/start")
    def pair_start():
        return svc.pair_start()

    @api.post("/browser/pair/complete")
    def pair_complete(body: dict = Body(...)):
        return call(svc.pair_complete, body.get("code"), body.get("extension_id"), body.get("name"))

    @api.delete("/browser/pair/{extension_id}")
    def unpair(extension_id: str):
        if not svc.unpair(extension_id):
            raise ApiError(404, "not_found", "That browser is not paired.")
        return {"ok": True}

    @api.post("/browser/check-url")
    def check_url(body: dict = Body(...)):
        return call(svc.check_url, body.get("url"))

    @api.post("/browser/check-download")
    def check_download(body: dict = Body(...)):
        return call(svc.check_download, body.get("path"), body.get("url"))

    @api.get("/browser/status")
    def status():
        return svc.status()

    @api.get("/browser/trusted")
    def trusted():
        return svc.trusted()

    @api.post("/browser/trust")
    def trust(body: dict = Body(...)):
        return call(svc.trust, body.get("domain"))

    @api.post("/browser/untrust")
    def untrust(body: dict = Body(...)):
        return call(svc.untrust, body.get("domain"))

    return api
