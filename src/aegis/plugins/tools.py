"""Tools plugin: processes, system inspector, system cleaner, network inspector, security report, logs,
diagnostics, settings export/import and protection pause. Routes are relative to /api."""
from __future__ import annotations

import functools
import logging
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Query
from fastapi.responses import JSONResponse, Response

from ..tools import logs as logs_mod, secreport, settingsport, support
from ..tools.cleaner import Cleaner
from ..tools.common import ToolError
from ..tools.netinspector import NetInspector
from ..tools.pause import PauseManager
from ..tools.processes import ProcessTools
from ..tools.sysinspector import SysInspector

log = logging.getLogger("aegis.plugins.tools")
NAME = "tools"


class ToolsFeature:
    def __init__(self, core):
        self.core = core
        secreport.ensure_counters(core.db)
        self.processes = ProcessTools(core)
        self.sysinspector = SysInspector()
        self.cleaner = Cleaner(backup_dir=Path(core.data_dir) / "cleaner_backups", db=core.db,
                               own_proxy=self._own_proxy)
        self.netinspector = NetInspector(core.db)
        self.pauses = PauseManager(core)
        self._wrap_core()

    def _own_proxy(self, server: str) -> bool:
        privacy = getattr(self.core, "privacy", None)
        try:
            st = privacy.status()
            return "127.0.0.1:9150" in server and bool(st.get("connected") or st.get("state") == "connected")
        except Exception:
            return False

    def _wrap_core(self) -> None:
        """Show pauses in /status, keep them honest after settings saves, and count web checks."""
        core, pauses = self.core, self.pauses
        status, apply_settings = core.status, core.apply_settings

        @functools.wraps(status)
        def status_with_pauses():
            out = status()
            try:
                pauses.decorate(out)
            except Exception:
                log.exception("pause status failed")
            return out

        @functools.wraps(apply_settings)
        def apply_and_reconcile(*a, **kw):
            apply_settings(*a, **kw)
            pauses.drop_enabled()

        core.status, core.apply_settings = status_with_pauses, apply_and_reconcile
        web = getattr(core, "web", None)
        if web is None or not hasattr(web, "check_url"):
            return
        check = web.check_url

        @functools.wraps(check)
        def counted(url, *a, **kw):
            res = check(url, *a, **kw)
            try:
                secreport.bump(core.db, "web_checks")
                if str(res.get("verdict", "")).lower() == "malicious":
                    secreport.bump(core.db, "web_blocked")
            except Exception:
                log.debug("could not count web check", exc_info=True)
            return res

        web.check_url = counted

    def security_report(self, days: int = 30) -> dict:
        return secreport.build(self.core.db, days)

    def import_settings(self, body: Any) -> dict:
        core = self.core
        patch = settingsport.validate(body, core.settings.data)
        if "schedules" in patch:
            core.settings.data["schedules"] = []  # lists are replaced, not merged
        core.settings.update(patch)
        core.apply_settings()
        core.db.log_event("warning", "settings", "Settings imported", {"keys": sorted(patch)})
        core.bus.publish("status", {"message": "Settings imported"})
        return {"ok": True, "imported": sorted(patch)}

    def start(self) -> None:
        self.pauses.start()

    def stop(self) -> None:
        self.pauses.stop()


def setup(core) -> ToolsFeature:
    return ToolsFeature(core)


def _download(content: str | bytes, mime: str, filename: str, **headers) -> Response:
    return Response(content, media_type=mime,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', **headers})


def router(core) -> APIRouter:
    import json

    r = APIRouter()
    feature: ToolsFeature = core.tools

    def route(method: str, path: str):
        def deco(fn):
            @functools.wraps(fn)
            def guarded(*a, **kw):
                try:
                    return fn(*a, **kw)
                except ToolError as e:
                    return JSONResponse({"error": e.code, "code": e.code, "message": e.message, "detail": e.message},
                                        status_code=e.status)
            r.add_api_route(path, guarded, methods=[method])
            return guarded
        return deco

    # ---- processes
    @route("GET", "/tools/processes")
    def processes():
        return {"items": feature.processes.list()}

    @route("POST", "/tools/processes/{pid}/scan")
    def process_scan(pid: int):
        return feature.processes.scan(pid)

    @route("POST", "/tools/processes/{pid}/terminate")
    def process_terminate(pid: int, body: dict = Body(default={})):
        return feature.processes.terminate(pid, body.get("confirm"), force=body.get("force") is True)

    # ---- system inspector
    @route("GET", "/tools/sysinspector")
    def sysinspector():
        return feature.sysinspector.collect()

    @route("GET", "/tools/sysinspector/export")
    def sysinspector_export(fmt: str = "html"):
        if fmt not in ("html", "json"):
            raise ToolError(422, "invalid_format", "Format must be html or json.")
        content, mime = feature.sysinspector.export(fmt)
        extra = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"} if fmt == "html" else {}
        return _download(content, mime, f"aegis-system-report.{fmt}", **extra)

    # ---- cleaner
    @route("GET", "/tools/cleaner")
    def cleaner():
        return {"items": feature.cleaner.items()}

    def _used():
        core.settings.update({"meta": {"cleaner_used": True}})

    @route("POST", "/tools/cleaner/{check}/reset")
    def cleaner_reset(check: str):
        item = feature.cleaner.reset(check)
        _used()
        return item

    @route("POST", "/tools/cleaner/{check}/undo")
    def cleaner_undo(check: str):
        return feature.cleaner.undo(check)

    # ---- network inspector
    @route("GET", "/tools/netinspector")
    def netinspector():
        return feature.netinspector.snapshot()

    @route("POST", "/tools/netinspector/scan")
    def netinspector_scan(body: dict = Body(default={})):
        return feature.netinspector.scan(body.get("confirm"), body.get("subnet"))

    # ---- reports and logs
    @route("GET", "/reports/security")
    def reports_security(days: int = Query(30, ge=1, le=366)):
        return feature.security_report(days)

    @route("GET", "/logs")
    def logs(type: str | None = None, level: str | None = None, since: str | None = None, q: str | None = None,
             limit: int = Query(50, ge=1, le=1000), offset: int = Query(0, ge=0)):
        return logs_mod.query(core.db, type=type, level=level, since=since, q=q, limit=limit, offset=offset)

    @route("GET", "/logs/export")
    def logs_export(fmt: str = "csv", type: str | None = None, level: str | None = None, since: str | None = None,
                    q: str | None = None):
        if fmt not in ("csv", "json"):
            raise ToolError(422, "invalid_format", "Format must be csv or json.")
        content, mime = logs_mod.export(core.db, fmt, type=type, level=level, since=since, q=q)
        return _download(content, mime, f"aegis-log.{fmt}")

    # ---- support and settings
    @route("POST", "/support/diagnostics")
    def diagnostics():
        return support.create(core)

    @route("GET", "/settings/export")
    def settings_export():
        return _download(json.dumps(settingsport.export(core.settings), indent=2), "application/json",
                         "aegis-settings.json")

    @route("POST", "/settings/import")
    def settings_import(body: Any = Body(...)):
        return feature.import_settings(body)

    # ---- protection pause
    @route("POST", "/protection/{module}/pause")
    def protection_pause(module: str, body: dict = Body(default={})):
        return feature.pauses.pause(module, body.get("minutes"), body.get("until_restart"))

    return r
