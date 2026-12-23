"""App control plugin: response settings, restrict rules, behaviour incidents (docs/CONTRACTS_V3.md section B,
USER_REQUIREMENTS item 8). Sets ``core.appcontrol`` (AppControl) and ``core.containment`` (Containment)."""
from __future__ import annotations

from typing import Any

from ..protection.appcontrol import AppControl, RuleError

NAME = "appcontrol"


class AppControlFeature(AppControl):
    """AppControl plus the behaviour containment engine, started and stopped together."""

    def __init__(self, core: Any, **kw: Any):
        super().__init__(core, **kw)
        from ..protection.containment import Containment
        self.containment = Containment(core)

    def start(self) -> None:
        super().start()
        if self.settings is None or self.settings.get("containment.enabled", True):
            self.containment.start()

    def stop(self) -> None:
        self.containment.stop()
        super().stop()

    def status(self) -> dict:
        return {**super().status(), "containment": self.containment.status()}


def setup(core: Any) -> AppControlFeature:
    feat = AppControlFeature(core)
    if not hasattr(core, "containment"):
        core.containment = feat.containment
    return feat


def _fail(status: int, code: str, message: str):
    from fastapi.responses import JSONResponse
    return JSONResponse({"error": code, "code": code, "message": message, "detail": message}, status_code=status)


def _iid(v: str) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def router(core: Any):
    from fastapi import APIRouter, Body, Query

    from ..quarantine import QuarantineError

    r = APIRouter()

    def ac() -> AppControl:
        return core.appcontrol

    def cont():
        return core.appcontrol.containment

    def guard(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except RuleError as e:
            return _fail(e.status, e.code, e.message)
        except KeyError:
            return _fail(404, "not_found", "Not found.")
        except FileNotFoundError:
            return _fail(404, "file_missing", "The file no longer exists.")
        except FileExistsError:
            return _fail(409, "exists", "A file already exists at the original location. Move it first.")
        except PermissionError as e:
            msg = str(e) or "Administrator rights are required."
            return _fail(403, "needs_admin" if "admin" in msg.lower() else "not_allowed", msg)
        except QuarantineError as e:
            return _fail(409, "quarantine_failed", str(e))
        except ValueError as e:
            return _fail(409 if "changed" in str(e) else 422, "changed" if "changed" in str(e) else "invalid_request",
                         str(e))
        except RuntimeError as e:
            return _fail(503, "unavailable", str(e))

    # ---- response settings
    @r.get("/response/settings")
    def response_get():
        return ac().response_settings()

    @r.put("/response/settings")
    def response_put(body: dict = Body(...)):
        return guard(ac().update_response_settings, body)

    # ---- restrict rules
    @r.get("/appcontrol/rules")
    def rules_list():
        return {"items": ac().list_rules()}

    @r.post("/appcontrol/rules")
    def rules_create(body: dict = Body(...)):
        from ..api.app import clean_path
        if isinstance(body, dict) and "path" in body:
            body = {**body, "path": clean_path(core, body["path"])}
        return guard(ac().create_rule, body)

    @r.get("/appcontrol/rules/{rid}")
    def rules_get(rid: str):
        i = _iid(rid)
        return _fail(404, "not_found", "Unknown rule.") if i is None else guard(ac().get_rule, i)

    @r.put("/appcontrol/rules/{rid}")
    def rules_update(rid: str, body: dict = Body(...)):
        i = _iid(rid)
        if i is None:
            return _fail(404, "not_found", "Unknown rule.")
        if isinstance(body, dict) and "path" in body:
            from ..api.app import clean_path
            body = {**body, "path": clean_path(core, body["path"], must_exist=False)}
        return guard(ac().update_rule, i, body)

    @r.delete("/appcontrol/rules/{rid}")
    def rules_delete(rid: str):
        i = _iid(rid)
        return _fail(404, "not_found", "Unknown rule.") if i is None else guard(ac().delete_rule, i)

    @r.post("/appcontrol/rules/{rid}/apply")
    def rules_apply(rid: str):
        i = _iid(rid)
        if i is None:
            return _fail(404, "not_found", "Unknown rule.")
        res = guard(ac().apply, i)
        return res if not isinstance(res, dict) else {"ok": res.get("status") == "applied", "enforcement": res,
                                                      "rule": ac().get_rule(i)}

    @r.post("/appcontrol/refresh")
    def rules_refresh():
        return {"items": ac().refresh_allowlists()}

    @r.get("/appcontrol/activity")
    def activity(rule_id: int | None = None, limit: int = Query(200, ge=1, le=1000)):
        return {"items": ac().activity(rule_id, limit)}

    @r.get("/appcontrol/status")
    def ac_status():
        return ac().status()

    # ---- detection actions
    @r.post("/detections/{did}/restrict")
    def det_restrict(did: str, body: dict = Body(default={})):
        i = _iid(did)
        if i is None:
            return _fail(404, "not_found", "Unknown detection.")
        return guard(ac().restrict_detection, i, body if isinstance(body, dict) else {})

    @r.post("/detections/{did}/allow-once")
    def det_allow_once(did: str):
        i = _iid(did)
        return _fail(404, "not_found", "Unknown detection.") if i is None else guard(ac().allow_once_detection, i)

    # ---- behaviour incidents
    @r.get("/incidents")
    def incidents(limit: int = Query(100, ge=1, le=500)):
        return {"items": cont().list(limit)}

    @r.get("/incidents/{iid}")
    def incident(iid: str):
        i = _iid(iid)
        return _fail(404, "not_found", "Unknown incident.") if i is None else guard(cont().get, i)

    @r.post("/incidents/{iid}/{option}")
    def incident_act(iid: str, option: str, body: dict = Body(default={})):
        i = _iid(iid)
        if i is None:
            return _fail(404, "not_found", "Unknown incident.")
        if option not in ("keep_contained", "allow", "remove", "restore", "report", "explain"):
            return _fail(404, "not_found", "Unknown action.")
        res = guard(cont().act, i, option, body if isinstance(body, dict) else {})
        if isinstance(res, dict) and res.get("ok") is False and res.get("error") == "quarantine_failed":
            return _fail(409, "quarantine_failed", res.get("message") or "Could not quarantine the program.")
        return res

    @r.get("/behavior/programs")
    def behavior_programs():
        return guard(cont().program_choices)

    @r.post("/behavior/programs/forget")
    def behavior_forget(body: dict = Body(default={})):
        b = body if isinstance(body, dict) else {}
        if not b.get("path") or b.get("list") not in ("trusted", "strict"):
            return _fail(400, "bad_request", "Give list (trusted or strict) and path.")
        return guard(cont().forget_choice, b["list"], b["path"], b.get("sha256"))

    @r.get("/behavior/settings")
    def behavior_settings():
        return cont().settings_view()

    @r.put("/behavior/settings")
    def behavior_settings_put(body: dict = Body(...)):
        return guard(cont().update_settings, body if isinstance(body, dict) else {})

    @r.get("/behavior/profiles")
    def behavior_profiles():
        return {"items": cont().profiles.list()}

    @r.post("/behavior/profiles/{pid}/reset")
    def behavior_profile_reset(pid: str):
        i = _iid(pid)
        return _fail(404, "not_found", "Unknown profile.") if i is None else guard(cont().profiles.reset, i)

    return r
