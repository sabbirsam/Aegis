"""AI verdicts plugin: core.ai and the /api/ai/* routes."""
from __future__ import annotations

from fastapi import APIRouter, Body
from fastapi.responses import JSONResponse

from ..ai import AIError, AIService
from ..ai.dpapi import DPAPIError

NAME = "ai"


def setup(core) -> AIService:
    return AIService(core)


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": code, "code": code, "message": message, "detail": message}, status_code=status)


def _guard(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except AIError as exc:
        return _error(exc.status, exc.code, exc.message)
    except DPAPIError as exc:
        return _error(501, "dpapi_unavailable", str(exc))
    except (ValueError, TypeError) as exc:
        return _error(422, "invalid_request", str(exc))


def _id(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        raise AIError(404, "not_found", "Unknown id.")


def router(core) -> APIRouter:
    r = APIRouter(prefix="/ai")
    ai: AIService = core.ai
    fields = ("label", "model", "base_url", "priority", "enabled")

    @r.get("/keys")
    def keys():
        return {"keys": [ai.keys.view(k) for k in ai.keys.rows()], "strategy": ai.settings()["strategy"]}

    @r.post("/keys")
    def add_key(body: dict = Body(default={})):
        def run():
            out = ai.add_key(body.get("provider"), body.get("key"), **{k: body[k] for k in fields if k in body})
            core.db.log_event("info", "ai", "AI key added", {"id": out["id"], "provider": out["provider"]})
            return out
        return _guard(run)

    @r.put("/keys/{key_id}")
    def edit_key(key_id: str, body: dict = Body(default={})):
        def run():
            out = ai.keys.update(_id(key_id), body)
            return out if out else _error(404, "not_found", "Unknown key.")
        return _guard(run)

    @r.delete("/keys/{key_id}")
    def delete_key(key_id: str):
        def run():
            if not ai.keys.delete(_id(key_id)):
                return _error(404, "not_found", "Unknown key.")
            core.db.log_event("info", "ai", "AI key removed", {"id": _id(key_id)})
            return {"ok": True}
        return _guard(run)

    @r.post("/keys/{key_id}/test")
    def test_key(key_id: str):
        return _guard(lambda: ai.test_key(_id(key_id)))

    @r.post("/models")
    def models(body: dict = Body(default={})):
        def run():
            if body.get("key_id") is not None:
                return ai.list_models(key_id=_id(body["key_id"]))
            return ai.list_models(str(body.get("provider") or ""), str(body.get("key") or "").strip(),
                                  str(body.get("base_url") or ""))
        return _guard(run)

    @r.get("/models/cache")
    def models_cache():
        return ai.model_cache()

    @r.post("/test-all")
    def test_all():
        return _guard(ai.test_all)

    @r.get("/settings")
    def get_settings():
        return ai.settings()

    @r.put("/settings")
    def put_settings(body: dict = Body(default={})):
        return _guard(ai.update_settings, body)

    @r.post("/analyze")
    def analyze(body: dict = Body(default={})):
        def run():
            det_id, path = body.get("detection_id"), body.get("path")
            include = body.get("include_content", False)
            if not isinstance(include, bool):
                raise AIError(422, "invalid_request", "include_content must be true or false.")
            if det_id is not None:
                return ai.analyze(detection_id=_id(det_id), include_content=include)
            if not isinstance(path, str) or not path:
                raise AIError(422, "invalid_request", "Give detection_id or path.")
            from ..api.app import ApiError, clean_path  # same path safety rules as the rest of the API
            try:
                path = clean_path(core, path, must_exist=True)
            except ApiError as exc:
                raise AIError(exc.status, exc.code, exc.message)
            return ai.analyze(path=path, include_content=include)
        return _guard(run)

    @r.get("/results/{detection_id}")
    def result(detection_id: str):
        return _guard(lambda: {"result": ai.result_for(_id(detection_id))})

    @r.post("/explain-behavior")
    def explain(body: dict = Body(default={})):
        return ai.explain_behavior(body["evidence"] if isinstance(body.get("evidence"), dict) else body)

    @r.get("/usage")
    def usage():
        return ai.usage()

    return r
