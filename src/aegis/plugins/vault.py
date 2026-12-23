"""Password vault routes."""
from __future__ import annotations

from fastapi import APIRouter, Body

from ..extras.common import ExtraError, ExtraRoute, int_setting
from ..extras.vault import Vault, generate_password

NAME = "vault"


def setup(core):
    return Vault(core.db, core.settings)


def router(core) -> APIRouter:
    r = APIRouter(route_class=ExtraRoute)
    v = lambda: core.vault

    @r.get("/vault/status")
    def status():
        return v().status()

    @r.post("/vault/create")
    def create(body: dict = Body(default={})):
        return v().create(body.get("password"))

    @r.post("/vault/unlock")
    def unlock(body: dict = Body(default={})):
        return v().unlock(body.get("password"))

    @r.post("/vault/lock")
    def lock():
        return v().lock()

    @r.post("/vault/change-password")
    def change(body: dict = Body(default={})):
        return v().change_password(body.get("old_password"), body.get("new_password"))

    @r.put("/vault/settings")
    def put_settings(body: dict = Body(default={})):
        patch = {}
        if "auto_lock_minutes" in body:
            patch["auto_lock_minutes"] = int_setting(body["auto_lock_minutes"], 1, 120, "auto_lock_minutes")
        if "clipboard_clear_s" in body:
            patch["clipboard_clear_s"] = int_setting(body["clipboard_clear_s"], 5, 300, "clipboard_clear_s")
        if patch:
            v()._require_key()  # a locked vault's timeouts cannot be loosened
            core.settings.update({"vault": patch})
        return v().status()

    @r.post("/vault/generate")
    def generate(body: dict = Body(default={})):
        opts = {k: body[k] for k in ("length", "upper", "lower", "digits", "symbols", "avoid_ambiguous") if k in body}
        return {"password": generate_password(**opts)}

    @r.get("/vault/entries")
    def entries(q: str = ""):
        return {"items": v().list_entries(q)}

    @r.post("/vault/entries")
    def add(body: dict = Body(default={})):
        return v().add(body)

    @r.get("/vault/entries/{entry_id}")
    def get(entry_id: str):
        return v().get_entry(entry_id)

    @r.put("/vault/entries/{entry_id}")
    def update(entry_id: str, body: dict = Body(default={})):
        return v().update(entry_id, body)

    @r.delete("/vault/entries/{entry_id}")
    def delete(entry_id: str, confirm: bool = False):
        if not confirm:
            raise ExtraError(422, "confirm_required", "Confirm the deletion first.")
        return v().delete(entry_id)

    @r.post("/vault/entries/{entry_id}/copy")
    def copy(entry_id: str, body: dict = Body(default={})):
        return v().copy(entry_id, body.get("field", "password"))

    return r
