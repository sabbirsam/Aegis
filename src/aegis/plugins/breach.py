"""Breach alert routes."""
from __future__ import annotations

from fastapi import APIRouter, Body

from ..extras.breach import BreachChecker
from ..extras.common import ExtraRoute

NAME = "breach"


def setup(core):
    return BreachChecker(core.db, core.bus, lambda: core.vault)


def router(core) -> APIRouter:
    r = APIRouter(route_class=ExtraRoute)

    @r.get("/breach/status")
    def status():
        return core.breach.status()

    @r.put("/breach/settings")
    def settings(body: dict = Body(default={})):
        return core.breach.set_api_key(body.get("hibp_api_key"))

    @r.post("/breach/password")
    def password(body: dict = Body(default={})):
        return core.breach.check_password(body.get("password"))

    @r.post("/breach/vault")
    def vault():
        return core.breach.check_vault()

    @r.post("/breach/email")
    def email(body: dict = Body(default={})):
        return core.breach.check_email(body.get("email"))

    return r
