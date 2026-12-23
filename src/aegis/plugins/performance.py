"""Low system impact mode routes."""
from __future__ import annotations

from fastapi import APIRouter, Body

from ..extras.common import ExtraRoute
from ..extras.performance import PerformanceMode

NAME = "performance"


def setup(core):
    return PerformanceMode(core.settings, core.bus)


def router(core) -> APIRouter:
    r = APIRouter(route_class=ExtraRoute)

    @r.get("/performance/status")
    def status():
        return core.performance.status()

    @r.put("/performance/settings")
    def settings(body: dict = Body(default={})):
        core.performance.set_config(body)
        return core.performance.status()

    @r.post("/performance/quiet")
    def quiet(body: dict = Body(default={})):
        return core.performance.set_manual(body.get("enabled"), body.get("minutes"))

    return r
