"""Junk cleanup routes."""
from __future__ import annotations

from fastapi import APIRouter, Body

from ..extras.cleanup import Cleaner
from ..extras.common import ExtraRoute

NAME = "cleanup"


def setup(core):
    return Cleaner(core.db, protected=[core.data_dir])


def router(core) -> APIRouter:
    r = APIRouter(route_class=ExtraRoute)

    @r.get("/cleanup/preview")
    def preview():
        return core.cleanup.preview()

    @r.post("/cleanup/run")
    def run(body: dict = Body(default={})):
        return core.cleanup.run(body.get("preview_id"), body.get("categories"), body.get("confirm"))

    return r
