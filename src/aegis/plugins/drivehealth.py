"""Drive health route."""
from __future__ import annotations

from fastapi import APIRouter

from ..extras.common import ExtraRoute
from ..extras.drivehealth import DriveHealth

NAME = "drivehealth"


def setup(core):
    return DriveHealth()


def router(core) -> APIRouter:
    r = APIRouter(route_class=ExtraRoute)

    @r.get("/health/drives")
    def drives():
        return core.drivehealth.report()

    return r
