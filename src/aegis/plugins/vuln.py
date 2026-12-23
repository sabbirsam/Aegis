"""Vulnerability check routes (report only)."""
from __future__ import annotations

from fastapi import APIRouter

from ..extras.common import ExtraRoute
from ..extras.vuln import VulnScanner

NAME = "vuln"


def setup(core):
    return VulnScanner(core.db)


def router(core) -> APIRouter:
    r = APIRouter(route_class=ExtraRoute)

    @r.get("/vuln/status")
    def status():
        return {"result": core.vuln.last}

    @r.post("/vuln/scan")
    def scan():
        return core.vuln.scan()

    return r
