"""Backup routes."""
from __future__ import annotations

from fastapi import APIRouter, Body

from ..extras.backup import BackupManager
from ..extras.common import ExtraRoute

NAME = "backup"


def setup(core):
    return BackupManager(core.db, core.settings, protected=[core.data_dir])


def router(core) -> APIRouter:
    r = APIRouter(route_class=ExtraRoute)

    @r.get("/backup/status")
    def status():
        return core.backup.status()

    @r.put("/backup/settings")
    def settings(body: dict = Body(default={})):
        core.backup.set_config(body)
        return core.backup.status()

    @r.post("/backup/run")
    def run():
        return core.backup.start_run()

    @r.post("/backup/cancel")
    def cancel():
        core.backup.stop()
        return {"ok": True}

    @r.get("/backup/files")
    def files(q: str = "", limit: int = 200, offset: int = 0):
        return core.backup.files(q, limit, offset)

    @r.get("/backup/files/{file_id}")
    def versions(file_id: str):
        return core.backup.versions(file_id)

    @r.post("/backup/restore")
    def restore(body: dict = Body(default={})):
        return core.backup.restore(str(body.get("id", "")), str(body.get("version", "")),
                                   target_dir=body.get("target_dir"), overwrite=body.get("overwrite") is True,
                                   confirm=body.get("confirm") is True)

    return r
