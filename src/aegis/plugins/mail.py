"""Mail protection plugin."""
from __future__ import annotations

from fastapi import APIRouter, Body

from ..mail.scanner import MailScanner

NAME = "mail"


def setup(core) -> MailScanner:
    return MailScanner(core)


def router(core) -> APIRouter:
    from ..api.app import ApiError, clean_path
    api = APIRouter()
    svc: MailScanner = core.mail

    @api.post("/mail/scan")
    def scan(body: dict = Body(...)):
        import os
        path = clean_path(core, body.get("path"))
        if os.path.isfile(path) and not path.lower().endswith(".eml"):
            raise ApiError(422, "not_eml", "Choose a saved message (.eml) or a folder that contains some.")
        return svc.scan_path(path)

    @api.get("/mail/status")
    def status():
        return svc.status()

    return api
