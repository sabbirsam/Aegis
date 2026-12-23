"""Privacy connection plugin (Tor, system proxy, VPN detection)."""
from __future__ import annotations

from fastapi import APIRouter, Body

from ..privacy import PrivacyError
from ..privacy.countries import COUNTRIES
from ..privacy.manager import PrivacyManager

NAME = "privacy"


def setup(core) -> PrivacyManager:
    import atexit
    mgr = PrivacyManager(core)
    # Belt and braces: restore the proxy even if the app exits without core.stop().
    atexit.register(lambda: mgr._proc is not None and mgr.proxy.restore())
    return mgr


def router(core) -> APIRouter:
    from ..api.app import ApiError
    api = APIRouter()
    mgr: PrivacyManager = core.privacy

    def call(fn, *a):
        try:
            return fn(*a)
        except PrivacyError as e:
            raise ApiError(e.status, e.code, e.message)

    @api.get("/privacy/status")
    def status():
        return mgr.status()

    @api.get("/privacy/countries")
    def countries():
        items = [{"code": "", "name": "Automatic (fastest)"}]
        items += [{"code": c, "name": n} for c, n in sorted(COUNTRIES.items(), key=lambda kv: kv[1])]
        return {"items": items}

    @api.post("/privacy/install")
    def install():
        return call(mgr.install)

    @api.post("/privacy/connect")
    def connect(body: dict = Body(default={})):
        return call(mgr.connect, body.get("country") or "", body.get("system_proxy", False))

    @api.post("/privacy/disconnect")
    def disconnect():
        return mgr.disconnect()

    @api.post("/privacy/vpn/open")
    def vpn_open(body: dict = Body(...)):
        return call(mgr.open_vpn, str(body.get("id") or ""))

    return api
