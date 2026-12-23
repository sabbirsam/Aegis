"""Device guard routes: USB sticks and external drives (scan on connect, hold their programs until scanned)."""
from __future__ import annotations

from fastapi import APIRouter, Body

from ..protection.devices import DeviceGuard

NAME = "devices"


def setup(core):
    return DeviceGuard(core)


def router(core) -> APIRouter:
    from ..api.app import ApiError
    r = APIRouter()

    def g() -> DeviceGuard:
        return core.devices

    def call(fn, *a):
        try:
            return fn(*a)
        except KeyError:
            raise ApiError(404, "not_found", "That drive is not connected.")
        except ValueError as e:
            raise ApiError(422, "invalid", str(e))

    @r.get("/devices")
    def devices():
        return g().view()

    @r.put("/devices/settings")
    def settings(body: dict = Body(default={})):
        return g().update_settings(body if isinstance(body, dict) else {})

    @r.post("/devices/refresh")
    def refresh():
        g().tick()
        return g().view()

    @r.post("/devices/{drive}/{action}")
    def act(drive: str, action: str):
        fn = {"scan": lambda d: g().scan(d), "release": g().release, "stop-programs": g().stop_programs,
              "eject": g().eject, "cancel-scan": g().cancel_scan, "trust": lambda d: g().trust(d, True), "untrust": lambda d: g().trust(d, False)}.get(action)
        if fn is None:
            raise ApiError(404, "not_found", "Unknown action.")
        res = call(fn, drive)
        if isinstance(res, dict) and res.get("ok") is False:
            raise ApiError(409, "eject_failed", res.get("message") or "Could not eject the drive.")
        return res

    return r
