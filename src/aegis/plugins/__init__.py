"""Feature plugins.

Each module in this package is one feature area (AI verdicts, app control, privacy, tools...).
A plugin module may define:

    NAME = "ai"                      # attribute name on the core (core.ai)
    def setup(core) -> object | None   # build the feature object; it may have start()/stop()/status()
    def router(core) -> APIRouter      # FastAPI routes, mounted under /api (no prefix of its own)

Plugins are discovered automatically (sorted by module name), so adding a feature never requires
editing service.py or api/app.py. A failing plugin is logged in core.errors and skipped; it never
takes the app down.
"""
from __future__ import annotations

import importlib
import logging
import pkgutil
from typing import Any

log = logging.getLogger(__name__)

# PyInstaller cannot see dynamic imports, so the build spec also lists these modules
# (build/aegis.spec collects every aegis submodule).


def discover() -> list[str]:
    names = []
    for mod in pkgutil.iter_modules(__path__):
        if not mod.name.startswith("_"):
            names.append(mod.name)
    return sorted(names)


def load(core: Any) -> dict[str, dict]:
    """Import every plugin, call setup(core) and remember router factories. Returns {name: info}."""
    loaded: dict[str, dict] = {}
    for modname in discover():
        try:
            mod = importlib.import_module(f"{__name__}.{modname}")
            name = getattr(mod, "NAME", modname)
            obj = mod.setup(core) if hasattr(mod, "setup") else None
            if obj is not None and not hasattr(core, name):
                setattr(core, name, obj)
            loaded[name] = {"module": mod, "obj": obj, "router": getattr(mod, "router", None)}
        except Exception as exc:  # never let one feature break the app
            log.exception("plugin %s failed to load", modname)
            core.errors[f"plugin:{modname}"] = repr(exc)
    return loaded


def call_all(core: Any, plugins: dict[str, dict], method: str) -> None:
    for name, info in plugins.items():
        fn = getattr(info.get("obj"), method, None)
        if callable(fn):
            try:
                fn()
            except Exception as exc:
                log.exception("plugin %s.%s failed", name, method)
                core.errors[f"plugin:{name}:{method}"] = repr(exc)


def routers(core: Any, plugins: dict[str, dict]) -> list:
    out = []
    for name, info in plugins.items():
        factory = info.get("router")
        if callable(factory):
            try:
                out.append(factory(core))
            except Exception as exc:
                log.exception("plugin %s router failed", name)
                core.errors[f"plugin:{name}:router"] = repr(exc)
    return out
