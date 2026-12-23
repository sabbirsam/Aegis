"""Settings export / import with key and type validation."""
from __future__ import annotations

import json
import re
from typing import Any

from ..config import DEFAULTS
from .common import ToolError
from .scrub import scrub

# Top-level namespaces a settings file may carry, in addition to the defaults and what is already stored.
NAMESPACES = {"ransomware", "web", "realtime", "network", "engine", "response", "ai", "privacy", "mail", "browser",
              "appcontrol", "vault", "breach", "cleanup", "drivehealth", "vuln", "performance", "backup", "tools"}
IGNORED = {"meta"}
_NEVER_IMPORT = {"send_content_allowed"}  # sending file content stays a per-file click
MAX_BYTES = 256 * 1024


def export(settings) -> dict:
    data = json.loads(json.dumps(settings.data))
    data.pop("meta", None)
    return scrub(data, drop=True, text=False)


def _bad(msg: str) -> ToolError:
    return ToolError(422, "invalid_settings", msg)


def _check(value: Any, ref: Any, where: str) -> None:
    if isinstance(ref, dict):
        if not isinstance(value, dict):
            raise _bad(f"{where} must be an object.")
        for k, v in value.items():
            if not isinstance(k, str) or len(k) > 64:
                raise _bad(f"Invalid key under {where}.")
            if k in ref:
                _check(v, ref[k], f"{where}.{k}")
    elif isinstance(ref, bool):
        if not isinstance(value, bool):
            raise _bad(f"{where} must be true or false.")
    elif isinstance(ref, (int, float)):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            raise _bad(f"{where} must be a non-negative number.")
    elif isinstance(ref, str):
        if not isinstance(value, str) or len(value) > 2048:
            raise _bad(f"{where} must be text.")
    elif isinstance(ref, list):
        if not isinstance(value, list) or len(value) > 5000:
            raise _bad(f"{where} must be a list.")


def _str_list(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or len(value) > 5000 or not all(isinstance(x, str) and len(x) <= 1024
                                                                   for x in value):
        raise _bad(f"{where} must be a list of text values.")
    return value


def validate(body: Any, current: dict) -> dict:
    """Return the patch to apply, or raise ToolError(422)."""
    if not isinstance(body, dict) or not body:
        raise _bad("That is not a settings file.")
    if len(json.dumps(body)) > MAX_BYTES:
        raise ToolError(413, "too_large", "The settings file is too large.")
    unknown = sorted(str(k) for k in body if k not in DEFAULTS and k not in current
                     and k not in NAMESPACES and k not in IGNORED)
    if unknown:
        raise _bad("Unknown setting(s): " + ", ".join(unknown[:8]))
    patch = scrub({k: v for k, v in body.items() if k not in IGNORED}, drop=True, text=False)
    for k, v in patch.items():
        ref = DEFAULTS.get(k, current.get(k))
        if ref is None and k in NAMESPACES:
            ref = {}
        if ref is not None:
            _check(v, ref, k)
        if isinstance(ref, dict) and isinstance(current.get(k), dict):
            _check(v, current[k], k)
        if isinstance(v, dict):
            for bad in _NEVER_IMPORT:
                v.pop(bad, None)
    ex = patch.get("exclusions")
    if ex is not None:
        for key in ("paths", "extensions", "hashes"):
            if key in ex:
                _str_list(ex[key], f"exclusions.{key}")
        if any(re.fullmatch(r"\s*([A-Za-z]:)?[\\/*]*\s*", p) for p in ex.get("paths", [])):
            raise _bad("A settings file may not exclude a whole drive from scanning.")
        if any(not re.fullmatch(r"[0-9a-fA-F]{64}", h) for h in ex.get("hashes", [])):
            raise _bad("Hash exclusions must be SHA-256 values.")
    rw = patch.get("ransomware")
    if isinstance(rw, dict) and "protected_folders" in rw and "protected_folders" not in patch:
        patch["protected_folders"] = rw["protected_folders"]
    if "protected_folders" in patch:
        _str_list(patch["protected_folders"], "protected_folders")
    if "schedules" in patch and not (isinstance(patch["schedules"], list) and len(patch["schedules"]) <= 50
                                     and all(isinstance(s, dict) for s in patch["schedules"])):
        raise _bad("schedules must be a list of up to 50 entries.")
    url = patch.get("update", {}).get("manifest_url")
    if url and not str(url).lower().startswith("https://"):
        raise _bad("The update server address must start with https://")
    mode = patch.get("response", {}).get("auto_quarantine")
    if mode is not None and mode not in ("signature", "never"):
        raise _bad("response.auto_quarantine must be 'signature' or 'never'.")
    return patch
