"""Detect VPN clients the user already has ("bring your own VPN"). Nothing is configured or changed."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from . import PrivacyError

CLIENTS = (
    ("wireguard", "WireGuard", r"WireGuard\wireguard.exe"),
    ("openvpn-gui", "OpenVPN GUI", r"OpenVPN\bin\openvpn-gui.exe"),
    ("openvpn-connect", "OpenVPN Connect", r"OpenVPN Connect\OpenVPNConnect.exe"),
)


def detect(env=None, exists=os.path.isfile) -> list[dict]:
    env = os.environ if env is None else env
    roots = [env[k] for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432") if env.get(k)]
    out = []
    for cid, name, rel in CLIENTS:
        for root in roots:
            path = str(Path(root) / Path(rel.replace("\\", "/")))
            if exists(path):
                out.append({"id": cid, "name": name, "path": path})
                break
    return out


def open_client(client_id: str, found: list[dict], popen=subprocess.Popen) -> dict:
    for c in found:
        if c["id"] == client_id:
            try:
                popen([c["path"]], close_fds=True)
            except OSError:
                raise PrivacyError(500, "open_failed", f"Windows could not open {c['name']}.")
            return {"ok": True, "name": c["name"]}
    raise PrivacyError(404, "not_found", "That VPN program is not installed.")
