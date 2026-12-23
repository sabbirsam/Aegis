"""Technical support: a diagnostics zip with settings and logs, never file contents, secrets scrubbed."""
from __future__ import annotations

import json
import os
import platform
import time
import zipfile
from pathlib import Path

from .. import __version__
from .logs import query as query_logs
from .scrub import scrub, scrub_text

LOG_TAIL = 256 * 1024


def default_out_dir(data_dir: Path) -> Path:
    if os.environ.get("AEGIS_DATA_DIR"):
        return data_dir / "diagnostics"
    return Path.home() / "Documents" / "Aegis"


def create(core, out_dir: Path | None = None) -> dict:
    data_dir = Path(core.data_dir)
    out_dir = Path(out_dir) if out_dir else default_out_dir(data_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"diagnostics-{time.strftime('%Y%m%d-%H%M%S')}.zip"

    def dump(obj) -> str:
        return json.dumps(scrub(obj, home=True), indent=2, default=str)

    info = {"app_version": __version__, "os": platform.platform(), "python": platform.python_version(),
            "created": time.strftime("%Y-%m-%dT%H:%M:%S"), "module_errors": dict(core.errors)}
    try:
        status = core.status()
        status = {k: status.get(k) for k in ("state", "causes", "modules", "is_admin", "version")}
    except Exception as exc:  # diagnostics must still be produced when something is broken
        status = {"error": repr(exc)}
    settings = {k: v for k, v in core.settings.data.items() if k not in ("vault",)}
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("system.json", dump(info))
        z.writestr("status.json", dump(status))
        z.writestr("settings.json", dump(settings))
        z.writestr("events.json", dump(query_logs(core.db, limit=2000)["items"]))
        z.writestr("scans.json", dump(core.db.query(
            "SELECT id,kind,started,finished,status,files_scanned,threats FROM scans ORDER BY id DESC LIMIT 100")))
        for log_file in sorted(data_dir.glob("*.log"))[:10]:  # our own logs only
            try:
                with open(log_file, "rb") as fh:
                    fh.seek(max(0, log_file.stat().st_size - LOG_TAIL))
                    text = fh.read(LOG_TAIL).decode("utf-8", "replace")
            except OSError:
                continue
            z.writestr(f"logs/{log_file.name}", scrub_text(text, home=True))
    core.db.log_event("info", "support", "Diagnostics file created", {"path": str(path)})
    return {"path": str(path), "size": path.stat().st_size}
