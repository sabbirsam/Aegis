"""Log files: the ``events`` audit table as a filterable, exportable list."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime

TYPES = ("detection", "scan", "update", "protection", "quarantine", "system")
_MODULE_TYPE = {"alerts": "detection", "detections": "detection", "mail": "detection", "scanner": "scan",
                "updater": "update", "update": "update", "quarantine": "quarantine", "protection": "protection",
                "realtime": "protection", "ransomware": "protection", "behavior": "protection",
                "firewall": "protection", "network": "protection", "web": "protection",
                "appcontrol": "protection"}
MAX_ROWS = 50000


def _type_of(module: str, message: str) -> str:
    if module == "alerts" and "quarantin" in message.lower():
        return "quarantine"
    return _MODULE_TYPE.get(module, "system")


def parse_since(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00")).timestamp()
    except (ValueError, OverflowError, OSError):
        try:
            return float(value)
        except ValueError:
            return None


def query(db, *, type: str | None = None, level: str | None = None, since: str | None = None,
          q: str | None = None, limit: int = 50, offset: int = 0) -> dict:
    sql, par = "SELECT * FROM events WHERE 1=1", []
    ts = parse_since(since)
    if ts is not None:
        sql += " AND ts>=?"
        par.append(ts)
    if level:
        names = {"warn": ("warn", "warning"), "warning": ("warn", "warning"),
                 "error": ("error", "critical")}.get(level.lower(), (level.lower(),))
        sql += f" AND lower(level) IN ({','.join('?' * len(names))})"
        par += names
    if q:
        sql += " AND instr(lower(message), lower(?))>0"
        par.append(q)
    sql += " ORDER BY ts DESC, id DESC LIMIT ?"
    par.append(MAX_ROWS)
    rows = []
    for r in db.query(sql, tuple(par)):
        kind = _type_of(r["module"] or "", r["message"] or "")
        if type and kind != type:
            continue
        rows.append((r, kind))
    offset, limit = max(0, offset), max(1, limit)
    return {"items": [_view(r, k) for r, k in rows[offset:offset + limit]], "total": len(rows)}


def _view(r: dict, kind: str) -> dict:
    lvl = str(r["level"] or "info").lower()
    lvl = {"warning": "warn", "critical": "error"}.get(lvl, lvl)
    try:
        when = datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%dT%H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        when = None
    return {"id": r["id"], "timestamp": when, "type": kind, "level": lvl, "module": r["module"],
            "message": r["message"]}


def _csv_safe(v) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def export(db, fmt: str, **filters) -> tuple[str, str]:
    items = query(db, limit=MAX_ROWS, offset=0, **filters)["items"]
    if fmt == "json":
        return json.dumps(items, indent=2), "application/json"
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["timestamp", "type", "level", "message"])
    for r in items:
        w.writerow([r["timestamp"], r["type"], r["level"], _csv_safe(r["message"])])
    return buf.getvalue(), "text/csv"
