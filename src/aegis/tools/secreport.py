"""Security report: what Aegis did over the last N days, from the local database only."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta


def ensure_counters(db) -> None:
    db.execute("CREATE TABLE IF NOT EXISTS tool_counters(day TEXT, name TEXT, n INTEGER DEFAULT 0, "
               "PRIMARY KEY(day, name))")


def bump(db, name: str, n: int = 1) -> None:
    db.execute("INSERT INTO tool_counters(day,name,n) VALUES(?,?,?) "
               "ON CONFLICT(day,name) DO UPDATE SET n=n+excluded.n", (date.today().isoformat(), name, n))


def build(db, days: int = 30, now: float | None = None) -> dict:
    days = max(1, min(int(days), 366))
    now = time.time() if now is None else now
    today = date.fromtimestamp(now)
    first = today - timedelta(days=days - 1)
    since = time.mktime(first.timetuple())
    by = {(first + timedelta(days=i)).isoformat(): {"threats": 0, "files_scanned": 0} for i in range(days)}

    def day(ts) -> str:
        return date.fromtimestamp(ts).isoformat()

    scans = db.query("SELECT started, files_scanned FROM scans WHERE started>=?", (since,))
    for s in scans:
        d = by.get(day(s["started"]))
        if d:
            d["files_scanned"] += s["files_scanned"] or 0
    found = blocked = 0
    for r in db.query("SELECT ts, action FROM detections WHERE ts>=? AND lower(verdict) IN "
                      "('malicious','suspicious')", (since,)):
        d = by.get(day(r["ts"]))
        if d:
            d["threats"] += 1
            found += 1
            blocked += r["action"] == "quarantined"
    ransomware = updates = 0
    for e in db.query("SELECT module, data FROM events WHERE ts>=? AND module IN ('alerts','updater')", (since,)):
        try:
            data = json.loads(e["data"] or "{}")
        except ValueError:
            continue
        if e["module"] == "alerts":
            ransomware += data.get("source") == "ransomware"
        else:
            updates += bool(data.get("ok")) and data.get("action") in ("apply", "import")
    counters = {r["name"]: r["n"] for r in db.query(
        "SELECT name, SUM(n) AS n FROM tool_counters WHERE day>=? GROUP BY name", (first.isoformat(),))}
    return {"days": days, "files_scanned": sum(s["files_scanned"] or 0 for s in scans), "threats_found": found,
            "threats_blocked": blocked, "web_checks": counters.get("web_checks", 0),
            "web_blocked": counters.get("web_blocked", 0), "ransomware_blocks": ransomware,
            "scans": len(scans), "updates": updates,
            "by_day": [{"date": k, **v} for k, v in by.items()]}
