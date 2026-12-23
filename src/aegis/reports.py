"""Scan and threat reports with JSON / CSV / self-contained HTML export."""
from __future__ import annotations

import csv
import html
import io
import json
import time
from collections import Counter

MIME = {"json": "application/json", "csv": "text/csv", "html": "text/html"}


def _loads(s, default):
    try:
        return json.loads(s) if s else default
    except (ValueError, TypeError):
        return default


def _detection(row: dict) -> dict:
    d = dict(row)
    d["reasons"] = _loads(d.get("reasons"), [])
    d["layers"] = _loads(d.get("layers"), {})
    return d


def _summary(dets: list[dict]) -> dict:
    return {
        "total": len(dets),
        "by_verdict": dict(Counter(d["verdict"] for d in dets)),
        "by_action": dict(Counter(d.get("action") or "none" for d in dets)),
        "by_category": dict(Counter(d.get("category") or "unknown" for d in dets)),
    }


def build_scan_report(db, scan_id: int) -> dict:
    rows = db.query("SELECT * FROM scans WHERE id=?", (scan_id,))
    if not rows:
        raise KeyError(f"unknown scan {scan_id}")
    scan = rows[0]
    scan["paths"] = _loads(scan.get("paths"), [])
    scan["duration"] = round((scan["finished"] or time.time()) - scan["started"], 2) if scan.get("started") else 0
    dets = [_detection(r) for r in db.query("SELECT * FROM detections WHERE scan_id=? ORDER BY score DESC, id", (scan_id,))]
    return {"type": "scan", "title": f"Scan #{scan_id} report", "generated": time.time(),
            "scan": scan, "summary": _summary(dets), "detections": dets}


def build_threat_report(db, since: float = 0.0) -> dict:
    dets = [_detection(r) for r in db.query("SELECT * FROM detections WHERE ts>=? ORDER BY ts DESC", (since,))]
    q = db.query("SELECT state, COUNT(*) AS n FROM quarantine GROUP BY state")
    return {"type": "threats", "title": "Threat report", "generated": time.time(), "since": since,
            "summary": {**_summary(dets), "quarantine": {r["state"]: r["n"] for r in q}},
            "detections": dets}


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, default=str)


CSV_COLS = ["scan_id", "time", "path", "sha256", "verdict", "score", "threat_name", "category", "action", "reasons"]


def to_csv(report: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLS)
    for d in report["detections"]:
        w.writerow([d.get("scan_id"), _ts(d.get("ts")), _csv_safe(d.get("path")), d.get("sha256"), d.get("verdict"),
                    d.get("score"), _csv_safe(d.get("threat_name")), d.get("category"), d.get("action"),
                    _csv_safe(" | ".join(d.get("reasons", [])))])
    return buf.getvalue()


def _csv_safe(v):
    """Neutralise spreadsheet formula injection from attacker-controlled names."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s


def _ts(t) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(t)))
    except (TypeError, ValueError, OSError):
        return ""


CSS = """
body{font:14px/1.5 Segoe UI,Arial,sans-serif;background:#f4f6f9;color:#1c2430;margin:0;padding:32px}
.wrap{max-width:1000px;margin:auto}h1{margin:0 0 4px;font-size:24px}.sub{color:#5b6677;margin-bottom:24px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:24px}
.card{background:#fff;border-radius:10px;padding:14px 18px;min-width:130px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.card b{display:block;font-size:22px}.card span{color:#5b6677;font-size:12px;text-transform:uppercase}
.det{background:#fff;border-radius:10px;padding:16px 18px;margin-bottom:12px;box-shadow:0 1px 3px rgba(0,0,0,.08);border-left:5px solid #9aa5b5}
.det.malicious{border-left-color:#d33a3a}.det.suspicious{border-left-color:#e0a21b}
.path{font-family:Consolas,monospace;word-break:break-all;font-weight:600}
.meta{color:#5b6677;font-size:12px;margin:4px 0 8px}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff;background:#9aa5b5}
.badge.malicious{background:#d33a3a}.badge.suspicious{background:#e0a21b}.badge.clean{background:#2e9e5b}
table{border-collapse:collapse;width:100%;margin-top:6px}th,td{text-align:left;padding:4px 8px;border-bottom:1px solid #e6e9ee;font-size:13px;vertical-align:top}
th{color:#5b6677;font-weight:600}ul{margin:2px 0 0 18px;padding:0}.empty{background:#fff;padding:24px;border-radius:10px;text-align:center;color:#2e9e5b}
"""


def to_html(report: dict) -> str:
    e = html.escape
    s = report["summary"]
    cards = [("Detections", s["total"])]
    scan = report.get("scan")
    if scan:
        cards = [("Files scanned", scan.get("files_scanned", 0)), ("Threats", scan.get("threats", 0)),
                 ("Duration (s)", scan.get("duration", 0)), ("Status", scan.get("status", ""))]
    for k, v in s["by_verdict"].items():
        cards.append((k, v))
    for k, v in s.get("quarantine", {}).items():
        cards.append((f"quarantine {k}", v))
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{e(report['title'])}</title>",
           f"<style>{CSS}</style></head><body><div class='wrap'>",
           f"<h1>{e(report['title'])}</h1>",
           f"<div class='sub'>Aegis Shield &middot; generated {e(_ts(report['generated']))}"]
    if scan:
        out.append(f" &middot; kind: {e(str(scan.get('kind')))} &middot; started {e(_ts(scan.get('started')))}")
    out.append("</div><div class='cards'>")
    for k, v in cards:
        out.append(f"<div class='card'><b>{e(str(v))}</b><span>{e(str(k))}</span></div>")
    out.append("</div>")
    if not report["detections"]:
        out.append("<div class='empty'>No threats found.</div>")
    for d in report["detections"]:
        v = d.get("verdict", "")
        out.append(f"<div class='det {e(v)}'><div class='path'>{e(d.get('path') or '')}</div>")
        out.append(f"<div class='meta'><span class='badge {e(v)}'>{e(v.upper())}</span> score {e(str(d.get('score')))}"
                   f" &middot; {e(d.get('threat_name') or 'unnamed')} &middot; {e(d.get('category') or '')}"
                   f" &middot; action: {e(d.get('action') or 'none')} &middot; {e(_ts(d.get('ts')))}"
                   f"<br>SHA-256 {e(d.get('sha256') or '')}</div>")
        if d.get("reasons"):
            out.append("<b>Why this was flagged</b><ul>" + "".join(f"<li>{e(str(r))}</li>" for r in d["reasons"]) + "</ul>")
        layers = d.get("layers") or {}
        if layers:
            out.append("<table><tr><th>Layer</th><th>Score</th><th>Hit</th><th>Detail / reasons</th></tr>")
            for name, L in layers.items():
                det = L.get("detail", "")
                rs = "".join(f"<li>{e(str(r))}</li>" for r in L.get("reasons", []))
                out.append(f"<tr><td>{e(name)}</td><td>{e(str(L.get('score', 0)))}</td>"
                           f"<td>{'yes' if L.get('hit') else 'no'}</td><td>{e(det)}<ul>{rs}</ul></td></tr>")
            out.append("</table>")
        out.append("</div>")
    out.append("</div></body></html>")
    return "".join(out)


def export(report: dict, fmt: str = "json") -> tuple[str, str]:
    """Return (content, mimetype) for fmt in json|csv|html."""
    fmt = fmt.lower()
    if fmt not in MIME:
        raise ValueError(f"unsupported format {fmt!r}")
    return {"json": to_json, "csv": to_csv, "html": to_html}[fmt](report), MIME[fmt]
