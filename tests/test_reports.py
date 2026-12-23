import csv
import io
import json
import time

import pytest

from aegis import reports
from aegis.db import DB


@pytest.fixture
def db(tmp_path):
    d = DB(tmp_path / "r.db")
    d.execute("INSERT INTO scans(kind,started,finished,status,files_scanned,threats,paths) VALUES('custom',?,?,?,?,?,?)",
              (time.time() - 10, time.time(), "completed", 50, 2, json.dumps(["C:/x"])))
    layers = {"signature": {"name": "signature", "score": 100, "hit": True, "detail": "hash <b>", "reasons": ["hash match"]},
              "heuristic": {"name": "heuristic", "score": 20, "hit": False, "detail": "", "reasons": []}}
    for p, v, n in [("C:/x/a.exe", "malicious", "=cmd|calc"), ("C:/x/<script>.js", "suspicious", "Gen.Script")]:
        d.execute("INSERT INTO detections(scan_id,path,sha256,verdict,score,threat_name,category,reasons,layers,action,ts,source)"
                  " VALUES(1,?,?,?,?,?,?,?,?,?,?,?)",
                  (p, "ab" * 32, v, 90, n, "trojan", json.dumps(["why one", "why two"]), json.dumps(layers),
                   "quarantined", time.time(), "scan"))
    return d


def test_scan_report(db):
    r = reports.build_scan_report(db, 1)
    assert r["scan"]["paths"] == ["C:/x"] and r["summary"]["total"] == 2
    assert r["summary"]["by_verdict"] == {"malicious": 1, "suspicious": 1}
    assert r["detections"][0]["layers"]["signature"]["hit"] is True
    with pytest.raises(KeyError):
        reports.build_scan_report(db, 99)


def test_threat_report_since(db):
    assert reports.build_threat_report(db, 0)["summary"]["total"] == 2
    assert reports.build_threat_report(db, time.time() + 100)["summary"]["total"] == 0


def test_exports(db):
    r = reports.build_scan_report(db, 1)
    assert json.loads(reports.to_json(r))["summary"]["total"] == 2
    rows = list(csv.reader(io.StringIO(reports.to_csv(r))))
    assert rows[0][0] == "scan_id" and len(rows) == 3
    assert all(not c.startswith("=") for row in rows for c in row)  # formula injection neutralised
    h = reports.to_html(r)
    assert "<script>" not in h and "&lt;script&gt;" in h
    assert "Why this was flagged" in h and "hash match" in h and "src=" not in h and "href=" not in h
    body, mime = reports.export(r, "html")
    assert mime == "text/html" and body == h
    with pytest.raises(ValueError):
        reports.export(r, "pdf")


def test_empty_html(db):
    h = reports.to_html(reports.build_threat_report(db, time.time() + 100))
    assert "No threats found" in h
