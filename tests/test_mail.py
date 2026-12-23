"""Mail: .eml parsing, attachment scanning, URL extraction, routes."""
from email.message import EmailMessage

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app
from aegis.mail import parser
from aegis.service import AegisCore, selftest_payloads


@pytest.fixture
def core(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    c = AegisCore()
    yield c
    c.close()


def message(text="Hello", html=None, attachments=()) -> bytes:
    m = EmailMessage()
    m["From"], m["Subject"] = "a@example.com", "Invoice"
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data in attachments:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return m.as_bytes()


def test_url_extraction():
    assert parser.extract_urls("see (http://a.test/x_(1)), https://b.test/?q=1. and <ftp://c.test/f>") == [
        "http://a.test/x_(1)", "https://b.test/?q=1", "ftp://c.test/f"]
    links = parser.extract_links('<a href="http://evil.test/l">www.paypal.com</a> <a href="mailto:x@y.z">m</a> '
                                 'plain https://p.test/ <form action="http://f.test/post"></form>', True)
    assert [x.url for x in links] == ["http://evil.test/l", "http://f.test/post", "https://p.test/"]
    assert "paypal.com" in parser.mismatch(links[0])
    assert not parser.mismatch(parser.Link("https://www.paypal.com/x", "paypal.com"))


def test_parse_attachments_including_nested_message():
    inner = EmailMessage()
    inner.set_content("see http://inner.test/a")
    inner.add_attachment(b"abc", maintype="application", subtype="octet-stream", filename="in.bin")
    outer = EmailMessage()
    outer.set_content("outer")
    outer.add_attachment(inner)
    mail = parser.parse(outer.as_bytes())
    assert [n for n, _ in mail.attachments] == ["in.bin"]
    assert [x.url for x in mail.links] == ["http://inner.test/a"]


def test_scan_attachments_and_links(core):
    data = message("Pay at http://malware-test.invalid/pay",
                   attachments=[("..\\..\\evil.bin", selftest_payloads()["hash"]), ("photo.jpg.exe", b"MZ"),
                                ("note.txt", b"hello there")])
    r = core.mail.scan_bytes(data)
    by_name = {a["name"]: a for a in r["attachments"]}
    assert r["verdict"] == "malicious" and by_name["evil.bin"]["verdict"] == "malicious"
    assert by_name["photo.jpg.exe"]["verdict"] in ("suspicious", "malicious")
    assert by_name["note.txt"]["verdict"] == "clean"
    assert r["links"][0]["verdict"] == "malicious" and r["subject"] == "Invoice"


def test_clean_mail_and_events(core, tmp_path):
    ok = tmp_path / "ok.eml"
    ok.write_bytes(message("See https://docs.python.org/3/"))
    assert core.mail.scan_path(str(ok))["verdict"] == "clean"
    assert not core.bus.history(type_="mail.threat")
    (tmp_path / "bad.eml").write_bytes(message("http://malware-test.invalid/x"))
    r = core.mail.scan_path(str(tmp_path))
    assert r["scanned"] == 2 and r["verdict"] == "malicious" and core.bus.history(type_="mail.threat")
    assert core.mail.status()["threats"] == 1


def test_realtime_queue_respects_setting(core, tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr("threading.Timer.start", lambda self: started.append(self.args))
    core.mail._queue(str(tmp_path / "a.txt"))
    core.mail._queue(str(tmp_path / "a.eml"))
    core.mail._queue(str(tmp_path / "a.eml"))
    core.settings.update({"mail": {"realtime": False}})
    core.mail._queue(str(tmp_path / "b.eml"))
    assert started == [(str(tmp_path / "a.eml"),)]


def test_routes(core, tmp_path):
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<html></html>")
    f = tmp_path / "m.eml"
    f.write_bytes(message())
    token = "t" * 43
    with TestClient(create_app(core, token, ui), base_url="http://127.0.0.1",
                    headers={"Authorization": f"Bearer {token}"}) as c:
        assert c.post("/api/mail/scan", json={"path": str(f)}).json()["verdict"] == "clean"
        assert c.post("/api/mail/scan", json={"path": str(tmp_path / "data")}).status_code == 200
        assert c.post("/api/mail/scan", json={"path": "x.eml"}).status_code == 400
        assert c.post("/api/mail/scan", json={"path": str(ui / "index.html")}).status_code == 422
        assert c.get("/api/mail/status").json()["scanned"] == 1
