import os
import sys

import pytest

from aegis.protection import web
from aegis.protection.web import WebProtection, parse_zone_identifier


@pytest.fixture()
def wp(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    return WebProtection(None)


@pytest.mark.parametrize("url", [
    "https://www.google.com/search?q=cats", "https://github.com/user/repo", "https://docs.python.org/3/",
    "https://en.wikipedia.org/wiki/Antivirus_software", "https://www.microsoft.com/en-us/download/x.exe",
])
def test_benign(wp, url):
    assert wp.check_url(url)["verdict"] == "clean"


@pytest.mark.parametrize("url", [
    "http://192.168.4.4/login/verify-account",
    "http://paypa1.com/signin",
    "https://secure-login.paypal.com.account-verify.xyz/update/password",
    "http://xn--pple-43d.com/id",
    "http://www.google.com@evil-host.example.top/login",
    "javascript:alert(1)",
])
def test_phishy(wp, url):
    r = wp.check_url(url)
    assert r["verdict"] in ("suspicious", "malicious"), r
    assert r["reasons"]


def test_exe_from_ip_is_flagged(wp):
    assert wp.check_url("http://10.1.2.3/setup.exe")["verdict"] != "clean"


def test_blocklist_domain_suffix_and_url(wp):
    assert wp.check_url("http://malware-test.invalid/x")["verdict"] == "malicious"
    assert wp.check_url("http://a.b.malware-test.invalid/")["verdict"] == "malicious"
    assert wp.check_url("http://bad-host.test/payload/stage2")["verdict"] == "malicious"
    assert wp.check_url("http://bad-host.test/other")["verdict"] != "malicious"


def test_allowlist(wp):
    assert wp.check_url("http://malware-test.invalid/")["verdict"] == "malicious"
    wp.allow("malware-test.invalid")
    assert wp.check_url("http://malware-test.invalid/")["verdict"] == "clean"


def test_zone_identifier_parse():
    z = parse_zone_identifier("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=http://10.0.0.5/a.exe\r\nReferrerUrl=http://x.test/\r\n")
    assert z["zone_id"] == 3 and z["host_url"].endswith("a.exe")


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS ADS")
def test_check_download_reads_ads(wp, tmp_path):
    f = tmp_path / "setup.bin"
    f.write_bytes(b"hello")
    try:
        with open(str(f) + ":Zone.Identifier", "w") as s:
            s.write("[ZoneTransfer]\nZoneId=3\nHostUrl=http://10.9.8.7/setup.exe\n")
    except OSError:
        pytest.skip("filesystem has no ADS support")
    r = wp.check_download(str(f))
    assert r["zone"]["zone_id"] == 3
    assert r["origin"] == "http://10.9.8.7/setup.exe"
    assert r["verdict"] != "clean"


def test_history_scan_disabled_by_default(wp):
    assert wp.browser_history_scan()["enabled"] is False
