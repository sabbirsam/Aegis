"""Official Tor Expert Bundle: find, download, verify, extract; torrc and GeoIP helpers.

Integrity: the archive's SHA-256 is compared with torproject.org's own sha256sums file, both fetched
over HTTPS from torproject.org. The OpenPGP signature is NOT checked (no GnuPG on a stock PC).
"""
from __future__ import annotations

import bisect
import hashlib
import io
import ipaddress
import os
import re
import shutil
import tarfile
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlsplit

from . import PrivacyError

DOWNLOAD_PAGE = "https://www.torproject.org/download/tor/"
SUMS_NAME = "sha256sums-signed-build.txt"
MAX_DOWNLOAD = 150 * 1024 * 1024
_BUNDLE = re.compile(r"tor-expert-bundle-windows-x86_64-(\d+(?:\.\d+)+)\.tar\.gz$")

Fetch = Callable[[str], bytes]


def check_url(url: str) -> str:
    sp = urlsplit(url)
    host = (sp.hostname or "").lower()
    if sp.scheme != "https" or not (host == "torproject.org" or host.endswith(".torproject.org")) or "@" in sp.netloc:
        raise PrivacyError(400, "untrusted_url", "Tor is only downloaded over HTTPS from torproject.org.")
    return url


def http_fetch(url: str) -> bytes:
    """HTTPS GET restricted to torproject.org, including every redirect hop."""
    import httpx
    with httpx.Client(timeout=60.0, follow_redirects=False) as client:
        for _ in range(5):
            check_url(url)
            with client.stream("GET", url) as r:
                if r.is_redirect:
                    url = urljoin(url, r.headers["location"])
                    continue
                r.raise_for_status()
                buf = bytearray()
                for chunk in r.iter_bytes():
                    buf += chunk
                    if len(buf) > MAX_DOWNLOAD:
                        raise PrivacyError(502, "too_large", "The download was unexpectedly large.")
                return bytes(buf)
    raise PrivacyError(502, "redirects", "Too many redirects.")


def find_bundle_url(page_html: str, base: str = DOWNLOAD_PAGE) -> str:
    """Newest stable Windows x86_64 expert bundle linked on the download page."""
    found = []
    for href in re.findall(r'href\s*=\s*["\']([^"\']+)["\']', page_html):
        url = urljoin(base, href)
        m = _BUNDLE.search(url)
        if m:
            found.append((tuple(int(x) for x in m.group(1).split(".")), url))
    if not found:
        raise PrivacyError(502, "no_bundle", "Could not find the Tor download on torproject.org.")
    return check_url(max(found)[1])


def expected_sha256(sums_text: str, filename: str) -> str:
    for line in sums_text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == filename and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            return parts[0].lower()
    raise PrivacyError(502, "no_checksum", "The published checksum list does not include this file.")


def verify(data: bytes, sums_text: str, filename: str) -> str:
    want = expected_sha256(sums_text, filename)
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise PrivacyError(502, "checksum_mismatch",
                           "The download does not match the published SHA-256 and was thrown away.")
    return got


def safe_extract(data: bytes, dest: Path) -> None:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        members = tf.getmembers()
        for m in members:
            parts = m.name.replace("\\", "/").split("/")
            if m.name.startswith(("/", "\\")) or ".." in parts or ":" in m.name or not (m.isfile() or m.isdir()):
                raise PrivacyError(502, "bad_archive", "The archive contains unexpected entries.")
        tf.extractall(dest, members=members, filter="data")


def tor_exe(root: Path) -> Path:
    return Path(root) / "tor" / "tor.exe"


def install(root: Path, fetch: Fetch = http_fetch, bundle_url: str = "") -> str:
    """Download, verify and unpack into ``root``. Returns the bundle version. ``root`` is only replaced
    after everything checked out."""
    url = check_url(bundle_url) if bundle_url else find_bundle_url(fetch(DOWNLOAD_PAGE).decode("utf-8", "replace"))
    filename = urlsplit(url).path.rsplit("/", 1)[-1]
    m = _BUNDLE.search(filename)
    if not m:
        raise PrivacyError(400, "bad_bundle_url", "That is not a Windows Tor Expert Bundle address.")
    sums = fetch(urljoin(url, SUMS_NAME)).decode("utf-8", "replace")
    data = fetch(url)
    verify(data, sums, filename)
    root = Path(root)
    tmp = root.with_name(root.name + ".new")
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        safe_extract(data, tmp)
        if not tor_exe(tmp).is_file():
            raise PrivacyError(502, "bad_archive", "tor.exe is missing from the archive.")
        (tmp / "VERSION").write_text(m.group(1), "utf-8")
        shutil.rmtree(root, ignore_errors=True)
        os.replace(tmp, root)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return m.group(1)


def _q(p: Path) -> str:
    return '"' + str(p).replace("\\", "/").replace('"', '\\"') + '"'


def build_torrc(root: Path, state_dir: Path, *, country: str = "", socks_port: int = 9150,
                http_port: int = 9151, owner_pid: int | None = None) -> str:
    if country and not re.fullmatch(r"[a-z]{2}", country):
        raise PrivacyError(422, "invalid_country", "Unknown country.")
    lines = [
        f"SocksPort 127.0.0.1:{int(socks_port)}",
        f"HTTPTunnelPort 127.0.0.1:{int(http_port)}",
        f"DataDirectory {_q(state_dir)}",
        f"GeoIPFile {_q(Path(root) / 'data' / 'geoip')}",
        f"GeoIPv6File {_q(Path(root) / 'data' / 'geoip6')}",
        "ClientOnly 1",
        "Log notice stdout",
    ]
    if country:
        lines += [f"ExitNodes {{{country}}}", "StrictNodes 1"]
    if owner_pid:
        lines.append(f"__OwningControllerProcess {int(owner_pid)}")  # tor exits if Aegis dies
    return "\n".join(lines) + "\n"


def geoip_country(root: Path, ip: str) -> str:
    """Country of an IPv4 address from the bundle's own GeoIP table (no third-party lookup)."""
    try:
        n = int(ipaddress.IPv4Address(ip))
        starts, rows = [], []
        with open(Path(root) / "data" / "geoip", encoding="ascii", errors="replace") as f:
            for line in f:
                if line.startswith("#"):
                    continue
                lo, hi, cc = line.strip().split(",")[:3]
                starts.append(int(lo))
                rows.append((int(hi), cc.lower()))
        i = bisect.bisect_right(starts, n) - 1
        if i >= 0 and n <= rows[i][0] and rows[i][1] != "??":
            return rows[i][1]
    except (OSError, ValueError):
        pass
    return ""
