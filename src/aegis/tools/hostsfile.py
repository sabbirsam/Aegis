"""hosts file parsing and hijack heuristics (shared by the system inspector and the system cleaner)."""
from __future__ import annotations

import hashlib
import os
from typing import Iterable

# Exact host names that malware commonly redirects or blocks (matched exactly, so privacy hosts lists that
# block telemetry sub-domains do not trigger).
WELL_KNOWN_HOSTS = {
    "microsoft.com", "www.microsoft.com", "update.microsoft.com", "windowsupdate.microsoft.com",
    "download.microsoft.com", "go.microsoft.com", "support.microsoft.com", "windowsupdate.com",
    "www.windowsupdate.com", "download.windowsupdate.com", "login.live.com", "login.microsoftonline.com",
    "account.microsoft.com", "google.com", "www.google.com", "accounts.google.com", "mail.google.com",
    "facebook.com", "www.facebook.com", "paypal.com", "www.paypal.com", "apple.com", "www.apple.com",
    "amazon.com", "www.amazon.com", "chase.com", "www.chase.com", "bankofamerica.com", "www.bankofamerica.com",
    "wellsfargo.com", "www.wellsfargo.com", "citibank.com", "www.citibank.com", "hsbc.com", "www.hsbc.com",
    "barclays.co.uk", "www.barclays.co.uk", "capitalone.com", "www.capitalone.com", "usbank.com",
    "www.usbank.com", "ing.com", "www.ing.com", "santander.com", "www.santander.com",
}
# Security vendors: the domain and every sub-domain.
SECURITY_VENDORS = (
    "kaspersky.com", "avast.com", "avg.com", "eset.com", "malwarebytes.com", "mcafee.com", "norton.com",
    "symantec.com", "bitdefender.com", "sophos.com", "trendmicro.com", "f-secure.com", "avira.com",
    "drweb.com", "virustotal.com", "pandasecurity.com", "comodo.com", "webroot.com", "defender.microsoft.com",
)


def hosts_path() -> str:
    return os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "drivers", "etc", "hosts")


def parse_hosts(text: str) -> list[dict]:
    """Active (non-comment) entries: {line_no, ip, hosts, raw}."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        out.append({"line_no": n, "ip": parts[0], "hosts": [h.lower().rstrip(".") for h in parts[1:]], "raw": raw})
    return out


def entry_id(raw: str) -> str:
    return "hosts:" + hashlib.sha1(raw.strip().encode("utf-8", "replace")).hexdigest()[:10]


def flag_entry(entry: dict) -> list[str]:
    """Reasons an entry looks like tampering (empty list = fine)."""
    reasons: list[str] = []
    ip = entry["ip"]
    blocked = ip in ("0.0.0.0", "127.0.0.1", "::1", "::", "0")
    for h in entry["hosts"]:
        if h in WELL_KNOWN_HOSTS:
            reasons.append(f"{h} is {'blocked' if blocked else 'redirected to ' + ip}; "
                           "malware uses this to cut off updates or to send you to fake sites")
        elif any(h == v or h.endswith("." + v) for v in SECURITY_VENDORS):
            reasons.append(f"{h} is {'blocked' if blocked else 'redirected to ' + ip}; "
                           "this stops security software from updating or reporting")
    return reasons


def flagged(entries: Iterable[dict]) -> list[tuple[dict, list[str]]]:
    return [(e, r) for e in entries if (r := flag_entry(e))]
