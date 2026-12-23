"""Web protection: offline URL/phishing heuristics, local blocklist, download-origin checks.

Everything here works without network access. Cloud reputation is only an extension
interface (`CloudLookup`) and is never called unless settings `cloud.enabled` is true
AND a provider has been registered explicitly.
"""
from __future__ import annotations

import json
import math
import os
import re
import threading
from collections import Counter
from pathlib import Path
from typing import Callable
from urllib.parse import unquote, urlsplit

from ..config import bundled_data_dir, data_dir

BRANDS = [
    "google", "gmail", "youtube", "facebook", "instagram", "whatsapp", "microsoft", "outlook",
    "office365", "onedrive", "sharepoint", "windows", "apple", "icloud", "amazon", "paypal",
    "netflix", "twitter", "linkedin", "github", "dropbox", "adobe", "ebay", "spotify",
    "steam", "discord", "telegram", "binance", "coinbase", "metamask", "chase", "wellsfargo",
    "bankofamerica", "citibank", "hsbc", "barclays", "dhl", "fedex", "ups", "yahoo", "zoom",
    "docusign", "walmart", "alibaba", "tiktok", "snapchat", "reddit", "roblox", "epicgames",
]
# Legit registrable domains of the brands (so the real site is never flagged as a lookalike).
BRAND_DOMAINS = {b + t for b in BRANDS for t in (".com", ".net", ".org")} | {
    "google.co.uk", "amazon.co.uk", "amazon.de", "youtube.com", "microsoft.com", "live.com",
    "office.com", "apple.com", "fb.com", "t.co", "x.com", "wellsfargo.com", "bankofamerica.com",
    "windows.net", "windowsupdate.com", "github.io", "githubusercontent.com", "googleapis.com",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work", "support",
    "rest", "country", "kim", "loan", "men", "party", "review", "science", "stream", "download",
    "racing", "win", "bid", "trade", "cam", "icu", "monster", "buzz", "cyou", "sbs",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy",
    "shorturl.at", "tiny.cc", "rebrand.ly", "lnkd.in", "s.id", "v.gd",
}
CRED_WORDS = ("login", "signin", "sign-in", "verify", "account", "secure", "update", "password",
              "wallet", "banking", "confirm", "suspend", "unlock", "recover", "billing", "support")
RISKY_EXT = {".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta",
             ".jar", ".lnk", ".iso", ".img", ".zip", ".rar", ".7z", ".cab", ".dll", ".apk", ".com"}
# A few widely used hosts we treat as higher-reputation sources for downloads.
TRUSTED_HOSTS = {"microsoft.com", "windowsupdate.com", "github.com", "githubusercontent.com",
                 "mozilla.org", "google.com", "apple.com", "python.org", "videolan.org",
                 "7-zip.org", "adobe.com", "dropbox.com", "sourceforge.net"}
SUSPICIOUS_ZONE_HOSTS_HINT = SUSPICIOUS_TLDS

_TWO_PART_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.nz", "co.jp", "co.in",
                      "com.br", "com.cn", "com.tr", "co.za", "com.mx", "github.io"}


def registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})


def _is_ip(host: str) -> bool:
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return True
    if re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host, re.I):  # hex / decimal-encoded IPv4
        return True
    return ":" in host  # IPv6 literal


# ---------------------------------------------------------------- blocklist
class Blocklist:
    """Domain/suffix/URL blocklist. Domains match exactly or as parent domain (suffix-trie via set walk)."""

    def __init__(self):
        self.domains: set[str] = set()
        self.urls: set[str] = set()
        self.version = ""

    def load_file(self, path: Path) -> int:
        try:
            doc = json.loads(Path(path).read_text("utf-8"))
        except (OSError, ValueError):
            return 0
        n = 0
        for d in doc.get("domains", []):
            self.domains.add(str(d).lower().strip(".")); n += 1
        for u in doc.get("urls", []):
            self.urls.add(self._norm_url(str(u))); n += 1
        self.version = str(doc.get("version", self.version))
        return n

    @staticmethod
    def _norm_url(u: str) -> str:
        u = u.strip().lower()
        u = re.sub(r"^[a-z]+://", "", u)
        return u.rstrip("/")

    def match(self, host: str, url: str) -> str | None:
        parts = host.split(".")
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            if cand in self.domains:
                return cand
        nu = self._norm_url(url.split("#", 1)[0])
        if nu in self.urls:
            return nu
        for bu in self.urls:
            if nu.startswith(bu + "/") or nu.startswith(bu + "?"):
                return bu
        return None


class CloudLookup:
    """Extension interface. Subclass and register via WebProtection.set_cloud_provider().
    Never invoked unless settings cloud.enabled is true."""

    def lookup(self, url: str) -> dict | None:  # pragma: no cover - interface
        raise NotImplementedError


def parse_zone_identifier(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    zid = out.get("ZoneId")
    return {"zone_id": int(zid) if zid and zid.isdigit() else None,
            "host_url": out.get("HostUrl", ""), "referrer_url": out.get("ReferrerUrl", ""),
            "raw": out}


def read_zone_identifier(path: str | Path) -> dict | None:
    """Read the :Zone.Identifier alternate data stream (NTFS). None if absent/unsupported."""
    try:
        with open(str(path) + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as f:
            return parse_zone_identifier(f.read())
    except OSError:
        return None


ZONE_NAMES = {0: "this computer", 1: "local network", 2: "trusted sites", 3: "the Internet", 4: "untrusted sites"}


class WebProtection:
    def __init__(self, core=None):
        self.core = core
        self.blocklist = Blocklist()
        self._allow: set[str] = set()
        self._cloud: CloudLookup | None = None
        self._lock = threading.RLock()
        self.reload()

    # ---- settings helpers
    def _setting(self, key: str, default=None):
        s = getattr(self.core, "settings", None)
        try:
            return s.get(key, default) if s else default
        except Exception:
            return default

    def reload(self) -> None:
        bl = Blocklist()
        bl.load_file(bundled_data_dir() / "rules" / "blocklist-urls.json")
        try:
            bl.load_file(data_dir() / "rules" / "blocklist-urls.json")  # user-updated copy
        except OSError:
            pass
        with self._lock:
            self.blocklist = bl
        allow = {str(x).lower().strip(".") for x in (self._setting("web.allowlist", []) or [])}
        self._allow |= allow

    def allow(self, domain: str) -> None:
        self._allow.add(domain.lower().strip("."))

    def unallow(self, domain: str) -> None:
        self._allow.discard(domain.lower().strip("."))

    def set_cloud_provider(self, provider: CloudLookup | None) -> None:
        self._cloud = provider

    def _is_allowed(self, host: str) -> bool:
        # read the user's list live, so adding or removing a trusted site works at once (no restart)
        live = {str(x).lower().strip().strip(".") for x in (self._setting("web.allowlist", []) or []) if x}
        allow = self._allow | live
        parts = host.split(".")
        return any(".".join(parts[i:]) in allow for i in range(len(parts)))

    # ---- main API
    def check_url(self, url: str) -> dict:
        score = 0
        reasons: list[str] = []
        url = (url or "").strip()
        if not url:
            return self._result(0, ["No address was provided."], "")
        low = url.lower()

        def add(pts: int, why: str):
            nonlocal score
            score += pts
            reasons.append(why)

        if low.startswith("javascript:"):
            return self._result(70, ["This link runs script code instead of opening a website (javascript: scheme), a common trick in malicious links."], url)
        if low.startswith("data:"):
            add(60, "This link embeds its content directly (data: scheme) instead of loading a real website, which attackers use to hide phishing pages.")
            return self._result(score, reasons, url)
        try:
            sp = urlsplit(url if "://" in url else "http://" + url)
            host = (sp.hostname or "").lower().rstrip(".")
        except ValueError:
            return self._result(40, ["The address is malformed and could not be read safely."], url)
        if not host:
            return self._result(30, ["The address has no recognisable website name."], url)

        if self._is_allowed(host):
            return {"verdict": "clean", "score": 0, "host": host, "trusted": True,
                    "reasons": [f"{host} is on your trusted sites list, so it was not analysed."]}

        hit = self.blocklist.match(host, url)
        if hit:
            return {"verdict": "malicious", "score": 100, "host": host,
                    "reasons": [f"{hit} is on the known-bad list of dangerous sites (blocklist version {self.blocklist.version or 'n/a'})."]}

        if sp.scheme and sp.scheme.lower() not in ("http", "https", "ftp"):
            add(25, f"Unusual link type ({sp.scheme}:).")

        reg = registrable(host)
        labels = host.split(".")
        tld = labels[-1]
        path_q = unquote(sp.path + "?" + sp.query).lower()

        if _is_ip(host):
            add(35, "The site is addressed by a raw IP number instead of a name. Legitimate services almost never do this for login or download pages.")
        else:
            if "xn--" in host:
                add(35, "The site name uses punycode (xn--), which can disguise look-alike characters from other alphabets (homograph attack).")
            elif any(ord(c) > 127 for c in host):
                add(30, "The site name contains non-English look-alike characters that may impersonate a known brand.")
            if len(labels) > 4:
                add(15, f"The address has {len(labels)} name parts, a pattern used to bury a fake brand name in front of the real site.")
            if tld in SUSPICIOUS_TLDS:
                add(15, f"The '.{tld}' ending is frequently used by throwaway scam sites.")
            if host in SHORTENERS or reg in SHORTENERS:
                add(15, "This is a link-shortening service, so the real destination is hidden.")
            self._brand_checks(host, reg, labels, add)
            core_label = labels[-2] if len(labels) >= 2 else host
            if len(core_label) >= 12 and entropy(core_label) > 3.4 and not core_label.isalpha():
                add(15, "The site name looks randomly generated, as automated malware domains often are.")
            elif len(core_label) >= 20:
                add(8, "The site name is unusually long.")
            if host.count("-") >= 3:
                add(10, "The site name has many hyphens, typical of imitation sites.")

        if "@" in (sp.netloc or ""):
            add(30, "The address contains '@', which makes the text before it look like the site while the browser actually goes to what follows.")
        if sp.scheme == "http" and any(w in path_q for w in ("login", "signin", "password", "verify")):
            add(10, "A sign-in style page is served without encryption (http).")
        kw = [w for w in CRED_WORDS if w in path_q]
        if len(kw) >= 2:
            add(15, f"The path contains account/credential words ({', '.join(kw[:3])}), typical of phishing pages.")
        elif kw and reg not in BRAND_DOMAINS and reg not in TRUSTED_HOSTS:
            add(5, f"The path mentions '{kw[0]}' on a site that is not a well-known provider.")

        ext = os.path.splitext(sp.path.lower())[1]
        if ext in RISKY_EXT and reg not in TRUSTED_HOSTS:
            low_rep = _is_ip(host) or tld in SUSPICIOUS_TLDS or host in SHORTENERS or score >= 15
            add(30 if low_rep else 8,
                f"This link downloads a '{ext}' file" + (" from a site with a poor reputation." if low_rep else " from a site we do not know."))

        if self._cloud is not None and self._setting("cloud.enabled", False) is True \
                and self._setting("web.cloud_lookup", False) is True:
            try:
                r = self._cloud.lookup(url)
                if r:
                    add(int(r.get("score", 0)), r.get("reason", "A cloud reputation service flagged this site."))
            except Exception:
                pass
        return self._result(score, reasons, url, host)

    @staticmethod
    def _result(score: int, reasons: list[str], url: str, host: str = "") -> dict:
        score = max(0, min(100, int(score)))
        verdict = "malicious" if score >= 70 else "suspicious" if score >= 35 else "clean"
        if not reasons:
            reasons = ["No warning signs were found in this address. (Offline checks only; this is not a guarantee.)"]
        return {"verdict": verdict, "score": score, "host": host, "reasons": reasons}

    def _brand_checks(self, host, reg, labels, add) -> None:
        if reg in BRAND_DOMAINS:
            return
        body = labels[-2] if len(labels) >= 2 else host
        norm = body.translate(_LEET)
        sub = ".".join(labels[:-2])
        for b in BRANDS:
            if len(b) < 5:
                continue
            # brand name shown as part of a different registrable domain
            if b in sub.replace("-", "") and sub:
                add(30, f"The name '{b}' appears in front of an unrelated site ({reg}); the real {b} would be '{b}.com'.")
                return
            if b in body.replace("-", "") and body != b:
                add(30, f"The site name embeds the brand '{b}' but is not the real {b} website.")
                return
            if norm != body and b in norm:
                add(30, f"The site name uses digit-for-letter swaps to imitate '{b}'.")
                return
            d = edit_distance(body, b)
            if 0 < d <= (1 if len(b) <= 7 else 2) and abs(len(body) - len(b)) <= 2:
                add(35, f"The site name '{body}' is almost identical to '{b}' (one or two characters different), a typical typosquat.")
                return

    # ---- downloads
    def check_download(self, path: str, source_url: str | None = None) -> dict:
        reasons: list[str] = []
        score = 0
        zone = read_zone_identifier(path)
        origin = source_url
        if zone:
            if zone["zone_id"] is not None:
                reasons.append(f"Windows marked this file as coming from {ZONE_NAMES.get(zone['zone_id'], 'an unknown zone')} (zone {zone['zone_id']}).")
                if zone["zone_id"] >= 3:
                    score += 5
            origin = origin or zone["host_url"] or zone["referrer_url"]
        url_res = None
        if origin:
            url_res = self.check_url(origin)
            score += url_res["score"]
            reasons += [f"Origin {origin}: {r}" for r in url_res["reasons"]]
        file_res = None
        scan = getattr(self.core, "scan_file", None)
        if callable(scan):
            try:
                f = scan(path)
                file_res = f.to_dict() if hasattr(f, "to_dict") else f
                fv = file_res.get("verdict")
                if fv in ("suspicious", "malicious"):
                    score += 50 if fv == "malicious" else 30
                    reasons.append(f"The file itself scanned as {fv}.")
            except Exception as e:  # never fail a download check
                reasons.append(f"File scan unavailable ({e.__class__.__name__}).")
        if not zone and not origin:
            reasons.append("No download-origin information is attached to this file.")
        r = self._result(score, reasons, origin or "")
        r.update({"zone": zone, "origin": origin, "origin_check": url_res, "file": file_res})
        return r

    # ---- history scan: opt-in extension point
    def browser_history_scan(self) -> dict:
        if self._setting("web.history_scan", False) is not True:
            return {"enabled": False, "message": "Browser history scanning is off. Turn on web.history_scan to enable it."}
        # Extension point: register a reader returning an iterable of URLs, e.g.
        #   web.history_reader = lambda: iter_urls_from_browser_db()
        reader: Callable | None = getattr(self, "history_reader", None)
        if reader is None:
            return {"enabled": True, "scanned": 0, "flagged": [],
                    "message": "No browser history reader is installed in this version."}
        flagged = []
        n = 0
        for u in reader():
            n += 1
            r = self.check_url(u)
            if r["verdict"] != "clean":
                flagged.append({"url": u, **r})
        return {"enabled": True, "scanned": n, "flagged": flagged}
