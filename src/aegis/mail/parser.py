"""Pull attachments and links out of an .eml message with the stdlib ``email`` package."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.message import Message
from email.parser import BytesParser
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_ATTACHMENTS = 50
MAX_TOTAL = 200 * 1024 * 1024
MAX_LINKS = 200
_URL = re.compile(r"""(?:https?|ftp)://[^\s<>"'`\]\[{}|\\^]+""", re.I)


@dataclass
class Link:
    url: str
    text: str = ""


@dataclass
class Mail:
    subject: str = ""
    sender: str = ""
    attachments: list[tuple[str, bytes]] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    truncated: bool = False


class _Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.text: list[str] = []
        self._open: Link | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        url = (a.get("href") if tag in ("a", "area") else a.get("action") if tag == "form" else None) or ""
        if url.strip():
            link = Link(url.strip())
            self.links.append(link)
            if tag == "a":
                self._open = link

    def handle_endtag(self, tag):
        if tag == "a":
            self._open = None

    def handle_data(self, data):
        if self._open is not None:
            self._open.text += data
        else:
            self.text.append(data)


def extract_urls(text: str) -> list[str]:
    out = []
    for u in _URL.findall(text or ""):
        u = u.rstrip(".,;:!?'\"")
        while u.endswith(")") and u.count("(") < u.count(")"):
            u = u[:-1]
        out.append(u)
    return out


def extract_links(body: str, is_html: bool) -> list[Link]:
    if not is_html:
        return [Link(u) for u in extract_urls(body)]
    p = _Links()
    try:
        p.feed(body)
        p.close()
    except Exception:  # hostile or broken HTML: fall back to plain matching
        return [Link(u) for u in extract_urls(body)]
    links = [x for x in p.links if x.url.lower().startswith(("http://", "https://", "ftp://", "javascript:", "data:"))]
    return links + [Link(u) for u in extract_urls(" ".join(p.text))]


def mismatch(link: Link) -> str:
    """The visible text shows one website but the link goes to another."""
    m = re.search(r"(?<![\w@.-])(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?![\w-])", link.text.strip(), re.I)
    if not m or not link.url.lower().startswith(("http://", "https://")):
        return ""
    shown = m.group(1).lower().removeprefix("www.")
    try:
        real = (urlsplit(link.url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""
    if not real or real == shown or real.endswith("." + shown) or shown.endswith("." + real):
        return ""
    return f"A link shows {shown} but really opens {real}."


def parse(data: bytes) -> Mail:
    msg = BytesParser(policy=policy.default).parsebytes(data)
    mail = Mail(subject=_header(msg, "subject"), sender=_header(msg, "from"))
    total = 0
    seen: set[tuple[str, str]] = set()
    for part in msg.walk():
        ctype = part.get_content_type()
        if part.is_multipart() and ctype != "message/rfc822":
            continue
        try:
            name = part.get_filename()
            disposition = part.get_content_disposition()
        except Exception:
            name, disposition = None, "attachment"
        if ctype == "message/rfc822":
            continue  # walk() also visits the parts inside the attached message
        is_text = ctype in ("text/plain", "text/html")
        payload = part.get_payload(decode=True) or b""
        if name or disposition == "attachment" or not is_text:
            if len(mail.attachments) >= MAX_ATTACHMENTS or total + len(payload) > MAX_TOTAL:
                mail.truncated = True
                continue
            total += len(payload)
            mail.attachments.append((name or "attachment.bin", payload))
        if is_text:
            try:
                body = payload.decode(part.get_content_charset() or "utf-8", "replace")
            except LookupError:
                body = payload.decode("utf-8", "replace")
            for link in extract_links(body, ctype == "text/html"):
                key = (link.url, link.text.strip())
                if key not in seen:
                    seen.add(key)
                    if len(mail.links) >= MAX_LINKS:
                        mail.truncated = True
                        break
                    mail.links.append(link)
    return mail


def _header(msg: Message, name: str) -> str:
    try:
        return str(msg.get(name, ""))[:300]
    except Exception:
        return ""
