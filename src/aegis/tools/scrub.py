"""Secret scrubbing for anything that leaves the app as a file (diagnostics, settings export, reports)."""
from __future__ import annotations

import os
import re
from typing import Any

SECRET_KEY = re.compile(r"api_?keys?$|^keys$|token|secret|passw(or)?d|passphrase|credential|cookie|authorization|"
                        r"^pair(ing)?(_?code)?$|master|private_?key|recovery", re.I)
_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9_\-]{8,}"), "***"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{20,}"), "***"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "***"),
    (re.compile(r"eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*"), "***"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}"), r"\1 ***"),
    # --password x  /token:x   (a command-line flag may be separated by a space)
    (re.compile(r"(?i)((?<![\w\\])(?:--?|/)(?:password|passwd|pwd|token|secret|api[_\-]?key|apikey|access[_\-]?key)"
                r"(?:\s+|\s*[=:]\s*))(\"[^\"]*\"|'[^']*'|[^\s&\"',;}]+)"), r"\1***"),
    # password=x, "api_key": "x"
    (re.compile(r"(?i)((?:password|passwd|pwd|token|secret|api[_\-]?key|apikey|access[_\-]?key)[\"']?\s*[=:]\s*)"
                r"(\"[^\"]*\"|'[^']*'|[^\s&\"',;}*]+)"), r"\1***"),
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.\-]*://)[^/\s:@\"']+:[^/\s@\"']+@"), r"\1***@"),
]


def scrub_text(s: str, home: bool = False) -> str:
    for rx, repl in _PATTERNS:
        s = rx.sub(repl, s)
    if home:
        h = os.path.expanduser("~")
        if len(h) > 3:
            s = re.sub(re.escape(h).replace(r"\\", r"[\\/]+"), "%USERPROFILE%", s, flags=re.I)
    return s


def scrub(value: Any, *, drop: bool = False, home: bool = False, text: bool = True) -> Any:
    """Recursively mask (or with ``drop`` remove) secret-named keys and, with ``text``, secret-looking strings."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if SECRET_KEY.search(str(k)):
                if not drop:
                    out[k] = "***" if v else v
                continue
            out[k] = scrub(v, drop=drop, home=home, text=text)
        return out
    if isinstance(value, (list, tuple)):
        return [scrub(v, drop=drop, home=home, text=text) for v in value]
    if isinstance(value, str) and text:
        return scrub_text(value, home=home)
    return value
