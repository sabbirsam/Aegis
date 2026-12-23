"""Bounded, static deobfuscation of script text (never evaluates anything).

Undoes the cheap tricks that hide download-and-run commands from plain pattern matching:

* PowerShell ``-enc``/``-EncodedCommand`` (UTF-16LE base64) and ``FromBase64String('...')``
* ``[char]72+[char]101`` / ``[char[]](72,101) -join ''`` and VBScript ``Chr(72) & ChrW(101)``
* string concatenation ``'Down'+'load'`` / ``"Down" & "load"``
* PowerShell backtick escapes (``D`own`load``) and cmd caret escapes (``p^ow^ershell``)
* JavaScript ``String.fromCharCode(...)``, ``unescape('%u0041%41')`` and ``\\x41``/``\\u0041`` escapes
* HTA / WSF ``<script>`` blocks are extracted first

At most :data:`MAX_PASSES` passes are made and the output is capped at :data:`MAX_OUTPUT` bytes.
"""
from __future__ import annotations

import base64
import binascii
import re

MAX_PASSES = 3
MAX_OUTPUT = 1024 * 1024
MAX_INPUT = 4 * 1024 * 1024

_TRIGGER = re.compile(r"(-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/]{20}|frombase64string|\[char\]|\[char\[\]\]|"
                      r"chrw?\s*\(|"
                      r"fromcharcode|unescape\s*\(|['\"]\s*[+&]\s*['\"]|`[a-z]|\^[a-z]|\\x[0-9a-f]{2}|"
                      r"\\u[0-9a-f]{4}|<script)", re.I)

_ENC_RE = re.compile(r"(?:^|[\s\"'])[-/]e(?:c|n[a-z]*)?\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})", re.I)
_B64CALL_RE = re.compile(r"frombase64string\s*\(\s*[\"']([A-Za-z0-9+/\s]{8,}={0,2})[\"']\s*\)", re.I)
_CHARCAST_RE = re.compile(r"\[char\]\s*\(?\s*(0x[0-9a-f]{1,4}|\d{1,5})\s*\)?", re.I)
_CHARARRAY_RE = re.compile(r"\[char\[\]\]\s*\(\s*((?:(?:0x[0-9a-f]{1,4}|\d{1,5})\s*,\s*){1,20000}"
                           r"(?:0x[0-9a-f]{1,4}|\d{1,5}))\s*\)", re.I)
_CHR_RE = re.compile(r"\bchrw?\$?\s*\(\s*(\d{1,5})\s*\)", re.I)
_FROMCC_RE = re.compile(r"string\.fromcharcode\s*\(\s*((?:\d{1,5}\s*,\s*){0,20000}\d{1,5})\s*\)", re.I)
_UNESCAPE_RE = re.compile(r"unescape\s*\(\s*[\"']((?:%u[0-9a-f]{4}|%[0-9a-f]{2}|[^\"'%]){1,200000})[\"']\s*\)", re.I)
_JSESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")
_CONCAT_SQ = re.compile(r"'([^'\r\n]{0,500})'\s*\+\s*'([^'\r\n]{0,500})'")
_CONCAT_DQ = re.compile(r"\"([^\"\r\n]{0,500})\"\s*[+&]\s*\"([^\"\r\n]{0,500})\"")
_BACKTICK = re.compile(r"`([A-Za-z])")
_CARET = re.compile(r"(?<=[A-Za-z0-9.\\/:-])\^(?=[A-Za-z0-9.\\/:-])")
_SCRIPT_BLOCK = re.compile(r"<script\b[^>]*>(.*?)</script\s*>", re.I | re.S)


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    good = sum(1 for ch in s[:4096] if ch.isprintable() or ch in "\r\n\t")
    return good / min(len(s), 4096)


def _b64(text: str, prefer_utf16: bool) -> str | None:
    t = re.sub(r"\s+", "", text)
    t += "=" * (-len(t) % 4)
    try:
        raw = base64.b64decode(t, validate=False)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    candidates = []
    if prefer_utf16 or (len(raw) > 4 and raw[1::2].count(0) > len(raw) // 4):
        candidates.append(raw.decode("utf-16-le", "replace"))
    candidates.append(raw.decode("utf-8", "replace"))
    best = max(candidates, key=_printable_ratio)
    return best if _printable_ratio(best) > 0.85 else None


def _codes(text: str) -> str:
    out = []
    for tok in re.split(r"\s*,\s*", text.strip()):
        try:
            n = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
        except ValueError:
            continue
        if 0 < n < 0x110000:
            out.append(chr(n))
    return "".join(out)


def _one_pass(text: str, used: list[str]) -> str:
    out = text

    def mark(name: str):
        if name not in used:
            used.append(name)

    # encoded PowerShell command lines: append the decoded command
    extra = []
    for m in _ENC_RE.finditer(out):
        dec = _b64(m.group(1), prefer_utf16=True)
        if dec and dec not in out and dec not in extra:
            extra.append(dec)
            mark("PowerShell -EncodedCommand")
    for m in _B64CALL_RE.finditer(out):
        dec = _b64(m.group(1), prefer_utf16=False)
        if dec and dec not in out and dec not in extra:
            extra.append(dec)
            mark("FromBase64String")
    new = _CHARARRAY_RE.sub(lambda m: "'" + _codes(m.group(1)) + "'", out)
    if new != out:
        mark("[char[]] array")
        out = new
    new = _CHARCAST_RE.sub(lambda m: "'" + _codes(m.group(1)) + "'", out)
    if new != out:
        mark("[char] codes")
        out = new
    new = _CHR_RE.sub(lambda m: '"' + _codes(m.group(1)).replace('"', "'") + '"', out)
    if new != out:
        mark("Chr() codes")
        out = new
    new = _FROMCC_RE.sub(lambda m: '"' + _codes(m.group(1)).replace('"', "'") + '"', out)
    if new != out:
        mark("String.fromCharCode")
        out = new

    def _unesc(m):
        s = m.group(1)
        s = re.sub(r"%u([0-9a-fA-F]{4})", lambda x: chr(int(x.group(1), 16)), s)
        s = re.sub(r"%([0-9a-fA-F]{2})", lambda x: chr(int(x.group(1), 16)), s)
        return '"' + s.replace('"', "'") + '"'
    new = _UNESCAPE_RE.sub(_unesc, out)
    if new != out:
        mark("unescape()")
        out = new
    new = _JSESC_RE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), out)
    if new != out:
        mark("\\x / \\u escapes")
        out = new
    new = _BACKTICK.sub(r"\1", out)
    if new != out:
        mark("PowerShell backticks")
        out = new
    new = _CARET.sub("", out)
    if new != out:
        mark("cmd caret escapes")
        out = new
    for _ in range(64):  # join 'a'+'b' chains (bounded)
        new = _CONCAT_SQ.sub(lambda m: "'" + m.group(1) + m.group(2) + "'", out)
        new = _CONCAT_DQ.sub(lambda m: '"' + m.group(1) + m.group(2) + '"', new)
        if new == out:
            break
        mark("string concatenation")
        out = new
    if extra:
        out = out + "\n" + "\n".join(extra)
    return out[:MAX_OUTPUT]


def deobfuscate(text: str) -> tuple[str, list[str]]:
    """Return ``(decoded_text, techniques)``. ``techniques`` is empty when nothing was undone."""
    text = text[:MAX_INPUT]
    used: list[str] = []
    blocks = _SCRIPT_BLOCK.findall(text[:MAX_INPUT])
    if blocks:
        text = "\n".join(blocks)
        used.append("HTA/WSF script blocks")
    if not _TRIGGER.search(text):
        return text, used
    cur = text
    for _ in range(MAX_PASSES):
        nxt = _one_pass(cur, used)
        if nxt == cur:
            break
        cur = nxt
        if not _TRIGGER.search(cur):
            break
    return cur[:MAX_OUTPUT], used


def to_text(data: bytes) -> str:
    """Bytes -> str for script analysis (BOM aware, UTF-16 sniffing, latin-1 fallback)."""
    data = data[:MAX_INPUT]
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            pass
    odd = data[1:400:2]
    if len(data) >= 4 and odd.count(0) > 0.6 * len(odd):  # UTF-16LE without BOM
        try:
            return data.decode("utf-16-le", "replace")
        except Exception:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


__all__ = ["deobfuscate", "to_text", "MAX_PASSES", "MAX_OUTPUT"]
