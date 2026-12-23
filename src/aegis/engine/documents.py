"""Office and PDF content analysis (static, bounded, never renders or runs anything).

Office (OLE2 ``.doc/.xls/.ppt``, OOXML ``.docx/.xlsm/...``, RTF):

* VBA macros through oletools ``VBA_Parser`` (BSD-2): auto-run entry points and suspicious
  keywords; the macro source is returned as derived text for YARA and deobfuscation.
* own code: DDE fields (Word XML, Excel ``ddeLink``, RTF ``\\fldinst``), embedded OLE ``Package``
  objects carrying executables (``\\x01Ole10Native``), Equation Editor objects, remote templates
  and other external relationships (incl. the ``mhtml:`` / ``!`` / ``ms-msdt`` exploit forms).

PDF: a light parser that normalises ``#xx`` name escapes, counts ``/JS``, ``/JavaScript``,
``/OpenAction``, ``/AA``, ``/Launch``, ``/EmbeddedFile`` (also inside FlateDecode object streams,
inflated with per-stream and total caps) and returns JavaScript as derived text.

``analyze_office`` / ``analyze_pdf`` return ``(signals, derived, notes)``; signals are dicts for
``feats.meta["signals"]`` (weights in ``heuristics.WEIGHTS``).
"""
from __future__ import annotations

import io
import logging
import re
import struct
import time
import warnings
import zipfile
import zlib

log = logging.getLogger(__name__)

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
EQUATION_CLSIDS = {"0002CE02-0000-0000-C000-000000000046", "0002CE03-0000-0000-C000-000000000046"}
EXEC_EXT_RE = re.compile(r"\.(exe|dll|scr|com|pif|cpl|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|msi|jar|sct|inf)\b",
                         re.I)
SHELL_KEYWORDS = {"shell", "wscript.shell", "run", "createobject", "urldownloadtofile", "powershell", "exec",
                  "shellexecute", "shell.application", "win32_process", "xmlhttp", "msxml2.xmlhttp",
                  "winhttp.winhttprequest", "adodb.stream", "savetofile", "callbyname", "createprocess",
                  "cmd.exe", "mshta", "certutil", "bitsadmin", "regsvr32", "rundll32"}
MAX_XML_PART = 8 * 1024 * 1024
MAX_OOXML_PARTS = 4000
MAX_VBA_TEXT = 2 * 1024 * 1024

_DDE_RE = re.compile(r"^\s*DDE(AUTO)?\b", re.I)
_RTF_DDE_RE = re.compile(rb"\\fldinst[^{}]{0,400}?\bDDE(AUTO)?\b", re.I)
_RTF_OBJCLASS_RE = re.compile(rb"\\objclass\s+([A-Za-z0-9._ -]{1,64})", re.I)
_RTF_OBJDATA_RE = re.compile(rb"\\objdata\b")
_HEX_RE = re.compile(rb"[^0-9A-Fa-f]")
_INSTR_RE = re.compile(r"<w:instrText[^>]*>([^<]{0,4000})</w:instrText>|w:instr=\"([^\"]{0,4000})\"", re.I)
_REL_RE = re.compile(r"<Relationship\b([^>]{0,4000})>", re.I)
_ATTR_RE = re.compile(r"(\w+)=\"([^\"]{0,2000})\"")
_SHELLISH_RE = re.compile(r"cmd(\.exe)?\b|powershell|mshta|wscript|cscript|rundll32|regsvr32|certutil|\.exe\b", re.I)


def _sig(key: str, text: str, tag: str | None = None, mult: float = 1.0) -> dict:
    d = {"key": key, "text": text, "mult": mult}
    if tag:
        d["tag"] = tag
    return d


def kind_of(data: bytes, ext: str = "") -> str | None:
    """'ole' | 'ooxml' | 'rtf' | 'pdf' | None (cheap magic check; OOXML confirmed by part names)."""
    if data.startswith(OLE_MAGIC):
        return "ole"
    if data[:4] == b"{\\rt":
        return "rtf"
    if b"%PDF-" in data[:1024]:
        return "pdf"
    if data.startswith(b"PK\x03\x04") and _ooxml_names(data) is not None:
        return "ooxml"
    return None


def _ooxml_names(data: bytes) -> list[str] | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()[:MAX_OOXML_PARTS]
    except Exception:
        return None
    if "[Content_Types].xml" in names:
        return names
    return None


# ----------------------------------------------------------------------------- VBA (oletools)
def _quiet_oletools() -> None:
    for name in ("olevba", "oletools", "olefile", "rtfobj", "oleobj", "pcodedmp", "msoffcrypto"):
        logging.getLogger(name).setLevel(logging.CRITICAL)


def analyze_vba(data: bytes, filename: str = "document") -> tuple[list[dict], list[tuple[str, bytes]], list[str]]:
    """Macro analysis with oletools. Returns (signals, derived, notes)."""
    signals: list[dict] = []
    derived: list[tuple[str, bytes]] = []
    notes: list[str] = []
    try:
        _quiet_oletools()
        with warnings.catch_warnings():  # oletools uses deprecated pyparsing names at import time
            warnings.simplefilter("ignore")
            from oletools.olevba import VBA_Parser
    except Exception:  # pragma: no cover - optional dependency
        notes.append("Macro analysis unavailable (oletools not installed)")
        return signals, derived, notes
    vp = None
    try:
        vp = VBA_Parser(filename, data=data, relaxed=True, disable_pcode=True)
        if not vp.detect_vba_macros():
            return signals, derived, notes
        code_parts = []
        size = 0
        for _f, _stream, _vname, code in vp.extract_all_macros():
            if not code:
                continue
            if isinstance(code, bytes):
                code = code.decode("latin-1", "replace")
            code_parts.append(code)
            size += len(code)
            if size > MAX_VBA_TEXT:
                notes.append("Macro source larger than 2 MB; only the start was analysed")
                break
        code = "\n".join(code_parts)[:MAX_VBA_TEXT]
        autoexec, suspicious = [], []
        for typ, keyword, _desc in vp.analyze_macros(show_decoded_strings=False, deobfuscate=False):
            if typ == "AutoExec":
                autoexec.append(str(keyword))
            elif typ == "Suspicious":
                suspicious.append(str(keyword))
    except Exception as exc:
        notes.append(f"Macro analysis error ({exc.__class__.__name__}); macros only partly analysed")
        return signals, derived, notes
    finally:
        try:
            if vp is not None:
                vp.close()
        except Exception:
            pass
    signals.append(_sig("doc_macros", "Contains VBA macros"))
    if autoexec:
        signals.append(_sig("doc_autoexec", f"Macro runs automatically ({', '.join(sorted(set(autoexec))[:3])})",
                            tag="Downloader"))
    sus = sorted(set(suspicious))
    if sus:
        signals.append(_sig("doc_macro_suspicious", f"Macro uses {len(sus)} suspicious keyword(s): "
                                                    f"{', '.join(sus[:5])}", mult=len(sus)))
    shellish = [k for k in sus if k.lower() in SHELL_KEYWORDS or "shell" in k.lower() or "download" in k.lower()]
    if autoexec and shellish:
        signals.append(_sig("doc_autoexec_shell", "Auto-run macro also starts programs or downloads files "
                                                  f"({', '.join(shellish[:3])})", tag="Downloader"))
    if code:
        derived.append(("VBA macro source", code.encode("utf-8", "replace")))
    return signals, derived, notes


# ----------------------------------------------------------------------------- OLE2
def _ole10native(blob: bytes, has_size: bool = True) -> tuple[str, bytes]:
    """(file name, payload) of an OLE Package object; ('', b'') when it cannot be parsed."""
    try:
        off = 4 if has_size else 0
        off += 2  # flags
        def cstr(o):
            e = blob.index(b"\x00", o, o + 1024)
            return blob[o:e].decode("latin-1", "replace"), e + 1
        label, off = cstr(off)
        src, off = cstr(off)
        off += 4  # unknown / flags
        off += 4
        tmp, off = cstr(off)
        size, = struct.unpack_from("<I", blob, off)
        payload = blob[off + 4: off + 4 + min(size, len(blob))]
        name = label or src or tmp
        return name, payload
    except (ValueError, struct.error):
        return "", b""


def analyze_ole(data: bytes, where: str = "document") -> tuple[list[dict], list[tuple[str, bytes]], list[str]]:
    signals: list[dict] = []
    derived: list[tuple[str, bytes]] = []
    notes: list[str] = []
    try:
        _quiet_oletools()
        import olefile
    except Exception:  # pragma: no cover
        notes.append("OLE analysis unavailable (olefile not installed)")
        return signals, derived, notes
    try:
        ole = olefile.OleFileIO(data)
    except Exception as exc:
        notes.append(f"Malformed OLE file in {where} ({exc.__class__.__name__}); not fully analysed")
        return signals, derived, notes
    with ole:
        try:
            entries = ole.listdir(streams=True, storages=True)[:5000]
        except Exception as exc:
            notes.append(f"Damaged OLE directory in {where} ({exc.__class__.__name__})")
            return signals, derived, notes
        names = ["/".join(e).lower() for e in entries]
        has_macros = any(n.endswith("vba/dir") or n.startswith("_vba_project_cur") or n.startswith("macros/")
                         for n in names)
        equation = any(n.endswith("equation native") for n in names)
        try:
            if str(ole.root.clsid).upper() in EQUATION_CLSIDS:
                equation = True
            for e in entries:
                if ole.getclsid(e).upper() in EQUATION_CLSIDS:
                    equation = True
                    break
        except Exception:
            pass
        objects = [n for n in names if n.startswith("objectpool/")]
        if objects or any(n.endswith("\x01ole10native") for n in names):
            signals.append(_sig("doc_ole_object", f"Contains embedded OLE objects ({where})"))
        if equation:
            signals.append(_sig("doc_equation", "Contains an Equation Editor object (exploited by CVE-2017-11882 "
                                                "and similar; almost never used legitimately today)", tag="Exploit"))
        if any(n == "encryptedpackage" or n.endswith("/encryptedpackage") for n in names):
            notes.append("Password-protected Office document: contents cannot be inspected")
        for e in entries:
            if e[-1].lower() != "\x01ole10native":
                continue
            try:
                blob = ole.openstream(e).read(64 * 1024 * 1024)
            except Exception:
                continue
            name, payload = _ole10native(blob)
            if EXEC_EXT_RE.search(name or "") or payload[:2] == b"MZ":
                signals.append(_sig("doc_embedded_exec", f"Embeds a program or script ({name or 'unnamed'}) "
                                                         "that runs when the icon is opened", tag="Dropper"))
            if payload:
                derived.append((f"embedded object {name or 'unnamed'}", payload[:4 * 1024 * 1024]))
    if has_macros:
        s, d, n = analyze_vba(data, where)
        signals += s
        derived += d
        notes += n
    return signals, derived, notes


# ----------------------------------------------------------------------------- OOXML
def analyze_ooxml(data: bytes) -> tuple[list[dict], list[tuple[str, bytes]], list[str]]:
    signals: list[dict] = []
    derived: list[tuple[str, bytes]] = []
    notes: list[str] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as exc:
        return signals, derived, [f"Malformed Office document ({exc.__class__.__name__})"]
    deadline = time.monotonic() + 10
    with zf:
        infos = zf.infolist()[:MAX_OOXML_PARTS]
        names = [i.filename for i in infos]
        if "EncryptedPackage" in names:
            notes.append("Password-protected Office document: contents cannot be inspected")

        def read(info, cap=MAX_XML_PART) -> bytes:
            if info.file_size > cap * 4:
                return b""
            with zf.open(info) as fh:
                return fh.read(cap)

        dde_hits, remote, exploit = [], [], []
        seen_ole = 0
        for info in infos:
            if time.monotonic() > deadline:
                notes.append("Office document analysis time limit reached; not fully analysed")
                break
            low = info.filename.lower()
            try:
                if low.endswith(".rels"):
                    text = read(info).decode("utf-8", "replace")
                    for m in _REL_RE.finditer(text):
                        attrs = {k.lower(): v for k, v in _ATTR_RE.findall(m.group(1))}
                        if attrs.get("targetmode", "").lower() != "external":
                            continue
                        rtype = attrs.get("type", "").rsplit("/", 1)[-1]
                        target = attrs.get("target", "")
                        tl = target.lower()
                        if "mhtml:" in tl or "ms-msdt" in tl or "search-ms" in tl or tl.rstrip().endswith("!") \
                                or (rtype == "oleObject" and tl.startswith(("http", "\\\\", "file:"))):
                            exploit.append(f"{rtype} -> {target[:120]}")
                        elif rtype in ("attachedTemplate", "subDocument", "frame", "oleObject") and \
                                tl.startswith(("http", "\\\\", "file:", "ftp")):
                            remote.append(f"{rtype} -> {target[:120]}")
                elif low.endswith(".xml") and (low.startswith("word/") or "externallink" in low):
                    text = read(info).decode("utf-8", "replace")
                    if "ddelink" in low or "<ddeLink" in text:
                        if "<ddeLink" in text:
                            m = re.search(r'ddeService="([^"]{0,100})"', text)
                            dde_hits.append(f"Excel DDE link to {m.group(1) if m else 'a program'}")
                    if "instr" in text:
                        instr = "".join((a or b) for a, b in _INSTR_RE.findall(text))
                        for piece in re.split(r"\s*(?=DDE)", instr, flags=re.I):
                            if _DDE_RE.match(piece):
                                dde_hits.append(piece.strip()[:120])
                elif "/embeddings/" in low or low.startswith(("word/activex", "xl/activex")):
                    blob = read(info, 64 * 1024 * 1024)
                    if blob.startswith(OLE_MAGIC) and seen_ole < 20:
                        seen_ole += 1
                        s, d, n = analyze_ole(blob, info.filename)
                        signals += s
                        derived += d
                        notes += n
                    elif blob[:2] == b"MZ":
                        signals.append(_sig("doc_embedded_exec", f"Embeds a Windows program ({info.filename})",
                                            tag="Dropper"))
            except Exception as exc:
                notes.append(f"Could not analyse {info.filename[:60]} ({exc.__class__.__name__})")
        if dde_hits:
            auto = any("ddeauto" in h.lower() or "excel dde" in h.lower() for h in dde_hits)
            signals.append(_sig("doc_dde", f"Uses DDE to run a command: {dde_hits[0][:100]}", tag="Downloader"))
            if auto:
                signals.append(_sig("doc_autoexec", "DDE field updates automatically when opened"))
            if any(_SHELLISH_RE.search(h) for h in dde_hits):
                signals.append(_sig("doc_autoexec_shell", "DDE command starts a program", tag="Downloader"))
        if exploit:
            signals.append(_sig("doc_remote_exploit", "Loads external content in a way used by Office exploits "
                                                      f"(Follina/MSHTML style): {exploit[0]}", tag="Exploit"))
        if remote:
            signals.append(_sig("doc_remote_template", f"Loads a remote template or object when opened: {remote[0]}",
                                tag="Downloader"))
        if any(n.lower().endswith("vbaproject.bin") for n in names):
            s, d, n = analyze_vba(data, "document")
            signals += s
            derived += d
            notes += n
    return signals, derived, notes


# ----------------------------------------------------------------------------- RTF
def analyze_rtf(data: bytes) -> tuple[list[dict], list[tuple[str, bytes]], list[str]]:
    signals: list[dict] = []
    derived: list[tuple[str, bytes]] = []
    notes: list[str] = []
    m = _RTF_DDE_RE.search(data)
    if m:
        signals.append(_sig("doc_dde", "RTF field uses DDE to run a command", tag="Downloader"))
        if m.group(1):
            signals.append(_sig("doc_autoexec", "DDE field updates automatically when opened"))
        if _SHELLISH_RE.search(data[m.start(): m.end() + 400].split(b"}", 1)[0].decode("latin-1")):
            signals.append(_sig("doc_autoexec_shell", "DDE command starts a program", tag="Downloader"))
    classes = {c.decode("latin-1").strip().lower() for c in _RTF_OBJCLASS_RE.findall(data[:32 * 1024 * 1024])}
    objdata_pos = [mm.end() for mm in _RTF_OBJDATA_RE.finditer(data)][:20]
    if objdata_pos or classes:
        signals.append(_sig("doc_ole_object", "Contains embedded OLE objects"))
    if b"\\objupdate" in data and (objdata_pos or classes):
        signals.append(_sig("doc_autoexec", "Embedded object activates automatically when opened (\\objupdate)"))
    equation = any(c.startswith("equation") for c in classes)
    for pos in objdata_pos:
        end = data.find(b"}", pos, pos + 40 * 1024 * 1024)
        hexpart = _HEX_RE.sub(b"", data[pos: end if end > 0 else pos + 40 * 1024 * 1024])
        if len(hexpart) % 2:
            hexpart = hexpart[:-1]
        try:
            raw = bytes.fromhex(hexpart.decode("ascii"))
        except ValueError:
            continue
        cls, native = _ole1_object(raw)
        if cls.lower().startswith("equation"):
            equation = True
        if native.startswith(OLE_MAGIC):
            s, d, n = analyze_ole(native, "RTF object")
            signals += s
            derived += d
            notes += n
        elif cls.lower() == "package":
            name, payload = _ole10native(native, has_size=False)
            if EXEC_EXT_RE.search(name or "") or payload[:2] == b"MZ":
                signals.append(_sig("doc_embedded_exec", f"Embeds a program or script ({name or 'unnamed'})",
                                    tag="Dropper"))
            if payload:
                derived.append((f"embedded object {name or 'unnamed'}", payload[:4 * 1024 * 1024]))
    if equation and not any(s["key"] == "doc_equation" for s in signals):
        signals.append(_sig("doc_equation", "Contains an Equation Editor object (exploited by CVE-2017-11882 and "
                                            "similar; almost never used legitimately today)", tag="Exploit"))
    return signals, derived, notes


def _ole1_object(raw: bytes) -> tuple[str, bytes]:
    """Parse an OLE1 ObjectHeader: (class name, native data)."""
    try:
        _ver, fmt, n = struct.unpack_from("<III", raw, 0)
        cls = raw[12:12 + n].rstrip(b"\x00").decode("latin-1", "replace")
        off = 12 + n
        if fmt == 2:  # embedded: topic, item, then native data
            for _ in range(2):
                ln, = struct.unpack_from("<I", raw, off)
                off += 4 + ln
            size, = struct.unpack_from("<I", raw, off)
            return cls, raw[off + 4: off + 4 + size]
        return cls, b""
    except struct.error:
        return "", b""


def analyze_office(data: bytes, kind: str) -> tuple[list[dict], list[tuple[str, bytes]], list[str]]:
    if kind == "ole":
        return analyze_ole(data)
    if kind == "ooxml":
        return analyze_ooxml(data)
    if kind == "rtf":
        return analyze_rtf(data)
    return [], [], []


# ----------------------------------------------------------------------------- PDF
_PDF_NAME_RE = re.compile(rb"/([A-Za-z0-9#]{1,64})")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n")
PDF_KEYS = (b"JS", b"JavaScript", b"OpenAction", b"AA", b"Launch", b"EmbeddedFile", b"URI", b"AcroForm", b"XFA",
            b"RichMedia", b"ObjStm")
PDF_MAX_STREAMS = 1000
PDF_MAX_STREAM_OUT = 4 * 1024 * 1024
PDF_MAX_TOTAL_OUT = 32 * 1024 * 1024
_JSLIKE_RE = re.compile(rb"\b(eval|unescape|String\.fromCharCode|app\.|this\.|function\s*\(|var\s+\w+\s*=|"
                        rb"util\.printf|getAnnots|Collab\.)", re.I)


def _norm_names(blob: bytes) -> bytes:
    def fix(m):
        name = m.group(1)
        if b"#" in name:
            name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda x: bytes([int(x.group(1), 16)]), name)
        return b"/" + name
    return _PDF_NAME_RE.sub(fix, blob)


def _count_keys(blob: bytes, counts: dict[bytes, int]) -> None:
    for m in _PDF_NAME_RE.finditer(blob):
        name = m.group(1)
        if name in counts:
            counts[name] += 1


def analyze_pdf(data: bytes) -> tuple[list[dict], list[tuple[str, bytes]], list[str]]:
    signals: list[dict] = []
    derived: list[tuple[str, bytes]] = []
    notes: list[str] = []
    hex_hidden = bool(re.search(rb"/[A-Za-z0-9]{0,40}#[0-9A-Fa-f]{2}", data))
    norm = _norm_names(data) if hex_hidden else data
    counts = {k: 0 for k in PDF_KEYS}
    _count_keys(norm, counts)
    # inflate FlateDecode streams (object streams hide keywords from a raw byte search)
    total = 0
    js_parts: list[bytes] = []
    deadline = time.monotonic() + 10
    n = 0
    launch_ctx = b""
    for m in _PDF_STREAM_RE.finditer(norm):
        n += 1
        if n > PDF_MAX_STREAMS:
            notes.append(f"PDF has more than {PDF_MAX_STREAMS} streams; the rest were not inspected")
            break
        if time.monotonic() > deadline:
            notes.append("PDF analysis time limit reached; not fully analysed")
            break
        obj_start = norm.rfind(b"obj", max(0, m.start() - 4096), m.start())
        hdr = norm[obj_start if obj_start >= 0 else max(0, m.start() - 1024): m.start()]
        if b"/FlateDecode" not in hdr and b"/Fl " not in hdr and b"/Fl]" not in hdr:
            continue
        if len(hdr) and (b"/Image" in hdr or b"/FontFile" in hdr or b"/DCTDecode" in hdr):
            continue
        end = norm.find(b"endstream", m.end(), m.end() + 64 * 1024 * 1024)
        raw = norm[m.end(): end if end > 0 else len(norm)]
        try:
            d = zlib.decompressobj()
            out = d.decompress(raw, PDF_MAX_STREAM_OUT)
        except zlib.error:
            continue
        total += len(out)
        if total > PDF_MAX_TOTAL_OUT:
            notes.append("PDF streams expand to more than 32 MB; not fully inspected")
            break
        out_n = _norm_names(out)
        _count_keys(out_n, counts)
        if b"/Launch" in out_n:
            launch_ctx += out_n[:4096]
        if _JSLIKE_RE.search(out[:65536]) and len(js_parts) < 50:
            js_parts.append(out[:1024 * 1024])
    for m in re.finditer(rb"/JS\s*\((.{0,65536}?)(?<!\\)\)", norm, re.S):
        if len(js_parts) < 50:
            js_parts.append(m.group(1))
    for m in re.finditer(rb"/Launch", norm):
        launch_ctx += norm[m.start(): m.start() + 2048]
        if len(launch_ctx) > 65536:
            break

    js = counts[b"JS"] + counts[b"JavaScript"]
    auto = counts[b"OpenAction"] + counts[b"AA"]
    if js:
        signals.append(_sig("pdf_javascript", f"Contains JavaScript ({js} reference(s))", tag="Exploit"))
    if auto:
        signals.append(_sig("pdf_autoaction", "Runs an action automatically when opened (/OpenAction or /AA)"))
    if counts[b"Launch"]:
        shell = bool(_SHELLISH_RE.search(launch_ctx.decode("latin-1", "replace")))
        signals.append(_sig("pdf_launch", "Launch action that starts a program" + (" (cmd/PowerShell/.exe)"
                                                                                   if shell else ""),
                            tag="Downloader", mult=2.0 if shell else 1.0))
    if counts[b"EmbeddedFile"]:
        exec_names = [x.decode("latin-1") for x in re.findall(rb"/U?F\s*\(([^)]{1,200})\)", norm)
                      if EXEC_EXT_RE.search(x.decode("latin-1"))]
        if exec_names:
            signals.append(_sig("pdf_embedded_file", f"Has an embedded program or script ({exec_names[0][:80]})",
                                tag="Dropper", mult=3.0))
        else:
            signals.append(_sig("pdf_embedded_file", "Has embedded files"))
    if hex_hidden and (js or counts[b"Launch"] or auto):
        notes.append("PDF hides keywords with #xx name escapes")
        signals.append(_sig("decoded_payload", "PDF hides its active keywords with #xx escapes",
                            tag="Obfuscated", mult=0.7))
    if js_parts:
        derived.append(("PDF JavaScript", b"\n".join(js_parts)[:4 * 1024 * 1024]))
    return signals, derived, notes


__all__ = ["kind_of", "analyze_office", "analyze_pdf", "analyze_vba", "analyze_ole", "analyze_ooxml",
           "analyze_rtf"]
