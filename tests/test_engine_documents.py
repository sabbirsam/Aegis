"""Office / RTF / PDF analysis (engine/documents.py) with samples generated in the test.

Nothing here is a real exploit: the "payloads" are inert bytes that only have the *shape* the
analysers look for (an OLE Package naming an .exe, a DDE field, a PDF /Launch action...).
"""
from __future__ import annotations

import io
import struct
import time
import zipfile
import zlib

import pytest

from aegis.config import Settings
from aegis.engine import content, documents, pipeline
from aegis.engine.features import FeatureDict
from aegis.engine.signatures import SignatureDB
from aegis.models import Verdict

ENDOFCHAIN, FREESECT, FATSECT, NOSTREAM = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFF
EQUATION_CLSID = bytes.fromhex("02CE0200" "0000" "0000" "C000000000000046")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "userdata"))
    return Settings(tmp_path / "settings.json"), SignatureDB()


def _skip_if_blocked(f):
    """The host antivirus may block a generated sample (it only has the *shape* of a threat)."""
    if f.verdict is Verdict.ERROR and f.reasons and f.reasons[0].startswith("Cannot read file"):
        pytest.skip(f"sample blocked by the host antivirus: {f.reasons[0][:80]}")
    return f


def scan(tmp_path, env, name, data):
    settings, db = env
    p = tmp_path / name
    p.write_bytes(data)
    return _skip_if_blocked(pipeline.analyze_file(p, settings, db))


def keys(signals):
    return {s["key"] for s in signals}


# ----------------------------------------------------------------------------- sample builders
def build_cfb(streams: dict[str, bytes], root_clsid: bytes = b"\0" * 16) -> bytes:
    """Minimal OLE2 compound file (v3): every stream at the root, padded to >= 4096 bytes so no
    mini stream is needed."""
    sectors: list[bytes] = []
    fat: list[int] = []
    ents = []
    for name, data in streams.items():
        data = data.ljust(4096, b"\0")
        n = (len(data) + 511) // 512
        start = len(sectors)
        for i in range(n):
            sectors.append(data[i * 512:(i + 1) * 512].ljust(512, b"\0"))
            fat.append(start + i + 1 if i < n - 1 else ENDOFCHAIN)
        ents.append((name, start, len(data)))

    def dirent(name, typ, right, child, start, size, clsid=b"\0" * 16):
        nm = name.encode("utf-16-le") + b"\0\0" if name else b""
        return (nm.ljust(64, b"\0") + struct.pack("<HBBIII", len(nm), typ, 1, NOSTREAM, right, child) + clsid
                + struct.pack("<IQQIII", 0, 0, 0, start, size, 0))
    dirs = [dirent("Root Entry", 5, NOSTREAM, 1 if ents else NOSTREAM, ENDOFCHAIN, 0, root_clsid)]
    for i, (name, start, size) in enumerate(ents, 1):
        dirs.append(dirent(name, 2, i + 1 if i < len(ents) else NOSTREAM, NOSTREAM, start, size))
    while len(dirs) % 4:
        dirs.append(b"\0" * 64 + struct.pack("<HBBIII", 0, 0, 0, NOSTREAM, NOSTREAM, NOSTREAM) + b"\0" * 48)
    blob = b"".join(dirs)
    dir_start = len(sectors)
    nd = len(blob) // 512
    for i in range(nd):
        sectors.append(blob[i * 512:(i + 1) * 512])
        fat.append(dir_start + i + 1 if i < nd - 1 else ENDOFCHAIN)
    nfat = 1
    while len(sectors) + nfat > 128 * nfat:
        nfat += 1
    fat_start = len(sectors)
    fat += [FATSECT] * nfat
    fat += [FREESECT] * (128 * nfat - len(fat))
    fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
    difat = [fat_start + i for i in range(nfat)] + [FREESECT] * (109 - nfat)
    hdr = struct.pack("<8s16sHHHHH6sIIIIIIIII", documents.OLE_MAGIC, b"\0" * 16, 0x3E, 3, 0xFFFE, 9, 6, b"\0" * 6,
                      0, nfat, dir_start, 0, 4096, ENDOFCHAIN, 0, ENDOFCHAIN, 0) + struct.pack("<109I", *difat)
    return hdr + b"".join(sectors) + fat_bytes


def ole10native(label: str, payload: bytes) -> bytes:
    body = (struct.pack("<H", 2) + label.encode() + b"\0" + ("C:\\tmp\\" + label).encode() + b"\0"
            + struct.pack("<II", 0x00030000, 0) + ("C:\\tmp\\" + label).encode() + b"\0"
            + struct.pack("<I", len(payload)) + payload)
    return struct.pack("<I", len(body)) + body


FAKE_EXE = b"MZ" + b"\0" * 62 + b"inert test bytes, not a program"


def build_docx(document_xml: str = "<w:document/>", rels: dict[str, str] | None = None,
               extra: dict[str, bytes] | None = None) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        zf.writestr("word/document.xml", document_xml)
        for name, text in (rels or {}).items():
            zf.writestr(name, text)
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return b.getvalue()


def rel(rtype: str, target: str, external: bool = True) -> str:
    mode = ' TargetMode="External"' if external else ""
    return ('<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
            f'relationships/{rtype}" Target="{target}"{mode}/></Relationships>')


def ole1(cls: str, native: bytes) -> bytes:
    name = cls.encode() + b"\0"
    return struct.pack("<III", 0x0501, 2, len(name)) + name + struct.pack("<III", 0, 0, len(native)) + native


def build_pdf(objects: list[bytes]) -> bytes:
    out = b"%PDF-1.7\n"
    for i, body in enumerate(objects, 1):
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    return out + b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"


def flate_obj(content: bytes, extra: bytes = b"") -> bytes:
    comp = zlib.compress(content)
    return b"<< /Filter /FlateDecode /Length %d %s>>\nstream\n" % (len(comp), extra) + comp + b"\nendstream"


# ----------------------------------------------------------------------------- OLE2
def test_cfb_builder_is_valid_ole():
    olefile = pytest.importorskip("olefile")
    data = build_cfb({"Hello": b"world"})
    with olefile.OleFileIO(data) as ole:
        assert ole.exists("Hello") and ole.openstream("Hello").read()[:5] == b"world"


def test_ole_package_with_executable():
    data = build_cfb({"WordDocument": b"\0" * 100, "\x01Ole10Native": ole10native("invoice.exe", FAKE_EXE)})
    sigs, derived, notes = documents.analyze_ole(data)
    assert {"doc_embedded_exec", "doc_ole_object"} <= keys(sigs)
    assert any("invoice.exe" in s["text"] for s in sigs) and derived[0][1].startswith(b"MZ")


def test_ole_equation_object_by_clsid_and_stream():
    sigs, _, _ = documents.analyze_ole(build_cfb({"Equation Native": b"\x1c\0" * 10}, root_clsid=EQUATION_CLSID))
    assert "doc_equation" in keys(sigs)
    sigs, _, _ = documents.analyze_ole(build_cfb({"Equation Native": b"x"}))
    assert "doc_equation" in keys(sigs)


def test_plain_ole_is_quiet():
    sigs, derived, notes = documents.analyze_ole(build_cfb({"WordDocument": b"plain"}))
    assert sigs == [] and derived == [] and notes == []


def test_non_office_ole_is_not_treated_as_document(tmp_path, env):
    # e.g. an MSI or thumbs.db: OLE magic but no Office streams and no Office extension
    f = scan(tmp_path, env, "thumbs.db", build_cfb({"Catalog": b"x"}))
    assert f.verdict is Verdict.CLEAN and "heuristic" in f.layers


# ----------------------------------------------------------------------------- VBA (oletools, text mode)
def test_vba_autoexec_shell_text():
    pytest.importorskip("oletools")
    code = (b'Attribute VB_Name = "Module1"\r\nSub AutoOpen()\r\n  Dim s\r\n'
            b'  s = Shell("cmd /c echo inert", 0)\r\nEnd Sub\r\n')
    sigs, derived, notes = documents.analyze_vba(code, "module.bas")
    k = keys(sigs)
    assert {"doc_macros", "doc_autoexec", "doc_autoexec_shell"} <= k, sigs
    assert derived and derived[0][0] == "VBA macro source" and b"AutoOpen" in derived[0][1]


def test_vba_benign_macro():
    pytest.importorskip("oletools")
    sigs, _, _ = documents.analyze_vba(b'Sub FormatTable()\r\n  Selection.Font.Bold = True\r\nEnd Sub\r\n', "m.bas")
    assert "doc_autoexec_shell" not in keys(sigs) and "doc_autoexec" not in keys(sigs)


def test_vba_parser_failure_is_a_note():
    sigs, derived, notes = documents.analyze_vba(b"\0\1\2 not a document", "x.bin")
    assert sigs == []  # unsupported format -> nothing, never an exception


# ----------------------------------------------------------------------------- OOXML
def test_docx_ddeauto_is_suspicious(tmp_path, env):
    xml = ('<w:document><w:body><w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>'
           '<w:r><w:instrText xml:space="preserve"> DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe "/k echo inert"'
           '</w:instrText></w:r></w:p></w:body></w:document>')
    data = build_docx(xml)
    assert documents.kind_of(data) == "ooxml"
    sigs, _, _ = documents.analyze_ooxml(data)
    assert {"doc_dde", "doc_autoexec", "doc_autoexec_shell"} <= keys(sigs)
    f = scan(tmp_path, env, "report.docx", data)
    assert f.verdict is Verdict.SUSPICIOUS and f.threat_name.startswith("Heur:Doc/")


def test_docx_remote_template_and_follina_link(tmp_path, env):
    data = build_docx(rels={"word/_rels/settings.xml.rels": rel("attachedTemplate", "https://example.invalid/t.dotm")})
    sigs, _, _ = documents.analyze_ooxml(data)
    assert keys(sigs) == {"doc_remote_template"}
    assert scan(tmp_path, env, "t.docx", data).verdict is Verdict.CLEAN  # noted, not flagged alone
    data = build_docx(rels={"word/_rels/document.xml.rels": rel("oleObject", "mhtml:http://example.invalid/x.html!x")})
    sigs, _, _ = documents.analyze_ooxml(data)
    assert "doc_remote_exploit" in keys(sigs)
    assert scan(tmp_path, env, "f.docx", data).verdict is Verdict.SUSPICIOUS


def test_docx_internal_relationships_are_ignored():
    data = build_docx(rels={"word/_rels/document.xml.rels": rel("image", "media/image1.png", external=False)})
    assert documents.analyze_ooxml(data)[0] == []


def test_docx_embedded_package_object():
    emb = build_cfb({"\x01Ole10Native": ole10native("setup.exe", FAKE_EXE)})
    data = build_docx(extra={"word/embeddings/oleObject1.bin": emb})
    sigs, derived, _ = documents.analyze_ooxml(data)
    assert {"doc_embedded_exec", "doc_ole_object"} <= keys(sigs)


def test_xlsx_dde_link():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/externalLinks/externalLink1.xml",
                    '<externalLink><ddeLink ddeService="cmd" ddeTopic="/c echo inert"/></externalLink>')
    sigs, _, _ = documents.analyze_ooxml(b.getvalue())
    assert {"doc_dde", "doc_autoexec_shell"} <= keys(sigs)


def test_ooxml_is_not_unpacked_as_generic_zip(tmp_path, env):
    data = build_docx(extra={"word/media/x.bin": b"AEGIS-HASH-SELFTEST"})
    f = scan(tmp_path, env, "plain.docx", data)
    assert f.verdict is Verdict.CLEAN  # parts are analysed by documents.py, not as archive members


# ----------------------------------------------------------------------------- RTF
def test_rtf_dde():
    rtf = b'{\\rtf1{\\field{\\*\\fldinst DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe "/k echo inert"}}}'
    sigs, _, _ = documents.analyze_rtf(rtf)
    assert {"doc_dde", "doc_autoexec", "doc_autoexec_shell"} <= keys(sigs)


def test_rtf_equation_object_is_suspicious(tmp_path, env):
    objdata = ole1("Equation.3", b"\x1c\x00\x00\x00inert").hex()
    rtf = ("{\\rtf1{\\object\\objemb\\objupdate{\\*\\objclass Equation.3}{\\*\\objdata " + objdata + "}}}").encode()
    sigs, _, _ = documents.analyze_rtf(rtf)
    assert {"doc_equation", "doc_ole_object", "doc_autoexec"} <= keys(sigs)
    f = scan(tmp_path, env, "invoice.rtf", rtf)
    assert f.verdict is Verdict.SUSPICIOUS and f.category == "exploit"


def test_rtf_hidden_class_name_and_package():
    # class name only inside the hex objdata (no \objclass), split by whitespace
    objdata = ole1("Equation.3", b"x").hex()
    spaced = " ".join(objdata[i:i + 7] for i in range(0, len(objdata), 7))
    sigs, _, _ = documents.analyze_rtf(("{\\rtf1{\\object{\\*\\objdata " + spaced + "}}}").encode())
    assert "doc_equation" in keys(sigs)
    pkg = ole10native("run.exe", FAKE_EXE)[4:]  # OLE1 Package native data has no leading size
    sigs, derived, _ = documents.analyze_rtf(("{\\rtf1{\\object{\\*\\objdata " + ole1("Package", pkg).hex()
                                              + "}}}").encode())
    assert "doc_embedded_exec" in keys(sigs) and derived[0][1].startswith(b"MZ")


def test_plain_rtf_is_quiet(tmp_path, env):
    rtf = b"{\\rtf1\\ansi{\\fonttbl\\f0 Arial;}\\f0 Hello world\\par}"
    assert documents.analyze_rtf(rtf) == ([], [], [])
    assert scan(tmp_path, env, "letter.rtf", rtf).verdict is Verdict.CLEAN


# ----------------------------------------------------------------------------- PDF
def test_pdf_javascript_openaction():
    pdf = build_pdf([b"<< /Type /Catalog /OpenAction 2 0 R >>", b"<< /S /JavaScript /JS (app.alert\\(1\\)) >>"])
    sigs, derived, _ = documents.analyze_pdf(pdf)
    assert {"pdf_javascript", "pdf_autoaction"} <= keys(sigs)
    assert derived and b"app.alert" in derived[0][1]


def test_pdf_name_escapes_are_normalised():
    pdf = build_pdf([b"<< /Type /Catalog /Open#41ction 2 0 R >>", b"<< /S /J#61vaScript /J#53 (this.x) >>"])
    sigs, _, notes = documents.analyze_pdf(pdf)
    assert {"pdf_javascript", "pdf_autoaction", "decoded_payload"} <= keys(sigs)
    assert any("#xx" in n for n in notes)


def test_pdf_keywords_inside_object_streams():
    hidden = b"<< /S /Launch /Win << /F (cmd.exe) /P (/c echo inert) >> >> << /Type /Catalog /OpenAction 5 0 R >>"
    pdf = build_pdf([flate_obj(hidden, b"/Type /ObjStm ")])
    sigs, _, _ = documents.analyze_pdf(pdf)
    launch = [s for s in sigs if s["key"] == "pdf_launch"]
    assert launch and launch[0]["mult"] == 2.0 and "pdf_autoaction" in keys(sigs)


def test_pdf_launch_with_shell_is_suspicious(tmp_path, env):
    pdf = build_pdf([b"<< /Type /Catalog /OpenAction 2 0 R >>",
                     b"<< /S /Launch /Win << /F (cmd.exe) /P (/c echo inert) >> >>"])
    f = scan(tmp_path, env, "doc.pdf", pdf)
    assert f.verdict is Verdict.SUSPICIOUS and f.threat_name.startswith("Heur:PDF/")


def test_pdf_embedded_executable():
    pdf = build_pdf([b"<< /Type /Filespec /F (invoice.exe) /EF << /F 2 0 R >> >>",
                     b"<< /Type /EmbeddedFile /Length 3 >>\nstream\nabc\nendstream"])
    s = [x for x in documents.analyze_pdf(pdf)[0] if x["key"] == "pdf_embedded_file"]
    assert s and s[0]["mult"] == 3.0 and "invoice.exe" in s[0]["text"]


def test_plain_pdf_is_clean(tmp_path, env):
    pdf = build_pdf([b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Count 0 /Kids [] >>",
                     flate_obj(b"BT /F1 12 Tf (Hello) Tj ET")])
    assert documents.analyze_pdf(pdf)[0] == []
    f = scan(tmp_path, env, "hello.pdf", pdf)
    assert f.verdict is Verdict.CLEAN and f.layers["heuristic"].score == 0


def test_pdf_flate_bomb_and_many_streams_are_bounded():
    bomb = flate_obj(b"\0" * (50 * 1024 * 1024))
    many = [flate_obj(b"x" * 10) for _ in range(1500)]
    t = time.monotonic()
    sigs, _, notes = documents.analyze_pdf(build_pdf([bomb] * 10 + many))
    assert time.monotonic() - t < 20
    assert any("32 MB" in n or "streams" in n for n in notes)


@pytest.mark.parametrize("data", [b"%PDF-1.7\nstream\n\x78\x9c garbage endstream", b"%PDF-" + b"/JS (" * 1000,
                                  b"{\\rtf1{\\object{\\*\\objdata zz}}", b"{\\rtf" + b"\\objdata " * 100,
                                  b"PK\x03\x04broken", documents.OLE_MAGIC + b"\0" * 100])
def test_malformed_documents_never_raise(tmp_path, env, data):
    kind = documents.kind_of(data) or "pdf"
    if kind == "pdf":
        documents.analyze_pdf(data)
    else:
        documents.analyze_office(data, kind)
    f = scan(tmp_path, env, "x.doc", data)
    assert f.verdict is not Verdict.ERROR


def test_content_dispatcher_isolates_analyser_errors(monkeypatch):
    def boom(data):
        raise RuntimeError("parser bug")
    monkeypatch.setattr(documents, "analyze_pdf", boom)
    feats = FeatureDict()
    derived = content.analyze("x.pdf", b"%PDF-1.7\n", feats)
    assert derived == [] and feats["is_pdf"] == 1.0
    assert any("PDF analysis error" in n for n in feats.meta["notes"])
