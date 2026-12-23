"""Packer identification (features._packer_identity) and its heuristic / YARA signals.

The PEs are built by ``build_pe`` from test_engine_heuristics: benign, non-runnable images whose
"packed" sections are random bytes.
"""
from __future__ import annotations

import struct

import pytest

from aegis.engine import features, heuristics, yara_rules
from aegis import config
from test_engine_heuristics import CODE, DATA, NORMAL_IMPORTS, RWX, _low_entropy_code, _random_bytes, build_pe

SECTION_TABLE = 0x40 + 4 + 20 + 224  # offset of the first section header in build_pe images


def set_virtual_size(pe: bytes, index: int, vsize: int) -> bytes:
    b = bytearray(pe)
    struct.pack_into("<I", b, SECTION_TABLE + 40 * index + 8, vsize)
    return bytes(b)


def feats_of(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return features.extract(p)


@pytest.mark.parametrize("names,packer", [
    ((b"UPX0", b"UPX1"), "UPX"),
    ((b".MPRESS1", b".MPRESS2"), "MPRESS"),  # the names MPRESS really writes
    ((b"MPRESS1", b"MPRESS2"), "MPRESS"),
    ((b".aspack", b".adata"), "ASPack"),
    ((b".themida", b".text"), "Themida"),
    ((b".vmp0", b".vmp1"), "VMProtect"),
    ((b".enigma1", b".enigma2"), "Enigma Protector"),
    ((b".text", b".data"), None),
])
def test_packer_named_from_sections(tmp_path, names, packer):
    pe = build_pe([(names[0], _random_bytes(0x2000), RWX), (names[1], _random_bytes(0x2000, seed=3), RWX)],
                  imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]}, ep_section=1)
    f = feats_of(tmp_path, "p.exe", pe)
    assert (f.meta["packer"] or None) == packer


def test_upx_with_renamed_sections_found_by_marker(tmp_path):
    first = b""
    second = b"UPX!" + _random_bytes(0x1ffc)
    pe = build_pe([(b"AAA0", first, RWX), (b"AAA1", second, RWX)],
                  imports={"KERNEL32.dll": ["LoadLibraryA"]}, ep_section=1)
    # put the UPX! marker inside the first 4 KB of the file, as UPX does (after the headers)
    assert b"UPX!" in pe[:0x1000]
    f = feats_of(tmp_path, "r.exe", pe)
    assert f.meta["packer"] == "UPX (renamed sections)"


def test_runtime_unpack_layout(tmp_path):
    pe = build_pe([(b".text", b"", RWX), (b".code2", _low_entropy_code(0x1000), CODE)],
                  imports=NORMAL_IMPORTS, ep_section=1)
    pe = set_virtual_size(pe, 0, 0x8000)  # empty on disk, 32 KB in memory, executable
    f = feats_of(tmp_path, "s.exe", pe)
    assert f["runtime_unpack_layout"] == 1.0
    h = heuristics.analyze(f)
    assert any("self-unpacking layout" in r for r in h.reasons)
    # same image without the large virtual size: no signal
    pe2 = build_pe([(b".text", b"", RWX), (b".code2", _low_entropy_code(0x1000), CODE)],
                   imports=NORMAL_IMPORTS, ep_section=1)
    assert feats_of(tmp_path, "s2.exe", pe2)["runtime_unpack_layout"] == 0.0


def test_packer_reason_and_family(tmp_path):
    pe = build_pe([(b"UPX0", b"", RWX), (b"UPX1", _random_bytes(0x6000), RWX), (b".rsrc", b"\0" * 0x200, DATA)],
                  imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect"]}, ep_section=1)
    pe = set_virtual_size(pe, 0, 0x10000)
    h = heuristics.analyze(feats_of(tmp_path, "u.exe", pe))
    assert any(r.startswith("Packed with UPX") for r in h.reasons)
    assert any("self-unpacking" in r for r in h.reasons)
    assert h.detail == "pe:Packed"


def test_normal_pe_has_no_packer_signals(tmp_path):
    pe = build_pe([(b".text", _low_entropy_code(0x3000), CODE), (b".data", b"x=1\n" * 200, DATA)],
                  imports=NORMAL_IMPORTS)
    f = feats_of(tmp_path, "n.exe", pe)
    assert f.meta["packer"] == "" and f["runtime_unpack_layout"] == 0.0
    h = heuristics.analyze(f)
    assert not any("Packed with" in r or "self-unpacking" in r for r in h.reasons)


def test_upx_yara_rule(tmp_path):
    pytest.importorskip("yara_x")
    rs = yara_rules.RuleSet([config.bundled_data_dir() / "rules" / "yara"], use_cache=False)
    upx = build_pe([(b"UPX0", b"", RWX), (b"UPX1", _random_bytes(0x2000), RWX)],
                   imports={"KERNEL32.dll": ["LoadLibraryA"]}, ep_section=1)
    assert [m.rule for m in rs.scan(upx).matches] == ["Aegis_Packer_UPX"]
    assert not rs.scan(build_pe([(b".text", _low_entropy_code(0x1000), CODE)], imports=NORMAL_IMPORTS)).matches
    assert not rs.scan(b"UPX0\0\0\0\0UPX1\0\0\0\0 not a PE").matches
