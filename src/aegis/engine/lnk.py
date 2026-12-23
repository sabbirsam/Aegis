"""Windows shortcut (.lnk, MS-SHLLINK) parser and signals.

Only reads bytes; every offset is bounds-checked and the parser stops at the first inconsistency,
returning whatever it has. Signals produced (weights in ``heuristics.WEIGHTS``):

``lnk_lolbin``      target is a system tool that runs code (PowerShell, mshta, cmd, rundll32...) *with* arguments
``lnk_download``    the command line downloads from the network
``lnk_encoded``     encoded / base64 command line
``lnk_hidden``      window shown minimised or ``-w hidden``
``lnk_padding``     arguments padded with whitespace to hide them in the Properties dialog
``lnk_decoy_icon``  a document-looking icon on a shortcut that runs a system tool
"""
from __future__ import annotations

import ntpath
import re
import struct
from dataclasses import dataclass, field

LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
MAX_STRING_CHARS = 32768

LOLBINS = {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe",
           "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "forfiles.exe", "conhost.exe",
           "curl.exe", "schtasks.exe", "wmic.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
           "hh.exe", "explorer.exe", "finger.exe", "ftp.exe", "bash.exe", "wsl.exe", "pcalua.exe",
           "scriptrunner.exe", "cmstp.exe", "odbcconf.exe", "msxsl.exe", "expand.exe", "replace.exe"}
DECOY_ICON_RE = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|bmp)\b|msedge\.exe|acro(rd32|bat)\.exe|"
                           r"winword\.exe|excel\.exe|wordpad\.exe|imageres\.dll|shell32\.dll", re.I)
DOWNLOAD_RE = re.compile(r"https?://|\\\\[\w.-]+@ssl|downloadstring|downloadfile|invoke-webrequest|\biwr\b|"
                         r"net\.webclient|start-bitstransfer|bitsadmin\s+/transfer|urlcache|\bcurl\b|\bwget\b|"
                         r"msxml2\.xmlhttp|webdav", re.I)
ENCODED_RE = re.compile(r"(?:^|\s)[-/]e(?:c|n[a-z]*)?\s+[A-Za-z0-9+/]{20,}|frombase64string|\[convert\]::", re.I)
HIDDEN_RE = re.compile(r"-w(?:indowstyle)?\s+(?:h|hidden|1)\b|-noni|/min\b|vbhide|,\s*0\s*,", re.I)


@dataclass
class Shortcut:
    flags: int = 0
    show_command: int = 1
    target: str = ""
    name: str = ""
    relative_path: str = ""
    working_dir: str = ""
    arguments: str = ""
    icon_location: str = ""
    env_target: str = ""
    errors: list[str] = field(default_factory=list)

    @property
    def target_name(self) -> str:
        for cand in (self.target, self.env_target, self.relative_path):
            if cand:
                return ntpath.basename(cand.strip().strip('"')).lower()
        return ""

    @property
    def command_line(self) -> str:
        tgt = self.target or self.env_target or self.relative_path
        return f"{tgt} {self.arguments}".strip()


def is_lnk(data: bytes) -> bool:
    return len(data) >= 0x4C and data[:4] == b"\x4c\x00\x00\x00" and data[4:20] == LNK_CLSID


def _cstr(data: bytes, off: int, wide: bool = False, limit: int = 1024) -> str:
    if off <= 0 or off >= len(data):
        return ""
    if wide:
        end = off
        while end + 1 < len(data) and end - off < limit * 2 and data[end:end + 2] != b"\x00\x00":
            end += 2
        return data[off:end].decode("utf-16-le", "replace")
    end = data.find(b"\x00", off, off + limit)
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("latin-1", "replace")


def parse(data: bytes) -> Shortcut:
    """Parse a shortcut. Never raises; problems are listed in ``Shortcut.errors``."""
    sc = Shortcut()
    if not is_lnk(data):
        sc.errors.append("not a shell link")
        return sc
    try:
        sc.flags, = struct.unpack_from("<I", data, 0x14)
        sc.show_command, = struct.unpack_from("<I", data, 0x3C)
        off = 0x4C
        unicode_ = bool(sc.flags & 0x80)
        if sc.flags & 0x01:  # HasLinkTargetIDList
            idsize, = struct.unpack_from("<H", data, off)
            idlist = data[off + 2: off + 2 + idsize]
            off += 2 + idsize
            sc.target = _idlist_target(idlist)
        if sc.flags & 0x02:  # HasLinkInfo
            li_size, li_hdr, _li_flags, _vol, lbp, _cnrl, _cps = struct.unpack_from("<7I", data, off)
            li = data[off: off + li_size]
            base = _cstr(li, lbp) if lbp else ""
            if li_hdr >= 0x24 and len(li) >= 0x20:
                lbpu, = struct.unpack_from("<I", li, 0x1C)
                base = _cstr(li, lbpu, wide=True) or base
            if base:
                sc.target = base
            off += max(li_size, 4)
        for flag, attr in ((0x04, "name"), (0x08, "relative_path"), (0x10, "working_dir"),
                           (0x20, "arguments"), (0x40, "icon_location")):
            if sc.flags & flag:
                count, = struct.unpack_from("<H", data, off)
                off += 2
                count = min(count, MAX_STRING_CHARS)
                nbytes = count * 2 if unicode_ else count
                raw = data[off: off + nbytes]
                off += nbytes
                setattr(sc, attr, raw.decode("utf-16-le", "replace") if unicode_ else raw.decode("latin-1"))
        # ExtraData blocks: EnvironmentVariableDataBlock carries the %VAR% target
        for _ in range(64):
            if off + 8 > len(data):
                break
            bsize, bsig = struct.unpack_from("<II", data, off)
            if bsize < 4:
                break
            if bsig == 0xA0000001 and bsize >= 0x314:
                sc.env_target = (_cstr(data, off + 8 + 260, wide=True, limit=260)
                                 or _cstr(data, off + 8, limit=260))
            off += bsize
    except struct.error as exc:
        sc.errors.append(f"truncated shortcut ({exc})")
    return sc


def _idlist_target(idlist: bytes) -> str:
    """Best-effort target from shell item IDs: join file/folder item names."""
    parts: list[str] = []
    off = 0
    while off + 2 <= len(idlist) and len(parts) < 64:
        size, = struct.unpack_from("<H", idlist, off)
        if size < 2:
            break
        item = idlist[off: off + size]
        off += size
        if len(item) < 3:
            continue
        typ = item[2]
        if typ == 0x2F and len(item) >= 6:  # drive
            parts.append(item[3:6].split(b"\x00")[0].decode("latin-1", "replace").rstrip("\\"))
        elif typ & 0x70 == 0x30 and len(item) > 14:  # file entry: short name at 14
            short = item[14:].split(b"\x00")[0].decode("latin-1", "replace")
            # long name lives in the BEEF0004 extension block (unicode); try to find it
            m = re.search(rb"\x04\x00\xef\xbe", item)
            long_name = ""
            if m:
                ext = item[m.start() - 4:]
                if len(ext) > 0x16:
                    long_off = 0x12
                    version, = struct.unpack_from("<H", ext, 2)
                    if version >= 7:
                        long_off = 0x1A if version < 8 else 0x2E
                    if version >= 9:
                        long_off = 0x2E
                    long_name = _cstr(ext, long_off, wide=True, limit=260)
            parts.append(long_name if long_name and long_name.isprintable() else short)
    return "\\".join(p for p in parts if p)


def signals(sc: Shortcut) -> list[dict]:
    """Heuristic signals for a parsed shortcut."""
    out: list[dict] = []
    tname = sc.target_name
    args = sc.arguments or ""
    lol = tname in LOLBINS and bool(args.strip())
    if lol:
        out.append({"key": "lnk_lolbin", "tag": "Downloader",
                    "text": f"Shortcut runs the system tool {tname} with a command line"})
    if DOWNLOAD_RE.search(args):
        out.append({"key": "lnk_download", "tag": "Downloader",
                    "text": "Shortcut command line downloads from the network"})
    if ENCODED_RE.search(args):
        out.append({"key": "lnk_encoded", "tag": "Obfuscated", "text": "Shortcut command line is encoded (base64)"})
    if (lol or tname in LOLBINS) and (sc.show_command == 7 or HIDDEN_RE.search(args)):
        out.append({"key": "lnk_hidden", "text": "Shortcut runs its command hidden or minimised"})
    if re.search(r"\s{50,}", args) or (len(args) > 1024 and lol):
        out.append({"key": "lnk_padding", "tag": "Deceptive",
                    "text": "Shortcut arguments are padded to hide them in the Properties dialog"})
    if lol and sc.icon_location and DECOY_ICON_RE.search(sc.icon_location):
        out.append({"key": "lnk_decoy_icon", "tag": "Deceptive",
                    "text": "Shortcut shows a document icon but runs a system tool"})
    return out


__all__ = ["Shortcut", "parse", "signals", "is_lnk", "LOLBINS"]
