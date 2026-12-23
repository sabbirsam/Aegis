"""Static feature extraction shared by the heuristic and ML layers.

Nothing here ever executes, loads or imports the scanned file: it is read as bytes (bounded by
``max_bytes``) and parsed with ``pefile`` in fast-load mode. Every parser step is wrapped so that
truncated or corrupt input degrades to "unknown" features instead of raising.

``extract`` returns a :class:`FeatureDict` - a plain ``dict[str, float]`` with an extra ``meta``
attribute holding human-readable details (e.g. the name of the highest-entropy section) that the
heuristic layer uses for explanations.
"""
from __future__ import annotations

import math
import os
import re
import time

from . import trust as _trust

try:  # numpy is a declared dependency, but keep a pure-Python fallback
    import numpy as _np
except Exception:  # pragma: no cover
    _np = None

try:
    import pefile as _pefile
except Exception:  # pragma: no cover
    _pefile = None

DEFAULT_MAX_BYTES = 16 * 1024 * 1024
SCRIPT_TEXT_LIMIT = 2 * 1024 * 1024
MAX_SECTIONS_ANALYZED = 96
MAX_IMPORTS_ANALYZED = 20000

# Ordered list of every numeric feature produced by ``extract`` (missing keys are never emitted).
FEATURE_NAMES: list[str] = [
    "size", "size_log", "entropy", "max_section_entropy",
    "is_pe", "pe_corrupt", "is_dll", "is_dotnet", "num_sections", "exec_writable_sections",
    "ep_outside_first_section", "ep_in_last_section", "packer_sections", "imports_count", "imports_log",
    "api_injection", "api_keylog", "api_crypto", "api_network", "api_persistence", "api_antidebug",
    "overlay_size", "overlay_ratio", "timestamp_anomaly", "is_signed", "signer_microsoft",
    "resource_ratio", "resource_heavy", "installer_markers",
    "is_script", "b64_blobs", "obfuscation_ratio", "download_exec", "download_only",
    "hidden_window", "encoded_command", "long_line_ratio",
    "double_extension", "rtlo", "exec_extension",
    "in_temp", "in_appdata", "in_downloads", "in_system", "in_program_files",
    "is_archive",
]

# Plain-English descriptions, used for ML explanations and UI tooltips.
FEATURE_LABELS: dict[str, str] = {
    "size_log": "file size profile",
    "entropy": "high overall byte entropy (compressed/encrypted content)",
    "max_section_entropy": "very high entropy in a PE section (packed or encrypted code)",
    "is_pe": "Windows executable format",
    "num_sections": "unusual number of PE sections",
    "exec_writable_sections": "sections that are both writable and executable (self-modifying code)",
    "ep_outside_first_section": "entry point outside the first code section",
    "ep_in_last_section": "entry point in the last section (typical of packers/infectors)",
    "packer_sections": "section names of a known executable packer",
    "imports_log": "number of imported functions",
    "api_injection": "imports used for process injection",
    "api_keylog": "imports used for keystroke capture",
    "api_crypto": "imports used for bulk encryption",
    "api_network": "imports used for network/download activity",
    "api_persistence": "imports used to persist (registry/services)",
    "api_antidebug": "imports used to detect debuggers/analysis",
    "overlay_ratio": "large data appended after the executable image",
    "timestamp_anomaly": "implausible compile timestamp",
    "is_signed": "carries a verified Authenticode signature",
    "resource_ratio": "large share of embedded resources",
    "installer_markers": "known installer framework markers",
    "is_script": "script file",
    "b64_blobs": "long base64-encoded blobs in a script",
    "obfuscation_ratio": "string obfuscation techniques in a script",
    "download_exec": "download-and-execute pattern in a script",
    "download_only": "network download commands in a script",
    "hidden_window": "script requests a hidden window",
    "encoded_command": "encoded PowerShell command",
    "long_line_ratio": "very long single-line code",
    "double_extension": "deceptive double file extension (e.g. .pdf.exe)",
    "rtlo": "right-to-left override character in the file name",
    "exec_extension": "executable file extension",
    "in_temp": "located in a temporary folder",
    "in_appdata": "located in AppData",
    "in_downloads": "located in Downloads",
    "is_archive": "archive container",
}

PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi", ".msi"}
SCRIPT_EXTENSIONS = {".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
                     ".bat", ".cmd", ".hta"}
EXEC_EXTENSIONS = PE_EXTENSIONS | SCRIPT_EXTENSIONS | {".lnk", ".pif", ".jar"}
DECOY_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
                    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mov",
                    ".zip", ".rar", ".csv", ".html", ".htm", ".odt"}
ARCHIVE_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c",
                  b"\x1f\x8b", b"MSCF", b"BZh", b"\xfd7zXZ\x00")
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tgz", ".cab", ".bz2", ".xz", ".tar", ".iso"}

PACKER_SECTION_NAMES = {
    "upx0", "upx1", "upx2", "upx!", ".upx", "mpress1", "mpress2", ".mpress1", ".mpress2",
    ".aspack", ".adata", "aspack",
    ".petite", ".pec", "pec1", "pec2", ".nsp0", ".nsp1", ".nsp2", "nsp0", "nsp1", ".themida",
    ".winlice", ".vmp0", ".vmp1", ".vmp2", ".enigma1", ".enigma2", ".packed", ".rlpack",
    ".mew", "fsg!", ".yp", ".perplex", "kkrunchy", ".spack", ".ccg", ".boom",
}

SUSPICIOUS_APIS: dict[str, set[str]] = {
    "injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
                  "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "QueueUserAPC", "NtQueueApcThread",
                  "SetThreadContext", "NtCreateThreadEx", "RtlCreateUserThread", "VirtualProtectEx",
                  "NtWriteVirtualMemory", "NtMapViewOfSection"},
    "keylog": {"SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState", "AttachThreadInput",
               "GetForegroundWindow", "MapVirtualKey"},
    "crypto": {"CryptEncrypt", "CryptGenKey", "CryptDeriveKey", "CryptImportKey", "BCryptEncrypt",
               "BCryptGenerateSymmetricKey", "CryptAcquireContext", "BCryptImportKeyPair"},
    "network": {"InternetOpen", "InternetOpenUrl", "InternetConnect", "InternetReadFile",
                "URLDownloadToFile", "HttpSendRequest", "HttpOpenRequest", "WinHttpOpen",
                "WinHttpSendRequest", "WSAStartup", "WSASocket", "connect", "socket", "send", "recv"},
    "persistence": {"RegSetValueEx", "RegCreateKeyEx", "RegSetKeyValue", "CreateService",
                    "ChangeServiceConfig", "ChangeServiceConfig2", "SHSetValue"},
    "antidebug": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                  "ZwQueryInformationProcess", "NtSetInformationThread", "ZwSetInformationThread",
                  "OutputDebugString", "NtQuerySystemInformation"},
}

INSTALLER_MARKERS = (b"Nullsoft Install System", b"NullsoftInst", b"Inno Setup", b"InstallShield",
                     b"WiX Toolset", b"Windows Installer XML", b"7-Zip SFX", b"7zS.sfx",
                     b"Setup Factory", b"Advanced Installer", b"WinRAR SFX")

_B64_RE = re.compile(rb"[A-Za-z0-9+/]{120,}={0,2}")
# Inline images and fonts in web bundles (data:image/svg+xml;base64,...) are pictures, not hidden code.
_DATA_URI_MEDIA = re.compile(rb"data:(?:image|font|audio|video)/[\w.+-]+;base64,$|data:application/(?:x-)?font[\w.+-]*;base64,$",
                             re.I)


def _count_b64_blobs(text: bytes) -> int:
    """Long base64 runs that could carry a payload.

    Skipped: inline media data URIs, and runs without both upper and lower case letters (lookup tables such as
    font metrics in minified bundles). Encoded commands and embedded binaries always mix the two cases.
    """
    n = 0
    for m in _B64_RE.finditer(text):
        blob = m.group()
        if _DATA_URI_MEDIA.search(text[max(0, m.start() - 60):m.start()]):
            continue
        if not (re.search(rb"[a-z]", blob) and re.search(rb"[A-Z]", blob)):
            continue
        n += 1
    return n
_OBF_PATTERNS = [re.compile(p, re.I) for p in (
    rb"\[char\]\s*\d{2,3}", rb"chr[w$]?\s*\(\s*\d{2,3}\s*\)", rb"fromcharcode", rb"-join\s*\(",
    rb"'\s*\+\s*'", rb'"\s*\+\s*"', rb"\$env:\w+\[\d+\]", rb"-bxor", rb"\[convert\]::frombase64string",
    rb"strreverse", rb"replace\(\s*['\"].['\"]", rb"\^[a-z]\^", rb"`[a-z]`",
)]
_DOWNLOAD_RE = re.compile(
    rb"(downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|net\.webclient|"
    rb"msxml2\.xmlhttp|winhttp\.winhttprequest|bitsadmin|start-bitstransfer|urlcache|"
    rb"urldownloadtofile|\bcurl(\.exe)?\s+-|\bwget\s+http)", re.I)
_EXEC_RE = re.compile(
    rb"(\biex\b|invoke-expression|start-process|\.run\s*\(?|shellexecute|\bcmd(\.exe)?\s+/c|"
    rb"wscript\.shell|\beval\s*\(|rundll32|regsvr32|mshta|\bexecute\s*\(|invoke-item)", re.I)
_HIDDEN_RE = re.compile(
    rb"(-w(indowstyle)?\s+h(idden)?\b|windowstyle\s*=?\s*['\"]?hidden|\.run\s*\(?[^\r\n]{0,200},\s*0\s*[,)]|"
    rb"createnowindow\s*=\s*\$?true|-noni\w*\s)", re.I)
_ENCODED_RE = re.compile(rb"\s-e(nc(odedcommand)?|c)?\s+[A-Za-z0-9+/]{40,}", re.I)

RTLO = "\u202e"


class FeatureDict(dict):
    """dict[str, float] plus a ``meta`` dict of human-readable strings."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.meta: dict[str, object] = {}


# ----------------------------------------------------------------------------- helpers
def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0-8)."""
    n = len(data)
    if not n:
        return 0.0
    if _np is not None:
        counts = _np.bincount(_np.frombuffer(data, dtype=_np.uint8), minlength=256)
        p = counts[counts > 0] / n
        return float(-(p * _np.log2(p)).sum())
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def classify_location(path: str | os.PathLike | None) -> str:
    """Coarse location class: system | program_files | temp | downloads | appdata | user | other."""
    if not path:
        return "other"
    p = str(path).replace("/", "\\").lower()
    sysroot = os.environ.get("SystemRoot", "C:\\Windows").lower().rstrip("\\")
    if p.startswith(sysroot + "\\") or re.match(r"^[a-z]:\\windows\\", p):
        return "system"
    if re.match(r"^[a-z]:\\program files( \(x86\))?\\", p) or "\\programdata\\microsoft\\windows defender\\" in p:
        return "program_files"
    if "\\temp\\" in p or "\\tmp\\" in p:
        return "temp"
    if "\\downloads\\" in p:
        return "downloads"
    if "\\appdata\\" in p:
        return "appdata"
    if "\\users\\" in p:
        return "user"
    return "other"


def _location_features(path: str) -> dict[str, float]:
    p = str(path).replace("/", "\\").lower()
    loc = classify_location(path)
    return {
        "in_temp": float("\\temp\\" in p or "\\tmp\\" in p),
        "in_appdata": float("\\appdata\\" in p),
        "in_downloads": float("\\downloads\\" in p),
        "in_system": float(loc == "system"),
        "in_program_files": float(loc == "program_files"),
    }


def _name_features(path: str) -> dict[str, float]:
    name = os.path.basename(str(path))
    lower = name.lower()
    parts = lower.split(".")
    final_ext = "." + parts[-1] if len(parts) > 1 else ""
    double = 0.0
    if len(parts) >= 3:
        inner = "." + parts[-2]
        if inner in DECOY_EXTENSIONS and final_ext in EXEC_EXTENSIONS:
            double = 1.0
    # many spaces before the real extension ("invoice.pdf            .exe") is the same trick
    if final_ext in EXEC_EXTENSIONS and re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\s{3,}\.", lower):
        double = 1.0
    return {
        "double_extension": double,
        "rtlo": float(RTLO in name),
        "exec_extension": float(final_ext in EXEC_EXTENSIONS),
    }


def _read_bounded(path: str, max_bytes: int) -> tuple[bytes, int]:
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        data = fh.read(max(0, min(size, max_bytes)))
    return data, size


# ----------------------------------------------------------------------------- PE
def _norm_api(name: str) -> str:
    if len(name) > 3 and name[-1] in "AW" and name[-2].islower():
        return name[:-1]
    return name


def _pe_features(data: bytes, file_size: int, feats: FeatureDict) -> None:
    feats["is_pe"] = 0.0
    feats["pe_corrupt"] = 0.0
    if len(data) < 64 or data[:2] != b"MZ":
        return
    if _pefile is None:  # pragma: no cover
        feats["pe_corrupt"] = 1.0
        return
    try:
        pe = _pefile.PE(data=data, fast_load=True)
    except Exception:
        feats["pe_corrupt"] = 1.0
        return
    try:
        _pe_details(pe, data, file_size, feats)
    except Exception:  # partial info is still useful; flag the parse problem
        feats["pe_corrupt"] = 1.0
    # No pe.close(): the PE was parsed from bytes (no file handle or mmap to release), and close()
    # runs a full gc.collect() each time, which cost ~10 ms per executable.


def _pe_details(pe, data: bytes, file_size: int, feats: FeatureDict) -> None:
    feats["is_pe"] = 1.0
    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER
    feats["is_dll"] = float(bool(fh.Characteristics & 0x2000))
    sections = list(pe.sections)[:MAX_SECTIONS_ANALYZED]
    feats["num_sections"] = float(len(pe.sections))

    ep = int(oh.AddressOfEntryPoint)
    max_ent, max_name = 0.0, ""
    ew = packer = 0
    ep_index = -1
    packer_names: list[str] = []
    end_of_image = 0
    for i, s in enumerate(sections):
        name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        raw_off, raw_size = int(s.PointerToRawData), int(s.SizeOfRawData)
        end_of_image = max(end_of_image, raw_off + raw_size)
        chunk = data[raw_off:raw_off + raw_size] if raw_off < len(data) else b""
        if len(chunk) >= 256:
            ent = shannon_entropy(chunk)
            if ent > max_ent:
                max_ent, max_name = ent, name
        ch = int(s.Characteristics)
        if ch & 0x20000000 and ch & 0x80000000:
            ew += 1
        if name.lower() in PACKER_SECTION_NAMES:
            packer += 1
            packer_names.append(name)
        va, vsize = int(s.VirtualAddress), max(int(s.Misc_VirtualSize), raw_size)
        if va <= ep < va + vsize:
            ep_index = i
    _packer_identity(pe, data, sections, ep_index, feats)
    feats["max_section_entropy"] = round(max_ent, 4)
    feats.meta["max_entropy_section"] = max_name
    feats["exec_writable_sections"] = float(ew)
    feats["packer_sections"] = float(packer)
    feats.meta["packer_section_names"] = packer_names
    if sections and ep:
        feats["ep_outside_first_section"] = float(ep_index != 0)
        feats["ep_in_last_section"] = float(len(sections) > 1 and ep_index == len(sections) - 1)
    else:
        feats["ep_outside_first_section"] = 0.0
        feats["ep_in_last_section"] = 0.0

    # Overlay: bytes after the last section's raw data (excluding the certificate table, which
    # legitimately sits there).
    sec_dir = oh.DATA_DIRECTORY[4] if len(oh.DATA_DIRECTORY) > 4 else None
    sec_off = int(sec_dir.VirtualAddress) if sec_dir else 0
    sec_size = int(sec_dir.Size) if sec_dir else 0
    signed = bool(sec_off and sec_size and sec_off + 8 <= file_size)
    # Presence of a certificate table proves nothing (anyone can append one, with any name in it).
    # ``is_signed``/``signer_microsoft`` are only set from a *verified* result in ``extract``.
    feats["cert_present"] = float(signed)
    feats["is_signed"] = 0.0
    feats["signer_microsoft"] = 0.0
    overlay = max(0, file_size - end_of_image) if end_of_image else 0
    if signed and sec_off >= end_of_image:
        overlay = max(0, overlay - sec_size)
    feats["overlay_size"] = float(overlay)
    feats["overlay_ratio"] = round(overlay / file_size, 4) if file_size else 0.0

    ts = int(fh.TimeDateStamp)
    now = time.time()
    feats["timestamp_anomaly"] = float(ts == 0 or ts > now + 86400 or ts < 788918400)  # < 1995

    res_dir = oh.DATA_DIRECTORY[2] if len(oh.DATA_DIRECTORY) > 2 else None
    res_size = int(res_dir.Size) if res_dir else 0
    feats["resource_ratio"] = round(min(1.0, res_size / file_size), 4) if file_size else 0.0
    feats["resource_heavy"] = float(feats["resource_ratio"] > 0.5)
    clr = oh.DATA_DIRECTORY[14] if len(oh.DATA_DIRECTORY) > 14 else None
    feats["is_dotnet"] = float(bool(clr and clr.VirtualAddress and clr.Size))

    # Imports (bounded)
    counts = {k: set() for k in SUSPICIOUS_APIS}
    n_imports = 0
    try:
        pe.parse_data_directories(directories=[_pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])[:512]:
            for imp in entry.imports:
                n_imports += 1
                if n_imports > MAX_IMPORTS_ANALYZED:
                    break
                if not imp.name:
                    continue
                nm = _norm_api(imp.name.decode("latin-1", "replace"))
                for cat, apis in SUSPICIOUS_APIS.items():
                    if nm in apis:
                        counts[cat].add(nm)
    except Exception:
        feats["pe_corrupt"] = 1.0
    feats["imports_count"] = float(n_imports)
    feats["imports_log"] = round(math.log10(1 + n_imports), 4)
    for cat, found in counts.items():
        feats[f"api_{cat}"] = float(len(found))
    feats.meta["suspicious_apis"] = {k: sorted(v) for k, v in counts.items() if v}


# Packer fingerprints: section names (lower case) -> packer, plus byte markers near the headers.
PACKER_BY_SECTION = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".upx": "UPX", "upx!": "UPX",
    "mpress1": "MPRESS", "mpress2": "MPRESS", ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".aspack": "ASPack", ".adata": "ASPack", "aspack": "ASPack",
    ".petite": "Petite", "pec1": "PECompact", "pec2": "PECompact", ".pec": "PECompact",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack", "nsp0": "NsPack", "nsp1": "NsPack",
    ".themida": "Themida", ".winlice": "WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect",
    ".vmp2": "VMProtect", ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    ".rlpack": "RLPack", ".mew": "MEW", "fsg!": "FSG", ".yp": "Yoda's Protector", "kkrunchy": "kkrunchy",
    ".spack": "Simple Pack", ".perplex": "Perplex",
}


def _packer_identity(pe, data: bytes, sections, ep_index: int, feats: FeatureDict) -> None:
    """Name the packer (signal only; the engine never unpacks) and flag run-time unpacking layouts."""
    names = [s.Name.rstrip(b"\x00").decode("latin-1", "replace").lower() for s in sections]
    found = [PACKER_BY_SECTION[n] for n in names if n in PACKER_BY_SECTION]
    head = data[:0x1000]
    if not found and b"UPX!" in head and any(n.startswith("upx") for n in names):
        found = ["UPX"]
    if not found and b"UPX!" in head and len(sections) >= 2 and int(sections[0].SizeOfRawData) == 0:
        found = ["UPX (renamed sections)"]
    feats.meta["packer"] = found[0] if found else ""
    # an executable section with no bytes on disk but a large size in memory is filled at run time
    empty_exec = 0
    for s in sections:
        if int(s.SizeOfRawData) == 0 and int(s.Misc_VirtualSize) >= 0x1000 and int(s.Characteristics) & 0x20000000:
            empty_exec += 1
    feats["runtime_unpack_layout"] = float(bool(empty_exec) and 0 <= ep_index < len(sections)
                                           and int(sections[ep_index].SizeOfRawData) > 0)


# ----------------------------------------------------------------------------- scripts
def _looks_like_script(path: str, data: bytes) -> bool:
    ext = os.path.splitext(path)[1].lower()
    if ext in SCRIPT_EXTENSIONS:
        return True
    return data[:2] == b"#!" and b"powershell" in data[:200].lower()


def _script_features(data: bytes, feats: FeatureDict) -> None:
    text = data[:SCRIPT_TEXT_LIMIT]
    if text.startswith(b"\xff\xfe") or text.startswith(b"\xfe\xff"):
        try:
            text = text.decode("utf-16").encode("utf-8", "replace")
        except Exception:
            pass
    lower = text.lower()
    feats["b64_blobs"] = float(min(20, _count_b64_blobs(text)))
    words = max(1, len(lower.split()))
    obf_hits = sum(len(p.findall(lower)) for p in _OBF_PATTERNS)
    feats["obfuscation_ratio"] = round(min(1.0, obf_hits * 8.0 / words), 4)
    dl = bool(_DOWNLOAD_RE.search(lower))
    ex = bool(_EXEC_RE.search(lower))
    feats["download_exec"] = float(dl and ex)
    feats["download_only"] = float(dl and not ex)
    feats["hidden_window"] = float(bool(_HIDDEN_RE.search(lower)))
    feats["encoded_command"] = float(bool(_ENCODED_RE.search(text)))
    lines = text.splitlines() or [b""]
    feats["long_line_ratio"] = round(sum(1 for ln in lines if len(ln) > 1000) / len(lines), 4)


# ----------------------------------------------------------------------------- public API
def extract(path: str | os.PathLike, max_bytes: int = DEFAULT_MAX_BYTES, *,
            data: bytes | None = None, file_size: int | None = None,
            verify_signature: bool = True) -> FeatureDict:
    """Extract static features from ``path``.

    ``data``/``file_size`` may be supplied by a caller that already read the file (the pipeline),
    otherwise at most ``max_bytes`` are read. Never raises for unreadable/corrupt content: on I/O
    failure the returned dict contains ``read_error = 1`` and only name/location features.

    When a PE carries a certificate table and ``verify_signature`` is true, the signature is checked
    with WinVerifyTrust (:mod:`.trust`, cached). ``is_signed``/``signer_microsoft`` are set only from a
    verified result; ``signature_invalid`` is set when a certificate is present but fails verification.
    Pass ``verify_signature=False`` for content that is not the file at ``path`` (archive members).
    """
    path = str(path)
    feats = FeatureDict()
    feats.update(_name_features(path))
    feats.update(_location_features(path))
    if data is None:
        try:
            data, file_size = _read_bounded(path, max_bytes)
        except OSError as exc:
            feats["read_error"] = 1.0
            feats.meta["error"] = str(exc)
            return feats
    else:
        data = data[:max_bytes]
    if file_size is None:
        file_size = len(data)
    feats["size"] = float(file_size)
    feats["size_log"] = round(math.log10(1 + file_size), 4)
    feats["entropy"] = round(shannon_entropy(data), 4)
    feats["truncated"] = float(file_size > len(data))

    ext = os.path.splitext(path)[1].lower()
    feats["is_archive"] = float(any(data.startswith(m) for m in ARCHIVE_MAGICS) or ext in ARCHIVE_EXTENSIONS)

    _pe_features(data, file_size, feats)
    if not feats["is_pe"]:
        feats.setdefault("max_section_entropy", 0.0)
    if feats.get("cert_present"):
        if verify_signature:
            apply_trust(feats, _trust.check(path))
        else:
            feats.meta["signature"] = "Signature not checked (file inside an archive)"
    head = data[: 4 * 1024 * 1024]
    feats["installer_markers"] = float(any(m in head for m in INSTALLER_MARKERS) or ext == ".msi")

    is_script = (not feats["is_pe"]) and _looks_like_script(path, data)
    feats["is_script"] = float(is_script)
    if is_script:
        _script_features(data, feats)

    # make sure every documented feature exists (0.0 = absent / not applicable)
    for name in FEATURE_NAMES:
        feats.setdefault(name, 0.0)
    return feats


def apply_trust(feats: FeatureDict, t) -> None:
    """Set the signature features from a :class:`trust.Trust` result."""
    feats["is_signed"] = float(t.verified)
    feats["signer_microsoft"] = float(t.verified and t.microsoft)
    feats["signature_invalid"] = float(t.status == "invalid")
    feats.meta["signature"] = t.describe()
    feats.meta["signer"] = t.signer if t.verified else ""
    feats.meta["signature_method"] = t.method


def file_kind(feats: dict) -> str:
    if feats.get("is_pe"):
        return "pe"
    if feats.get("is_script"):
        return "script"
    if feats.get("is_lnk"):
        return "lnk"
    if feats.get("is_pdf"):
        return "pdf"
    if feats.get("is_document"):
        return "document"
    if feats.get("is_archive"):
        return "archive"
    return "data"


__all__ = ["extract", "shannon_entropy", "classify_location", "file_kind", "FeatureDict",
           "FEATURE_NAMES", "FEATURE_LABELS"]
