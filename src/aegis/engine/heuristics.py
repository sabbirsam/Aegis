"""Heuristic layer: weighted, explainable rules over static features.

Each rule contributes ``WEIGHTS[key]`` points (scaled for count-based rules) and a human-readable
reason. Safeguards (signatures, installer frameworks, normal import tables...) subtract points. The
final score is clamped to 0-100. Weights live in one dict so they can be tuned (or overridden via
``settings["engine"]["heuristic_weights"]``) without touching code.
"""
from __future__ import annotations

from ..models import LayerResult
from .features import file_kind

HIT_THRESHOLD = 50.0

WEIGHTS: dict[str, float] = {
    # PE structure
    "high_section_entropy": 22.0,     # max section entropy >= 7.2
    "very_high_entropy": 8.0,         # whole-file entropy >= 7.6 (executables only)
    "packer_sections": 20.0,
    "exec_writable": 15.0,
    "ep_outside_first": 8.0,
    "ep_in_last": 6.0,
    "few_imports": 12.0,              # < 6 imports in a non-.NET PE
    "pe_corrupt": 8.0,
    "large_overlay": 8.0,             # unsigned with > 30 % overlay
    "timestamp_anomaly": 3.0,
    # imports (per distinct API, capped)
    "api_injection": 7.0,
    "api_keylog": 6.0,
    "api_antidebug": 3.0,
    "api_persistence": 3.0,
    "api_crypto": 2.0,
    "api_network": 2.0,
    "combo_inject_net": 10.0,         # injection + network APIs together
    "combo_keylog_net": 8.0,
    # scripts
    "download_exec": 35.0,
    "download_only": 10.0,
    "combo_cradle": 15.0,             # download-and-execute in a hidden/encoded invocation
    "hidden_window": 12.0,
    "encoded_command": 22.0,
    "b64_blobs": 6.0,                 # per blob, capped
    "obfuscation": 25.0,              # scaled by obfuscation ratio
    "long_lines": 8.0,
    # file name / location
    "double_extension": 30.0,
    "rtlo": 40.0,
    "exec_in_temp_or_downloads": 5.0,
    "signature_invalid": 10.0,        # certificate present but fails verification (tampered/forged)
    "packer_identified": 6.0,         # a named packer/protector (on top of packer_sections)
    "runtime_unpack": 8.0,            # empty executable section filled at run time
    # content analysis signals (documents, PDF, LNK, decoded scripts, archives, YARA heuristics)
    "doc_macros": 5.0,
    "doc_autoexec": 15.0,
    "doc_macro_suspicious": 6.0,      # per suspicious keyword, capped
    "doc_autoexec_shell": 25.0,       # auto-run macro that also starts programs / downloads
    "doc_dde": 45.0,
    "doc_embedded_exec": 45.0,
    "doc_ole_object": 8.0,
    "doc_equation": 60.0,
    "doc_remote_template": 25.0,
    "doc_remote_exploit": 80.0,       # mhtml:/ms-msdt/"!" external links (Follina-style)
    "pdf_javascript": 20.0,
    "pdf_autoaction": 10.0,
    "pdf_launch": 35.0,
    "pdf_embedded_file": 12.0,
    "lnk_lolbin": 25.0,
    "lnk_download": 30.0,
    "lnk_encoded": 25.0,
    "lnk_hidden": 10.0,
    "lnk_padding": 15.0,
    "lnk_decoy_icon": 10.0,
    "decoded_payload": 15.0,          # deobfuscation revealed hidden commands
    "archive_encrypted_exec": 80.0,   # alone reaches SUSPICIOUS (archives have no ML segment)
    "archive_bomb": 80.0,
    "yara": 1.0,                      # multiplied by the rule's own score
    # safeguards (negative)
    "signed": -25.0,
    "signed_microsoft": -15.0,
    "installer": -15.0,
    "rich_imports": -8.0,             # > 150 imports and normal entropy
    "dotnet": -4.0,
}

CAPS = {"api_injection": 25.0, "api_keylog": 18.0, "api_antidebug": 9.0, "api_persistence": 9.0,
        "api_crypto": 6.0, "api_network": 6.0, "b64_blobs": 18.0, "doc_macro_suspicious": 24.0, "yara": 60.0}


def _weights(settings) -> dict[str, float]:
    w = dict(WEIGHTS)
    over = None
    try:
        if settings is not None:
            over = settings.get("engine", {}).get("heuristic_weights") if isinstance(settings, dict) \
                else settings.get("engine.heuristic_weights")
    except Exception:
        over = None
    if isinstance(over, dict):
        w.update({k: float(v) for k, v in over.items() if k in w})
    return w


def analyze(feats: dict, settings=None) -> LayerResult:
    """Score ``feats`` (from :func:`features.extract`) and explain the score."""
    w = _weights(settings)
    meta = getattr(feats, "meta", {}) or {}
    f = lambda k: float(feats.get(k, 0.0) or 0.0)  # noqa: E731
    score = 0.0
    reasons: list[str] = []
    safeguards: list[str] = []
    tags: list[str] = []

    def add(key: str, text: str, mult: float = 1.0, tag: str | None = None) -> None:
        nonlocal score
        pts = w[key] * mult
        if key in CAPS:
            pts = min(pts, CAPS[key])
        if pts == 0:
            return
        score += pts
        (reasons if pts > 0 else safeguards).append(f"{text} ({pts:+.0f})")
        if tag and pts > 0:
            tags.append(tag)

    kind = file_kind(feats)

    if feats.get("read_error"):
        return LayerResult(name="heuristic", score=0.0, hit=False, detail="unreadable",
                           reasons=["File could not be read for heuristic analysis"])

    # ---- file name tricks (any file type)
    if f("rtlo"):
        add("rtlo", "File name contains a right-to-left override character that disguises its real extension",
            tag="Deceptive")
    if f("double_extension"):
        add("double_extension", "Deceptive double extension (looks like a document but is executable)",
            tag="Deceptive")

    if kind == "pe":
        mse = f("max_section_entropy")
        if mse >= 7.2:
            sec = meta.get("max_entropy_section") or "?"
            add("high_section_entropy", f"High entropy ({mse:.1f}) in section {sec} suggests packing or encryption",
                tag="Packed")
        if f("entropy") >= 7.6:
            add("very_high_entropy", f"Whole-file entropy is very high ({f('entropy'):.1f})", tag="Packed")
        if f("packer_sections"):
            names = ", ".join(meta.get("packer_section_names", [])) or "known packer"
            add("packer_sections", f"Section names of an executable packer ({names})", tag="Packed")
        if f("exec_writable_sections"):
            add("exec_writable", f"{int(f('exec_writable_sections'))} section(s) are both writable and executable")
        if f("ep_in_last_section"):
            add("ep_in_last", "Entry point lies in the last section (typical of packers and file infectors)")
        elif f("ep_outside_first_section"):
            add("ep_outside_first", "Entry point is outside the first section")
        if f("imports_count") < 6 and not f("is_dotnet"):
            add("few_imports", f"Very small import table ({int(f('imports_count'))} functions) hides real behaviour",
                tag="Packed")
        if f("pe_corrupt"):
            add("pe_corrupt", "Malformed or truncated PE structure")
        if f("overlay_ratio") > 0.3 and not f("is_signed") and not f("installer_markers"):
            add("large_overlay", f"{f('overlay_ratio') * 100:.0f}% of the file is appended data (overlay)")
        if f("timestamp_anomaly"):
            add("timestamp_anomaly", "Implausible compile timestamp")
        apis = meta.get("suspicious_apis", {})
        labels = {"injection": "process-injection", "keylog": "keystroke-capture", "antidebug": "anti-debugging",
                  "persistence": "persistence", "crypto": "encryption", "network": "network/download"}
        for cat, label in labels.items():
            n = f(f"api_{cat}")
            if n:
                names = ", ".join(apis.get(cat, [])[:4])
                add(f"api_{cat}", f"Imports {int(n)} {label} API(s){': ' + names if names else ''}", mult=n,
                    tag={"injection": "Injector", "keylog": "Spy", "crypto": "Crypt"}.get(cat))
        if f("api_injection") and f("api_network"):
            add("combo_inject_net", "Combines process-injection with network APIs", tag="Injector")
        if f("api_keylog") >= 2 and f("api_network"):
            add("combo_keylog_net", "Combines keystroke capture with network APIs", tag="Spy")
        # safeguards
        if f("imports_count") > 150 and f("max_section_entropy") < 7.0:
            add("rich_imports", "Large, ordinary import table")
        if f("is_dotnet"):
            add("dotnet", ".NET assembly (entropy/import heuristics less reliable)")

    if kind == "script":
        if f("download_exec"):
            add("download_exec", "Script downloads content from the network and executes it", tag="Downloader")
        elif f("download_only"):
            add("download_only", "Script downloads content from the network", tag="Downloader")
        if f("encoded_command"):
            add("encoded_command", "Uses an encoded (base64) PowerShell command line", tag="Obfuscated")
        if f("hidden_window"):
            add("hidden_window", "Runs commands in a hidden window")
        if f("b64_blobs"):
            add("b64_blobs", f"Contains {int(f('b64_blobs'))} long base64 blob(s)", mult=f("b64_blobs"),
                tag="Obfuscated")
        if f("obfuscation_ratio") >= 0.15:
            add("obfuscation", f"String obfuscation techniques (ratio {f('obfuscation_ratio'):.2f})",
                mult=min(1.0, f("obfuscation_ratio") * 2), tag="Obfuscated")
        if f("download_exec") and (f("hidden_window") or f("encoded_command")):
            add("combo_cradle", "Hidden/encoded download-and-execute cradle", tag="Downloader")
        if f("long_line_ratio") > 0:
            add("long_lines", "Contains extremely long single lines of code")

    if kind == "pe":
        packer = str(meta.get("packer") or "")
        if packer:
            add("packer_identified", f"Packed with {packer} (compression or protection that hides the real code; "
                                     "also used by some legitimate tools)", tag="Packed")
        if f("runtime_unpack_layout"):
            add("runtime_unpack", "Has an empty executable section that is filled in memory at run time "
                                  "(self-unpacking layout)", tag="Packed")

    # ---- content-analysis signals from other engine modules (documents, PDF, LNK, scripts, YARA...)
    for sig in meta.get("signals", []) or []:
        key = sig.get("key")
        if key not in w:
            continue
        add(key, str(sig.get("text", key)), mult=float(sig.get("mult", 1.0)), tag=sig.get("tag"))

    if kind in ("pe", "script") and score > 0 and (f("in_temp") or f("in_downloads")):
        add("exec_in_temp_or_downloads", "Executable content located in a Temp/Downloads folder")

    # ---- generic safeguards
    if f("is_signed"):  # set only from a WinVerifyTrust-verified signature (engine/trust.py)
        signer = meta.get("signer") or "a trusted publisher"
        add("signed", f"Verified digital signature from {signer}")
        if f("signer_microsoft"):
            add("signed_microsoft", "Verified Microsoft signature")
    elif f("signature_invalid"):
        add("signature_invalid", "Has a code-signing certificate that fails verification (tampered or forged signature)",
            tag="Deceptive")
    if f("installer_markers"):
        add("installer", "Recognised installer framework (NSIS/Inno/MSI...) - packed data is expected")

    score = max(0.0, min(100.0, round(score, 1)))
    family = max(set(tags), key=tags.count) if tags else ("Generic" if score else "")
    detail = f"{kind}:{family}" if family else kind
    return LayerResult(name="heuristic", score=score, hit=score >= HIT_THRESHOLD, detail=detail,
                       reasons=reasons + [f"Safeguard: {s}" for s in safeguards])


__all__ = ["analyze", "WEIGHTS", "HIT_THRESHOLD"]
