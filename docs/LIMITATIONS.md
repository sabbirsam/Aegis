# Limitations (honest list)

Aegis Shield 0.1.0 is a prototype. It is **not a replacement for a commercial antivirus** and has **never been tested
against live malware** (development used only a project self-test signature, in-memory EICAR builds and benign fixtures).

- **ML is a bootstrap.** The bundled model is trained on synthetic data (`data/models/aegis_model.json` says so, with
  metrics). It is a plausibility layer, not a measured detector. No false-positive or detection rates against real corpora exist.
- **Static analysis only; no pre-execution blocking.** There is no kernel driver or minifilter. Real-time scanning reacts
  after a file is written, and "on execute" is poll-based (about 2 s), so a program can start before it is judged.
- **No code-signing trust.** There is no WinVerifyTrust/Authenticode check, so signed vendor binaries are not recognized as
  such beyond path and heuristic safeguards. Expect false positives on unusual but legitimate tools.
- **Archives are not unpacked.** A threat inside a zip/rar is seen only when extracted (the setting `scan.scan_archives` is
  accepted but unused).
- **Signature set is tiny.** The bundled rules are a self-test marker, one hacktool pattern and examples; real protection
  needs signed updates from a source you run and maintain.
- **Behavior and ransomware monitors are heuristic and user-mode.** No ETW consumer, no API hooking, writer attribution is
  best effort. Alert-only by default.
- **Firewall.** `netsh` output is parsed in English; rule listing is incomplete on localized Windows. Rule changes need
  admin. It observes connections but cannot block them itself.
- **No cloud AI by default** (and no cloud lookups). Cloud features are interfaces that stay off unless explicitly enabled and wired.
- **No tray app or Windows service.** Protection stops when the app exits, and closing the window ends the process.
- **Single user session, single instance.** No multi-user or central management.
- **Packaging.** The exe is unsigned PyInstaller output: SmartScreen warnings and false positives from other antivirus
  products are likely (on the dev machine a freshly built exe was once deleted by the host's protection and rebuilt). The
  WebView2 window was not exercised in automated tests (the UI was checked in a browser against the real API; the exe was
  checked headless).
- **Windows only**, tested on Windows 11 with Python 3.12. Tests that need the literal EICAR file skip when the host
  antivirus blocks it.
- **Schedules** keep one weekday per weekly item (the first selected day).
- **Signature-update staleness** warnings only appear when an update server URL is configured.

## Roadmap
1. WinVerifyTrust/Authenticode and catalog checks to cut false positives.
2. Minifilter driver (WDK) for pre-execution and pre-write blocking, with a signed driver.
3. ETW consumer (process, file, network, PowerShell/AMSI) replacing polling.
4. Archive unpacking with depth/size/ratio limits (zip-bomb safe), then OLE/OOXML macro and script deobfuscation.
5. YARA integration alongside the JSON rule format.
6. A real training corpus pipeline: collection, labeling, reproducible training, calibration, evaluation reports,
   scheduled retraining, signed model releases.
7. ONNX runtime or compact gradient-boosted models once there is data worth it.
8. Signed installer and update channel infrastructure.
9. Tray app plus Windows service split (service for protection, least-privilege UI process).
10. Localized netsh handling via PowerShell `NetSecurity` cmdlets or the Windows Filtering Platform API.

## Added in 0.2.0
- **External drives:** new USB sticks and external disks are scanned when connected, and programs started from them
  are held until the scan ends. Without a kernel driver, other programs can still open files on the drive during the
  scan. Drives already connected when Aegis starts are listed, not scanned automatically.
- **Exclusions** now apply to every layer (scans, real-time, behaviour, ransomware guard). An excluded folder or drive
  is not protected at all; excluding the Windows drive switches off most protection.
- **Trusted sites** are never checked or warned about, including their subdomains. Downloads from them are still scanned.
- **Archives:** ZIP, 7z, TAR, gzip, bzip2, xz and CAB (stored/MSZIP) are opened; RAR, ISO and CAB LZX are not.
  Encrypted archives cannot be inspected (flagged as suspicious when they hold programs).
- **Documents, PDFs, shortcuts and archives** have no ML model: without a signature, hash or high-confidence YARA match
  they are at most "suspicious". Excel 4 (XLM) macros and OneNote files are not analysed.
- **Behaviour protection** asks before containing (`ask`) until it has been tested on real PCs.
