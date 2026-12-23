# Install and run

## A. From source (Python 3.11+, tested on 3.12)
```powershell
cd C:\wamp64\www\REA\Projects-1
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install fastapi uvicorn pywebview watchdog psutil numpy pefile cryptography
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m aegis
```
`pywebview` uses Microsoft Edge WebView2 (preinstalled on Windows 11). If it is missing or fails, Aegis opens your
default browser at the same local URL instead. `--no-window` prints the URL (it contains a per-launch token; do not share it).

Data lives in `%ProgramData%\AegisShield` (settings, SQLite db, quarantine vault, updates) or, if that is not writable,
`%LOCALAPPDATA%\AegisShield`. Override with the `AEGIS_DATA_DIR` environment variable. Only one instance runs at a time.

## B. Portable exe
Run `dist\AegisShield\AegisShield.exe` (keep the `_internal` folder next to it). Same switches as above.
The exe is unsigned, so SmartScreen and some antivirus engines may warn; see docs/LIMITATIONS.md.

## C. Installer (Inno Setup)
1. `build\build.ps1` (produces the exe folder).
2. Install Inno Setup 6, then `iscc build\installer.iss` -> `dist\installer\AegisShield-Setup-0.1.0.exe`.
The installer copies to Program Files, adds Start Menu entries and an optional sign-in autostart. Uninstall keeps your
data folder. Inno Setup is not needed for anything else.

## Real-time protection
It runs while the app runs. Closing the window exits the app (there is no tray or background service yet), so enable
the autostart task and keep the window minimized if you want continuous protection.

## First run checklist
Overview should read "Protected"; run a Quick scan; open Settings to review exclusions; optionally set
`update.manifest_url` (https only) to receive signed updates, or import a bundle on the Updates page.
