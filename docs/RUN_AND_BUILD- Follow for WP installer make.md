# Aegis Shield: run, edit, test, build, install

Project folder: `C:\wamp64\www\REA\Projects-1`. All commands are PowerShell, run from that folder.

```powershell
cd C:\wamp64\www\REA\Projects-1
```

## 1. One-time setup

The project has its own virtual environment in `.venv`. If it is missing (new PC, or you deleted it):

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install fastapi "uvicorn[standard]" pywebview watchdog psutil numpy pefile cryptography httpx pytest pyinstaller
```

Python 3.11 or newer is required (built and tested on 3.12).

## 2. Run the app locally from source

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python -m aegis
```

This starts the engine, the local API (127.0.0.1 only) and the dashboard window. Close the window to exit.

Useful options:

| Command | What it does |
|---|---|
| `python -m aegis --no-window` | Engine and API only. The URL with the access token is printed. Open it in a browser. |
| `python -m aegis --port 8765` | Fixed port instead of a random one |
| `python -m aegis --scan C:\path\to\folder` | One-shot scan from the command line |
| `python -m aegis --headless` | Background protection with no window |
| `python -m aegis --selftest` | Built-in end-to-end check. Prints PASS or FAIL as JSON |

Run it as Administrator when you want to test firewall rule changes. Everything else works as a normal user.

Settings, the database, quarantine and updates are stored in `C:\ProgramData\AegisShield` (or `%LOCALAPPDATA%\AegisShield` without admin rights). To test in a clean sandbox, point it somewhere else:

```powershell
$env:AEGIS_DATA_DIR = "C:\temp\aegis-test"
```

## 3. After you change something

Do this loop after every edit.

**UI only (HTML, CSS, JS in `src\aegis\ui`).** No rebuild is needed. Preview with sample data:

```powershell
python -m http.server 18890 --bind 127.0.0.1 --directory src\aegis\ui
```

Then open `http://127.0.0.1:18890/index.html?mock=1`. Add `&state=attention` or `&state=threat` to see the other banner states. Hard refresh with Ctrl+F5, because browsers cache the scripts. Stop the server with Ctrl+C.

**Python code (anything in `src\aegis`, `data`, `tools`):**

```powershell
.\.venv\Scripts\python -m pytest -q          # full suite, about 20 seconds
$env:PYTHONPATH = "src"; .\.venv\Scripts\python -m aegis --selftest
```

Expected: `276 passed, 2 skipped` (the 2 skips are tests that read a literal EICAR file, which Windows Defender blocks) and `"result": "PASS"`.

Run one test file while working: `.\.venv\Scripts\python -m pytest tests\test_engine_verdict.py -q`.

**Detection rules or the ML model:**
- Rules live in `data\rules\*.json`. Edit, then re-run the tests.
- Retrain the model with `.\.venv\Scripts\python tools\train_model.py`. The shipped model is trained on synthetic data only. To train on real labelled data use `--csv` (the format is documented at the top of the script).

**Testing detection safely.** Use only the EICAR test string or the project's built-in self-test rules. Never put real malware on this machine. Windows Defender may block or delete a literal EICAR file. That is expected, and the tests build EICAR in memory for that reason.

## 4. Build the Windows software

```powershell
powershell -ExecutionPolicy Bypass -File build\build.ps1
```

This runs the tests, packages with PyInstaller, then starts the built exe with `--selftest` and requires PASS. Result:

```
dist\AegisShield\AegisShield.exe      (one-folder build, about 75 MB)
```

Flags: `-SkipTests` skips pytest. `-Installer` also builds a Setup.exe if Inno Setup is installed.

Always rebuild after any change to the code, rules, models or UI. The exe contains a copy of them, so edits do not show up in an old build.

## 5. Make an installer (Setup.exe) for other PCs

1. Install Inno Setup 6 once: `winget install JRSoftware.InnoSetup`
2. Build:

```powershell
powershell -ExecutionPolicy Bypass -File build\build.ps1 -Installer
```

Output: `dist\installer\AegisShield-Setup-0.1.0.exe`. To change the version, edit `AppVersion` in `build\installer.iss` and `__version__` in `src\aegis\__init__.py`.

The installer:
- installs to `C:\Program Files\AegisShield` (needs admin)
- adds a Start menu entry, with optional desktop shortcut
- has an optional "start when I sign in" task, which is needed for real-time protection after a reboot
- is removable from Windows Settings, Apps

**Installing on another PC:** copy `AegisShield-Setup-0.1.0.exe` over and run it. No Python is needed on the target PC. The app needs the Microsoft Edge WebView2 runtime for its window. It is built into Windows 11 and most updated Windows 10 installs. If the window does not open, install WebView2 from Microsoft. The app falls back to your default browser if it is missing.

Without Inno Setup you can still ship the folder: zip `dist\AegisShield` and run `AegisShield.exe` from the unzipped folder.

## 6. Before you give it to anyone

- **Code signing.** The exe and installer are unsigned. Windows SmartScreen will warn, and other antivirus products often flag unsigned PyInstaller programs. Sign both with a code-signing certificate using `signtool sign` before sharing.
- **Update signing key.** The dev key is at `C:\Users\HP\.aegis-dev\update_private.pem`. Back it up. Before a public release create a production key with `tools\gen_signing_key.py` and replace `data\keys\update_pubkey.pem`. Details are in `docs\UPDATES.md`.
- **Read `docs\LIMITATIONS.md`.** This is not a replacement for a commercial antivirus. The ML model is a bootstrap model trained on synthetic data, there is no kernel driver, and it has not been tested against live malware.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| `No module named aegis` | Set `$env:PYTHONPATH = "src"` first, in the same PowerShell window |
| UI changes do not appear | Ctrl+F5. If using the exe, rebuild |
| `dist\AegisShield\AegisShield.exe` disappears | Windows Defender removed the unsigned exe. Add `dist` to Defender exclusions on your dev machine, or sign the build, then rebuild |
| Window does not open | Install the WebView2 runtime, or run with `--no-window` and open the printed URL |
| Port already in use | Use `--port` with a free port |
| Firewall changes fail with `needs_admin` | Start the app from an elevated PowerShell |
| Tests fail on a file in `tmp` | Defender may have blocked a test file. Re-run, or exclude the temp test folder |
| App says "Attention needed" on a fresh install | Expected until an update server is configured and signatures are updated, or an offline update bundle is imported from the Updates screen |

## 8. Where things are

| Path | What |
|---|---|
| `src\aegis\engine` | Scanning, signatures, heuristics, ML, verdicts |
| `src\aegis\protection` | Real-time, ransomware, behaviour, web, firewall |
| `src\aegis\api\app.py` | Local API the dashboard talks to |
| `src\aegis\ui` | Dashboard (plain HTML, CSS, JS) |
| `data\rules`, `data\models` | Detection rules, ML model |
| `docs\` | Architecture, security modules, testing, limitations, research |
| `build\` | PyInstaller spec, build script, installer script |
| `graphify-out\` | Code map from Graphify (optional, regenerate with `graphify update .`) |
