# Aegis Shield

An independent, clean-room antivirus for Windows written in Python. No account, no activation key, no
cloud requirement. Local signatures, heuristics and a small local ML model feed one verdict engine;
real-time, ransomware, behavior, web and firewall modules sit on top; a local dashboard (HTML/JS in a
native WebView2 window) drives everything through a loopback-only API.

> Status: v0.2.0 prototype. It has never been tested against live malware and is not a replacement for a
> commercial antivirus. Read [docs/LIMITATIONS.md](docs/LIMITATIONS.md) before relying on it.

## Install on Windows

The ready-made installer is in this repository at **`dist/installer/AegisShield-Setup-0.2.0.exe`**.

### Option A: download the installer directly (easiest)

1. Open [`dist/installer/AegisShield-Setup-0.2.0.exe`](dist/installer/AegisShield-Setup-0.2.0.exe) on GitHub and
   click **Download raw file** (or get it from the [Releases page](https://github.com/sabbirsam/Aegis/releases)
   if a release is published).
2. Double-click it and follow the setup. It installs to `C:\Program Files\AegisShield` and asks for administrator
   permission. Windows SmartScreen may warn because the installer is not code-signed yet: click
   **More info → Run anyway**.
3. Start **Aegis Shield** from the Start menu.

Upgrading: run the newer installer over the old one. Settings, exclusions and quarantine are kept.

### Option B: clone, then install

```powershell
git clone https://github.com/sabbirsam/Aegis.git
cd Aegis
.\dist\installer\AegisShield-Setup-0.2.0.exe       # run the included installer
```

Or run the portable app without installing: `.\dist\AegisShield\AegisShield.exe`.

### Option C: build the installer yourself

Needs Windows 10/11, [Python 3.11+](https://www.python.org/downloads/) (built on 3.12), Git, and
[Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup`).

```powershell
git clone https://github.com/sabbirsam/Aegis.git
cd Aegis
python -m venv .venv
.\.venv\Scripts\python -m pip install -e . pytest pyinstaller
powershell -ExecutionPolicy Bypass -File build\build.ps1 -Installer
```

The build runs the tests, packages the app and compiles the installer. When it finishes:

| What | Where |
|---|---|
| Installer to run | `dist\installer\AegisShield-Setup-0.2.0.exe` |
| Portable app (no install) | `dist\AegisShield\AegisShield.exe` |
| Browser extension (load unpacked in Chrome/Edge) | `dist\AegisShield\extension` (same as `extension\` in the repo) |

Double-click the installer in `dist\installer\` to install. Without Inno Setup the build still makes the portable
app in `dist\AegisShield\` and only skips the installer step.

### Publishing a release (maintainers)

After building, commit the updated `dist\` folder so the download and clone options get the new installer
(optionally also create a GitHub release with the installer attached). Keep only the latest installer or two in
`dist\installer\` so the repository does not grow with every version (GitHub rejects files over 100 MB). The
version comes from `src/aegis/__init__.py`, `pyproject.toml` and `build/installer.iss` (keep the three equal). Never upload anything from `~/.aegis-dev/` (the private update
signing key).

## Run from source (developers)

```powershell
cd Aegis                                                # the cloned folder
.\.venv\Scripts\python.exe -m pip install -e .          # or: pip install fastapi uvicorn pywebview watchdog psutil numpy pefile cryptography
$env:PYTHONPATH = "src"                                 # not needed after the editable install
.\.venv\Scripts\python.exe -m aegis                     # window opens (falls back to your browser)
.\.venv\Scripts\python.exe -m aegis --selftest          # PASS/FAIL JSON, no window
.\.venv\Scripts\python.exe -m aegis --scan C:\Users\you\Downloads
.\.venv\Scripts\python.exe -m pytest -q                 # whole suite
```

Modes: `--no-window` (prints a local URL with a one-time token), `--headless` (service-like, quiet),
`--port N`, `--scan PATH` (exit code 1 when threats are found), `--selftest [--out FILE]`.

Prebuilt: `dist\AegisShield\AegisShield.exe` after `build\build.ps1` (see [docs/BUILD.md](docs/BUILD.md)).
Some features (firewall rule changes) need an administrator prompt; everything else runs as a normal user.

## Safety model (short)
- Only a signature hit (hash/pattern/EICAR) is ever auto-quarantined. Heuristic and ML results are shown
  and wait for your click: Quarantine, Ignore once, or Add exclusion. ML never deletes anything.
- Quarantine is reversible and hash-verified; permanent delete exists only inside the quarantine screen.
- Offline-first. Updates are signed (Ed25519) protection data only; the app never replaces itself.
- The API listens on 127.0.0.1 only, requires a random per-launch bearer token, and rejects foreign Host/Origin headers.
- It never disables or interferes with other security products.

## Layout
```
src/aegis/   engine/ (signatures, heuristics, ML, verdict, scanner)  protection/ (realtime, ransomware, behavior, firewall, web)
             service.py (AegisCore)  api/app.py  main.py  ui/ (static dashboard)  quarantine, updater, scheduler, reports, notify, db, config
data/        bundled rules, model, update public key      tools/   key + update-bundle + model training scripts
build/       aegis.spec, build.ps1, installer.iss         docs/    ARCHITECTURE, UPDATES, UI, INSTALL, BUILD, SECURITY_MODULES, TESTING, LIMITATIONS
```
