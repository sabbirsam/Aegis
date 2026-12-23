# Aegis Shield

An independent, clean-room antivirus for Windows written in Python. No account, no activation key, no
cloud requirement. Local signatures, heuristics and a small local ML model feed one verdict engine;
real-time, ransomware, behavior, web and firewall modules sit on top; a local dashboard (HTML/JS in a
native WebView2 window) drives everything through a loopback-only API.

> Status: v0.1.0 prototype. It has never been tested against live malware and is not a replacement for a
> commercial antivirus. Read [docs/LIMITATIONS.md](docs/LIMITATIONS.md) before relying on it.

## Quickstart

```powershell
cd C:\wamp64\www\REA\Projects-1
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
# Aegis
