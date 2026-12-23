# Testing

All results below are from real runs on the dev machine (Windows 11, Python 3.12, project `.venv`), 2026-11-23.

## Automated suite
`.\.venv\Scripts\python.exe -m pytest -q` -> **276 passed, 2 skipped** (about 18 s).
The 2 skips are tests that write the literal EICAR file; the host antivirus blocked it (in-memory EICAR tests still run).

Collected tests per area:

| Area | Tests |
|---|---|
| engine: heuristics 25, ML 13, pipeline 13, signatures 15, verdict 56 | 122 |
| scanner 11, quarantine 10, reports 4, scheduler 8, notify 3 | 36 |
| realtime 16, ransomware 15, behavior 15, firewall 13, web 17 | 76 |
| updater | 9 |
| API (`tests/test_api.py`) | 27 |
| End to end (`tests/test_e2e.py`) | 8 |

### API tests
Token required (missing or wrong -> 401, `?token=` only for SSE and the page), bad Host rejected (DNS rebinding),
cross-origin refused and no CORS headers, JSON errors without tracebacks, status/dashboard shapes, toggles change status,
scan -> quarantine -> restore to another path -> delete, restore conflicts and vault-destination refusal, detection
ignore/exclude/quarantine, settings round trip and validation, exclusions CRUD and rejection of bad input, hash exclusion
stops a detection, schedules round trip, path traversal / UNC / ADS / vault paths rejected, file-picker listing hides the
vault, updater `_manifest` never leaked, garbage update imports refused, web check, firewall `needs_admin` -> 403, SSE
translation, alerts persisted with pending state.

### End-to-end tests
Real `AegisCore` in a temporary `AEGIS_DATA_DIR`, custom scan over a temp tree containing the self-test signature files, a
heuristic+ML-only script (flagged MALICIOUS by those two layers, but no signature) and benign files. Asserts: signature
files quarantined with audit events, restore to a different path is byte exact, benign files untouched, **the
heuristic/ML-only file is never quarantined or deleted** and stays pending until the user acts (then it is reversible), a
real-time finding is persisted as a pending alert, dashboard aggregation, one module crashing at construction does not take
down the core, and the `--selftest` routine.

## Manual / integration checks
- `python -m aegis --selftest` and the built `AegisShield.exe --selftest --out FILE`: **PASS** (signatures loaded, scan,
  detection of both self-test rules, auto-quarantine, restore elsewhere, delete, audit events, all modules constructed).
- Real server (`--no-window`) with the dashboard opened in a browser: all 9 screens (Overview, Scan, Threats, Quarantine,
  Protection with its 5 tabs, Updates, Reports, Schedules, Settings) loaded without errors or console messages; a custom
  scan, connection list, update info, web check and file picker listing worked against the live API.
- Frozen exe in `--no-window` mode served `/health`, the token-injected page, static assets and `/api/dashboard`.
- Single-instance mutex: a second acquisition in one process reports "already running".
- Not tested: the pywebview/WebView2 window itself, firewall rule changes with admin rights, long real-time runs on a live
  profile, anything with live malware.
