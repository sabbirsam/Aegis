# Aegis Shield — Architecture (v0.1)

Independent, clean-room antivirus for Windows. No activation keys, no accounts, no third-party AV
dependency. Inspired by the *concepts* of multi-layer endpoint protection (see `docs/research/`).

## Stack
- **Core engine:** Python 3.12 (pefile, psutil, watchdog, numpy). Pure-Python inference for the ML model
  (weights in JSON) so the shipped exe needs no scikit-learn; scikit-learn is used only offline in `tools/train_model.py`.
- **API:** FastAPI on `127.0.0.1` (random port, per-launch bearer token). The UI never touches the engine directly.
- **UI:** HTML/CSS/vanilla JS dashboard in a native window via `pywebview` (WebView2). No CDN, works offline.
- **Storage:** SQLite (`%ProgramData%\AegisShield\aegis.db`), quarantine vault, signed update bundles.
- **Packaging:** PyInstaller one-folder build + optional Inno Setup script.

## Package layout (`src/aegis/`)
| Module | Responsibility |
|---|---|
| `config.py` | Settings (JSON in ProgramData), paths, defaults, exclusions |
| `db.py` | SQLite schema + helpers (detections, scans, quarantine, events, schedules) |
| `models.py` | Dataclasses: `Finding`, `ScanResult`, `Verdict` enums |
| `engine/scanner.py` | File walker, scan orchestration, quick/full/custom, progress callbacks, cancel |
| `engine/signatures.py` | Hash + byte-pattern + simple rule (YARA-like JSON) matcher; EICAR built in |
| `engine/heuristics.py` | PE/script heuristics: entropy, packers, suspicious imports, double extensions, etc. |
| `engine/features.py` | Feature extraction shared by heuristics and ML |
| `engine/ml.py` | Local model inference + explanation (top contributing features) |
| `engine/verdict.py` | Combines layers into one verdict with reasons; false-positive safeguards |
| `protection/realtime.py` | watchdog-based file monitor (create/modify/download/exec), debounce, exclusions |
| `protection/ransomware.py` | Canary files, mass rename/encrypt-rate detection, protected folders |
| `protection/behavior.py` | Process monitor (suspicious parents, temp-dir execution, persistence keys) |
| `protection/web.py` | URL/phishing heuristics, local blocklist, download-origin checks |
| `protection/firewall.py` | Windows Defender Firewall rule management via `netsh advfirewall`; connection monitor via psutil |
| `quarantine.py` | Reversible isolation (XOR+metadata, SHA-256, restore/delete, audit log) |
| `updater.py` | Pulls a signed manifest (Ed25519) from a configurable URL, verifies, applies rules/models atomically, rollback |
| `scheduler.py` | Daily/weekly/custom schedules |
| `reports.py` | Scan reports, threat reports (JSON/HTML/CSV export) |
| `notify.py` | Event bus + toast notifications |
| `service.py` | Orchestrator that wires everything; `AegisCore` singleton |
| `api/app.py` | FastAPI routes |
| `ui/` | Static frontend assets |
| `main.py` | Entry point: starts core, API, window |

## Detection pipeline (layers combine, none acts alone)
1. **Allowlist/exclusions** (signed Microsoft files, user exclusions, hash allowlist).
2. **Signature layer** — SHA-256/MD5 hashes, byte patterns, rules. High confidence → `MALICIOUS`.
3. **Heuristic layer** — weighted static indicators → score 0-100.
4. **ML layer** — local model over the same features → probability + top reasons.
5. **Verdict engine** — signature hit wins; otherwise heuristic + ML must **agree** to reach
   `SUSPICIOUS`/`MALICIOUS`; single-layer ML alone caps at `SUSPICIOUS` (never auto-action).
6. **Action policy** — only `MALICIOUS` by signature (or EICAR) auto-quarantines; everything else is *report/ask*.
   Never act on system-protected paths (`C:\Windows`, `Program Files` signed binaries) automatically.
   Every action is reversible (quarantine) and logged to `events`.

## Core contracts
```python
class Verdict(str, Enum): CLEAN, SUSPICIOUS, MALICIOUS, ERROR
@dataclass Finding: path, sha256, verdict, score(0-100), threat_name, category,
                    layers: dict[str, LayerResult], reasons: list[str], timestamp
engine.scanner.scan_file(path, settings) -> Finding
engine.scanner.Scanner.start(kind: "quick"|"full"|"custom", paths=None) -> scan_id
quarantine.add(finding) -> qid ; quarantine.restore(qid, dest=None) ; quarantine.delete(qid)
```

## API (all under `/api`, bearer token)
`GET /status` `GET /dashboard` `POST /scan {kind,paths}` `GET /scan/{id}` `POST /scan/{id}/cancel`
`GET /detections` `GET /quarantine` `POST /quarantine/{id}/restore|delete`
`GET|PUT /settings` `GET|POST /exclusions` `GET|PUT /schedules` `POST /update/check` `POST /update/apply`
`GET /firewall/rules` `POST /firewall/rules` `GET /network/connections` `POST /web/check {url}`
`GET /events` (SSE) `GET /reports/{id}?fmt=json|html|csv` `POST /protection/{module}/toggle`

## Safety rules (non-negotiable)
- Test only with EICAR and benign synthetic fixtures. No live malware on the dev box.
- ML never deletes. Auto-quarantine only on signature/EICAR; user confirms everything else.
- Uploading a file to any cloud service requires an explicit per-file user click; default off.
- Offline-first: every feature works without network; updater/cloud failures are non-fatal.
- The app never disables, tampers with, or interferes with other security products.
