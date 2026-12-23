# Aegis Shield v3: progress tracker

**Read this first when resuming.** Updated by the integrator (Opus session) after every agent report.
Last update: 2026-12-23. Deadline: team session next week.

## Current state (2026-12-23, late): v0.2.0 feature-complete, installer built for the user to test
- 2026-12-24 (00:19): FIX "No AI key is working" although 2 keys worked. Cause: per-key timeout 20 s / total 45 s;
  slow keys (gemini-3.5-flash 18-35 s) used the whole budget, and timeouts were reported as "Could not reach".
  gemini-2.5-flash and gemini-3-pro-preview now 404 for new users. Now: kinds timeout / model (404, cooled 6 h +
  toast "AI model not available") / busy (5xx, cooled 60 s); keys whose last call worked are tried first;
  TIMEOUT_S 30, DEADLINE_S 100; changing a key's model clears its cooldown; Gemini 3 sends thinkingLevel "low"
  (gemini-3-flash-preview answers in about 2 s). Key dialog: "Recommended" model per provider (gemini-3-flash-preview,
  claude-opus-5-5, gpt-5-mini, grok-4-fast-non-reasoning, openrouter/auto, qwen2.5); editing shows the saved masked
  key with "Replace key" instead of an empty field. 753 tests (3 new), installer rebuilt, self-test PASS.
- 2026-12-23 (23:59): FIX right-click scan froze the app: _bring_to_front set pywebview on_top from a worker thread;
  WinForms TopMost via pythonnet held the GIL while waiting for the GUI thread -> whole process hung (scan stuck at
  0 files). Window show/hide/close now pure Win32 via ctypes (ShowWindowAsync / SetForegroundWindow / posted
  WM_CLOSE); never call pywebview window methods from background threads. Stale "running" scans are marked
  "interrupted" when the scanner starts. Verified live: --scan-path handoff 160 ms, scan completed, hide to tray,
  relaunch shows window.
- 2026-12-23 (night, 3): tray icon (src/aegis/tray.py, ctypes Shell_NotifyIcon; ok/warn/bad/off icons from
  build/make_icons.py, also the exe + installer icon). Window X / Alt+F4 hide to tray; tray menu Open / Quick
  scan / Exit; autostart runs `--tray` (now ticked by default); starting Aegis again shows the hidden window
  (shellscan.submit_show). Defender two-way: marking safe in Aegis adds Defender exclusions via one UAC prompt
  (plugins/defender.py on_exclusion/flush, synced list kept so only Aegis-added ones are removed; hash ->
  file paths; restores from Defender quarantine with MpCmdRun -Restore); Defender quarantined/allowed (ThreatStatusID
  3/4/5, 6) -> Aegis detections "defender"/"defender_allowed" (+ Aegis path exclusion for allowed), checked 8 s
  after each Aegis detection and every 2 min while open detections exist. AEGIS_NO_DEFENDER_SYNC set by tests and
  --selftest. UI: every page registers A.redraw (V.page, Threats, Quarantine); data events call A.changed()
  (debounced, skipped while typing/dialog/bulk). AI: model lists cached per provider (ai.model_cache,
  GET /ai/models/cache) and "Load models" reuses a saved key for that provider. 747 tests pass.
- 2026-12-23 (night, 2): Explorer right-click "Scan with Aegis Shield" (files, folders, drives, folder background;
  installer.iss [Registry] HKA Software\Classes\...\shell\AegisShield.Scan -> AegisShield.exe --scan-path "%1").
  src/aegis/shellscan.py: each launch drops a request in <data>/inbox and exits (or becomes the app); the app's
  Inbox thread merges requests arriving within 0.8 s into one custom scan, waits if a scan runs, raises the window,
  publishes scan.requested (UI opens #/scan on that scan). Drive-root quoting quirk (M:") handled.
  Windows 11: classic entries are under "Show more options" (a top-level entry needs a signed sparse package /
  IExplorerCommand: future work).
  Defender: Windows only turns Defender off for antivirus registered with Security Center (needs Microsoft MVI +
  signed ELAM driver), so both run. plugins/defender.py reads Get-MpComputerStatus/Get-MpThreat/Detection
  (read-only, cached 120 s) -> GET /defender, POST /defender/open; Threats page "Microsoft Defender" dialog.
  The "TrojanDownloader:PowerShell/Ploprolo.K" the user saw was our own test sample (Invoice.pdf.lnk from
  test_malicious_lnk_is_suspicious, 18:24 run in %TEMP%). Tests now delete samples right after use and the whole
  .test_tmp after a passing run (conftest pytest_sessionfinish). 745 tests pass.
- 2026-12-23 (night) perf + bug sweep. Installed app used ~80% of one core at idle: py-spy showed containment
  polling psutil open_files + children + connections for every process every 1.5 s (open_files of all 139 user
  processes = 10.7 s). Fixed: one system-wide net_connections per poll (PsutilApi.all_connections), children
  from the ppid map, open_files under a per-poll budget (watch.files_budget_ms=150, new processes first, then
  round-robin), AccessDenied pids remembered, loop waits idle_ratio x the poll time after a slow poll. Poll now
  ~200-300 ms. Behavior lister reads cmdline/username only for new processes; os.getppid cached; devices
  re-reads drive details only when the drive mask changes or every 15 s (CachedDriveLister).
  Bugs fixed: /status said "protected" while an enabled module was not running (now "stopped:<module>" cause,
  realtime = threat, Restart fix restarts a dead module); "Scan removable" missed USB hard disks/SSDs (now uses
  devices.list_drives external + gentle). Sweep: 52 GET routes (no 5xx), 129 malformed POSTs (no 5xx), 41 UI
  pages in headless browser (no errors), scan->quarantine->restore+exclude->rescan flow OK. Tests 740 passed.
- 2026-12-23 (late night): drive scans are "gentle" (Scanner.start(gentle=True)): one reader thread in Windows
  background mode (low CPU + I/O priority); files changed in the last 5 s are scanned once they settle. Cause found
  in the user's log: auto-scan of pen drive M: (1088 files, ~2 min, up to 8 parallel readers) while copying.
  Quarantine page: search, threat and date filters (bulk acts on what is shown); Incidents: search and state filter.
  Tests now write temp files to .test_tmp/ (tests/conftest.py, --basetemp, build.ps1 self-test TEMP), because the
  installed Aegis watches %TEMP% and quarantined the test samples into the real data.
- 2026-12-23 (night): false positive on minified React bundles fixed (base64 counter skips inline media data URIs
  and single-case lookup tables; real encoded payloads still count). Quarantine (single and bulk) never moves a file
  inside an exclusion; adding an exclusion settles open detections under it. Missing files close as status "gone"
  (POST /api/detections/close-missing runs before bulk actions); /api/detections returns open_total; bulk acts on all
  open detections, not only the 200 loaded. Open in Explorer (POST /api/files/reveal) in the detection drawer and on
  quarantine rows; "View quarantine" on quarantine toasts. Quiet mode: maximised windows and Aegis's own window no
  longer count as full screen; no toast, an Overview chip instead. Suite 734 passed, 3 skipped.

- 2026-12-23 (later): version set to 0.2.0 (previous release 0.1.0). Added: AI keys dialog is provider-first
  (Claude, Gemini, OpenAI, OpenRouter, xAI Grok, Local/Ollama/LM Studio), suggested models + "+ Add custom model" +
  "Load models from provider" (POST /api/ai/models); fixed default Claude id claude-opus-5-6 -> claude-opus-5-5 (old id
  mapped). Update page no longer says "out of date" when no update server is configured. "Clean up history"
  (POST /api/maintenance/cleanup, dry run by default) on Threats, Quarantine and Incidents: removes detections of
  missing files, handled detections, quarantined copies whose original folder is gone, finished incidents (never a
  contained one). Suite 730 passed, 3 skipped. Installer: dist\installer\AegisShield-Setup-0.2.0.exe.
- Suite: 722 passed, 3 skipped (EICAR + LNK sample blocked by host AV, one older skip); `--selftest` PASS (0.2.0).
- All 33 pages load in the real app (Obscura), none gated. Engine v3 done (archives, YARA-X, hash store, Office/PDF,
  scripts/LNK, packers), device guard, exclusions everywhere, bulk actions, trusted sites, Allow choices.
- Installer: `build\build.ps1 -Installer` -> `dist\installer\AegisShield-Setup-0.2.0.exe` (unsigned: SmartScreen
  warns). Extension ships in `{app}\extension`.
- **Live checks still open (user is testing):** plug in a USB stick (scan + hold + toasts); load the extension, pair,
  trust a site from the popup and from a warning page; Allow dialog on a real incident; vault/cleanup/backup buttons;
  one real AI key; one Tor connect; then switch `containment.auto` back to `high_confidence` if behaviour is calm.
- **Known gaps:** real-time uses the same 30 s archive budget as scans; RAR/ISO/CAB-LZX not unpacked; no UI for
  hash-list import or YARA community rules (functions exist); XLM macros and OneNote not analysed; quiet mode does not
  defer real-time deep analysis; no kernel driver (device guard holds programs, not file access).
- Dev note: test runs drop sample "malware" in %TEMP%; a running dev copy of Aegis flags them (hundreds of detections).
  Exclude `%TEMP%\pytest-of-HP` and the scratchpad on a dev PC, or stop the app before running tests.
- 2026-12-23: test temp folders deleted at the user's request (%TEMP%\pytest-of-HP and both session scratchpads,
  incl. the 500-file speed benchmark set and the cloned OSS sources). Rebuild a benchmark set before the next speed check.

## Where we stopped (2026-12-23, end of day: usage limit)
- All agents stopped cleanly. **Verified at the stop point: full suite 460 passed, 2 skipped; `--selftest` PASS.**
- Done: A (AI), C (web/privacy/mail), D (tools), E (extras), OSS review. Partial: B (no tests yet), F (11 real-app pages gated),
  G (only the signer-spoofing fix + packer naming). Per-area resume notes: `docs/progress/{ai,appcontrol,ui,engine}.md`.
- Resume order: (1) UI: connect the 11 gated pages, AI keys first; (2) B: write tests with fakes, then live-test containment
  and restrict on a real PC before switching `containment.auto` back to `high_confidence`; (3) G: remaining engine items;
  (4) quiet-mode wiring, installer/extension packaging, live checks, rebuild.

## User review of the real app (2026-12-23, after the stop)
- Ran `python -m aegis --no-window --port 8790` and the user checked Overview in a browser. Marked as wrong:
  1. ✅ **Overview listed the same pending detections twice** (client card + server "Suspicious files are waiting").
     Fixed: `A.dupOfWaiting` (views-incidents.js) drops the server duplicate in the Overview list and in the badge;
     incidents count as one badge, not one per program. (The "button overlap" was a misreading: there is none.)
  2. ✅ **False behaviour incidents on a real PC** (Chrome, VS Code x3, Edge WebView within minutes). Causes and fixes:
     learning ended at 3 days OR 10 runs (browsers hit 10 runs in minutes) → now both must pass
     (`behavior_profile.py`); trusted programs (`never_contain`) no longer open incidents for novelty alone
     (net/child/area below high severity), real warning signs still count (`containment.add_evidence`).
     Cards/toasts said "contained" when nothing was suspended → now "did something unusual" / "Unusual behaviour".
  3. ✅ **Allow choices (user request).** "Allow..." opens a dialog: *Allow and keep watching* (default; optional
     "stop it automatically if it does anything suspicious again" = `containment.strict` list, contains on the next
     incident even in `ask` mode), *Allow with limits* (restrict rule + activity log, also re-block by default),
     *Trust fully* (`containment.trusted` list, persisted, survives restarts). Shows the AI/rules opinion with an
     "Ask AI" button (`POST /incidents/{id}/explain`, saves on the incident). Rule-based answers are labelled
     "not AI" (`source: rules`) and never trigger the "may be harmful" warning. Routes: `GET /behavior/programs`,
     `POST /behavior/programs/forget {list, path, sha256?}`. Tests: `tests/test_containment_allow.py` (8).
     **Still to do:** a page section (Setup > Behaviour protection) listing trusted/watched programs with a
     "Forget" button; the 5 old false incidents in the user's DB are still open (allow them from the UI).
     Note: the rule-based fallback text in `ai/verdicts.local_behavior` says "contacting destinations it should
     not" for any novelty: too alarming, soften it.
- Containment module docstring corrected to say `ask` is the default until live-tested (code already was).
- Also noted: the `?mock=1` Incidents page defaults to `high_confidence` (mock-v3.js:80), and its setting is
  `auto_contain` while the backend key is `containment.auto`: match them when connecting that page.
- **Rule (user):** at the session limit, never use extra usage credit: update this tracker, then stop. Resume after reset.

## Session 2 (2026-12-23, evening): running in parallel
- UI agent 1 (Sonnet): setup/ai, setup/behavior (+ trusted/watched programs list), Incidents leftovers, events toasts.
- UI agent 2 (Sonnet): 7 extras pages (vault, breach, cleanup, drives, vuln, quiet, backup).
- UI agent 3 (Sonnet): browser, mail, privacy, restricted apps, tools leftovers, api.js 404 handling.
- Tests agent (Sonnet): tests/test_appcontrol*.py + SECURITY_MODULES.md section.
- Engine agent (Opus): engine items 1-7 from docs/progress/engine.md, deps into pyproject + build/aegis.spec.
- Integrator after all report: full suite + selftest, Obscura pass of every page in the real app, then
  `build\build.ps1 -Installer` (Inno Setup is at %LOCALAPPDATA%\Programs\Inno Setup 6), smoke-test the installed app.
- Integrator, user requests (done, tests written but NOT YET RUN because the engine was mid-rebuild):
  - **Exclude folders and drives** everywhere: scans, real-time, behaviour (`behavior.py`, `containment.add_evidence`),
    ransomware guard (decoys still alert). Whole drives allowed incl. the Windows drive (user decision; UI warns hard).
    `GET /exclusions/drives` lists drives (fixed/removable/network/optical, system, excluded). Advanced setup has
    "Exclude a folder or drive..." (Browse uses pywebview `pick_paths` in the app window). Detection exclude dialog
    has "This whole folder". Tests: `tests/test_exclusions_everywhere.py`, `test_api.py` (drive test; C:\ no longer bad).
  - **Bulk actions** (`ui/js/bulk.js`): sticky toast "N detections need a decision" with Quarantine/Restrict/Allow once/
    Exclude all; Detections page tick boxes + bar; Quarantine page tick boxes + Restore / Restore and exclude
    (exact files, paths or folders) / Delete. Loops over the single-item routes. Verified in Obscura (97 rows).
  - **Trusted sites** (user request): one list (`web.allowlist`) shared by app and extension; a domain covers all
    subdomains; read live (no restart). Routes: bridge `/api/browser/{trusted,trust,untrust}` (paired extension) and
    main `/browser/{trusted,trust,untrust}`; `blocklist` now carries `trusted`. Extension: warning page "I know this
    site is safe" (trust host / whole domain), toolbar popup "Trust this site / Trust all of x / Stop trusting",
    offline cache + `pendingTrust` sync, `activeTab` permission added. App: Trusted sites card on Browser protection.
    Downloads from trusted sites are still scanned. Tests in `tests/test_browser.py` (2 new). Not yet tried in a real
    browser: the user loads the extension unpacked from Projects-1\extension (dev) or beside AegisShield.exe.
  - **External drives / device guard** (user request): `protection/devices.py` + `plugins/devices.py` + `ui/js/views-devices.js`
    (Tools > External drives). Polls drive letters every 2 s; external = removable or fixed on USB/FireWire/SD/MMC bus
    (IOCTL_STORAGE_QUERY_PROPERTY; verified on the user's PC: I-L USB disk found, C-H internal). Settings
    `devices.autoscan` (on), `devices.block_programs` (on: programs started from a drive being scanned are suspended,
    resumed when clean, kept held on threats), `devices.include_optical`, trusted drives by volume serial. Drives
    present at start are listed, not scanned. Actions: scan, cancel-scan, release, stop-programs, eject (Shell verb),
    trust/untrust. Toasts `device.*`. Honest limit shown in UI: no kernel driver, so file access is not blocked during
    the scan, only running programs. Tests: `tests/test_devices.py` (8). NOT tested with a real stick insert yet.
  - The user's 97 pending detections are our own pytest samples in %TEMP%\pytest-of-HP caught by their running copy.
- Done in session 2: all 11 gated pages connected (`NOT_YET` is now empty): AI keys, Behaviour (+ trusted/watched
  programs list), Browser, Email, Vault, Breach, Cleanup, Drives, Vulnerability, Quiet mode, Backup; Privacy,
  Restricted apps, Tools, Incidents, events leftovers matched; 100 app-control tests. Backend fix by extras agent:
  `extras/cleanup._walk` resolved realpath per file (preview never finished): now once per folder (junctions still
  skipped via `is_link`). Not yet clicked through in a real browser: AI key buttons, vault dialogs, cleanup run,
  backup restore with overwrite, terminate force, pairing countdown.
- If an agent was cut off: check its area's files and tests, then resume from its brief (same split as above).

## How to resume
1. Read, in order: this file → `docs/USER_REQUIREMENTS.md` → `docs/CONTRACTS_V3.md` → `docs/research/oss-av-review.md`.
2. Check the state: `cd C:\wamp64\www\REA\Projects-1` then `.venv\Scripts\python -m pytest -q` and
   `$env:PYTHONPATH="src"; .venv\Scripts\python -m aegis --selftest`.
3. Continue with the first unchecked item in "Next steps". Agents that were mid-work when a session ended may have left
   partial files: check `git`-less state by listing the area's files and running that area's tests.
4. Model rule (user): Opus plans, integrates and does complex security work; Sonnet builds from full briefs; Haiku for small
   jobs. Graphify/Unslop only when the user names them. Browser checks: Obscura first.

## Architecture added this round
- Plugin system: `src/aegis/plugins/__init__.py`. Each feature is `plugins/<area>.py` with `NAME`, `setup(core)`, `router(core)`.
  Loaded in `service.py` (`self.plugins`), started/stopped with the app, routes mounted in `api/app.py` before the old 501 stubs.
- `api/app.py` `to_ui_event`: v3 topics (`detection.*`, `behavior.*`, `appcontrol.*`, `ai.*`, ...) pass through whole to SSE.
- `main.py` `JsApi.open_url(url)`: opens https links in the default browser.

## Work areas
| Area | Owner (model) | Status | Notes |
|---|---|---|---|
| A. AI key pool + verdicts + explain_behavior | AI agent (Sonnet) | ✅ done | `src/aegis/ai/`, `plugins/ai.py`, 36 tests (fakes only, never a real provider). Status: `docs/progress/ai.md` |
| B. Response flow, restrict/track mode, behaviour profiling, containment, incidents | App-control agent (Opus) | 🟡 code done, untested | `protection/appcontrol.py`, `behavior_profile.py`, `containment.py`, `plugins/appcontrol.py`. Status: `docs/progress/appcontrol.md`. ❌ no `tests/test_appcontrol*.py` yet; ❌ docs section. Integrator set `containment.auto` default to **`ask`** (was `high_confidence`) until live-tested: switch back after testing |
| C. Browser extension, Tor privacy connection, mail scan | Web agent (Sonnet) | ✅ done | `extension/`, `src/aegis/privacy/`, `src/aegis/mail/`. Extension talks to its own listener on 127.0.0.1:8765 (fallback 8766-8769), info in `<data>/browser.json`. Not yet loaded in a real browser; no real Tor run yet |
| D. Tool pages (processes, sysinspector, cleaner, netinspector, logs, diagnostics, settings io, pause, security report) | Tools agent (Sonnet) | ✅ done | 66 tests. Admin needed for HKLM/hosts/elevated processes |
| E. Vault, breach, cleanup, drive health, vuln, quiet mode, backup | Extras agent (Sonnet) | ✅ done | `src/aegis/extras/`, shapes in `docs/EXTRAS.md` |
| F. UI for everything + full-window fix + no side bars / native dialogs + developer credit | UI agent (Sonnet) | 🟡 partial | `src/aegis/ui/**`. Status: `docs/progress/ui.md`. Done: all pages in `?mock=1`, action toasts, Incidents, Account/About credit, banner state, toast position, 0 side bars, 0 native dialogs. Full-window "bug" was the agent's own Playwright window at 1100x700, not the app (verified at 3 sizes). **Real app still gates 11 pages behind "Available in the next update"**: AI protection (no way to add keys!), Behaviour, Browser, Email, Vault, Breach, Cleanup, Drives, Vulnerability, Quiet mode, Backup |
| G. Engine v3: signer-spoofing fix, archives, YARA-X, hash store, Office/PDF, scripts/LNK, packers | Engine agent (Opus) | 🟡 partial | ✅ signer-spoofing fixed (`engine/trust.py`, WinVerifyTrust + verified chain, 9 tests); packer naming added (no tests yet). ❌ not done: archives, YARA-X, hash store, Office/PDF, scripts/LNK, packer tests, `docs/ENGINE.md`, `docs/THIRD_PARTY_NOTICES.md`. Plan: `docs/progress/engine.md`. Deps installed but unused: yara-x, py7zr (LGPL), oletools: add to pyproject + spec when used. Scan speed 500 files: 2.0 s → 1.7 s |
| OSS review (KicomAV MIT, a-better-antivirus GPL-3) | Research agent (Sonnet) | ✅ done | `docs/research/oss-av-review.md` |

## Next steps (integrator), in order
**First (small):** the two "Still to do" items under the user review above. **Then top priority:** connect the 11 gated UI pages to their now-finished backends (shapes in `docs/progress/ui.md`,
`docs/EXTRAS.md`, `docs/BROWSER_EXTENSION.md`, `docs/PRIVACY.md`, `docs/progress/ai.md`), AI protection first, then fix the
partly-matched ones (Incidents, Restricted apps, Privacy, AI buttons in the drawer, process/cleaner changes).

- [x] Plugin system, contracts, requirements notes
- [x] `/reports/security` route wired to `core.tools.security_report`
- [x] SSE passthrough for v3 topics; `httpx` in pyproject
- [x] B reported: `tests/test_realtime.py` updated to the new events; suite green
- [x] (done 2026-12-23: 100 tests in test_appcontrol{,_containment,_routes}.py, fakes only; docs section added; no bugs found) B: write `tests/test_appcontrol*.py` with fakes (rules, enforcement apply/undo, allowlist re-resolve, monitor, response modes, restrict-from-quarantine, containment, owner-software, SACL backup/restore, routes); "Response and app control" section in `docs/SECURITY_MODULES.md`
- [x] (done 2026-12-23: uses `cert_present` for the fallback) Check `tools/processes.py`: `is_signed` now means "verified signature", not "certificate present"; adjust risk scoring/UI text if needed
- [ ] Engine items left (in order, plans in `docs/progress/engine.md`): archives, YARA-X, hash store, Office/PDF, scripts/LNK, packer tests, docs
- [x] (scheduler done 2026-12-23 via `Scheduler(defer=)`, 2 tests; real-time deferral NOT done: `analyze_file` does signatures+heuristics+ML in one call, so splitting needs the engine) Wire quiet mode: scheduler `run_due()` skip via `aegis.extras.performance.is_quiet(core)`; real-time: signature checks always, heuristics/ML/AI through `core.performance.run_or_defer(path, fn)` (see `docs/EXTRAS.md`)
- [x] C reported: no CORS change needed (own listener 8765-8769); SSE passthrough already covers privacy/web/mail
- [x] (build.ps1 copies it into dist, so the installer includes it) Installer + PyInstaller spec must copy `extension/` beside AegisShield.exe
- [ ] Live check: load `extension/` unpacked in Edge and Chrome, pair, open a test phishing URL, a download; one real Tor connect
- [x] A reported; `anthropic` + `httpx` added to pyproject
- [x] (done 2026-12-23) B follow-up: `containment.py` `_explain_ai` drops `provider`/`confidence` and labels the local rule fallback `source:"ai"`; pass the AI result through unchanged
- [ ] UI: `/ai/analyze` returns `{status: ok|no_keys|no_verdict|unavailable, result, message}`; `detection.action_needed` arrives twice (update the toast by `detection_id`); `include_content` is 403 unless `send_content_allowed`
- [ ] Live check: one real key per provider (user's keys), Test all, rate-limit rotation
- [ ] When G reports: new deps (`yara-x`, `oletools`, `py7zr`) into `build/aegis.spec` and installer; re-run speed check
- [ ] When F reports: verify full-window layout at 1280x720 / 1920x1080 / 2560x1440 (Obscura), every page, every toast,
      banner state with open incidents, Account page credit `sabbirsam` + https://github.com/sabbirsam/Aegis
- [ ] Full test suite + selftest green
- [ ] Real run: start app, EICAR test, restrict-an-app flow, AI key test with a real key (user provides), extension pairing
- [ ] Rebuild exe + installer (`build\build.ps1 -Installer`), check size, smoke-test installed app
- [ ] Update `docs/LIMITATIONS.md`, `README.md`, `docs/THIRD_PARTY_NOTICES.md`; credits only in docs (internal team use)
- [ ] Short demo script for the team session

## Known issues / decisions
- Signer-spoofing bug found by review (engine trusted "Microsoft Corporation" bytes): being fixed by G with WinVerifyTrust.
- Not shipped: MalwareBazaar and ClamAV databases (terms don't allow bundling); users can import their own hash lists.
- Honest limits (keep in UI/docs): no kernel driver; synthetic ML; never tested on live malware; run alongside Microsoft
  Defender; restricting a malicious app reduces risk but doesn't make it safe; extension can't be silently installed on home
  PCs; Tor is free but slow and proxy-only; nothing helps cracked software evade other security products.
- Licences: internal team use only (not distribution) per user; credits kept in `docs/THIRD_PARTY_NOTICES.md`.
