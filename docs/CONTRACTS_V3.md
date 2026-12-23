# Aegis Shield v3: contracts for the parallel build

Project: `C:\wamp64\www\REA\Projects-1` (Python 3.12, FastAPI on 127.0.0.1 with bearer token, vanilla HTML/JS UI in
`src/aegis/ui`, pywebview window). Run tests: `.venv\Scripts\python -m pytest -q` (294 passing before this round).
Run the app headless: `$env:PYTHONPATH="src"; .venv\Scripts\python -m aegis --no-window --port 8765` (prints the URL+token).
Read first: `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/SECURITY_MODULES.md`, `src/aegis/service.py`, `src/aegis/api/app.py`,
`src/aegis/plugins/__init__.py`.

## Non-negotiable safety rules (every agent)
1. Aegis runs **alongside Microsoft Defender**. Nothing may disable, pause, exclude-from, or tamper with Defender or any other
   security product, and nothing may help a file avoid another product's detection.
2. **No file content leaves the PC** without an explicit per-file "Send to AI" click by the user. The AI layer sends metadata only
   (hashes, size, PE header facts, imports summary, our heuristic reasons, a capped list of printable strings) by default.
3. API keys and vault data are encrypted at rest with Windows DPAPI (current user) via ctypes `CryptProtectData`; keys never
   appear in logs, API responses (masked as `sk-…abcd`), events or diagnostics.
4. Destructive or system-changing actions (quarantine, delete, firewall rules, integrity labels, registry, proxy settings, cleaning
   files) are always user-confirmed in the UI, reversible where possible, and written to the `events` audit log.
5. AI verdicts are advisory: AI alone never deletes or auto-quarantines. Only a signature match may auto-quarantine, and only when
   the setting allows it.
6. Tests use fakes: no real registry writes, no real firewall changes, no network calls, no killing processes, no Tor download.
7. UI rules from the user: no coloured side bars on any element (no `border-left`/`border-right`/inset-shadow accent strips);
   never use `confirm()`, `alert()` or `prompt()`: use the app's own modal.
8. Browser checks: use **Obscura** first (MCP `obscura` tools, or CLI `C:\Users\HP\tools\obscura\obscura.exe`, add
   `--allow-private-network` for localhost). Use another browser only if Obscura cannot do it, and say why.

## How to add a feature without touching shared files
Create `src/aegis/plugins/<area>.py` with `NAME`, `setup(core)` and optionally `router(core) -> fastapi.APIRouter` (no prefix;
paths below are relative to `/api`). The loader sets `core.<NAME>`, calls `.start()/.stop()` with the app, and mounts routers
**before** the old HTTP 501 placeholders, so a real route replaces its placeholder automatically. Feature code lives in its own
package (paths listed per agent). Create your SQLite tables with `CREATE TABLE IF NOT EXISTS` through `core.db`. Store settings
under your own key namespace with `core.settings.get/update`. Publish events with `core.bus.publish(topic, payload)`.
Raise errors as JSON `{error, message}` with a fitting HTTP status (`needs_admin` = 403).

## Event topics the UI turns into toasts (`/api/events` SSE)
- `detection.action_needed` `{detection_id, path, name, verdict, score, reasons[], ai?: {verdict, confidence, summary, provider},
  actions: ["quarantine","restrict","allow_once","exclude"]}`: toast with buttons, stays until acted on (also listed in Threats).
- `detection.quarantined` `{detection_id, quarantine_id, path, name, reasons[]}`: toast "Quarantined" with "Restore" and
  "Restore and restrict".
- `appcontrol.blocked` `{app, path, kind: "network"|"file"|"process", target, rule_id}`: toast "Blocked <app> from <target>"
  with "Allow this destination" / "Keep blocking".
- `ai.key_limited` / `ai.all_keys_failed`, `privacy.state`, `web.blocked`, `mail.threat`, `vault.breach_found`,
  `performance.mode`: informational toasts.

## Areas, owners and routes
### A. AI verdicts (AI agent, Sonnet): `src/aegis/ai/*`, `plugins/ai.py`, `tests/test_ai_*.py`
- Key pool: many keys across providers **Anthropic Claude** (official `anthropic` Python SDK; default model `claude-opus-5-6`,
  user-selectable, `effort` low; include `betas=["server-side-fallback-2026-07-01"]`, `fallbacks="default"` on the beta messages
  call, handle `stop_reason == "refusal"` and `schema_enforcement_failed`), **Google Gemini** (`x-goog-api-key` header, never in the
  URL), **OpenAI-compatible** (base URL + model). Use httpx for non-Anthropic providers.
- Selection strategy setting: `failover` (priority order) or `round_robin`. On 429/quota: mark key cooling down using
  `retry-after` (or 60 s), switch to the next key instantly; on 401/403 mark key invalid; publish `ai.key_limited`.
- Per-key test and global "Test all" (tiny request, latency, model, ok/error), daily usage counters per key.
- Verdict: structured JSON `{verdict: clean|suspicious|malicious|unknown, confidence 0-1, family?, summary, reasons[],
  recommended_action: allow|restrict|quarantine}`; cache by sha256 (+model) in SQLite; timeout 20 s; never blocks a scan:
  runs async after local analysis for SUSPICIOUS findings and for new unsigned executables/scripts (configurable), then attaches
  to the detection record and re-publishes `detection.action_needed`.
- Routes: `GET/POST /ai/keys`, `PUT/DELETE /ai/keys/{id}`, `POST /ai/keys/{id}/test`, `POST /ai/test-all`,
  `GET/PUT /ai/settings` (strategy, model per provider, auto-analyse rules, send_content_allowed=false),
  `POST /ai/analyze {detection_id | path, include_content: false}`, `GET /ai/usage`.

### B. Response and app control (App-control agent, **Opus**): `src/aegis/protection/appcontrol.py`, `plugins/appcontrol.py`,
minimal edits allowed in `engine/scanner.py`, `protection/realtime.py`, `service.py` `_on_bus` only for the response flow, `tests/test_appcontrol*.py`
- Response mode setting `response.auto_quarantine`: `signature` (default: confirmed signature hits are quarantined with a
  `detection.quarantined` toast) or `never` (everything waits for the user via `detection.action_needed`).
- "Restrict / track" an app (a file the user chose to keep): rule `{id, path, sha256, network: "block"|"allowlist"|"allow",
  allow_hosts[], allow_ports[], file_access: "normal"|"low_integrity", watched_folders[], notes, created}`.
  Enforcement, honestly scoped to what user-mode Windows can do:
  * network: Windows Defender Firewall outbound block rule for the program (prefix `AegisShield:`), or allowlist = block-all
    plus allow rules for resolved IPs of `allow_hosts` (re-resolved periodically);
  * file access: set the executable's integrity label to Low (`icacls <exe> /setintegritylevel low`, undo with `medium`), so it
    cannot write to the user's documents and most of the profile;
  * tracking: per-app connection log (psutil), file events in watched folders, child processes; anything outside the rule
    publishes `appcontrol.blocked` and an audit event; optional "suspend process on violation" (off by default, never system
    processes).
- Routes: `GET/POST /appcontrol/rules`, `PUT/DELETE /appcontrol/rules/{id}`, `GET /appcontrol/activity?rule_id=`,
  `POST /detections/{id}/restrict` (creates a rule from a detection, restores from quarantine if needed),
  `POST /detections/{id}/allow-once`, `GET/PUT /response/settings`.

### C. Web, browser extension, privacy connection, mail (Web agent, Sonnet): `extension/` (MV3 for Chrome and Edge),
`src/aegis/privacy/*`, `src/aegis/mail/*`, `plugins/{browser,privacy,mail}.py`, `tests/test_{browser,privacy,mail}*.py`
- Extension: pairs with the local app (one-time code shown in Aegis → long-lived token in `chrome.storage.local`), checks top-level
  navigations and downloads against `POST /browser/check-url` and `POST /browser/check-download`, shows a full-page warning
  (own page, "Go back" / "Continue anyway"), toolbar badge, works offline-degraded (local blocklist cached). No browsing history
  is stored or sent anywhere else. Routes: `POST /browser/pair/start` → code, `POST /browser/pair/complete`, `POST /browser/check-url`,
  `POST /browser/check-download`, `GET /browser/status`. Installer side: copy `extension/` to the install folder and a "Add to
  Chrome/Edge" helper page with steps (silent force-install is not possible on home PCs; say so in docs).
- Privacy connection (free IP/country change): **Tor**. On user click, download the official Tor Expert Bundle for Windows over
  HTTPS from torproject.org into the data dir, verify the published SHA-256 sums file, run `tor.exe` with a generated torrc
  (`SocksPort 127.0.0.1:9150`, `ExitNodes {cc}`, `StrictNodes 1` when a country is chosen), optionally set the Windows system proxy
  (WinINET registry + `InternetSetOption` refresh) and restore it on stop or crash. Show current exit IP/country via
  `https://check.torproject.org/api/ip`. Be honest in UI copy: slower, only proxy-aware apps, some sites block Tor, does not stop
  malware. Also detect an installed WireGuard/OpenVPN and offer to open it (bring your own VPN). Routes: `GET /privacy/status`,
  `POST /privacy/install`, `POST /privacy/connect {country?, system_proxy}`, `POST /privacy/disconnect`, `GET /privacy/countries`.
- Mail and attachments: scan `.eml` files (and attachments inside them, via the `email` stdlib) and Outlook/Thunderbird download
  folders on demand and in real time (Downloads already watched); links in emails go through the URL checker.
  Routes: `POST /mail/scan {path}`, `GET /mail/status`.

### D. Tools (Tools agent, Sonnet): `src/aegis/tools/*` (groundwork exists: authenticode.py, common.py, processes.py,
hostsfile.py), `plugins/tools.py`, `tests/test_tools_*.py`. Implement every HTTP 501 placeholder in `docs/API.md`:
`/tools/processes` (+ scan, terminate with confirm and protected-process list), `/tools/sysinspector` (+ export html/json),
`/tools/cleaner` (findings, reset with backup, undo), `/tools/netinspector` (+ scan with confirm, private /24 only),
`/reports/security?days=`, `/logs` (+ export), `/support/diagnostics`, `/settings/export`, `/settings/import`,
`/protection/{module}/pause {minutes|null|until_restart}`. Shapes as documented in `docs/API.md` and `docs/UI.md`.

### E. Extras (Extras agent, Sonnet): `src/aegis/extras/*`, `plugins/{vault,breach,cleanup,drivehealth,vuln,performance,backup}.py`,
`tests/test_extras_*.py`
- Password vault: master password → scrypt key, AES-GCM (`cryptography`), entries `{site, username, password, notes}`,
  auto-lock after N minutes, generator, copy-to-clipboard with auto-clear. Routes `/vault/*`.
- Breach alerts: Have I Been Pwned **Pwned Passwords range API** (k-anonymity, only first 5 SHA-1 chars leave the PC) for vault
  passwords and a typed password; email breach check only with the user's own HIBP API key (optional). Routes `/breach/*`.
- Junk cleanup: temp folders, browser caches (closed browsers only), Windows Update cache report (no delete without admin+confirm),
  recycle bin size: preview sizes, delete only on confirm. Routes `/cleanup/*`.
- Drive health: WMI `MSStorageDriver_FailurePredictStatus` / `Get-PhysicalDisk` health + free space. Route `GET /health/drives`.
- Vulnerability check: outdated apps via `winget upgrade` (parsed), Windows build and pending updates info, risky settings
  (SMBv1, RDP open, Defender off → recommend turning it on). Routes `/vuln/*`.
- Low system impact: "gaming/quiet mode" when a full-screen app or high CPU is detected or on demand: defer scheduled scans,
  lower worker priority, queue non-critical real-time scans (signature checks still run). Routes `/performance/*`.
- Backup: copy protected folders to a user-chosen folder or external drive with versioning (reuse ransomware safe-copy code
  where sensible). Routes `/backup/*`.

### F. UI (UI agent, Sonnet): only `src/aegis/ui/**`, `docs/UI.md`
Pages and controls for all of the above in the existing ESET-style layout, action toasts for the event topics above, the
AI keys manager (add, test one, test all, strategy, usage), the restrict-an-app editor and activity view, privacy connection
page with country picker, browser protection page with pairing code, vault, breach, cleanup, drive health, vulnerability,
performance mode, backup, plus mock data for everything (`?mock=1`). Remove every coloured side bar and native dialog.
Code against the routes above; if a route returns 404/501, show "Available in the next update" quietly.
