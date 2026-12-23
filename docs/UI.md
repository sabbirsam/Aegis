# Aegis Shield UI

Vanilla HTML/CSS/JS in `src/aegis/ui/`. No CDN, no build step, no network fonts. Classic scripts (not ES modules) so `index.html` also opens from `file://`.

## Run it

- Standalone demo: open `index.html?mock=1`. Over `file://` it falls back to mock data on its own. Add `&state=attention` or `&state=threat` to see the other banner states.
- Against the backend: serve this folder at `/`. The backend injects `window.__AEGIS_TOKEN__` (a `?token=` query value also works). The UI calls `/api/*` with `Authorization: Bearer <token>`, and opens SSE at `/api/events?token=...`.
- If the API does not answer over http, the UI shows a "Backend not reachable" screen with a link to sample data.

## Layout (ESET-style, Aegis branding)

Top bar (wordmark "Aegis SHIELD FREE", theme toggle, window buttons from `window.pywebview.api`: `minimize`, `toggle_maximize`, `close`, `is_frameless`; hidden without pywebview unless `?chrome=1`; drag region class `pywebview-drag-region`). Left nav: Overview, Computer scan, Update, Tools, Setup, Help and support, Account, with red badges from `/status.badges`. Routes: `#/overview`, `#/scan`, `#/scan/log/<id>`, `#/update`, `#/tools` and `#/tools/{logs,threats,reports,report,processes,connections,sysinspector,scheduler,cleaner,netinspector,quarantine}`, `#/setup`, `#/setup/group/{computer,internet,network,tools}`, `#/setup/module/<id>`, `#/setup/advanced`, `#/help`, `#/account`. Old routes (`#/threats`, `#/quarantine`, `#/reports`, `#/schedules`, `#/settings`, `#/protection`) redirect.

Mock scenarios: default shows the red alert (real-time paused); `&state=ok` green, `&state=attention` amber, `&state=threat`.

Endpoints that answer HTTP 501 (`next_phase`) keep the full page and show the notice "Available in the next update" (no mock data outside `?mock=1`). Actions that hit 501 show an info toast.

## Files

| File | Role |
|---|---|
| `index.html` | Shell, script order |
| `css/app.css` | Tokens (light, dark via `data-theme`), components |
| `js/util.js` | DOM builder `h()`, 1.5px outline icon set (non-scaling stroke), formatters |
| `js/api.js` | Fetch client, `ApiError`, SSE, authenticated downloads |
| `js/mock.js`, `js/mock-tools.js` | In-memory backend for `?mock=1` |
| `js/ui.js` | Toast, dialog, drawer, help drawers, table, chips, finding detail |
| `js/views-a.js` | Overview, Computer scan, scan log |
| `js/views-b.js` | Detections history, Quarantine |
| `js/views-c.js` | Protection module settings, pause dialog, Update |
| `js/views-d.js` | Scan reports, Scheduler, Advanced setup, settings import/export |
| `js/views-e.js` | Tools hub and tool pages |
| `js/views-f.js` | Setup cards and group pages, Help and support, Account |
| `js/main.js` | Router, nav badges, top bar, theme, live events |

All file paths, names and reasons go through `textContent`; nothing from the engine is inserted as HTML.

## Backend shapes assumed by the new pages

- `/status` adds `badges{overview,scan,update,setup}`, `problems[{id,title,text,fix_label,fix_action,level?}]`, `features[{id,configured}]` (ids: folderguard, web, firewall, ai, netinspector, securefiles, scheduler, cleaner, rollback), `scans[{id,kind,title?,state,started_at,finished_at,files_scanned,threats,cleaned,dismissed}]`, `modules.<id>` may be `{enabled, paused_until: ISO|"restart"}`, `version`, `data_dir`.
- Pause: `POST /protection/{m}/pause {minutes}` or `{minutes:null, until_restart:true}`; "permanently" uses `/toggle {enabled:false}`.
- Scan kinds sent: quick, full, custom, removable, startup; `ignore_exclusions:true` for the no-exclusions scan.
- `/tools/processes` rows `{pid,name,user,path,signed,signer,seen_count,first_seen,risk_score,risk_level}`; `/tools/cleaner` `{items:[{id,title,description,status:ok|changed,current,expected,can_undo}]}`; `/tools/netinspector` `{devices:[{ip,mac,vendor,hostname,first_seen,last_seen,is_self,flagged}],listening_ports:[{port,proto,process,pid,address,exposed}],scanned_at}`; `/tools/sysinspector` `{generated_at,sections:[{id,title,items:[{name,detail,risk}]}]}`; `/reports/security` `{days,files_scanned,threats_found,threats_blocked,web_checks,web_blocked,ransomware_blocks,scans,updates,by_day:[{date,threats}]}`; `/logs` `{items:[{timestamp,type,level,message}],total}`; `POST /support/diagnostics` `{path,size}`; `POST /settings/import` body is the settings JSON.
- `/network/connections` rows may carry `bytes_in_s`, `bytes_out_s` for the traffic chart.

## API contract the UI assumes

Shapes marked (new) are not in ARCHITECTURE.md and need a matching backend route. Lists may be a bare array or `{items: [...]}`. Verdicts are upper case.

- `GET /status` -> `{state: "protected"|"attention"|"threat", causes: [{text, fix_label, fix_action}], modules: {realtime|ransomware|web|firewall|ai: bool | {enabled}}, is_admin}`. `fix_action` is `enable:<module>`, `update`, `scan`, `threats`, or a `#/route`.
- `GET /dashboard` -> `{status, last_scan: {kind, finished_at, files_scanned, threats}, signature_version, model_version, threats_blocked, threats_blocked_prev, period_days, open_detections, quarantine_count, health: {engine_cpu_pct, engine_mem_mb, disk_free_pct, db_ok, uptime_s}, is_admin}`. `status` may be omitted; the UI then calls `/status`.
- `POST /scan {kind, paths}` -> `{scan_id}` (or `{id}`). `GET /scan/{id}` -> `{id, kind, state: running|paused|completed|cancelled|error, progress: {files_scanned, files_total?, percent, current_file, threats, elapsed_s}, findings: [Finding]}`.
- (new) `POST /scan/{id}/pause`, `POST /scan/{id}/resume`. A 404/405 shows "not available".
- `Finding` = `{id, path, sha256, verdict, score, threat_name, category, layers: {signature|heuristic|ml: {hit?, score?, probability?, verdict?, reasons: []}}, reasons: [], timestamp, status?: open|quarantined|ignored}`. Layer objects are rendered generically from whichever of those fields exist.
- `GET /detections?verdict=&status=&q=&limit=` -> list of Finding.
- (new) `POST /detections/{id}/quarantine`, `POST /detections/{id}/ignore` (ignore once).
- `GET /quarantine` -> `[{id, original_path, sha256, threat_name, size, quarantined_at}]`. `POST /quarantine/{id}/restore {dest?}` -> `{restored_to}`. `POST /quarantine/{id}/delete`.
- `GET|PUT /settings`: one JSON object, written back whole. Keys used: `scan.{archives, archive_depth, max_file_mb, on_detect: ask|quarantine_signature, scan_removable}`, `realtime.{on_create,on_modify,on_execute}`, `ransomware.protected_folders[]`, `web.allowlist[]`, `notifications.{toasts,detections,updates,protection_changes}`, `cloud.{enabled, ask_before_upload}`.
- `GET /exclusions` -> `[{id, kind: path|extension|hash, value, created_at}]`, `POST /exclusions {kind, value}`, (new) `DELETE /exclusions/{id}`.
- `GET|PUT /schedules` (PUT body `{items: [...]}`): `{id, name, kind, frequency: daily|weekly|interval, time: "HH:MM", days: [0-6], interval_hours, paths[], enabled, next_run}`.
- (new) `GET /update` -> `{signature_version, model_version, last_check, last_success, rollback_available}`. `POST /update/check` -> `{available, latest: {signatures, size}}`. `POST /update/apply`. (new) `POST /update/rollback`, `POST /update/import` (multipart field `file`).
- `GET /firewall/rules` -> `[{id, name, direction: in|out, action, program, remote_ip, port, protocol}]`. `POST /firewall/rules` with the same fields minus id. (new) `DELETE /firewall/rules/{id}`. `GET /network/connections` -> `[{pid, process, local, remote, state, proto}]`.
- `POST /web/check {url}` -> `{verdict, score, reasons[]}`.
- (new) `GET /reports` -> `[{id, kind, started_at, duration_s, files_scanned, threats, state}]`. `GET /reports/{id}?fmt=json|html|csv` is downloaded as a blob.
- `POST /protection/{module}/toggle {enabled: bool}` -> `{enabled}`.
- SSE `/api/events`: `data: {"type": "detection|quarantine|update|protection|scan|status|info", "level"?: ok|warn|bad|info, "title"?, "message"?, "path"?, "verdict"?}`. Detections with a bad level stay on screen until dismissed.
- Errors: HTTP 403 or `code: "needs_admin"` shows the administrator message; 401 shows the token message; network failure shows the offline state.
- Dropped files only give a path when the host exposes one (`pywebviewFullPath`). An optional `window.pywebview.api.pick_paths()` adds a Browse button.

## v3 pages and events
Files: `js/v3-common.js`, `views-{ai,apps,incidents,net,extras}.js`, `events.js` (topic toasts), `mock-v3.js`.
Routes: `#/setup/{ai,behavior}`, `#/tools/{incidents,apps,browser,privacy,mail,vault,breach,cleanup,drives,vuln,quiet,backup}`.
Mock events: `?mock=1&demo=all|none|<topic,...>`. Which pages still need matching to the backend: `docs/progress/ui.md`.
