# Aegis Shield API

All routes are under `/api`, JSON, bearer token (see ARCHITECTURE.md). Errors: `{error, code, detail|message}`, never tracebacks.

## Live
`GET /health`, `GET /status`, `GET /dashboard`, `POST /scan`, `GET /scan/{id}`, `POST /scan/{id}/cancel|pause|resume`,
`POST /scan/{id}/dismiss`, `GET /detections`, `POST /detections/{id}/quarantine|ignore|exclude`, `GET /quarantine`,
`POST /quarantine/{id}/restore|delete`, `GET|PUT /settings`, `GET|POST|DELETE /exclusions`, `GET|PUT /schedules`,
`GET /update`, `POST /update/check|apply|rollback|import`, `GET /firewall/rules|status`, `POST|DELETE /firewall/rules`,
`GET /network/connections`, `POST /web/check`, `GET /reports`, `GET /reports/{id}?fmt=`, `GET /alerts`,
`POST /protection/{module}/toggle`, `GET /fs/list`, `GET /events` (SSE).

### GET /status additions
- `badges`: `{overview, scan, update, setup}` (active problems, undismissed scans with detections, 1 if the detection engine is out of date, disabled modules).
- `problems`: `[{id, title, text, fix_label, fix_action}]`, e.g. "Real-time file system protection is paused".
- `features`: `[{id, title, configured}]` for the Overview tiles.
- `scans`: recent scan cards `[{id, kind, title, state, result (running|detections|clean|...), started, finished, files_scanned, threats, cleaned, dismissed}]`.
- `POST /scan/{id}/dismiss` -> `{ok, scan_id, dismissed}` (404 for an unknown scan).

### Desktop window
`python -m aegis` opens a frameless pywebview window (min 1100x700). `window.pywebview.api` offers `minimize()`, `toggle_maximize()`, `close()`, `is_frameless()`, `pick_paths()`.

## Tools, logs, support and pause (live, `aegis/plugins/tools.py`)
Errors: `{error, code, message, detail}`; `needs_admin` = 403.

| Route | Notes |
|---|---|
| `GET /tools/processes` | `{items:[{pid,name,user,path,cmdline_short,signed,signature,signer,sha256,seen_count,first_seen,risk_score,risk_level,reasons,pending}]}`. `pending`: signature/hash still being computed, refresh to fill in. |
| `POST /tools/processes/{pid}/scan` | Finding with upper-case `verdict`; 409 if the image cannot be read. |
| `POST /tools/processes/{pid}/terminate` `{confirm:true, force?}` | 403 `protected_process` (Windows core, security products, Aegis), `needs_admin`; 409 `needs_force` for explorer.exe. |
| `GET /tools/sysinspector`, `GET /tools/sysinspector/export?fmt=html\|json` | `{generated_at,sections:[{id,title,items:[{name,detail,risk}]}]}` |
| `GET /tools/cleaner` | `{items:[{id,title,description,status,current,expected,can_undo,can_reset,report_only}]}` |
| `POST /tools/cleaner/{id}/reset\|undo` | Returns the item. Backup JSON in `<data>/cleaner_backups`. Defender policies are report-only (409). HKLM, Policies keys and hosts usually need admin. |
| `GET /tools/netinspector` | Passive (ARP/neighbour table, reverse DNS). `{devices,listening_ports,scanned_at}`; `scanned_at` is null until a scan was run. |
| `POST /tools/netinspector/scan` `{confirm:true, subnet?}` | Ping sweep of this PC's private /24 (optional `subnet`, /22 at most), 32 concurrent. |
| `GET /reports/security?days=` | `{days,files_scanned,threats_found,threats_blocked,web_checks,web_blocked,ransomware_blocks,scans,updates,by_day:[{date,threats,files_scanned}]}` |
| `GET /logs?type=&level=&since=&q=&limit=&offset=` | `{items:[{id,timestamp,type,level,module,message}],total}` |
| `GET /logs/export?fmt=csv\|json` | Same filters. |
| `POST /support/diagnostics` | `{path,size}`; settings and logs only, secrets scrubbed, no file contents. |
| `GET /settings/export`, `POST /settings/import` | Plain settings object without secrets; import rejects unknown keys and wrong types (422). |
| `POST /protection/{module}/pause` `{minutes}` or `{minutes:null, until_restart:true}` | `{module,enabled:false,paused_until:ISO\|"restart"}`; resumes automatically, also shown in `/status` `modules.<id>.paused_until`. 409 if already off. |

**Known gap:** `app.py` still registers a 501 stub for `GET /reports/security` ahead of the plugin routes, so that route answers 501 until the stub returns `core.tools.security_report(days)`.
