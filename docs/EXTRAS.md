# Extras (contracts v3, section E)

Code: `src/aegis/extras/`, wired by `plugins/{vault,breach,cleanup,drivehealth,vuln,performance,backup}.py`.
All paths are under `/api` and need the bearer token.

Errors are `{error, code, message, detail}`. A malformed JSON body gives the app's `422 invalid_request`.
Times are Unix seconds. Sizes are bytes.

## Vault

Master password -> scrypt (N=2^16, r=8, p=1) -> AES-256-GCM, fresh nonce per entry. The whole vault is also
wrapped with Windows DPAPI, so it opens only for the Windows account that made it (reinstalling Windows or
deleting the account loses it; say so in the UI). The master password is never stored and cannot be recovered.
Wrong passwords: from the 3rd failure the wait is 5, 10, 20 ... up to 300 s, kept across restarts.

| Route | Body | Response |
|---|---|---|
| GET `/vault/status` | | `{exists, unlocked, locks_in_s, retry_after_s, auto_lock_minutes, clipboard_clear_s, min_password_length, entries}` |
| POST `/vault/create` | `{password}` (10+ chars) | status |
| POST `/vault/unlock` | `{password}` | status |
| POST `/vault/lock` | | `{ok, unlocked:false}` |
| POST `/vault/change-password` | `{old_password, new_password}` | status |
| PUT `/vault/settings` (unlocked) | `{auto_lock_minutes 1-120?, clipboard_clear_s 5-300?}` | status |
| POST `/vault/generate` | `{length 8-128?, upper?, lower?, digits?, symbols?, avoid_ambiguous?}` | `{password}` |
| GET `/vault/entries?q=` | | `{items:[{id, site, username, has_password, has_notes, updated}]}` |
| POST `/vault/entries` | `{site, username?, password?, notes?}` | full entry |
| GET `/vault/entries/{id}` | | `{id, site, username, password, notes, created, updated}` |
| PUT `/vault/entries/{id}` | any of the four fields | full entry |
| DELETE `/vault/entries/{id}?confirm=true` | | `{ok}` |
| POST `/vault/entries/{id}/copy` | `{field:"password"\|"username"}` | `{ok, clears_in_s}` |

Codes: `423 vault_locked`, `403 wrong_password {retry_after_s}`, `429 locked_out {retry_after_s}`, `409 no_vault`,
`409 vault_exists`, `422 weak_password`, `422 confirm_required`.
The copied value is kept out of Windows clipboard history and cloud clipboard, and cleared later only if the
clipboard still holds it.

## Breach alerts

Passwords use the HIBP range API: only the first 5 characters of the SHA-1 hash leave the PC (with padding).
Email checks need the user's own HIBP key; the address is sent to haveibeenpwned.com (tell the user).

| Route | Body | Response |
|---|---|---|
| GET `/breach/status` | | `{has_key, key_masked, last_vault_check:{checked, breached, ts}\|null}` |
| PUT `/breach/settings` | `{hibp_api_key}` (`""` removes) | status |
| POST `/breach/password` | `{password}` | `{breached, count, advice}` |
| POST `/breach/vault` (unlocked) | | `{checked, breached, ts, results:[{id, site, username, count}]}` |
| POST `/breach/email` | `{email}` | `{breached, count, breaches:[{name, domain, date, data[]}]}` |

Codes: `409 no_api_key`, `403 invalid_key`, `429 rate_limited {retry_after_s}`, `502 breach_service_*`.
Event: `vault.breach_found {count, entries:[{id, site}], message}`.

## Junk cleanup

| Route | Body | Response |
|---|---|---|
| GET `/cleanup/preview` | | `{preview_id, expires_in_s, total_bytes, categories:[{id, label, size_bytes, file_count, deletable, blocked_reason, requires_admin, permanent, truncated, sample:[{path, size_bytes}]}]}` |
| POST `/cleanup/run` | `{preview_id, categories:[id], confirm:true}` | `{deleted, freed_bytes, skipped, results:[{id, deleted, freed_bytes, skipped, blocked_reason}]}` |

Ids: `user_temp, windows_temp, chrome_cache, edge_cache, brave_cache, firefox_cache, windows_update, recycle_bin`.
`blocked_reason`: `browser_open`, `needs_admin` or null. Deletion is permanent: show a confirm modal saying so.
Only previewed files are removed; files changed since the preview, links and files in use are skipped; temp files
younger than a day are left alone. A preview works once (`409 preview_expired`).

## Drive health

GET `/health/drives` -> `{overall:"ok"|"warning"|"critical"|"unknown", disks:[{id, name, media_type, size_bytes,
health, operational_status, predict_failure:bool|null, status, advice}], volumes:[{mount, fstype, total_bytes,
free_bytes, free_pct, status}], smart_available, failure_predicted, notes[], checked_at}`. Cached 60 s.
SMART prediction normally needs administrator rights.

## Vulnerability check (report only, changes nothing)

GET `/vuln/status` -> `{result: <scan result>|null}`. POST `/vuln/scan` (can take a minute) ->
`{checked_at, windows:{product, version, build, pending_updates|null, reboot_required},
apps:{available, message, items:[{name, id, current, available, source, truncated, update_command|null}]},
checks:[{id:"defender"|"smb1"|"rdp"|"updates"|"reboot", title, status:"ok"|"warning"|"risk"|"unknown", detail,
recommendation}], summary:{outdated_apps, issues}}`.
The Defender recommendation is always to turn it on. Aegis never accepts winget agreements for the user.
`pending_updates` comes from Windows Update's offline cache.

## Low system impact

| Route | Body | Response |
|---|---|---|
| GET `/performance/status` | | `{quiet, reasons:["manual"\|"fullscreen"\|"high_cpu"], since, manual:bool\|null, manual_remaining_s, cpu_pct, deferred, settings}` |
| PUT `/performance/settings` | `{mode:"auto"\|"off"?, fullscreen_detect?, cpu_detect?, lower_priority?, cpu_threshold 30-100?, cpu_sustain_s 0-600?, poll_s 1-60?}` | status |
| POST `/performance/quiet` | `{enabled:true\|false\|null, minutes 1-1440?}` (null = automatic) | status |

Event: `performance.mode {quiet, reasons, message}`. While quiet the Aegis process runs at below-normal priority.

### For the scheduler and real-time owners

Nothing calls this yet. Signature checks must never be skipped or deferred.

```python
perf = getattr(core, "performance", None)

# Scheduler.run_due(): check BEFORE _fire(), so last_run stays unchanged and the scan starts when quiet ends.
# (_fire() records last_run first, so checking inside it would lose the occurrence.)
if perf and perf.should_defer("scheduled_scan"):
    continue

# Real-time: run signature checks immediately, queue only the extra work (heuristics, ML, AI).
if perf:
    perf.run_or_defer(path, lambda p=path: deep_analyse(p))   # one per key, max 2000, else runs now
else:
    deep_analyse(path)
```

`Scheduler` has no `core` reference: pass it a callable such as `lambda: aegis.extras.performance.is_quiet(core)`.
`core.performance.quiet` is a plain bool. The queue is in memory only.

## Backup

Store: `<destination>\AegisBackup\<id>\` with `meta.json` and `<milliseconds>_<name>` versions (same layout as
the ransomware safe copy). Copies are not encrypted. Backups run on demand only.

| Route | Body | Response |
|---|---|---|
| GET `/backup/status` | | `{settings:{sources, destination, max_versions, max_file_mb, max_total_mb}, destination_available, progress:{running, copied, current}, last}` |
| PUT `/backup/settings` | any settings key | status |
| POST `/backup/run` | | `{started:true}` (poll status) |
| POST `/backup/cancel` | | `{ok}` |
| GET `/backup/files?q=&limit=&offset=` | | `{total, items:[{id, path, versions, latest_ts, size_bytes}]}` |
| GET `/backup/files/{id}` | | `{id, path, versions:[{version, ts, size_bytes}]}` newest first |
| POST `/backup/restore` | `{id, version, target_dir?, overwrite?, confirm?}` | `{ok, restored_to, replaced, previous_saved_as}` |

`last`: `{copied, copied_bytes, unchanged, too_large, over_cap, errors, pruned, missing_sources[], cancelled,
finished_at, total_bytes}`.
An existing file is kept unless `overwrite` and `confirm` are both true (it is saved as a new version first);
otherwise the restore gets a "(restored ...)" name. `409 choose_folder`: the original path is outside the chosen
folders, so ask for `target_dir`. When a cap is reached the oldest superseded versions go first; the newest copy
of a file is never removed.
Other codes: `409 not_configured`, `409 destination_missing`, `409 already_running`, `422 overlap`, `422 bad_path`.
