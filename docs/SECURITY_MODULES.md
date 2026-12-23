# Security modules

Every module is constructed and started inside a guard by `service.AegisCore`; a module that fails to start is reported
under "unavailable modules" on the dashboard and never stops the others. Module toggles are the `protection.*` settings
(`realtime`, `ransomware`, `behavior`, `web`, `firewall_monitor`, `ml`); the UI names are realtime, ransomware, behavior,
web, firewall, ai. All modules are read-only observers except quarantine, firewall rules named `AegisShield:*`, and the
opt-in ransomware process suspend.

## Detection engine (`engine/`)
- **Purpose**: decide whether one file is clean, suspicious or malicious, and say why.
- **How**: exclusions and size limit -> streaming SHA-256/MD5 -> hash exclusion -> signature layer (hash sets, hex byte
  patterns with wildcards/gaps, string rules, built-in EICAR assembled at runtime) -> static features -> heuristic score
  (entropy, packer sections, risky imports, double extensions, script download/execute and obfuscation patterns) -> local ML
  (logistic model per file kind, JSON weights, pure Python inference, top contributing features as reasons) -> verdict.
  A signature hit wins. Otherwise heuristic and ML must both agree to reach SUSPICIOUS/MALICIOUS, and ML alone is capped at
  SUSPICIOUS. Files are only read, never executed.
- **Config**: `scan.heuristics`, `scan.max_file_mb`, `protection.ml`, `engine.thresholds`, `exclusions.{paths,extensions,hashes}`.
- **Limits**: archives are not unpacked; the bundled ML model is trained on synthetic data (see LIMITATIONS); no signature
  trust check (WinVerifyTrust) yet.

## Scanner (`engine/scanner.py`)
- Quick (startup items, run keys, running process images, Temp, Downloads, Desktop, AppData, recent drivers/tasks), Full
  (fixed drives) and Custom scans with pause/resume/cancel, bounded memory, reparse points skipped.
- **Policy**: auto-quarantine only for MALICIOUS with a signature hit, `scan.auto_quarantine_signatures` on, and the path not
  under Windows/Program Files. Everything else is recorded as `reported` and waits for you.
- **Config**: `scan.*`, `exclusions.*`.

## Real-time protection (`protection/realtime.py`)
- **How**: watchdog (ReadDirectoryChangesW) on the watched roots; events are debounced until the file stops changing,
  de-duplicated, queued (bounded, drop-oldest) and analysed by a low-priority worker. New process images are queued by a 2 s
  poll ("on execute" is detection after launch, not blocking).
- **Defaults set by the core** (noise control): roots are Downloads, Desktop, Temp and the Startup folders; the whole user
  profile is off (`realtime.include_user_profile=false`). Add roots with `realtime.extra_paths`, replace with `realtime.paths`.
- **Config**: `realtime.{paths, extra_paths, include_user_profile, whole_drives, scan_all_files, debounce_s, workers,
  max_file_mb, on_execute, exec_poll_s, auto_quarantine, motw_boost, ignore_dir_names}`.
- **Safety**: skips the data dir/vault and exclusions; never auto-acts on system paths; non-signature threats publish a
  `threat` event that stays pending in Threats until you quarantine, ignore once or exclude.

## Ransomware shield (`protection/ransomware.py`)
- **How**: hidden canary files in Documents/Desktop/Pictures (any change alerts), a sliding-window burst detector (mass
  modification, rename-to-new-extension, high-entropy rewrites, ransom-note names), best-effort writer attribution,
  protected folders (`protected_folders`), optional versioned safe copies.
- **Config**: `ransomware.{canaries, window_s, mass_threshold, rename_threshold, entropy_threshold, alert_threshold,
  auto_suspend, trusted_processes, allowed_apps, safe_copy.*}`, `protected_folders`.
- **Safety**: alert-only by default. `auto_suspend` (off) only suspends, never kills, never system processes or Aegis itself,
  and needs strong attribution. Known bulk tools (archivers, sync, IDEs) are discounted.

## Behavior monitor (`protection/behavior.py`)
- **How**: polls the process table and scores new processes with explainable rules (Office/browser -> script host,
  execution from Temp/Downloads/AppData, LOLBin misuse, obfuscated PowerShell, masquerading); diffs Run keys, Startup
  folders and scheduled task names against a stored baseline.
- **Config**: `behavior.{interval_s, persistence_interval_s, alert_threshold, info_threshold, max_alerts_per_min,
  analyze_existing}`.
- **Safety**: user mode, read-only; never kills, hooks or injects. Alerts are rate limited.

## Web protection (`protection/web.py`)
- **How**: offline URL heuristics (brand look-alikes, suspicious TLDs, shorteners, credential words, IP hosts,
  `javascript:`/`data:`), a local blocklist (`data/rules/blocklist-urls.json`, updatable), allowlist, and download-origin
  checks (Zone.Identifier plus the file scan via `core.scan_file`).
- **Config**: `web.allowlist`, `web.history_scan` (off). Cloud reputation exists only as an interface and is never called
  unless `cloud.enabled` and `web.cloud_lookup` are both true and a provider is registered.
- **Limits**: it checks addresses you give it; it does not filter browser traffic.

## Firewall and network monitor (`protection/firewall.py`)
- **FirewallManager** wraps `netsh advfirewall`. It creates/changes/deletes only rules named `AegisShield:*`, validates every
  argument, and profile on/off needs explicit confirmation. Without admin rights it returns `needs_admin` (HTTP 403 in the API).
- **NetworkMonitor** (psutil) lists connections and flags unusual ports, bursts, non-routable peers and exposed listeners
  from user-writable paths. `network.trusted_processes` (defaults include Windows shell/toast processes) suppresses the
  exposed-listener flag for those names. Other keys: `network.{interval_s, burst_threshold, suspicious_ports, reverse_dns}`.
- **Limits**: netsh output is parsed in English; it observes, it does not block connections itself.

## Quarantine (`quarantine.py`)
XOR-obfuscated, SHA-256 verified copy in `<data>/quarantine`, original removed only after verification (a locked file stays
untouched), restore verifies the hash and refuses to overwrite, delete overwrites the vault file then removes it, everything
is audited in `events`. The vault is unreachable through the API (paths into it are refused). XOR is obfuscation to stop
accidental execution, not encryption.

## Updater (`updater.py`)
Ed25519-signed bundles of rules/models/blocklist only, anti-rollback, zip-slip safe, size limits, atomic swap with backups and
rollback. Online (`update.manifest_url`, https) or offline import. After an apply or rollback the core reloads signatures,
model and blocklist. Details: docs/UPDATES.md.

## Scheduler, reports, notifications
Daily/weekly/interval scans with catch-up after a missed run (`schedules`); scan and threat reports as JSON/CSV/HTML
(`reports.py`, CSV formula-injection safe, HTML escaped); toasts via PowerShell `NotifyIcon` (best effort,
`notifications.toast`).

## Core and API (`service.py`, `api/app.py`)
- Dashboard status: **threat** (unresolved malicious detections, or real-time off), **attention** (other module off,
  suspicious items waiting, update server configured but never/stale (>7 days) updated, no scan in >7 days, module failed),
  else **protected**. Each cause carries a fix action the UI can run.
- Alerts from realtime/ransomware/behavior/network are stored in `events` (module `alerts`) and shown as toasts.
- API: 127.0.0.1 only, random per-launch bearer token (constant-time compare; `?token=` only for the SSE stream and the
  first page load), foreign Host or Origin rejected, no CORS, UNC/device/`..`/ADS paths refused, errors never include
  tracebacks, updater manifests never returned, CSP on the page.

## AI verdicts (`ai/`, `plugins/ai.py`)
Advisory only: an AI answer never quarantines, deletes or blocks anything.

- **Keys**: any number of Anthropic, Gemini and OpenAI-compatible keys. Stored in SQLite encrypted with Windows DPAPI
  (current user), shown masked (`sk-…abcd`), never written to events or logs. The server address of a stored key cannot be
  changed without typing the key again. Custom addresses must be https (plain http only for this PC).
- **Rotation**: `failover` (lowest `priority` first) or `round_robin`. A 429 or quota error cools the key down for
  `retry-after` seconds (else 60) and the next key is tried at once; 401/403 marks the key invalid until a test succeeds or
  the key is replaced. A refusal or schema failure means "no verdict" and does not rotate.
- **What is sent**: file name, location class, hashes, size, PE and script facts, suspicious imports, signature status, our
  heuristic and detection reasons, and at most 60 printable strings of 80 characters (programs and scripts only, never
  documents). Windows user names and e-mail addresses are redacted from text. File content (first 32 KB) is sent only when
  `send_content_allowed` is on **and** the request has `include_content: true`; background analysis never does that.
  Program-derived text is wrapped as untrusted data and the model is told to ignore instructions in it. This lowers, but
  does not remove, the chance that a hostile file talks the model into a wrong answer.
- **Cache**: verdicts by sha256 and model for 30 days; behaviour explanations by sha256 plus a hash of the evidence.
- **Background**: new suspicious detections are analysed (`ai.auto_analyze`, on by default, does nothing without a key)
  and `detection.action_needed` is published again with `ai`. `ai.auto_analyze_unsigned` (off by default) also checks new
  unsigned programs and scripts in Downloads every 30 s; a bad answer creates a "suspicious" detection for the user.
- **Behaviour** (`core.ai.explain_behavior`): answers within 15 s; without a key, network or answer it returns a
  rule-based summary marked `provider: "local"`.
- **Routes** (under `/api/ai`): `keys` (GET, POST), `keys/{id}` (PUT, DELETE), `keys/{id}/test`, `test-all`, `settings`
  (GET, PUT), `analyze`, `results/{detection_id}`, `explain-behavior`, `usage`.
- **Limits**: offline or with no key nothing changes elsewhere in the app. Provider model names and free quotas change;
  the Gemini and OpenAI defaults may need updating in settings.

## Response and app control (`protection/appcontrol.py`, `containment.py`, `behavior_profile.py`, `plugins/appcontrol.py`)
What Aegis does after something suspicious turns up, and what it does with a program you decide to keep. Everything
is user mode: there is **no kernel driver**, so Aegis reacts after a program has started, never before.

**Response modes** (`response.auto_quarantine`, Settings > Response)
- `signature` (default): a MALICIOUS finding backed by a signature hit is moved to quarantine automatically, unless
  it sits under Windows or Program Files. Heuristics, ML or AI alone never act on their own.
- `never`: nothing is quarantined automatically; every finding waits for you.
- Either way a finding publishes `detection.quarantined` or `detection.action_needed`, and a file you keep under
  restrictions or allowed once is recorded but not re-quarantined or re-toasted.

**Choices on a detection**: quarantine, restrict, allow once (until Aegis restarts), exclude. From quarantine you can
restore, or restore and restrict. Restoring only ever happens on your click, and the file hash is checked first (a
changed file is refused).

**Restrict rules** ("keep, but limit and watch")
- Network `block`: one outbound `AegisShield:` Windows Firewall rule for the program. `allowlist`: Windows Firewall
  lets a block rule beat an allow rule, so the list is implemented as a block on every address except the allowed ones
  (loopback always stays open), plus matching allow rules. Host names are re-resolved every 30 minutes; a changed
  address set is added as a new generation before the old rules are deleted, so there is no gap. `allow`: no network
  rule. Allowed ports can narrow an allowlist.
- File access `low_integrity`: the program's mandatory integrity label is set to Low with `icacls`. It applies the
  next time the program starts, and may need administrator rights (reported as `needs_admin`).
- A light monitor (every 3 s) logs starts, connections, child programs and opened files in watched folders. Anything
  outside the rule publishes `appcontrol.blocked`. Optionally (`suspend_on_violation`, off by default) the program is
  suspended; system processes, security software and Aegis itself are never suspended.
- Undoable: deleting or editing a rule removes its firewall rules and sets the label back to Medium. If something
  cannot be removed (for example no admin rights) the rule is kept and the error is shown. Aegis only ever touches
  rules whose name starts with `AegisShield:`; Defender and other rules are left alone.

**Behaviour protection and containment**
- Each program (path plus hash) gets a baseline of the network destinations, file areas, child programs and autoruns
  it shows during a learning window (3 days and 10 runs). Novelty alone is not an incident for a trusted install;
  reading browser, wallet, credential, SSH or chat-token files that belong to another program, or reading many
  documents in a minute, is.
- When an incident opens, the setting `containment.auto` decides: `ask` (the shipped default until this has been
  tested on real PCs: nothing is stopped, you get an alert and choose), `high_confidence` (suspend the process tree,
  add an outbound firewall block, optionally set Low integrity), or `off`.
- Never contained, alert only: Windows and system processes, security software, Microsoft-signed programs, verified
  signed programs in Program Files, and Aegis itself.
- Each incident shows a timeline, the owning installed software (from the Uninstall entries) and an AI or rule-based
  explanation. The explanation is advice; the AI never removes or blocks anything.
- Choices on an incident: keep contained (turns into a restrict rule), remove (kill, then reversible quarantine,
  with the uninstall command shown), restore (resume and drop every containment step), report.
- **Allow** has four levels: watch (accept what happened, keep alerting on anything new); watch and stop on the next
  suspicious action (contain automatically next time even in `ask` mode); allow with limits (keep contained as a
  restrict rule); trust fully (never alert on this exact version again; remove it from Settings at any time).
- Every containment step is recorded and undoable: resume, firewall rule delete, label back to Medium.
- Reliable mode (needs administrator rights, off by default) enables file auditing (a SACL) on the watch-list files and
  reads Security event 4663, which names the process even for very short reads. The original SACLs and the audit
  policy are saved first and restored when you turn it off.

**Honest limits**
- Restricting a malicious program reduces risk; it does not make it safe. Information stealers often finish within
  seconds of their first run, before any rule or poll reacts. Remove what you do not trust.
- Without reliable mode, detection is by polling every 1.5 s, so a program that opens, copies and closes a file between
  two polls is missed. Detection happens after access began: data may already have been read.
- File-system watcher events are not tied to a process; they are logged as activity, not violations.
- Low integrity takes effect on the next start. Firewall rules only cover the program itself, not programs it starts
  (those are reported as child-process activity).
- A suspended or blocked unsigned backup or admin tool is a possible false positive, which is why automatic
  containment stays on `ask` until it has been tested on real machines.
- No kernel driver means no pre-execution blocking and no protection against a program running with admin rights that
  removes Aegis's rules. Keep Microsoft Defender on.
