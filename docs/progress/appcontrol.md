# App-control agent: progress (stopped at a stable point, 2026-12-23)

Spec: docs/CONTRACTS_V3.md section B, plus docs/USER_REQUIREMENTS.md item 8 (behaviour baselines, containment, incidents).

## Done (code written, imports cleanly, the existing suite passes)
- `src/aegis/protection/appcontrol.py` (new)
  - Response flow helpers: `response_mode`, `auto_quarantine_allowed`, `exempt_action`, `publish_detection`.
  - `AppControl`:
    - rules CRUD stored in SQLite (`appcontrol_rules`, `appcontrol_activity`)
    - enforcement through FirewallManager, `AegisShield:` rules only:
      - block mode
      - allowlist mode: a complement-CIDR block plus allow rules, because block rules beat allow rules in Windows Firewall; loopback is always allowed
    - Low integrity label via icacls; `needs_admin` is reported
    - apply/undo, generation-based `refresh_allowlists` diff (every 30 min)
    - `restrict_detection` (restores from quarantine, with a pending exemption so real-time does not re-quarantine)
    - `allow_once_detection` (session only)
    - monitor `tick()`:
      - process discovery by path, or by sha256 with a same-size pre-filter
      - connections, child processes, open files in watched folders
      - `appcontrol.blocked` plus an audit event
      - suspend-on-violation, off by default, never for system processes or Aegis
    - file events from `realtime.listeners` or a light watchdog observer
- `src/aegis/protection/behavior_profile.py` (new): `BehaviorProfiles`
  - learning window of 3 days or 10 runs
  - kinds: net, area, child, autorun
  - `categorize()` file areas
  - learn and reset
- `src/aegis/protection/containment.py` (new):
  - sensitive-asset watch list and `classify_asset`
  - Uninstall-registry `owner_software`
  - `SaclAuditor`: auditpol and SACL backup/restore, plus a wevtutil 4663 parser
  - `Containment`:
    - evidence and incidents (`behavior_incidents`)
    - auto mode `high_confidence|ask|off`
    - never-contain list
    - steps: suspend tree, firewall block, optional low IL
    - options: keep_contained, allow, remove (kill + Quarantine), restore, report
    - rule-based explanation, with `core.ai.explain_behavior` feature-detected
    - subscribes to behavior-monitor `alert` events
- `src/aegis/plugins/appcontrol.py` (new): sets `core.appcontrol` and `core.containment` and exposes these routes:
  - `GET/PUT /response/settings`
  - `GET/POST /appcontrol/rules`, `GET/PUT/DELETE /appcontrol/rules/{id}`, `POST /appcontrol/rules/{id}/apply`
  - `POST /appcontrol/refresh`, `GET /appcontrol/activity?rule_id=`, `GET /appcontrol/status`
  - `POST /detections/{id}/restrict`, `POST /detections/{id}/allow-once`
  - `GET /incidents`, `GET /incidents/{id}`, `POST /incidents/{id}/{keep_contained|allow|remove|restore|report}`
  - `GET/PUT /behavior/settings`, `GET /behavior/profiles`, `POST /behavior/profiles/{id}/reset`
- Minimal, commented edits to existing files:
  - `engine/scanner.py` `_handle_threat`/`_record`: response mode, exemptions, publishes the `detection.*` event
  - `protection/realtime.py`:
    - `listeners` hook in `notify`
    - `handle_finding` respects the response mode and exemptions, then publishes the `detection.*` event
    - `needs_approval` is now `action == "reported"`
  - `service.py`:
    - `detection_view` gains a `restricted` status, and `allowed_once` counts as ignored
    - `list_detections` gains `status=restricted`
    - `_on_bus` shows OS toasts for `appcontrol.blocked` and `behavior.contained`
- `tests/test_realtime.py`: two assertions updated to expect `detection.quarantined` and `detection.action_needed` after the legacy `threat` event.

## Not done yet (in this order)
1. **tests/test_appcontrol*.py: none written yet.** Every test must use fakes: a fake FirewallManager runner with `is_admin=True`, a fake icacls runner, a fake resolver, and a fake proc_api. Cover:
   - section B:
     - rule lifecycle
     - apply/undo for block, allowlist and low_integrity
     - `needs_admin` when icacls says "Access is denied"
     - allowlist re-resolution diff
     - monitor violations: network, process, file
     - suspend never for self or system
     - response mode `signature` vs `never`, for signature hits and heuristic hits, in both scanner and realtime
     - restrict-from-quarantine flow
     - allow-once
   - behaviour work:
     - baseline learning vs deviation
     - watch-list hit
     - never-contain list
     - contain then allow (resume)
     - remove-to-quarantine
     - owner-software match against a fake registry list
     - SACL enable/disable with a fake runner
     - 4663 XML parse
   - all routes via TestClient, with `core.appcontrol._firewall`, `.icacls` and `.proc` (plus the same on `.containment`) replaced by fakes.
2. Append a "Response and app control" section to docs/SECURITY_MODULES.md. Cover:
   - the honest limits: restricting does not make malware safe, and stealers act on first run
   - block rules win over allow rules, which is why the allowlist is a complement-CIDR block
   - Low IL applies on the next start
   - watchdog events are not attributed to a process
   - default polling misses short reads, and reliable mode (admin, SACL) catches them
   - containment is user mode, with no kernel driver
3. Review items:
   - `Containment` starts its 1.5 s poll thread on `core.start()`. Consider making `containment.enabled` default to false until it has been tested on real machines.
   - Auto-containment on mass Documents reads may hit unsigned backup tools. Signed tools in Program Files are already alert-only.
   - `rules_create` calls `clean_path` from `api.app`, which raises ApiError and produces `{error, code, detail}` rather than `{error, message}`.
4. Optional: `detection.action_needed` re-publish when the AI verdict arrives. The AI agent owns that.

## Test and selftest state at stop
- `.venv\Scripts\python -m pytest -q`: **460 passed, 2 skipped** (whole suite, other agents' tests included). One earlier run showed 2 failures in `test_engine_heuristics.py`, but that file passed on its own and in the next full run; it was being changed by another agent.
- `$env:PYTHONPATH="src"; .venv\Scripts\python -m aegis --selftest`: **PASS**. The default mode `signature` still auto-quarantines signature hits.

## Notes for whoever resumes
- Default settings:
  - `response.auto_quarantine=signature`
  - `appcontrol.{monitor_interval_s:3, resolve_interval_s:1800, suspend_on_violation:false}`
  - `containment.{auto:high_confidence, low_integrity:false, threshold:60, high_confidence:100}`
  - `baseline.{learning_days:3, learning_runs:10}`
  - `watch.{poll_s:1.5, mass_read_threshold:25, reliable_mode:false}`
- Event payloads:
  - `detection.action_needed` `{detection_id, path, name, threat_name, verdict, score, reasons, source, actions, note, mode}`
  - `detection.quarantined` `{..., quarantine_id, actions:[restore, restore_and_restrict]}`
  - `appcontrol.blocked` `{app, path, kind, target, rule_id, pid, enforced, why, suspended}`
  - `behavior.contained`: the incident view `{incident_id, pid, app, path, sha256, owner_software, signer, timeline[], actions_taken[], contained, severity, score, summary, options[], never_contain}`
  - `behavior.explained`: the AI explanation, advisory only
- Firewall rule names must match `^[A-Za-z0-9 _.\-()#]{1,100}$` after the prefix, for example `AppControl r12 g3 block v4 0` or `Contain i5 block`.
- Nothing touches Defender or any non-`AegisShield:` rule. AI never removes anything; remove happens only on a user click and goes through the reversible Quarantine.
