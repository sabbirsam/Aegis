# UI progress (stopped at a stable point, 2026-12-23)

## Pages done (all render in `?mock=1`, no console errors)
Overview, Computer scan, Update, Tools, Setup, Advanced setup (response mode), AI protection, Behaviour protection,
Incidents + detail, Restricted apps, Browser protection, Privacy connection, Email scanning, Vault, Breach check,
Junk cleanup, Drive health, Vulnerability check, Quiet mode, Backup, Account (Project card), About.
Action toasts for every v3 topic.

## Not done, in order: match the real backend
These show "Available in the next update" in the real app (list `NOT_YET` in `js/v3-common.js`). For each one:
change the page AND `js/mock-v3.js` to the real shape, then remove it from the list.
1. `setup/ai`: GET /ai/keys is `{keys,strategy}`; masked field `key`; status `ready|cooling|invalid|disabled`; `today.failures`;
   `cooldown_until` in unix seconds; settings `auto_analyze, auto_analyze_unsigned, send_content_allowed` (needs a toggle, else
   "Send file to AI" returns 403); /ai/analyze returns `{status,result,message}` (also used by the detection drawer, still unmatched).
2. `setup/behavior`: settings are `{containment:{auto}, baseline:{learning_days}, watch:{reliable_mode}, honesty}`; profiles carry
   `baseline{}` and `learning`. /ai/explain-behavior takes `{evidence:{app,path,sha256,signer,owner_software,timeline}}`
   and returns the explanation without saving it ("Ask AI again" still sends `incident_id`).
3. `tools/browser`: docs/BROWSER_EXTENSION.md. `paired` is a list (add Remove: DELETE /browser/pair/{id}); code lives 5 min; no checks-today counts.
4. `tools/vault, breach, cleanup, drives, vuln, quiet, backup`: docs/EXTRAS.md is exact. Vault copy must say it is protected by
   the master password and tied to this Windows account. Vault minimum password is 10.
5. `tools/mail`: status `{realtime,watched,scanned,threats,recent,notes}`; scan `{verdict,scanned,items[]}`.

## Live in the real app but only partly matched
- Privacy: show `notes[]`, `bootstrap` progress, `system_proxy_requested`; drop the duplicate "Any country" option; no size/source field.
- Incidents: use `options[]` to choose buttons; fall back to `explanation` when `ai` is empty; show `never_contain`;
  `actions_taken` items are `{action,target,ok,undone}`; remove returns `uninstall_string`.
- Restricted apps: `suspend_on_violation` is global (/response/settings), not per rule: move the checkbox to Advanced setup.
  Restrict-from-detection should omit empty `watched_folders` so backend defaults apply.
- Events: toasts for `ai.*`, `performance.mode`, `vault.breach_found`, `web.blocked` should prefer the `message`/`title` fields.
- Tools: processes `pending`/`signed:null` should read "Checking"; cleaner should hide Reset when `can_reset` is false;
  terminate 409 `needs_force` needs a second confirm. `api.js` treats every 404 as "not available".

## Side bars and native dialogs
Removed. Native confirm/alert/prompt calls in js: 0 (existing calls were already the app modal). Side-bar CSS
(border-left/right/inline, inset shadow) matches in ui: 0. Remaining ::before/::after are dots, switch knobs, a chevron and
the banner's diagonal shapes.

## User-reported items
- Full window: done. The report was a browser-test viewport left at 1100x700, not app CSS. Shell width/height equals the
  viewport at 1280x720, 1920x1080, 2560x1440 (at smaller sizes the page scrolls vertically).
- Banner state: done (open incidents = red, waiting detections = amber/red).
- Toast position/layout: done (bottom right, max 380px, one button row for the containment toast).
- Account/About credit and repo link: done.

## Verified
- Obscura: every page in mock mode and main pages in the real app (API started without core.start(), so no watchers ran),
  no console errors. Obscura draws fixed layers and inline-flex wrongly in screenshots, so Playwright was used for
  screenshots, viewport sizes and click-through of toast actions, dialogs and pages.
- Not verified: real actions against the backend (quarantine, restrict, incidents with real data, Tor).

## Resume notes
Serve: `python -m http.server 8799 --bind 127.0.0.1` in src/aegis/ui, open `index.html?mock=1`.
`&demo=all` fires every toast; `&demo=none` fires none; `&state=ok|attention|threat`.
