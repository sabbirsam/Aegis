# Aegis Shield browser extension (Chrome and Edge)

Source: `extension/` (Manifest V3, plain JavaScript, no remote code, no build step).
App side: `src/aegis/plugins/browser.py`.

## What it does
- Checks each top-level address. Dangerous ones are replaced by a warning page with **Go back** and
  **Proceed anyway** (remembered per site until the browser closes). Suspicious ones only mark the badge.
- Scans finished downloads with the app. Nothing is paused or deleted unless you choose it (notification
  button or popup). A download from a dangerous address that is still running can be paused.
- When the app is closed it uses a saved copy of the blocklist. Downloads are then **not** file-scanned.

## How it finds the app
The app's UI port is random and that API refuses other origins, so the plugin opens a second listener on
`127.0.0.1`, port **8765** (next free of 8766 to 8769). It serves only `/api/browser/*` for the extension.
The extension cannot read files, so it probes those ports with `GET /api/browser/ping`; a paired extension
requires an HMAC proof made from its token before it sends the token or any address. The chosen port is
also written to `<data dir>/browser.json` for the installer and support. `AEGIS_NO_BRIDGE=1` disables it.
No change to `api/app.py` is needed.

## Pairing
1. The UI calls `POST /api/browser/pair/start` and shows the 8-character code (5 minutes, one use, 5 tries).
2. The user types it into the extension's settings page, which calls `pair/complete` from its own origin.
3. The app returns a random token once and stores only its SHA-256, per extension id.
`DELETE /api/browser/pair/{extension_id}` removes a browser.

## Routes
Main API (app token, for the UI): `POST /browser/pair/start`, `POST /browser/pair/complete`,
`POST /browser/check-url`, `POST /browser/check-download`, `GET /browser/status`,
`DELETE /browser/pair/{id}`.
Bridge (pairing token + `X-Aegis-Extension`): `ping`, `pair/complete`, `check-url`, `check-download`,
`blocklist`, `status`. CORS headers are sent only to paired `chrome-extension://` / `extension://` origins
(and, while a code is pending, on `ping` and `pair/complete`).

## Installing (installer and UI)
Windows home PCs do not allow silent extension installation. The installer should copy `extension/` next to
`AegisShield.exe` (path returned as `extension_dir` by `/browser/status`). The UI should show the steps in
`extension/help.html`: open `chrome://extensions` or `edge://extensions`, turn on Developer mode, **Load
unpacked**, pick that folder, then pair. Publishing to the Chrome Web Store and Edge Add-ons would give
one-click install and updates.

## Privacy
Permissions: `webNavigation`, `downloads`, `storage`, `notifications`, `alarms`, and
`http://127.0.0.1/*`. No page content is read. Local and private-network addresses are not sent. No history
is stored: the last few addresses per tab (for "Go back") and pending warnings live in memory-only session
storage. The app logs only the host name of blocked sites and the path of dangerous downloads.

## Limits
- Manifest V3 cannot hold a navigation while it is checked, so a dangerous page may start loading for a
  moment before the warning replaces it.
- Only top-level pages are checked, not frames, scripts or images.
- Private/incognito windows need "Allow in Incognito" turned on by the user.
- Heuristics and a small local blocklist: many dangerous sites will not be recognised.
- Another program running as the same Windows user can read the app's data, so pairing is not a defence
  against malware already on the PC.
