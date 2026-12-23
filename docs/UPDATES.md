# Aegis Shield updates

Updates carry **protection data only** (rules, ML model weights, URL blocklist). No account, no
subscription. The app never replaces its own executable; if a manifest advertises a newer app
version the UI just shows a notice with a download link.

## Bundle format
A zip containing `manifest.json` plus payload files under `rules/` and `models/` (only `.json`/`.txt`):

```json
{"format":1,"version":5,"released":"2026-11-23T10:00:00Z","notes":"...",
 "app_version":"0.2.0","app_url":"https://example.org/aegis",
 "bundle_url":"aegis-update-5.zip",
 "files":[{"path":"rules/signatures.json","size":1234,"sha256":"..."}],
 "signature":"<base64 Ed25519 over the canonical manifest without 'signature'>"}
```
Canonical form: JSON with sorted keys, `(",", ":")` separators, ASCII-escaped. `version` is a
monotonically increasing integer.

## Verification (all must pass, else nothing is touched)
1. Ed25519 signature checks against a key in `data/keys/update_pubkey.pem` (several PEM keys may be concatenated, for rotation).
2. `version` > installed version (anti-rollback; replaying an old signed bundle is refused).
3. Every path is relative, has no `..`, backslash, drive or absolute part, starts with `rules/` or `models/`, and has an allowed suffix. The zip may contain nothing that is not in the signed list (zip-slip safe: members are read in memory, never extracted by name).
4. Per-file size and SHA-256 match; limits: 100 MB/file, 200 MB total, 500 files, 1 MB manifest.

## Apply and rollback
Apply backs up the current `rules/` and `models/` to `<data>/updates/backup/vN-<ts>/`, builds the new
folders (current + overlay) in a work dir, swaps them in by directory rename, re-hashes the installed
files, then records the new version. Any failure restores the previous folders. The last 3 backups
are kept. Rollback (`Updater.rollback()`, or the UI button) restores the newest backup and sets the
installed version back. Results are logged to the `events` table and `status()`.

## Sources
- **Online (optional)**: set `update.manifest_url` (HTTPS only; empty = silently skipped). The URL serves the signed manifest, which names `bundle_url` (relative to the manifest URL). A background thread honours `update.auto` and `update.interval_hours` (+/-10% jitter, first check delayed 30-120 s). Failures are non-fatal.
- **Offline import**: `Updater.import_offline(path)` accepts a bundle zip or an unpacked folder (UI "Import update").

## Signing
```
python tools/gen_signing_key.py          # private key -> ~/.aegis-dev/update_private.pem, public -> data/keys/update_pubkey.pem
python tools/make_update_bundle.py --key ~/.aegis-dev/update_private.pem --version 5 \
    --out dist/aegis-update-5.zip --manifest-out dist/manifest.json
```
The private key lives outside the repo (`.aegis-dev/` is gitignored). The generated key is for
development; create a production key on a trusted machine, back it up offline, and ship only the public key.

## Hosting on any static host
Upload `manifest.json` and `aegis-update-N.zip` side by side (GitHub Pages, S3/CloudFront, nginx, ...), serve over HTTPS, and set
`update.manifest_url` to `https://host/path/manifest.json`. Hosting needs no secrets: trust comes from the signature, so
a compromised host can only withhold updates, not forge them. Publishing a new version = bump `--version`, rebuild, re-upload both files.
