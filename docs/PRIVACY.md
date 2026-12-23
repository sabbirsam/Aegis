# Privacy connection (Tor) and mail scanning

## Privacy connection
Code: `src/aegis/privacy/`, `plugins/privacy.py`.

Routes: `GET /privacy/status`, `GET /privacy/countries`, `POST /privacy/install`,
`POST /privacy/connect {country?, system_proxy}`, `POST /privacy/disconnect`,
`POST /privacy/vpn/open {id}`. Install and connect return at once; poll `status` (states:
`not_installed`, `installing`, `disconnected`, `connecting`, `connected`, `error`).

- **Install** happens only when the user clicks. The newest stable Windows x86_64 Expert Bundle is taken from
  torproject.org's download page (or setting `privacy.bundle_url`, which must also be on torproject.org),
  checked against `sha256sums-signed-build.txt` and unpacked into `<data dir>/privacy/tor`.
- **Run**: `tor.exe` as a child process with a generated torrc: SOCKS `127.0.0.1:9150`, HTTP tunnel `9151`
  (settings `privacy.socks_port`, `privacy.http_port`), `ExitNodes`/`StrictNodes 1` for a chosen country,
  and `__OwningControllerProcess` so Tor exits if Aegis dies. Connecting gives up after 150 seconds.
- **System proxy** (optional): set only after Tor is fully connected, with http/https through the HTTP
  tunnel (names resolved inside Tor). The previous settings are saved first and restored on disconnect,
  Tor exit, app exit and next app start. Settings you changed yourself in the meantime are left alone.
- **If the PC loses internet after a crash**: start Aegis Shield once, or turn the proxy off in
  Windows Settings > Network & internet > Proxy.
- **Exit IP** comes from check.torproject.org through Tor; its country from the bundle's GeoIP file.
- **Own VPN**: WireGuard, OpenVPN GUI and OpenVPN Connect are detected and can be opened. Nothing in them
  is configured.

### Honest limits (also in `status.notes`)
Slower. Only proxy-aware programs are covered; games, many apps and UDP use the real connection. Plain
`http://` pages fail while the system proxy is on. Some sites block Tor. A country restriction can fail and
reduces privacy. It hides the IP address only: it does not stop malware and is not full anonymity (use Tor
Browser for that). The checksum comes from the same site as the download and the PGP signature is not
checked. If Aegis runs elevated under a different account, the proxy applies to that account. A per-user
proxy can be overridden by company policy or other software.

## Mail
Code: `src/aegis/mail/`, `plugins/mail.py`. Routes: `POST /mail/scan {path}` (an `.eml` file or a folder of
them), `GET /mail/status`.

Attachments are written to a temporary folder, scanned with the normal engine and removed. Links in the
body are checked by web protection, and a link whose text shows a different site is flagged. New `.eml`
files in Downloads (plus `mail.watch_folders`) are scanned automatically unless `mail.realtime` or
real-time protection is off. Nothing is uploaded and the message is never changed or deleted.

Not read: Outlook `.msg`/`.pst`, Thunderbird mailbox files, mail on the server, encrypted attachments.
