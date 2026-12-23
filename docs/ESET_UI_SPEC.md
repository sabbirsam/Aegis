# Aegis Shield v2: ESET-style interface and missing tools

Reference screenshots of the user's installed ESET Smart Security Premium (read them with the Read tool):
`C:\Users\HP\AppData\Local\Temp\claude\13932e9bfeb50eed\322cc20f-e05e-494d-95f6-059ff40f8469\images\`
`17.webp` Device scan, `18.webp` Tools, `19.webp` Setup, `20.webp` Overview, `21.webp` Help and support.

## Branding rule
Copy the layout, information architecture, spacing, typography scale and interaction patterns, NOT the brand: no ESET logo,
no "ESET", "LiveGrid", "SysInspector", "ESET HOME" names. Our product is **Aegis Shield** (wordmark: "Aegis" in a bold rounded
teal word plus "SHIELD" in thin grey caps and a small grey "FREE" tag: everything is free, there is no trial or subscription).
No "Buy subscription"/"Activate product"/trial text anywhere.

## Window and shell (all pages)
- Frameless-looking app: page background very light grey (#f3f4f4) with a barely visible diagonal light texture (a CSS
  linear-gradient between #f5f6f6 and #eef0f0 is enough), top bar 56px: wordmark at left (24px from edge), at right a
  theme toggle (half-filled circle icon), and minimize / maximize / close icons. In pywebview start the window `frameless=True,
  easy_drag=False` and implement the three buttons through a `js_api` (`minimize`, `toggle_maximize`, `close`) and make the top
  bar draggable (`-webkit-app-region: drag` equivalent: pywebview `drag-region` class / `pywebview-drag-region`). In a normal
  browser the buttons are hidden.
- Left navigation (no card, sits on the background), 280px wide, items 56px tall, 24px icon (thin 1.5px grey outline icons) +
  18px label (#333), active item: teal (#0b8f9a) icon and label, no background. Red round badge (20px, #d32f2f, white number)
  right-aligned at ~x=265 showing the count of issues for that section. Items: **Overview, Computer scan, Update, Tools, Setup,
  Help and support**, and at the bottom of the list **Account** (local profile: name only, no sign in). Footer text bottom-left
  "Protection. Locally." small grey.
- Page title 26px #333 at the top of the content column, a "?" help icon at far right of the title row (opens a help drawer for
  that page). Content column max width fills the window with 32px right padding.
- Links are #0a6ebd, 18px for primary link titles, descriptions 15px #555 under them. Cards are white, no radius (2px max),
  very soft shadow `0 1px 2px rgba(0,0,0,.08)`, 24px padding. Status cards have a 4px left border: red #d32f2f (problem),
  green #4caf50 (ok), amber #f2a900 (attention).

## Pages
1. **Overview** (20.webp): a full-width status banner (red gradient #e53935→#b71c1c with two large subtle diagonal shapes in
   lighter red, white warning triangle icon 72px, title 30px "Security alert" and a line of text) when there is a problem;
   green (#2e7d32 tones, check-shield icon) "You are protected" when all is fine; amber for attention. Under it the two
   buttons only when an action exists (e.g. "Run full scan", "Update now"). Then one card per active problem (red left border,
   triangle icon, bold title "Real-time file system protection is paused", explanation paragraph, teal shield link "Enable
   real-time file system protection" that fixes it). Then a 3-column grid of feature tiles (white cards 130px tall, icon top-left
   in teal outline style, title bottom-left 18px, small pill "SET UP" top-right when the feature is not configured): **Folder
   guard** (ransomware protected folders), **Web protection**, **Firewall**, **AI detection**, **Network inspector**, **Secure
   files** (quarantine vault), and "Show more features ⌄" which reveals: **Scheduler**, **System cleaner**, **Update rollback**.
   Each tile opens its page.
2. **Computer scan** (17.webp): two big actions on one row: magnifier icon 64px + link title "Scan your computer" with "Scan
   all local disks and clean threats" (runs full scan) and at right "Advanced scans ⌄" ("Custom and removable media scans",
   opens a dropdown: Quick scan, Custom scan (path picker), Removable media scan, Startup scan, Scan with exclusions off (confirm)).
   Then a full-width white drop zone "Drag and drop files here to scan them" (accept dropped files/folders, scan immediately).
   Then scan result cards (newest first): red triangle + red title "Initial scan" / "Full scan" etc., subtitle "Scan completed:
   Detections occurred" (red) or "Scan completed: no threats" (green check), "Detections occurred: 9 (Cleaned: 8)", "Show log"
   link (opens the scan log page), timestamp top-right, "Dismiss" button (light teal-grey bg #e3eef3, teal text) bottom-right.
   While a scan runs: the card shows a progress bar, current file, files scanned, threats, pause / stop buttons.
3. **Update**: card with "Detection engine and AI model are up to date" (green) or out of date (red), versions table (Detection
   rules, AI model, Application), last successful update, last check, "Check for updates" button, "Import offline update"
   link, "Roll back" link with explanation, update channel select (stable / pre-release).
4. **Tools** (18.webp): two-column grid of tool links separated into three groups by full-width 1px #ddd lines. Each item: 40px
   outline icon, link title, one-line description. Group 1: **Log files** (all program events, filterable by type/date, export),
   **Security report** (what Aegis did this month: files scanned, threats, web checks, ransomware blocks, chart), **Running
   processes** (list with name, PID, user, path, signer status, local reputation (seen count, first seen, signed/unsigned,
   risk score), scan this file / open location / terminate with confirm), **Network connections** (live table, per process,
   bytes in/out per second chart). Group 2: **System inspector** (collects a local report: OS, hardware, autoruns, services,
   drivers, scheduled tasks, hosts file, proxy settings, risk-ranked, export HTML), **Scheduler** (manage scheduled scans and
   update tasks), **System cleaner** (checks Windows settings commonly changed by malware: disabled Task Manager/Registry
   editor/CMD/Windows Defender UI policies, hosts file hijacks, proxy hijack, Explorer hidden-files/extension policies,
   suspicious Image File Execution Options debuggers; shows each finding, "Reset" per item with a backup and an undo, never
   automatic), **Network inspector** (lists devices on the local network from the ARP/neighbour table with IP, MAC, vendor
   prefix where known, hostname via reverse DNS, first/last seen; optional "Scan network" which pings the local /24 only after a
   confirm; flags this PC's open listening ports and UPnP-exposed? skip UPnP). Group 3: **Quarantine** (existing page restyled).
5. **Setup** (19.webp): four big status cards with coloured left borders and chevrons: **Computer protection** (real-time file
   system protection, AI detection, behaviour monitor, ransomware shield, startup scan, removable media), **Internet protection**
   (web/URL protection, download checks, phishing protection), **Network protection** (firewall, network monitor, network
   inspector), **Security tools** (scheduler, system cleaner, quarantine settings). Card subtitle: "All required … features are
   active." or "Not all required … features are active." Clicking opens a detail page listing each module with a description,
   a toggle on the right (pause asks "for 10 min / 1 hour / until restart / permanently") and a gear to its settings. Bottom of
   Setup: links "Advanced setup" (all settings: scan settings, exclusions, notifications, updates, cloud off, privacy) and
   "Import/export settings".
6. **Help and support** (21.webp): card with two columns: left "License: Free (no subscription, no activation)" with Version
   info, right "Installed application: Aegis Shield" with Application version, "What's new" (changelog dialog), "About Aegis
   Shield". Below: link items with icons: "Help page" (opens bundled docs), "Knowledge base" (local troubleshooting tips),
   "Technical support" (creates a diagnostics zip of logs without file contents, saved locally for the user to share).
7. **Account**: local profile name, data folder location, export/import all settings, reset app.

## Behaviour
- Badges: Overview = number of active problems; Computer scan = undismissed scans with detections; Setup = disabled required
  modules; Update = 1 if out of date.
- Notifications (toasts) bottom-right, ESET-like: white card, coloured icon, title, text, action link.
- Dark theme via the toggle: background #1e2124, cards #2a2e33, text #e8e8e8, keep teal and red.
- Keep every existing feature and API working; old pages (Threats, Reports, Schedules, Settings, Protection) are reachable
  from Tools/Setup instead of the left nav.
