# ESET public research brief (for an independent antivirus project)

Scope: public web only. Paraphrased from ESET marketing pages, help.eset.com (Smart Security Premium "ESSP" v18-20 unless noted) and support.eset.com KBs. Nothing here is ESET code or internals; vendor claims are not independently verified. Gaps are flagged "NOT VERIFIED". Product names/trademarks belong to ESET; do not reuse its names, icons or wording verbatim.

Key sources:
- Product page: https://www.eset.com/us/home/antivirus/
- Technology overview: https://www.eset.com/us/home/learn-more-about-antivirus-technology-for-windows
- About/technology: https://www.eset.com/int/about/technology/
- Help (ESSP): https://help.eset.com/essp/20/en-US/ (page ids like idh_page_scan.html, idh_hips_main.html)
- Status colors KB: https://support.eset.com/kb2248/ ; Firewall modes KB: https://support.eset.com/kb3190/ ; Update types KB: https://support.eset.com/kb2256 ; Pre-release KB: https://support.eset.com/kb3415/

---

## 1. Feature inventory

Plan ladder (current ESET HOME Security tiers, https://www.eset.com/us/home/antivirus/):
- Antivirus tier (NOD32): real-time antivirus/antispyware, LiveGrid cloud reputation, ML + DNA-style analysis, anti-phishing, multithread scanning, Gamer mode, small footprint, plus (new) "AI behavioral monitoring"/"AI agent security" with limited scope.
- Essential: adds Ransomware Shield, Botnet Protection, Firewall, Network Attack Protection, Network Inspector, Safe Banking and Browsing, browser screen protection, browser cleanup, webcam/microphone protection, secure search, anti-theft, parental control.
- Premium: adds LiveGuard (cloud sandbox), Folder Guard, Secure Data (file/USB encryption), VPN, AI conversation security.
- Ultimate: adds ransomware remediation, identity protection, website settings review, metadata cleanup, router VPN.
- Platform deltas: macOS and Windows-ARM get a reduced set (same page).

Core capability list from the help intro (https://help.eset.com/essp/18/en-US/): antivirus/antispyware, regular updates, LiveGrid, device control, HIPS, Gamer mode, redesigned UI with dark mode, firewall, network signatures, email antispam, anti-theft, parental control, Secure Data, LiveGuard, Safe Banking and Browsing.

Engine-level module list (https://www.eset.com/us/home/learn-more-about-antivirus-technology-for-windows): antivirus+antispyware, local advanced ML, idle-state scan, Exploit Blocker, cloud-powered scanning (trusted-file whitelist to speed scans), script-based attack protection (PowerShell/JS), registry scanner, scan-while-downloading, Ransomware Shield, HIPS, WMI scanner, Advanced Memory Scanner, UEFI scanner, LiveGuard.

## 2. Detection layers

ESET frames protection as multilayered across pre-execution, execution and post-execution (https://eset.com/uk/about/technology). Mapped to the named components:

| Stage | Layer | What it does (paraphrased) | Source |
|---|---|---|---|
| Pre-exec | Signatures + DNA detections | Known malware and close variants; "DNA" = descriptive code-trait signatures, updated via detection engine | ThreatSense help https://help.eset.com/essp/20/en-US/idh_config_threat_sense.html |
| Pre-exec | Heuristics | Behavior-style static/emulated analysis, small false-positive risk | same |
| Pre-exec | Advanced heuristics / emulation | Aimed at worms/trojans; code emulation unpacks runtime packers better than static unpacking | same |
| Pre-exec | Local ML ("Advanced Machine Learning") | Lightweight on-endpoint model for never-seen malware | technology page above |
| Pre-exec | Cloud reputation (LiveGrid) | Whitelist/blacklist lookups; trusted files skipped; unknowns checked vs cloud behavior data | https://help.eset.com/ees/11/en-US/idh_config_charon.html |
| Pre-exec | Script scanning | Malicious PowerShell/JS (AMSI-class integration; detail page NOT VERIFIED) | technology page |
| Pre-exec | Registry and WMI scanners | Find infected references / hidden malware in registry and WMI repository | technology page |
| Pre-exec | UEFI scanner | Pre-OS firmware-level threats on UEFI systems | technology page |
| Execution | Advanced Memory Scanner | Catches malware that is heavily encrypted/obfuscated on disk but visible once unpacked in memory | product overview PDF https://web-assets.eset.com/fileadmin/ESET/INT/Products/Home/ESSP/v14/ESET-Smart-Security-Premium-Product-Overview.pdf |
| Execution | Exploit Blocker | Watches commonly exploited apps (browsers, PDF readers, Java) for exploitation behavior | same + technology page |
| Execution | HIPS / behavioral inspection | User/system rules on registry, processes, programs; memory-injection inspection | https://help.eset.com/essp/20/en-US/idh_hips_main.html |
| Execution | Ransomware Shield | Behavior-based, runs within HIPS; needs LiveGrid enabled | HIPS help |
| Execution | Network Attack Protection (IDS) | Detects exploit patterns (e.g. SMB, RPC, RDP) and can block offending addresses | https://help.eset.com/essp/20/en-US/idh_config_epfw_network_attack_protection.html |
| Execution | Botnet Protection | Blocks traffic to known C&C servers based on typical patterns | same page |
| Execution | Anti-phishing / web access | Blocks fake sites (page-level detail NOT VERIFIED) | product page |
| Execution | Banking and payment protection | Isolated "secured browser", keylogger driver, green border + "Secured by ESET" marker | https://help.eset.com/essp/20/en-US/banking_and_payment_protection.html ; https://support.eset.com/kb5657 |
| Post-exec | Cloud sandbox (LiveGuard) | Suspicious files detonated in vendor cloud; verdict returned; paid tier | product page |
| Post-exec | Cloud detonation + global push | New samples detonated; result pushed to all endpoints within minutes without a module update | https://eset.com/uk/about/technology |

HIPS filtering modes (https://help.eset.com/essp/20/en-US/idh_hips_main.html; confirmed via search on multiple ESET product versions): Automatic (allow unless a predefined protective rule blocks), Smart (only prompt for very suspicious events), Interactive (confirm each), Policy-based (only explicit allow rules), Learning (auto-create rules; up to 14 days; auto rules rank below manual).

ThreatSense scan object/option model (idh_config_threat_sense.html):
- Objects: memory and boot sectors/UEFI (startup scan only), email files, archives, self-extractors, runtime packers.
- Options: heuristics, advanced heuristics/DNA.
- Cleaning levels: (1) always remedy, (2) remedy if safe else keep, (3) remedy if safe else ask (recommended), (4) always ask.
- Limits: max object size, max scan time for containers, archive nesting (default 10), max size of file in archive.
- Extensions: scan by extension; option to scan extension-less files.
- ESET advises leaving ThreatSense defaults except for Device scan.

## 3. Scanning workflow

From https://help.eset.com/essp/20/en-US/idh_page_scan.html and work_avas_ondemand_profiles.html:
- Entry points on the Computer scan screen: "Scan your device" (quick-start, no parameters, auto-clean using default cleaning level), "Custom scan" (under Advanced scans; choose targets + profile), "Removable media scan", "Repeat last scan", and drag-and-drop a file/folder onto the window.
- Predefined profiles: Smart scan (default advanced profile; "Smart Optimization" skips files unchanged and clean since last scan), In-depth scan (no optimization), Context-menu scan (right-click on a file, own config), Device scan (default quick scan). Users can save own profiles via Profile manager (Advanced setup > Scans > Device scan > On-demand scan > List of profiles).
- "Action after scan" dropdown: none, shut down, restart (if needed / forced), sleep, hibernate; power actions show a 30-second cancelable countdown; needs admin; runs after all active scans finish.
- When automatic cleaning is impossible: interactive alert (delete / ignore etc.).
- Scan progress is its own page; results end up in Log files (Tools).
- Idle-state scan: toggled in Advanced setup > Scans > Device scan > Idle-state scan; silent scan of local drives when idle; not on battery by default (override toggle); logging optional; trigger conditions listed on a separate page (which ones: NOT VERIFIED). https://help.eset.com/essp/20/en-US/idh_config_idle_scan.html
- Startup scan: automatic check of files executed at startup/logon, run via Scheduler after user logon or after a successful detection-engine update; only startup scans cover memory/boot/UEFI objects.
- Scheduler (Tools > Scheduler; https://help.eset.com/essp/20/en-US/idh_page_scheduler.html): task types = run external app, log maintenance, system startup file check, on-demand scan, update. Timing = once, repeatedly, daily, weekly, monthly, event-triggered. Options: skip on battery; missed-run policy (next scheduled time / ASAP / after N hours). "Default" button restores the stock task list.
- Gamer mode postpones scheduled scans and updates (below).

## 4. Real-time protection

- Real-time file system protection scans on open/create/execute with ThreatSense; also "scan while downloading" for certain types (archives). Disabling it turns status red (https://help.eset.com/essp/20/en-US/idh_page_overview.html).
- Separate toggles in Setup for: real-time file system protection, device control, HIPS, Gamer mode, anti-theft, web/email/anti-phishing, firewall, network attack, botnet. Each has a pause-with-duration pattern; pausing flips status colors.
- Layers that depend on cloud: Ransomware Shield, Exploit Blocker and Safe Banking explicitly need LiveGrid enabled; disabling it degrades them (https://help.eset.com/ees/11/en-US/idh_config_charon.html, banking page above). Good example of an explicit dependency warning.
- Gamer mode (https://help.eset.com/essp/20/en-US/idh_config_focus_mode.html, https://support.eset.com/kb3330): auto-activates on full-screen apps; suppresses notifications and interactive dialogs, postpones scheduled tasks, reduces CPU; can auto-expire; turns protection status orange; interactive firewall prompts cannot appear, so rules should be made beforehand.

## 5. Firewall / network

Filtering modes (https://support.eset.com/kb3190/):
- Automatic (default): allow outbound, block most unsolicited inbound, allow Trusted Zone and replies to outbound.
- Interactive: prompt for unmatched connections, save decision as rule; not for long-term use.
- Policy-based: only explicitly allowed traffic passes; silent block.
- Learning: auto-create rules, initial setup only, then switch to Automatic/Policy-based.
- Related: network profiles/Trusted zone (prompt when connecting to a new network), Network Inspector (LAN device discovery, higher tiers), IDS rules for SMB/RPC/RDP, botnet C&C blocking, all logged (Advanced setup > Protections > Network access protection > Network attack protection).
- Wording pattern: modes are named by the user-interaction model (auto / ask / strict / record), a simple taxonomy worth copying. The same vocabulary is reused for HIPS.

## 6. Quarantine

(https://help.eset.com/essp/20/en-US/idh_page_quarantine.html)
- Holds malware, infected files and PUAs, isolated so they cannot affect the system; deleted detections are quarantined automatically unless the user opts out in the alert; files can be added manually.
- Table columns: date/time, original path, size, reason, number of detections.
- Per-item menu: Restore (to original path), Restore to... (custom path), Restore and exclude (for PUAs), Delete (permanent), Submit for analysis (send to vendor lab for FP/missed-sample reporting).
- Restore can fail for read-only network shares. Quarantine folder location and storage format/encryption: NOT VERIFIED.

## 7. Update mechanism

- Update screen (https://help.eset.com/essp/20/en-US/idh_page_update.html): shows version, last successful update, last successful update check, "Show all modules"; green check = current; "Check for updates" with progress and "Cancel update"; gear opens Advanced setup > Update. Updates need an activation key; modules update silently with no restart, product upgrades may need restart. "Modules update failed" mostly means expired subscription or connectivity/proxy.
- Update types (https://support.eset.com/kb2256, https://support.eset.com/kb3415/): Regular (default), Pre-release (tested but not guaranteed stable; Advanced setup > Update > Profiles > Updates > Update type), Delayed (documented for the macOS product: servers publish databases only after an extra soak delay; Windows home equivalent NOT VERIFIED).
- Rollback and snapshots (https://help.eset.com/essp/20/en-US/idh_config_update_advanced.html): "Create snapshots of modules" must be on; first snapshot at first update, later ones about every 48 hours; configurable number kept (oldest replaced); Rollback restores the oldest stored snapshot of detection engine and modules and pauses updates for a chosen duration (an indefinite "until revoked" option exists but is flagged as a security risk); button then becomes "Allow updates".
- Other settings: update profiles, update server selection, proxy/credentials, mirror (server list details for home product NOT VERIFIED).
- Cloud push (LiveGrid) supplements module updates for brand-new threats without waiting for a module release.

## 8. UI/UX structure

Screens and navigation (https://help.eset.com/essp/20/en-US/idh_page_overview.html and older v16 text via https://help.eset.com/essp/16.0/en-US/idh_page_status.html):
- Left-hand vertical menu: Overview (a.k.a. Home), Computer scan, Update, Tools, Setup, Help and support. Older versions had fewer entries; naming varies by version (v16 help lists Overview, Setup, Help and support in that description).
- Overview: big status banner/icon at top, notification cards with recommended fixes and an "X more notifications" expander, and a grid of feature tiles that can be rearranged by drag-and-drop (VPN, Folder Guard, Secure Data, Network Inspector, Safe Banking and Browsing, Anti-Theft, etc.).
- Setup: groups of module toggles (computer, internet, network, security tools); each module opens a mini-page with enable/pause controls and a gear to Advanced setup.
- Tools: log files, running processes, security report, network connections, scheduler, quarantine, submit sample, diagnostics (exact v20 list NOT VERIFIED; the page URL tried returned 404).
- Advanced setup (F5): tree with sections such as Detection engine, Update, Protections (incl. network access protection), Connectivity, Web and email, Device control, Tools, User interface, Notifications; has an in-tree search. (Path fragments confirmed individually; the full tree was not retrievable.)
- Dark mode, system-tray icon mirroring status.

Status colors and wording (https://support.eset.com/kb2248/ and idh_page_overview.html):

| Color | Heading | Meaning |
|---|---|---|
| Green | "You are protected" | Maximum protection |
| Orange / yellow | "Limited protection" (help) or "Attention required" (KB) | Still protected; needs attention: Gamer mode on, subscription near expiry, update trouble, a feature disabled |
| Red | "Security alert" | Critical: not activated/expired, engine outdated, real-time protection or firewall off |

Each state shows a one-line cause plus a one-click fix link (for example "Enable firewall", renew subscription). The same color appears in the tray icon.

Notifications (https://help.eset.com/essp/20/en-US/idh_config_ui_notifications_desktop.html):
- Three channels: desktop notifications (toast near taskbar, about 10 s by default, optional suppression in full-screen), interactive alerts (modal windows requiring a decision; disabling hides all of them and is discouraged), application statuses (the Overview cards).
- Email notifications and per-event toggles exist in Advanced setup (details NOT VERIFIED).
- Pattern: detection alert offers clean/delete/ignore with quarantine as default and a "submit for analysis" option.

## 9. Settings taxonomy

Two-level model: simple "Setup" toggles for end users, Advanced setup tree for tuning, with "Default" reset buttons and recommendation text beside risky options.
- Detection engine: real-time file protection, cloud-based protection (LiveGrid reputation + feedback/sample submission + submission exclusions), on-demand scans (profiles), idle-state scan, startup scan, removable media, document protection, HIPS, Ransomware Shield, ThreatSense parameters per module (objects, options, cleaning, extensions, limits, exclusions).
- Exclusions (several kinds): performance exclusions (path/mask, optionally per detection name), process exclusions, detection exclusions, extension exclusions, LiveGrid submission exclusions (files never sent), IDS/firewall IP exceptions, web address lists (allowed/blocked), HIPS rules. ESET advises adding exclusions only when necessary.
- Update: profiles, update type (regular/pre-release), snapshots/rollback, server/proxy.
- Network: firewall mode, rules, zones, network profiles, IDS/attack protection, botnet protection.
- Web and email: web access, URL lists, anti-phishing, email client/protocol scanning, antispam.
- Device control: removable media/device rules.
- Tools: log files (verbosity), scheduler, quarantine, proxy, notifications, alerts and message boxes, Gamer mode, diagnostics.
- User interface: elements (dark mode), access setup (password-protect settings), tray, context-menu integration, license info.
- Import/export settings.

## 10. How they describe AI/ML

- Three pillars: LiveGrid, machine learning, human expertise, layered across pre-, during- and post-execution (https://eset.com/uk/about/technology; Gartner-hosted copy of the same).
- ML flavor: ESET says it builds models in-house; the "Augur" description combines neural networks (deep learning, LSTM) with six classical classifiers and merges outputs into a three-way verdict clean / potentially unwanted / malicious, tuned to cooperate with DNA detections, sandboxing, memory analysis and behavior features (https://www.eset.com/us/about/newsroom/corporate-blog/eset-machine-learning-engine-augur-versus-the-most-infamous-ransomware-families-of-2017/).
- Two deployment forms: powerful engine in the cloud plus a lightweight version on the endpoint (https://eset.com/uk/about/technology); the local one is sold as low performance cost.
- Cloud: new/unknown samples are detonated and monitored, and verdicts reach all endpoints in minutes without a module update.
- Humans: researchers and lab teams (11-13 R&D centers cited depending on page), 24/7 threat intelligence; they frame AI as "ML plus decades of research", not ML alone (https://www.eset.com/int/about/technology/).
- New marketing angle: AI behavioral monitoring and AI conversation/agent security on higher plans (limited scope on the lowest tier), described as built on existing layers rather than a separate engine (https://www.eset.com/us/home/antivirus/).
- Honest-limit language: ESET states ML is one layer among many, not a silver bullet.

## 11. What a small open implementation should copy conceptually vs. skip

Copy conceptually
1. Layer model: static pre-exec (hash/signature, YARA-style rules, heuristics), execution-time (behavior/process monitor), post-exec (cloud/sandbox verdicts). Return a "verdict + reason + layer" object so logs say which layer fired.
2. Reputation first: hash allow/deny cache plus "known clean and unchanged since last scan" (their Smart Optimization). Cheapest big speed win.
3. ThreatSense-like per-module scan profile: objects, archive depth/size limits, extension filter, cleaning level 1-4. Default to "remedy if safe else ask".
4. Scan types: quick/smart (default), in-depth, custom with saved profiles, removable media on insert, context-menu scan, idle-state scan, startup scan, scheduler with missed-run policy and skip-on-battery, "action after scan".
5. Quarantine as move + metadata (path, size, reason, count, time) with Restore, Restore-to, Restore-and-exclude, Delete, Submit-sample; auto-quarantine on delete.
6. Update design: signed module updates, no-restart apply, visible "last check / last success", rollback with snapshots (keep N, pause updates after rollback), channels (stable / pre-release / delayed).
7. Status model: three states green/orange/red with one-line cause and one-click fix; same state on tray icon; focus/Gamer mode suppresses prompts and defers tasks but visibly downgrades status.
8. Interaction-style vocabulary for firewall and HIPS: automatic / smart / interactive / policy / learning, with learning time-boxed.
9. Simple Setup toggles + Advanced tree, "Default" reset per section, password-protect settings, dependency warnings ("this layer needs cloud lookup").
10. Exclusions as a typed first-class list (path, process, detection name, extension, submission exclusion) with a warning on add.
11. Notification trio: toast, modal-requires-decision, persistent status card; per-type toggles; full-screen suppression.
12. Realistic small detections: ransomware behavior (mass rename/entropy writes, canary files), script/AMSI provider (Microsoft documents AMSI), persistence scanner (Run keys, WMI subscriptions, scheduled tasks), memory scan of suspicious processes, simple on-device ML on PE features with a three-way verdict.
13. Honest ML story: ML is one layer, show reasons, support a false-positive submission loop.

Skip (or defer)
- Vendor-scale cloud (LiveGrid telemetry, cloud sandbox, minute-scale global push). Substitute: opt-in lookups to public reputation sources or a small own hash service.
- Kernel-level work: minifilter driver, HIPS self-protection, ELAM, UEFI/firmware scanning, Exploit Blocker hooking, keylogger-protection driver. Needs code signing and long hardening; start with user-mode monitoring (ReadDirectoryChangesW, ETW, AMSI).
- Full custom firewall engine and IDS; prefer Windows Filtering Platform integration or surface Windows firewall state plus a lightweight connection monitor.
- Secured browser, VPN, anti-theft, parental control, Secure Data, identity protection, webcam/mic guard: separate products, not core AV.
- Human-research pipeline and large-scale DNA signature authoring; use community rule sets (YARA/ClamAV-style) with attention to licensing.
- Heavy HIPS rule editor and Learning-mode rule explosion; ship Automatic + Smart only at first.
- Business/remote-management layers.
- ESET's exact UI copy, icons, product names and tile layout (trademark/copyright); reuse the structure with original wording.

Research gaps (not retrievable via public fetch here)
- Exact Advanced setup tree for v20, Tools screen item list, AMSI/script page, anti-phishing details, update server/mirror options for home products, idle-state trigger list. Several guessed help page ids returned 404; use the in-site search at https://help.eset.com/essp/20/en-US/ or the overview PDF https://web-assets.eset.com/fileadmin/ESET/INT/Products/Home/ESSP/v14/ESET-Smart-Security-Premium-Product-Overview.pdf.
