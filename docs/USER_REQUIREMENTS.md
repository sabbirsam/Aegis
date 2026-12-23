# Aegis Shield: the user's requirements (kept as notes, newest last)

## 2026-12-23: v3 round
1. Multiple AI keys (Claude, Gemini, OpenAI-compatible) with per-key and global testing, round robin or failover, and automatic
   switch when a key hits its rate limit. AI used to judge suspicious files quickly and accurately.
2. A detection shows a toast first. Choices: quarantine, keep it but restrict ("track mode": limited network, files, folders and
   drives), allow, remove. Nothing silently vanishes without the user seeing what happened.
3. Restricted apps must not be able to send data to unknown destinations or touch files/folders/drives outside what is allowed.
4. Browser protection through an extension for Chrome and Edge, installed with the app as far as Windows allows.
5. Privacy connection that changes IP and country for free.
6. Every feature on the user's two lists: real-time scanning, on-demand and scheduled scans, signature and behavioural detection,
   quarantine and removal, automatic updates, ransomware protection, anti-phishing and malicious link blocking, email and
   attachment scanning, two-way firewall, VPN and privacy tools, password manager and breach alerts, device tuning and Wi-Fi
   (network device) checks, low system impact, backup, vulnerability scan. Parental controls were listed as optional.
7. Fix UI issues. No coloured side bars, no native browser dialogs (global user rules).
8. Behaviour protection against AI-driven attack tools: when any installed program, at run time, does something outside what it
   normally does or reaches for things it should not (credentials, browser data, other processes, unknown network
   destinations), Aegis detects it, contains it, and shows: what the program is, which installed software it belongs to, what it
   was trying to do (timeline), and what its purpose appears to be (AI explanation). Choices: keep contained in track mode with
   limits, allow, remove, and more.
9. Presentation next week to an audience who may install it.

## Limits we told the user (keep honest in UI and docs)
- Aegis is a user-mode learning project: no kernel driver, synthetic ML, never tested against live malware. It must run
  alongside Microsoft Defender, never replace or weaken it. No tool can guarantee a device can never be hacked.
- Restricting a malicious program reduces risk but does not make it safe; stealers often act on first run.
- Silent browser-extension install is not possible on home Windows; the user adds it once (or we publish to the stores).
- Tor changes IP and country for free but is slow, covers proxy-aware apps only, and does not stop malware.
- We do not build anything that helps cracked software evade other security products.
