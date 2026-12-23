# Open-source antivirus review: KicomAV and A Better Antivirus

Reviewed 2026-12-23 by reading source from `--depth 1` clones. No third-party code was run or installed. Licence notes are
an engineering reading, not legal advice. Aegis was read while other agents were editing it, so the gap analysis reflects
`engine/`, the docs and a skim of `protection/` as they were at the time.

| | KicomAV | A Better Antivirus (ABA) |
|---|---|---|
| URL | github.com/hanul93/kicomav | github.com/vulnix0x4/a-better-antivirus |
| Commit | `a298758` (2026-10-29) | `6c9cca0` (2026-12-16) |
| Language | Python 3.10+ | Go (Windows, macOS, Linux) |
| Kind | File scanner engine (CLI, daemon, library) | Infostealer and ransomware tripwire. Not a file scanner |
| Status | v0.41 (changelog date 2026-01-23); slow but alive | v0.12.3 (2026-12-06); very active, young, one maintainer |
| Licence | **MIT** (relicensed from GPL-2 in v0.41) | **GPL-3.0** |

## 1. Licences and what may be copied

### KicomAV
- Root `LICENSE`: MIT, (c) 2025 Kei Choi. No per-folder licences and no third-party notices file.
- MIT allows copying, modifying and closed or commercial use. Required: keep the copyright line and the MIT text in any
  copy or substantial portion (add `THIRD_PARTY_NOTICES` to Aegis and ship it in the installer).
- **Provenance risk. Do not copy these files:**
  - `plugins/upx.py`: appears derived from ClamAV `libclamav/upx.c` (**GPL-2**). Same helper names (`checkpe`,
    `PESALIGN`), and the embedded DOS-stub header has the same layout with ClamAV's message replaced. A relicensing by the
    KicomAV author cannot relicense ClamAV code. This is a strong indication, not a proof.
  - `plugins/carch.py`: cites PyInstaller's `carchive.py` (PyInstaller is GPL-2 with a bootloader exception).
  - `plugins/pyz.py`, `onenote.py`, `olenative.py`: cite coveragepy, Volexity one-extract and officeparser. Check the
    upstream licence before copying any of them.
  - `plugins/nsis.py`, `ole.py`, `macro.py`: no citation, but they implement formats also handled by GPL projects. Treat as
    "reimplement" unless checked.
- Signature database `hanul93/kicomav-db` is a **separate repo labelled GPL-2** (README badge; LICENSE text not read). Do not
  bundle it.
- Dependencies (not vendored): yara-python Apache-2.0; py7zr LGPL-2.1+; rarfile ISC (needs the external UnRAR tool, which has
  its own freeware licence); pycabfile licence not verified.

### A Better Antivirus
- `LICENSE` and `aba-cli/LICENSE`: GPL-3.0 (headers carry no SPDX tag or "or later" statement).
- `LICENSE-APP.md` (both places): covers the published installers ("free to use, as is"). It grants nothing extra on source.
- `third_party/wf/`: **BSD-3-Clause**, (c) 2021 Inet.af authors (Tailscale's Windows Filtering Platform wrapper, patched).
  It is Go, so it is of use to Aegis only as a reference.
- **Nothing from ABA may be copied into Aegis** (code, translated code, bait content, word lists) unless Aegis becomes
  GPL-3.0. Porting Go to Python line by line is still a derivative work. Take ideas and public Windows API behaviour only, and
  write them from a description, not with the source open.

## 2. KicomAV

### Architecture
- **Engine** (`kavcore/k2engine.py`, ~2200 lines): a work queue of files. Each file is format-sniffed by every plugin,
  scanned, then expanded into archive members that go back on the queue. Parallel mode, result cache (`k2cache.py`, separate
  caches for plain and archive scans), exclusion rules (`k2exclude.py`).
- **Plugins** (`plugins/kicom.lst` sets load order): each exposes `KavMain` with `init / format / scan / disinfect /
  arclist / unarc / mkarc`. Base classes in `k2plugin_base.py` (malware detector, archive).
- **Signatures:** size-indexed MD5 (`size -> first 6 bytes of MD5 -> rest -> name`, files `.sNN .iNN .cNN .nNN`), stored as
  zlib-compressed Python `marshal`. Matched against whole files, PE sections, overlays and normalised script text. Plus YARA
  (`k2yara.py`: source, compiled `.yac`, or zipped rules; plugin-specific rule folders).
- **Archives/containers:** ZIP, 7z, RAR, CAB, ALZ, EGG, GZ, BZ2, XZ, TAR, ISO, VHD, APK, PDF objects, OLE streams, RTF
  embedded objects, OneNote, EML, TNEF, HTML scripts, NSIS, InstallShield, PyInstaller, PE resources/attachments.
- **Parsers:** PE, ELF, Mach-O, DEX, Android AXML, LNK, HWP/HWPX, OLE (with write support for disinfection).
- **Heuristics:** a few hand-written rules (Office macro keyword-pair CRC sets, DDE, one PDF regex, Mirai strings with
  Aho-Corasick, PDB path strings, BAT obfuscation). No ML, no scoring.
- **Real-time/behaviour:** none. **UI:** terminal only; `k2d` offers REST (127.0.0.1) and a clamd-style socket.
- **Update:** `k2updater.py` downloads `update.cfg` (SHA-256 list) and files from a GitHub raw URL.

### Good
- Broad container coverage behind one small plugin contract; nested members are scanned like files.
- Cheap, compact hash lookup: check the size first, hash only when some signature has that size.
- Section, overlay and normalised-script hashes survive trivial file changes better than whole-file hashes.
- Recent hardening: member-name traversal checks, SSRF-checked downloads, type checks after `marshal` load.

### Weak or risky
- **Zip bombs are not contained.** `zip.py` calls `zfile.read(name)` with no size limit; no nesting-depth, member-count or
  total-size cap was found in the engine (the depth `level` is only used for bookkeeping). The ratio guard in `k2security`
  covers raw zlib streams only, and its first call may still allocate up to 1 GB.
- **Unsigned updates:** the hash list comes from the same server as the files. Signature files are `marshal`, loaded with
  `allow_unsigned=True`; compiled YARA files are loaded as they come.
- PDF detection is one regex for one trick; macro heuristics are dated (Word97/Excel97 era viruses).
- No tests in the published repo although `pyproject.toml` configures them.
- Many broad `except` blocks: a parser failure reads as "clean".

## 3. A Better Antivirus

### Architecture
- A SYSTEM service plus a tray/desktop UI and CLI. Per-OS backends behind shared logic (`internal/engine`, `classify`).
- **Baits** (`internal/baits`): fake browser profiles, wallets, Discord/Telegram/Steam data, SSH keys, developer
  credentials, a fake mining pool, a clipboard wallet-address trap. Real credential stores are watched too (`recorder`,
  `fastread`).
- **Detection:** Security log audit events 4663/4657/4698 via SACLs (`evtlog`, `winsec`); ETW (`etw`); oplocks on bait files
  so the opening thread is held and identified in milliseconds (`instant`).
- **Verdict** (`classify`): who touched the bait. Signature validity (`provenance`), location, script host, the owning app's
  real install folder, user trust and block lists.
- **Response** (`respond`, `procinfo`, `netguard`): freeze the process tree (job object freeze), cut its network with
  persistent Windows Filtering Platform rules, then the user picks kill, resume once, trust, or block and quarantine.
- **Context** (`origin`, `pasted`, `netrec`, `alerts`): Mark-of-the-Web origin, ClickFix detection from the Run box history,
  what was sent where, persistence to remove, an account-recovery checklist.
- **Reputation:** optional hash lookups (Team Cymru, CIRCL, VirusTotal). **Signatures, unpackers, parsers, ML:** none.
- **Update** (`internal/update`): Ed25519-signed manifest and checksum lists, spare and revoked keys, no downgrades.

### Good
- Detects unknown stealers by what they do, with few false positives by design. Fills the hole static scanning leaves.
- Very careful engineering on evasion: copied signed apps, DLL sideloading, hard links, split sweeps; bypass tests.
- Honest alerts: what ran, what it read, what left the PC, and how sure it is.
- Good update design and a clear written security boundary.

### Weak or risky
- Needs admin and runs as SYSTEM: a bug is a privilege-escalation bug. Persistent firewall blocks and frozen processes can
  break a PC if a verdict is wrong.
- Blind to malware that never touches a bait or a watched store.
- Much of the trust decision rests on path and publisher heuristics, which need constant tuning.
- Installers are not code-signed; the README suggests `irm ... | iex`. Young project; speed claims are the author's.

## 4. Gap analysis against Aegis

| Area | Aegis today | KicomAV | ABA |
|---|---|---|---|
| Archives | Magic flag only; not unpacked | Very broad, weak limits | n/a |
| Documents | No parser | OLE, macro, RTF, OneNote, PDF | n/a |
| Scripts | Regex features, chosen by extension; no decoding; no LNK | Script extraction, LNK | Command-line analysis |
| Packers | Section names and entropy | UPX, NSIS, InstallShield, PyInstaller unpack | n/a |
| Signatures | JSON hashes/patterns/strings, very few rules; one-by-one matching; patterns see first 32 MB | Size-indexed MD5 + YARA | None |
| Code-signing trust | **Engine does not verify** (see below) | None | Full verification |
| Credential theft | Ransomware canaries only | None | Baits and real-store watch |
| Process response | Poll, alert, optional suspend | None | Freeze, network cut, kill |
| ML | Bootstrap model on synthetic data | None | None |
| Update | Ed25519 bundles (good) | Unsigned | Ed25519 with key rotation |

**Issue found in Aegis.** `engine/features.py` sets `signer_microsoft` by searching the certificate blob for the bytes
"Microsoft Corporation", and `is_signed` only checks that a certificate table exists. `verdict.py` then downgrades
non-signature verdicts and `heuristics.py` subtracts up to 40 points. Any malware can append such a blob and lower its own
verdict. `tools/authenticode.py` already calls WinVerifyTrust but the engine does not use it (Adopt #1).

## 5. YARA and signature sources

**Use a YARA engine.** Recommend **YARA-X** (`yara-x` on PyPI, BSD-3-Clause). Classic YARA is in maintenance mode, per the
YARA-X announcement. Compile rule files one by one and skip and report failures, because full compatibility is not promised.
Keep the JSON format for EICAR, hashes and tests. It also solves multi-pattern speed, so no separate matcher is needed for
rules.

**Verdict tiers.** Aegis auto-quarantines on a signature hit. A YARA match must not count as one by default: only curated
high-confidence rules (metadata threshold) set `sig.hit`; the rest add heuristic score and give SUSPICIOUS.

| Source | Terms found | Bundle in installer? |
|---|---|---|
| [YARA-Forge](https://yarahq.github.io/) core/extended/full | Tool repo GPL-3.0; each rule keeps its source's licence, listed in the package headers | Only after reading the headers of the exact package shipped; keep headers intact. Start with `core`, downloaded by the user's updater |
| [signature-base](https://github.com/Neo23x0/signature-base) | Detection Rule License 1.1 | Yes, with author credit, link and licence; **show the rule author on matches** |
| [Elastic protections-artifacts](https://github.com/elastic/protections-artifacts) | Elastic License 2.0 | Possible (no hosted/managed service, keep notices); not an open-source licence |
| [MalwareBazaar](https://bazaar.abuse.ch/export/) hashes, URLhaus | [abuse.ch terms](https://abuse.ch/terms-of-use/): free Auth-Key, fair use, not-for-profit; commercial use may need a Spamhaus subscription; no AI training without consent | **No.** Each user fetches with their own key; do not train the ML model on it |
| YARAify, Feodo Tracker, SSLBL | CC0 per the same terms | Yes |
| ClamAV `main.cvd` / `daily.cvd` | No database licence or redistribution grant found in the [FAQ](https://docs.clamav.net/faq/faq-cvd.html) or mirror docs; project is GPL-2; fetch with FreshClam/cvdupdate only | **No.** Optional: talk to a user-installed ClamAV (`clamd`) as an external engine. Matching the database in Python is not practical |
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup) / NSRL (known-good) | Appears CC-BY, credit CIRCL; verify NSRL terms at NIST | Query or filter, with credit. Cloud lookup stays opt-in |
| Team Cymru MHR | Commercial use not clearly allowed | No |

## 6. Adopt list (ranked)

| # | Item | Value | Source | Copy or reimplement | Fit | Effort | Data needs |
|---|---|---|---|---|---|---|---|
| 1 | **Real signature verification** in the engine (embedded and catalog) | Closes the spoofed-publisher hole; large false-positive cut | ABA `internal/provenance` (idea). Aegis `tools/authenticode.py` already does it | Reuse own code | `engine/features.py`, `verdict.py`, `heuristics.py` | S | None |
| 2 | **Safe recursive unpacking**: zip/jar/OOXML, gz, bz2, xz, tar first; 7z, cab, rar, iso next | Biggest coverage gain: threats inside downloads and attachments | KicomAV `plugins/zip,tar,gz,cab,rar,iso`, `k2engine.arclist/unarc` (design) | Reimplement with limits (below). stdlib, py7zr (LGPL, keep replaceable) | new `engine/unpack.py`, `pipeline.py` | M (first set), L (all) | None; user's UnRAR for RAR |
| 3 | **YARA-X layer** with tiered verdicts | Largest detection-quality gain; community rules; fast multi-pattern | KicomAV `kavcore/k2yara.py`, `plugins/yaraex.py` | Reimplement on `yara-x`. Do not load compiled rule files | new `engine/yara_rules.py`, `signatures.py`, `updater.py` | M | Rule sets per section 5 |
| 4 | **Bulk hash store**: SQLite or sorted binary, size index where known, plus known-good allowlist | Real known-malware coverage; less memory than JSON dicts | KicomAV `kavutil.PatternMD5` (size-first idea) | Reimplement, SHA-256 | `signatures.py`, `updater.py` | M | MalwareBazaar (user key, not redistributable), CIRCL |
| 5 | **Office and embedded-object analysis**: VBA extraction, auto-exec and suspicious calls, DDE, remote templates, OLE/RTF/OneNote payloads | Catches common phishing documents | KicomAV `ole, macro, dde, rtf, onenote, olenative` | Use `oletools` (BSD-2) and `olefile`; reimplement the rest | new `engine/documents.py` | M | None |
| 6 | **Script and LNK decoding**: unwrap `-enc`, base64, char-code and string joins (bounded passes), HTA/WSF script blocks, `.lnk` targets; detect by content, not only extension | Defeats the cheapest obfuscation | KicomAV `script, html, lnk`; ABA `internal/cmdline`, `hosted` | Reimplement (never evaluate script) | `features.py`, new `engine/deobfuscate.py` | M | None |
| 7 | **Credential baits and real-store watch**: decoy browser/wallet/SSH/dev-token files; flag any process that is not the owning, verified app | Catches unknown stealers and tools reading what they should not; shows which program and what it tried | ABA `internal/baits, classify, recorder` | **Reimplement** (GPL). Start with audit SACL events (admin) or bait change/access polling; oplock method later | `protection/ransomware.py` or new `protection/baits.py`; response via appcontrol | M (basic), L (precise) | None; write own decoy content |
| 8 | **Response chain**: trace parent process, origin URL (Zone.Identifier), ClickFix check (RunMRU match), connections, then offer track / restrict / quarantine | Explains the purpose of a program in plain words | ABA `internal/pasted, origin, netrec, respond` | **Reimplement** | `protection/behavior.py`, `appcontrol.py`, `reports.py` | M | None |
| 9 | **UPX and packed-file handling**: detect, unpack a copy, rescan | Signatures and rules see the real code | KicomAV `plugins/upx.py` (**do not copy**) | Run official `upx -d` on a temp copy (GPL tool, separate process; include its licence if shipped). Overlay/resource carving own code | `engine/unpack.py` | S | None |
| 10 | **PDF triage**: inflate streams (bounded), flag JavaScript, OpenAction, Launch, embedded files, URLs | Covers a common lure type | KicomAV `plugins/pdf.py` (weak) | Reimplement | `engine/documents.py` | S | None |
| 11 | **Member, section and normalised-script hashes, plus a scan cache** keyed by path, size, mtime and ruleset version | Signatures survive trivial edits; much faster rescans | KicomAV `emalware.py`, `script.py`, `k2cache.py` (MIT) | Small copies allowed with notice; rewriting is as easy | `pipeline.py`, `signatures.py` | S-M | Own or community section hashes |
| 12 | **Update key rotation**: a second offline key and a revoked list | Survive a lost or stolen signing key | ABA `internal/update` | **Reimplement** | `updater.py` | S | None |

Left out on purpose: disinfection/repair of infected files (risky, little value), the clamd daemon, ABA's persistent
whole-PC isolation and its SYSTEM service (large change in trust level; revisit with the service split already on the roadmap).

### Required limits for item 2 (and 9, 10)
- Depth 5, at most 2,000 members per container and 10,000 per top-level file.
- At most 100 MB per member and 500 MB expanded in total; count bytes **while streaming**, never trust header sizes.
- Flag ratio above 100:1 once output exceeds 10 MB, and overlapping ZIP entries; time budget per top-level file.
- Never `extractall`; never write member names to disk (random temp names, or memory). Skip links.
- Encrypted, truncated or over-limit content is reported as "not fully scanned", never as clean.
- A hit quarantines the outer file and reports the member path. Do not rewrite archives.
- Run third-party parsers in a worker process with memory and time limits; never `marshal`/`pickle` untrusted data.
- Tests use generated nested and bomb-like fixtures and EICAR only.

Suggested order: 1, 2 and 3, then 4 to 6, then 7 and 8.
