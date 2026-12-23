# Detection engine

The engine is in `src/aegis/engine/`. It only reads files. It never runs, loads or renders them.
`pipeline.analyze_file(path, settings)` is the single entry point (scanner, real-time monitor, tools)
and returns a `Finding` (models.py). Any unexpected failure gives a `Verdict.ERROR` finding instead of an
exception; a failure inside one layer is caught and written into the reasons, and the file still gets a
verdict.

## Pipeline

```
exclusions -> size limit -> SHA-256/MD5 while reading (first 32 MB kept)
  -> signature layer      signatures.py   JSON hashes/patterns/strings, EICAR, bulk hash store
       hit  -> MALICIOUS (stop)       known-good hash -> CLEAN (stop)
  -> features             features.py     PE, script, name and location features; WinVerifyTrust (trust.py)
  -> content analysers    content.py      picks by bytes: LNK, PDF, Office/RTF, scripts
                          lnk.py, documents.py, deobfuscate.py
  -> YARA-X               yara_rules.py   on the file and on derived text (macros, decoded scripts, PDF JS)
       high-confidence rule -> MALICIOUS (stop)
  -> archive members      unpack.py       each member runs this whole pipeline, recursively, within limits
  -> heuristics           heuristics.py   weighted, explained rules + content signals
  -> ML                   ml.py           logistic model per kind (pe, script); none for other kinds
  -> verdict              verdict.py
```

### Verdict policy (verdict.py)
- A signature hit, a known-bad hash or a YARA rule with `confidence = "high"` gives MALICIOUS. Only
  MALICIOUS can be quarantined automatically.
- Otherwise the heuristic and ML layers must agree for MALICIOUS. One layer alone gives at most
  SUSPICIOUS, and only above a stricter threshold (`heuristic_alone` = 80).
- Documents, PDFs, shortcuts and archives have no ML segment, so they are judged by the heuristic
  layer alone: at most SUSPICIOUS, at 80 points or more.
- A protected system location or a **verified** Microsoft signature lowers a non-signature verdict by
  one level.

## Archives (unpack.py)

| | |
|---|---|
| Formats | ZIP (also JAR/APK), 7z (py7zr), TAR, gzip, bzip2, xz, Microsoft CAB (stored and MSZIP, own parser) |
| Not unpacked | OOXML/ODF (handled as documents), CAB LZX/Quantum folders (reported), RAR, ISO |
| Depth | 5 levels below the scanned file |
| Members | 2,000 per container, 10,000 per scanned file |
| Size | 100 MB per member, 500 MB expanded per scanned file, counted while decompressing |
| Ratio | stop a member over 100:1 once it produced 10 MB; a ZIP whose declared size breaks the ratio is not decompressed at all |
| Time | 30 s per scanned file |

- Everything happens in memory. Member names are only used for display (`safe_name`); names that
  try to leave the folder (`../`, `C:/`) are reported. Links and devices in TAR are skipped.
- Members are analysed with `verify_signature=False` (a signature belongs to a file on disk), with the
  member's name (double-extension tricks still count) and the outer file's location.
- A threat in a member is reported on the **outer** file. The first reason reads
  `Threat found inside the archive: archive.zip > inner.zip > payload.exe`, followed by the member's own
  reasons. The finding gets an `archive` layer.
- Encrypted members are listed as "could not be inspected". If one of them looks executable
  (`.exe`, `.js`, `.lnk`...), the archive is SUSPICIOUS ("archive_encrypted_exec").
- A decompression bomb stops the unpacking. Over 500:1 it is SUSPICIOUS; between 100:1 and 500:1 it is
  noted only (sparse disk images and logs can compress that well).
- Anything not fully scanned (limits, damage, unsupported compression) is added to the reasons, never
  silently passed as clean.
- Settings: `scan.scan_archives` (on), `scan.archive_max_depth`, `scan.archive_max_members`,
  `scan.archive_max_mb`, `scan.archive_time_budget`.

## YARA-X (yara_rules.py)

- Rule folders: bundled `data/rules/yara/` and `data_dir()/rules/yara/**` (user and community rules).
- Every file is compiled on its own first. A file that YARA-X cannot compile is skipped and listed in
  `RuleSet.errors`. The good files are compiled together, one namespace per file.
- The compiled set is cached in `data_dir()/cache/yara-<key>.bin`. The key covers each file's path,
  size and mtime and the YARA-X version. Only caches Aegis wrote itself are loaded.
- Meta keys: `confidence = "high"` makes a match count as a signature hit; otherwise `score`
  (default 20) is added to the heuristic score (YARA total capped at 60). Also read: `threat_name`,
  `category`, `description`, `author` (shown in the reason), `tag` (heuristic family).
- Scan timeout 5 s per buffer; one scanner per thread.
- Shipped rules (`aegis_*.yar`): EICAR (written as two hex halves, so the rule file never contains the
  test string), UPX, PowerShell download cradle, Office auto-run macro that starts programs (run on the
  macro source), shortcut that starts PowerShell or a script host. Patterns use tricks such as
  `/Download[S]tring/` so that no rule file matches itself (tested).
- `download_community_rules()` fetches the YARA-Forge *core* package into
  `data_dir()/rules/yara/community/` (user action; `http_get` is injectable). Rules are written by base
  name only and each is test-compiled. Then call `get_default_rules(reload=True)`.
- Setting `engine.yara` (default on) turns the layer off.

## Bulk hash store (hashstore.py)

- SQLite `WITHOUT ROWID` table keyed by the 32-byte SHA-256, kind `bad` or `good`, at
  `data_dir()/hashes/hashes.sqlite`. One B-tree probe per file.
- `SignatureDB.match` checks it after the JSON hash rules: `bad` is a signature hit named after the
  list's threat name; `good` returns a `known-good` result and the pipeline stops with CLEAN (no
  heuristics or ML). A `good` entry never replaces a `bad` one.
- The default store is picked up once the file exists (checked every 30 s).
- `import_hash_list(path, kind)` reads text (one hash per line, optional name), CSV (MalwareBazaar's
  `sha256_hash` and `signature` columns, or generic `sha256`/`name`) and ZIPs of either.
- abuse.ch lists are never bundled; each user fetches them with their own key (see
  THIRD_PARTY_NOTICES.md).

## Documents (documents.py)

| Kind | What is checked |
|---|---|
| OLE2 (.doc/.xls/.ppt) | VBA macros (oletools `VBA_Parser`): auto-run entry points, suspicious keywords, auto-run plus shell/download; OLE `Package` objects that carry a program; Equation Editor objects (CLSID or stream); embedded objects; password protection |
| OOXML (.docx/.xlsm...) | VBA as above; DDE in Word fields and Excel `ddeLink`; external relationships: remote template/frame/subdocument/oleObject, and the exploit forms `mhtml:`, `ms-msdt`, `search-ms`, trailing `!`; embedded OLE objects and programs |
| RTF | DDE in `\fldinst`; `\objdata` hex decoded and its OLE1 header read (class name even when hidden in the hex); Equation objects; `Package` objects with programs; `\objupdate` |
| PDF | `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch` (with cmd/PowerShell/.exe doubles the weight), `/EmbeddedFile` (program names weigh 3x); `#xx` name escapes normalised and reported; FlateDecode streams inflated (4 MB each, 32 MB total, 1,000 streams, 10 s) so object streams cannot hide keywords; JavaScript returned for YARA and deobfuscation |

Macro source, embedded payloads and PDF JavaScript are passed to YARA as derived buffers.
Typical results: a DDEAUTO field that starts cmd (85), an Equation object that updates itself (83), a
Follina-style link (80) or a PDF that launches cmd on open (80) are SUSPICIOUS; a remote template or
JavaScript alone is only noted.

## Scripts and shortcuts

- `deobfuscate.py` undoes PowerShell `-enc`/`FromBase64String`, `[char]` codes and `[char[]]` arrays,
  VBScript `Chr()`, JavaScript `String.fromCharCode`, `unescape`, `\x`/`\u` escapes, string
  concatenation, PowerShell backticks and cmd carets, and pulls `<script>` blocks out of HTA/WSF files.
  At most 3 passes; output capped at 1 MB. It never evaluates anything. If the decoded text shows
  download, run, hidden-window or encoded commands that the raw text hid, those script features are set
  and a `decoded_payload` signal is added. The decoded text also goes to YARA.
- `lnk.py` parses MS-SHLLINK (header, ID list, LinkInfo, string data, environment-variable block), every
  offset bounds-checked. Signals: system tool with a command line (`lnk_lolbin`), download, encoded
  command, hidden/minimised window, whitespace padding, document icon on a shortcut that runs a system
  tool. A shortcut that runs PowerShell hidden to download code, padded, with an Edge/PDF icon, scores
  well over 80 (SUSPICIOUS). Ordinary shortcuts (even to PowerShell or cmd without arguments) score 0.

## Packers

`features._packer_identity` names UPX, MPRESS, ASPack, PECompact, Themida, WinLicense, VMProtect,
Enigma and others from section names, finds UPX with renamed sections by its `UPX!` marker, and flags
the self-unpacking layout (an executable section empty on disk but large in memory). These are
signals (+6 and +8), not verdicts: packing is also used by legitimate tools. Aegis does not unpack
UPX itself.

## Speed

Expensive work is gated by kind: documents only for OLE/RTF/PDF/OOXML magic, unpacking only for
archive magic, deobfuscation only for scripts whose text contains a trigger, VBA only when a project
stream exists. Benchmark (500 mixed files, 71.7 MB: site-packages copy with 10 zips; warm cache;
same PC):

| | Time | Files/s |
|---|---|---|
| Before this work (same day) | 2.37-3.28 s | 153-211 |
| After (archives, YARA, documents, LNK, deobfuscation, hash store) | 1.57-1.93 s | 259-318 |

A 9.8 MB ZIP of the numpy package (1,328 members) scans in 0.84 s.

The new layers cost about 0.4 s on this set (YARA 0.1 s, unpacking the 10 zips 0.3 s). The net gain
comes from no longer calling `pefile.PE.close()`, which ran a full `gc.collect()` per executable.

## Tests

`tests/test_engine_unpack.py`, `test_engine_yara.py`, `test_engine_hashstore.py`,
`test_engine_documents.py`, `test_engine_scripts.py`, `test_engine_packer.py`, plus the earlier engine
tests. All samples are generated in the tests (ZIP/7z/TAR/CAB, an OLE2 writer, OOXML, RTF, PDF, LNK,
PE). The "malware" in archives is the bundled `AEGIS-HASH-SELFTEST` hash rule. Samples the host
antivirus blocks are skipped, like EICAR.
