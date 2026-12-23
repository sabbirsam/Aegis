# Engine agent progress (updated 2026-12-23: plan items 1-7 done)

Full description of the engine: `docs/ENGINE.md`. Licences: `docs/THIRD_PARTY_NOTICES.md`.

## Done
1. **Signer-spoofing fix** (earlier session): `engine/trust.py`, verified signatures only (WinVerifyTrust).
   `tools/processes.py` now gets "verified" for `is_signed` (stricter); the Tools agent was to be told.
2. **Safe recursive unpacking**: `engine/unpack.py` + `pipeline.py`.
   - ZIP/JAR/APK, 7z (py7zr), TAR, gzip, bzip2, xz, CAB (stored + MSZIP, own parser; LZX/Quantum reported).
   - Depth 5; 2,000 members per container, 10,000 per file; 100 MB per member, 500 MB total, counted while
     decompressing; ratio 100:1 after 10 MB (a ZIP whose declared size breaks it is never decompressed); 30 s.
   - In memory only; names display-only, traversal names reported; TAR links skipped; any parser exception
     ends that container only and is reported.
   - Finding stays on the outer file; first reason `Threat found inside the archive: a.zip > b.7z > x.exe`;
     `archive` layer added. Members use `verify_signature=False`, the member name and the outer location.
   - Encrypted executable member -> SUSPICIOUS; other encrypted content noted. Bomb over 500:1 -> SUSPICIOUS,
     100-500:1 noted. OOXML is left to documents.py. Settings: `scan.scan_archives`, `scan.archive_*`.
3. **YARA-X**: `engine/yara_rules.py`, rules in `data/rules/yara/aegis_{test,packers,scripts}.yar`.
   - Per-file test compile (failures listed), namespace per file, cache `data_dir()/cache/yara-<key>.bin`.
   - `verdict.decide(..., yara=LayerResult)`: `confidence="high"` = signature hit; other matches add meta
     `score` to the heuristic score (cap 60). Also scans derived text (macros, decoded scripts, PDF JS, LNK cmd).
   - EICAR rule is two hex halves; tests prove no rule file matches itself or contains the EICAR string.
   - `download_community_rules()` (YARA-Forge core, injectable `http_get`). No `plugins/engine_rules.py` was
     made (not needed by the engine; the updater/UI can call the function).
4. **Bulk hash store**: `engine/hashstore.py` (SQLite WITHOUT ROWID, `data_dir()/hashes/hashes.sqlite`),
   `import_hash_list` (txt/csv/zip, MalwareBazaar columns). `SignatureDB(hashstore=...)`: bad = hit,
   good = `KNOWN_GOOD` -> pipeline returns CLEAN without heuristics/ML. Default store picked up once it exists.
5. **Office/PDF**: `engine/documents.py` (oletools VBA, own DDE/OLE Package/Equation/remote template/Follina,
   RTF objdata, PDF with #xx normalisation and bounded FlateDecode). Weights retuned in heuristics.py:
   `doc_dde` 45, `doc_embedded_exec` 45, `doc_equation` 60, new `doc_remote_exploit` 80,
   `archive_encrypted_exec`/`archive_bomb` 80 (these kinds have no ML segment, so 80 = SUSPICIOUS alone).
6. **Scripts + LNK**: `engine/deobfuscate.py`, `engine/lnk.py`, dispatcher `engine/content.py`.
   `features.file_kind` now returns `lnk`/`pdf`/`document`.
7. **Packer tests** (`tests/test_engine_packer.py`); fixed: MPRESS's real section names `.MPRESS1/.MPRESS2`
   were not recognised.
8. **Docs**: `docs/ENGINE.md`, `docs/THIRD_PARTY_NOTICES.md` (shipped next to the exe by the spec).
9. **Deps**: pyproject.toml gains `yara-x`, `py7zr`, `oletools`. `build/aegis.spec`: hidden imports for yara_x,
   py7zr (+ codecs pyppmd, bcj, inflate64, brotli, multivolumefile, texttable, Cryptodome), oletools, olefile,
   msoffcrypto, pyparsing, colorclass; oletools data files; THIRD_PARTY_NOTICES.md; **pcodedmp excluded**
   (GPL-3; engine passes `disable_pcode=True`).
   Verified with a test build in the scratchpad: frozen `--selftest` PASS, and frozen `--scan` found a 7z member
   hit and a Follina-style .docx; YARA cache written.
10. Speed: removed `pe.close()` in features.py (it ran `gc.collect()` per PE, ~10 ms each).

## Tests and numbers
- New: test_engine_unpack (38), test_engine_yara (16), test_engine_hashstore (9), test_engine_documents (32),
  test_engine_scripts (32), test_engine_packer (13).
- Full suite: **722 passed, 3 skipped** (EICAR blocked by host AV, one older skip, and the malicious-LNK pipeline
  check, which Windows Defender blocks: the sample has the shape of a real attack). Selftest **PASS**.
- Benchmark, 500 files / 71.7 MB (`C:\Users\HP\AppData\Local\Temp\claude\s\471883512573\scratchpad\bench\run.py`):
  before 2.37-3.28 s (same day), after 1.57-1.93 s (259-318 files/s), all clean. New layers cost about 0.4 s
  on this set. A 9.8 MB zip with 1,328 members: 0.84 s.

## Left / ideas
- The real-time monitor also unpacks archives (same 30 s budget per file); if that delays real-time
  verdicts on big downloads, give real-time a smaller `scan.archive_time_budget`.
- RAR/ISO not unpacked; CAB LZX not decoded (reported as not scanned).
- LGPL (py7zr family) is fine for internal use; check the terms before public distribution (see notices).
- No UI for importing hash lists or downloading community YARA rules yet (functions exist:
  `hashstore.import_hash_list`, `yara_rules.download_community_rules`).
- Excel 4 (XLM) macros and OneNote files are not analysed.
- ML has no segment for documents/PDF/LNK/archives; those are capped at SUSPICIOUS by design.
