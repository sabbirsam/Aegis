# Third-party notices

Aegis Shield includes or uses the components below. This file is shipped with the installer
(`THIRD_PARTY_NOTICES.md` next to `AegisShield.exe`). Licence names follow each package's own
metadata at the version used (December 2026). This is an engineering record, not legal advice.

## Detection engine components

| Component | Version | Licence | Copyright / author | Used for |
|---|---|---|---|---|
| yara-x (Python bindings) | 1.25.0 | BSD-3-Clause | VirusTotal / Google LLC | YARA rule engine (`engine/yara_rules.py`) |
| py7zr | 1.1.4 | LGPL-2.1-or-later | Hiroshi Miura | 7z archives (`engine/unpack.py`) |
| pyppmd, pybcj, inflate64, multivolumefile | 1.3.3, 1.0.8, 1.0.4, 0.2.3 | LGPL-2.1-or-later | Hiroshi Miura | codecs and helpers used by py7zr |
| brotli | 1.2.1 | MIT | The Brotli Authors | codec used by py7zr |
| texttable | 1.7.6 | MIT | Gerome Fournier | used by py7zr |
| pycryptodomex | 3.24.2 | BSD-2-Clause / Public Domain | Helder Eijs and contributors | AES for encrypted 7z detection (py7zr) |
| oletools | 0.60.2 | BSD-2-Clause | Philippe Lagadec | VBA macro extraction and analysis (`engine/documents.py`) |
| olefile | 0.47 | BSD-2-Clause | Philippe Lagadec | OLE2 compound files |
| msoffcrypto-tool | 6.1.2 | MIT | nolze | pulled in by oletools (encrypted Office files) |
| pyparsing | 3.3.4 | MIT | Paul McGuire | pulled in by oletools |
| colorclass | 2.2.2 | MIT | Robpol86 | pulled in by oletools |
| pefile | 2024.8.26 | MIT | Ero Carrera | PE parsing (`engine/features.py`) |
| cffi, pycparser | 2.1.1, 3.12 | MIT-0, BSD-3-Clause | Armin Rigo, Maciej Fijalkowski; Eli Bendersky | native bindings used by cryptography |

### Not shipped
- **pcodedmp** (GPL-3.0, Vesselin Bontchev) is installed with oletools for development, but the engine
  disables P-code analysis (`disable_pcode=True`) and the PyInstaller build excludes it
  (`build/aegis.spec`). It must not be added to the installer.
- **easygui** (BSD) is an oletools dependency for its GUI tools only; it is not used by Aegis.

### LGPL components (py7zr and its codecs)
py7zr, pyppmd, pybcj, inflate64 and multivolumefile are used unmodified, as separate Python
packages imported at run time. Their source code is available from PyPI and from
https://github.com/miurahr. Anyone may replace them with another compatible version: in a source
install with `pip install`, in the one-folder build by rebuilding with `build/aegis.spec`. The build
is currently for internal use; before any public distribution, check that the LGPL terms (notice,
source offer, replaceability) are met, or make 7z support an optional download.

## Design credits (no code copied)

- **KicomAV** (https://github.com/hanul93/kicomav), MIT licence, Copyright (c) 2025 Kei Choi.
  The plugin-style recursive archive scanning, the size-first hash lookup idea and the YARA
  integration design informed `engine/unpack.py`, `engine/hashstore.py` and `engine/yara_rules.py`.
  No KicomAV code was copied. Its UPX unpacker (`plugins/upx.py`) appears derived from GPL ClamAV code
  and was deliberately not used; Aegis only detects UPX. The KicomAV signature database (GPL-2) is not
  used.
- **A Better Antivirus** (https://github.com/vulnix0x4/a-better-antivirus), GPL-3.0. Ideas only (for
  example verifying code signatures with the operating system instead of trusting certificate bytes);
  nothing was copied or translated.
- File-format behaviour (MS-SHLLINK, MS-CAB, MS-OLEDS, OOXML relationships, PDF name escapes) was
  implemented from the public Microsoft and ISO specifications.

## Rule and data sources

- Bundled YARA rules `data/rules/yara/aegis_*.yar`: written for Aegis Shield.
- Community YARA rules are **not bundled**. `download_community_rules()` lets the user fetch the
  YARA-Forge core package (https://yarahq.github.io/). Each rule keeps the licence of its original
  source, listed in the package header; keep those headers intact and show the rule author on
  matches (Aegis does).
- Hash lists from abuse.ch (MalwareBazaar) are **not bundled**. Under the abuse.ch terms each user
  fetches them with their own key and imports them (`engine/hashstore.import_hash_list`); they must not
  be used to train the ML model.

## Application components (summary)

FastAPI (MIT), Starlette (BSD-3-Clause), Uvicorn (BSD-3-Clause), pywebview (BSD-3-Clause), watchdog
(Apache-2.0), psutil (BSD-3-Clause), NumPy (BSD-3-Clause), cryptography (Apache-2.0 or BSD-3-Clause),
httpx (BSD-3-Clause), anthropic (MIT), pythonnet and clr_loader (MIT), Python (PSF License),
PyInstaller bootloader (GPL-2.0 with the bootloader exception, which allows distributing the built
application under any licence).

## Licence texts

### MIT
```
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### BSD-2-Clause
```
Redistribution and use in source and binary forms, with or without modification, are permitted
provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions
   and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of
   conditions and the following disclaimer in the documentation and/or other materials provided
   with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### BSD-3-Clause
The BSD-2-Clause text above, plus:
```
3. Neither the name of the copyright holder nor the names of its contributors may be used to
   endorse or promote products derived from this software without specific prior written
   permission.
```

### LGPL-2.1-or-later
Full text: https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt
