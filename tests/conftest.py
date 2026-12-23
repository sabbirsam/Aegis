"""Keep every temporary file the tests make inside the project (.test_tmp/).

The tests write harmless samples that look like malware. In %TEMP% the installed Aegis (or any other antivirus)
watches them in real time and quarantines them into the PC's real Aegis data. The project folder is not watched.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP = Path(__file__).resolve().parent.parent / ".test_tmp" / "sys"
_TMP.mkdir(parents=True, exist_ok=True)
for _k in ("TMP", "TEMP", "TMPDIR"):
    os.environ[_k] = str(_TMP)
tempfile.tempdir = str(_TMP)
