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
# Never touch the real Microsoft Defender settings (that would also raise UAC prompts) from tests.
os.environ["AEGIS_NO_DEFENDER_SYNC"] = "1"


def pytest_sessionfinish(session, exitstatus):
    """After a passing run, delete the samples so no antivirus keeps reporting them (failed runs keep them for
    debugging)."""
    if exitstatus != 0:
        return
    import shutil
    base = getattr(session.config.option, "basetemp", None)
    for d in (base, _TMP):
        if d:
            shutil.rmtree(d, ignore_errors=True)
