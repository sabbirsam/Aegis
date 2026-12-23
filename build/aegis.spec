# -*- mode: python ; coding: utf-8 -*-
# PyInstaller one-folder build:  pyinstaller build/aegis.spec --noconfirm
# Output: dist/AegisShield/AegisShield.exe
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).resolve().parent
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))   # so collect_submodules("aegis") can import the package

hidden = (
    collect_submodules("aegis")
    + collect_submodules("uvicorn")
    + collect_submodules("webview")
    + collect_submodules("watchdog.observers")
    + ["fastapi", "starlette", "starlette.staticfiles", "anyio._backends._asyncio", "h11",
       "email.mime.multipart", "psutil", "pefile", "numpy", "cryptography.hazmat.primitives.asymmetric.ed25519",
       "clr_loader", "pythonnet"]
    # engine content layers (docs/ENGINE.md): YARA-X, 7z (py7zr + its codecs), Office macros (oletools)
    + ["yara_x", "yara_x.yara_x", "olefile", "msoffcrypto", "pyparsing", "colorclass",
       "Cryptodome.Cipher.AES", "pyppmd", "bcj", "inflate64", "brotli", "multivolumefile", "texttable"]
    + collect_submodules("py7zr")
    + collect_submodules("oletools", filter=lambda name: not name.startswith(("oletools.thirdparty.xxxswf",
                                                                               "oletools.ppt_record_parser")))
)

a = Analysis(
    [str(ROOT / "build" / "launcher.py")],
    pathex=[str(SRC)],
    binaries=[],
    datas=[
        (str(ROOT / "data"), "data"),                       # rules, models, keys (read-only, bundled)
        (str(SRC / "aegis" / "ui"), "aegis/ui"),            # static dashboard
        (str(ROOT / "docs" / "THIRD_PARTY_NOTICES.md"), "."),  # licences of bundled components
    ] + collect_data_files("oletools"),
    hiddenimports=hidden,
    hookspath=[],
    runtime_hooks=[],
    excludes=["pcodedmp",   # GPL-3; only used by oletools for p-code, which the engine disables
              "tkinter", "matplotlib", "scipy", "sklearn", "pandas", "IPython", "pytest", "PyQt5", "PyQt6",
              "PySide2", "PySide6", "wx", "gi", "cefpython3"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="AegisShield",
    debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
    console=False,          # windowed; use --headless/--selftest with output redirection from a shell
    icon=str(SRC / "aegis" / "ui" / "img" / "aegis.ico"),   # drawn by build/make_icons.py
    disable_windowed_traceback=False,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="AegisShield")
