# Build

Prerequisites: the project venv with `pyinstaller` (installed), Windows, PowerShell. Inno Setup 6 is optional.

```powershell
powershell -ExecutionPolicy Bypass -File build\build.ps1            # tests, PyInstaller, exe self-test
powershell -ExecutionPolicy Bypass -File build\build.ps1 -SkipTests # skip pytest
powershell -ExecutionPolicy Bypass -File build\build.ps1 -Installer # also run iscc if installed
```
Steps performed: pytest -> `pyinstaller build\aegis.spec` (one-folder, windowed, `data/` and `src/aegis/ui` bundled,
hidden imports for uvicorn/webview/watchdog/aegis submodules) -> run `AegisShield.exe --selftest --out <file>` and require PASS.

Result of the last build on the dev machine: `dist\AegisShield\AegisShield.exe` 10.2 MB, folder 75.1 MB, self-test PASS.

Notes
- The windowed exe has no console: use `--selftest --out FILE` (the script does) or redirect stdout from cmd.
- `aegis.spec` imports the package through `src/` on `sys.path`; the entry is `build/launcher.py`.
- The bundled UI path is `<bundle>/aegis/ui`, rules/models are `<bundle>/data` (read-only); user updates go to the data dir.
- Signing: not configured. Sign the exe and installer with `signtool` before distributing, otherwise expect SmartScreen
  warnings and possible false positives from other antivirus products (unsigned PyInstaller binaries are commonly flagged;
  on the dev machine the freshly built exe was once removed by the host's real-time protection after a run and had to be rebuilt).
- Update signing keys: `tools/gen_signing_key.py`, `tools/make_update_bundle.py` (see docs/UPDATES.md).
