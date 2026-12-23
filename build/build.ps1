<#
 Build dist\AegisShield\AegisShield.exe (PyInstaller one-folder) and verify it with --selftest.
 Usage:  powershell -ExecutionPolicy Bypass -File build\build.ps1 [-Python <path>] [-SkipTests] [-Installer]
#>
param(
    [string]$Python = "",
    [switch]$SkipTests,
    [switch]$Installer
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not $Python) {
    $venv = Join-Path $root ".venv\Scripts\python.exe"
    $Python = if (Test-Path $venv) { $venv } else { "python" }
}
Write-Host "Using $Python"
if (-not $SkipTests) {
    & $Python -m pytest -q
    if ($LASTEXITCODE -ne 0) { throw "tests failed; not building" }
}
& $Python -m PyInstaller build\aegis.spec --noconfirm --clean --distpath dist --workpath build\work
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }
$exe = Join-Path $root "dist\AegisShield\AegisShield.exe"
if (-not (Test-Path $exe)) { throw "exe not produced" }

# The browser extension is loaded unpacked by the user from beside AegisShield.exe (plugins/browser.extension_dir()).
$extDst = Join-Path $root "dist\AegisShield\extension"
if (Test-Path $extDst) { Remove-Item $extDst -Recurse -Force }
Copy-Item (Join-Path $root "extension") $extDst -Recurse
if (-not (Test-Path (Join-Path $extDst "manifest.json"))) { throw "extension not copied" }

# Verify: the windowed exe has no console, so ask it to write the result to a file.
# The self-test writes test samples to its temp folder: keep them out of %TEMP%, which an installed Aegis watches.
$stTmp = Join-Path $root ".test_tmp\selftest"
New-Item -ItemType Directory -Force $stTmp | Out-Null
$oldTemp, $oldTmp = $env:TEMP, $env:TMP
$env:TEMP = $stTmp; $env:TMP = $stTmp
$out = Join-Path $stTmp "aegis-selftest.json"
Remove-Item $out -ErrorAction SilentlyContinue
$p = Start-Process -FilePath $exe -ArgumentList @("--selftest", "--out", $out) -Wait -PassThru -WindowStyle Hidden
$env:TEMP, $env:TMP = $oldTemp, $oldTmp
$json = if (Test-Path $out) { Get-Content $out -Raw } else { "" }
Write-Host $json
if ($p.ExitCode -ne 0 -or $json -notmatch '"result":\s*"PASS"') { throw "exe self-test FAILED (exit $($p.ExitCode))" }
$mb = [math]::Round(((Get-ChildItem (Join-Path $root "dist\AegisShield") -Recurse -File | Measure-Object Length -Sum).Sum) / 1MB, 1)
Write-Host "OK: $exe  (folder size $mb MB)"

if ($Installer) {
    $iscc = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if (-not $iscc) { $iscc = Get-Item "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" -ErrorAction SilentlyContinue }
    if (-not $iscc) { $iscc = Get-Item "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" -ErrorAction SilentlyContinue }
    if ($iscc) { & $(if ($iscc.Source) { $iscc.Source } else { $iscc.FullName }) build\installer.iss } else { Write-Warning "Inno Setup not found. Install it with: winget install JRSoftware.InnoSetup" }
}
