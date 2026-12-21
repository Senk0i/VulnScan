# Builds the portable runners:
#   dist\VulnScan.exe   - Windows, no Python needed (PyInstaller one-file exe)
#   dist\vulnscan.pyz   - Linux / macOS / Windows with Python 3.10+ (python3 vulnscan.pyz)
# PyInstaller is installed into .build\venv only, not system-wide.
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$build = Join-Path $root ".build"
$venv = Join-Path $build "venv"
$py = Join-Path $venv "Scripts\python.exe"

if (-not (Test-Path $py)) {
    Write-Host "Creating build environment..."
    py -m venv $venv
    & $py -m pip install --quiet --upgrade pip pyinstaller
}

Write-Host "Building dist\VulnScan.exe ..."
& $py -m PyInstaller --noconfirm --clean --onefile --console --name VulnScan `
    --add-data "$root\vulnscan\web_ui.html;vulnscan" `
    --distpath "$root\dist" --workpath "$build\work" --specpath $build `
    "$root\portable.py"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

Write-Host "Building dist\vulnscan.pyz ..."
$stage = Join-Path $build "pyz"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item "$root\vulnscan" $stage -Recurse
Copy-Item "$root\portable.py" $stage
Get-ChildItem $stage -Recurse -Directory -Filter __pycache__ | Remove-Item -Recurse -Force
& $py -m zipapp $stage -m "portable:run" -o "$root\dist\vulnscan.pyz" -p "/usr/bin/env python3"
if ($LASTEXITCODE -ne 0) { throw "zipapp failed" }

Get-ChildItem "$root\dist" | Select-Object Name, @{n = "MB"; e = { [math]::Round($_.Length / 1MB, 1) } }
