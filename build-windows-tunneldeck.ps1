# Build TunnelDeck for Windows (PyInstaller, onedir).
# Run from the repository root:  powershell -ExecutionPolicy Bypass -File .\build-windows-tunneldeck.ps1
param(
    [switch]$CleanBuild
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $repo
. (Join-Path $repo 'scripts\build_common.ps1')

$py = Join-Path $repo '.venv-win\Scripts\python.exe'
if (-not (Test-Path $py)) {
    python -m venv (Join-Path $repo '.venv-win')
}
& $py -m pip install -q --upgrade pip
& $py -m pip install -q pywebview psutil requests pyinstaller

$args = @(
    '-m', 'PyInstaller',
    '--noconfirm', '--clean', '--windowed', '--onedir',
    '--name', 'TunnelDeck',
    '--paths', (Join-Path $repo 'src'),
    '--add-data', "$(Join-Path $repo 'src\ui\deck_dashboard_windows.html');src/ui",
    '--collect-all', 'webview',
    '--distpath', (Join-Path $repo 'dist-win'),
    '--workpath', (Join-Path $repo 'build-win'),
    '--specpath', (Join-Path $repo 'build-win'),
    (Join-Path $repo 'src\deck_dashboard_win.py')
)
$ico = Join-Path $repo 'src\assets\TunnelDeck.ico'
if (-not (Test-Path $ico)) { throw "Missing icon: $ico" }
if (Test-Path $ico) { $args += @('--icon', $ico) }

$versionFile = Join-Path $env:TEMP 'tunneldeck-version.txt'
New-OucVersionFile -Path $versionFile -ExeName 'TunnelDeck.exe' `
    -Description 'TunnelDeck control center'
$args += @('--version-file', $versionFile)

& $py @args
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }
Write-Host "Built: $(Join-Path $repo 'dist-win\TunnelDeck\TunnelDeck.exe')"
