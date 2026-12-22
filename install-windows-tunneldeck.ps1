# Install TunnelDeck on Windows (in-place, keeps existing TunnelDeck state).
# Run as Administrator:  powershell -ExecutionPolicy Bypass -File .\install-windows-tunneldeck.ps1
param(
    [string]$Source = "",
    [switch]$NoLaunch,
    [switch]$NoShortcuts,
    [switch]$KeepLegacyTasks,
    [switch]$InPlace
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $InPlace) {
    if (-not $Source) { $Source = Join-Path $repo 'dist-win\TunnelDeck' }
    if (-not (Test-Path (Join-Path $Source 'TunnelDeck.exe'))) {
        throw "TunnelDeck.exe not found in $Source. Run build-windows-tunneldeck.ps1 first."
    }
}

$root   = Join-Path $env:LOCALAPPDATA 'opencode-unlimited'
$target = Join-Path $root 'tunneldeck-app'
$task   = 'TunnelDeck-Keeper'

Write-Host "Stopping running TunnelDeck processes..."
if (-not $InPlace) {
    Get-Process 'TunnelDeck' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
}

# In-place upgrade: the legacy TunnelDeck/OpencodeUnlimited agents manage the
# same WARP tunnel, model relay and watchdog. Leave them running and two
# keepers fight over WARP mode/protocol, so a working TunnelDeck tunnel can flip back
# to the wrong mode. Disable (never delete) them; -KeepLegacyTasks opts out.
if (-not $KeepLegacyTasks) {
    $legacyTasks = @(
        'OpencodeUnlimited-Guard',
        'OpencodeUnlimited-Keeper',
        'OpencodeUnlimited-Watchdog',
        'OpenCodeUnlimitedWatch'
    )
    foreach ($lt in $legacyTasks) {
        $ltask = Get-ScheduledTask -TaskName $lt -ErrorAction SilentlyContinue
        if (-not $ltask) { continue }
        Stop-ScheduledTask -TaskName $lt -ErrorAction SilentlyContinue
        Disable-ScheduledTask -TaskName $lt -ErrorAction SilentlyContinue | Out-Null
        Write-Host "Legacy task disabled: $lt"
    }
    Get-CimInstance Win32_Process | Where-Object {
        $_.Name -in @('python.exe', 'pythonw.exe') -and
        $_.CommandLine -match 'opencode-unlimited\\scripts\\(zen_guard|warp_keeper|ouc_watchdog|zen_lane)\.py'
    } | ForEach-Object {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped legacy process $($_.ProcessId)"
    }
}

Write-Host "Installing to $target"
if (-not $InPlace) {
    if (-not (Test-Path $target)) { New-Item -ItemType Directory -Path $target -Force | Out-Null }
    robocopy $Source $target /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy failed with exit code $LASTEXITCODE" }
} elseif (-not (Test-Path $target)) {
    throw "TunnelDeck is not installed in $target"
}

$exe = Join-Path $target 'TunnelDeck.exe'

# Desktop + Start Menu shortcuts. The Inno Setup installer owns the shortcuts
# and cleans them on uninstall, so it passes -NoShortcuts; standalone runs
# still create per-user shortcuts here.
if (-not $NoShortcuts) {
    $shell = New-Object -ComObject WScript.Shell
    $links = @(
        (Join-Path ([Environment]::GetFolderPath('Desktop')) 'TunnelDeck.lnk'),
        (Join-Path ([Environment]::GetFolderPath('Programs')) 'TunnelDeck.lnk')
    )
    foreach ($lnk in $links) {
        $s = $shell.CreateShortcut($lnk)
        $s.TargetPath = $exe
        $s.WorkingDirectory = $target
        $s.Description = 'TunnelDeck - Tunnel & Per-App Proxy'
        $s.IconLocation = "$exe,0"
        $s.Save()
        Write-Host "Shortcut: $lnk"
    }
}

# Migrate OpenCode Desktop's service.json proxy from the legacy relay (41987)
# to the TunnelDeck proxy. The desktop app passes these env values to its CLI service,
# so a stale port makes model calls fail even when TunnelDeck itself is healthy.
$svc = Join-Path $env:USERPROFILE '.config\opencode\service.json'
if (Test-Path $svc) {
    try {
        $cfg = Get-Content $svc -Raw | ConvertFrom-Json
        $proxyTarget = 'http://127.0.0.1:41990'
        $changed = $false
        if ($cfg.env) {
            foreach ($k in @('HTTPS_PROXY','HTTP_PROXY','https_proxy','http_proxy','ALL_PROXY','all_proxy')) {
                $v = [string]$cfg.env.$k
                if ($v -match '^https?://(127\.0\.0\.1|localhost)(:(\d+))?') {
                    $legacyPort = $Matches[3]
                    if ($legacyPort -in @('41987','41988','41989') -and $legacyPort -ne '41990') {
                        $cfg.env.$k = $proxyTarget
                        $changed = $true
                    }
                }
            }
            if ($changed) {
                foreach ($k in @('NO_PROXY','no_proxy')) {
                    if (-not $cfg.env.$k) {
                        $cfg.env | Add-Member -NotePropertyName $k -NotePropertyValue '127.0.0.1,localhost,::1' -Force
                    }
                }
                $json = $cfg | ConvertTo-Json -Depth 8
                [IO.File]::WriteAllText($svc, $json, (New-Object System.Text.UTF8Encoding($false)))
                Write-Host "OpenCode service.json proxy migrated to $proxyTarget"
            }
        }
    } catch {
        Write-Host "OpenCode service.json migration skipped: $($_.Exception.Message)"
    }
}

# Repair the PATH shims left by the previous 5.x installer. Its bin\opencode.cmd ran
# zen_lane.py, which reads the legacy lane config (tor/tun) and starts its own
# WARP proxy on a random port. Every `opencode` call -- including the TunnelDeck
# "Launch CLI" button -- silently left through that lane instead of the TunnelDeck
# proxy on :41990, so the tunnel looked broken for OpenCode while the desktop
# app was fine. Rewrite the shims to use the TunnelDeck port and the real CLI.
$binDir = Join-Path $root 'bin'
if (-not (Test-Path $binDir)) { New-Item -ItemType Directory -Path $binDir -Force | Out-Null }

$portBlock = @'
set "PORT=41990"
if defined TUNNELDECK_PORT set "PORT=%TUNNELDECK_PORT%"
set "CFG=%LOCALAPPDATA%\opencode-unlimited\tunneldeck\config.json"
if exist "%CFG%" for /f "tokens=2 delims=:," %%a in ('findstr /C:"\"proxy_port\"" "%CFG%"') do set "PORT=%%a"
set "PORT=%PORT: =%"
set "DECK_UP="
for /f "delims=" %%l in ('netstat -ano ^| findstr /R /C:"127.0.0.1:%PORT% .*LISTENING"') do set "DECK_UP=1"
'@

$envBlock = @'
if defined DECK_UP (
  rem Force the TunnelDeck proxy while it is listening. A stale user or system
  rem proxy setting would otherwise make `opencode` bypass the tunnel.
  set "HTTP_PROXY=http://127.0.0.1:%PORT%"
  set "HTTPS_PROXY=http://127.0.0.1:%PORT%"
  set "http_proxy=%HTTP_PROXY%"
  set "https_proxy=%HTTPS_PROXY%"
  set "ALL_PROXY=%HTTP_PROXY%"
  set "all_proxy=%ALL_PROXY%"
)
set "NO_PROXY=127.0.0.1,localhost,::1"
set "no_proxy=127.0.0.1,localhost,::1"
'@

$cliTail = @'
set "CLI="
if exist "%LOCALAPPDATA%\Programs\ai.opencode.desktop\resources\opencode-cli.exe" set "CLI=%LOCALAPPDATA%\Programs\ai.opencode.desktop\resources\opencode-cli.exe"
if not defined CLI for /f "delims=" %%d in ('dir /b /ad /o-n "%APPDATA%\ai.opencode.desktop\cli" 2^>nul') do if not defined CLI if exist "%APPDATA%\ai.opencode.desktop\cli\%%d\opencode-cli.exe" set "CLI=%APPDATA%\ai.opencode.desktop\cli\%%d\opencode-cli.exe"
if not defined CLI (
  echo opencode CLI not found. 1>&2
  exit /b 127
)
"%CLI%" %*
exit /b %ERRORLEVEL%
'@

$desktopTail = @'
start "" "%LOCALAPPDATA%\Programs\ai.opencode.desktop\OpenCode.exe" --proxy-server=http://127.0.0.1:%PORT% %*
'@

function Write-DeckShim([string]$Name, [string]$Body) {
    $text = ((@('@echo off', 'setlocal EnableExtensions') + $Body) -join "`r`n") -replace "`r?`n", "`r`n"
    [IO.File]::WriteAllText((Join-Path $binDir $Name), $text + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
}

$bodyCli = ($portBlock.Trim() + "`r`n" + $envBlock.Trim() + "`r`n" + $cliTail.Trim())
$bodyDesktop = ($portBlock.Trim() + "`r`n" + $envBlock.Trim() + "`r`n" + $desktopTail.Trim())
Write-DeckShim 'opencode.cmd' $bodyCli
Write-DeckShim 'opencode-desktop.cmd' $bodyDesktop
Write-Host "PATH shims repaired: opencode.cmd, opencode-desktop.cmd"

# Keeper runs from the same executable with --keeper.
Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
# On a fresh install the task does not exist yet. schtasks writes that failure
# to stderr, and $ErrorActionPreference = 'Stop' would turn it into a fatal
# NativeCommandError before the task below is ever registered. Hide both the
# output and the exit code through cmd.exe.
cmd.exe /c "schtasks /End /TN `"$task`" >nul 2>&1" | Out-Null
Start-Sleep -Milliseconds 600
$action = New-ScheduledTaskAction -Execute $exe -Argument '--keeper' -WorkingDirectory $target
# The keeper must survive like launchd KeepAlive on macOS: no 72-hour
# execution limit, restart on failure, run on battery, and retry every five
# minutes if the process is ever gone.
$logonTrigger = New-ScheduledTaskTrigger -AtLogOn
$repairTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$principal = New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $task -Action $action -Trigger $logonTrigger,$repairTrigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $task
Write-Host "Scheduled task: $task (running)"

if (-not $NoLaunch) {
    Start-Process -FilePath $exe -WorkingDirectory $target
    Write-Host "Launched TunnelDeck."
}
Write-Host "Done."
