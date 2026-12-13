# Creates Windows shortcuts for the packaged Syscan desktop app:
#   - Desktop shortcut
#   - Start Menu shortcut (so it's searchable from the Start menu, and so
#     Windows lets you right-click it there and choose "Pin to taskbar")
#
# Run after `npm run dist` (or the manual rebuild steps in app/README.md)
# has produced app/dist/Syscan - SIAT, SIEM and AI Pentesting Tool-win32-x64/
# Syscan - SIAT, SIEM and AI Pentesting Tool.exe.
#
# Usage (from anywhere):
#   powershell -ExecutionPolicy Bypass -File app\scripts\create-shortcuts.ps1

$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$appDir = Split-Path -Parent $scriptDir
$productName = 'Syscan - SIAT, SIEM and AI Pentesting Tool'
$exePath = Join-Path $appDir "dist\$productName-win32-x64\$productName.exe"

if (-not (Test-Path $exePath)) {
    Write-Error "${productName}.exe not found at `"$exePath`". Run 'npm run dist' (or the manual rebuild steps in app/README.md) first."
    exit 1
}

$workDir = Split-Path -Parent $exePath
# Point at the standalone .ico rather than extracting icon index 0 from the
# exe: Windows caches icons per (file path, index), so a shortcut recreated
# after rebuilding the exe can keep showing a stale cached icon even though
# the exe's own embedded icon is correct. A path Windows has never cached an
# icon for avoids that entirely.
$iconPath = Join-Path $appDir 'assets\Syscan_logo.ico'
$shell = New-Object -ComObject WScript.Shell

function New-SyscanShortcut($path) {
    if (Test-Path $path) { Remove-Item $path -Force }
    $lnk = $shell.CreateShortcut($path)
    $lnk.TargetPath = $exePath
    $lnk.WorkingDirectory = $workDir
    if (Test-Path $iconPath) {
        $lnk.IconLocation = "$iconPath,0"
    } else {
        $lnk.IconLocation = "$exePath,0"
    }
    $lnk.Description = 'Syscan - SIAT, SIEM and AI Pentesting Tool'
    $lnk.Save()
}

# Desktop shortcut
$desktopLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Syscan - SIAT, SIEM and AI Pentesting Tool.lnk'
New-SyscanShortcut $desktopLnk
Write-Output "Desktop shortcut:    $desktopLnk"

# Start Menu shortcut (user profile, no admin needed)
$startMenuDir = Join-Path ([Environment]::GetFolderPath('StartMenu')) 'Programs'
$startMenuLnk = Join-Path $startMenuDir 'Syscan - SIAT, SIEM and AI Pentesting Tool.lnk'
New-SyscanShortcut $startMenuLnk
Write-Output "Start Menu shortcut: $startMenuLnk"

# Nudges Explorer to redraw cached icons without restarting it (which would
# close open windows) - needed because Explorer also caches icons in memory
# for the session, on top of the on-disk icon cache.
try { Start-Process 'ie4uinit.exe' -ArgumentList '-show' -WindowStyle Hidden -ErrorAction Stop } catch {}

Write-Output ''
Write-Output 'Windows does not allow a script to pin an app to the taskbar directly'
Write-Output '(blocked since Windows 10 1809, as an anti-spam/anti-malware measure) -'
Write-Output 'that last step needs one manual click:'
Write-Output '  Start menu -> search "Syscan CLI" -> right-click -> "Pin to taskbar"'
Write-Output '  (or right-click the new Desktop shortcut -> "Pin to taskbar")'
Write-Output ''
Write-Output 'If the Desktop icon still looks generic/blank: right-click the Desktop ->'
Write-Output 'Refresh. If that does not clear it, sign out and back in once (Explorer'
Write-Output 'keeps icons cached in memory for the session).'
