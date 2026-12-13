@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion

set "SYSCAN_VERSION=2.1.0"
set "SYSCAN_REPO=https://github.com/armsulaj/Syscan-CLI"

title Syscan CLI v%SYSCAN_VERSION% - by armsulaj
color 0c

if not exist reports mkdir reports
if not exist "%TEMP%\syscan" mkdir "%TEMP%\syscan"
set "SCAN_LOG=%TEMP%\syscan\scan-history.log"

call :CHECK_ADMIN

if not "%~1"=="" goto CLI_MODE

call :SHOW_BANNER
goto MAIN_MENU


:CLI_MODE
set "CLI_KEY=%~1"
if /i "%CLI_KEY%"=="os" (call :DIAG_OS_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="cpu" (call :DIAG_CPU_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="ram" (call :DIAG_RAM_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="gpu" (call :DIAG_GPU_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="storage" (call :DIAG_STORAGE_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="diskhealth" (call :DIAG_DISKHEALTH_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="drivers" (call :DIAG_DRIVERS_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="processes" (call :DIAG_PROCESSES_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="topprocesses" (call :DIAG_TOPPROCESSES_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="network" (call :DIAG_NETWORK_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="ports" (call :DIAG_PORTS_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="connections" (call :DIAG_CONNECTIONS_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="wifi" (call :DIAG_WIFI_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="startup" (call :DIAG_STARTUP_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="schedtasks" (call :DIAG_SCHEDTASKS_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="services" (call :DIAG_SERVICES_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="programs" (call :DIAG_INSTALLEDPROGRAMS_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="updates" (call :DIAG_UPDATES_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="pendingreboot" (call :DIAG_PENDINGREBOOT_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="uptime" (call :DIAG_UPTIME_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="users" (call :DIAG_USERS_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="firewall" (call :DIAG_FIREWALL_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="defender" (call :DIAG_DEFENDER_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="antivirus" (call :DIAG_ANTIVIRUS_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="battery" (call :DIAG_BATTERY_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="score" (call :DIAG_SCORE_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="events" (call :DIAG_EVENTS_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="temp" (call :DIAG_TEMP_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="full" (call :DIAG_ALL_SCAN & exit /b 0)
if /i "%CLI_KEY%"=="help" goto CLI_HELP
if /i "%CLI_KEY%"=="--help" goto CLI_HELP
if /i "%CLI_KEY%"=="/?" goto CLI_HELP

echo Unknown option: %CLI_KEY%
goto CLI_HELP

:CLI_HELP
echo.
echo Syscan CLI v%SYSCAN_VERSION% - command-line usage
echo   syscan.bat ^<option^>
echo.
echo   Options: os, cpu, ram, gpu, storage, diskhealth, drivers, processes,
echo            topprocesses, network, ports, connections, wifi, startup,
echo            schedtasks, services, programs, updates, pendingreboot,
echo            uptime, users, firewall, defender, antivirus, battery,
echo            score, events, temp, full
echo.
echo   Run with no arguments for the interactive menu.
exit /b 1


:CHECK_ADMIN
net session >nul 2>&1
if %errorLevel% equ 0 (
    set "IS_ADMIN=1"
    set "IS_ADMIN_LABEL=Administrator"
) else (
    set "IS_ADMIN=0"
    set "IS_ADMIN_LABEL=Standard User"
)
exit /b


:SHOW_BANNER
cls
echo =====================================================================================================================
echo    SYSCAN CLI  v%SYSCAN_VERSION%  //  SYSTEM DIAGNOSTIC TOOLKIT
echo    by armsulaj   -   %SYSCAN_REPO%
echo =====================================================================================================================
if "%IS_ADMIN%"=="1" (
    echo    Privilege Level : ADMINISTRATOR
) else (
    echo    Privilege Level : STANDARD USER  ^(some scans may be incomplete - use Tools ^> Relaunch as Administrator^)
)
echo    Reports Folder  : %CD%\reports
echo =====================================================================================================================
echo.
pause
exit /b


:MAIN_MENU
cls
echo =====================================================================================================================
echo    SYSCAN CLI // MAIN MENU
echo =====================================================================================================================
echo.
echo    [1] Hardware Diagnostics
echo    [2] System Diagnostics
echo    [3] Network Diagnostics
echo    [4] Security Diagnostics
echo    [5] Live Monitor
echo    [6] Full Diagnostic Scan
echo    [7] Tools and Utilities
echo    [B] Exit
echo.
echo =====================================================================================================================
set /p main_choice=" SYSCAN CLI // Choose Category [1-7, B]: "

if "%main_choice%"=="1" goto CAT_HARDWARE
if "%main_choice%"=="2" goto CAT_SYSTEM
if "%main_choice%"=="3" goto CAT_NETWORK
if "%main_choice%"=="4" goto CAT_SECURITY
if "%main_choice%"=="5" goto DIAG_LIVE
if "%main_choice%"=="6" call :RUN_REPORT "Full Diagnostic Scan" DIAG_ALL_SCAN & goto MAIN_MENU
if "%main_choice%"=="7" goto CAT_TOOLS
if /i "%main_choice%"=="B" exit

goto MAIN_MENU


:CAT_HARDWARE
cls
echo =====================================================================================================================
echo    HARDWARE DIAGNOSTICS
echo =====================================================================================================================
echo.
echo    [1] Operating System
echo    [2] CPU Information
echo    [3] RAM Information
echo    [4] GPU Information
echo    [5] Storage Information
echo    [6] Disk Health (SMART)
echo    [7] Driver List
echo    [8] Battery Report
echo    [9] Temperature Monitoring
echo    [B] Back to Main Menu
echo.
echo =====================================================================================================================
set /p hw_choice=" HARDWARE // Choose Execution Sequence [1-9, B]: "

if "%hw_choice%"=="1" call :RUN_REPORT "Operating System" DIAG_OS_SCAN & goto CAT_HARDWARE
if "%hw_choice%"=="2" call :RUN_REPORT "CPU Information" DIAG_CPU_SCAN & goto CAT_HARDWARE
if "%hw_choice%"=="3" call :RUN_REPORT "RAM Information" DIAG_RAM_SCAN & goto CAT_HARDWARE
if "%hw_choice%"=="4" call :RUN_REPORT "GPU Information" DIAG_GPU_SCAN & goto CAT_HARDWARE
if "%hw_choice%"=="5" call :RUN_REPORT "Storage Information" DIAG_STORAGE_SCAN & goto CAT_HARDWARE
if "%hw_choice%"=="6" call :RUN_REPORT "Disk Health" DIAG_DISKHEALTH_SCAN & goto CAT_HARDWARE
if "%hw_choice%"=="7" call :RUN_REPORT "Driver List" DIAG_DRIVERS_SCAN & goto CAT_HARDWARE
if "%hw_choice%"=="8" call :RUN_REPORT "Battery Report" DIAG_BATTERY_SCAN & goto CAT_HARDWARE
if "%hw_choice%"=="9" call :RUN_REPORT "Temperature Monitoring" DIAG_TEMP_SCAN & goto CAT_HARDWARE
if /i "%hw_choice%"=="B" goto MAIN_MENU

goto CAT_HARDWARE


:CAT_SYSTEM
cls
echo =====================================================================================================================
echo    SYSTEM DIAGNOSTICS
echo =====================================================================================================================
echo.
echo    [1]  Running Processes
echo    [2]  Top Processes (CPU / RAM)
echo    [3]  Startup Programs
echo    [4]  Scheduled Tasks
echo    [5]  Services
echo    [6]  Installed Programs
echo    [7]  Windows Updates
echo    [8]  Pending Reboot Check
echo    [9]  Event Logs
echo    [10] System Uptime and Hostname
echo    [11] System Score
echo    [B]  Back to Main Menu
echo.
echo =====================================================================================================================
set /p sys_choice=" SYSTEM // Choose Execution Sequence [1-11, B]: "

if "%sys_choice%"=="1" call :RUN_REPORT "Running Processes" DIAG_PROCESSES_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="2" call :RUN_REPORT "Top Processes" DIAG_TOPPROCESSES_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="3" call :RUN_REPORT "Startup Programs" DIAG_STARTUP_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="4" call :RUN_REPORT "Scheduled Tasks" DIAG_SCHEDTASKS_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="5" call :RUN_REPORT "Services" DIAG_SERVICES_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="6" call :RUN_REPORT "Installed Programs" DIAG_INSTALLEDPROGRAMS_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="7" call :RUN_REPORT "Windows Updates" DIAG_UPDATES_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="8" call :RUN_REPORT "Pending Reboot Check" DIAG_PENDINGREBOOT_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="9" call :RUN_REPORT "Event Logs" DIAG_EVENTS_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="10" call :RUN_REPORT "System Uptime" DIAG_UPTIME_SCAN & goto CAT_SYSTEM
if "%sys_choice%"=="11" call :RUN_REPORT "System Score" DIAG_SCORE_SCAN & goto CAT_SYSTEM
if /i "%sys_choice%"=="B" goto MAIN_MENU

goto CAT_SYSTEM


:CAT_NETWORK
cls
echo =====================================================================================================================
echo    NETWORK DIAGNOSTICS
echo =====================================================================================================================
echo.
echo    [1] Network Information
echo    [2] Open Ports
echo    [3] Active Connections
echo    [4] Wi-Fi Saved Profiles
echo    [B] Back to Main Menu
echo.
echo =====================================================================================================================
set /p net_choice=" NETWORK // Choose Execution Sequence [1-4, B]: "

if "%net_choice%"=="1" call :RUN_REPORT "Network Information" DIAG_NETWORK_SCAN & goto CAT_NETWORK
if "%net_choice%"=="2" call :RUN_REPORT "Open Ports" DIAG_PORTS_SCAN & goto CAT_NETWORK
if "%net_choice%"=="3" call :RUN_REPORT "Active Connections" DIAG_CONNECTIONS_SCAN & goto CAT_NETWORK
if "%net_choice%"=="4" call :RUN_REPORT "Wi-Fi Saved Profiles" DIAG_WIFI_SCAN & goto CAT_NETWORK
if /i "%net_choice%"=="B" goto MAIN_MENU

goto CAT_NETWORK


:CAT_SECURITY
cls
echo =====================================================================================================================
echo    SECURITY DIAGNOSTICS
echo =====================================================================================================================
echo.
echo    [1] User Accounts
echo    [2] Firewall Status
echo    [3] Windows Defender Status
echo    [4] Antivirus Check
echo    [B] Back to Main Menu
echo.
echo =====================================================================================================================
set /p sec_choice=" SECURITY // Choose Execution Sequence [1-4, B]: "

if "%sec_choice%"=="1" call :RUN_REPORT "User Accounts" DIAG_USERS_SCAN & goto CAT_SECURITY
if "%sec_choice%"=="2" call :RUN_REPORT "Firewall Status" DIAG_FIREWALL_SCAN & goto CAT_SECURITY
if "%sec_choice%"=="3" call :RUN_REPORT "Windows Defender Status" DIAG_DEFENDER_SCAN & goto CAT_SECURITY
if "%sec_choice%"=="4" call :RUN_REPORT "Antivirus Check" DIAG_ANTIVIRUS_SCAN & goto CAT_SECURITY
if /i "%sec_choice%"=="B" goto MAIN_MENU

goto CAT_SECURITY


:CAT_TOOLS
cls
echo =====================================================================================================================
echo    TOOLS AND UTILITIES
echo =====================================================================================================================
echo.
echo    [1] Check for Updates
echo    [2] Compare Two Saved Reports
echo    [3] Open Reports Folder
echo    [4] View Scan History
echo    [5] About / Version Info
echo    [6] Relaunch as Administrator
echo    [B] Back to Main Menu
echo.
echo =====================================================================================================================
set /p tools_choice=" TOOLS // Choose Option [1-6, B]: "

if "%tools_choice%"=="1" goto TOOL_CHECK_UPDATE
if "%tools_choice%"=="2" goto TOOL_COMPARE_REPORTS
if "%tools_choice%"=="3" goto TOOL_OPEN_REPORTS
if "%tools_choice%"=="4" goto TOOL_SCAN_HISTORY
if "%tools_choice%"=="5" goto TOOL_ABOUT
if "%tools_choice%"=="6" goto TOOL_ELEVATE
if /i "%tools_choice%"=="B" goto MAIN_MENU

goto CAT_TOOLS


:TOOL_CHECK_UPDATE
cls
echo =========================================
echo CHECKING FOR UPDATES...
echo =========================================
echo.
echo Current version: %SYSCAN_VERSION%
powershell -NoProfile -Command "try { $latest=(Invoke-RestMethod -Uri 'https://raw.githubusercontent.com/armsulaj/Syscan-CLI/main/VERSION' -TimeoutSec 8).Trim(); Write-Output ('Latest version : ' + $latest); if($latest -ne '%SYSCAN_VERSION%'){Write-Output ''; Write-Output 'A new version is available:'; Write-Output '%SYSCAN_REPO%'} else { Write-Output ''; Write-Output 'You are running the latest version.' } } catch { Write-Output 'Could not check for updates (no internet connection or VERSION file not found).' }"
echo.
pause
goto CAT_TOOLS


:TOOL_COMPARE_REPORTS
cls
echo =========================================
echo COMPARE TWO SAVED REPORTS
echo =========================================
echo.
echo Available reports:
dir /b reports\*.txt reports\*.md 2>nul
echo.
set /p cmp_file1="Enter first report filename (in reports\): "
set /p cmp_file2="Enter second report filename (in reports\): "
if not exist "reports\%cmp_file1%" (
    echo File not found: %cmp_file1%
    pause
    goto CAT_TOOLS
)
if not exist "reports\%cmp_file2%" (
    echo File not found: %cmp_file2%
    pause
    goto CAT_TOOLS
)
echo.
fc "reports\%cmp_file1%" "reports\%cmp_file2%"
echo.
pause
goto CAT_TOOLS


:TOOL_OPEN_REPORTS
start "" "%CD%\reports"
goto CAT_TOOLS


:TOOL_SCAN_HISTORY
cls
echo =========================================
echo SCAN HISTORY (this machine)
echo =========================================
echo.
if exist "%SCAN_LOG%" (
    type "%SCAN_LOG%"
) else (
    echo No scan history yet.
)
echo.
pause
goto CAT_TOOLS


:TOOL_ABOUT
cls
echo =========================================
echo ABOUT SYSCAN CLI
echo =========================================
echo.
echo Version    : %SYSCAN_VERSION%
echo Author     : armsulaj
echo Repository : %SYSCAN_REPO%
echo Privilege  : %IS_ADMIN_LABEL%
echo.
pause
goto CAT_TOOLS


:TOOL_ELEVATE
if "%IS_ADMIN%"=="1" (
    echo Already running as Administrator.
    pause
    goto CAT_TOOLS
)
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit


:RUN_REPORT
set "REPORT_TITLE=%~1"
set "REPORT_LABEL=%~2"
set "REPORT_FILE=%TEMP%\syscan\syscan-current-report.txt"
cls
call :%REPORT_LABEL% > "%REPORT_FILE%"
type "%REPORT_FILE%"
>>"%SCAN_LOG%" echo [%date% %time%] %REPORT_TITLE%
call :EXPORT_PROMPT
exit /b


:EXPORT_PROMPT
echo.
echo =========================================
echo SAVE / EXPORT THIS RESULT?
echo =========================================
echo [1] .txt
echo [2] .json
echo [3] .html
echo [4] .markdown
echo [5] .csv
echo [6] Don't save
echo [7] Go back
echo.
set /p export_choice="Choose export option [1-7]: "

if "%export_choice%"=="1" call :SAVE_TXT & pause & exit /b
if "%export_choice%"=="2" call :SAVE_JSON & pause & exit /b
if "%export_choice%"=="3" call :SAVE_HTML & pause & exit /b
if "%export_choice%"=="4" call :SAVE_MD & pause & exit /b
if "%export_choice%"=="5" call :SAVE_CSV & pause & exit /b
if "%export_choice%"=="6" exit /b
if "%export_choice%"=="7" exit /b

echo Invalid export option.
pause
goto EXPORT_PROMPT


:MAKE_FILENAME
for /f %%A in ('powershell -NoProfile -Command "Get-Date -Format yyyy-MM-dd_HH-mm-ss"') do set "STAMP=%%A"
set "SAFE_TITLE=%REPORT_TITLE%"
set "SAFE_TITLE=%SAFE_TITLE: =-%"
set "SAFE_TITLE=%SAFE_TITLE:/=-%"
set "SAFE_TITLE=%SAFE_TITLE:\=-%"
set "SAFE_TITLE=%SAFE_TITLE::=-%"
set "OUTBASE=reports\report-%SAFE_TITLE%-%STAMP%"
exit /b


:SAVE_TXT
call :MAKE_FILENAME
set "OUT=%OUTBASE%.txt"
copy /y "%REPORT_FILE%" "%OUT%" >nul
echo.
echo Report saved to: %OUT%
exit /b


:SAVE_JSON
call :MAKE_FILENAME
set "OUT=%OUTBASE%.json"
powershell -NoProfile -Command "$text=Get-Content -LiteralPath '%REPORT_FILE%' -Raw; $obj=[ordered]@{ title='%REPORT_TITLE%'; generated=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); format='text-output'; content=$text }; $obj | ConvertTo-Json -Depth 4 | Out-File -LiteralPath '%OUT%' -Encoding UTF8"
echo.
echo Report saved to: %OUT%
exit /b


:SAVE_HTML
call :MAKE_FILENAME
set "OUT=%OUTBASE%.html"
powershell -NoProfile -Command "$text=Get-Content -LiteralPath '%REPORT_FILE%' -Raw; $encoded=[System.Net.WebUtility]::HtmlEncode($text); $title=[System.Net.WebUtility]::HtmlEncode('%REPORT_TITLE%'); $html='<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>Syscan Report</title><style>body{font-family:Consolas,monospace;background:#0b0b0f;color:#eee;padding:24px}h1{color:#6ee7ff}pre{background:#15151d;padding:16px;border-radius:10px;white-space:pre-wrap}</style></head><body><h1>Syscan Report - '+$title+'</h1><p>Generated: '+(Get-Date)+'</p><pre>'+$encoded+'</pre></body></html>'; $html | Out-File -LiteralPath '%OUT%' -Encoding UTF8"
echo.
echo Report saved to: %OUT%
exit /b


:SAVE_MD
call :MAKE_FILENAME
set "OUT=%OUTBASE%.md"
(
echo # Syscan Report - %REPORT_TITLE%
echo.
echo Generated: %date% %time%
echo.
echo ```text
type "%REPORT_FILE%"
echo ```
) > "%OUT%"
echo.
echo Report saved to: %OUT%
exit /b


:SAVE_CSV
call :MAKE_FILENAME
set "OUT=%OUTBASE%.csv"
powershell -NoProfile -Command "$lines=Get-Content -LiteralPath '%REPORT_FILE%'; $csv=$lines | ForEach-Object { '\"' + ($_ -replace '\"','\"\"') + '\"' }; $csv | Out-File -LiteralPath '%OUT%' -Encoding UTF8"
echo.
echo Report saved to: %OUT%
exit /b


:DIAG_OS_SCAN
echo =========================================
echo OPERATING SYSTEM
echo =========================================
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"System Type" /C:"System Boot Time"
echo.
exit /b


:DIAG_CPU_SCAN
echo =========================================
echo CPU INFO
echo =========================================
powershell -NoProfile -Command "Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed | Format-List"
echo.
exit /b


:DIAG_RAM_SCAN
echo =========================================
echo RAM INFO
echo =========================================
powershell -NoProfile -Command "Get-CimInstance Win32_PhysicalMemory | Select-Object BankLabel,@{Name='CapacityGB';Expression={[math]::Round($_.Capacity/1GB,2)}},Speed,Manufacturer | Format-Table -AutoSize"
echo.
exit /b


:DIAG_GPU_SCAN
echo =========================================
echo GPU INFO
echo =========================================
powershell -NoProfile -Command "Get-CimInstance Win32_VideoController | Select-Object Name,@{Name='AdapterRAM_GB';Expression={[math]::Round($_.AdapterRAM/1GB,2)}},DriverVersion | Format-Table -AutoSize"
echo.
exit /b


:DIAG_STORAGE_SCAN
echo =========================================
echo STORAGE DEVICES
echo =========================================
powershell -NoProfile -Command "Get-CimInstance Win32_DiskDrive | Select-Object Model,@{Name='SizeGB';Expression={[math]::Round($_.Size/1GB,2)}},MediaType,InterfaceType | Format-Table -AutoSize"
echo.
echo =========================================
echo LOCAL VOLUMES
echo =========================================
powershell -NoProfile -Command "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,VolumeName,@{Name='SizeGB';Expression={[math]::Round($_.Size/1GB,2)}},@{Name='FreeGB';Expression={[math]::Round($_.FreeSpace/1GB,2)}} | Format-Table -AutoSize"
echo.
exit /b


:DIAG_DISKHEALTH_SCAN
echo =========================================
echo DISK HEALTH (SMART STATUS)
echo =========================================
powershell -NoProfile -Command "try { Get-PhysicalDisk | Select-Object FriendlyName,MediaType,HealthStatus,OperationalStatus,@{Name='SizeGB';Expression={[math]::Round($_.Size/1GB,2)}} | Format-Table -AutoSize } catch { Write-Output 'Unable to retrieve disk health status on this system.' }"
echo.
exit /b


:DIAG_DRIVERS_SCAN
echo =========================================
echo INSTALLED DRIVERS
echo =========================================
powershell -NoProfile -Command "Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName } | Select-Object DeviceName,DriverVersion,Manufacturer,DriverDate | Sort-Object DeviceName | Format-Table -AutoSize"
echo.
exit /b


:DIAG_PROCESSES_SCAN
echo =========================================
echo RUNNING PROCESSES
echo =========================================
tasklist
echo.
exit /b


:DIAG_TOPPROCESSES_SCAN
echo =========================================
echo TOP 10 PROCESSES BY CPU TIME
echo =========================================
powershell -NoProfile -Command "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name,Id,@{Name='CPU_s';Expression={[math]::Round($_.CPU,2)}},@{Name='MemMB';Expression={[math]::Round($_.WorkingSet64/1MB,1)}} | Format-Table -AutoSize"
echo.
echo =========================================
echo TOP 10 PROCESSES BY MEMORY USAGE
echo =========================================
powershell -NoProfile -Command "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 Name,Id,@{Name='MemMB';Expression={[math]::Round($_.WorkingSet64/1MB,1)}} | Format-Table -AutoSize"
echo.
exit /b


:DIAG_NETWORK_SCAN
echo =========================================
echo NETWORK INFORMATION
echo =========================================
ipconfig /all
echo.
exit /b


:DIAG_PORTS_SCAN
echo =========================================
echo OPEN / LISTENING PORTS
echo =========================================
netstat -ano | findstr LISTENING
echo.
exit /b


:DIAG_CONNECTIONS_SCAN
echo =========================================
echo ACTIVE CONNECTIONS
echo =========================================
netstat -ano
echo.
exit /b


:DIAG_WIFI_SCAN
echo =========================================
echo SAVED WI-FI PROFILES
echo =========================================
netsh wlan show profiles
echo.
exit /b


:DIAG_STARTUP_SCAN
echo =========================================
echo STARTUP PROGRAMS
echo =========================================
powershell -NoProfile -Command "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User | Format-List"
echo.
exit /b


:DIAG_SCHEDTASKS_SCAN
echo =========================================
echo SCHEDULED TASKS (ENABLED, NON-MICROSOFT)
echo =========================================
powershell -NoProfile -Command "try { Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft*' } | Select-Object TaskName,TaskPath,State | Sort-Object TaskPath | Format-Table -AutoSize } catch { Write-Output 'Unable to retrieve scheduled tasks.' }"
echo.
exit /b


:DIAG_SERVICES_SCAN
echo =========================================
echo WINDOWS SERVICES
echo =========================================
powershell -NoProfile -Command "Get-Service | Sort-Object Status,Name | Format-Table Status,Name,DisplayName -AutoSize"
echo.
exit /b


:DIAG_INSTALLEDPROGRAMS_SCAN
echo =========================================
echo INSTALLED PROGRAMS
echo =========================================
powershell -NoProfile -Command "$paths='HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'; Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName,DisplayVersion,Publisher | Sort-Object DisplayName -Unique | Format-Table -AutoSize"
echo.
exit /b


:DIAG_UPDATES_SCAN
echo =========================================
echo WINDOWS UPDATE - RECENT HISTORY
echo =========================================
powershell -NoProfile -Command "try { $s=New-Object -ComObject Microsoft.Update.Session; $h=$s.CreateUpdateSearcher(); $c=$h.GetTotalHistoryCount(); $h.QueryHistory(0,[math]::Min($c,15)) | Select-Object Title,Date,@{Name='Result';Expression={$_.ResultCode}} | Format-Table -AutoSize -Wrap } catch { Write-Output 'Unable to retrieve Windows Update history.' }"
echo.
echo =========================================
echo PENDING UPDATES
echo =========================================
powershell -NoProfile -Command "try { $s=New-Object -ComObject Microsoft.Update.Session; $h=$s.CreateUpdateSearcher(); $r=$h.Search('IsInstalled=0 and IsHidden=0'); if($r.Updates.Count -eq 0){Write-Output 'No pending updates found.'} else { $r.Updates | Select-Object Title | Format-Table -AutoSize -Wrap } } catch { Write-Output 'Unable to check for pending updates (requires network/WSUS access).' }"
echo.
exit /b


:DIAG_PENDINGREBOOT_SCAN
echo =========================================
echo PENDING REBOOT CHECK
echo =========================================
powershell -NoProfile -Command "$pending=$false; $reasons=@(); if(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'){$pending=$true; $reasons+='Component Based Servicing'}; if(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'){$pending=$true; $reasons+='Windows Update'}; if(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue){$pending=$true; $reasons+='Pending File Rename Operations'}; if($pending){Write-Output 'REBOOT REQUIRED: Yes'; Write-Output ('Reasons: ' + ($reasons -join ', '))} else {Write-Output 'REBOOT REQUIRED: No'}"
echo.
exit /b


:DIAG_UPTIME_SCAN
echo =========================================
echo SYSTEM UPTIME, HOSTNAME AND DOMAIN
echo =========================================
powershell -NoProfile -Command "$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; $uptime=(Get-Date) - $os.LastBootUpTime; Write-Output ('Hostname         : ' + $cs.Name); Write-Output ('Domain/Workgroup : ' + $cs.Domain); Write-Output ('Last Boot        : ' + $os.LastBootUpTime); Write-Output ('Uptime           : ' + ('{0}d {1}h {2}m' -f $uptime.Days,$uptime.Hours,$uptime.Minutes))"
echo.
exit /b


:DIAG_USERS_SCAN
echo =========================================
echo LOCAL USERS
echo =========================================
net user
echo.
echo =========================================
echo LOCAL ADMINISTRATORS
echo =========================================
net localgroup administrators
echo.
exit /b


:DIAG_FIREWALL_SCAN
echo =========================================
echo FIREWALL STATUS
echo =========================================
netsh advfirewall show allprofiles
echo.
exit /b


:DIAG_DEFENDER_SCAN
echo =========================================
echo WINDOWS DEFENDER STATUS
echo =========================================
powershell -NoProfile -Command "if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled,QuickScanAge,FullScanAge | Format-List } else { Write-Output 'Windows Defender cmdlets not available.' }"
echo.
exit /b


:DIAG_ANTIVIRUS_SCAN
echo =========================================
echo ANTIVIRUS PRODUCTS (SECURITY CENTER)
echo =========================================
powershell -NoProfile -Command "try { $av=Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop; if($av){$av | Select-Object displayName,@{Name='ProductState';Expression={('0x{0:X6}' -f $_.productState)}},pathToSignedProductExe | Format-Table -AutoSize} else {Write-Output 'No registered antivirus product found.'} } catch { Write-Output 'Unable to query antivirus status (SecurityCenter2 unavailable on this edition of Windows).' }"
echo.
exit /b


:DIAG_BATTERY_SCAN
echo =========================================
echo BATTERY REPORT
echo =========================================
powercfg /batteryreport /output "%CD%\reports\battery-report.html"
echo.
echo Battery report saved to:
echo %CD%\reports\battery-report.html
echo.
exit /b


:DIAG_SCORE_SCAN
echo =========================================
echo SYSTEM SCORE
echo =========================================
powershell -NoProfile -Command "$os=Get-CimInstance Win32_OperatingSystem; $ramFree=[math]::Round(($os.FreePhysicalMemory/$os.TotalVisibleMemorySize)*100,0); $disk=Get-CimInstance Win32_LogicalDisk -Filter 'DeviceID=''C:''' ; $diskFree=[math]::Round(($disk.FreeSpace/$disk.Size)*100,0); $defender=0; if(Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue){$mp=Get-MpComputerStatus; if($mp.RealTimeProtectionEnabled){$defender=30}}; $fw=(netsh advfirewall show allprofiles | Select-String 'State').Count; $performance=[math]::Min(100,50+$ramFree); $security=[math]::Min(100,40+$defender+($fw*5)); $health=[math]::Min(100,50+$diskFree); $overall=[math]::Round(($performance+$security+$health)/3,0); Write-Output ('Performance: ' + $performance + '/100'); Write-Output ('Security:    ' + $security + '/100'); Write-Output ('Health:      ' + $health + '/100'); Write-Output ('Overall:     ' + $overall + '/100'); if($overall -ge 85){Write-Output 'Grade:       A+'} elseif($overall -ge 75){Write-Output 'Grade:       B+'} elseif($overall -ge 60){Write-Output 'Grade:       C'} else {Write-Output 'Grade:       D'}"
echo.
exit /b


:DIAG_EVENTS_SCAN
echo =========================================
echo RECENT SYSTEM EVENT LOGS
echo =========================================
wevtutil qe System /c:20 /rd:true /f:text
echo.
exit /b


:DIAG_TEMP_SCAN
echo =========================================
echo TEMPERATURE MONITORING
echo =========================================
powershell -NoProfile -Command "try { $temps=Get-CimInstance MSAcpi_ThermalZoneTemperature -Namespace root/wmi -ErrorAction Stop; if($temps){$temps | Select-Object InstanceName,@{Name='TempC';Expression={[math]::Round(($_.CurrentTemperature/10)-273.15,1)}} | Format-Table -AutoSize}else{Write-Output 'Temperature sensors are not available.'} } catch { Write-Output 'Temperature sensors are not available on this system.' }"
echo.
exit /b


:DIAG_ALL_SCAN
call :DIAG_OS_SCAN
call :DIAG_UPTIME_SCAN
call :DIAG_CPU_SCAN
call :DIAG_RAM_SCAN
call :DIAG_GPU_SCAN
call :DIAG_STORAGE_SCAN
call :DIAG_DISKHEALTH_SCAN
call :DIAG_DRIVERS_SCAN
call :DIAG_PROCESSES_SCAN
call :DIAG_TOPPROCESSES_SCAN
call :DIAG_NETWORK_SCAN
call :DIAG_PORTS_SCAN
call :DIAG_CONNECTIONS_SCAN
call :DIAG_WIFI_SCAN
call :DIAG_STARTUP_SCAN
call :DIAG_SCHEDTASKS_SCAN
call :DIAG_SERVICES_SCAN
call :DIAG_INSTALLEDPROGRAMS_SCAN
call :DIAG_USERS_SCAN
call :DIAG_FIREWALL_SCAN
call :DIAG_DEFENDER_SCAN
call :DIAG_ANTIVIRUS_SCAN
call :DIAG_PENDINGREBOOT_SCAN
call :DIAG_SCORE_SCAN
exit /b



:DIAG_LIVE
cls
echo =========================================
echo LIVE SYSTEM MONITOR
echo =========================================
echo.
echo Task-Manager style live stats.
echo Press CTRL + C once to stop monitoring.
echo.
echo CPU Usage     : -- %%
echo RAM Usage     : -- %%
echo Disk Usage    : -- %%
echo Network Usage : -- Mbps
echo.
echo =========================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='SilentlyContinue'; [Console]::CursorVisible=$false; try { while($true){ $cpu=(Get-Counter '\Processor(_Total)\%% Processor Time').CounterSamples.CookedValue; $os=Get-CimInstance Win32_OperatingSystem; $ramUsed=[math]::Round((($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/$os.TotalVisibleMemorySize)*100,0); $disk=Get-CimInstance Win32_LogicalDisk -Filter 'DeviceID=''C:'''; $diskUsed=[math]::Round((($disk.Size-$disk.FreeSpace)/$disk.Size)*100,0); $netSamples=(Get-Counter '\Network Interface(*)\Bytes Total/sec').CounterSamples | Where-Object { $_.InstanceName -notmatch 'isatap|teredo|loopback|bluetooth|virtual|pseudo' }; $netMbps=[math]::Round((($netSamples | Measure-Object CookedValue -Sum).Sum * 8) / 1MB, 2); [Console]::SetCursorPosition(16,7); Write-Host ((('{0,6}' -f ([math]::Round($cpu,0))) + ' %%     ')); [Console]::SetCursorPosition(16,8); Write-Host ((('{0,6}' -f $ramUsed) + ' %%     ')); [Console]::SetCursorPosition(16,9); Write-Host ((('{0,6}' -f $diskUsed) + ' %%     ')); [Console]::SetCursorPosition(16,10); Write-Host ((('{0,6}' -f $netMbps) + ' Mbps   ')); Start-Sleep -Seconds 1 } } finally { [Console]::CursorVisible=$true }"
echo.
echo Live monitor stopped.
echo.
echo [B] Go Back to Main Menu
echo [R] Restart Live Monitor
echo [E] Exit
echo.
set /p live_choice="Choose option [B/R/E]: "
if /i "%live_choice%"=="R" goto DIAG_LIVE
if /i "%live_choice%"=="E" exit
goto MAIN_MENU
