@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion
title Syscan CLI - by armsulaj
color 0c

if not exist reports mkdir reports
if not exist "%TEMP%\syscan" mkdir "%TEMP%\syscan"

:CAT_DIAGNOSTICS
cls
echo =====================================================================================================================
echo    SYSCAN CLI // DIAGNOSTIC MATRIX CONTROLLER
echo =====================================================================================================================
echo.
echo    [1]  Operating System
echo    [2]  CPU Information
echo    [3]  RAM Information
echo    [4]  GPU Information
echo    [5]  Storage Information
echo    [6]  Running Processes
echo    [7]  Network Information
echo    [8]  Open Ports
echo    [9]  Active Connections
echo    [10] Startup Programs
echo    [11] Services
echo    [12] User Accounts
echo    [13] Firewall Status
echo    [14] Windows Defender Status
echo    [15] Battery Report
echo    [16] System Score
echo    [17] Event Logs
echo    [18] Full Diagnostic Scan
echo    [19] Live Monitor
echo    [20] Temperature Monitoring
echo    [B]  Go Back / Exit
echo.
echo =====================================================================================================================

set /p diag_choice=" DIAGNOSTIC CORE // Choose Execution Sequence [1-20, B]: "

if "%diag_choice%"=="1" call :RUN_REPORT "Operating System" DIAG_OS_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="2" call :RUN_REPORT "CPU Information" DIAG_CPU_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="3" call :RUN_REPORT "RAM Information" DIAG_RAM_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="4" call :RUN_REPORT "GPU Information" DIAG_GPU_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="5" call :RUN_REPORT "Storage Information" DIAG_STORAGE_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="6" call :RUN_REPORT "Running Processes" DIAG_PROCESSES_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="7" call :RUN_REPORT "Network Information" DIAG_NETWORK_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="8" call :RUN_REPORT "Open Ports" DIAG_PORTS_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="9" call :RUN_REPORT "Active Connections" DIAG_CONNECTIONS_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="10" call :RUN_REPORT "Startup Programs" DIAG_STARTUP_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="11" call :RUN_REPORT "Services" DIAG_SERVICES_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="12" call :RUN_REPORT "User Accounts" DIAG_USERS_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="13" call :RUN_REPORT "Firewall Status" DIAG_FIREWALL_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="14" call :RUN_REPORT "Windows Defender Status" DIAG_DEFENDER_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="15" call :RUN_REPORT "Battery Report" DIAG_BATTERY_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="16" call :RUN_REPORT "System Score" DIAG_SCORE_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="17" call :RUN_REPORT "Event Logs" DIAG_EVENTS_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="18" call :RUN_REPORT "Full Diagnostic Scan" DIAG_ALL_SCAN & goto CAT_DIAGNOSTICS
if "%diag_choice%"=="19" goto DIAG_LIVE
if "%diag_choice%"=="20" call :RUN_REPORT "Temperature Monitoring" DIAG_TEMP_SCAN & goto CAT_DIAGNOSTICS
if /i "%diag_choice%"=="B" exit

goto CAT_DIAGNOSTICS


:RUN_REPORT
set "REPORT_TITLE=%~1"
set "REPORT_LABEL=%~2"
set "REPORT_FILE=%TEMP%\syscan\syscan-current-report.txt"
cls
call :%REPORT_LABEL% > "%REPORT_FILE%"
type "%REPORT_FILE%"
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
echo [5] Don't save
echo [6] Go back
echo.
set /p export_choice="Choose export option [1-6]: "

if "%export_choice%"=="1" call :SAVE_TXT & pause & exit /b
if "%export_choice%"=="2" call :SAVE_JSON & pause & exit /b
if "%export_choice%"=="3" call :SAVE_HTML & pause & exit /b
if "%export_choice%"=="4" call :SAVE_MD & pause & exit /b
if "%export_choice%"=="5" exit /b
if "%export_choice%"=="6" exit /b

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


:DIAG_PROCESSES_SCAN
echo =========================================
echo RUNNING PROCESSES
echo =========================================
tasklist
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


:DIAG_STARTUP_SCAN
echo =========================================
echo STARTUP PROGRAMS
echo =========================================
powershell -NoProfile -Command "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User | Format-List"
echo.
exit /b


:DIAG_SERVICES_SCAN
echo =========================================
echo WINDOWS SERVICES
echo =========================================
powershell -NoProfile -Command "Get-Service | Sort-Object Status,Name | Format-Table Status,Name,DisplayName -AutoSize"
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
call :DIAG_CPU_SCAN
call :DIAG_RAM_SCAN
call :DIAG_GPU_SCAN
call :DIAG_STORAGE_SCAN
call :DIAG_PROCESSES_SCAN
call :DIAG_NETWORK_SCAN
call :DIAG_PORTS_SCAN
call :DIAG_CONNECTIONS_SCAN
call :DIAG_STARTUP_SCAN
call :DIAG_SERVICES_SCAN
call :DIAG_USERS_SCAN
call :DIAG_FIREWALL_SCAN
call :DIAG_DEFENDER_SCAN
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
echo [B] Go Back to Diagnostics Menu
echo [R] Restart Live Monitor
echo [E] Exit
echo.
set /p live_choice="Choose option [B/R/E]: "
if /i "%live_choice%"=="R" goto DIAG_LIVE
if /i "%live_choice%"=="E" exit
goto CAT_DIAGNOSTICS
