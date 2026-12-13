@echo off
title IDS Launcher

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator rights...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

echo Stopping any old IDS processes...
taskkill /F /IM suricata.exe >nul 2>&1
powershell -Command "Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'python.exe' -and $_.CommandLine -match 'suricata_to_discord|ids_v1|ml_ids|server\.py' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
timeout /t 2 /nobreak >nul

echo Starting IDS...

:: 1) Suricata (our rules + Emerging Threats)
start "Suricata" cmd /k "cd /d "C:\Program Files\Suricata" && suricata.exe -c suricata.yaml -S C:\ids\rules\combined.rules -l C:\ids\logs -i 192.168.56.1 --set vars.address-groups.HOME_NET=[192.168.56.1/32]"

timeout /t 5 /nobreak >nul



:: 4) ML IDS (Random Forest on live flows)
start "ML IDS" cmd /k "cd /d C:\ids\ml && python ml_ids.py"

:: 5) Dashboard server
start "Dashboard Server" cmd /k "cd /d C:\ids\dashboard && python server.py"

timeout /t 3 /nobreak >nul
start "" http://127.0.0.1:8080

echo.
echo All parts started. You can close this window.
timeout /t 5 >nul
