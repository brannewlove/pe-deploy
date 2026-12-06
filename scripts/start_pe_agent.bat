@echo off
REM ============================================================================
REM WinPE Auto-Start Script for PE-Deploy Agent
REM Place in X:\Tools\pe-deploy\ (pe-agent.exe + start_pe_agent.bat)
REM ============================================================================
setlocal EnableDelayedExpansion

set "PE_SERVER=wss://pjor203.iptime.org:443/ws"
set "PE_STUN_HOST=pjor203.iptime.org"
set "PE_STUN_PORT_A=3478"
set "PE_STUN_PORT_B=3479"
set "PE_TOKEN=4225fc3e6786424de5e49a409066235fdfb050acdddf9b15"
set "PE_CERT_SHA256=c4b6baf6cd84b5f24d67fbf9a345974248e50855c0b12f769e40b0d0a123b254"
set "PE_INSECURE=false"
set "PE_GROUP=DEFAULT"

echo [PE-Deploy] Waiting for network interface...
set /a WAIT_COUNT=0
:WAIT_NET
ipconfig | findstr /R /C:"IPv4.*[0-9]\.[0-9]" >nul 2>&1
if %ERRORLEVEL%==0 goto NET_OK
set /a WAIT_COUNT+=1
if %WAIT_COUNT% GEQ 30 (
    echo [PE-Deploy] Network wait timeout, launching agent with auto-retry...
    goto RUN_AGENT
)
ping -n 2 127.0.0.1 >nul
goto WAIT_NET

:NET_OK
echo [PE-Deploy] Network ready.

:RUN_AGENT
set "AGENT_DIR=%~dp0"
set "EXTRA_ARGS="
if not "%PE_CERT_SHA256%"=="" (
    set "EXTRA_ARGS=--cert-sha256 %PE_CERT_SHA256%"
) else if /I "%PE_INSECURE%"=="true" (
    set "EXTRA_ARGS=--insecure"
)

echo [PE-Deploy] Starting PE-Agent (Auto-Connect and Auto-Reconnect)...
"%AGENT_DIR%pe-agent.exe" ^
    --server "%PE_SERVER%" ^
    --stun-host "%PE_STUN_HOST%" ^
    --stun-port-a %PE_STUN_PORT_A% ^
    --stun-port-b %PE_STUN_PORT_B% ^
    --token "%PE_TOKEN%" ^
    --group "%PE_GROUP%" ^
    %EXTRA_ARGS%

echo [PE-Deploy] Agent exited with code %ERRORLEVEL%. Retrying in 5 seconds...
ping -n 6 127.0.0.1 >nul
goto RUN_AGENT
