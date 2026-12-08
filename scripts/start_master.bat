@echo off
REM ============================================================================
REM Master PC Controller Launcher (Web UI: http://127.0.0.1:18080)
REM ============================================================================
setlocal

set "PE_SERVER=wss://pjor203.iptime.org:443/ws"
set "PE_STUN_HOST=pjor203.iptime.org"
set "PE_STUN_PORT_A=3478"
set "PE_STUN_PORT_B=3479"
set "PE_TOKEN=4225fc3e6786424de5e49a409066235fdfb050acdddf9b15"
set "PE_CERT_SHA256=c4b6baf6cd84b5f24d67fbf9a345974248e50855c0b12f769e40b0d0a123b254"
set "PE_INSECURE=false"
set "PE_UI_ADDR=127.0.0.1:18080"

set "EXTRA_ARGS="
if not "%PE_CERT_SHA256%"=="" (
    set "EXTRA_ARGS=--cert-sha256 %PE_CERT_SHA256%"
) else if /I "%PE_INSECURE%"=="true" (
    set "EXTRA_ARGS=--insecure"
)

echo [PE-Deploy Master] Starting Web Dashboard on http://%PE_UI_ADDR% ...
"%~dp0pe-master.exe" ^
    --server "%PE_SERVER%" ^
    --stun-host "%PE_STUN_HOST%" ^
    --stun-port-a %PE_STUN_PORT_A% ^
    --stun-port-b %PE_STUN_PORT_B% ^
    --token "%PE_TOKEN%" ^
    --listen "%PE_UI_ADDR%" ^
    %EXTRA_ARGS%
pause
