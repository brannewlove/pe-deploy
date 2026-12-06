#!/data/data/com.termux/files/usr/bin/bash
# ==============================================================================
# PE-Deploy Relay & STUN Server Launcher for Android Termux (Non-Root, Wi-Fi)
#
# 사전 설치 (Termux에서 1회 실행):
#   pkg update && pkg install -y nodejs openssl-tool
#
# ipTIME 공유기 포트포워딩 설정 (스마트폰 Wi-Fi IP 고정 할당 필수):
#   외부 TCP  443  -> 스마트폰 내부 TCP  8443
#   외부 UDP 3478  -> 스마트폰 내부 UDP 13478
#   외부 UDP 3479  -> 스마트폰 내부 UDP 13479
# ==============================================================================
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RELAY_SCRIPT="${SCRIPT_DIR}/../relay-server/relay-server.mjs"

# 아래 설정을 실제 환경에 맞게 수정하세요
export PE_DDNS_HOST="${PE_DDNS_HOST:-pjor203.iptime.org}"
export PE_DEPLOY_TOKEN="${PE_DEPLOY_TOKEN:-4225fc3e6786424de5e49a409066235fdfb050acdddf9b15}"
export PE_PORT="${PE_PORT:-8443}"
export PE_UDP_PORT_A="${PE_UDP_PORT_A:-13478}"
export PE_UDP_PORT_B="${PE_UDP_PORT_B:-13479}"
# Wi-Fi 릴레이 폴백 시 동시 WIM 중계 제한 (P2P 성공 시 제한 없이 병렬 처리)
export PE_MAX_RELAY_DEPLOYS="${PE_MAX_RELAY_DEPLOYS:-2}"

# Termux 절전 방지 (WakeLock 획득)
if command -v termux-wake-lock >/dev/null 2>&1; then
    echo "[TERMUX] Acquiring WakeLock (화면 꺼짐/절전 방지)..."
    termux-wake-lock
fi

echo "[TERMUX] Starting PE-Deploy Relay Server..."
echo "[TERMUX] DDNS: ${PE_DDNS_HOST} | TCP:${PE_PORT} | UDP:${PE_UDP_PORT_A},${PE_UDP_PORT_B}"

# 예기치 않은 종료 시 자동 재시작 루프
while true; do
    node "${RELAY_SCRIPT}" \
        --ddns "${PE_DDNS_HOST}" \
        --port "${PE_PORT}" \
        --udp-a "${PE_UDP_PORT_A}" \
        --udp-b "${PE_UDP_PORT_B}" \
        --max-relay-deploys "${PE_MAX_RELAY_DEPLOYS}"
    echo "[TERMUX] Server exited. Restarting in 3 seconds..."
    sleep 3
done
