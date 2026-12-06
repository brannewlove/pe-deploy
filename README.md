# PE-Deploy — 하이브리드 홀펀칭 기반 다중 WinPE 원격지원 & 1:N WIM 스트리밍 더빙

서로 다른 내부망(아웃바운드 전용, 인바운드 차단)에 위치한 **마스터 PC**와 **다수의 WinPE 부팅 클라이언트 PC**를 **스마트폰 Termux 중계서버(공인 IP + ipTIME DDNS)**로 연결하여 **원격지원(화면/마우스/키보드/CMD)** 및 **1:N 동시 WIM 스트리밍 더빙**을 수행하는 자체 개발 솔루션입니다.

> 상세 아키텍처와 프로토콜 정의는 [ARCHITECTURE.md](./ARCHITECTURE.md)를 참고하세요.

---

## 1. 주요 특징

- **Tailscale / Headscale / frp / 가상 드라이버 미사용**: 표준 유저스페이스 프로토콜로 동작하는 단일 실행 파일.
- **하이브리드 연결 (P2P 직결 우선 + E2EE 릴레이 자동 폴백)**:
  1. **P2P QUIC (TLS 1.3)**: Dual-Port STUN NAT 탐지 + 동기화된 UDP 홀펀칭 후 **동일 UDP 소켓을 QUIC으로 승격**하여 마스터 ↔ 클라이언트 초고속 직결 스트리밍.
  2. **E2EE WSS 443 릴레이 폴백**: 홀펀칭 불가 망(UDP 차단/양측 대칭 NAT)에서는 자동으로 Termux 443 WSS 중계로 전환하며 **X25519 + ChaCha20-Poly1305 종단간 암호화**로 보호.
- **Termux Wi-Fi 보호**: 릴레이 폴백 시 동시 대용량 WIM 전송 수를 제한(`--max-relay-deploys 2`)하고 초과분은 자동 대기열 처리. (P2P 성공 시 제한 없이 고속 병렬 전송)
- **WinPE 자동 연결 & 1:N 더빙**:
  - `start_pe_agent.bat` 부팅 자동실행 → 마스터 웹 콘솔에 실시간 자동 등록(호스트명, MAC, UEFI/BIOS, 장착 디스크).
  - **Pipable WIM 제로디스크 스트리밍**(`wimlib-imagex`, RAM 디스크 0바이트) 및 **표준 WIM / WinPE 내장 DISM 호환 모드** 모두 지원.
  - `.wim` 헤더 자동 검사(`WLPWM` / `MSWIM` / 사내 DRM 암호화 의심 사전 경고).
  - `diskpart` 자동 파티셔닝(UEFI GPT / Legacy MBR) + `bcdboot` 부트로더 구성 + 자동 재부팅.

---

## 2. 배포 및 실행 가이드

### Step 1. 스마트폰 Termux 중계서버 설정

1. **ipTIME 공유기 설정**
   - 스마트폰 Wi-Fi MAC 주소에 **내부 고정 IP** 할당 (예: `192.168.0.50`).
   - **DDNS 설정** 완료 (예: `myserver.iptime.org`).
   - **포트포워딩 규칙 추가** (비루팅 Termux는 1024 이하 포트를 직접 바인딩하지 못하므로 포트 매핑 사용):
     - `TCP 외부 443 → 내부 8443` (WSS 시그널링 & E2EE 릴레이)
     - `UDP 외부 3478 → 내부 13478` (STUN 주 포트)
     - `UDP 외부 3479 → 내부 13479` (STUN 보조 포트 / NAT 판별)
2. **Termux 설치 및 실행**
   ```bash
   pkg update && pkg install -y nodejs openssl-tool
   ```
   `relay-server/relay-server.mjs`와 `scripts/start-termux.sh`를 스마트폰으로 복사한 뒤 `start-termux.sh` 내부의 `PE_DDNS_HOST`, `PE_DEPLOY_TOKEN`을 수정하고 실행합니다:
   ```bash
   chmod +x scripts/start-termux.sh
   ./scripts/start-termux.sh
   ```
   - 실행 시 콘솔에 출력되는 **`TLS Cert SHA256`** 값을 기록해 두면 클라이언트/마스터에서 인증서 핀닝(`--cert-sha256`)으로 안전하게 연결할 수 있습니다.
   - 브라우저에서 `https://myserver.iptime.org/health` 접속 시 `{"status":"ok",...}`가 보이면 포트포워딩 완료입니다.

### Step 2. WinPE 커스텀 이미지 통합 (`pe-agent.exe`)

1. 빌드된 `dist/pe-agent.exe`와 `scripts/start_pe_agent.bat`을 WinPE 내부 폴더(예: `X:\Tools\pe-deploy\`)에 복사합니다.
2. *(권장)* Pipable WIM 제로디스크 스트리밍을 사용하려면 [wimlib.net](https://wimlib.net/)의 Windows용 `wimlib-imagex.exe` + `libwim-15.dll`을 같은 폴더에 함께 둡니다. *(없어도 WinPE 내장 `dism.exe` 호환 모드로 표준 `.wim` 더빙 가능)*
3. `start_pe_agent.bat`에서 `PE_SERVER`, `PE_STUN_HOST`, `PE_TOKEN`, `PE_CERT_SHA256`을 환경에 맞게 수정합니다.
4. WinPE `startnet.cmd` (또는 커스텀 자동실행 배치) 끝에 아래 줄을 추가합니다:
   ```bat
   start "" /min cmd /c "X:\Tools\pe-deploy\start_pe_agent.bat"
   ```

### Step 3. 마스터 PC 실행 (`pe-master.exe`)

1. `dist/pe-master.exe`와 `scripts/start_master.bat`을 마스터 PC에 복사하고 `start_master.bat`의 서버/토큰 설정을 맞춥니다.
2. `start_master.bat` 실행 후 브라우저에서 **`http://127.0.0.1:8080`** 접속.
3. 부팅된 여러 대의 WinPE PC가 자동 표시되면:
   - 개별 PC의 **[원격지원]** 클릭 → 실시간 GDI 화면 제어 + WinPE 원격 CMD 터미널.
   - 여러 PC 체크박스 선택 → `.wim` 경로 입력 → **[헤더 검사]** → **[1:N 스트리밍 더빙 시작]**.

---

## 3. 사내 DRM/DLP 환경 운용 시 유의사항

- 본 프로그램은 표준 TLS/QUIC/WebSocket 프로토콜로 작성된 투명한 자체 관리 도구이며, 보안 솔루션 우회 기능을 포함하지 않습니다.
- 마스터 PC에 DRM/DLP가 설치된 경우, 사내 IT 보안 절차에 따라 **`pe-master.exe` 실행 예외 등록(화이트리스트)** 및 **마스터 WIM 이미지 폴더의 DRM 암호화 해제/예외 처리**가 필요합니다. (DRM 암호화된 `.wim`은 콘솔의 **[헤더 검사]**에서 사전 경고됩니다.)
