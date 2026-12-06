# PE-Deploy: 하이브리드 홀펀칭 기반 다중 WinPE 원격지원 및 WIM 스트리밍 더빙 시스템 정의서

## 1. 시스템 개요 및 목표

본 시스템은 **서로 다른 내부망(아웃바운드 전용, 인바운드 차단)**에 위치한 **마스터 PC**와 **다수의 WinPE 부팅 클라이언트 PC**를, **공인 IP + ipTIME DDNS가 연결된 스마트폰 Termux 중계서버**를 활용해 연결하고, **실시간 원격지원(화면/입력/셸)**과 **1:N 다중 WIM 스트리밍 이미지 더빙**을 수행하는 자체 개발(In-House) 솔루션입니다.

### 핵심 요구사항 충족
1. **외부 상용/서드파티 터널링 미사용**: Tailscale, Headscale, frp 및 가상 NIC 드라이버(WinTun) 없이 표준 유저스페이스 프로토콜로 동작합니다.
2. **하이브리드 홀펀칭 + 자동 폴백**:
   - **1순위 (P2P 직결)**: Dual-Port UDP NAT 탐지 + 동기화된 UDP 홀펀칭 + **QUIC(TLS 1.3)** 직접 연결
   - **2순위 (자동 폴백)**: 홀펀칭 실패 시 **WSS(TCP 443) + 종단간 암호화(E2EE: X25519 + ChaCha20-Poly1305)** 중계 전환
3. **WinPE 커스텀 최적화**: 단일 정적 실행 파일(`pe-agent.exe`, 런타임 의존성 0) + 자동실행 `.bat` 연동, 부팅 즉시 중계서버 자동 등록(Fleet Auto-Join).
4. **WIM 기반 1:N 동시 스트리밍 더빙**:
   - **Pipable WIM 모드(권장)**: `wimlib-imagex` 파이프 스트리밍(Zero-Disk, `X:` RAM 디스크 0바이트 사용, SSD 쓰기 1배).
   - **Standard WIM 모드(호환)**: 일반 `.wim`/`.esd`를 대상 SSD 임시 파일로 스트리밍 후 WinPE 내장 `dism.exe`로 적용 및 자동 정리.
   - `diskpart` 자동 파티셔닝(UEFI/GPT 또는 Legacy/MBR) + `bcdboot` 부트로더 자동 구성 + DRM/헤더 변조 자동 사전 감지.
5. **스마트폰 Termux (Wi-Fi) 최적화**:
   - 비루팅 Termux에서 컴파일 없이 즉시 구동되는 **무의존성 Node.js 단일 중계서버** (`relay-server.mjs`).
   - ipTIME 공유기 포트포워딩(`외부 443 → 내부 8443`, `외부 UDP 3478/3479 → 내부 13478/13479`) 지원.
   - 릴레이 모드 전환 시 Wi-Fi 포화 방지를 위한 **릴레이 동시 전송 큐 제한(Relay Concurrency Guard)** 및 WakeLock 지원.

---

## 2. 네트워크 토폴로지 및 포트 설계

```text
[마스터 PC (내부망 A)]                               [클라이언트 PC #1..N (내부망 B, WinPE)]
 - master.exe (단일 바이너리 + 내장 웹 UI)            - pe-agent.exe (단일 정적 바이너리)
 - 아웃바운드 전용 (TCP 443 + UDP 임의포트)           - start_pe_agent.bat 자동 실행
 - 1:N WIM 스트리머 + 원격 뷰어                       - GDI 캡처 / SendInput / CMD / WIM 더빙
          │                                                       │
          ├────── (1) WSS TCP 443: 자동 등록, 시그널링, 제어 ──────┤
          ├────── (2) UDP 3478/3479: 공인 IP:Port & NAT 탐지 ──────┤
          │                          ▼                            │
          │         [중계서버: 스마트폰 Termux + Wi-Fi]             │
          │          ipTIME DDNS (예: myserver.iptime.org)         │
          │          - 외부 TCP 443  → 내부 TCP 8443 (WSS/HTTPS)   │
          │          - 외부 UDP 3478 → 내부 UDP 13478 (STUN-A)     │
          │          - 외부 UDP 3479 → 내부 UDP 13479 (STUN-B)     │
          │                                                       │
          └══════ (3) 홀펀칭 성공: UDP + QUIC(TLS 1.3) P2P 직결 ═══┘
                      (실패 시: WSS TCP 443 경유 E2EE 릴레이 폴백)
```

### ipTIME 공유기 포트포워딩 규칙 (비루팅 Termux 호환)
Android/Termux 일반 사용자 권한은 1024 이하 포트 바인딩이 제한되므로, ipTIME 공유기에서 외부 표준 포트를 스마트폰 내부 상위 포트로 포워딩합니다.

| 규칙 이름 | 프로토콜 | 외부 포트 | 내부 IP (스마트폰 고정) | 내부 포트 (Termux) | 용도 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `pe-relay-wss` | TCP | `443` | 스마트폰 IP | `8443` | WSS 시그널링 및 E2EE 릴레이 폴백 |
| `pe-stun-a` | UDP | `3478` | 스마트폰 IP | `13478` | STUN 주 포트 (공인 IP:Port 탐지) |
| `pe-stun-b` | UDP | `3479` | 스마트폰 IP | `13479` | STUN 보조 포트 (Cone/Symmetric NAT 판별) |

---

## 3. 홀펀칭 및 하이브리드 전송 프로토콜

### 3.1 NAT 유형 사전 진단 (Dual-Port Probe)
각 노드(마스터, WinPE 클라이언트)는 실행 시 로컬 UDP 소켓 하나를 바인딩해 중계서버의 `STUN-A(3478)`와 `STUN-B(3479)`에 각각 인증된 Probe 패킷을 송신합니다.
- 응답 없음 → `UDP_BLOCKED` (즉시 릴레이 폴백)
- 두 포트에서 관측된 외부 포트가 동일 → `CONE_NAT` (UDP 홀펀칭 성공 가능성 매우 높음)
- 두 포트에서 관측된 외부 포트가 다름 → `SYMMETRIC_NAT` (상대가 Cone이면 시도, 양측 모두 Symmetric이면 즉시 릴레이 폴백)

### 3.2 동기화 UDP 홀펀칭 → 동일 소켓 QUIC 승격
1. 마스터가 특정 클라이언트 세션(원격지원 또는 더빙)을 시작하면, 양측은 새 로컬 `UdpSocket`을 바인딩하고 `STUN-A`로 해당 소켓의 공인 `IP:Port`를 획득합니다.
2. WinPE 클라이언트는 일회성 자기서명 TLS 인증서(Ed25519)를 생성하고, **인증서 SHA-256 지문 + 공인/사설 후보 주소 목록**을 WSS 시그널링으로 마스터에 전달합니다.
3. 중계서버가 양측에 동시 `punch_start` 신호를 전송하면, 양측은 2.5초간 80ms 간격으로 상대 후보 주소들에 HMAC 서명된 `PUNCH` / `PUNCH_ACK` 패킷을 교차 발송합니다.
4. 양방향 `PUNCH_ACK`가 확인되면 **방금 NAT 구멍이 열린 동일한 `UdpSocket`**을 그대로 `quinn`(QUIC) 엔드포인트로 승격합니다.
5. 마스터는 시그널링으로 미리 받은 **클라이언트 인증서 지문을 핀닝(Pinning) 검증**하여 QUIC(TLS 1.3) 핸드셰이크를 완료합니다.
6. 홀펀칭 실패(타임아웃/UDP 차단) 시 자동으로 **중계서버 WSS 바이너리 릴레이 터널**로 전환되며, 양측은 **X25519 임시 키 교환 + ChaCha20-Poly1305 AEAD**로 종단간 암호화(E2EE)를 수립합니다.

---

## 4. 애플리케이션 구성 요소 (컴포넌트 정의)

| 컴포넌트 | 위치 | 언어 / 산출물 | 주요 기능 |
| :--- | :--- | :--- | :--- |
| **Relay Server** | `relay-server/` | Node.js (무의존성 `.mjs`) | WSS 시그널링, Dual-Port UDP NAT Probe, Fleet 상태 관리, 바이너리 릴레이 + Wi-Fi 동시성 제어 |
| **Common Crate** | `crates/common/` | Rust 라이브러리 | 시그널링 프로토콜, E2EE(X25519+ChaCha20-Poly1305), UDP 홀펀칭, QUIC 승격, 스트림 프레이밍, WIM 헤더 검사 |
| **WinPE Agent** | `crates/pe-agent/` | Rust → 단일 `pe-agent.exe` | 자동 등록, Win32 디스크/하드웨어 수집, GDI 화면 캡처, `SendInput`, 원격 CMD, WIM 스트리밍 더빙, `diskpart`/`bcdboot` |
| **Master App** | `crates/master/` | Rust → 단일 `master.exe` | 로컬 웹 대시보드 내장(HTML/JS 단일 포함), 다중 PC 현황판, 원격 화면/셸 뷰어, 1:N WIM 동시 배포 오케스트레이터 |
| **Scripts** | `scripts/` | `.bat`, `.sh` | WinPE 자동실행 `start_pe_agent.bat`, Termux 실행 `start-termux.sh`, 크로스 빌드 스크립트 |

---

## 5. WIM 스트리밍 더빙 파이프라인 상세

### 5.1 마스터 측 사전 검증 (DRM/포맷 자동 판별)
마스터에서 `.wim` / `.esd` 파일을 지정하면 파일 첫 8바이트(Magic Bytes)를 검사합니다.
- `WLPWM\0\0\0`: **Pipable WIM** → 즉시 Zero-Disk 파이프 스트리밍 가능.
- `MSWIM\0\0\0`: **Standard WIM/ESD** → ① 마스터에서 `wimlib-imagex export ... --pipable` 1클릭 변환 후 파이프 스트리밍, 또는 ② WinPE 내장 `dism.exe` 호환 모드(대상 SSD 임시 파일 스트리밍 적용 후 자동 삭제) 선택 가능.
- **그 외 매직 바이트**: 파일 손상 또는 **사내 DRM 암호화 파일 경고** 표시 (DRM 암호화된 WIM은 WinPE에서 복호화 불가하므로 IT 보안 정책에 따라 정상 복호화/예외 폴더 배치 필요).

### 5.2 클라이언트(WinPE) 더빙 실행 단계
1. **디스크 안전 검증**: 마스터가 지정한 대상 디스크 번호(`Disk N`) 및 용량 확인.
2. **파티셔닝(선택)**:
   - `UEFI/GPT`: `clean` → `convert gpt` → EFI(260MB FAT32, `S:`) → MSR(16MB) → Windows(잔여 전체 NTFS, `W:`)
   - `Legacy/MBR`: `clean` → `convert mbr` → System(500MB NTFS Active, `S:`) → Windows(잔여 전체 NTFS, `W:`)
   - `기존 파티션 유지`: 지정 드라이브(예: `W:`)에 바로 적용
3. **스트리밍 적용**:
   - **Pipable 모드**: `wimlib-imagex.exe apply - <index> W:\` 프로세스 실행 후 네트워크 수신 청크를 실시간 SHA-256 검증하며 `stdin`으로 직접 파이핑.
   - **DISM 호환 모드**: 네트워크 수신 청크를 `W:\_pe_deploy_tmp.wim`에 직접 스트리밍 기록 + SHA-256 검증 → `dism.exe /Apply-Image /ImageFile:W:\_pe_deploy_tmp.wim /Index:<index> /ApplyDir:W:\` 실행 → 임시 파일 삭제.
4. **부트로더 구성(선택)**: `bcdboot.exe W:\Windows /s S: /f UEFI` (또는 `BIOS`).
5. **완료 처리(선택)**: 자동 재부팅(`wpeutil reboot`) 또는 대기 상태 복귀.

---

## 6. 보안 및 사내 정책 준수 사항

- 본 시스템은 **표준 암호화 프로토콜(TLS 1.3, QUIC, WSS, X25519+ChaCha20-Poly1305)**만 사용하며 어떠한 DRM/DLP 우회·은폐 기법도 포함하지 않습니다.
- 사내 DRM/DLP 정책이 적용된 마스터 PC에서 운용 시, 자체 개발 바이너리(`master.exe`) 및 마스터 이미지 저장 경로는 **사내 IT 보안 정책에 따라 정상 예외 등록(화이트리스트/코드서명)** 후 사용해야 합니다.
- 중계서버 접속은 사전 공유 토큰(`PE_DEPLOY_TOKEN`)으로 인증되며, 모든 화면·입력·디스크 데이터는 마스터↔클라이언트 간 종단간 암호화됩니다.
