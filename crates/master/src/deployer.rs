use crate::relay_client::{RelayHub, UiEvent};
use anyhow::{anyhow, Context, Result};
use pe_common::protocol::{
    ControlMsg, DeployConfig, DeployMode, FrameKind, PartitionMode, TunnelFrame,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs::File;
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, RwLock, Semaphore};
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
pub struct BatchDeployRequest {
    pub agent_ids: Vec<String>,
    pub file_path: String,
    pub mode: DeployMode,
    #[serde(default = "default_wim_index")]
    pub wim_index: u32,
    #[serde(default)]
    pub disk_index: u32,
    pub partition_mode: PartitionMode,
    #[serde(default = "default_target_drive")]
    pub target_drive: String,
    #[serde(default = "default_efi_drive")]
    pub efi_drive: String,
    #[serde(default)]
    pub format_target: bool,
    #[serde(default)]
    pub format_label: String,
    #[serde(default = "default_true")]
    pub setup_bootloader: bool,
    #[serde(default)]
    pub auto_reboot: bool,
    #[serde(default)]
    pub dest_file_path: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub force_relay: bool,
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent: usize,
    #[serde(default)]
    pub bandwidth_limit_mbps: f32, // 0.0 = unlimited
}

fn default_wim_index() -> u32 {
    1
}
fn default_target_drive() -> String {
    "W:".to_string()
}
fn default_efi_drive() -> String {
    String::new()
}
fn default_true() -> bool {
    true
}
fn default_max_concurrent() -> usize {
    8
}

#[derive(Debug, Clone, Serialize)]
pub struct JobAgentStatus {
    pub job_id: String,
    pub agent_id: String,
    pub hostname: String,
    pub image_name: String,
    pub stage: String,
    pub percent: f32,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_mbps: f32,
    pub transport: String,
    pub message: String,
    pub finished: bool,
    pub success: bool,
    pub sha256: String,
    pub logs: Vec<String>,
}

pub struct DeployOrchestrator {
    pub jobs: RwLock<HashMap<String, JobAgentStatus>>, // key: "{job_id}:{agent_id}"
    cancel_txs: RwLock<HashMap<String, mpsc::Sender<()>>>,
}

impl DeployOrchestrator {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            jobs: RwLock::new(HashMap::new()),
            cancel_txs: RwLock::new(HashMap::new()),
        })
    }

    pub async fn list_jobs(&self) -> Vec<JobAgentStatus> {
        let map = self.jobs.read().await;
        let mut v: Vec<JobAgentStatus> = map.values().cloned().collect();
        v.sort_by(|a, b| b.job_id.cmp(&a.job_id).then(a.hostname.cmp(&b.hostname)));
        v
    }

    pub async fn cancel_job(&self, job_id: &str, agent_id: &str) -> bool {
        let key = format!("{job_id}:{agent_id}");
        if let Some(tx) = self.cancel_txs.read().await.get(&key) {
            let _ = tx.try_send(());
            true
        } else {
            false
        }
    }

    pub async fn start_batch(
        self: Arc<Self>,
        hub: Arc<RelayHub>,
        req: BatchDeployRequest,
    ) -> Result<String> {
        if req.agent_ids.is_empty() {
            anyhow::bail!("더빙할 대상 PC를 1대 이상 선택하세요.");
        }
        let path = PathBuf::from(&req.file_path);
        let meta = tokio::fs::metadata(&path)
            .await
            .with_context(|| format!("이미지 파일을 찾을 수 없습니다: {}", req.file_path))?;
        let file_size = meta.len();
        let image_name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "master.wim".to_string());

        let job_id = format!("job-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let sem = Arc::new(Semaphore::new(req.max_concurrent.clamp(1, 32)));

        let fleet_snap = hub.fleet.read().await.clone();

        for agent_id in req.agent_ids.clone() {
            let hostname = fleet_snap
                .get(&agent_id)
                .map(|a| a.info.hostname.clone())
                .unwrap_or_else(|| agent_id.clone());

            let key = format!("{job_id}:{agent_id}");
            let init_status = JobAgentStatus {
                job_id: job_id.clone(),
                agent_id: agent_id.clone(),
                hostname: hostname.clone(),
                image_name: image_name.clone(),
                stage: "대기 중".to_string(),
                percent: 0.0,
                bytes_done: 0,
                bytes_total: file_size,
                speed_mbps: 0.0,
                transport: "연결 준비".to_string(),
                message: "동시성 슬롯 및 P2P 홀펀칭 대기 중...".to_string(),
                finished: false,
                success: false,
                sha256: String::new(),
                logs: vec![format!("작업 생성됨: {} ({:.1} MB)", image_name, file_size as f64 / (1024.0 * 1024.0))],
            };
            self.jobs.write().await.insert(key.clone(), init_status.clone());
            let _ = hub.ui_tx.send(UiEvent::JobUpdate(init_status));

            let (cancel_tx, cancel_rx) = mpsc::channel(1);
            self.cancel_txs.write().await.insert(key.clone(), cancel_tx);

            let orch = self.clone();
            let hub_c = hub.clone();
            let sem_c = sem.clone();
            let req_c = req.clone();
            let job_id_c = job_id.clone();
            let image_name_c = image_name.clone();

            tokio::spawn(async move {
                let _permit = sem_c.acquire_owned().await;
                let res = orch
                    .clone()
                    .deploy_single_agent(
                        hub_c.clone(),
                        job_id_c.clone(),
                        agent_id.clone(),
                        image_name_c,
                        file_size,
                        req_c,
                        cancel_rx,
                    )
                    .await;

                orch.cancel_txs.write().await.remove(&key);
                if let Err(e) = res {
                    let msg = format!("{e:#}");
                    warn!("[{}:{}] Deploy failed: {}", job_id_c, agent_id, msg);
                    orch.update_job(&hub_c, &job_id_c, &agent_id, |j| {
                        j.stage = "실패".to_string();
                        j.finished = true;
                        j.success = false;
                        j.message = msg.clone();
                        j.logs.push(format!("[오류] {msg}"));
                    })
                    .await;
                }
            });
        }

        info!(
            "Started 1:N batch deploy {} for {} agent(s), image={}",
            job_id,
            req.agent_ids.len(),
            req.file_path
        );
        Ok(job_id)
    }

    async fn update_job<F: FnOnce(&mut JobAgentStatus)>(
        &self,
        hub: &RelayHub,
        job_id: &str,
        agent_id: &str,
        f: F,
    ) {
        let key = format!("{job_id}:{agent_id}");
        let snap = {
            let mut guard = self.jobs.write().await;
            if let Some(j) = guard.get_mut(&key) {
                f(j);
                if j.logs.len() > 200 {
                    let drain_n = j.logs.len() - 200;
                    j.logs.drain(0..drain_n);
                }
                Some(j.clone())
            } else {
                None
            }
        };
        if let Some(s) = snap {
            let _ = hub.ui_tx.send(UiEvent::JobUpdate(s));
        }
    }

    async fn append_log(&self, hub: &RelayHub, job_id: &str, agent_id: &str, line: String) {
        let key = format!("{job_id}:{agent_id}");
        {
            let mut guard = self.jobs.write().await;
            if let Some(j) = guard.get_mut(&key) {
                j.logs.push(line.clone());
                if j.logs.len() > 200 {
                    let drain_n = j.logs.len() - 200;
                    j.logs.drain(0..drain_n);
                }
            }
        }
        let _ = hub.ui_tx.send(UiEvent::JobLog {
            job_id: job_id.to_string(),
            agent_id: agent_id.to_string(),
            line,
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn deploy_single_agent(
        self: Arc<Self>,
        hub: Arc<RelayHub>,
        job_id: String,
        agent_id: String,
        image_name: String,
        file_size: u64,
        req: BatchDeployRequest,
        mut cancel_rx: mpsc::Receiver<()>,
    ) -> Result<()> {
        self.update_job(&hub, &job_id, &agent_id, |j| {
            j.stage = "홀펀칭/연결 중".to_string();
            j.message = "UDP 홀펀칭(P2P QUIC) 시도 중...".to_string();
        })
        .await;

        let orch_q = self.clone();
        let hub_q = hub.clone();
        let jid_q = job_id.clone();
        let aid_q = agent_id.clone();
        let on_queue = Arc::new(move |pos: usize, max_c: usize| {
            let orch_i = orch_q.clone();
            let hub_i = hub_q.clone();
            let jid_i = jid_q.clone();
            let aid_i = aid_q.clone();
            tokio::spawn(async move {
                orch_i
                    .update_job(&hub_i, &jid_i, &aid_i, |j| {
                        j.stage = "릴레이 대기열".to_string();
                        j.transport = "RELAY 대기 중".to_string();
                        j.message = format!(
                            "Termux Wi-Fi 릴레이 동시성 보호 대기열 ({pos}번 / 최대 동시 {max_c}대)"
                        );
                    })
                    .await;
            });
        });

        let (session_id, tunnel_tx, mut tunnel_rx) = hub
            .open_tunnel(&agent_id, "deploy", req.force_relay, Some(on_queue))
            .await?;

        let transport_label = tunnel_tx.transport_label.clone();
        self.update_job(&hub, &job_id, &agent_id, |j| {
            j.transport = transport_label.clone();
            j.stage = "파티셔닝 준비".to_string();
            j.message = format!("연결 성공: {transport_label}");
            j.logs.push(format!("전송 경로 확보: {transport_label}"));
        })
        .await;

        let deploy_cfg = DeployConfig {
            job_id: job_id.clone(),
            mode: req.mode,
            image_name: image_name.clone(),
            image_size: file_size,
            wim_index: req.wim_index,
            disk_index: req.disk_index,
            partition_mode: PartitionMode::KeepExisting,
            target_drive: req.target_drive.clone(),
            efi_drive: req.efi_drive.clone(),
            format_target: req.format_target,
            format_label: req.format_label.clone(),
            setup_bootloader: req.setup_bootloader,
            auto_reboot: req.auto_reboot,
            dest_file_path: req.dest_file_path.clone(),
            dry_run: req.dry_run,
        };

        tunnel_tx
            .send_frame(&TunnelFrame::control(&ControlMsg::DeployStart {
                config: deploy_cfg,
            })?)
            .await?;

        // Track client ACKed bytes for sliding-window backpressure (16 MB max in-flight)
        let acked_bytes = Arc::new(AtomicU64::new(0));
        let (ready_tx, mut ready_rx) = mpsc::channel::<Result<()>>(1);
        let (done_tx, mut done_rx) = mpsc::channel::<Result<(String, String)>>(1);

        let ack_clone = acked_bytes.clone();
        let orch_rx = self.clone();
        let hub_rx = hub.clone();
        let jid_rx = job_id.clone();
        let aid_rx = agent_id.clone();

        // Reader task for incoming progress, logs, ACKs, and completion
        let reader_task = tokio::spawn(async move {
            let mut ready_tx = Some(ready_tx);
            let mut done_tx = Some(done_tx);
            while let Ok(frame) = tunnel_rx.recv_frame().await {
                match frame.kind {
                    FrameKind::FileAck => {
                        if frame.payload.len() >= 8 {
                            let v = u64::from_be_bytes(frame.payload[0..8].try_into().unwrap());
                            ack_clone.store(v, Ordering::Relaxed);
                        }
                    }
                    FrameKind::ControlJson => {
                        if let Ok(msg) = serde_json::from_slice::<ControlMsg>(&frame.payload) {
                            match msg {
                                ControlMsg::DeployReady { .. } => {
                                    if let Some(tx) = ready_tx.take() {
                                        let _ = tx.send(Ok(())).await;
                                    }
                                }
                                ControlMsg::DeployLog { line, .. } => {
                                    orch_rx.append_log(&hub_rx, &jid_rx, &aid_rx, line).await;
                                }
                                ControlMsg::DeployProgress { progress } => {
                                    orch_rx
                                        .update_job(&hub_rx, &jid_rx, &aid_rx, |j| {
                                            j.stage = progress.stage;
                                            j.percent = progress.percent;
                                            j.bytes_done = progress.bytes_done;
                                            j.speed_mbps = progress.speed_mbps;
                                            j.message = progress.message;
                                        })
                                        .await;
                                }
                                ControlMsg::DeployComplete {
                                    success,
                                    message,
                                    sha256,
                                    ..
                                } => {
                                    if let Some(tx) = ready_tx.take() {
                                        let _ = tx.send(Err(anyhow!("{message}"))).await;
                                    }
                                    if let Some(tx) = done_tx.take() {
                                        if success {
                                            let _ = tx.send(Ok((sha256, message))).await;
                                        } else {
                                            let _ = tx.send(Err(anyhow!("{message}"))).await;
                                        }
                                    }
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(anyhow!("에이전트 연결이 종료되었습니다"))).await;
            }
            if let Some(tx) = done_tx.take() {
                let _ = tx.send(Err(anyhow!("완료 응답 전 연결이 끊겼습니다"))).await;
            }
        });

        // Wait until Agent completes diskpart & opens streaming sink
        let ready_res = tokio::select! {
            r = ready_rx.recv() => r.unwrap_or_else(|| Err(anyhow!("에이전트 응답 없음"))),
            _ = cancel_rx.recv() => {
                let _ = tunnel_tx.send_frame(&TunnelFrame::control(&ControlMsg::DeployCancel { job_id: job_id.clone() })?).await;
                reader_task.abort();
                hub.close_session(&session_id).await;
                anyhow::bail!("사용자가 작업을 취소했습니다");
            }
        };
        if let Err(e) = ready_res {
            reader_task.abort();
            hub.close_session(&session_id).await;
            return Err(e);
        }

        // Stream file sequentially in 256 KB chunks (shared OS page cache for fast 1:N fan-out!)
        let mut file = File::open(&req.file_path).await?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut hasher = Sha256::new();
        let mut offset: u64 = 0;
        let mut seq: u32 = 0;
        let stream_start = Instant::now();
        let max_inflight: u64 = 16 * 1024 * 1024; // 16 MB sliding window

        loop {
            if cancel_rx.try_recv().is_ok() {
                let _ = tunnel_tx
                    .send_frame(&TunnelFrame::control(&ControlMsg::DeployCancel {
                        job_id: job_id.clone(),
                    })?)
                    .await;
                reader_task.abort();
                hub.close_session(&session_id).await;
                anyhow::bail!("사용자가 작업을 취소했습니다");
            }

            // Sliding-window flow control wait
            while offset.saturating_sub(acked_bytes.load(Ordering::Relaxed)) > max_inflight {
                if cancel_rx.try_recv().is_ok() {
                    let _ = tunnel_tx
                        .send_frame(&TunnelFrame::control(&ControlMsg::DeployCancel {
                            job_id: job_id.clone(),
                        })?)
                        .await;
                    reader_task.abort();
                    hub.close_session(&session_id).await;
                    anyhow::bail!("사용자가 작업을 취소했습니다");
                }
                if reader_task.is_finished() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }

            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            hasher.update(slice);

            let mut payload = Vec::with_capacity(12 + n);
            payload.extend_from_slice(&offset.to_be_bytes());
            payload.extend_from_slice(&seq.to_be_bytes());
            payload.extend_from_slice(slice);

            tunnel_tx
                .send_frame(&TunnelFrame {
                    kind: FrameKind::FileChunk,
                    payload,
                })
                .await?;

            offset += n as u64;
            seq = seq.wrapping_add(1);

            // Optional per-stream bandwidth throttling (MB/s)
            if req.bandwidth_limit_mbps > 0.0 {
                let target_secs =
                    (offset as f64) / ((req.bandwidth_limit_mbps as f64) * 1024.0 * 1024.0);
                let elapsed = stream_start.elapsed().as_secs_f64();
                if target_secs > elapsed {
                    tokio::time::sleep(Duration::from_secs_f64(target_secs - elapsed)).await;
                }
            }
        }

        // Send EOF with full-file SHA-256 checksum
        let sha_digest = hasher.finalize();
        let mut eof_payload = Vec::with_capacity(40);
        eof_payload.extend_from_slice(&offset.to_be_bytes());
        eof_payload.extend_from_slice(&sha_digest);
        tunnel_tx
            .send_frame(&TunnelFrame {
                kind: FrameKind::FileEof,
                payload: eof_payload,
            })
            .await?;

        // Wait for Agent completion (wimlib / DISM / bcdboot)
        let final_res = tokio::select! {
            r = done_rx.recv() => r.unwrap_or_else(|| Err(anyhow!("완료 응답 수신 실패"))),
            _ = cancel_rx.recv() => {
                let _ = tunnel_tx.send_frame(&TunnelFrame::control(&ControlMsg::DeployCancel { job_id: job_id.clone() })?).await;
                Err(anyhow!("사용자가 작업을 취소했습니다"))
            }
        };

        reader_task.abort();
        hub.close_session(&session_id).await;

        let (sha_hex, msg) = final_res?;
        self.update_job(&hub, &job_id, &agent_id, |j| {
            j.stage = "완료".to_string();
            j.percent = 100.0;
            j.bytes_done = file_size;
            j.finished = true;
            j.success = true;
            j.sha256 = sha_hex.clone();
            j.message = msg.clone();
            j.logs.push(format!("[성공] {msg}"));
        })
        .await;

        Ok(())
    }
}

/// Optional 1-click converter: converts standard .wim to --pipable .wim on Master PC using local wimlib-imagex
pub async fn convert_to_pipable_wim(src_path: &Path) -> Result<String> {
    let wimlib = find_master_wimlib().ok_or_else(|| {
        anyhow!(
            "마스터 PC에 wimlib-imagex.exe가 없습니다. wimlib.net에서 Windows 버전을 받아 pe-master.exe와 같은 폴더에 두거나, DISM 호환 모드를 사용하세요."
        )
    })?;

    let stem = src_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "master".to_string());
    let parent = src_path.parent().unwrap_or_else(|| Path::new("."));
    let out_path = parent.join(format!("{stem}.pipable.wim"));

    let out = tokio::process::Command::new(&wimlib)
        .args([
            "export",
            &src_path.to_string_lossy(),
            "all",
            &out_path.to_string_lossy(),
            "--pipable",
        ])
        .output()
        .await
        .context("wimlib-imagex 실행 실패")?;

    if !out.status.success() {
        anyhow::bail!(
            "Pipable WIM 변환 실패: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(out_path.to_string_lossy().to_string())
}

fn find_master_wimlib() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let local = dir.join("wimlib-imagex.exe");
            if local.exists() {
                return Some(local);
            }
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join("wimlib-imagex.exe");
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    None
}
