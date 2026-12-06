use crate::relay_client::RelayHub;
use anyhow::{anyhow, Context, Result};
use pe_common::protocol::{ControlMsg, FrameKind, TunnelFrame};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
pub struct StartForwardRequest {
    pub agent_id: String,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default = "default_target_host")]
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub force_relay: bool,
}

fn default_target_host() -> String {
    "127.0.0.1".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct ForwardInfo {
    pub id: String,
    pub agent_id: String,
    pub hostname: String,
    pub local_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub transport: String,
    pub active_conns: usize,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub status: String,
    pub last_error: Option<String>,
}

struct ForwardEntry {
    id: String,
    agent_id: String,
    hostname: String,
    local_port: u16,
    target_host: String,
    target_port: u16,
    transport: String,
    active_conns: Arc<AtomicUsize>,
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
    status: Arc<RwLock<String>>,
    last_error: Arc<RwLock<Option<String>>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl ForwardEntry {
    async fn snapshot(&self) -> ForwardInfo {
        ForwardInfo {
            id: self.id.clone(),
            agent_id: self.agent_id.clone(),
            hostname: self.hostname.clone(),
            local_port: self.local_port,
            target_host: self.target_host.clone(),
            target_port: self.target_port,
            transport: self.transport.clone(),
            active_conns: self.active_conns.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            status: self.status.read().await.clone(),
            last_error: self.last_error.read().await.clone(),
        }
    }
}

pub struct PortForwardManager {
    entries: RwLock<HashMap<String, ForwardEntry>>,
}

impl PortForwardManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entries: RwLock::new(HashMap::new()),
        })
    }

    pub async fn list_forwards(&self) -> Vec<ForwardInfo> {
        let map = self.entries.read().await;
        let mut out = Vec::with_capacity(map.len());
        for e in map.values() {
            out.push(e.snapshot().await);
        }
        out.sort_by(|a, b| a.local_port.cmp(&b.local_port));
        out
    }

    pub async fn stop_forward(&self, id: &str) -> bool {
        let mut map = self.entries.write().await;
        if let Some(mut entry) = map.remove(id) {
            if let Some(tx) = entry.stop_tx.take() {
                let _ = tx.send(());
            }
            true
        } else {
            false
        }
    }

    pub async fn start_forward(
        self: Arc<Self>,
        hub: Arc<RelayHub>,
        req: StartForwardRequest,
    ) -> Result<ForwardInfo> {
        if req.target_port == 0 {
            anyhow::bail!("원격 포트 번호를 올바르게 입력하세요 (1~65535).");
        }
        let target_host = if req.target_host.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            req.target_host.trim().to_string()
        };

        let listener = TcpListener::bind(("127.0.0.1", req.local_port))
            .await
            .with_context(|| {
                format!(
                    "로컬 포트 127.0.0.1:{} 바인딩 실패 (이미 사용 중인 포트인지 확인하세요)",
                    req.local_port
                )
            })?;
        let bound_port = listener.local_addr()?.port();

        let hostname = hub
            .fleet
            .read()
            .await
            .get(&req.agent_id)
            .map(|a| a.info.hostname.clone())
            .unwrap_or_else(|| req.agent_id.clone());

        let (session_id, tunnel_tx, mut tunnel_rx) = hub
            .open_tunnel(&req.agent_id, "control", req.force_relay, None)
            .await
            .with_context(|| format!("대상 PC({}) 터널 연결 실패", hostname))?;

        let transport = tunnel_tx.transport_label.clone();
        let fwd_id = format!("fwd-{}", &Uuid::new_v4().simple().to_string()[..8]);

        let active_conns = Arc::new(AtomicUsize::new(0));
        let bytes_tx = Arc::new(AtomicU64::new(0));
        let bytes_rx = Arc::new(AtomicU64::new(0));
        let status = Arc::new(RwLock::new("활성".to_string()));
        let last_error = Arc::new(RwLock::new(None));
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

        let entry = ForwardEntry {
            id: fwd_id.clone(),
            agent_id: req.agent_id.clone(),
            hostname: hostname.clone(),
            local_port: bound_port,
            target_host: target_host.clone(),
            target_port: req.target_port,
            transport: transport.clone(),
            active_conns: active_conns.clone(),
            bytes_tx: bytes_tx.clone(),
            bytes_rx: bytes_rx.clone(),
            status: status.clone(),
            last_error: last_error.clone(),
            stop_tx: Some(stop_tx),
        };
        let info_snap = entry.snapshot().await;
        self.entries.write().await.insert(fwd_id.clone(), entry);

        info!(
            "[FWD:{}] Started 127.0.0.1:{} -> {} ({}:{}) via {}",
            fwd_id, bound_port, hostname, target_host, req.target_port, transport
        );

        let conns: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_opens: Arc<Mutex<HashMap<u32, oneshot::Sender<Result<()>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let next_conn_id = Arc::new(AtomicU32::new(1));

        // Task 1: Tunnel reader -> route TcpOpened / TcpData / TcpClose
        let conns_r = conns.clone();
        let pending_r = pending_opens.clone();
        let bytes_rx_r = bytes_rx.clone();
        let status_r = status.clone();
        let last_err_r = last_error.clone();
        let (tunnel_dead_tx, mut tunnel_dead_rx) = oneshot::channel::<()>();
        let reader_handle = tokio::spawn(async move {
            while let Ok(frame) = tunnel_rx.recv_frame().await {
                match frame.kind {
                    FrameKind::TcpData => {
                        if frame.payload.len() >= 4 {
                            let conn_id =
                                u32::from_be_bytes(frame.payload[0..4].try_into().unwrap());
                            let data = frame.payload[4..].to_vec();
                            bytes_rx_r.fetch_add(data.len() as u64, Ordering::Relaxed);
                            let tx_opt = conns_r.lock().await.get(&conn_id).cloned();
                            if let Some(tx) = tx_opt {
                                if tx.send(data).await.is_err() {
                                    conns_r.lock().await.remove(&conn_id);
                                }
                            }
                        }
                    }
                    FrameKind::ControlJson => {
                        if let Ok(msg) = serde_json::from_slice::<ControlMsg>(&frame.payload) {
                            match msg {
                                ControlMsg::TcpOpened { conn_id, ok, error } => {
                                    if let Some(waiter) = pending_r.lock().await.remove(&conn_id) {
                                        if ok {
                                            let _ = waiter.send(Ok(()));
                                        } else {
                                            let err_s = error.unwrap_or_else(|| {
                                                "원격 대상 포트 연결 거부".to_string()
                                            });
                                            *last_err_r.write().await = Some(err_s.clone());
                                            let _ = waiter.send(Err(anyhow!(err_s)));
                                        }
                                    }
                                }
                                ControlMsg::TcpClose { conn_id } => {
                                    conns_r.lock().await.remove(&conn_id);
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            *status_r.write().await = "터널 끊김".to_string();
            conns_r.lock().await.clear();
            pending_r.lock().await.clear();
            let _ = tunnel_dead_tx.send(());
        });

        // Task 2: Local TCP accept loop
        let mgr_c = self.clone();
        let fwd_id_c = fwd_id.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => {
                        break;
                    }
                    _ = &mut tunnel_dead_rx => {
                        break;
                    }
                    acc = listener.accept() => {
                        let (stream, peer) = match acc {
                            Ok(v) => v,
                            Err(e) => {
                                warn!("[FWD:{}] accept error: {e}", fwd_id_c);
                                break;
                            }
                        };
                        let _ = stream.set_nodelay(true);
                        let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                        let tx_t = tunnel_tx.clone();
                        let conns_t = conns.clone();
                        let pending_t = pending_opens.clone();
                        let active_t = active_conns.clone();
                        let bytes_tx_t = bytes_tx.clone();
                        let last_err_t = last_error.clone();
                        let th = target_host.clone();
                        let tp = req.target_port;
                        let fid = fwd_id_c.clone();

                        tokio::spawn(async move {
                            let (open_tx, open_rx) = oneshot::channel::<Result<()>>();
                            pending_t.lock().await.insert(conn_id, open_tx);

                            let open_frame = match TunnelFrame::control(&ControlMsg::TcpOpen {
                                conn_id,
                                target_host: th.clone(),
                                target_port: tp,
                            }) {
                                Ok(f) => f,
                                Err(_) => {
                                    pending_t.lock().await.remove(&conn_id);
                                    return;
                                }
                            };
                            if tx_t.send_frame(&open_frame).await.is_err() {
                                pending_t.lock().await.remove(&conn_id);
                                return;
                            }

                            match tokio::time::timeout(Duration::from_secs(7), open_rx).await {
                                Ok(Ok(Ok(()))) => {}
                                Ok(Ok(Err(e))) => {
                                    warn!("[FWD:{}] conn#{} ({}) -> {}:{} failed: {e}", fid, conn_id, peer, th, tp);
                                    return;
                                }
                                _ => {
                                    pending_t.lock().await.remove(&conn_id);
                                    *last_err_t.write().await = Some(format!("{}:{} 연결 응답 타임아웃", th, tp));
                                    return;
                                }
                            }

                            let (mut rd, mut wr) = stream.into_split();
                            let (w_tx, mut w_rx) = mpsc::channel::<Vec<u8>>(128);
                            conns_t.lock().await.insert(conn_id, w_tx);
                            active_t.fetch_add(1, Ordering::Relaxed);

                            // Tunnel -> Local TCP client
                            let conns_w = conns_t.clone();
                            let w_handle = tokio::spawn(async move {
                                while let Some(data) = w_rx.recv().await {
                                    if wr.write_all(&data).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = wr.shutdown().await;
                                conns_w.lock().await.remove(&conn_id);
                            });

                            // Local TCP client -> Tunnel
                            let mut buf = vec![0u8; 32 * 1024];
                            loop {
                                match rd.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        bytes_tx_t.fetch_add(n as u64, Ordering::Relaxed);
                                        let mut payload = Vec::with_capacity(4 + n);
                                        payload.extend_from_slice(&conn_id.to_be_bytes());
                                        payload.extend_from_slice(&buf[..n]);
                                        let frame = TunnelFrame {
                                            kind: FrameKind::TcpData,
                                            payload,
                                        };
                                        if tx_t.send_frame(&frame).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }

                            conns_t.lock().await.remove(&conn_id);
                            let _ = w_handle.await;
                            active_t.fetch_sub(1, Ordering::Relaxed);
                            if let Ok(f) = TunnelFrame::control(&ControlMsg::TcpClose { conn_id }) {
                                let _ = tx_t.send_frame(&f).await;
                            }
                        });
                    }
                }
            }

            reader_handle.abort();
            conns.lock().await.clear();
            hub.close_session(&session_id).await;
            mgr_c.entries.write().await.remove(&fwd_id_c);
            info!("[FWD:{}] Stopped port forward on 127.0.0.1:{}", fwd_id_c, bound_port);
        });

        Ok(info_snap)
    }
}
