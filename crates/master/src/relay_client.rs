use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use pe_common::crypto::E2eeKeyPair;
use pe_common::protocol::{
    normalize_session_id_bytes, FleetAgent, NatType, SignalMsg,
};
use pe_common::stun_punch::{
    detect_nat_type, perform_udp_hole_punch, prepare_punch_socket, promote_to_quic_client,
    NatProbeResult,
};
use pe_common::tls_ws::{connect_relay_ws, TlsOptions};
use pe_common::tunnel::{
    create_quic_tunnel_client, create_relay_tunnel, TunnelReceiver, TunnelSender,
};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, Mutex, RwLock};
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub server_url: String,
    pub stun_host: String,
    pub stun_port_a: u16,
    pub stun_port_b: u16,
    pub token: String,
    pub tls_opts: TlsOptions,
}

#[derive(Debug, Clone, Serialize)]
pub struct MasterStatus {
    pub relay_connected: bool,
    pub server_url: String,
    pub observed_ip: Option<String>,
    pub nat_type: NatType,
    pub public_udp_addr: Option<String>,
    pub max_relay_deploys: usize,
    pub agents_online: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum UiEvent {
    Status(MasterStatus),
    Fleet(Vec<FleetAgent>),
    JobUpdate(crate::deployer::JobAgentStatus),
    JobLog { job_id: String, agent_id: String, line: String },
}

enum MasterSessionEvent {
    Accepted {
        agent_candidates: Vec<String>,
        agent_cert_sha256: String,
        agent_x25519_pub: String,
        force_relay: bool,
    },
    PunchGo,
    RelayQueued {
        position: usize,
        max_concurrent: usize,
    },
    RelayReady,
    Error(String),
    Closed,
}

struct PendingSession {
    event_tx: mpsc::UnboundedSender<MasterSessionEvent>,
    relay_bin_tx: mpsc::Sender<Vec<u8>>,
}

pub struct RelayHub {
    pub cfg: RelayConfig,
    pub fleet: RwLock<HashMap<String, FleetAgent>>,
    pub status: RwLock<MasterStatus>,
    ws_out: RwLock<Option<mpsc::Sender<WsMsg>>>,
    ws_bin: RwLock<Option<mpsc::Sender<Vec<u8>>>>,
    sessions: Mutex<HashMap<String, PendingSession>>,
    pub ui_tx: broadcast::Sender<UiEvent>,
}

impl RelayHub {
    pub fn new(cfg: RelayConfig) -> Arc<Self> {
        let (ui_tx, _) = broadcast::channel(512);
        let init_status = MasterStatus {
            relay_connected: false,
            server_url: cfg.server_url.clone(),
            observed_ip: None,
            nat_type: NatType::Unknown,
            public_udp_addr: None,
            max_relay_deploys: 2,
            agents_online: 0,
        };
        Arc::new(Self {
            cfg,
            fleet: RwLock::new(HashMap::new()),
            status: RwLock::new(init_status),
            ws_out: RwLock::new(None),
            ws_bin: RwLock::new(None),
            sessions: Mutex::new(HashMap::new()),
            ui_tx,
        })
    }

    pub async fn run_nat_probe(&self) -> NatProbeResult {
        let res = detect_nat_type(
            &self.cfg.stun_host,
            self.cfg.stun_port_a,
            self.cfg.stun_port_b,
            &self.cfg.token,
        )
        .await;
        {
            let mut st = self.status.write().await;
            st.nat_type = res.nat_type;
            st.public_udp_addr = res.public_addr_a.map(|a| a.to_string());
        }
        self.broadcast_status().await;
        res
    }

    pub async fn get_fleet_vec(&self) -> Vec<FleetAgent> {
        let map = self.fleet.read().await;
        let mut list: Vec<FleetAgent> = map.values().cloned().collect();
        list.sort_by(|a, b| a.info.hostname.cmp(&b.info.hostname));
        list
    }

    pub async fn broadcast_status(&self) {
        let count = self.fleet.read().await.len();
        let mut st = self.status.write().await;
        st.agents_online = count;
        let snap = st.clone();
        drop(st);
        let _ = self.ui_tx.send(UiEvent::Status(snap));
    }

    pub async fn broadcast_fleet(&self) {
        let list = self.get_fleet_vec().await;
        let _ = self.ui_tx.send(UiEvent::Fleet(list));
        self.broadcast_status().await;
    }

    pub fn spawn_connector(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut backoff = 2u64;
            loop {
                let _ = self.run_nat_probe().await;
                match self.connect_once().await {
                    Ok(_) => {
                        warn!("Relay WS closed; reconnecting in 2s...");
                        backoff = 2;
                    }
                    Err(e) => {
                        error!("Relay WS connect error: {e:#}; retrying in {backoff}s...");
                    }
                }
                {
                    *self.ws_out.write().await = None;
                    *self.ws_bin.write().await = None;
                    self.status.write().await.relay_connected = false;
                    self.fleet.write().await.clear();
                }
                self.broadcast_fleet().await;
                tokio::time::sleep(Duration::from_secs(backoff)).await;
                backoff = (backoff * 2).min(10);
            }
        });
    }

    async fn connect_once(&self) -> Result<()> {
        let ws = connect_relay_ws(&self.cfg.server_url, &self.cfg.token, &self.cfg.tls_opts).await?;
        info!("Master connected to Relay: {}", self.cfg.server_url);

        let (mut ws_sink, mut ws_stream) = ws.split();
        let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<WsMsg>(256);
        let (ws_bin_tx, mut ws_bin_rx) = mpsc::channel::<Vec<u8>>(512);

        *self.ws_out.write().await = Some(ws_out_tx.clone());
        *self.ws_bin.write().await = Some(ws_bin_tx);

        let writer = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    Some(msg) = ws_out_rx.recv() => {
                        if ws_sink.send(msg).await.is_err() {
                            break;
                        }
                    }
                    Some(bin) = ws_bin_rx.recv() => {
                        if ws_sink.send(WsMsg::Binary(bin)).await.is_err() {
                            break;
                        }
                    }
                    else => break,
                }
            }
        });

        self.send_signal(&SignalMsg::RegisterMaster {}).await?;

        while let Some(frame) = ws_stream.next().await {
            match frame? {
                WsMsg::Text(txt) => {
                    let sig: SignalMsg = match serde_json::from_str(&txt) {
                        Ok(s) => s,
                        Err(e) => {
                            warn!("Invalid signal JSON: {e}");
                            continue;
                        }
                    };
                    match sig {
                        SignalMsg::Registered {
                            observed_ip,
                            max_relay_deploys,
                            fleet,
                            ..
                        } => {
                            {
                                let mut st = self.status.write().await;
                                st.relay_connected = true;
                                st.observed_ip = observed_ip;
                                if let Some(m) = max_relay_deploys {
                                    st.max_relay_deploys = m;
                                }
                            }
                            {
                                let mut f = self.fleet.write().await;
                                f.clear();
                                for a in fleet {
                                    f.insert(a.agent_id.clone(), a);
                                }
                            }
                            self.broadcast_fleet().await;
                        }
                        SignalMsg::FleetList { fleet } => {
                            {
                                let mut f = self.fleet.write().await;
                                f.clear();
                                for a in fleet {
                                    f.insert(a.agent_id.clone(), a);
                                }
                            }
                            self.broadcast_fleet().await;
                        }
                        SignalMsg::AgentOnline { agent } | SignalMsg::AgentUpdated { agent } => {
                            self.fleet.write().await.insert(agent.agent_id.clone(), agent);
                            self.broadcast_fleet().await;
                        }
                        SignalMsg::AgentOffline { agent_id } => {
                            self.fleet.write().await.remove(&agent_id);
                            self.broadcast_fleet().await;
                        }
                        SignalMsg::SessionAccept {
                            session_id,
                            agent_candidates,
                            agent_cert_sha256,
                            agent_x25519_pub,
                            force_relay,
                        } => {
                            if let Some(s) = self.sessions.lock().await.get(&session_id) {
                                let _ = s.event_tx.send(MasterSessionEvent::Accepted {
                                    agent_candidates,
                                    agent_cert_sha256,
                                    agent_x25519_pub,
                                    force_relay,
                                });
                            }
                        }
                        SignalMsg::PunchGo { session_id, .. } => {
                            if let Some(s) = self.sessions.lock().await.get(&session_id) {
                                let _ = s.event_tx.send(MasterSessionEvent::PunchGo);
                            }
                        }
                        SignalMsg::RelayQueued {
                            session_id,
                            position,
                            max_concurrent,
                        } => {
                            if let Some(s) = self.sessions.lock().await.get(&session_id) {
                                let _ = s.event_tx.send(MasterSessionEvent::RelayQueued {
                                    position,
                                    max_concurrent,
                                });
                            }
                        }
                        SignalMsg::RelayReady { session_id } => {
                            if let Some(s) = self.sessions.lock().await.get(&session_id) {
                                let _ = s.event_tx.send(MasterSessionEvent::RelayReady);
                            }
                        }
                        SignalMsg::SessionError { session_id, error } => {
                            if let Some(s) = self.sessions.lock().await.get(&session_id) {
                                let _ = s.event_tx.send(MasterSessionEvent::Error(error));
                            }
                        }
                        SignalMsg::SessionClosed { session_id, .. } => {
                            if let Some(s) = self.sessions.lock().await.remove(&session_id) {
                                let _ = s.event_tx.send(MasterSessionEvent::Closed);
                            }
                        }
                        _ => {}
                    }
                }
                WsMsg::Binary(bin) => {
                    if bin.len() < 16 {
                        continue;
                    }
                    let sid = hex::encode(&bin[0..16]);
                    let payload = bin[16..].to_vec();
                    let tx = self
                        .sessions
                        .lock()
                        .await
                        .get(&sid)
                        .map(|s| s.relay_bin_tx.clone());
                    if let Some(tx) = tx {
                        let _ = tx.send(payload).await;
                    }
                }
                WsMsg::Ping(p) => {
                    let _ = ws_out_tx.send(WsMsg::Pong(p)).await;
                }
                WsMsg::Close(_) => break,
                _ => {}
            }
        }

        writer.abort();
        Ok(())
    }

    pub async fn send_signal(&self, msg: &SignalMsg) -> Result<()> {
        let tx = self
            .ws_out
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("중계서버에 연결되어 있지 않습니다"))?;
        let text = serde_json::to_string(msg)?;
        tx.send(WsMsg::Text(text))
            .await
            .map_err(|_| anyhow!("중계서버 송신 채널이 닫혔습니다"))?;
        Ok(())
    }

    pub async fn close_session(&self, session_id: &str) {
        self.sessions.lock().await.remove(session_id);
        let _ = self
            .send_signal(&SignalMsg::SessionClose {
                session_id: session_id.to_string(),
                reason: Some("master_closed".to_string()),
            })
            .await;
    }

    /// Opens a hybrid tunnel (P2P QUIC via UDP hole punching -> automatic E2EE WSS Relay fallback)
    /// to a target WinPE Agent.
    pub async fn open_tunnel(
        &self,
        agent_id: &str,
        kind: &str,
        force_relay: bool,
        on_queue: Option<Arc<dyn Fn(usize, usize) + Send + Sync>>,
    ) -> Result<(String, TunnelSender, TunnelReceiver)> {
        let session_id = Uuid::new_v4().simple().to_string();
        let punch_nonce = Uuid::new_v4().simple().to_string();
        let e2ee_kp = E2eeKeyPair::generate();

        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (relay_bin_tx, relay_bin_rx) = mpsc::channel(256);

        self.sessions.lock().await.insert(
            session_id.clone(),
            PendingSession {
                event_tx,
                relay_bin_tx,
            },
        );

        let master_nat = self.status.read().await.nat_type;
        let try_p2p = !force_relay && master_nat != NatType::UdpBlocked;

        let mut punch_sock = None;
        let mut master_candidates = Vec::new();
        if try_p2p {
            if let Ok((sock, cands)) = prepare_punch_socket(
                &self.cfg.stun_host,
                self.cfg.stun_port_a,
                &self.cfg.token,
            )
            .await
            {
                master_candidates = cands;
                punch_sock = Some(sock);
            }
        }

        self.send_signal(&SignalMsg::SessionOpen {
            session_id: session_id.clone(),
            target_agent_id: Some(agent_id.to_string()),
            kind: kind.to_string(),
            master_candidates,
            master_x25519_pub: e2ee_kp.public_b64.clone(),
            punch_nonce: punch_nonce.clone(),
            force_relay: !try_p2p || punch_sock.is_none(),
        })
        .await?;

        // Wait for SessionAccept from Agent
        let (agent_candidates, agent_cert_sha256, agent_x25519_pub, agent_force_relay) =
            tokio::time::timeout(Duration::from_secs(10), async {
                while let Some(ev) = event_rx.recv().await {
                    match ev {
                        MasterSessionEvent::Accepted {
                            agent_candidates,
                            agent_cert_sha256,
                            agent_x25519_pub,
                            force_relay,
                        } => {
                            return Ok((
                                agent_candidates,
                                agent_cert_sha256,
                                agent_x25519_pub,
                                force_relay,
                            ))
                        }
                        MasterSessionEvent::Error(e) => anyhow::bail!("세션 오류: {e}"),
                        MasterSessionEvent::Closed => anyhow::bail!("세션이 거부/종료되었습니다"),
                        _ => {}
                    }
                }
                anyhow::bail!("세션 응답 채널 종료")
            })
            .await
            .map_err(|_| anyhow!("WinPE 에이전트 응답 시간 초과"))??;

        // Try UDP Hole Punching -> QUIC P2P direct connection
        if !agent_force_relay && !agent_candidates.is_empty() {
            if let Some(udp_sock) = punch_sock {
                let got_go = tokio::time::timeout(Duration::from_secs(3), async {
                    while let Some(ev) = event_rx.recv().await {
                        match ev {
                            MasterSessionEvent::PunchGo => return Ok(true),
                            MasterSessionEvent::RelayReady => return Ok(false),
                            MasterSessionEvent::Closed => anyhow::bail!("세션 종료"),
                            _ => {}
                        }
                    }
                    Ok(false)
                })
                .await;

                if let Ok(Ok(true)) = got_go {
                    match perform_udp_hole_punch(
                        &udp_sock,
                        &agent_candidates,
                        &session_id,
                        &punch_nonce,
                        &self.cfg.token,
                        Duration::from_millis(2500),
                    )
                    .await
                    {
                        Ok(peer_addr) => {
                            info!("[{}] Master UDP punch succeeded -> {}", &session_id[..8], peer_addr);
                            match promote_to_quic_client(
                                udp_sock,
                                peer_addr,
                                &agent_cert_sha256,
                                Duration::from_secs(5),
                            )
                            .await
                            {
                                Ok((ep, conn)) => {
                                    let (tx, rx) = create_quic_tunnel_client(
                                        ep,
                                        conn,
                                        peer_addr.to_string(),
                                    )
                                    .await?;
                                    info!("[{}] P2P QUIC direct tunnel ready!", &session_id[..8]);
                                    return Ok((session_id, tx, rx));
                                }
                                Err(e) => {
                                    warn!("[{}] QUIC handshake failed ({e:#}), switching to E2EE WSS Relay", &session_id[..8]);
                                }
                            }
                        }
                        Err(e) => {
                            warn!("[{}] UDP hole punch failed ({e:#}), switching to E2EE WSS Relay", &session_id[..8]);
                        }
                    }
                }
            }
        }

        // Automatic Fallback: E2EE WSS Relay via Termux Relay Server
        self.send_signal(&SignalMsg::RelayActivate {
            session_id: session_id.clone(),
        })
        .await?;

        loop {
            match event_rx.recv().await {
                Some(MasterSessionEvent::RelayReady) => break,
                Some(MasterSessionEvent::RelayQueued {
                    position,
                    max_concurrent,
                }) => {
                    if let Some(cb) = &on_queue {
                        cb(position, max_concurrent);
                    }
                }
                Some(MasterSessionEvent::Error(e)) => {
                    self.close_session(&session_id).await;
                    anyhow::bail!("릴레이 활성화 오류: {e}");
                }
                Some(MasterSessionEvent::Closed) | None => {
                    self.close_session(&session_id).await;
                    anyhow::bail!("릴레이 대기 중 세션 종료");
                }
                _ => {}
            }
        }

        let ws_bin_tx = self
            .ws_bin
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("중계서버 바이너리 송신 채널 없음"))?;
        let sid_bytes = normalize_session_id_bytes(&session_id)?;
        let cipher = e2ee_kp.derive_cipher(&agent_x25519_pub, &session_id, true)?;
        let (tx, rx) = create_relay_tunnel(sid_bytes, cipher, ws_bin_tx, relay_bin_rx);
        info!("[{}] E2EE WSS Relay fallback tunnel ready!", &session_id[..8]);
        Ok((session_id, tx, rx))
    }
}
