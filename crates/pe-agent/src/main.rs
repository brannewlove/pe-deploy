mod desktop;
mod input;
mod screen;
mod session_launcher;
mod shell;
mod sysinfo;
mod wim_deploy;

use anyhow::Result;
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use pe_common::crypto::{generate_ephemeral_quic_cert, E2eeKeyPair};
use pe_common::protocol::{
    normalize_session_id_bytes, ControlMsg, DeployProgress, FrameKind, NatType, SignalMsg,
    TunnelFrame,
};
use pe_common::stun_punch::{
    detect_nat_type, perform_udp_hole_punch, prepare_punch_socket, promote_to_quic_server,
};
use pe_common::tls_ws::{connect_relay_ws, TlsOptions};
use pe_common::tunnel::{
    create_quic_tunnel_server, create_relay_tunnel, TunnelReceiver, TunnelSender,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tracing::{error, info, warn};

#[derive(Parser, Debug, Clone)]
#[command(name = "pe-agent", about = "PE-Deploy WinPE Client Agent")]
struct Args {
    /// Relay WebSocket URL (e.g. wss://my.iptime.org:443/ws)
    #[arg(long, env = "PE_SERVER")]
    server: String,

    /// STUN UDP host (defaults to host from --server)
    #[arg(long, env = "PE_STUN_HOST")]
    stun_host: Option<String>,

    /// Primary STUN UDP port (forwarded to Relay UDP A)
    #[arg(long, env = "PE_STUN_PORT_A", default_value_t = 3478)]
    stun_port_a: u16,

    /// Secondary STUN UDP port (forwarded to Relay UDP B)
    #[arg(long, env = "PE_STUN_PORT_B", default_value_t = 3479)]
    stun_port_b: u16,

    /// Shared authentication token
    #[arg(long, env = "PE_TOKEN")]
    token: String,

    /// Optional TLS cert SHA-256 pin for self-signed Relay cert
    #[arg(long, env = "PE_CERT_SHA256")]
    cert_sha256: Option<String>,

    /// Allow self-signed TLS cert without pin (testing)
    #[arg(long, env = "PE_INSECURE", default_value_t = false)]
    insecure: bool,

    /// Fleet group tag
    #[arg(long, env = "PE_GROUP", default_value = "DEFAULT")]
    group: String,

    /// Custom stable agent ID (defaults to hostname + MAC hash)
    #[arg(long, env = "PE_AGENT_ID")]
    agent_id: Option<String>,

    /// Run as SYSTEM Session-0 supervisor that spawns worker in active console session
    #[arg(long, default_value_t = false)]
    console_supervisor: bool,
}

enum SessionEvent {
    PunchGo,
    RelayReady,
    RelayQueued { position: usize, max_concurrent: usize },
    Closed,
}

struct PendingSession {
    event_tx: mpsc::UnboundedSender<SessionEvent>,
    relay_bin_tx: mpsc::Sender<Vec<u8>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::SetProcessDPIAware();
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    desktop::prevent_system_sleep();

    if args.console_supervisor {
        return session_launcher::run_console_supervisor();
    }

    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            desktop::prevent_system_sleep();
        }
    });

    let stun_host = args.stun_host.clone().unwrap_or_else(|| {
        url::Url::parse(&args.server)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "127.0.0.1".to_string())
    });

    info!("PE-Deploy WinPE Agent starting (server={}, stun={}:{})", args.server, stun_host, args.stun_port_a);

    let mut backoff = 2u64;
    loop {
        match run_agent_loop(&args, &stun_host).await {
            Ok(_) => {
                warn!("Relay connection ended cleanly. Reconnecting in 2s...");
                backoff = 2;
            }
            Err(e) => {
                error!("Agent connection error: {e:#}. Reconnecting in {backoff}s...");
            }
        }
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(10);
    }
}

async fn run_agent_loop(args: &Args, stun_host: &str) -> Result<()> {
    // 1. Dual-port UDP NAT classification
    let probe = detect_nat_type(stun_host, args.stun_port_a, args.stun_port_b, &args.token).await;
    info!(
        "NAT Probe Result: {:?} (pub_a={:?}, pub_b={:?})",
        probe.nat_type, probe.public_addr_a, probe.public_addr_b
    );

    let mut agent_info = sysinfo::collect_agent_info(
        args.group.clone(),
        probe.nat_type,
        probe.public_addr_a.map(|a| a.to_string()),
    );

    let agent_id = args.agent_id.clone().unwrap_or_else(|| {
        let short_mac = agent_info.mac.replace('-', "");
        format!(
            "{}-{}",
            agent_info.hostname,
            &short_mac[short_mac.len().saturating_sub(6)..]
        )
    });

    // 2. Connect outbound WSS (TCP 443) to Termux Relay
    let tls_opts = TlsOptions {
        cert_sha256: args.cert_sha256.clone(),
        insecure: args.insecure,
    };
    let ws = connect_relay_ws(&args.server, &args.token, &tls_opts).await?;
    info!("Connected to Relay Server as agent_id={agent_id}");

    let (mut ws_sink, mut ws_stream) = ws.split();
    let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<WsMsg>(256);
    let (ws_bin_tx, mut ws_bin_rx) = mpsc::channel::<Vec<u8>>(256);

    // Multiplex JSON text frames & binary relay frames into single WebSocket sink
    let ws_writer = tokio::spawn(async move {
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

    // Register immediately
    send_signal(
        &ws_out_tx,
        &SignalMsg::RegisterAgent {
            agent_id: agent_id.clone(),
            info: agent_info.clone(),
        },
    )
    .await?;

    let sessions: Arc<Mutex<HashMap<String, PendingSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (status_notify_tx, mut status_notify_rx) = mpsc::unbounded_channel::<Option<DeployProgress>>();

    // Forward live deploy status updates & periodic disk/volume label changes to Relay
    let ws_out_status = ws_out_tx.clone();
    let mut info_for_status = agent_info.clone();
    let status_task = tokio::spawn(async move {
        let mut disk_tick = tokio::time::interval(Duration::from_secs(5));
        disk_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        disk_tick.tick().await; // skip immediate first tick
        loop {
            tokio::select! {
                Some(prog) = status_notify_rx.recv() => {
                    if let Some(p) = &prog {
                        info_for_status.status = if p.finished {
                            if p.success { "done".to_string() } else { "error".to_string() }
                        } else {
                            "deploying".to_string()
                        };
                        if p.finished {
                            info_for_status.disks = tokio::task::block_in_place(sysinfo::enumerate_disks);
                        }
                    } else {
                        info_for_status.status = "idle".to_string();
                    }
                    info_for_status.active_deploy = prog;
                    let _ = send_signal(
                        &ws_out_status,
                        &SignalMsg::AgentUpdate {
                            info: info_for_status.clone(),
                        },
                    )
                    .await;
                }
                _ = disk_tick.tick() => {
                    let latest_disks = tokio::task::block_in_place(sysinfo::enumerate_disks);
                    let old_json = serde_json::to_string(&info_for_status.disks).unwrap_or_default();
                    let new_json = serde_json::to_string(&latest_disks).unwrap_or_default();
                    if old_json != new_json {
                        info_for_status.disks = latest_disks;
                        let _ = send_signal(
                            &ws_out_status,
                            &SignalMsg::AgentUpdate {
                                info: info_for_status.clone(),
                            },
                        )
                        .await;
                    }
                }
                else => break,
            }
        }
    });

    // Main signaling + binary relay receive loop
    while let Some(frame) = ws_stream.next().await {
        match frame? {
            WsMsg::Text(text) => {
                let sig: SignalMsg = match serde_json::from_str(&text) {
                    Ok(m) => m,
                    Err(e) => {
                        warn!("Ignoring unknown signal JSON: {e}");
                        continue;
                    }
                };
                match sig {
                    SignalMsg::Registered { observed_ip, .. } => {
                        info!("Registered with Relay! Observed IP: {:?}", observed_ip);
                        agent_info.status = "idle".to_string();
                    }
                    SignalMsg::SessionOpen {
                        session_id,
                        kind,
                        master_candidates,
                        master_x25519_pub,
                        punch_nonce,
                        force_relay,
                        ..
                    } => {
                        info!("Incoming session_open: id={}, kind={}, force_relay={}", session_id, kind, force_relay);
                        let (event_tx, event_rx) = mpsc::unbounded_channel();
                        let (relay_bin_tx, relay_bin_rx) = mpsc::channel(128);
                        sessions.lock().await.insert(
                            session_id.clone(),
                            PendingSession {
                                event_tx,
                                relay_bin_tx,
                            },
                        );

                        let args_c = args.clone();
                        let stun_host_c = stun_host.to_string();
                        let ws_out_c = ws_out_tx.clone();
                        let ws_bin_c = ws_bin_tx.clone();
                        let sessions_c = sessions.clone();
                        let status_tx_c = status_notify_tx.clone();
                        let nat_type = probe.nat_type;

                        tokio::spawn(async move {
                            if let Err(e) = establish_and_serve_session(
                                session_id.clone(),
                                master_candidates,
                                master_x25519_pub,
                                punch_nonce,
                                force_relay || nat_type == NatType::UdpBlocked,
                                args_c,
                                stun_host_c,
                                ws_out_c.clone(),
                                ws_bin_c,
                                event_rx,
                                relay_bin_rx,
                                status_tx_c,
                            )
                            .await
                            {
                                warn!("Session {} ended: {e:#}", session_id);
                            }
                            sessions_c.lock().await.remove(&session_id);
                            let _ = send_signal(
                                &ws_out_c,
                                &SignalMsg::SessionClose {
                                    session_id,
                                    reason: Some("agent_session_ended".to_string()),
                                },
                            )
                            .await;
                        });
                    }
                    SignalMsg::PunchGo { session_id, .. } => {
                        if let Some(s) = sessions.lock().await.get(&session_id) {
                            let _ = s.event_tx.send(SessionEvent::PunchGo);
                        }
                    }
                    SignalMsg::RelayReady { session_id } => {
                        if let Some(s) = sessions.lock().await.get(&session_id) {
                            let _ = s.event_tx.send(SessionEvent::RelayReady);
                        }
                    }
                    SignalMsg::RelayQueued {
                        session_id,
                        position,
                        max_concurrent,
                    } => {
                        if let Some(s) = sessions.lock().await.get(&session_id) {
                            let _ = s.event_tx.send(SessionEvent::RelayQueued {
                                position,
                                max_concurrent,
                            });
                        }
                    }
                    SignalMsg::SessionClosed { session_id, .. } => {
                        if let Some(s) = sessions.lock().await.remove(&session_id) {
                            let _ = s.event_tx.send(SessionEvent::Closed);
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
                let maybe_tx = sessions.lock().await.get(&sid).map(|s| s.relay_bin_tx.clone());
                if let Some(tx) = maybe_tx {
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

    status_task.abort();
    ws_writer.abort();
    Ok(())
}

async fn send_signal(ws_out_tx: &mpsc::Sender<WsMsg>, msg: &SignalMsg) -> Result<()> {
    let json = serde_json::to_string(msg)?;
    ws_out_tx
        .send(WsMsg::Text(json))
        .await
        .map_err(|_| anyhow::anyhow!("WS outbound channel closed"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn establish_and_serve_session(
    session_id: String,
    master_candidates: Vec<String>,
    master_x25519_pub: String,
    punch_nonce: String,
    force_relay: bool,
    args: Args,
    stun_host: String,
    ws_out_tx: mpsc::Sender<WsMsg>,
    ws_bin_tx: mpsc::Sender<Vec<u8>>,
    mut event_rx: mpsc::UnboundedReceiver<SessionEvent>,
    relay_bin_rx: mpsc::Receiver<Vec<u8>>,
    status_notify: mpsc::UnboundedSender<Option<DeployProgress>>,
) -> Result<()> {
    let e2ee_kp = E2eeKeyPair::generate();
    let ephemeral_cert = generate_ephemeral_quic_cert()?;

    // Prepare UDP socket for P2P hole punching unless relay is forced
    let mut punch_prep = None;
    let mut agent_candidates = Vec::new();
    if !force_relay && !master_candidates.is_empty() {
        if let Ok((sock, cands)) =
            prepare_punch_socket(&stun_host, args.stun_port_a, &args.token).await
        {
            agent_candidates = cands;
            punch_prep = Some(sock);
        }
    }

    let will_try_p2p = punch_prep.is_some() && !agent_candidates.is_empty();

    send_signal(
        &ws_out_tx,
        &SignalMsg::SessionAccept {
            session_id: session_id.clone(),
            agent_candidates,
            agent_cert_sha256: ephemeral_cert.sha256_hex.clone(),
            agent_x25519_pub: e2ee_kp.public_b64.clone(),
            force_relay: !will_try_p2p,
        },
    )
    .await?;

    // Attempt P2P UDP Hole Punching -> QUIC Promotion first
    let mut established: Option<(TunnelSender, TunnelReceiver)> = None;

    if let Some(udp_sock) = punch_prep {
        // Wait briefly for synchronized PunchGo (or RelayReady if master fell back immediately)
        let got_go = tokio::time::timeout(Duration::from_secs(4), async {
            while let Some(ev) = event_rx.recv().await {
                match ev {
                    SessionEvent::PunchGo => return Ok(true),
                    SessionEvent::RelayReady => return Ok(false),
                    SessionEvent::Closed => anyhow::bail!("Session closed before punch"),
                    SessionEvent::RelayQueued { .. } => {}
                }
            }
            anyhow::bail!("Event channel closed")
        })
        .await;

        if let Ok(Ok(true)) = got_go {
            match perform_udp_hole_punch(
                &udp_sock,
                &master_candidates,
                &session_id,
                &punch_nonce,
                &args.token,
                Duration::from_millis(2500),
            )
            .await
            {
                Ok(peer_addr) => {
                    info!("[{}] UDP hole punch succeeded! Peer={}", &session_id[..8], peer_addr);
                    match promote_to_quic_server(udp_sock, ephemeral_cert, Duration::from_secs(5))
                        .await
                    {
                        Ok((ep, conn)) => {
                            let (tx, rx) =
                                create_quic_tunnel_server(ep, conn, peer_addr.to_string()).await?;
                            info!("[{}] Promoted to P2P QUIC direct tunnel!", &session_id[..8]);
                            established = Some((tx, rx));
                        }
                        Err(e) => {
                            warn!("[{}] QUIC promotion failed ({e:#}), falling back to WSS Relay", &session_id[..8]);
                        }
                    }
                }
                Err(e) => {
                    warn!("[{}] UDP hole punch failed ({e:#}), falling back to WSS Relay", &session_id[..8]);
                }
            }
        }
    }

    // Fallback to E2EE WSS Relay through Termux Relay Server
    let (tunnel_tx, tunnel_rx) = match established {
        Some(pair) => pair,
        None => {
            send_signal(
                &ws_out_tx,
                &SignalMsg::RelayActivate {
                    session_id: session_id.clone(),
                },
            )
            .await?;

            // Wait for RelayReady (may wait in Termux Wi-Fi concurrency queue for deploy sessions)
            loop {
                match event_rx.recv().await {
                    Some(SessionEvent::RelayReady) => break,
                    Some(SessionEvent::RelayQueued { position, max_concurrent }) => {
                        info!(
                            "[{}] Queued on Termux Wi-Fi Relay (pos={}, max={})",
                            &session_id[..8],
                            position,
                            max_concurrent
                        );
                    }
                    Some(SessionEvent::Closed) | None => {
                        anyhow::bail!("Session closed while waiting for Relay");
                    }
                    _ => {}
                }
            }

            let sid_bytes = normalize_session_id_bytes(&session_id)?;
            let cipher = e2ee_kp.derive_cipher(&master_x25519_pub, &session_id, false)?;
            info!("[{}] Activated E2EE WSS Relay fallback tunnel", &session_id[..8]);
            create_relay_tunnel(sid_bytes, cipher, ws_bin_tx, relay_bin_rx)
        }
    };

    // Send Hello with active transport label
    let _ = tunnel_tx
        .send_frame(&TunnelFrame::control(&ControlMsg::Hello {
            transport: tunnel_tx.transport_label.clone(),
        })?)
        .await;

    serve_tunnel(tunnel_tx, tunnel_rx, status_notify).await
}

async fn serve_tunnel(
    tunnel_tx: TunnelSender,
    mut tunnel_rx: TunnelReceiver,
    status_notify: mpsc::UnboundedSender<Option<DeployProgress>>,
) -> Result<()> {
    let mut screen_stop_tx: Option<oneshot::Sender<()>> = None;
    let mut keyframe_flag: Arc<std::sync::atomic::AtomicBool> =
        Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut active_shell: Option<shell::RemoteShell> = None;
    let mut active_deploy: Option<wim_deploy::ActiveDeployHandle> = None;
    let tcp_conns: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    while let Ok(frame) = tunnel_rx.recv_frame().await {
        match frame.kind {
            FrameKind::ControlJson => {
                let msg: ControlMsg = match serde_json::from_slice(&frame.payload) {
                    Ok(m) => m,
                    Err(e) => {
                        warn!("Invalid control JSON: {e}");
                        continue;
                    }
                };
                match msg {
                    ControlMsg::ScreenStart { fps, quality } => {
                        desktop::wake_display();
                        if let Some(stop) = screen_stop_tx.take() {
                            let _ = stop.send(());
                        }
                        let (stop_tx, mut stop_rx) = oneshot::channel();
                        screen_stop_tx = Some(stop_tx);
                        let kf = Arc::new(std::sync::atomic::AtomicBool::new(true));
                        keyframe_flag = kf.clone();
                        let tx_s = tunnel_tx.clone();
                        let interval_ms = (1000 / fps.clamp(1, 20) as u64).max(50);

                        tokio::spawn(async move {
                            let mut cap = screen::ScreenCapturer::new();
                            loop {
                                if stop_rx.try_recv().is_ok() {
                                    break;
                                }
                                let force = kf.swap(false, std::sync::atomic::Ordering::Relaxed);
                                let cap_res = tokio::task::block_in_place(|| {
                                    cap.capture_diff(quality, force)
                                });
                                match cap_res {
                                    Ok(Some(pkt)) => {
                                        let f = TunnelFrame {
                                            kind: FrameKind::ScreenFrame,
                                            payload: pkt.to_bytes(),
                                        };
                                        if tx_s.send_frame(&f).await.is_err() {
                                            break;
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(e) => {
                                        warn!("Screen capture error: {e:#}");
                                    }
                                }
                                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
                            }
                        });
                    }
                    ControlMsg::ScreenStop {} => {
                        if let Some(stop) = screen_stop_tx.take() {
                            let _ = stop.send(());
                        }
                    }
                    ControlMsg::ScreenKeyFrame {} => {
                        keyframe_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    ControlMsg::Input { event } => {
                        input::inject_input(&event);
                    }
                    ControlMsg::ShellStart {} => {
                        if let Some(mut old) = active_shell.take() {
                            old.stop();
                        }
                        match shell::RemoteShell::spawn(tunnel_tx.clone()) {
                            Ok(sh) => active_shell = Some(sh),
                            Err(e) => {
                                if let Ok(f) = TunnelFrame::control(&ControlMsg::Error {
                                    message: format!("CMD 실행 실패: {e}"),
                                }) {
                                    let _ = tunnel_tx.send_frame(&f).await;
                                }
                            }
                        }
                    }
                    ControlMsg::ShellInput { data } => {
                        if let Some(sh) = &active_shell {
                            sh.write_input(data).await;
                        }
                    }
                    ControlMsg::ShellStop {} => {
                        if let Some(mut old) = active_shell.take() {
                            old.stop();
                        }
                    }
                    ControlMsg::RefreshDisks {} => {
                        let disks = tokio::task::block_in_place(sysinfo::enumerate_disks);
                        if let Ok(f) = TunnelFrame::control(&ControlMsg::DisksResult { disks }) {
                            let _ = tunnel_tx.send_frame(&f).await;
                        }
                    }
                    ControlMsg::DeployStart { config } => {
                        if let Some(prev) = active_deploy.take() {
                            let _ = prev.tx.send(wim_deploy::DeployStreamMsg::Cancel).await;
                        }
                        let handle = wim_deploy::start_deploy_task(
                            config,
                            tunnel_tx.clone(),
                            status_notify.clone(),
                        );
                        active_deploy = Some(handle);
                    }
                    ControlMsg::DeployCancel { job_id } => {
                        if let Some(h) = &active_deploy {
                            if h.job_id == job_id {
                                let _ = h.tx.send(wim_deploy::DeployStreamMsg::Cancel).await;
                            }
                        }
                    }
                    ControlMsg::Reboot {} => {
                        wim_deploy::trigger_reboot();
                    }
                    ControlMsg::TcpOpen {
                        conn_id,
                        target_host,
                        target_port,
                    } => {
                        let tx_c = tunnel_tx.clone();
                        let conns_c = tcp_conns.clone();
                        tokio::spawn(async move {
                            use tokio::io::{AsyncReadExt, AsyncWriteExt};
                            let addr = format!("{}:{}", target_host, target_port);
                            let stream_res = tokio::time::timeout(
                                Duration::from_secs(5),
                                tokio::net::TcpStream::connect(&addr),
                            )
                            .await;
                            match stream_res {
                                Ok(Ok(stream)) => {
                                    let _ = stream.set_nodelay(true);
                                    let (mut rd, mut wr) = stream.into_split();
                                    let (w_tx, mut w_rx) = mpsc::channel::<Vec<u8>>(128);
                                    conns_c.lock().await.insert(conn_id, w_tx);

                                    if let Ok(f) = TunnelFrame::control(&ControlMsg::TcpOpened {
                                        conn_id,
                                        ok: true,
                                        error: None,
                                    }) {
                                        let _ = tx_c.send_frame(&f).await;
                                    }

                                    // Tunnel -> Target TCP
                                    let conns_w = conns_c.clone();
                                    let tx_w = tx_c.clone();
                                    tokio::spawn(async move {
                                        while let Some(data) = w_rx.recv().await {
                                            if wr.write_all(&data).await.is_err() {
                                                break;
                                            }
                                        }
                                        let _ = wr.shutdown().await;
                                        conns_w.lock().await.remove(&conn_id);
                                        if let Ok(f) = TunnelFrame::control(&ControlMsg::TcpClose { conn_id }) {
                                            let _ = tx_w.send_frame(&f).await;
                                        }
                                    });

                                    // Target TCP -> Tunnel
                                    let mut buf = vec![0u8; 32 * 1024];
                                    loop {
                                        match rd.read(&mut buf).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                let mut payload = Vec::with_capacity(4 + n);
                                                payload.extend_from_slice(&conn_id.to_be_bytes());
                                                payload.extend_from_slice(&buf[..n]);
                                                let frame = TunnelFrame {
                                                    kind: FrameKind::TcpData,
                                                    payload,
                                                };
                                                if tx_c.send_frame(&frame).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    conns_c.lock().await.remove(&conn_id);
                                    if let Ok(f) = TunnelFrame::control(&ControlMsg::TcpClose { conn_id }) {
                                        let _ = tx_c.send_frame(&f).await;
                                    }
                                }
                                Ok(Err(e)) => {
                                    if let Ok(f) = TunnelFrame::control(&ControlMsg::TcpOpened {
                                        conn_id,
                                        ok: false,
                                        error: Some(format!("{addr} 연결 실패: {e}")),
                                    }) {
                                        let _ = tx_c.send_frame(&f).await;
                                    }
                                }
                                Err(_) => {
                                    if let Ok(f) = TunnelFrame::control(&ControlMsg::TcpOpened {
                                        conn_id,
                                        ok: false,
                                        error: Some(format!("{addr} 연결 타임아웃 (5초)")),
                                    }) {
                                        let _ = tx_c.send_frame(&f).await;
                                    }
                                }
                            }
                        });
                    }
                    ControlMsg::TcpClose { conn_id } => {
                        tcp_conns.lock().await.remove(&conn_id);
                    }
                    ControlMsg::Ping { ts_ms } => {
                        if let Ok(f) = TunnelFrame::control(&ControlMsg::Pong { ts_ms }) {
                            let _ = tunnel_tx.send_frame(&f).await;
                        }
                    }
                    _ => {}
                }
            }
            FrameKind::FileChunk => {
                if let Some(h) = &active_deploy {
                    let _ = h.tx.send(wim_deploy::DeployStreamMsg::Chunk(frame.payload)).await;
                }
            }
            FrameKind::FileEof => {
                if frame.payload.len() >= 40 {
                    let total_bytes = u64::from_be_bytes(frame.payload[0..8].try_into().unwrap());
                    let mut sha = [0u8; 32];
                    sha.copy_from_slice(&frame.payload[8..40]);
                    if let Some(h) = &active_deploy {
                        let _ = h
                            .tx
                            .send(wim_deploy::DeployStreamMsg::Eof {
                                total_bytes,
                                expected_sha256: sha,
                            })
                            .await;
                    }
                }
            }
            FrameKind::TcpData => {
                if frame.payload.len() >= 4 {
                    let conn_id = u32::from_be_bytes(frame.payload[0..4].try_into().unwrap());
                    let data = frame.payload[4..].to_vec();
                    let tx_opt = tcp_conns.lock().await.get(&conn_id).cloned();
                    if let Some(tx) = tx_opt {
                        if tx.send(data).await.is_err() {
                            tcp_conns.lock().await.remove(&conn_id);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    tcp_conns.lock().await.clear();

    if let Some(stop) = screen_stop_tx.take() {
        let _ = stop.send(());
    }
    if let Some(mut sh) = active_shell.take() {
        sh.stop();
    }
    Ok(())
}
