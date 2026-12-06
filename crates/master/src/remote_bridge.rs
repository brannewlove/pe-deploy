use crate::relay_client::RelayHub;
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use pe_common::protocol::{ControlMsg, FrameKind, InputEvent, TunnelFrame};
use serde::Deserialize;
use std::sync::Arc;
use tracing::{info, warn};

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum BrowserRemoteCmd {
    ScreenStart { fps: u8, quality: u8 },
    ScreenStop {},
    ScreenKeyFrame {},
    Input { event: InputEvent },
    ShellStart {},
    ShellInput { data: String },
    ShellStop {},
    RefreshDisks {},
    Reboot {},
}

pub async fn handle_remote_ws(
    socket: WebSocket,
    hub: Arc<RelayHub>,
    agent_id: String,
    force_relay: bool,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    let _ = ws_tx
        .send(Message::Text(
            serde_json::json!({
                "type": "status",
                "message": "UDP 홀펀칭(P2P QUIC) 연결 시도 중..."
            })
            .to_string(),
        ))
        .await;

    let (session_id, tunnel_tx, mut tunnel_rx) =
        match hub.open_tunnel(&agent_id, "control", force_relay, None).await {
            Ok(t) => t,
            Err(e) => {
                let _ = ws_tx
                    .send(Message::Text(
                        serde_json::json!({
                            "type": "error",
                            "message": format!("원격 연결 실패: {e:#}")
                        })
                        .to_string(),
                    ))
                    .await;
                return;
            }
        };

    info!(
        "Remote desktop/shell session {} connected to {} via {}",
        &session_id[..8],
        agent_id,
        tunnel_tx.transport_label
    );

    let _ = ws_tx
        .send(Message::Text(
            serde_json::json!({
                "type": "connected",
                "transport": tunnel_tx.transport_label
            })
            .to_string(),
        ))
        .await;

    // Auto-start remote screen stream at 10 FPS, quality 60
    if let Ok(f) = TunnelFrame::control(&ControlMsg::ScreenStart {
        fps: 10,
        quality: 60,
    }) {
        let _ = tunnel_tx.send_frame(&f).await;
    }

    // Tunnel -> Browser forwarder
    let mut t2b = tokio::spawn(async move {
        while let Ok(frame) = tunnel_rx.recv_frame().await {
            match frame.kind {
                FrameKind::ScreenFrame => {
                    if ws_tx.send(Message::Binary(frame.payload)).await.is_err() {
                        break;
                    }
                }
                FrameKind::ControlJson => {
                    if let Ok(txt) = String::from_utf8(frame.payload) {
                        if ws_tx.send(Message::Text(txt)).await.is_err() {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    });

    // Browser -> Tunnel forwarder
    let tunnel_tx_c = tunnel_tx.clone();
    let mut b2t = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            if let Message::Text(txt) = msg {
                let cmd: BrowserRemoteCmd = match serde_json::from_str(&txt) {
                    Ok(c) => c,
                    Err(e) => {
                        warn!("Invalid browser remote cmd: {e}");
                        continue;
                    }
                };
                let ctrl = match cmd {
                    BrowserRemoteCmd::ScreenStart { fps, quality } => {
                        ControlMsg::ScreenStart { fps, quality }
                    }
                    BrowserRemoteCmd::ScreenStop {} => ControlMsg::ScreenStop {},
                    BrowserRemoteCmd::ScreenKeyFrame {} => ControlMsg::ScreenKeyFrame {},
                    BrowserRemoteCmd::Input { event } => ControlMsg::Input { event },
                    BrowserRemoteCmd::ShellStart {} => ControlMsg::ShellStart {},
                    BrowserRemoteCmd::ShellInput { data } => ControlMsg::ShellInput { data },
                    BrowserRemoteCmd::ShellStop {} => ControlMsg::ShellStop {},
                    BrowserRemoteCmd::RefreshDisks {} => ControlMsg::RefreshDisks {},
                    BrowserRemoteCmd::Reboot {} => ControlMsg::Reboot {},
                };
                if let Ok(frame) = TunnelFrame::control(&ctrl) {
                    if tunnel_tx_c.send_frame(&frame).await.is_err() {
                        break;
                    }
                }
            } else if matches!(msg, Message::Close(_)) {
                break;
            }
        }
    });

    tokio::select! {
        _ = &mut t2b => { b2t.abort(); }
        _ = &mut b2t => { t2b.abort(); }
    }

    hub.close_session(&session_id).await;
    info!("Remote session {} closed", &session_id[..8]);
}
