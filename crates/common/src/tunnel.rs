use crate::crypto::E2eeCipher;
use crate::protocol::{FrameKind, TunnelFrame};
use anyhow::{anyhow, Result};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

/// Unified bidirectional encrypted tunnel abstraction that works identically over:
///  1) P2P QUIC (direct UDP hole-punched connection with TLS 1.3)
///  2) E2EE WSS Relay (ChaCha20-Poly1305 encrypted frames over Termux Relay Server)
///
/// Splits send/recv cleanly so control/screen/data tasks can run concurrently.
#[derive(Clone)]
pub struct TunnelSender {
    pub transport_label: String,
    inner: TunnelSenderInner,
}

#[derive(Clone)]
enum TunnelSenderInner {
    Quic(Arc<Mutex<quinn::SendStream>>),
    Relay {
        session_id_bytes: [u8; 16],
        cipher: Arc<Mutex<E2eeCipher>>,
        ws_bin_tx: mpsc::Sender<Vec<u8>>,
    },
}

pub struct TunnelReceiver {
    pub transport_label: String,
    inner: TunnelReceiverInner,
}

enum TunnelReceiverInner {
    Quic {
        _endpoint: quinn::Endpoint,
        _conn: quinn::Connection,
        recv: quinn::RecvStream,
    },
    Relay {
        cipher: Arc<Mutex<E2eeCipher>>,
        rx: mpsc::Receiver<Vec<u8>>,
    },
}

impl TunnelSender {
    pub async fn send_frame(&self, frame: &TunnelFrame) -> Result<()> {
        let encoded = frame.encode();
        match &self.inner {
            TunnelSenderInner::Quic(send) => {
                let mut guard = send.lock().await;
                guard.write_all(&encoded).await?;
                Ok(())
            }
            TunnelSenderInner::Relay {
                session_id_bytes,
                cipher,
                ws_bin_tx,
            } => {
                let encrypted = {
                    let mut c = cipher.lock().await;
                    c.encrypt(&encoded)?
                };
                let mut packet = Vec::with_capacity(16 + encrypted.len());
                packet.extend_from_slice(session_id_bytes);
                packet.extend_from_slice(&encrypted);
                ws_bin_tx
                    .send(packet)
                    .await
                    .map_err(|_| anyhow!("Relay websocket channel closed"))?;
                Ok(())
            }
        }
    }
}

impl TunnelReceiver {
    pub async fn recv_frame(&mut self) -> Result<TunnelFrame> {
        match &mut self.inner {
            TunnelReceiverInner::Quic { recv, .. } => {
                let mut hdr = [0u8; 5];
                recv.read_exact(&mut hdr).await?;
                let kind = FrameKind::from_u8(hdr[0])
                    .ok_or_else(|| anyhow!("Invalid QUIC frame kind {}", hdr[0]))?;
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                if len > 32 * 1024 * 1024 {
                    anyhow::bail!("QUIC frame too large: {len}");
                }
                let mut payload = vec![0u8; len];
                recv.read_exact(&mut payload).await?;
                Ok(TunnelFrame { kind, payload })
            }
            TunnelReceiverInner::Relay { cipher, rx } => {
                let encrypted = rx
                    .recv()
                    .await
                    .ok_or_else(|| anyhow!("Relay session closed"))?;
                let plaintext = {
                    let mut c = cipher.lock().await;
                    c.decrypt(&encrypted)?
                };
                TunnelFrame::decode(&plaintext)
            }
        }
    }
}

pub async fn create_quic_tunnel_client(
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    peer_label: String,
) -> Result<(TunnelSender, TunnelReceiver)> {
    let (send, recv) = conn.open_bi().await?;
    let label = format!("P2P QUIC ({peer_label})");
    Ok((
        TunnelSender {
            transport_label: label.clone(),
            inner: TunnelSenderInner::Quic(Arc::new(Mutex::new(send))),
        },
        TunnelReceiver {
            transport_label: label,
            inner: TunnelReceiverInner::Quic {
                _endpoint: endpoint,
                _conn: conn,
                recv,
            },
        },
    ))
}

pub async fn create_quic_tunnel_server(
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    peer_label: String,
) -> Result<(TunnelSender, TunnelReceiver)> {
    let (send, recv) = conn.accept_bi().await?;
    let label = format!("P2P QUIC ({peer_label})");
    Ok((
        TunnelSender {
            transport_label: label.clone(),
            inner: TunnelSenderInner::Quic(Arc::new(Mutex::new(send))),
        },
        TunnelReceiver {
            transport_label: label,
            inner: TunnelReceiverInner::Quic {
                _endpoint: endpoint,
                _conn: conn,
                recv,
            },
        },
    ))
}

pub fn create_relay_tunnel(
    session_id_bytes: [u8; 16],
    cipher: E2eeCipher,
    ws_bin_tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
) -> (TunnelSender, TunnelReceiver) {
    let cipher = Arc::new(Mutex::new(cipher));
    let label = "RELAY E2EE (WSS 443)".to_string();
    (
        TunnelSender {
            transport_label: label.clone(),
            inner: TunnelSenderInner::Relay {
                session_id_bytes,
                cipher: cipher.clone(),
                ws_bin_tx,
            },
        },
        TunnelReceiver {
            transport_label: label,
            inner: TunnelReceiverInner::Relay { cipher, rx },
        },
    )
}
