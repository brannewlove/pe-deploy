use crate::crypto::{EphemeralCert, PinnedOrInsecureVerifier};
use crate::protocol::NatType;
use anyhow::{anyhow, Context, Result};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{lookup_host, UdpSocket};
use tokio::time::{Instant, sleep};

type HmacSha256 = Hmac<Sha256>;

const PROBE_REQ_MAGIC: &[u8; 4] = b"PEDP";
const PROBE_RESP_MAGIC: &[u8; 4] = b"PEDA";
const PUNCH_SYN_MAGIC: &[u8; 4] = b"PEPN";
const PUNCH_ACK_MAGIC: &[u8; 4] = b"PEPA";

#[derive(Debug, Clone)]
pub struct NatProbeResult {
    pub nat_type: NatType,
    pub public_addr_a: Option<SocketAddr>,
    pub public_addr_b: Option<SocketAddr>,
}

/// Resolves a host:port string into an IPv4 SocketAddr (matching Relay UDPv4 sockets).
async fn resolve_v4(host: &str, port: u16) -> Result<SocketAddr> {
    let mut addrs = lookup_host((host, port))
        .await
        .with_context(|| format!("DNS lookup failed for {host}:{port}"))?;
    addrs
        .find(|a| a.is_ipv4())
        .ok_or_else(|| anyhow!("No IPv4 address resolved for {host}:{port}"))
}

fn build_probe_packet(token: &str, nonce: &[u8; 16]) -> [u8; 37] {
    let mut pkt = [0u8; 37];
    pkt[0..4].copy_from_slice(PROBE_REQ_MAGIC);
    pkt[4] = 0x01;
    pkt[5..21].copy_from_slice(nonce);

    let mut mac = HmacSha256::new_from_slice(token.as_bytes()).expect("HMAC accepts any key");
    mac.update(&pkt[0..21]);
    let tag = mac.finalize().into_bytes();
    pkt[21..37].copy_from_slice(&tag[0..16]);
    pkt
}

fn parse_probe_response(buf: &[u8], expected_nonce: &[u8; 16]) -> Option<(u8, SocketAddr)> {
    if buf.len() < 26 {
        return None;
    }
    if &buf[0..4] != PROBE_RESP_MAGIC || buf[4] != 0x01 {
        return None;
    }
    if &buf[5..21] != expected_nonce {
        return None;
    }
    let port_id = buf[21];
    let port = u16::from_be_bytes([buf[22], buf[23]]);
    let ip_len = buf[24] as usize;
    if buf.len() < 25 + ip_len {
        return None;
    }
    let ip_str = std::str::from_utf8(&buf[25..25 + ip_len]).ok()?;
    let ip: IpAddr = ip_str.parse().ok()?;
    Some((port_id, SocketAddr::new(ip, port)))
}

/// Probes a single UDP STUN port using an existing bound UdpSocket.
pub async fn probe_single_port(
    sock: &UdpSocket,
    stun_addr: SocketAddr,
    token: &str,
    timeout: Duration,
) -> Option<SocketAddr> {
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let req = build_probe_packet(token, &nonce);

    let mut recv_buf = [0u8; 256];
    for _ in 0..3 {
        let _ = sock.send_to(&req, stun_addr).await;
        let deadline = Instant::now() + timeout / 3;
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, sock.recv_from(&mut recv_buf)).await {
                Ok(Ok((n, _src))) => {
                    if let Some((_pid, observed)) = parse_probe_response(&recv_buf[..n], &nonce) {
                        return Some(observed);
                    }
                }
                _ => break,
            }
        }
    }
    None
}

/// Dual-port NAT classification using a single local UDP socket.
pub async fn detect_nat_type(
    stun_host: &str,
    port_a: u16,
    port_b: u16,
    token: &str,
) -> NatProbeResult {
    let sock = match UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await {
        Ok(s) => s,
        Err(_) => {
            return NatProbeResult {
                nat_type: NatType::Unknown,
                public_addr_a: None,
                public_addr_b: None,
            }
        }
    };

    let addr_a = match resolve_v4(stun_host, port_a).await {
        Ok(a) => a,
        Err(_) => {
            return NatProbeResult {
                nat_type: NatType::Unknown,
                public_addr_a: None,
                public_addr_b: None,
            }
        }
    };
    let addr_b = resolve_v4(stun_host, port_b).await.ok();

    let obs_a = probe_single_port(&sock, addr_a, token, Duration::from_millis(1200)).await;
    let obs_b = match addr_b {
        Some(b) => probe_single_port(&sock, b, token, Duration::from_millis(1200)).await,
        None => None,
    };

    let nat_type = match (obs_a, obs_b) {
        (None, None) => NatType::UdpBlocked,
        (Some(a), Some(b)) if a.port() == b.port() => NatType::ConeNat,
        (Some(_), Some(_)) => NatType::SymmetricNat,
        (Some(_), None) => NatType::ConeNat, // Port B unreachable, A works
        (None, Some(_)) => NatType::ConeNat,
    };

    NatProbeResult {
        nat_type,
        public_addr_a: obs_a,
        public_addr_b: obs_b,
    }
}

/// Binds a fresh UDP socket and discovers its candidate addresses (public STUN + local LAN).
pub async fn prepare_punch_socket(
    stun_host: &str,
    port_a: u16,
    token: &str,
) -> Result<(UdpSocket, Vec<String>)> {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await?;
    let local_port = sock.local_addr()?.port();
    let mut candidates = Vec::new();

    if let Ok(stun_addr) = resolve_v4(stun_host, port_a).await {
        if let Some(pub_addr) =
            probe_single_port(&sock, stun_addr, token, Duration::from_millis(1200)).await
        {
            candidates.push(pub_addr.to_string());
        }
    }

    // Also include local interface IP (helpful when Master and Agent happen to be on same LAN / loopback test)
    if let Ok(local_ip) = detect_outbound_local_ip(stun_host, port_a).await {
        let local_cand = SocketAddr::new(local_ip, local_port).to_string();
        if !candidates.contains(&local_cand) {
            candidates.push(local_cand);
        }
    }

    Ok((sock, candidates))
}

pub async fn detect_outbound_local_ip(target_host: &str, target_port: u16) -> Result<IpAddr> {
    let target = resolve_v4(target_host, target_port)
        .await
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
    let s = UdpSocket::bind("0.0.0.0:0").await?;
    s.connect(target).await?;
    Ok(s.local_addr()?.ip())
}

fn build_punch_packet(magic: &[u8; 4], session_id: &str, nonce: &str, token: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(magic);
    body.extend_from_slice(session_id.as_bytes());
    body.push(b':');
    body.extend_from_slice(nonce.as_bytes());

    let mut mac = HmacSha256::new_from_slice(token.as_bytes()).expect("HMAC accepts any key");
    mac.update(&body);
    let tag = mac.finalize().into_bytes();

    let mut pkt = Vec::with_capacity(body.len() + 16);
    pkt.extend_from_slice(&body);
    pkt.extend_from_slice(&tag[0..16]);
    pkt
}

fn verify_punch_packet(pkt: &[u8], expected_session: &str, expected_nonce: &str, token: &str) -> Option<&'static [u8; 4]> {
    if pkt.len() < 20 {
        return None;
    }
    let magic = if &pkt[0..4] == PUNCH_SYN_MAGIC {
        PUNCH_SYN_MAGIC
    } else if &pkt[0..4] == PUNCH_ACK_MAGIC {
        PUNCH_ACK_MAGIC
    } else {
        return None;
    };
    let expected = build_punch_packet(magic, expected_session, expected_nonce, token);
    if pkt == expected.as_slice() {
        Some(magic)
    } else {
        None
    }
}

/// Performs synchronized simultaneous UDP hole punching on `sock`.
/// Returns the confirmed peer SocketAddr once bidirectional UDP reachability is proven.
pub async fn perform_udp_hole_punch(
    sock: &UdpSocket,
    peer_candidates: &[String],
    session_id: &str,
    punch_nonce: &str,
    token: &str,
    timeout: Duration,
) -> Result<SocketAddr> {
    let mut targets: Vec<SocketAddr> = peer_candidates
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .collect();

    if targets.is_empty() {
        anyhow::bail!("No valid UDP peer candidates");
    }

    let syn_pkt = build_punch_packet(PUNCH_SYN_MAGIC, session_id, punch_nonce, token);
    let ack_pkt = build_punch_packet(PUNCH_ACK_MAGIC, session_id, punch_nonce, token);

    let deadline = Instant::now() + timeout;
    let mut confirmed_peer: Option<SocketAddr> = None;
    let mut buf = [0u8; 256];
    let mut next_send = Instant::now();

    while Instant::now() < deadline {
        if Instant::now() >= next_send {
            for addr in &targets {
                let _ = sock.send_to(&syn_pkt, addr).await;
            }
            if let Some(peer) = confirmed_peer {
                let _ = sock.send_to(&ack_pkt, peer).await;
            }
            next_send = Instant::now() + Duration::from_millis(80);
        }

        let wait_ms = next_send
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(40));
        if let Ok(Ok((n, src))) = tokio::time::timeout(wait_ms, sock.recv_from(&mut buf)).await {
            if let Some(magic) = verify_punch_packet(&buf[..n], session_id, punch_nonce, token) {
                if !targets.contains(&src) {
                    targets.push(src);
                }
                confirmed_peer = Some(src);
                // Immediately send ACK back to the exact NAT-mapped source address
                let _ = sock.send_to(&ack_pkt, src).await;

                if magic == PUNCH_ACK_MAGIC {
                    // Send a brief final ACK burst so the remote side also finishes cleanly
                    for _ in 0..3 {
                        let _ = sock.send_to(&ack_pkt, src).await;
                        sleep(Duration::from_millis(20)).await;
                    }
                    return Ok(src);
                }
            }
        }
    }

    if let Some(peer) = confirmed_peer {
        // One-way SYN arrived and we sent ACKs; still worth attempting QUIC handshake
        return Ok(peer);
    }
    anyhow::bail!("UDP hole punching timed out after {:?}", timeout)
}

// ---------------------------------------------------------------------------
// QUIC Endpoint Promotion on the EXACT Punched UdpSocket
// ---------------------------------------------------------------------------
fn build_quic_transport_config() -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    tc.max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(30)).unwrap()));
    tc.keep_alive_interval(Some(Duration::from_secs(5)));
    tc.stream_receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    tc.receive_window(quinn::VarInt::from_u32(64 * 1024 * 1024));
    tc.send_window(32 * 1024 * 1024);
    Arc::new(tc)
}

/// Agent promotes its punched UDP socket to a QUIC Server and accepts Master's connection.
pub async fn promote_to_quic_server(
    sock: UdpSocket,
    cert: EphemeralCert,
    timeout: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_srv = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("QUIC TLS server version error: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)?;
    tls_srv.alpn_protocols = vec![b"pe-deploy-1".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_srv)?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(build_quic_transport_config());

    let std_sock = sock.into_std()?;
    std_sock.set_nonblocking(true)?;
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("No tokio runtime for quinn"))?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        std_sock,
        runtime,
    )?;

    let incoming = tokio::time::timeout(timeout, endpoint.accept())
        .await
        .map_err(|_| anyhow!("QUIC server accept timed out"))?
        .ok_or_else(|| anyhow!("QUIC endpoint closed"))?;
    let conn = tokio::time::timeout(timeout, incoming)
        .await
        .map_err(|_| anyhow!("QUIC handshake timed out"))??;

    Ok((endpoint, conn))
}

/// Master promotes its punched UDP socket to a QUIC Client and connects directly to Agent
/// verifying the exact SHA-256 certificate pin exchanged over signaling!
pub async fn promote_to_quic_client(
    sock: UdpSocket,
    peer_addr: SocketAddr,
    expected_cert_sha256: &str,
    timeout: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedOrInsecureVerifier::pinned(expected_cert_sha256)?);
    let mut tls_cli = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("QUIC TLS client version error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_cli.alpn_protocols = vec![b"pe-deploy-1".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cli)?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(build_quic_transport_config());

    let std_sock = sock.into_std()?;
    std_sock.set_nonblocking(true)?;
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("No tokio runtime for quinn"))?;
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        std_sock,
        runtime,
    )?;
    endpoint.set_default_client_config(client_cfg);

    // Small pause so the server endpoint is listening right after punch ACK
    sleep(Duration::from_millis(60)).await;

    let connecting = endpoint.connect(peer_addr, "pe-deploy.p2p")?;
    let conn = tokio::time::timeout(timeout, connecting)
        .await
        .map_err(|_| anyhow!("QUIC client connect timed out to {peer_addr}"))??;

    Ok((endpoint, conn))
}
