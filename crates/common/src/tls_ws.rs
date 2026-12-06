use crate::crypto::PinnedOrInsecureVerifier;
use anyhow::{anyhow, Context, Result};
use rustls::pki_types::ServerName;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{client_async, WebSocketStream};
use url::Url;

/// Unified TCP or TLS stream so `tokio_tungstenite::client_async` works for both ws:// and wss://
/// without pulling in default-feature TLS backends.
pub enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            MaybeTlsStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            MaybeTlsStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_flush(cx),
            MaybeTlsStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            MaybeTlsStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub type RelayWsStream = WebSocketStream<MaybeTlsStream>;

#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub cert_sha256: Option<String>,
    pub insecure: bool,
}

pub fn build_rustls_client_config(opts: &TlsOptions) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("rustls protocol version init failed: {e}"))?;

    if let Some(pin) = &opts.cert_sha256 {
        let verifier = Arc::new(PinnedOrInsecureVerifier::pinned(pin)?);
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth())
    } else if opts.insecure {
        let verifier = Arc::new(PinnedOrInsecureVerifier::insecure());
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth())
    } else {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(builder.with_root_certificates(root_store).with_no_client_auth())
    }
}

pub async fn connect_relay_ws(
    server_url: &str,
    token: &str,
    tls_opts: &TlsOptions,
) -> Result<RelayWsStream> {
    let parsed = Url::parse(server_url).with_context(|| format!("Invalid server URL: {server_url}"))?;
    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Missing host in URL: {server_url}"))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("Unknown default port for scheme {scheme}"))?;

    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("TCP connect failed to {host}:{port}"))?;
    let _ = tcp.set_nodelay(true);

    let stream = match scheme {
        "wss" | "https" => {
            let tls_cfg = build_rustls_client_config(tls_opts)?;
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(host.clone())
                .map_err(|_| anyhow!("Invalid SNI host: {host}"))?;
            let tls = connector
                .connect(sni, tcp)
                .await
                .with_context(|| format!("TLS handshake failed with {host}:{port}"))?;
            MaybeTlsStream::Tls(Box::new(tls))
        }
        "ws" | "http" => MaybeTlsStream::Plain(tcp),
        other => anyhow::bail!("Unsupported WebSocket scheme: {other}"),
    };

    let mut req = server_url.into_client_request()?;
    let bearer = format!("Bearer {token}");
    req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&bearer).context("Invalid token header")?,
    );

    let (ws, _resp) = client_async(req, stream)
        .await
        .with_context(|| format!("WebSocket handshake failed with {server_url}"))?;
    Ok(ws)
}
