use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::rngs::OsRng;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

// ---------------------------------------------------------------------------
// X25519 + ChaCha20-Poly1305 End-to-End Encryption (for WSS Relay Fallback)
// ---------------------------------------------------------------------------
pub struct E2eeKeyPair {
    secret: StaticSecret,
    pub public_b64: String,
}

impl E2eeKeyPair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self {
            secret,
            public_b64: B64.encode(public.as_bytes()),
        }
    }

    pub fn derive_cipher(
        self,
        peer_public_b64: &str,
        session_id: &str,
        is_master: bool,
    ) -> Result<E2eeCipher> {
        let peer_bytes = B64
            .decode(peer_public_b64.trim())
            .map_err(|e| anyhow!("Invalid peer X25519 pubkey base64: {e}"))?;
        if peer_bytes.len() != 32 {
            anyhow::bail!("Invalid peer X25519 pubkey length: {}", peer_bytes.len());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&peer_bytes);
        let peer_pub = PublicKey::from(arr);
        let shared = self.secret.diffie_hellman(&peer_pub);

        let key_m2a = derive_directional_key(shared.as_bytes(), session_id, b"master->agent");
        let key_a2m = derive_directional_key(shared.as_bytes(), session_id, b"agent->master");

        let (tx_key, rx_key) = if is_master {
            (key_m2a, key_a2m)
        } else {
            (key_a2m, key_m2a)
        };

        Ok(E2eeCipher {
            tx: ChaCha20Poly1305::new(&tx_key.into()),
            rx: ChaCha20Poly1305::new(&rx_key.into()),
            tx_counter: 1,
            rx_highest: 0,
        })
    }
}

fn derive_directional_key(shared: &[u8; 32], session_id: &str, label: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"PE-DEPLOY-E2EE-V1");
    h.update(shared);
    h.update(session_id.as_bytes());
    h.update(label);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub struct E2eeCipher {
    tx: ChaCha20Poly1305,
    rx: ChaCha20Poly1305,
    tx_counter: u64,
    rx_highest: u64,
}

impl E2eeCipher {
    /// Wire format: [8 bytes u64 BE counter][ciphertext + 16-byte Poly1305 tag]
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let ctr = self.tx_counter;
        self.tx_counter = self
            .tx_counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("E2EE nonce counter overflow"))?;

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&ctr.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ct = self
            .tx
            .encrypt(nonce, plaintext)
            .map_err(|_| anyhow!("E2EE encrypt failure"))?;

        let mut out = Vec::with_capacity(8 + ct.len());
        out.extend_from_slice(&ctr.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        if packet.len() < 8 + 16 {
            anyhow::bail!("E2EE packet too short");
        }
        let ctr = u64::from_be_bytes(packet[0..8].try_into().unwrap());
        if ctr <= self.rx_highest {
            anyhow::bail!("E2EE replay/out-of-order counter {} <= {}", ctr, self.rx_highest);
        }

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&ctr.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let pt = self
            .rx
            .decrypt(nonce, &packet[8..])
            .map_err(|_| anyhow!("E2EE decrypt/authentication failure"))?;
        self.rx_highest = ctr;
        Ok(pt)
    }
}

// ---------------------------------------------------------------------------
// Ephemeral QUIC Self-Signed Certificate & SHA-256 Pinning Verifier
// ---------------------------------------------------------------------------
pub struct EphemeralCert {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
    pub sha256_hex: String,
}

pub fn generate_ephemeral_quic_cert() -> Result<EphemeralCert> {
    let certified = rcgen::generate_simple_self_signed(vec!["pe-deploy.p2p".to_string()])?;
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let sha256_hex = hex::encode(Sha256::digest(cert_der.as_ref()));
    Ok(EphemeralCert {
        cert_der,
        key_der,
        sha256_hex,
    })
}

/// Custom rustls ServerCertVerifier that verifies either an exact SHA-256 cert pin
/// or (when allow_insecure == true) accepts self-signed certs during initial setup.
#[derive(Debug)]
pub struct PinnedOrInsecureVerifier {
    expected_sha256: Option<Vec<u8>>,
    allow_insecure: bool,
    crypto_provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedOrInsecureVerifier {
    pub fn pinned(sha256_hex: &str) -> Result<Self> {
        let clean: String = sha256_hex
            .chars()
            .filter(|c| *c != ':' && !c.is_whitespace())
            .collect();
        let bytes = hex::decode(&clean)?;
        if bytes.len() != 32 {
            anyhow::bail!("cert_sha256 must be 64 hex chars (32 bytes)");
        }
        Ok(Self {
            expected_sha256: Some(bytes),
            allow_insecure: false,
            crypto_provider: std::sync::Arc::new(rustls::crypto::ring::default_provider()),
        })
    }

    pub fn insecure() -> Self {
        Self {
            expected_sha256: None,
            allow_insecure: true,
            crypto_provider: std::sync::Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl ServerCertVerifier for PinnedOrInsecureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if let Some(expected) = &self.expected_sha256 {
            let actual = Sha256::digest(end_entity.as_ref());
            if actual.as_slice() != expected.as_slice() {
                return Err(TlsError::General(format!(
                    "Certificate SHA-256 pin mismatch: expected {}, got {}",
                    hex::encode(expected),
                    hex::encode(actual)
                )));
            }
            return Ok(ServerCertVerified::assertion());
        }
        if self.allow_insecure {
            return Ok(ServerCertVerified::assertion());
        }
        Err(TlsError::General("No pinned cert and insecure mode disabled".into()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
