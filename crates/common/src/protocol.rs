use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NatType {
    ConeNat,
    SymmetricNat,
    UdpBlocked,
    Unknown,
}

impl Default for NatType {
    fn default() -> Self {
        Self::Unknown
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskInfo {
    pub index: u32,
    pub model: String,
    pub size_bytes: u64,
    pub bus_type: String,
    pub partition_style: String,
    pub volumes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployProgress {
    pub job_id: String,
    pub stage: String,
    pub percent: f32,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_mbps: f32,
    pub transport: String,
    pub message: String,
    pub finished: bool,
    pub success: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentInfo {
    pub hostname: String,
    pub mac: String,
    pub local_ips: Vec<String>,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub firmware: String, // "UEFI" | "BIOS" | "Unknown"
    pub nat_type: NatType,
    pub public_addr: Option<String>,
    pub group: String,
    pub disks: Vec<DiskInfo>,
    pub wimlib_available: bool,
    pub dism_available: bool,
    pub status: String, // "idle" | "remote" | "deploying" | "done" | "error"
    pub active_deploy: Option<DeployProgress>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetAgent {
    pub agent_id: String,
    pub remote_ip: String,
    pub connected_at: u64,
    pub info: AgentInfo,
}

// ---------------------------------------------------------------------------
// Signaling Messages (JSON over WSS Text Frames with Relay Server)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalMsg {
    RegisterAgent {
        agent_id: String,
        info: AgentInfo,
    },
    AgentUpdate {
        info: AgentInfo,
    },
    RegisterMaster {},
    Registered {
        role: String,
        #[serde(default)]
        agent_id: Option<String>,
        #[serde(default)]
        master_id: Option<String>,
        #[serde(default)]
        observed_ip: Option<String>,
        #[serde(default)]
        udp_port_a: Option<u16>,
        #[serde(default)]
        udp_port_b: Option<u16>,
        #[serde(default)]
        max_relay_deploys: Option<usize>,
        #[serde(default)]
        fleet: Vec<FleetAgent>,
    },
    ListFleet {},
    FleetList {
        fleet: Vec<FleetAgent>,
    },
    AgentOnline {
        agent: FleetAgent,
    },
    AgentUpdated {
        agent: FleetAgent,
    },
    AgentOffline {
        agent_id: String,
    },
    SessionOpen {
        session_id: String,
        #[serde(default)]
        target_agent_id: Option<String>,
        kind: String, // "control" | "deploy"
        master_candidates: Vec<String>,
        master_x25519_pub: String,
        punch_nonce: String,
        #[serde(default)]
        force_relay: bool,
    },
    SessionAccept {
        session_id: String,
        agent_candidates: Vec<String>,
        agent_cert_sha256: String,
        agent_x25519_pub: String,
        #[serde(default)]
        force_relay: bool,
    },
    PunchGo {
        session_id: String,
        server_time_ms: u64,
    },
    RelayActivate {
        session_id: String,
    },
    RelayQueued {
        session_id: String,
        position: usize,
        max_concurrent: usize,
    },
    RelayReady {
        session_id: String,
    },
    SessionError {
        session_id: String,
        error: String,
    },
    SessionClose {
        session_id: String,
        #[serde(default)]
        reason: Option<String>,
    },
    SessionClosed {
        session_id: String,
        #[serde(default)]
        reason: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Encrypted Tunnel Frame Protocol (Shared by P2P QUIC & E2EE WSS Relay)
// Wire Format: [u8: kind][u32 BE: payload_len][payload]
// ---------------------------------------------------------------------------
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    ControlJson = 0x01,
    ScreenFrame = 0x02,
    FileChunk = 0x03,
    FileEof = 0x04,
    FileAck = 0x05,
    TcpData = 0x06,
}

impl FrameKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::ControlJson),
            0x02 => Some(Self::ScreenFrame),
            0x03 => Some(Self::FileChunk),
            0x04 => Some(Self::FileEof),
            0x05 => Some(Self::FileAck),
            0x06 => Some(Self::TcpData),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TunnelFrame {
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

impl TunnelFrame {
    pub fn control(msg: &ControlMsg) -> anyhow::Result<Self> {
        Ok(Self {
            kind: FrameKind::ControlJson,
            payload: serde_json::to_vec(msg)?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.payload.len());
        out.push(self.kind as u8);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(buf: &[u8]) -> anyhow::Result<Self> {
        if buf.len() < 5 {
            anyhow::bail!("Truncated tunnel frame");
        }
        let kind = FrameKind::from_u8(buf[0]).ok_or_else(|| anyhow::anyhow!("Unknown frame kind {}", buf[0]))?;
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if buf.len() < 5 + len {
            anyhow::bail!("Incomplete tunnel frame payload");
        }
        Ok(Self {
            kind,
            payload: buf[5..5 + len].to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// Screen Frame Header: [u16 sw][u16 sh][u16 x][u16 y][u16 w][u16 h][u8 is_full][jpeg...]
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct ScreenFramePacket {
    pub screen_w: u16,
    pub screen_h: u16,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub is_full: bool,
    pub jpeg: Vec<u8>,
}

impl ScreenFramePacket {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(13 + self.jpeg.len());
        out.extend_from_slice(&self.screen_w.to_be_bytes());
        out.extend_from_slice(&self.screen_h.to_be_bytes());
        out.extend_from_slice(&self.x.to_be_bytes());
        out.extend_from_slice(&self.y.to_be_bytes());
        out.extend_from_slice(&self.w.to_be_bytes());
        out.extend_from_slice(&self.h.to_be_bytes());
        out.push(if self.is_full { 1 } else { 0 });
        out.extend_from_slice(&self.jpeg);
        out
    }

    pub fn from_bytes(buf: &[u8]) -> anyhow::Result<Self> {
        if buf.len() < 13 {
            anyhow::bail!("Truncated screen frame");
        }
        Ok(Self {
            screen_w: u16::from_be_bytes([buf[0], buf[1]]),
            screen_h: u16::from_be_bytes([buf[2], buf[3]]),
            x: u16::from_be_bytes([buf[4], buf[5]]),
            y: u16::from_be_bytes([buf[6], buf[7]]),
            w: u16::from_be_bytes([buf[8], buf[9]]),
            h: u16::from_be_bytes([buf[10], buf[11]]),
            is_full: buf[12] != 0,
            jpeg: buf[13..].to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// Control Messages inside the E2EE / QUIC Tunnel
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionMode {
    UefiGpt,
    LegacyMbr,
    KeepExisting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployMode {
    PipableWim,
    StandardDism,
    FileOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployConfig {
    pub job_id: String,
    pub mode: DeployMode,
    pub image_name: String,
    pub image_size: u64,
    pub wim_index: u32,
    pub disk_index: u32,
    pub partition_mode: PartitionMode,
    pub target_drive: String,   // e.g. "W:"
    pub efi_drive: String,      // e.g. "S:" or "" for auto-detect
    #[serde(default)]
    pub format_target: bool,    // Quick-format target_drive (NTFS) before applying WIM
    #[serde(default)]
    pub format_label: String,   // Optional NTFS volume label after quick format (e.g. "Windows")
    pub setup_bootloader: bool,
    pub auto_reboot: bool,
    #[serde(default)]
    pub dest_file_path: Option<String>, // Used when mode == FileOnly
    #[serde(default)]
    pub dry_run: bool, // Safe test mode without touching real disks
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InputEvent {
    MouseMove { x: f32, y: f32 }, // Normalized 0.0..=1.0
    MouseButton { button: String, down: bool, x: f32, y: f32 },
    MouseWheel { delta: i32 },
    Key { vk: u16, down: bool },
    UnicodeChar { ch: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlMsg {
    Hello {
        transport: String,
    },
    ScreenStart {
        fps: u8,
        quality: u8,
    },
    ScreenStop {},
    ScreenKeyFrame {},
    Input {
        event: InputEvent,
    },
    ShellStart {},
    ShellInput {
        data: String,
    },
    ShellStop {},
    ShellOutput {
        data: String,
    },
    RefreshDisks {},
    DisksResult {
        disks: Vec<DiskInfo>,
    },
    DeployStart {
        config: DeployConfig,
    },
    DeployReady {
        job_id: String,
    },
    DeployCancel {
        job_id: String,
    },
    DeployProgress {
        progress: DeployProgress,
    },
    DeployLog {
        job_id: String,
        line: String,
    },
    DeployComplete {
        job_id: String,
        success: bool,
        message: String,
        sha256: String,
    },
    Reboot {},
    TcpOpen {
        conn_id: u32,
        target_host: String,
        target_port: u16,
    },
    TcpOpened {
        conn_id: u32,
        ok: bool,
        error: Option<String>,
    },
    TcpClose {
        conn_id: u32,
    },
    Ping {
        ts_ms: u64,
    },
    Pong {
        ts_ms: u64,
    },
    Error {
        message: String,
    },
}

pub fn normalize_session_id_bytes(session_id: &str) -> anyhow::Result<[u8; 16]> {
    let clean: String = session_id.chars().filter(|c| *c != '-').collect();
    let bytes = hex::decode(&clean)?;
    if bytes.len() != 16 {
        anyhow::bail!("session_id must be 16 bytes (32 hex chars), got {}", bytes.len());
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}
