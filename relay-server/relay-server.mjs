#!/usr/bin/env node
/**
 * PE-Deploy Relay & Dual-Port UDP STUN Server (Zero-Dependency Node.js)
 *
 * Designed for Termux (Android ARM64, non-root, Wi-Fi) behind ipTIME DDNS,
 * as well as Linux/Windows/macOS servers.
 *
 * Port Mapping Recommendation (ipTIME Router -> Smartphone Termux):
 *   External TCP  443  -> Internal TCP  8443  (WSS Signaling & E2EE Binary Relay)
 *   External UDP 3478  -> Internal UDP 13478  (STUN Port A: Public IP:Port Discovery)
 *   External UDP 3479  -> Internal UDP 13479  (STUN Port B: Cone vs Symmetric NAT Check)
 */

import http from "node:http";
import https from "node:https";
import dgram from "node:dgram";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { execFileSync } from "node:child_process";

// ---------------------------------------------------------------------------
// Configuration (CLI args + Environment variables)
// ---------------------------------------------------------------------------
function parseArgs(argv) {
  const cfg = {
    host: process.env.PE_HOST || "0.0.0.0",
    port: parseInt(process.env.PE_PORT || "8443", 10),
    udpPortA: parseInt(process.env.PE_UDP_PORT_A || "13478", 10),
    udpPortB: parseInt(process.env.PE_UDP_PORT_B || "13479", 10),
    token: process.env.PE_DEPLOY_TOKEN || "",
    tls: process.env.PE_NO_TLS !== "1",
    certPath: process.env.PE_TLS_CERT || path.join(process.cwd(), "certs", "server.crt"),
    keyPath: process.env.PE_TLS_KEY || path.join(process.cwd(), "certs", "server.key"),
    ddnsHost: process.env.PE_DDNS_HOST || "localhost",
    maxRelayDeploys: parseInt(process.env.PE_MAX_RELAY_DEPLOYS || "2", 10),
    heartbeatMs: 15000,
    heartbeatTimeoutMs: 45000,
  };

  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--host" && argv[i + 1]) cfg.host = argv[++i];
    else if (a === "--port" && argv[i + 1]) cfg.port = parseInt(argv[++i], 10);
    else if (a === "--udp-a" && argv[i + 1]) cfg.udpPortA = parseInt(argv[++i], 10);
    else if (a === "--udp-b" && argv[i + 1]) cfg.udpPortB = parseInt(argv[++i], 10);
    else if (a === "--token" && argv[i + 1]) cfg.token = argv[++i];
    else if (a === "--cert" && argv[i + 1]) cfg.certPath = argv[++i];
    else if (a === "--key" && argv[i + 1]) cfg.keyPath = argv[++i];
    else if (a === "--ddns" && argv[i + 1]) cfg.ddnsHost = argv[++i];
    else if (a === "--max-relay-deploys" && argv[i + 1]) cfg.maxRelayDeploys = parseInt(argv[++i], 10);
    else if (a === "--no-tls") cfg.tls = false;
    else if (a === "--help" || a === "-h") {
      console.log(`PE-Deploy Relay & STUN Server
Usage: node relay-server.mjs [options]

Options:
  --host <ip>                Bind address (default: 0.0.0.0)
  --port <num>               HTTPS/WSS TCP port (default: 8443; forward ipTIME 443 -> 8443)
  --udp-a <num>              Primary UDP STUN port (default: 13478; forward UDP 3478 -> 13478)
  --udp-b <num>              Secondary UDP STUN port (default: 13479; forward UDP 3479 -> 13479)
  --token <secret>           Shared authentication token (env: PE_DEPLOY_TOKEN)
  --ddns <hostname>          DDNS hostname for auto-generated TLS SAN (e.g. my.iptime.org)
  --cert <path>              TLS certificate PEM path
  --key <path>               TLS private key PEM path
  --no-tls                   Run plain HTTP/WS (local testing or reverse proxy only)
  --max-relay-deploys <num>  Max concurrent heavy image relay streams (default: 2 for Termux Wi-Fi)
`);
      process.exit(0);
    }
  }

  if (!cfg.token) {
    const tokenFile = path.join(process.cwd(), ".relay_token");
    if (fs.existsSync(tokenFile)) {
      cfg.token = fs.readFileSync(tokenFile, "utf8").trim();
    } else {
      cfg.token = crypto.randomBytes(24).toString("hex");
      fs.writeFileSync(tokenFile, cfg.token + "\n", { mode: 0o600 });
      console.log(`[INIT] Generated new shared token and saved to ${tokenFile}`);
    }
  }

  return cfg;
}

const config = parseArgs(process.argv);

// ---------------------------------------------------------------------------
// TLS Certificate Helper (Auto-generate self-signed cert via openssl if absent)
// ---------------------------------------------------------------------------
function findOpenssl() {
  if (process.platform === "win32") {
    const gitOpenssl = "C:\\Program Files\\Git\\usr\\bin\\openssl.exe";
    if (fs.existsSync(gitOpenssl)) return gitOpenssl;
  }
  return "openssl";
}

function ensureTlsCert(certPath, keyPath, ddnsHost) {
  if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
    fs.mkdirSync(path.dirname(certPath), { recursive: true });
    console.log(`[TLS] Generating self-signed certificate for CN=${ddnsHost}...`);
    const san = `DNS:${ddnsHost},DNS:localhost,IP:127.0.0.1`;
    const opensslBin = findOpenssl();
    try {
      execFileSync(
        opensslBin,
        [
          "req", "-x509", "-newkey", "rsa:2048", "-nodes",
          "-keyout", keyPath,
          "-out", certPath,
          "-days", "1095",
          "-subj", `/CN=${ddnsHost}`,
          "-addext", `subjectAltName=${san}`,
        ],
        { stdio: "pipe" }
      );
    } catch {
      // Fallback for older OpenSSL without -addext
      execFileSync(
        opensslBin,
        [
          "req", "-x509", "-newkey", "rsa:2048", "-nodes",
          "-keyout", keyPath,
          "-out", certPath,
          "-days", "1095",
          "-subj", `/CN=${ddnsHost}`,
        ],
        { stdio: "pipe" }
      );
    }
  }

  const certPem = fs.readFileSync(certPath);
  const keyPem = fs.readFileSync(keyPath);
  const x509 = new crypto.X509Certificate(certPem);
  const sha256Hex = x509.fingerprint256.replace(/:/g, "").toLowerCase();
  return { certPem, keyPem, sha256Hex };
}

function timingSafeTokenEqual(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// ---------------------------------------------------------------------------
// Minimal Zero-Dependency RFC 6455 WebSocket Connection Wrapper
// ---------------------------------------------------------------------------
const WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_PAYLOAD = 32 * 1024 * 1024; // 32 MB safety cap per single frame

class WsClient {
  constructor(socket, remoteAddr) {
    this.id = crypto.randomUUID();
    this.socket = socket;
    this.remoteAddr = remoteAddr;
    this.role = null; // "agent" | "master"
    this.agentId = null;
    this.closed = false;
    this.lastSeen = Date.now();
    this._buf = Buffer.alloc(0);
    this._fragOpcode = 0;
    this._fragChunks = [];
    this._fragBytes = 0;
    this.onText = null;
    this.onBinary = null;
    this.onClose = null;

    socket.setNoDelay(true);
    socket.on("data", (chunk) => this._onData(chunk));
    socket.on("close", () => this._handleClose());
    socket.on("error", () => this._handleClose());
  }

  _onData(chunk) {
    if (this.closed) return;
    this.lastSeen = Date.now();
    this._buf = this._buf.length === 0 ? chunk : Buffer.concat([this._buf, chunk]);

    while (this._buf.length >= 2) {
      const b0 = this._buf[0];
      const b1 = this._buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let offset = 2;

      if (len === 126) {
        if (this._buf.length < 4) return;
        len = this._buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (this._buf.length < 10) return;
        const hi = this._buf.readUInt32BE(2);
        const lo = this._buf.readUInt32BE(6);
        len = hi * 0x100000000 + lo;
        offset = 10;
      }

      if (len > MAX_WS_PAYLOAD) {
        this.close(1009, "Frame too large");
        return;
      }

      const maskLen = masked ? 4 : 0;
      const totalLen = offset + maskLen + len;
      if (this._buf.length < totalLen) return;

      let payload;
      if (masked) {
        const mask = this._buf.subarray(offset, offset + 4);
        payload = Buffer.allocUnsafe(len);
        const src = this._buf.subarray(offset + 4, totalLen);
        for (let i = 0; i < len; i++) {
          payload[i] = src[i] ^ mask[i & 3];
        }
      } else {
        payload = Buffer.from(this._buf.subarray(offset, totalLen));
      }

      this._buf = totalLen === this._buf.length ? Buffer.alloc(0) : this._buf.subarray(totalLen);

      // Control frames (may be interleaved inside fragmented messages)
      if (opcode === 0x8) {
        this.close(1000, "Normal");
        return;
      } else if (opcode === 0x9) {
        this._sendFrame(0xA, payload);
        continue;
      } else if (opcode === 0xA) {
        continue;
      }

      // Data frames (text=0x1, binary=0x2, continuation=0x0)
      if (opcode === 0x1 || opcode === 0x2) {
        if (fin && this._fragChunks.length === 0) {
          this._dispatch(opcode, payload);
        } else {
          this._fragOpcode = opcode;
          this._fragChunks = [payload];
          this._fragBytes = payload.length;
        }
      } else if (opcode === 0x0) {
        this._fragChunks.push(payload);
        this._fragBytes += payload.length;
        if (this._fragBytes > MAX_WS_PAYLOAD) {
          this.close(1009, "Message too large");
          return;
        }
        if (fin) {
          const full = Buffer.concat(this._fragChunks, this._fragBytes);
          const op = this._fragOpcode;
          this._fragOpcode = 0;
          this._fragChunks = [];
          this._fragBytes = 0;
          this._dispatch(op, full);
        }
      }
    }
  }

  _dispatch(opcode, payload) {
    if (opcode === 0x1 && this.onText) {
      this.onText(payload.toString("utf8"));
    } else if (opcode === 0x2 && this.onBinary) {
      this.onBinary(payload);
    }
  }

  _sendFrame(opcode, payloadBuf) {
    if (this.closed || this.socket.destroyed) return false;
    const len = payloadBuf.length;
    let header;
    if (len < 126) {
      header = Buffer.allocUnsafe(2);
      header[0] = 0x80 | opcode;
      header[1] = len;
    } else if (len < 65536) {
      header = Buffer.allocUnsafe(4);
      header[0] = 0x80 | opcode;
      header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.allocUnsafe(10);
      header[0] = 0x80 | opcode;
      header[1] = 127;
      header.writeUInt32BE(Math.floor(len / 0x100000000), 2);
      header.writeUInt32BE(len >>> 0, 6);
    }
    try {
      this.socket.write(header);
      return this.socket.write(payloadBuf);
    } catch {
      this._handleClose();
      return false;
    }
  }

  sendJson(obj) {
    return this._sendFrame(0x1, Buffer.from(JSON.stringify(obj), "utf8"));
  }

  sendBinary(buf) {
    return this._sendFrame(0x2, buf);
  }

  ping() {
    this._sendFrame(0x9, Buffer.alloc(0));
  }

  close(code = 1000, reason = "") {
    if (this.closed) return;
    try {
      const rBuf = Buffer.from(reason, "utf8");
      const buf = Buffer.allocUnsafe(2 + rBuf.length);
      buf.writeUInt16BE(code, 0);
      rBuf.copy(buf, 2);
      this._sendFrame(0x8, buf);
    } catch {}
    this._handleClose();
    try {
      this.socket.end();
    } catch {}
  }

  _handleClose() {
    if (this.closed) return;
    this.closed = true;
    if (this.onClose) this.onClose();
  }
}

// ---------------------------------------------------------------------------
// State: Connected Agents, Masters, Relay Sessions, Concurrency Queue
// ---------------------------------------------------------------------------
const agents = new Map();        // agent_id -> { ws, info, connectedAt, remoteAddr }
const masters = new Map();       // ws.id -> ws
const sessions = new Map();      // session_id (32-hex lowercase) -> { masterWs, agentWs, agentId, kind, relayActive, relayQueued, bytesMasterToAgent, bytesAgentToMaster, createdAt }
const relayDeployQueue = [];     // array of session_id waiting for Termux Wi-Fi relay deploy slot
const stats = {
  startedAt: Date.now(),
  stunRequestsA: 0,
  stunRequestsB: 0,
  totalRelayedBytes: 0,
  totalPunchAttempts: 0,
};

function normalizeSessionId(id) {
  return String(id || "").replace(/-/g, "").toLowerCase();
}

function getFleetSnapshot() {
  const list = [];
  for (const [agentId, entry] of agents.entries()) {
    list.push({
      agent_id: agentId,
      remote_ip: entry.remoteAddr,
      connected_at: entry.connectedAt,
      info: entry.info,
    });
  }
  return list;
}

function broadcastToMasters(msg) {
  for (const ws of masters.values()) {
    ws.sendJson(msg);
  }
}

function countActiveRelayDeploys() {
  let count = 0;
  for (const s of sessions.values()) {
    if (s.relayActive && s.kind === "deploy") count++;
  }
  return count;
}

function promoteRelayQueue() {
  while (relayDeployQueue.length > 0 && countActiveRelayDeploys() < config.maxRelayDeploys) {
    const sid = relayDeployQueue.shift();
    const s = sessions.get(sid);
    if (!s || !s.relayQueued) continue;
    s.relayQueued = false;
    s.relayActive = true;
    const readyMsg = { type: "relay_ready", session_id: sid };
    s.masterWs.sendJson(readyMsg);
    s.agentWs.sendJson(readyMsg);
    console.log(`[RELAY] Promoted queued deploy session ${sid.slice(0, 8)} (active=${countActiveRelayDeploys()}/${config.maxRelayDeploys})`);
  }
}

function cleanupSession(sid, reason = "closed") {
  const s = sessions.get(sid);
  if (!s) return;
  sessions.delete(sid);
  const idx = relayDeployQueue.indexOf(sid);
  if (idx !== -1) relayDeployQueue.splice(idx, 1);

  const msg = { type: "session_closed", session_id: sid, reason };
  if (!s.masterWs.closed) s.masterWs.sendJson(msg);
  if (!s.agentWs.closed) s.agentWs.sendJson(msg);
  promoteRelayQueue();
}

function cleanupClientSessions(ws) {
  for (const [sid, s] of Array.from(sessions.entries())) {
    if (s.masterWs === ws || s.agentWs === ws) {
      cleanupSession(sid, "peer_disconnected");
    }
  }
}

// ---------------------------------------------------------------------------
// Signaling Message Router
// ---------------------------------------------------------------------------
function handleSignaling(ws, rawText) {
  let msg;
  try {
    msg = JSON.parse(rawText);
  } catch {
    return;
  }

  const type = msg.type;

  if (type === "register_agent") {
    const agentId = String(msg.agent_id || ws.id);
    // Replace stale connection with same agent_id if reconnecting
    const existing = agents.get(agentId);
    if (existing && existing.ws !== ws) {
      existing.ws.close(4000, "Replaced by newer connection");
    }
    ws.role = "agent";
    ws.agentId = agentId;
    const entry = {
      ws,
      info: msg.info || {},
      connectedAt: Date.now(),
      remoteAddr: ws.remoteAddr,
    };
    agents.set(agentId, entry);
    ws.sendJson({
      type: "registered",
      role: "agent",
      agent_id: agentId,
      observed_ip: ws.remoteAddr,
      udp_port_a: config.udpPortA,
      udp_port_b: config.udpPortB,
    });
    broadcastToMasters({
      type: "agent_online",
      agent: {
        agent_id: agentId,
        remote_ip: ws.remoteAddr,
        connected_at: entry.connectedAt,
        info: entry.info,
      },
    });
    console.log(`[AGENT] Online: ${agentId} (${entry.info.hostname || "WinPE"}) from ${ws.remoteAddr}`);
    return;
  }

  if (type === "agent_update" && ws.role === "agent" && ws.agentId) {
    const entry = agents.get(ws.agentId);
    if (entry) {
      entry.info = { ...entry.info, ...(msg.info || {}) };
      broadcastToMasters({
        type: "agent_updated",
        agent: {
          agent_id: ws.agentId,
          remote_ip: entry.remoteAddr,
          connected_at: entry.connectedAt,
          info: entry.info,
        },
      });
    }
    return;
  }

  if (type === "register_master") {
    ws.role = "master";
    masters.set(ws.id, ws);
    ws.sendJson({
      type: "registered",
      role: "master",
      master_id: ws.id,
      observed_ip: ws.remoteAddr,
      max_relay_deploys: config.maxRelayDeploys,
      fleet: getFleetSnapshot(),
    });
    console.log(`[MASTER] Connected: ${ws.id.slice(0, 8)} from ${ws.remoteAddr} (fleet=${agents.size})`);
    return;
  }

  if (type === "list_fleet" && ws.role === "master") {
    ws.sendJson({ type: "fleet_list", fleet: getFleetSnapshot() });
    return;
  }

  // Master opens a P2P/Relay session to a specific WinPE Agent
  if (type === "session_open" && ws.role === "master") {
    const sid = normalizeSessionId(msg.session_id);
    const agentEntry = agents.get(msg.target_agent_id);
    if (!agentEntry) {
      ws.sendJson({ type: "session_error", session_id: sid, error: "agent_offline" });
      return;
    }
    sessions.set(sid, {
      masterWs: ws,
      agentWs: agentEntry.ws,
      agentId: msg.target_agent_id,
      kind: msg.kind || "control", // "control" | "deploy"
      relayActive: false,
      relayQueued: false,
      bytesMasterToAgent: 0,
      bytesAgentToMaster: 0,
      createdAt: Date.now(),
    });
    stats.totalPunchAttempts++;
    agentEntry.ws.sendJson({
      type: "session_open",
      session_id: sid,
      kind: msg.kind || "control",
      master_candidates: msg.master_candidates || [],
      master_x25519_pub: msg.master_x25519_pub || "",
      punch_nonce: msg.punch_nonce || "",
      force_relay: !!msg.force_relay,
    });
    return;
  }

  // Agent accepts session & sends its candidates + ephemeral QUIC cert fingerprint + X25519 pubkey
  if (type === "session_accept" && ws.role === "agent") {
    const sid = normalizeSessionId(msg.session_id);
    const s = sessions.get(sid);
    if (!s || s.agentWs !== ws) return;

    s.masterWs.sendJson({
      type: "session_accept",
      session_id: sid,
      agent_candidates: msg.agent_candidates || [],
      agent_cert_sha256: msg.agent_cert_sha256 || "",
      agent_x25519_pub: msg.agent_x25519_pub || "",
      force_relay: !!msg.force_relay,
    });

    // Synchronized UDP hole punching GO signal to both sides
    if (!msg.force_relay) {
      const goMsg = { type: "punch_go", session_id: sid, server_time_ms: Date.now() };
      s.masterWs.sendJson(goMsg);
      s.agentWs.sendJson(goMsg);
    }
    return;
  }

  // Either side activates E2EE WSS Relay Fallback
  if (type === "relay_activate") {
    const sid = normalizeSessionId(msg.session_id);
    const s = sessions.get(sid);
    if (!s || (s.masterWs !== ws && s.agentWs !== ws)) return;

    if (s.relayActive) {
      ws.sendJson({ type: "relay_ready", session_id: sid });
      return;
    }

    if (s.kind === "deploy" && countActiveRelayDeploys() >= config.maxRelayDeploys) {
      if (!s.relayQueued) {
        s.relayQueued = true;
        relayDeployQueue.push(sid);
      }
      const pos = relayDeployQueue.indexOf(sid) + 1;
      s.masterWs.sendJson({ type: "relay_queued", session_id: sid, position: pos, max_concurrent: config.maxRelayDeploys });
      s.agentWs.sendJson({ type: "relay_queued", session_id: sid, position: pos, max_concurrent: config.maxRelayDeploys });
      console.log(`[RELAY] Queued deploy session ${sid.slice(0, 8)} (pos=${pos})`);
      return;
    }

    s.relayActive = true;
    const readyMsg = { type: "relay_ready", session_id: sid };
    s.masterWs.sendJson(readyMsg);
    s.agentWs.sendJson(readyMsg);
    console.log(`[RELAY] Activated fallback for session ${sid.slice(0, 8)} (kind=${s.kind})`);
    return;
  }

  if (type === "session_close") {
    const sid = normalizeSessionId(msg.session_id);
    const s = sessions.get(sid);
    if (s && (s.masterWs === ws || s.agentWs === ws)) {
      cleanupSession(sid, msg.reason || "closed_by_peer");
    }
    return;
  }

  // Transparent JSON passthrough inside an active session (e.g. control metadata)
  if (type === "session_signal") {
    const sid = normalizeSessionId(msg.session_id);
    const s = sessions.get(sid);
    if (!s) return;
    const target = s.masterWs === ws ? s.agentWs : s.agentWs === ws ? s.masterWs : null;
    if (target) target.sendJson(msg);
  }
}

// ---------------------------------------------------------------------------
// High-Speed Binary Relay Forwarding (16-byte Session UUID prefix + E2EE payload)
// ---------------------------------------------------------------------------
function handleBinaryRelay(ws, payloadBuf) {
  if (payloadBuf.length < 16) return;
  const sid = payloadBuf.subarray(0, 16).toString("hex");
  const s = sessions.get(sid);
  if (!s || !s.relayActive) return;

  let target = null;
  if (s.masterWs === ws) {
    target = s.agentWs;
    s.bytesMasterToAgent += payloadBuf.length - 16;
  } else if (s.agentWs === ws) {
    target = s.masterWs;
    s.bytesAgentToMaster += payloadBuf.length - 16;
  } else {
    return;
  }

  stats.totalRelayedBytes += payloadBuf.length - 16;
  const ok = target.sendBinary(payloadBuf);
  if (!ok && !ws.socket.destroyed && !target.socket.destroyed) {
    // Apply TCP backpressure so Termux RAM stays tiny during large WIM transfers
    ws.socket.pause();
    target.socket.once("drain", () => {
      if (!ws.closed && !ws.socket.destroyed) {
        ws.socket.resume();
      }
    });
  }
}

// ---------------------------------------------------------------------------
// Dual-Port Authenticated UDP STUN / NAT Probe Server
// Packet Request  (37 bytes): "PEDP"(4) | ver(1)=1 | nonce(16) | hmac_sha256_16(16)
// Packet Response (variable): "PEDA"(4) | ver(1)=1 | nonce(16) | port_id(1) | port_u16be(2) | ip_len(1) | ip_utf8
// ---------------------------------------------------------------------------
function startUdpStunServer(port, portId) {
  const sock = dgram.createSocket("udp4");
  const hmacKey = Buffer.from(config.token, "utf8");

  sock.on("error", (err) => {
    console.error(`[UDP-${portId}] Socket error on port ${port}: ${err.message}`);
  });

  sock.on("message", (msg, rinfo) => {
    if (msg.length !== 37) return;
    if (msg[0] !== 0x50 || msg[1] !== 0x45 || msg[2] !== 0x44 || msg[3] !== 0x50 || msg[4] !== 0x01) {
      return;
    }

    const nonce = msg.subarray(5, 21);
    const mac = msg.subarray(21, 37);
    const expected = crypto.createHmac("sha256", hmacKey).update(msg.subarray(0, 21)).digest().subarray(0, 16);
    if (!crypto.timingSafeEqual(mac, expected)) {
      return; // Silently drop unauthenticated probes
    }

    if (portId === 1) stats.stunRequestsA++;
    else stats.stunRequestsB++;

    const ipBuf = Buffer.from(rinfo.address, "utf8");
    const resp = Buffer.allocUnsafe(25 + ipBuf.length);
    resp.write("PEDA", 0, "ascii");
    resp[4] = 0x01;
    nonce.copy(resp, 5);
    resp[21] = portId;
    resp.writeUInt16BE(rinfo.port, 22);
    resp[24] = ipBuf.length;
    ipBuf.copy(resp, 25);

    sock.send(resp, rinfo.port, rinfo.address);
  });

  sock.bind(port, config.host, () => {
    console.log(`[UDP] STUN Port ${portId === 1 ? "A" : "B"} listening on udp://${config.host}:${port}`);
  });
  return sock;
}

// ---------------------------------------------------------------------------
// HTTP / HTTPS + WebSocket Upgrade Server
// ---------------------------------------------------------------------------
function handleHttpRequest(req, res) {
  if (req.url === "/health") {
    const body = JSON.stringify({
      status: "ok",
      uptime_sec: Math.floor((Date.now() - stats.startedAt) / 1000),
      agents_online: agents.size,
      masters_online: masters.size,
      active_sessions: sessions.size,
      active_relay_deploys: countActiveRelayDeploys(),
      queued_relay_deploys: relayDeployQueue.length,
      max_relay_deploys: config.maxRelayDeploys,
      stun_requests_a: stats.stunRequestsA,
      stun_requests_b: stats.stunRequestsB,
      total_relayed_mb: Number((stats.totalRelayedBytes / (1024 * 1024)).toFixed(2)),
    });
    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(body);
    return;
  }

  res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("PE-Deploy Relay Server Ready\n");
}

function handleUpgrade(req, socket, head) {
  const urlObj = new URL(req.url || "/", "https://localhost");
  const authHeader = req.headers["authorization"] || "";
  const bearerToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const queryToken = urlObj.searchParams.get("token") || "";
  const providedToken = bearerToken || queryToken;

  if (!timingSafeTokenEqual(providedToken, config.token)) {
    socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }

  const wsKey = req.headers["sec-websocket-key"];
  if (!wsKey) {
    socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }

  const accept = crypto.createHash("sha1").update(wsKey + WS_MAGIC).digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
    "Upgrade: websocket\r\n" +
    "Connection: Upgrade\r\n" +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );

  const remoteAddr = (socket.remoteAddress || "").replace(/^::ffff:/, "");
  const client = new WsClient(socket, remoteAddr);

  client.onText = (text) => handleSignaling(client, text);
  client.onBinary = (buf) => handleBinaryRelay(client, buf);
  client.onClose = () => {
    cleanupClientSessions(client);
    if (client.role === "agent" && client.agentId) {
      const existing = agents.get(client.agentId);
      if (existing && existing.ws === client) {
        agents.delete(client.agentId);
        broadcastToMasters({ type: "agent_offline", agent_id: client.agentId });
        console.log(`[AGENT] Offline: ${client.agentId}`);
      }
    } else if (client.role === "master") {
      masters.delete(client.id);
      console.log(`[MASTER] Disconnected: ${client.id.slice(0, 8)}`);
    }
  };

  if (head && head.length > 0) {
    client._onData(head);
  }
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------
let server;
let certSha256 = null;

if (config.tls) {
  const tlsInfo = ensureTlsCert(config.certPath, config.keyPath, config.ddnsHost);
  certSha256 = tlsInfo.sha256Hex;
  server = https.createServer({ cert: tlsInfo.certPem, key: tlsInfo.keyPem }, handleHttpRequest);
} else {
  server = http.createServer(handleHttpRequest);
}

server.on("upgrade", handleUpgrade);

server.listen(config.port, config.host, () => {
  const proto = config.tls ? "wss" : "ws";
  console.log("=================================================================");
  console.log(` PE-Deploy Relay & Dual-Port STUN Server`);
  console.log("=================================================================");
  console.log(` WebSocket URL  : ${proto}://${config.host}:${config.port}/ws`);
  console.log(` Health Check   : ${config.tls ? "https" : "http"}://${config.host}:${config.port}/health`);
  console.log(` UDP STUN Ports : A=${config.udpPortA}, B=${config.udpPortB}`);
  console.log(` Auth Token     : ${config.token}`);
  if (certSha256) {
    console.log(` TLS Cert SHA256: ${certSha256}`);
  }
  console.log(` Relay Max Depl : ${config.maxRelayDeploys} concurrent WIM relays`);
  console.log("-----------------------------------------------------------------");
  console.log(" Local Network IPs (for ipTIME port forwarding target):");
  for (const [name, ifaces] of Object.entries(os.networkInterfaces())) {
    for (const iface of ifaces || []) {
      if (iface.family === "IPv4" && !iface.internal) {
        console.log(`   - ${name}: ${iface.address}`);
      }
    }
  }
  console.log("=================================================================");
});

startUdpStunServer(config.udpPortA, 1);
startUdpStunServer(config.udpPortB, 2);

// Heartbeat sweep
setInterval(() => {
  const now = Date.now();
  for (const entry of agents.values()) {
    if (now - entry.ws.lastSeen > config.heartbeatTimeoutMs) {
      entry.ws.close(4001, "Heartbeat timeout");
    } else {
      entry.ws.ping();
    }
  }
  for (const ws of masters.values()) {
    if (now - ws.lastSeen > config.heartbeatTimeoutMs) {
      ws.close(4001, "Heartbeat timeout");
    } else {
      ws.ping();
    }
  }
}, config.heartbeatMs);
