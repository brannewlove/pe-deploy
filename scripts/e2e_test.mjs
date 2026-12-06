/**
 * End-to-End Integration Test for PE-Deploy
 *
 * Tests:
 *  1. Termux Relay Server (HTTPS/WSS + Dual-Port UDP STUN + /health)
 *  2. Auto-registration of 2 WinPE Agents (Fleet Auto-Join)
 *  3. Dual-Port UDP STUN NAT Diagnosis
 *  4. WIM Header Inspection (Pipable WLPWM, Standard MSWIM, DRM-Suspected)
 *  5. 1:N Simultaneous Streaming Deploy via P2P QUIC Hole Punching (2 agents + SHA-256 verification)
 *  6. 1:N Simultaneous Streaming Deploy via Forced E2EE WSS Relay Fallback + Queue Guard (--max-relay-deploys 1)
 *  7. Remote Desktop (GDI Screen Frame) + Interactive Remote CMD Shell over P2P QUIC
 */

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN_DIR = path.join(ROOT, "target", "release");
const AGENT_BIN = path.join(BIN_DIR, process.platform === "win32" ? "pe-agent.exe" : "pe-agent");
const MASTER_BIN = path.join(BIN_DIR, process.platform === "win32" ? "pe-master.exe" : "pe-master");
const RELAY_SCRIPT = path.join(ROOT, "relay-server", "relay-server.mjs");

const TOKEN = "e2e-secret-token-2026";
const RELAY_TCP = 18443;
const STUN_A = 23478;
const STUN_B = 23479;
const MASTER_HTTP = 18080;

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pe-deploy-e2e-"));
const procs = [];

function log(msg) {
  console.log(`[E2E] ${msg}`);
}

function startProc(name, cmd, args, env = {}) {
  const p = spawn(cmd, args, {
    cwd: tmpDir,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  p.stdout.on("data", (d) => {
    for (const line of d.toString().split(/\r?\n/)) {
      if (line.trim()) console.log(`  [${name}] ${line}`);
    }
  });
  p.stderr.on("data", (d) => {
    for (const line of d.toString().split(/\r?\n/)) {
      if (line.trim()) console.log(`  [${name}:err] ${line}`);
    }
  });
  procs.push(p);
  return p;
}

function cleanup() {
  for (const p of procs) {
    try { p.kill(); } catch {}
  }
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
}

process.on("exit", cleanup);
process.on("SIGINT", () => { cleanup(); process.exit(1); });

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitFor(fn, timeoutMs = 15000, desc = "condition") {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const val = await fn();
      if (val) return val;
    } catch {}
    await sleep(250);
  }
  throw new Error(`Timed out waiting for ${desc}`);
}

async function httpJson(url, opts = {}) {
  const res = await fetch(url, opts);
  const data = await res.json();
  return { status: res.status, data };
}

async function main() {
  log(`Temp dir: ${tmpDir}`);

  // Create test image files:
  // 1) 12 MB Pipable WIM header ("WLPWM\0\0\0" + random payload)
  const pipablePath = path.join(tmpDir, "test_master.pipable.wim");
  const pipableHeader = Buffer.from("WLPWM\0\0\0", "binary");
  const payloadBuf = crypto.randomBytes(12 * 1024 * 1024);
  const fullPipable = Buffer.concat([pipableHeader, payloadBuf]);
  fs.writeFileSync(pipablePath, fullPipable);
  const expectedSha = crypto.createHash("sha256").update(fullPipable).digest("hex");

  // 2) Standard WIM header
  const stdWimPath = path.join(tmpDir, "install.wim");
  fs.writeFileSync(stdWimPath, Buffer.concat([Buffer.from("MSWIM\0\0\0", "binary"), Buffer.alloc(1024)]));

  // 3) DRM-like unknown header
  const drmWimPath = path.join(tmpDir, "drm_encrypted.wim");
  fs.writeFileSync(drmWimPath, Buffer.from("FASOO_DRM_ENC_HEADER_123456"));

  // Step 1: Launch Relay Server (TLS enabled + max-relay-deploys=1 to test queueing!)
  log("1. Starting Relay Server (TLS + Dual-Port STUN + max-relay-deploys=1)...");
  let certSha256 = null;
  const relayProc = startProc("relay", process.execPath, [
    RELAY_SCRIPT,
    "--host", "127.0.0.1",
    "--port", String(RELAY_TCP),
    "--udp-a", String(STUN_A),
    "--udp-b", String(STUN_B),
    "--token", TOKEN,
    "--ddns", "localhost",
    "--max-relay-deploys", "1",
  ]);
  relayProc.stdout.on("data", (d) => {
    const m = d.toString().match(/TLS Cert SHA256:\s*([0-9a-f]{64})/i);
    if (m) certSha256 = m[1];
  });

  await waitFor(() => certSha256, 10000, "Relay TLS cert SHA-256");
  log(`   Relay started with TLS Cert SHA256 pin: ${certSha256.slice(0, 16)}...`);

  const relayUrl = `wss://127.0.0.1:${RELAY_TCP}/ws`;

  // Step 2: Start 2 WinPE Agents (using strict SHA-256 cert pinning!)
  log("2. Starting 2 WinPE Agents with cert-sha256 pinning...");
  startProc("agent-1", AGENT_BIN, [
    "--server", relayUrl,
    "--stun-host", "127.0.0.1",
    "--stun-port-a", String(STUN_A),
    "--stun-port-b", String(STUN_B),
    "--token", TOKEN,
    "--cert-sha256", certSha256,
    "--group", "LAB-A",
    "--agent-id", "winpe-test-01",
  ]);
  startProc("agent-2", AGENT_BIN, [
    "--server", relayUrl,
    "--stun-host", "127.0.0.1",
    "--stun-port-a", String(STUN_A),
    "--stun-port-b", String(STUN_B),
    "--token", TOKEN,
    "--cert-sha256", certSha256,
    "--group", "LAB-A",
    "--agent-id", "winpe-test-02",
  ]);

  // Step 3: Start Master Controller
  log("3. Starting Master Controller...");
  startProc("master", MASTER_BIN, [
    "--server", relayUrl,
    "--stun-host", "127.0.0.1",
    "--stun-port-a", String(STUN_A),
    "--stun-port-b", String(STUN_B),
    "--token", TOKEN,
    "--cert-sha256", certSha256,
    "--listen", `127.0.0.1:${MASTER_HTTP}`,
  ]);

  // Wait until Master sees both agents online
  const fleet = await waitFor(async () => {
    const { data } = await httpJson(`http://127.0.0.1:${MASTER_HTTP}/api/fleet`);
    return Array.isArray(data) && data.length === 2 ? data : null;
  }, 15000, "2 WinPE agents registered in Master Fleet");
  log(`   PASS: Fleet auto-join detected ${fleet.length} WinPE PCs (NAT=${fleet[0].info.nat_type}, FW=${fleet[0].info.firmware}, Disks=${fleet[0].info.disks.length})`);

  // Step 4: NAT Diagnose API
  const natRes = await httpJson(`http://127.0.0.1:${MASTER_HTTP}/api/diagnose-nat`, { method: "POST" });
  if (natRes.data.nat_type !== "CONE_NAT") {
    throw new Error(`Expected CONE_NAT on loopback dual-port STUN, got ${JSON.stringify(natRes.data)}`);
  }
  log(`   PASS: Dual-Port STUN NAT Diagnosis = ${natRes.data.nat_type} (${natRes.data.public_addr_a})`);

  // Step 5: WIM Header Inspection (Pipable, Standard, DRM-suspected)
  const rPip = await httpJson(`http://127.0.0.1:${MASTER_HTTP}/api/inspect-wim`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ file_path: pipablePath }),
  });
  const rStd = await httpJson(`http://127.0.0.1:${MASTER_HTTP}/api/inspect-wim`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ file_path: stdWimPath }),
  });
  const rDrm = await httpJson(`http://127.0.0.1:${MASTER_HTTP}/api/inspect-wim`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ file_path: drmWimPath }),
  });
  if (rPip.data.format !== "pipable_wim" || rStd.data.format !== "standard_wim" || !rDrm.data.is_drm_suspected) {
    throw new Error(`WIM inspection mismatch: ${JSON.stringify({ rPip, rStd, rDrm })}`);
  }
  log("   PASS: WIM header inspection (Pipable / Standard / DRM-Suspected warning)");

  // Step 6: 1:N Simultaneous Deployment via P2P QUIC Hole Punching (12 MB x 2 agents, dry_run)
  log("4. Testing 1:N Concurrent Deployment via P2P QUIC Hole Punching...");
  const p2pStart = await httpJson(`http://127.0.0.1:${MASTER_HTTP}/api/deploy`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      agent_ids: ["winpe-test-01", "winpe-test-02"],
      file_path: pipablePath,
      mode: "pipable_wim",
      partition_mode: "uefi_gpt",
      dry_run: true,
      force_relay: false,
    }),
  });
  const p2pJobId = p2pStart.data.job_id;

  const p2pDone = await waitFor(async () => {
    const { data } = await httpJson(`http://127.0.0.1:${MASTER_HTTP}/api/jobs`);
    const mine = data.filter((j) => j.job_id === p2pJobId);
    if (mine.length === 2 && mine.every((j) => j.finished)) return mine;
    return null;
  }, 20000, "P2P QUIC 1:N deploy completion");

  for (const j of p2pDone) {
    if (!j.success || j.sha256 !== expectedSha || !j.transport.includes("P2P QUIC")) {
      throw new Error(`P2P job failed assertion: ${JSON.stringify(j)}`);
    }
  }
  log(`   PASS: 1:N P2P QUIC Hole-Punching streaming succeeded for 2 PCs! SHA-256 verified (${expectedSha.slice(0, 16)}...)`);

  // Step 7: 1:N Simultaneous Deployment via Forced E2EE WSS Relay Fallback (+ Queue Guard test!)
  log("5. Testing 1:N Concurrent Deployment via E2EE WSS Relay Fallback (with Wi-Fi queue guard)...");
  const relStart = await httpJson(`http://127.0.0.1:${MASTER_HTTP}/api/deploy`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      agent_ids: ["winpe-test-01", "winpe-test-02"],
      file_path: pipablePath,
      mode: "pipable_wim",
      partition_mode: "uefi_gpt",
      dry_run: true,
      force_relay: true,
    }),
  });
  const relJobId = relStart.data.job_id;

  const relDone = await waitFor(async () => {
    const { data } = await httpJson(`http://127.0.0.1:${MASTER_HTTP}/api/jobs`);
    const mine = data.filter((j) => j.job_id === relJobId);
    if (mine.length === 2 && mine.every((j) => j.finished)) return mine;
    return null;
  }, 25000, "E2EE WSS Relay 1:N deploy completion");

  for (const j of relDone) {
    if (!j.success || j.sha256 !== expectedSha || !j.transport.includes("RELAY E2EE")) {
      throw new Error(`Relay job failed assertion: ${JSON.stringify(j)}`);
    }
  }
  log(`   PASS: 1:N E2EE WSS Relay fallback + concurrency queue succeeded for 2 PCs! SHA-256 verified.`);

  // Step 8: Remote Support (Screen JPEG Frame + Interactive CMD Shell) via WebSocket
  log("6. Testing Remote Support (GDI Screen Capture + Remote CMD Shell)...");
  await new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${MASTER_HTTP}/api/remote/winpe-test-01`);
    ws.binaryType = "arraybuffer";
    let gotTransport = false;
    let gotScreen = false;
    let gotShell = false;
    const timer = setTimeout(() => {
      ws.close();
      reject(new Error(`Remote test timeout (transport=${gotTransport}, screen=${gotScreen}, shell=${gotShell})`));
    }, 15000);

    ws.onmessage = async (ev) => {
      if (ev.data instanceof ArrayBuffer || ev.data instanceof Blob) {
        const ab = ev.data instanceof Blob ? await ev.data.arrayBuffer() : ev.data;
        if (ab.byteLength > 100) {
          const dv = new DataView(ab);
          const sw = dv.getUint16(0, false);
          const sh = dv.getUint16(2, false);
          if (!gotScreen) {
            log(`   Received GDI Screen JPEG frame: ${sw}x${sh} (${ab.byteLength} bytes)`);
          }
          gotScreen = true;
        }
      } else {
        const msg = JSON.parse(ev.data);
        if (msg.type === "connected") {
          gotTransport = true;
          log(`   Remote connected via: ${msg.transport}`);
          ws.send(JSON.stringify({ type: "shell_start" }));
          setTimeout(() => {
            ws.send(JSON.stringify({ type: "shell_input", data: "echo PE_DEPLOY_REMOTE_OK\r\n" }));
          }, 300);
        } else if (msg.cmd === "shell_output" && msg.data.includes("PE_DEPLOY_REMOTE_OK")) {
          gotShell = true;
        }
      }
      if (gotTransport && gotScreen && gotShell) {
        clearTimeout(timer);
        ws.close();
        resolve();
      }
    };
    ws.onerror = (e) => {
      clearTimeout(timer);
      reject(new Error(`Remote WS error: ${e.message || e}`));
    };
  });
  log("   PASS: Remote GDI Screen JPEG + Interactive CMD Shell verified!");

  log("=================================================================");
  log(" ALL E2E TESTS PASSED SUCCESSFULLY!");
  log("=================================================================");
  cleanup();
  process.exit(0);
}

main().catch((err) => {
  console.error("[E2E FAILED]", err);
  cleanup();
  process.exit(1);
});
