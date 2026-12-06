mod deployer;
mod port_forward;
mod relay_client;
mod remote_bridge;

use anyhow::Result;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use deployer::{convert_to_pipable_wim, BatchDeployRequest, DeployOrchestrator};
use pe_common::tls_ws::TlsOptions;
use pe_common::wim::inspect_wim_file;
use port_forward::{PortForwardManager, StartForwardRequest};
use relay_client::{RelayConfig, RelayHub, UiEvent};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "pe-master", about = "PE-Deploy Master PC Controller & Fleet Web Console")]
struct Args {
    /// Relay WebSocket URL (e.g. wss://my.iptime.org:443/ws)
    #[arg(long, env = "PE_SERVER")]
    server: String,

    /// STUN UDP host (defaults to host from --server)
    #[arg(long, env = "PE_STUN_HOST")]
    stun_host: Option<String>,

    /// Primary STUN UDP port
    #[arg(long, env = "PE_STUN_PORT_A", default_value_t = 3478)]
    stun_port_a: u16,

    /// Secondary STUN UDP port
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

    /// Local Web UI listen address
    #[arg(long, env = "PE_UI_ADDR", default_value = "127.0.0.1:8080")]
    listen: String,
}

struct AppState {
    hub: Arc<RelayHub>,
    orch: Arc<DeployOrchestrator>,
    fwd: Arc<PortForwardManager>,
}

const UI_HTML: &str = include_str!("ui.html");

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let stun_host = args.stun_host.clone().unwrap_or_else(|| {
        url::Url::parse(&args.server)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "127.0.0.1".to_string())
    });

    let relay_cfg = RelayConfig {
        server_url: args.server.clone(),
        stun_host,
        stun_port_a: args.stun_port_a,
        stun_port_b: args.stun_port_b,
        token: args.token.clone(),
        tls_opts: TlsOptions {
            cert_sha256: args.cert_sha256.clone(),
            insecure: args.insecure,
        },
    };

    let hub = RelayHub::new(relay_cfg);
    hub.clone().spawn_connector();
    let orch = DeployOrchestrator::new();
    let fwd = PortForwardManager::new();

    let state = Arc::new(AppState { hub, orch, fwd });

    let app = Router::new()
        .route("/", get(|| async { Html(UI_HTML) }))
        .route("/api/status", get(api_status))
        .route("/api/fleet", get(api_fleet))
        .route("/api/jobs", get(api_jobs))
        .route("/api/forwards", get(api_forwards).post(api_forward_start))
        .route("/api/forwards/stop", post(api_forward_stop))
        .route("/api/inspect-wim", post(api_inspect_wim))
        .route("/api/convert-pipable", post(api_convert_pipable))
        .route("/api/deploy", post(api_deploy))
        .route("/api/deploy/cancel", post(api_deploy_cancel))
        .route("/api/diagnose-nat", post(api_diagnose_nat))
        .route("/api/events", get(api_events_ws))
        .route("/api/remote/:agent_id", get(api_remote_ws))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    info!("=================================================================");
    info!(" PE-Deploy Master Console ready at http://{}", args.listen);
    info!(" Relay Target: {}", args.server);
    info!("=================================================================");

    axum::serve(listener, app).await?;
    Ok(())
}

async fn api_status(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let s = st.hub.status.read().await.clone();
    Json(s)
}

async fn api_fleet(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let f = st.hub.get_fleet_vec().await;
    Json(f)
}

async fn api_jobs(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let j = st.orch.list_jobs().await;
    Json(j)
}

#[derive(Deserialize)]
struct FilePathReq {
    file_path: String,
}

async fn api_inspect_wim(Json(req): Json<FilePathReq>) -> impl IntoResponse {
    match inspect_wim_file(&PathBuf::from(&req.file_path)) {
        Ok(info) => (StatusCode::OK, Json(serde_json::to_value(info).unwrap())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        ),
    }
}

async fn api_convert_pipable(Json(req): Json<FilePathReq>) -> impl IntoResponse {
    match convert_to_pipable_wim(&PathBuf::from(&req.file_path)).await {
        Ok(out) => (
            StatusCode::OK,
            Json(serde_json::json!({ "output_path": out })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        ),
    }
}

async fn api_deploy(
    State(st): State<Arc<AppState>>,
    Json(req): Json<BatchDeployRequest>,
) -> impl IntoResponse {
    match st.orch.clone().start_batch(st.hub.clone(), req).await {
        Ok(job_id) => (StatusCode::OK, Json(serde_json::json!({ "job_id": job_id }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        ),
    }
}

#[derive(Deserialize)]
struct CancelReq {
    job_id: String,
    agent_id: String,
}

async fn api_deploy_cancel(
    State(st): State<Arc<AppState>>,
    Json(req): Json<CancelReq>,
) -> impl IntoResponse {
    let ok = st.orch.cancel_job(&req.job_id, &req.agent_id).await;
    Json(serde_json::json!({ "cancelled": ok }))
}

async fn api_forwards(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let list = st.fwd.list_forwards().await;
    Json(list)
}

async fn api_forward_start(
    State(st): State<Arc<AppState>>,
    Json(req): Json<StartForwardRequest>,
) -> impl IntoResponse {
    match st.fwd.clone().start_forward(st.hub.clone(), req).await {
        Ok(info) => (StatusCode::OK, Json(serde_json::to_value(info).unwrap())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        ),
    }
}

#[derive(Deserialize)]
struct StopForwardReq {
    id: String,
}

async fn api_forward_stop(
    State(st): State<Arc<AppState>>,
    Json(req): Json<StopForwardReq>,
) -> impl IntoResponse {
    let ok = st.fwd.stop_forward(&req.id).await;
    Json(serde_json::json!({ "stopped": ok }))
}

async fn api_diagnose_nat(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let r = st.hub.run_nat_probe().await;
    Json(serde_json::json!({
        "nat_type": r.nat_type,
        "public_addr_a": r.public_addr_a.map(|a| a.to_string()),
        "public_addr_b": r.public_addr_b.map(|a| a.to_string()),
    }))
}

async fn api_events_ws(ws: WebSocketUpgrade, State(st): State<Arc<AppState>>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_events_socket(socket, st))
}

async fn handle_events_socket(mut socket: WebSocket, st: Arc<AppState>) {
    let mut rx = st.hub.ui_tx.subscribe();
    while let Ok(ev) = rx.recv().await {
        let json = match ev {
            UiEvent::Status(s) => {
                let mut v = serde_json::to_value(s).unwrap();
                v.as_object_mut()
                    .unwrap()
                    .insert("event".into(), serde_json::json!("status"));
                v.to_string()
            }
            UiEvent::Fleet(list) => serde_json::json!({ "event": "fleet", "fleet": list }).to_string(),
            UiEvent::JobUpdate(j) => {
                let mut v = serde_json::to_value(j).unwrap();
                v.as_object_mut()
                    .unwrap()
                    .insert("event".into(), serde_json::json!("job_update"));
                v.to_string()
            }
            UiEvent::JobLog {
                job_id,
                agent_id,
                line,
            } => serde_json::json!({
                "event": "job_log",
                "job_id": job_id,
                "agent_id": agent_id,
                "line": line
            })
            .to_string(),
        };
        if socket.send(Message::Text(json)).await.is_err() {
            break;
        }
    }
}

#[derive(Deserialize)]
struct RemoteQuery {
    #[serde(default)]
    force_relay: Option<String>,
}

async fn api_remote_ws(
    ws: WebSocketUpgrade,
    Path(agent_id): Path<String>,
    Query(q): Query<RemoteQuery>,
    State(st): State<Arc<AppState>>,
) -> impl IntoResponse {
    let force_relay = q.force_relay.as_deref() == Some("1");
    ws.on_upgrade(move |socket| {
        remote_bridge::handle_remote_ws(socket, st.hub.clone(), agent_id, force_relay)
    })
}
