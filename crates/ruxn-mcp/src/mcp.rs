//! MCP JSON-RPC 2.0 server over stdio and Streamable HTTP.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ruxn_backend::Backend;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::pair_device::{self, PairDevices};
use crate::secure_input::{self, SecureInputs};
use crate::tools::{call_tool, list_tool_definitions};

const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct RpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Clone)]
pub struct McpServer {
    backend: Arc<dyn Backend>,
    secure_inputs: Arc<SecureInputs>,
    pair_devices: Arc<PairDevices>,
}

impl McpServer {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        let secure_inputs = SecureInputs::new(backend.clone());
        let pair_devices = PairDevices::new(backend.clone());
        Self {
            backend,
            secure_inputs,
            pair_devices,
        }
    }

    pub async fn shutdown(&self) {
        self.pair_devices.close_all().await;
    }

    pub async fn handle_line(&self, line: &str) -> Option<Value> {
        let req: RpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                }));
            }
        };
        self.handle_request(req).await
    }

    async fn handle_request(&self, req: RpcRequest) -> Option<Value> {
        let _ = &req.jsonrpc;
        let id = req.id.clone();
        if req.method == "notifications/initialized" || req.method == "notifications/cancelled" {
            return None;
        }
        let result = match req.method.as_str() {
            "initialize" => Ok(json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": {
                    "name": "ruxn-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => {
                let mut tools = list_tool_definitions();
                tools.push(SecureInputs::tool_definition());
                tools.push(PairDevices::tool_definition());
                Ok(json!({ "tools": tools }))
            }
            "tools/call" => {
                let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
                let arguments = req.params.get("arguments").cloned().unwrap_or(Value::Null);
                if name.is_empty() {
                    Err((-32602, "tools/call requires 'name'".to_owned()))
                } else {
                    let res = if name == secure_input::TOOL {
                        self.secure_inputs.call(arguments).await
                    } else if name == pair_device::TOOL {
                        self.pair_devices.call(arguments).await
                    } else {
                        call_tool(self.backend.as_ref(), name, arguments).await
                    };
                    Ok(json!({
                        "content": res.content,
                        "isError": res.is_error,
                    }))
                }
            }
            other => Err((-32601, format!("method not found: {other}"))),
        };
        let req_id = id?;
        Some(match result {
            Ok(v) => json!({ "jsonrpc": "2.0", "id": req_id, "result": v }),
            Err((code, msg)) => {
                json!({ "jsonrpc": "2.0", "id": req_id, "error": { "code": code, "message": msg } })
            }
        })
    }
}

pub async fn run_stdio(server: McpServer) -> anyhow::Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut lines = stdin.lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(resp) = server.handle_line(&line).await {
            let mut bytes = serde_json::to_vec(&resp)?;
            bytes.push(b'\n');
            stdout.write_all(&bytes).await?;
            stdout.flush().await?;
        }
    }
    server.shutdown().await;
    Ok(())
}

pub async fn run_http(server: McpServer, listen: SocketAddr) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/mcp", post(http_mcp))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(server);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("ruxn-mcp HTTP listening on http://{listen}/mcp");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn http_mcp(
    State(server): State<McpServer>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let line = body.to_string();
    match server.handle_line(&line).await {
        Some(resp) => (StatusCode::OK, Json(resp)),
        None => (StatusCode::ACCEPTED, Json(json!({ "ok": true }))),
    }
}
