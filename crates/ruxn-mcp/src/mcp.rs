//! MCP JSON-RPC 2.0 server over stdio and Streamable HTTP.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router, middleware};
use ruxn_backend::Backend;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::http_access::{self, Gate, HttpKey};
use crate::pair_device::{self, PairDevices};
use crate::secure_input::{self, SecureInputs};
use crate::tools::{ToolResult, call_tool, list_tool_definitions};

const PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_CONCURRENT_TOOL_CALLS: usize = 32;
pub const DEFAULT_PROGRESS_INTERVAL: Duration = Duration::from_secs(15);
const STDIO_OUT_CHANNEL_CAPACITY: usize = 256;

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

struct InflightEntry {
    token: u64,
    cancelled: Arc<StdMutex<bool>>,
    cancel_tx: oneshot::Sender<()>,
}

struct CancelHandle {
    rx: oneshot::Receiver<()>,
    cancelled: Arc<StdMutex<bool>>,
}

struct InflightHandle {
    guard: InflightGuard,
    cancel: CancelHandle,
}

struct ProgressConfig {
    token: Value,
    tx: mpsc::Sender<Value>,
    interval: Duration,
}

struct InflightGuard {
    inflight: Arc<Mutex<HashMap<String, InflightEntry>>>,
    key: String,
    token: u64,
    active: bool,
}

impl InflightGuard {
    async fn remove(mut self) {
        self.active = false;
        let mut map = self.inflight.lock().await;
        if map.get(&self.key).is_some_and(|e| e.token == self.token) {
            map.remove(&self.key);
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut map) = self.inflight.try_lock() {
            if map.get(&self.key).is_some_and(|e| e.token == self.token) {
                map.remove(&self.key);
            }
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let inflight = self.inflight.clone();
            let key = std::mem::take(&mut self.key);
            let token = self.token;
            handle.spawn(async move {
                let mut map = inflight.lock().await;
                if map.get(&key).is_some_and(|e| e.token == token) {
                    map.remove(&key);
                }
            });
        }
    }
}

fn request_id_key(id: &Value) -> Option<String> {
    if id.is_null() {
        return None;
    }
    serde_json::to_string(id).ok()
}

fn parse_error_response(err: &serde_json::Error) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": { "code": -32700, "message": format!("parse error: {err}") }
    })
}

fn error_response(id: Value, code: i64, msg: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": msg }
    })
}

fn extract_progress_token(params: &Value) -> Option<Value> {
    let token = params.get("_meta")?.get("progressToken")?;
    match token {
        Value::String(_) => Some(token.clone()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(token.clone()),
        _ => None,
    }
}

fn progress_notification(token: &Value, progress: u64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {
            "progressToken": token,
            "progress": progress,
        }
    })
}

async fn run_tool_with_cancel_and_progress<F>(
    tool_fut: F,
    cancel: Option<CancelHandle>,
    progress: Option<ProgressConfig>,
) -> Option<ToolResult>
where
    F: Future<Output = ToolResult>,
{
    let Some(ProgressConfig {
        token,
        tx,
        interval: period,
    }) = progress
    else {
        return match cancel {
            Some(CancelHandle { rx, .. }) => tokio::select! {
                biased;
                _ = rx => None,
                res = tool_fut => Some(res),
            },
            None => Some(tool_fut.await),
        };
    };

    let mut ticker = interval_at(Instant::now() + period, period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut step: u64 = 0;
    tokio::pin!(tool_fut);

    match cancel {
        Some(CancelHandle { mut rx, cancelled }) => loop {
            tokio::select! {
                biased;
                _ = &mut rx => return None,
                res = &mut tool_fut => return Some(res),
                _ = ticker.tick() => {
                    let is_cancelled = cancelled.lock().unwrap_or_else(|e| e.into_inner());
                    if *is_cancelled {
                        return None;
                    }
                    step += 1;
                    let _ = tx.try_send(progress_notification(&token, step));
                }
            }
        },
        None => loop {
            tokio::select! {
                biased;
                res = &mut tool_fut => return Some(res),
                _ = ticker.tick() => {
                    step += 1;
                    let _ = tx.try_send(progress_notification(&token, step));
                }
            }
        },
    }
}

#[derive(Clone)]
pub struct McpServer {
    backend: Arc<dyn Backend>,
    secure_inputs: Arc<SecureInputs>,
    pair_devices: Arc<PairDevices>,
    inflight: Arc<Mutex<HashMap<String, InflightEntry>>>,
    next_inflight_token: Arc<AtomicU64>,
    progress_interval: Duration,
}

impl McpServer {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        let secure_inputs = SecureInputs::new(backend.clone());
        let pair_devices = PairDevices::new(backend.clone());
        Self {
            backend,
            secure_inputs,
            pair_devices,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            next_inflight_token: Arc::new(AtomicU64::new(1)),
            progress_interval: DEFAULT_PROGRESS_INTERVAL,
        }
    }

    pub fn with_progress_interval(mut self, interval: Duration) -> Self {
        self.progress_interval = interval.max(Duration::from_millis(1));
        self
    }

    pub async fn shutdown(&self) {
        let entries: Vec<InflightEntry> = {
            let mut map = self.inflight.lock().await;
            map.drain().map(|(_, entry)| entry).collect()
        };
        for entry in entries {
            {
                let mut is_cancelled = entry.cancelled.lock().unwrap_or_else(|e| e.into_inner());
                *is_cancelled = true;
            }
            let _ = entry.cancel_tx.send(());
        }
        self.pair_devices.close_all().await;
    }

    async fn register_inflight(&self, key: String) -> Result<InflightHandle, (i64, String)> {
        let mut map = self.inflight.lock().await;
        if map.contains_key(&key) {
            return Err((-32600, "duplicate in-flight request id".to_owned()));
        }
        let token = self.next_inflight_token.fetch_add(1, Ordering::Relaxed);
        let cancelled = Arc::new(StdMutex::new(false));
        let (cancel_tx, cancel_rx) = oneshot::channel();
        map.insert(
            key.clone(),
            InflightEntry {
                token,
                cancelled: cancelled.clone(),
                cancel_tx,
            },
        );
        drop(map);
        let guard = InflightGuard {
            inflight: self.inflight.clone(),
            key,
            token,
            active: true,
        };
        Ok(InflightHandle {
            guard,
            cancel: CancelHandle {
                rx: cancel_rx,
                cancelled,
            },
        })
    }

    async fn handle_cancel_notification(&self, params: &Value) {
        let Some(key) = params.get("requestId").and_then(request_id_key) else {
            return;
        };
        let entry = {
            let mut map = self.inflight.lock().await;
            map.remove(&key)
        };
        if let Some(entry) = entry {
            {
                let mut is_cancelled = entry.cancelled.lock().unwrap_or_else(|e| e.into_inner());
                *is_cancelled = true;
            }
            let _ = entry.cancel_tx.send(());
        }
    }

    pub async fn handle_line(&self, line: &str) -> Option<Value> {
        let req: RpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => return Some(parse_error_response(&e)),
        };
        self.handle_request_with_inflight(req, None, None).await
    }

    async fn handle_request_with_inflight(
        &self,
        req: RpcRequest,
        pre_registered: Option<InflightHandle>,
        notify_tx: Option<mpsc::Sender<Value>>,
    ) -> Option<Value> {
        let _ = &req.jsonrpc;
        let id = req.id.clone();
        if req.method == "notifications/initialized" {
            if let Some(handle) = pre_registered {
                handle.guard.remove().await;
            }
            return None;
        }
        if req.method == "notifications/cancelled" {
            if let Some(handle) = pre_registered {
                handle.guard.remove().await;
            }
            self.handle_cancel_notification(&req.params).await;
            return None;
        }

        let inflight = match pre_registered {
            Some(handle) => Some(handle),
            None => match id.as_ref().and_then(request_id_key) {
                Some(key) => match self.register_inflight(key).await {
                    Ok(handle) => Some(handle),
                    Err((code, msg)) => {
                        let req_id = id?;
                        return Some(error_response(req_id, code, msg));
                    }
                },
                None => None,
            },
        };
        let (guard, cancel) = match inflight {
            Some(InflightHandle { guard, cancel }) => (Some(guard), Some(cancel)),
            None => (None, None),
        };

        let result: Option<Result<Value, (i64, String)>> = match req.method.as_str() {
            "initialize" => Some(Ok(json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": {
                    "name": "ruxn-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }))),
            "ping" => Some(Ok(json!({}))),
            "tools/list" => {
                let mut tools = list_tool_definitions();
                if !self.backend.advertises_gpu_share() {
                    tools.retain(|tool| {
                        tool.get("name").and_then(Value::as_str) != Some("gpu_share")
                    });
                }
                tools.push(SecureInputs::tool_definition());
                tools.push(PairDevices::tool_definition());
                Some(Ok(json!({ "tools": tools })))
            }
            "tools/call" => {
                let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
                let arguments = req.params.get("arguments").cloned().unwrap_or(Value::Null);
                if name.is_empty() {
                    Some(Err((-32602, "tools/call requires 'name'".to_owned())))
                } else {
                    let progress = if matches!(name, "exec" | "cp") {
                        extract_progress_token(&req.params)
                            .zip(notify_tx)
                            .map(|(token, tx)| ProgressConfig {
                                token,
                                tx,
                                interval: self.progress_interval,
                            })
                    } else {
                        None
                    };
                    let tool_fut = async {
                        if name == secure_input::TOOL {
                            self.secure_inputs.call(arguments).await
                        } else if name == pair_device::TOOL {
                            self.pair_devices.call(arguments).await
                        } else {
                            call_tool(self.backend.as_ref(), name, arguments).await
                        }
                    };
                    let maybe_res =
                        run_tool_with_cancel_and_progress(tool_fut, cancel, progress).await;
                    maybe_res.map(|res| {
                        Ok(json!({
                            "content": res.content,
                            "isError": res.is_error,
                        }))
                    })
                }
            }
            other => Some(Err((-32601, format!("method not found: {other}")))),
        };
        if let Some(guard) = guard {
            guard.remove().await;
        }
        let result = result?;
        let req_id = id?;
        Some(match result {
            Ok(v) => json!({ "jsonrpc": "2.0", "id": req_id, "result": v }),
            Err((code, msg)) => error_response(req_id, code, msg),
        })
    }
}

async fn write_json_line_direct<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &Value,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(resp)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

pub async fn run_stdio(server: McpServer) -> anyhow::Result<()> {
    run_stdio_io(server, tokio::io::stdin(), tokio::io::stdout()).await
}

pub async fn run_stdio_io<R, W>(server: McpServer, reader: R, writer: W) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let stdin = BufReader::new(reader);
    let (out_tx, mut out_rx) = mpsc::channel::<Value>(STDIO_OUT_CHANNEL_CAPACITY);
    let writer_task = tokio::spawn(async move {
        let mut writer = writer;
        while let Some(msg) = out_rx.recv().await {
            write_json_line_direct(&mut writer, &msg).await?;
        }
        Ok::<(), std::io::Error>(())
    });
    let tool_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_TOOL_CALLS));
    let mut tasks = JoinSet::new();
    let mut lines = stdin.lines();

    while let Some(line) = lines.next_line().await? {
        while tasks.try_join_next().is_some() {}
        if line.trim().is_empty() {
            continue;
        }
        let req: RpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = parse_error_response(&e);
                if out_tx.send(err_resp).await.is_err() {
                    break;
                }
                continue;
            }
        };
        if req.method == "notifications/initialized" {
            continue;
        }
        if req.method == "notifications/cancelled" {
            server.handle_cancel_notification(&req.params).await;
            continue;
        }
        if req.method != "tools/call" {
            if let Some(resp) = server.handle_request_with_inflight(req, None, None).await
                && out_tx.send(resp).await.is_err()
            {
                break;
            }
            continue;
        }

        let pre_registered = match req.id.as_ref().and_then(request_id_key) {
            Some(key) => match server.register_inflight(key).await {
                Ok(handle) => Some(handle),
                Err((code, msg)) => {
                    if let Some(req_id) = req.id {
                        let err_resp = error_response(req_id, code, msg);
                        if out_tx.send(err_resp).await.is_err() {
                            break;
                        }
                    }
                    continue;
                }
            },
            None => None,
        };

        let server_clone = server.clone();
        let out_tx_clone = out_tx.clone();
        let permits = tool_permits.clone();
        tasks.spawn(async move {
            let resp = match pre_registered {
                Some(InflightHandle { guard, mut cancel }) => {
                    let permit = tokio::select! {
                        biased;
                        _ = &mut cancel.rx => {
                            guard.remove().await;
                            return;
                        }
                        res = permits.acquire_owned() => match res {
                            Ok(p) => p,
                            Err(_) => {
                                guard.remove().await;
                                return;
                            }
                        }
                    };
                    let resp = server_clone
                        .handle_request_with_inflight(
                            req,
                            Some(InflightHandle { guard, cancel }),
                            Some(out_tx_clone.clone()),
                        )
                        .await;
                    drop(permit);
                    resp
                }
                None => {
                    let Ok(permit) = permits.acquire_owned().await else {
                        return;
                    };
                    let resp = server_clone
                        .handle_request_with_inflight(req, None, Some(out_tx_clone.clone()))
                        .await;
                    drop(permit);
                    resp
                }
            };
            if let Some(resp) = resp {
                let _ = out_tx_clone.send(resp).await;
            }
        });
    }

    while tasks.join_next().await.is_some() {}
    server.shutdown().await;
    drop(out_tx);
    writer_task.await??;
    Ok(())
}

pub async fn run_http(server: McpServer, listen: SocketAddr, key: HttpKey) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("ruxn-mcp HTTP listening on http://{listen}/mcp");
    serve_http(server, listener, key).await
}

/// Serves on `listener` whoever has the key. See [`crate::http_access`].
pub async fn serve_http(
    server: McpServer,
    listener: tokio::net::TcpListener,
    key: HttpKey,
) -> anyhow::Result<()> {
    let gate = Gate::new(listener.local_addr()?, key);
    let app = Router::new()
        .route("/mcp", post(http_mcp))
        .route("/healthz", get(|| async { "ok" }))
        .layer(middleware::from_fn_with_state(gate, http_access::gate))
        .with_state(server);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_progress_interval_is_15_seconds() {
        assert_eq!(DEFAULT_PROGRESS_INTERVAL, Duration::from_secs(15));
    }

    #[test]
    fn extract_progress_token_accepts_strings_and_integers_only() {
        assert_eq!(
            extract_progress_token(&json!({"_meta": {"progressToken": "tok-1"}})),
            Some(json!("tok-1"))
        );
        assert_eq!(
            extract_progress_token(&json!({"_meta": {"progressToken": 7}})),
            Some(json!(7))
        );
        assert_eq!(
            extract_progress_token(&json!({"_meta": {"progressToken": -1}})),
            Some(json!(-1))
        );
        for invalid in [
            json!({}),
            json!({"_meta": {}}),
            json!({"_meta": {"progressToken": null}}),
            json!({"_meta": {"progressToken": true}}),
            json!({"_meta": {"progressToken": 1.5}}),
            json!({"_meta": {"progressToken": []}}),
            json!({"_meta": {"progressToken": {}}}),
        ] {
            assert_eq!(extract_progress_token(&invalid), None, "{invalid}");
        }
    }

    #[test]
    fn progress_notification_matches_mcp_spec_shape() {
        let notif = progress_notification(&json!("tok-9"), 3);
        assert_eq!(notif["jsonrpc"], "2.0");
        assert!(notif.get("id").is_none());
        assert_eq!(notif["method"], "notifications/progress");
        assert_eq!(notif["params"]["progressToken"], "tok-9");
        assert_eq!(notif["params"]["progress"], 3);
    }
}
