//! Local Guesthouse screen & input transport (`guesthouse-vm mcp-screen` subprocess and
//! Windows `\\.\pipe\guesthouse-mcp-*` named pipe).
//!
//! The helper is kept for the next request, and is for the machine as it ran when it was started.
//! Once that run is over it does nothing more and says so, and the next request gets a new one.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ruxn_api::{
    ClipboardRequest, ImageFormat, InputRequest, InputResponse, ResizeRequest, ResizeResponse,
    ScreenshotData, ScreenshotParams,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::providers::guesthouse_windows::WindowsGuesthouseProvider;
use crate::transport::{DisplayTransport, another_run, map_rpc_error, read_screenshot_response};
use crate::{BackendError, BackendResult};

const LOCAL_IDLE_EVICT: Duration = Duration::from_secs(300);
const LOCAL_RPC_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub enum LocalScreenEndpoint {
    Subprocess {
        vm_bin: PathBuf,
        machine_id: String,
    },
    WindowsPipe {
        machine_name: String,
        provider: WindowsGuesthouseProvider,
    },
    DirectPipe(String),
}

struct RpcChannel {
    child: Option<Child>,
    reader: Box<dyn AsyncBufRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    next_id: AtomicU64,
    last_used: Instant,
    /// The run it is for, in the helper's own word for it. A Guesthouse from before that says none.
    run: Option<String>,
}

impl Drop for RpcChannel {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                });
            }
        }
    }
}

pub struct LocalScreenTransport {
    endpoint: LocalScreenEndpoint,
    channel: Mutex<Option<RpcChannel>>,
}

/// How an error begins when the request never left for the helper.
const NOT_SENT: &str = "write to local-screen";
const LOOK_FIRST: &str =
    "Take a screenshot before the next input, as the screen is another one now.";

impl LocalScreenTransport {
    pub fn new(endpoint: LocalScreenEndpoint) -> Self {
        Self {
            endpoint,
            channel: Mutex::new(None),
        }
    }

    pub fn from_stream<R, W>(reader: R, writer: W) -> Self
    where
        R: AsyncBufRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self {
            endpoint: LocalScreenEndpoint::DirectPipe("in-memory".into()),
            channel: Mutex::new(Some(RpcChannel {
                child: None,
                reader: Box::new(reader),
                writer: Box::new(writer),
                next_id: AtomicU64::new(1),
                last_used: Instant::now(),
                run: None,
            })),
        }
    }

    /// One call to the helper. A helper that has gone (its machine restarted, or it was replaced)
    /// is started again and asked once more, unless input may already have reached the machine:
    /// keys typed twice are worse than an error. Input that surely reached nothing is not sent to
    /// the machine's next run either, as it was meant for a screen that is gone.
    async fn call(&self, op: &str, payload: Value) -> BackendResult<Value> {
        let run = {
            let guard = self.channel.lock().await;
            guard.as_ref().and_then(|chan| chan.run.clone())
        };
        let (why, only) = match self.call_once(op, payload.clone(), None).await {
            Err(BackendError::Transport(why)) if op != "input" => (why, None),
            Err(BackendError::Transport(why)) if why.starts_with(NOT_SENT) => (why, run),
            Err(BackendError::Conflict(why)) if op != "input" => (why, None),
            other => return look_first(other),
        };
        tracing::debug!("local-screen '{op}' again after: {why}");
        look_first(self.call_once(op, payload, only.as_deref()).await)
    }

    /// With `only`, for the helper of that run and of no other.
    async fn call_once(
        &self,
        op: &str,
        mut payload: Value,
        only: Option<&str>,
    ) -> BackendResult<Value> {
        let mut guard = self.channel.lock().await;
        if guard.is_none() {
            let connected = open_endpoint(&self.endpoint).await?;
            *guard = Some(connected);
        }
        let mut chan = guard
            .take()
            .ok_or_else(|| BackendError::Transport(format!("{NOT_SENT}: not connected")))?;
        if only.is_some() && chan.run.as_deref() != only {
            *guard = Some(chan);
            return Err(another_run());
        }
        match send_local_rpc(&mut chan, op, &mut payload).await {
            Ok(v) => {
                chan.last_used = Instant::now();
                *guard = Some(chan);
                Ok(v)
            }
            Err(err) => Err(err),
        }
    }

    pub async fn ensure_connected(&self) -> BackendResult<()> {
        let mut guard = self.channel.lock().await;
        if guard.is_none() {
            let connected = open_endpoint(&self.endpoint).await?;
            *guard = Some(connected);
        }
        Ok(())
    }

    async fn is_idle_expired(&self, ttl: Duration) -> bool {
        let guard = self.channel.lock().await;
        guard.as_ref().is_some_and(|c| c.last_used.elapsed() > ttl)
    }
}

async fn open_endpoint(endpoint: &LocalScreenEndpoint) -> BackendResult<RpcChannel> {
    match endpoint {
        LocalScreenEndpoint::Subprocess { vm_bin, machine_id } => {
            let mut cmd = Command::new(vm_bin);
            cmd.arg("mcp-screen")
                .arg(machine_id)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .kill_on_drop(true);
            let mut child = cmd.spawn().map_err(|e| {
                tracing::warn!("spawn {} mcp-screen: {e}", vm_bin.display());
                BackendError::Transport(format!(
                    "failed to start guesthouse-vm mcp-screen. {}",
                    crate::providers::guesthouse::IN_THE_LOG
                ))
            })?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| BackendError::Transport("missing mcp-screen stdin".into()))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| BackendError::Transport("missing mcp-screen stdout".into()))?;
            let mut chan = RpcChannel {
                child: Some(child),
                reader: Box::new(BufReader::new(stdout)),
                writer: Box::new(stdin),
                next_id: AtomicU64::new(1),
                last_used: Instant::now(),
                run: None,
            };
            let said = send_local_rpc(&mut chan, "connect", &mut json!({})).await?;
            chan.run = said.get("run").and_then(Value::as_str).map(str::to_owned);
            Ok(chan)
        }
        LocalScreenEndpoint::WindowsPipe {
            machine_name,
            provider,
        } => {
            let pipe_name = provider.mcp_screen_pipe(machine_name).await?;
            open_named_pipe(&pipe_name).await
        }
        LocalScreenEndpoint::DirectPipe(pipe_name) => open_named_pipe(pipe_name).await,
    }
}

async fn open_named_pipe(pipe_name: &str) -> BackendResult<RpcChannel> {
    #[cfg(not(windows))]
    {
        let _ = pipe_name;
        Err(BackendError::NotSupported(
            "Windows local screen named pipes are only available on Windows".into(),
        ))
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        const ERROR_PIPE_BUSY: i32 = 231;
        let deadline = Instant::now() + Duration::from_secs(5);
        let client = loop {
            match ClientOptions::new().open(pipe_name) {
                Ok(c) => break c,
                Err(err)
                    if (err.raw_os_error() == Some(ERROR_PIPE_BUSY)
                        || err.kind() == std::io::ErrorKind::NotFound)
                        && Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(err) => {
                    return Err(BackendError::Transport(format!(
                        "open mcp-screen pipe '{pipe_name}': {err}"
                    )));
                }
            }
        };
        let (r, w) = tokio::io::split(client);
        let mut chan = RpcChannel {
            child: None,
            reader: Box::new(BufReader::new(r)),
            writer: Box::new(w),
            next_id: AtomicU64::new(1),
            last_used: Instant::now(),
            run: None,
        };
        let said = send_local_rpc(&mut chan, "connect", &mut json!({})).await?;
        chan.run = said.get("run").and_then(Value::as_str).map(str::to_owned);
        Ok(chan)
    }
}

async fn send_local_rpc(
    chan: &mut RpcChannel,
    op: &str,
    payload: &mut Value,
) -> BackendResult<Value> {
    let id = chan.next_id.fetch_add(1, Ordering::Relaxed);
    let obj = payload
        .as_object_mut()
        .ok_or_else(|| BackendError::InvalidInput("rpc payload must be object".into()))?;
    obj.insert("id".into(), json!(id));
    obj.insert("op".into(), json!(op));
    let mut line = serde_json::to_vec(payload)
        .map_err(|e| BackendError::Transport(format!("serialize local rpc: {e}")))?;
    line.push(b'\n');

    tokio::time::timeout(LOCAL_RPC_TIMEOUT, async {
        chan.writer.write_all(&line).await?;
        chan.writer.flush().await
    })
    .await
    .map_err(|_| BackendError::Timeout(format!("local-screen '{op}' write timed out")))?
    .map_err(|e| BackendError::Transport(format!("{NOT_SENT}: {e}")))?;

    let mut resp_line = String::new();
    let n = tokio::time::timeout(LOCAL_RPC_TIMEOUT, chan.reader.read_line(&mut resp_line))
        .await
        .map_err(|_| BackendError::Timeout(format!("local-screen '{op}' timed out")))?
        .map_err(|e| BackendError::Transport(format!("read from local-screen: {e}")))?;
    if n == 0 {
        return Err(BackendError::Transport(
            "local-screen closed connection unexpectedly".into(),
        ));
    }
    let val: Value = serde_json::from_str(&resp_line)
        .map_err(|e| BackendError::Transport(format!("bad json from local-screen: {e}")))?;
    if val.get("ok").and_then(Value::as_bool) != Some(true) {
        let code = val.get("code").and_then(Value::as_str).unwrap_or("error");
        let msg = val
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown local-screen error");
        return Err(map_rpc_error(code, msg));
    }
    Ok(val)
}

fn input_payload(req: &InputRequest) -> BackendResult<Value> {
    serde_json::to_value(req)
        .map_err(|e| BackendError::InvalidInput(format!("serialize input: {e}")))
}

fn dispatched(said: &Value) -> InputResponse {
    let dispatched = said.get("dispatched").and_then(Value::as_u64).unwrap_or(0) as usize;
    InputResponse { dispatched }
}

/// Tells whoever sent input to a run that is over to see what is there now before the next.
fn look_first(said: BackendResult<Value>) -> BackendResult<Value> {
    said.map_err(|error| match error {
        BackendError::Conflict(why) => BackendError::Conflict(format!("{why} {LOOK_FIRST}")),
        other => other,
    })
}

#[async_trait]
impl DisplayTransport for LocalScreenTransport {
    async fn screenshot(&self, params: ScreenshotParams) -> BackendResult<ScreenshotData> {
        let ctl_fmt = match params.format {
            ImageFormat::Png => ImageFormat::Png,
            ImageFormat::Jpeg | ImageFormat::Webp => ImageFormat::Jpeg,
        };
        let payload = json!({
            "format": ctl_fmt.as_str(),
            "quality": params.quality.unwrap_or(80),
            "max_width": params.max_width.unwrap_or(1280),
        });
        let val = self.call("screenshot", payload).await?;
        read_screenshot_response(val, ctl_fmt, None).await
    }

    async fn input(&self, req: InputRequest) -> BackendResult<InputResponse> {
        let val = self.call("input", input_payload(&req)?).await?;
        Ok(dispatched(&val))
    }

    async fn run(&self) -> BackendResult<Option<String>> {
        self.ensure_connected().await?;
        // One that is kept can be of a run that is over by now, which only it can tell.
        self.call("status", json!({})).await?;
        let guard = self.channel.lock().await;
        Ok(guard.as_ref().and_then(|chan| chan.run.clone()))
    }

    async fn input_for(
        &self,
        run: Option<&str>,
        req: InputRequest,
    ) -> BackendResult<InputResponse> {
        let val = self.call_once("input", input_payload(&req)?, run).await?;
        Ok(dispatched(&val))
    }

    async fn resize(&self, req: ResizeRequest) -> BackendResult<ResizeResponse> {
        let payload = serde_json::to_value(&req)
            .map_err(|e| BackendError::InvalidInput(format!("serialize resize: {e}")))?;
        let val = self.call("resize", payload).await?;
        Ok(ResizeResponse {
            width: val
                .get("width")
                .and_then(Value::as_u64)
                .unwrap_or(req.width as u64) as u32,
            height: val
                .get("height")
                .and_then(Value::as_u64)
                .unwrap_or(req.height as u64) as u32,
        })
    }

    async fn clipboard(&self, req: ClipboardRequest) -> BackendResult<()> {
        let payload = json!({
            "action": req.op,
            "text": req.text,
        });
        let _ = self.call("clipboard", payload).await?;
        Ok(())
    }

    async fn status(&self) -> BackendResult<Value> {
        self.call("status", json!({})).await
    }

    async fn close(&self) {
        let mut guard = self.channel.lock().await;
        if let Some(mut chan) = guard.take() {
            let _ = send_local_rpc(&mut chan, "disconnect", &mut json!({})).await;
        }
    }
}

pub struct LocalScreenPool {
    entries: Mutex<HashMap<String, Arc<LocalScreenTransport>>>,
    idle_ttl: Duration,
}

impl Default for LocalScreenPool {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalScreenPool {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            idle_ttl: LOCAL_IDLE_EVICT,
        }
    }

    pub async fn get_or_create(
        &self,
        target_id: &str,
        endpoint: LocalScreenEndpoint,
    ) -> BackendResult<Arc<dyn DisplayTransport>> {
        let existing = { self.entries.lock().await.get(target_id).cloned() };
        if let Some(t) = existing {
            t.ensure_connected().await?;
            return Ok(t);
        }
        let transport = Arc::new(LocalScreenTransport::new(endpoint));
        transport.ensure_connected().await?;
        let mut guard = self.entries.lock().await;
        Ok(guard
            .entry(target_id.to_owned())
            .or_insert_with(|| transport.clone())
            .clone())
    }

    pub async fn evict(&self, target_id: &str) {
        let removed = self.entries.lock().await.remove(target_id);
        if let Some(t) = removed {
            t.close().await;
        }
    }

    pub async fn reap_idle(&self) {
        let candidates: Vec<(String, Arc<LocalScreenTransport>)> = self
            .entries
            .lock()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (id, t) in candidates {
            if t.is_idle_expired(self.idle_ttl).await {
                self.evict(&id).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn local_screen_transport_roundtrips_screenshot_input_and_disconnect() {
        let (client_r, server_w) = tokio::io::duplex(8192);
        let (server_r, client_w) = tokio::io::duplex(8192);

        tokio::spawn(async move {
            let mut reader = BufReader::new(server_r);
            let mut writer = server_w;
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap() > 0 {
                let req: Value = serde_json::from_str(&line).unwrap();
                let id = req["id"].as_u64().unwrap();
                let resp = match req["op"].as_str().unwrap() {
                    "screenshot" => {
                        let b64 = base64::engine::general_purpose::STANDARD.encode(b"fake-png");
                        json!({"id": id, "ok": true, "format": "png", "width": 640, "height": 480, "data": b64})
                    }
                    "input" => json!({"id": id, "ok": true, "dispatched": 2}),
                    "disconnect" => {
                        let mut out = serde_json::to_vec(&json!({"id": id, "ok": true})).unwrap();
                        out.push(b'\n');
                        writer.write_all(&out).await.unwrap();
                        break;
                    }
                    _ => json!({"id": id, "ok": true}),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                writer.write_all(&out).await.unwrap();
                line.clear();
            }
        });

        let transport = LocalScreenTransport::from_stream(BufReader::new(client_r), client_w);
        let shot = transport
            .screenshot(ScreenshotParams {
                format: ImageFormat::Png,
                quality: None,
                max_width: None,
            })
            .await
            .unwrap();
        assert_eq!(shot.bytes, b"fake-png");
        assert_eq!((shot.width, shot.height), (640, 480));
        let resp = transport
            .input(InputRequest {
                coord_space: ruxn_api::CoordSpace::Pixels,
                actions: vec![ruxn_api::InputAction::WaitMs { ms: 1 }],
            })
            .await
            .unwrap();
        assert_eq!(resp.dispatched, 2);
        transport.close().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_resize_drops_channel_so_next_calls_never_read_stale_response() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let started_800 = dir.path().join("started_800");
        let mock_bin = dir.path().join("guesthouse-vm");
        let script = format!(
            r#"#!/bin/sh
if [ "$1" != "mcp-screen" ]; then
  exit 1
fi
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"op":"connect"'*)
      printf '{{"id":%s,"ok":true}}\n' "${{id:-1}}"
      ;;
    *'"op":"resize"'*'"width":800'*)
      printf 'started\n' > "{started}"
      sleep 0.2
      printf '{{"id":%s,"ok":true,"width":800,"height":600}}\n' "${{id:-1}}"
      ;;
    *'"op":"resize"'*'"width":1024'*)
      printf '{{"id":%s,"ok":true,"width":1024,"height":768}}\n' "${{id:-1}}"
      ;;
    *'"op":"resize"'*'"width":1280'*)
      printf '{{"id":%s,"ok":true,"width":1280,"height":720}}\n' "${{id:-1}}"
      ;;
    *'"op":"disconnect"'*)
      printf '{{"id":%s,"ok":true}}\n' "${{id:-1}}"
      exit 0
      ;;
    *)
      printf '{{"id":%s,"ok":true}}\n' "${{id:-1}}"
      ;;
  esac
done
"#,
            started = started_800.display(),
        );
        std::fs::write(&mock_bin, script).unwrap();
        std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let transport = Arc::new(LocalScreenTransport::new(LocalScreenEndpoint::Subprocess {
            vm_bin: mock_bin,
            machine_id: "vm1".into(),
        }));
        transport.ensure_connected().await.unwrap();

        let t_cancel = transport.clone();
        let resize_800 = tokio::spawn(async move {
            t_cancel
                .resize(ResizeRequest {
                    width: 800,
                    height: 600,
                    scale: None,
                    refresh: None,
                })
                .await
        });

        let wait_start = Instant::now();
        while !started_800.exists() {
            assert!(
                wait_start.elapsed() < Duration::from_secs(3),
                "mock mcp-screen never received resize(800)"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!resize_800.is_finished());
        resize_800.abort();
        assert!(resize_800.await.unwrap_err().is_cancelled());

        let r1 = transport
            .resize(ResizeRequest {
                width: 1024,
                height: 768,
                scale: None,
                refresh: None,
            })
            .await
            .unwrap();
        assert_eq!((r1.width, r1.height), (1024, 768));

        let r2 = transport
            .resize(ResizeRequest {
                width: 1280,
                height: 720,
                scale: None,
                refresh: None,
            })
            .await
            .unwrap();
        assert_eq!((r2.width, r2.height), (1280, 720));

        transport.close().await;
    }
}
