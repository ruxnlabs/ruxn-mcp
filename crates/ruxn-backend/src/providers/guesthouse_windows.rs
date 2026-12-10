//! Windows Guesthouse control pipe provider (`\\.\pipe\guesthouse`, protocol 2).

use std::sync::Arc;

use async_trait::async_trait;
use ruxn_api::{
    CreateSnapshotRequest, PowerAction, PowerResponse, SnapshotInfo, Target, TargetKind,
    TargetState, validate_identifier,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::providers::guesthouse_parse::{GuesthouseTargetEntry, kind_os};
use crate::transport::DisplayEndpoint;
use crate::{BackendError, BackendResult};

pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\guesthouse";
const CONTROL_PROTOCOL: u32 = 2;

#[async_trait]
pub trait ControlPipeTransport: Send + Sync {
    async fn ask(&self, request: Value) -> BackendResult<Value>;
    fn pipe_label(&self) -> String;
}

pub struct WindowsControlPipe {
    pipe_path: String,
}

impl WindowsControlPipe {
    pub fn from_env() -> Self {
        let pipe_path = std::env::var("GUESTHOUSE_PIPE")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_WINDOWS_PIPE.to_owned());
        Self { pipe_path }
    }

    pub fn with_path(pipe_path: impl Into<String>) -> Self {
        Self {
            pipe_path: pipe_path.into(),
        }
    }
}

#[async_trait]
impl ControlPipeTransport for WindowsControlPipe {
    fn pipe_label(&self) -> String {
        self.pipe_path.clone()
    }

    async fn ask(&self, request: Value) -> BackendResult<Value> {
        #[cfg(not(windows))]
        {
            let _ = request;
            return Err(BackendError::NotSupported(
                "Windows Guesthouse control pipe is only available on Windows".into(),
            ));
        }
        #[cfg(windows)]
        {
            let pipe = self.pipe_path.clone();
            tokio::task::spawn_blocking(move || blocking_pipe_exchange(&pipe, &request))
                .await
                .map_err(|e| BackendError::Transport(format!("control pipe join error: {e}")))?
        }
    }
}

#[cfg(windows)]
fn blocking_pipe_exchange(pipe_path: &str, request: &Value) -> BackendResult<Value> {
    use std::fs::OpenOptions;
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::{Duration, Instant};

    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_PIPE_BUSY: i32 = 231;
    // Match Guesthouse service's PIPE_SECURITY (FILE_GENERIC_READ | FILE_WRITE_DATA) without
    // FILE_APPEND_DATA / FILE_CREATE_PIPE_INSTANCE, which non-elevated callers are denied.
    const PIPE_ACCESS: u32 = 0x0012_008b;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut file = loop {
        let mut opts = OpenOptions::new();
        opts.access_mode(PIPE_ACCESS);
        match opts.open(pipe_path) {
            Ok(f) => break f,
            Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                return Err(BackendError::Transport(format!(
                    "open pipe '{pipe_path}': {err}"
                )));
            }
            Err(err)
                if (err.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    || err.kind() == ErrorKind::NotFound)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(30));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(BackendError::NotFound(format!(
                    "Guesthouse service pipe '{pipe_path}' is not available"
                )));
            }
            Err(err) => {
                return Err(BackendError::Transport(format!(
                    "open pipe '{pipe_path}': {err}"
                )));
            }
        }
    };

    let mut line = serde_json::to_vec(request)
        .map_err(|e| BackendError::InvalidInput(format!("serialize control request: {e}")))?;
    line.push(b'\n');
    file.write_all(&line)
        .and_then(|()| file.flush())
        .map_err(|e| BackendError::Transport(format!("write pipe '{pipe_path}': {e}")))?;

    let mut reader = BufReader::new(file);
    let mut resp = String::new();
    let n = reader
        .read_line(&mut resp)
        .map_err(|e| BackendError::Transport(format!("read pipe '{pipe_path}': {e}")))?;
    if n == 0 {
        return Err(BackendError::Transport(format!(
            "pipe '{pipe_path}' closed without response"
        )));
    }
    serde_json::from_str(&resp)
        .map_err(|e| BackendError::Transport(format!("invalid JSON from '{pipe_path}': {e}")))
}

#[derive(Debug, Deserialize)]
struct PipeMachine {
    name: String,
    #[serde(default)]
    system: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    remote_view: bool,
    #[serde(default)]
    remote_port: Option<u16>,
    #[serde(default)]
    snapshots: Vec<PipeSnapshot>,
    #[serde(default)]
    allow_mcp: bool,
}

#[derive(Debug, Deserialize)]
struct PipeSnapshot {
    id: u64,
    #[serde(default)]
    label: String,
    #[serde(default)]
    taken: u64,
}

#[derive(Clone)]
pub struct WindowsGuesthouseProvider {
    transport: Arc<dyn ControlPipeTransport>,
}

impl WindowsGuesthouseProvider {
    pub fn discover() -> Self {
        Self {
            transport: Arc::new(WindowsControlPipe::from_env()),
        }
    }

    pub fn with_transport(transport: Arc<dyn ControlPipeTransport>) -> Self {
        Self { transport }
    }

    pub fn pipe_label(&self) -> String {
        self.transport.pipe_label()
    }

    pub async fn is_available(&self) -> bool {
        #[cfg(not(windows))]
        if std::env::var_os("GUESTHOUSE_PIPE").is_none() {
            return false;
        }
        self.status_machines().await.is_ok()
    }

    async fn ask_checked(&self, mut req: Value) -> BackendResult<Value> {
        if let Some(obj) = req.as_object_mut() {
            obj.insert("protocol".into(), json!(CONTROL_PROTOCOL));
        }
        let val = self.transport.ask(req).await?;
        if val.get("answer").and_then(Value::as_str) == Some("refused") {
            let reason = val
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("request refused by Guesthouse service");
            return Err(BackendError::Provider(reason.to_owned()));
        }
        Ok(val)
    }

    async fn status_machines(&self) -> BackendResult<Vec<PipeMachine>> {
        let val = self.ask_checked(json!({"ask": "status"})).await?;
        if val.get("answer").and_then(Value::as_str) != Some("status") {
            return Err(BackendError::Provider(
                "unexpected response to status".into(),
            ));
        }
        let machines_val = val.get("machines").cloned().unwrap_or_else(|| json!([]));
        serde_json::from_value(machines_val)
            .map_err(|e| BackendError::Transport(format!("parse status machines: {e}")))
    }

    pub async fn list_all_targets(&self) -> BackendResult<Vec<GuesthouseTargetEntry>> {
        let machines = self.status_machines().await?;
        Ok(machines.into_iter().map(pipe_machine_to_entry).collect())
    }

    pub async fn mcp_screen_pipe(&self, name: &str) -> BackendResult<String> {
        validate_identifier("target", name)?;
        let val = self
            .ask_checked(json!({"ask": "mcp_screen", "name": name}))
            .await?;
        if val.get("answer").and_then(Value::as_str) != Some("mcp_screen") {
            return Err(BackendError::Provider(
                "unexpected response to mcp_screen request".into(),
            ));
        }
        val.get("pipe")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| BackendError::Transport("mcp_screen response missing pipe name".into()))
    }

    pub async fn power(&self, name: &str, action: PowerAction) -> BackendResult<PowerResponse> {
        validate_identifier("target", name)?;
        match action {
            PowerAction::Start => {
                self.ask_checked(json!({"ask": "start", "name": name}))
                    .await?;
                Ok(PowerResponse {
                    target_id: name.into(),
                    action,
                    state: TargetState::Starting,
                    message: None,
                })
            }
            PowerAction::Stop => {
                self.ask_checked(json!({"ask": "stop", "name": name}))
                    .await?;
                Ok(PowerResponse {
                    target_id: name.into(),
                    action,
                    state: TargetState::Stopping,
                    message: None,
                })
            }
            PowerAction::Off => {
                self.ask_checked(json!({"ask": "end", "name": name}))
                    .await?;
                Ok(PowerResponse {
                    target_id: name.into(),
                    action,
                    state: TargetState::Off,
                    message: None,
                })
            }
            PowerAction::Reset => {
                self.ask_checked(json!({"ask": "end", "name": name}))
                    .await?;
                self.ask_checked(json!({"ask": "start", "name": name}))
                    .await?;
                Ok(PowerResponse {
                    target_id: name.into(),
                    action,
                    state: TargetState::Starting,
                    message: None,
                })
            }
        }
    }

    pub async fn list_snapshots(&self, name: &str) -> BackendResult<Vec<SnapshotInfo>> {
        validate_identifier("target", name)?;
        let machines = self.status_machines().await?;
        let machine = machines
            .into_iter()
            .find(|m| m.name == name)
            .ok_or_else(|| BackendError::NotFound(format!("VM '{name}' not found")))?;
        Ok(machine
            .snapshots
            .into_iter()
            .map(|s| SnapshotInfo {
                name: if s.label.is_empty() {
                    s.id.to_string()
                } else {
                    s.label
                },
                tag: Some(s.id.to_string()),
                created_at: (s.taken > 0).then(|| s.taken.to_string()),
                automatic: false,
            })
            .collect())
    }

    pub async fn create_snapshot(
        &self,
        name: &str,
        req: &CreateSnapshotRequest,
    ) -> BackendResult<SnapshotInfo> {
        validate_identifier("target", name)?;
        validate_identifier("snapshot name", &req.name)?;
        self.ask_checked(json!({"ask": "snapshot", "name": name, "label": req.name}))
            .await?;
        Ok(SnapshotInfo {
            name: req.name.clone(),
            tag: None,
            created_at: None,
            automatic: false,
        })
    }

    pub async fn restore_snapshot(&self, name: &str, snapshot: &str) -> BackendResult<()> {
        validate_identifier("target", name)?;
        validate_identifier("snapshot", snapshot)?;
        let id = resolve_snapshot_id(&self.list_snapshots(name).await?, snapshot)?;
        self.ask_checked(json!({"ask": "revert", "name": name, "id": id}))
            .await?;
        Ok(())
    }

    pub async fn delete_target(&self, name: &str) -> BackendResult<()> {
        validate_identifier("target", name)?;
        self.ask_checked(json!({"ask": "delete", "name": name}))
            .await?;
        Ok(())
    }
}

fn resolve_snapshot_id(snaps: &[SnapshotInfo], query: &str) -> BackendResult<u64> {
    if let Ok(id) = query.parse::<u64>() {
        return Ok(id);
    }
    snaps
        .iter()
        .find(|s| s.name == query)
        .and_then(|s| s.tag.as_deref())
        .and_then(|t| t.parse::<u64>().ok())
        .ok_or_else(|| BackendError::NotFound(format!("snapshot '{query}' not found")))
}

fn pipe_machine_to_entry(m: PipeMachine) -> GuesthouseTargetEntry {
    let kind = match m.system.to_ascii_lowercase().as_str() {
        "linux" | "ubuntu" => TargetKind::Linux,
        "android" => TargetKind::Android,
        _ => TargetKind::Windows,
    };
    let state = match m.state.to_ascii_lowercase().as_str() {
        "running" => TargetState::Running,
        "off" => TargetState::Off,
        "starting" | "preparing" | "waiting" => TargetState::Starting,
        "stopping" => TargetState::Stopping,
        _ => TargetState::Unknown,
    };
    let endpoint = m
        .remote_view
        .then_some(())
        .and(m.remote_port)
        .map(|port| DisplayEndpoint {
            addr: format!("127.0.0.1:{port}"),
            lan_addr: None,
            fingerprint: None,
            state_dir: None,
            placement: Some("mirror".into()),
            relay: None,
            relay_token: None,
            relay_tls: None,
            relay_tls_fp: None,
        });
    let target = Target {
        id: m.name.clone(),
        name: m.name,
        kind,
        state,
        os: Some(kind_os(kind).into()),
        display: None,
        capabilities: vec![
            "lifecycle".into(),
            "snapshots".into(),
            "observe".into(),
            "input".into(),
            "resize".into(),
            "clipboard".into(),
        ],
        gpu_share: None,
    };
    GuesthouseTargetEntry {
        target,
        endpoint,
        allow_mcp: m.allow_mcp,
        supports_local_screen: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Mutex;

    struct MockPipe {
        seen: Mutex<Vec<Value>>,
        reply: Value,
    }

    #[async_trait]
    impl ControlPipeTransport for MockPipe {
        fn pipe_label(&self) -> String {
            "mock".into()
        }

        async fn ask(&self, request: Value) -> BackendResult<Value> {
            self.seen.lock().await.push(request);
            Ok(self.reply.clone())
        }
    }

    #[tokio::test]
    async fn parses_status_and_respects_allow_mcp() {
        let pipe = Arc::new(MockPipe {
            seen: Mutex::default(),
            reply: json!({
                "answer": "status",
                "protocol": 2,
                "machines": [
                    {"name": "win-allowed", "system": "windows", "state": "running", "allow_mcp": true},
                    {"name": "win-locked", "system": "windows", "state": "running", "allow_mcp": false}
                ],
                "cards": []
            }),
        });
        let provider = WindowsGuesthouseProvider::with_transport(pipe.clone());
        let entries = provider.list_all_targets().await.unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].allow_mcp);
        assert_eq!(entries[0].target.state, TargetState::Running);
        assert!(!entries[1].allow_mcp);
        let seen = pipe.seen.lock().await;
        assert_eq!(seen[0]["ask"], "status");
        assert_eq!(seen[0]["protocol"], 2);
    }

    #[tokio::test]
    async fn maps_mcp_screen_and_refused_errors() {
        let pipe = Arc::new(MockPipe {
            seen: Mutex::default(),
            reply: json!({"answer": "mcp_screen", "pipe": r"\\.\pipe\guesthouse-mcp-abc"}),
        });
        let provider = WindowsGuesthouseProvider::with_transport(pipe);
        assert_eq!(
            provider.mcp_screen_pipe("win").await.unwrap(),
            r"\\.\pipe\guesthouse-mcp-abc"
        );

        let refused = Arc::new(MockPipe {
            seen: Mutex::default(),
            reply: json!({"answer": "refused", "reason": "MCP control is off"}),
        });
        let err = WindowsGuesthouseProvider::with_transport(refused)
            .mcp_screen_pipe("win")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("MCP control is off"));
    }
}
