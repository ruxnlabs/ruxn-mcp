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
use crate::providers::pairing::Waiting;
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

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WindowsShareInfo {
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub pairing: bool,
    #[serde(default)]
    pub pending: Option<Waiting>,
    #[serde(default)]
    pub closed_reason: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Best-effort LAN IPv4 address of this PC via the OS routing table (no packet sent).
pub fn lan_address() -> Option<std::net::IpAddr> {
    use std::net::{Ipv4Addr, UdpSocket};
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 80)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

fn format_host_port(ip: std::net::IpAddr, port: u16) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

fn parse_share_answer(val: Value) -> BackendResult<WindowsShareInfo> {
    if val.get("answer").and_then(Value::as_str) != Some("share") {
        return Err(BackendError::Provider(
            "unexpected response to remote view request".into(),
        ));
    }
    let info = val.get("info").cloned().unwrap_or_else(|| json!({}));
    serde_json::from_value(info)
        .map_err(|e| BackendError::Transport(format!("parse remote view info: {e}")))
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

    pub async fn remote_view(&self, name: &str) -> BackendResult<WindowsShareInfo> {
        validate_identifier("target", name)?;
        let val = self
            .ask_checked(json!({"ask": "remote_view", "name": name}))
            .await?;
        parse_share_answer(val)
    }

    pub async fn open_pairing(&self, name: &str, seconds: u64) -> BackendResult<WindowsShareInfo> {
        validate_identifier("target", name)?;
        let secs = seconds.clamp(1, u32::MAX as u64) as u32;
        let val = self
            .ask_checked(json!({
                "ask": "share",
                "name": name,
                "pairing": true,
                "pairing_seconds": secs
            }))
            .await?;
        parse_share_answer(val)
    }

    pub async fn pair_accept(&self, name: &str) -> BackendResult<WindowsShareInfo> {
        validate_identifier("target", name)?;
        let val = self
            .ask_checked(json!({"ask": "pair_accept", "name": name}))
            .await?;
        parse_share_answer(val)
    }

    pub async fn pair_decline(&self, name: &str) -> BackendResult<WindowsShareInfo> {
        validate_identifier("target", name)?;
        let val = self
            .ask_checked(json!({"ask": "pair_decline", "name": name}))
            .await?;
        parse_share_answer(val)
    }

    pub async fn pair_close(&self, name: &str) -> BackendResult<WindowsShareInfo> {
        validate_identifier("target", name)?;
        let val = self
            .ask_checked(json!({"ask": "pair_close", "name": name}))
            .await?;
        parse_share_answer(val)
    }
}

/// Fills a Windows VM's `DisplayEndpoint` with the guest host's fingerprint and this PC's LAN
/// address so `human_takeover` produces a link another device on the network can verify and reach.
pub fn enrich_windows_endpoint(
    ep: &mut DisplayEndpoint,
    info: Option<&WindowsShareInfo>,
    lan_ip: Option<std::net::IpAddr>,
) {
    if let Some(fp) = info
        .and_then(|s| s.fingerprint.as_deref())
        .filter(|s| !s.is_empty())
    {
        ep.fingerprint = Some(fp.to_owned());
    }
    let port = info
        .and_then(|s| s.port)
        .or_else(|| ep.addr.rsplit_once(':').and_then(|(_, p)| p.parse().ok()));
    if ep.lan_addr.is_none()
        && let (Some(ip), Some(port)) = (lan_ip, port)
    {
        ep.lan_addr = Some(format_host_port(ip, port));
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

    #[tokio::test]
    async fn remote_view_and_pairing_commands_parse_share_info() {
        let pipe = Arc::new(MockPipe {
            seen: Mutex::default(),
            reply: json!({
                "answer": "share",
                "info": {
                    "machine": "win11",
                    "state": "listening",
                    "port": 7792,
                    "fingerprint": "abcdef0123456789",
                    "pairing": true,
                    "pending": {
                        "name": "Pixel",
                        "fingerprint": "112233",
                        "code": "123 456",
                        "seconds": 55
                    },
                    "closed_reason": null,
                    "reason": null
                }
            }),
        });
        let provider = WindowsGuesthouseProvider::with_transport(pipe.clone());
        let info = provider.open_pairing("win11", 300).await.unwrap();
        assert_eq!(info.port, Some(7792));
        assert_eq!(info.fingerprint.as_deref(), Some("abcdef0123456789"));
        assert!(info.pairing);
        assert_eq!(info.pending.as_ref().unwrap().code, "123 456");

        let mut ep = DisplayEndpoint {
            addr: "127.0.0.1:7792".into(),
            lan_addr: None,
            fingerprint: None,
            state_dir: None,
            placement: Some("mirror".into()),
            relay: None,
            relay_token: None,
            relay_tls: None,
            relay_tls_fp: None,
        };
        enrich_windows_endpoint(
            &mut ep,
            Some(&info),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                192, 168, 1, 20,
            ))),
        );
        assert_eq!(ep.lan_addr.as_deref(), Some("192.168.1.20:7792"));
        assert_eq!(ep.fingerprint.as_deref(), Some("abcdef0123456789"));

        let seen = pipe.seen.lock().await;
        assert_eq!(seen[0]["ask"], "share");
        assert_eq!(seen[0]["pairing"], true);
        assert_eq!(seen[0]["pairing_seconds"], 300);
    }
}
