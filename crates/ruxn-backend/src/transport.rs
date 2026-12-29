//! Display observation and input transport abstraction (`DisplayTransport` + `RemotemanCtlTransport`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ruxn_api::{
    ClipboardRequest, ImageFormat, InputRequest, InputResponse, MAX_SCREENSHOT_BYTES,
    ResizeRequest, ResizeResponse, ScreenshotData, ScreenshotParams,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

use crate::{BackendError, BackendResult};

const DEFAULT_IDLE_EVICT: Duration = Duration::from_secs(300);
const RPC_TIMEOUT: Duration = Duration::from_secs(15);
/// What Guesthouse's screen helper says once the run of the machine that it was started for is over.
/// It has done nothing of the request then.
const RUN_IS_OVER: &str = "vm_not_running";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayEndpoint {
    /// How this PC reaches it.
    pub addr: String,
    /// How a person's device on the network does, when that is another address: what a link
    /// handed to a person carries.
    pub lan_addr: Option<String>,
    pub fingerprint: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub placement: Option<String>,
    pub relay: Option<String>,
    pub relay_token: Option<String>,
    pub relay_tls: Option<String>,
    pub relay_tls_fp: Option<String>,
}

impl DisplayEndpoint {
    /// Whether `other` leads to the same host: by the certificate it has, or by the address this PC
    /// or another device reaches it at.
    pub(crate) fn is_reached_by(&self, other: &Self) -> bool {
        let plain = |fp: &Option<String>| {
            let fp = fp.as_deref().unwrap_or("").replace(':', "");
            (!fp.is_empty()).then(|| fp.to_ascii_lowercase())
        };
        let same_certificate =
            plain(&self.fingerprint).is_some_and(|fp| Some(fp) == plain(&other.fingerprint));
        let same_port_here =
            loopback_port(&self.addr).is_some_and(|port| Some(port) == loopback_port(&other.addr));
        same_certificate || same_port_here || self.lan_addr.as_ref() == Some(&other.addr)
    }
}

/// The port of an address on this PC's loopback.
fn loopback_port(addr: &str) -> Option<&str> {
    let (host, port) = addr.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let here = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    here.then_some(port)
}

#[async_trait]
pub trait DisplayTransport: Send + Sync {
    async fn screenshot(&self, params: ScreenshotParams) -> BackendResult<ScreenshotData>;
    async fn input(&self, req: InputRequest) -> BackendResult<InputResponse>;
    /// The run of the machine that this leads to, in a word that no other run has. `None` where that
    /// isn't known.
    async fn run(&self) -> BackendResult<Option<String>> {
        Ok(None)
    }
    /// Input for that run alone. If this leads to another one by now, nothing is sent.
    async fn input_for(
        &self,
        run: Option<&str>,
        req: InputRequest,
    ) -> BackendResult<InputResponse> {
        if self.run().await?.as_deref() != run {
            return Err(another_run());
        }
        self.input(req).await
    }
    async fn resize(&self, req: ResizeRequest) -> BackendResult<ResizeResponse>;
    async fn clipboard(&self, req: ClipboardRequest) -> BackendResult<()>;
    async fn status(&self) -> BackendResult<Value>;
    async fn close(&self);
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    async fn remove(mut self) {
        let _ = tokio::fs::remove_file(&self.path).await;
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

struct ChildProcess {
    child: Option<Child>,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: AtomicU64,
    last_used: Instant,
    pending_cleanup: Option<PathBuf>,
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        let cleanup = self.pending_cleanup.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    if let Some(path) = cleanup {
                        let _ = tokio::fs::remove_file(path).await;
                    }
                });
            } else if let Some(path) = cleanup {
                let _ = std::fs::remove_file(path);
            }
        } else if let Some(path) = cleanup {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub struct RemotemanCtlTransport {
    ctl_bin: PathBuf,
    endpoint: DisplayEndpoint,
    proc: Mutex<Option<ChildProcess>>,
}

impl RemotemanCtlTransport {
    pub fn new(ctl_bin: PathBuf, endpoint: DisplayEndpoint) -> Self {
        Self {
            ctl_bin,
            endpoint,
            proc: Mutex::new(None),
        }
    }

    async fn call(&self, op: &str, payload: Value) -> BackendResult<Value> {
        self.call_with_cleanup(op, payload, None).await
    }

    async fn call_with_cleanup(
        &self,
        op: &str,
        mut payload: Value,
        cleanup_on_abort: Option<PathBuf>,
    ) -> BackendResult<Value> {
        let mut guard = self.proc.lock().await;
        if guard.is_none() {
            let spawned = spawn_and_connect(&self.ctl_bin, &self.endpoint).await?;
            *guard = Some(spawned);
        }
        let mut child = guard
            .take()
            .ok_or_else(|| BackendError::Transport("remoteman-ctl not connected".into()))?;
        child.pending_cleanup = cleanup_on_abort;
        match send_rpc(&mut child, op, &mut payload).await {
            Ok(v) => {
                child.pending_cleanup = None;
                child.last_used = Instant::now();
                *guard = Some(child);
                Ok(v)
            }
            Err(err) => {
                // Broken child process is dropped here so next request reconnects cleanly.
                Err(err)
            }
        }
    }

    async fn is_idle_expired(&self, ttl: Duration) -> bool {
        let guard = self.proc.lock().await;
        guard.as_ref().is_some_and(|c| c.last_used.elapsed() > ttl)
    }
}

async fn spawn_and_connect(ctl_bin: &Path, ep: &DisplayEndpoint) -> BackendResult<ChildProcess> {
    let mut cmd = Command::new(ctl_bin);
    if let Some(state_dir) = &ep.state_dir {
        cmd.arg("--state").arg(state_dir);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| BackendError::Transport(format!("spawn {}: {e}", ctl_bin.display())))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| BackendError::Transport("missing stdin pipe".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| BackendError::Transport("missing stdout pipe".into()))?;

    let mut proc = ChildProcess {
        child: Some(child),
        stdin,
        stdout: BufReader::new(stdout),
        next_id: AtomicU64::new(1),
        last_used: Instant::now(),
        pending_cleanup: None,
    };
    let mut connect_payload = json!({
        "addr": ep.addr,
        "width": 1280,
        "height": 800,
        "scale": 1.0,
        "refresh": 60,
        "placement": ep.placement.as_deref().unwrap_or("extend"),
    });
    if let Some(fp) = &ep.fingerprint {
        connect_payload["fingerprint"] = Value::String(fp.clone());
    }
    if let Some(relay) = &ep.relay {
        connect_payload["relay"] = Value::String(relay.clone());
    }
    if let Some(token) = &ep.relay_token {
        connect_payload["relay_token"] = Value::String(token.clone());
    }
    if let Some(relay_tls) = &ep.relay_tls {
        connect_payload["relay_tls"] = Value::String(relay_tls.clone());
    }
    if let Some(relay_tls_fp) = &ep.relay_tls_fp {
        connect_payload["relay_tls_fp"] = Value::String(relay_tls_fp.clone());
    }
    send_rpc(&mut proc, "connect", &mut connect_payload).await?;
    Ok(proc)
}

async fn send_rpc(child: &mut ChildProcess, op: &str, payload: &mut Value) -> BackendResult<Value> {
    let id = child.next_id.fetch_add(1, Ordering::Relaxed);
    let obj = payload
        .as_object_mut()
        .ok_or_else(|| BackendError::InvalidInput("rpc payload must be object".into()))?;
    obj.insert("id".into(), json!(id));
    obj.insert("op".into(), json!(op));
    let mut line = serde_json::to_vec(payload)
        .map_err(|e| BackendError::Transport(format!("serialize rpc: {e}")))?;
    line.push(b'\n');

    tokio::time::timeout(RPC_TIMEOUT, async {
        child.stdin.write_all(&line).await?;
        child.stdin.flush().await
    })
    .await
    .map_err(|_| BackendError::Timeout(format!("remoteman-ctl '{op}' write timed out")))?
    .map_err(|e| BackendError::Transport(format!("write to remoteman-ctl: {e}")))?;

    let mut resp_line = String::new();
    let n = tokio::time::timeout(RPC_TIMEOUT, child.stdout.read_line(&mut resp_line))
        .await
        .map_err(|_| BackendError::Timeout(format!("remoteman-ctl '{op}' timed out")))?
        .map_err(|e| BackendError::Transport(format!("read from remoteman-ctl: {e}")))?;
    if n == 0 {
        return Err(BackendError::Transport(
            "remoteman-ctl closed stdout unexpectedly".into(),
        ));
    }
    let val: Value = serde_json::from_str(&resp_line)
        .map_err(|e| BackendError::Transport(format!("bad json from remoteman-ctl: {e}")))?;
    if val.get("ok").and_then(Value::as_bool) != Some(true) {
        let code = val.get("code").and_then(Value::as_str).unwrap_or("error");
        let msg = val
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown rpc error");
        return Err(map_rpc_error(code, msg));
    }
    Ok(val)
}

pub(crate) fn another_run() -> BackendError {
    BackendError::Conflict(
        "The machine was turned off or started again since. Nothing was sent.".into(),
    )
}

pub(crate) fn map_rpc_error(code: &str, msg: &str) -> BackendError {
    match code {
        "pairing_required" | RUN_IS_OVER => BackendError::Conflict(msg.to_owned()),
        "permission_denied" => BackendError::Forbidden(msg.to_owned()),
        "timeout" => BackendError::Timeout(msg.to_owned()),
        "invalid_argument" => BackendError::InvalidInput(msg.to_owned()),
        "unsupported" | "not_supported" => BackendError::NotSupported(msg.to_owned()),
        _ => BackendError::Transport(format!("{code}: {msg}")),
    }
}

pub(crate) async fn read_screenshot_response(
    val: Value,
    ctl_fmt: ImageFormat,
    bytes_res: Option<std::io::Result<Vec<u8>>>,
) -> BackendResult<ScreenshotData> {
    let bytes = if let Some(b64) = val.get("data").and_then(Value::as_str) {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| BackendError::Transport(format!("decode screenshot base64: {e}")))?
    } else if let Some(res) = bytes_res {
        res.map_err(|e| BackendError::Transport(format!("read screenshot temp file: {e}")))?
    } else {
        return Err(BackendError::Transport(
            "screenshot response contained neither data nor out_path file".into(),
        ));
    };
    if bytes.len() > MAX_SCREENSHOT_BYTES {
        return Err(BackendError::Transport(format!(
            "screenshot {} bytes exceeds {MAX_SCREENSHOT_BYTES} limit",
            bytes.len()
        )));
    }
    let fmt = match val.get("format").and_then(Value::as_str) {
        Some("png") => ImageFormat::Png,
        Some("jpeg") | Some("jpg") => ImageFormat::Jpeg,
        Some("webp") => ImageFormat::Webp,
        _ => ctl_fmt,
    };
    Ok(ScreenshotData {
        bytes,
        format: fmt,
        width: val.get("width").and_then(Value::as_u64).unwrap_or(0) as u32,
        height: val.get("height").and_then(Value::as_u64).unwrap_or(0) as u32,
        frame_number: val
            .get("frame_number")
            .and_then(Value::as_u64)
            .map(|n| n as u32),
        capture_us: val.get("capture_us").and_then(Value::as_u64),
    })
}

#[async_trait]
impl DisplayTransport for RemotemanCtlTransport {
    async fn screenshot(&self, params: ScreenshotParams) -> BackendResult<ScreenshotData> {
        // `remoteman-ctl` outputs jpeg or png; treat webp request on local as jpeg fallback.
        let ctl_fmt = match params.format {
            ImageFormat::Png => ImageFormat::Png,
            ImageFormat::Jpeg | ImageFormat::Webp => ImageFormat::Jpeg,
        };
        let tmp_guard = TempFileGuard::new(std::env::temp_dir().join(format!(
            "ruxn-mcp-shot-{}.{}",
            uuid::Uuid::new_v4(),
            ctl_fmt.as_str()
        )));
        let payload = json!({
            "format": ctl_fmt.as_str(),
            "quality": params.quality.unwrap_or(80),
            "max_width": params.max_width.unwrap_or(1280),
            "out_path": tmp_guard.path().to_string_lossy(),
        });
        let val = self
            .call_with_cleanup("screenshot", payload, Some(tmp_guard.path().to_path_buf()))
            .await?;
        let bytes_res = tokio::fs::read(tmp_guard.path()).await;
        tmp_guard.remove().await;
        read_screenshot_response(val, ctl_fmt, Some(bytes_res)).await
    }

    async fn input(&self, req: InputRequest) -> BackendResult<InputResponse> {
        let payload = serde_json::to_value(&req)
            .map_err(|e| BackendError::InvalidInput(format!("serialize input: {e}")))?;
        let val = self.call("input", payload).await?;
        let dispatched = val.get("dispatched").and_then(Value::as_u64).unwrap_or(0) as usize;
        Ok(InputResponse { dispatched })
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
        let mut guard = self.proc.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = send_rpc(&mut child, "disconnect", &mut json!({})).await;
        }
    }
}

/// Pool of persistent `DisplayTransport` instances keyed by target ID with idle eviction.
pub struct TransportPool {
    ctl_bin: Option<PathBuf>,
    entries: Mutex<HashMap<String, Arc<RemotemanCtlTransport>>>,
    idle_ttl: Duration,
}

impl TransportPool {
    pub fn new(ctl_bin: Option<PathBuf>) -> Self {
        Self {
            ctl_bin,
            entries: Mutex::new(HashMap::new()),
            idle_ttl: DEFAULT_IDLE_EVICT,
        }
    }

    pub fn ctl_bin(&self) -> Option<&Path> {
        self.ctl_bin.as_deref()
    }

    /// The connection to `endpoint` kept for `target_id`. One that leads elsewhere, as the id or its
    /// address is another machine's by now, is closed and replaced.
    pub async fn get_or_create(
        &self,
        target_id: &str,
        endpoint: DisplayEndpoint,
    ) -> BackendResult<Arc<dyn DisplayTransport>> {
        let ctl = self.ctl_bin.as_ref().ok_or_else(|| {
            BackendError::NotSupported(
                "remoteman-ctl binary not found (set REMOTEMAN_CTL_BIN or install on PATH)".into(),
            )
        })?;
        // Another device's way there is not this connection's, and may change without it.
        let endpoint = DisplayEndpoint {
            lan_addr: None,
            ..endpoint
        };
        let (transport, old) = {
            let mut guard = self.entries.lock().await;
            if let Some(existing) = guard.get(target_id)
                && existing.endpoint == endpoint
            {
                return Ok(existing.clone());
            }
            let transport = Arc::new(RemotemanCtlTransport::new(ctl.clone(), endpoint));
            let old = guard.insert(target_id.to_owned(), transport.clone());
            (transport, old)
        };
        if let Some(old) = old {
            old.close().await;
        }
        Ok(transport)
    }

    pub async fn evict(&self, target_id: &str) {
        let removed = self.entries.lock().await.remove(target_id);
        if let Some(t) = removed {
            t.close().await;
        }
    }

    pub async fn reap_idle(&self) {
        let candidates: Vec<(String, Arc<RemotemanCtlTransport>)> = {
            self.entries
                .lock()
                .await
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        for (id, t) in candidates {
            if t.is_idle_expired(self.idle_ttl).await {
                self.evict(&id).await;
            }
        }
    }
}

pub fn discover_remoteman_ctl() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("REMOTEMAN_CTL_BIN").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(p);
        if is_executable_file(&path) {
            return Some(path);
        }
    }
    if let Some(found) = discover_bundled_binary("remoteman-ctl") {
        return Some(found);
    }
    if let Some(found) = which_in_path("remoteman-ctl") {
        return Some(found);
    }
    if let Some(rm) = which_in_path("remoteman")
        && let Some(dir) = rm.parent()
    {
        let sibling = dir.join(bin_name("remoteman-ctl"));
        if is_executable_file(&sibling) {
            return Some(sibling);
        }
    }
    #[cfg(windows)]
    if let Some(pf) = std::env::var_os("ProgramFiles").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(pf)
            .join("Guesthouse")
            .join(bin_name("remoteman-ctl"));
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    for rel in [
        ".local/bin/remoteman-ctl",
        ".cache/remoteman-ctl/target/release/remoteman-ctl",
        ".cache/remoteman-ctl/target/debug/remoteman-ctl",
    ] {
        let candidate = home.join(rel);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Returns `true` when `path` resolves to a regular file executable by the current process.
/// On Unix, verifies regular-file metadata (following symlinks, rejecting directories), at least
/// one execute permission bit, and effective `X_OK` permission via POSIX `access(2)`.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        const X_OK: std::ffi::c_int = 1;
        unsafe extern "C" {
            fn access(path: *const std::ffi::c_char, amode: std::ffi::c_int) -> std::ffi::c_int;
        }
        unsafe { access(c_path.as_ptr(), X_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(crate) fn discover_bundled_binary(base: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    discover_bundled_binary_from(&exe, base)
}

pub(crate) fn discover_bundled_binary_from(exe: &Path, base: &str) -> Option<PathBuf> {
    let resolved = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let dir = resolved.parent()?;
    let file = bin_name(base);
    let sibling = dir.join(&file);
    if is_executable_file(&sibling) {
        return Some(sibling);
    }
    #[cfg(target_os = "macos")]
    if let Some(helpers) = dir
        .parent()
        .map(|contents| contents.join("Helpers").join(&file))
        && is_executable_file(&helpers)
    {
        return Some(helpers);
    }
    None
}

/// Probes macOS `Guesthouse.app/Contents/Helpers/<base>` in `/Applications` then `~/Applications`.
/// Returns `None` on non-macOS targets.
pub(crate) fn discover_app_helper(base: &str) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let user_helpers = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("Applications/Guesthouse.app/Contents/Helpers"));
        discover_app_helper_in(
            base,
            Path::new("/Applications/Guesthouse.app/Contents/Helpers"),
            user_helpers.as_deref(),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = base;
        None
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn discover_app_helper_in(
    base: &str,
    system_helpers: &Path,
    user_helpers: Option<&Path>,
) -> Option<PathBuf> {
    let file = bin_name(base);
    let system_candidate = system_helpers.join(&file);
    if is_executable_file(&system_candidate) {
        return Some(system_candidate);
    }
    if let Some(dir) = user_helpers {
        let user_candidate = dir.join(&file);
        if is_executable_file(&user_candidate) {
            return Some(user_candidate);
        }
    }
    None
}

pub fn which_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let file_name = bin_name(name);
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(&file_name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn bin_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn cancelled_remoteman_ctl_resize_drops_child_so_next_calls_never_read_stale_response() {
        let dir = tempfile::tempdir().unwrap();
        let started_800 = dir.path().join("started_800");
        let mock_ctl = dir.path().join("remoteman-ctl");
        let script = format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"op":"connect"'*)
      printf '{{"id":%s,"ok":true,"connected":true}}\n' "${{id:-1}}"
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
        std::fs::write(&mock_ctl, script).unwrap();
        std::fs::set_permissions(&mock_ctl, std::fs::Permissions::from_mode(0o755)).unwrap();

        let transport = Arc::new(RemotemanCtlTransport::new(
            mock_ctl,
            DisplayEndpoint {
                addr: "127.0.0.1:7791".into(),
                lan_addr: None,
                fingerprint: None,
                state_dir: None,
                placement: None,
                relay: None,
                relay_token: None,
                relay_tls: None,
                relay_tls_fp: None,
            },
        ));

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
                "mock remoteman-ctl never received resize(800)"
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

    #[tokio::test]
    async fn cancelled_remoteman_ctl_screenshot_removes_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let out_path_record = dir.path().join("out_path.txt");
        let mock_ctl = dir.path().join("remoteman-ctl");
        let script = format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"op":"connect"'*)
      printf '{{"id":%s,"ok":true,"connected":true}}\n' "${{id:-1}}"
      ;;
    *'"op":"screenshot"'*)
      out_path=$(printf '%s\n' "$line" | sed -n 's/.*"out_path":"\([^"]*\)".*/\1/p')
      printf 'FAKE-JPEG-DATA' > "$out_path"
      printf '%s\n' "$out_path" > "{record}.tmp"
      mv "{record}.tmp" "{record}"
      sleep 2 </dev/null >/dev/null 2>&1
      printf '{{"id":%s,"ok":true,"format":"jpeg","width":640,"height":480}}\n' "${{id:-1}}"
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
            record = out_path_record.display(),
        );
        std::fs::write(&mock_ctl, script).unwrap();
        std::fs::set_permissions(&mock_ctl, std::fs::Permissions::from_mode(0o755)).unwrap();

        let transport = Arc::new(RemotemanCtlTransport::new(
            mock_ctl,
            DisplayEndpoint {
                addr: "127.0.0.1:7791".into(),
                lan_addr: None,
                fingerprint: None,
                state_dir: None,
                placement: None,
                relay: None,
                relay_token: None,
                relay_tls: None,
                relay_tls_fp: None,
            },
        ));

        let t_cancel = transport.clone();
        let shot_task = tokio::spawn(async move {
            t_cancel
                .screenshot(ScreenshotParams {
                    format: ImageFormat::Jpeg,
                    quality: Some(80),
                    max_width: Some(640),
                })
                .await
        });

        let wait_start = Instant::now();
        while !out_path_record.exists() {
            assert!(
                wait_start.elapsed() < Duration::from_secs(3),
                "mock remoteman-ctl never wrote screenshot temp file"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let out_path = PathBuf::from(std::fs::read_to_string(&out_path_record).unwrap().trim());
        assert!(
            out_path.exists(),
            "expected mock screenshot file to exist before cancellation: {}",
            out_path.display()
        );
        assert!(!shot_task.is_finished());

        shot_task.abort();
        assert!(shot_task.await.unwrap_err().is_cancelled());

        assert!(
            !out_path.exists(),
            "temp screenshot file must be deleted when screenshot future is cancelled: {}",
            out_path.display()
        );

        transport.close().await;
    }

    fn write_exec_stub(path: &Path, body: &[u8]) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn discover_bundled_binary_follows_symlinks_for_vm_and_lens() {
        let tmp = tempfile::tempdir().unwrap();
        let app_bin_dir = tmp.path().join("Guesthouse.app/Contents/MacOS");
        let link_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&app_bin_dir).unwrap();
        std::fs::create_dir_all(&link_dir).unwrap();

        let real_exe = app_bin_dir.join("ruxn-mcp");
        let sibling_vm = app_bin_dir.join("guesthouse-vm");
        let sibling_lens = app_bin_dir.join("lens");
        write_exec_stub(&real_exe, b"bin");
        // Mode 0644 sibling files must not be discovered as executables.
        std::fs::write(&sibling_vm, b"vm").unwrap();
        std::fs::write(&sibling_lens, b"lens").unwrap();
        let symlink = link_dir.join("ruxn-mcp");
        std::os::unix::fs::symlink(&real_exe, &symlink).unwrap();
        assert!(discover_bundled_binary_from(&symlink, "guesthouse-vm").is_none());
        assert!(discover_bundled_binary_from(&symlink, "lens").is_none());

        write_exec_stub(&sibling_vm, b"vm");
        write_exec_stub(&sibling_lens, b"lens");

        assert_eq!(
            discover_bundled_binary_from(&symlink, "guesthouse-vm").unwrap(),
            std::fs::canonicalize(&sibling_vm).unwrap()
        );
        assert_eq!(
            discover_bundled_binary_from(&symlink, "lens").unwrap(),
            std::fs::canonicalize(&sibling_lens).unwrap()
        );

        #[cfg(target_os = "macos")]
        {
            std::fs::remove_file(&sibling_vm).unwrap();
            std::fs::remove_file(&sibling_lens).unwrap();
            let helpers = tmp.path().join("Guesthouse.app/Contents/Helpers");
            std::fs::create_dir_all(&helpers).unwrap();
            let helper_vm = helpers.join("guesthouse-vm");
            let helper_lens = helpers.join("lens");
            write_exec_stub(&helper_vm, b"vm");
            write_exec_stub(&helper_lens, b"lens");
            assert_eq!(
                discover_bundled_binary_from(&symlink, "guesthouse-vm").unwrap(),
                std::fs::canonicalize(&helper_vm).unwrap()
            );
            assert_eq!(
                discover_bundled_binary_from(&symlink, "lens").unwrap(),
                std::fs::canonicalize(&helper_lens).unwrap()
            );
        }
    }

    #[test]
    fn discover_app_helper_prefers_system_then_user_helpers_and_skips_non_executables() {
        let tmp = tempfile::tempdir().unwrap();
        let sys_helpers = tmp.path().join("sys/Guesthouse.app/Contents/Helpers");
        let usr_helpers = tmp.path().join("usr/Guesthouse.app/Contents/Helpers");
        std::fs::create_dir_all(&sys_helpers).unwrap();
        std::fs::create_dir_all(&usr_helpers).unwrap();

        assert!(discover_app_helper_in("lens", &sys_helpers, Some(&usr_helpers)).is_none());

        let usr_lens = usr_helpers.join("lens");
        write_exec_stub(&usr_lens, b"user");
        assert_eq!(
            discover_app_helper_in("lens", &sys_helpers, Some(&usr_helpers)),
            Some(usr_lens.clone())
        );

        // A non-executable (0644) or owner-unexecutable (0601) system helper must not shadow
        // a working executable user helper.
        let sys_lens = sys_helpers.join("lens");
        std::fs::write(&sys_lens, b"sys").unwrap();
        std::fs::set_permissions(&sys_lens, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            discover_app_helper_in("lens", &sys_helpers, Some(&usr_helpers)),
            Some(usr_lens.clone())
        );
        std::fs::set_permissions(&sys_lens, std::fs::Permissions::from_mode(0o601)).unwrap();
        assert_eq!(
            discover_app_helper_in("lens", &sys_helpers, Some(&usr_helpers)),
            Some(usr_lens)
        );

        std::fs::set_permissions(&sys_lens, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            discover_app_helper_in("lens", &sys_helpers, Some(&usr_helpers)),
            Some(sys_lens)
        );
    }
}
