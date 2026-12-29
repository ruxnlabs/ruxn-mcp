//! Guesthouse VM provider (standalone lifecycle on Linux/macOS + metadata discovery for auto-linking).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

use ruxn_api::{
    CreateSnapshotRequest, GpuShareResponse, PowerAction, PowerResponse, SnapshotInfo, Target,
    TargetState, validate_identifier,
};
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::leases::default_folder;
use crate::providers::guesthouse_agent::{
    DEFAULT_CANCEL_GRACE, DEFAULT_OUTER_GRACE, DEFAULT_UPLOAD_CANCEL_GRACE,
};
#[cfg(not(target_os = "macos"))]
use crate::providers::guesthouse_parse::parse_share_output;
use crate::providers::guesthouse_parse::{
    GuesthouseMachineMeta, GuesthouseTargetEntry, kind_os, parse_list_json_output,
    parse_list_output, parse_snapshots_json_output, parse_snapshots_output, read_machine_meta,
};
use crate::transport::{
    DisplayEndpoint, discover_app_helper, discover_bundled_binary, is_executable_file,
    which_in_path,
};
use crate::{BackendError, BackendResult};

#[derive(Debug, Clone)]
pub struct GuesthouseProvider {
    pub vm_bin: Option<PathBuf>,
    pub machines_dir: Option<PathBuf>,
    /// Where it is noted when copies are to be removed. Without it there are none with a deadline.
    pub copies_dir: Option<PathBuf>,
    pub agent_outer_grace: Duration,
    pub agent_cancel_grace: Duration,
    pub agent_upload_cancel_grace: Duration,
}

impl GuesthouseProvider {
    pub fn discover() -> Self {
        Self {
            vm_bin: discover_guesthouse_vm(),
            machines_dir: default_machines_dir(),
            copies_dir: default_folder(),
            agent_outer_grace: DEFAULT_OUTER_GRACE,
            agent_cancel_grace: DEFAULT_CANCEL_GRACE,
            agent_upload_cancel_grace: DEFAULT_UPLOAD_CANCEL_GRACE,
        }
    }

    pub fn with_paths(vm_bin: Option<PathBuf>, machines_dir: Option<PathBuf>) -> Self {
        Self {
            vm_bin,
            machines_dir,
            copies_dir: None,
            agent_outer_grace: DEFAULT_OUTER_GRACE,
            agent_cancel_grace: DEFAULT_CANCEL_GRACE,
            agent_upload_cancel_grace: DEFAULT_UPLOAD_CANCEL_GRACE,
        }
    }

    pub fn with_copies_dir(mut self, folder: PathBuf) -> Self {
        self.copies_dir = Some(folder);
        self
    }

    pub fn with_agent_timeouts(mut self, outer_grace: Duration, cancel_grace: Duration) -> Self {
        self.agent_outer_grace = outer_grace;
        self.agent_cancel_grace = cancel_grace;
        self.agent_upload_cancel_grace = cancel_grace;
        self
    }

    pub fn has_lifecycle(&self) -> bool {
        self.vm_bin.is_some()
    }

    pub fn discover_metadata(&self) -> BTreeMap<String, GuesthouseMachineMeta> {
        discover_metadata_in(self.machines_dir.as_deref())
    }

    pub async fn list_all_targets(&self) -> BackendResult<Vec<GuesthouseTargetEntry>> {
        self.list_all_targets_opt_deadline(None).await
    }

    pub async fn list_all_targets_within(
        &self,
        deadline: std::time::Instant,
    ) -> BackendResult<Vec<GuesthouseTargetEntry>> {
        self.list_all_targets_opt_deadline(Some(deadline)).await
    }

    async fn list_all_targets_opt_deadline(
        &self,
        deadline: Option<std::time::Instant>,
    ) -> BackendResult<Vec<GuesthouseTargetEntry>> {
        let meta_map = match deadline {
            Some(dl) => {
                let remaining = remaining_until_deadline(dl)?;
                let machines_dir = self.machines_dir.clone();
                tokio::time::timeout(
                    remaining,
                    tokio::task::spawn_blocking(move || {
                        discover_metadata_in(machines_dir.as_deref())
                    }),
                )
                .await
                .map_err(|_| {
                    BackendError::Timeout("guesthouse metadata discovery timed out".into())
                })?
                .map_err(|_| {
                    BackendError::Provider("guesthouse metadata discovery task failed".into())
                })?
            }
            None => self.discover_metadata(),
        };
        if let Some(bin) = &self.vm_bin {
            let json_res = match deadline {
                Some(dl) => {
                    let remaining = remaining_until_deadline(dl)?;
                    ask_cli_bounded(remaining, bin, &["list", "--json"]).await
                }
                None => ask_cli(bin, &["list", "--json"]).await,
            };
            match json_res {
                Ok(json_out) => {
                    if let Some(entries) = parse_list_json_output(&json_out, &meta_map) {
                        return Ok(entries);
                    }
                }
                Err(failure) if failure.timed_out => {
                    return Err(BackendError::Timeout("guesthouse-vm list timed out".into()));
                }
                Err(_) => {}
            }
            let out = match deadline {
                Some(dl) => {
                    let remaining = remaining_until_deadline(dl)?;
                    ask_cli_bounded(remaining, bin, &["list"])
                        .await
                        .map_err(|failure| failure.into_error("list"))?
                }
                None => run_cli(bin, &["list"]).await?,
            };
            let entries = parse_list_output(&out, &meta_map)
                .into_iter()
                .map(|(target, endpoint)| {
                    let meta = meta_map.get(&target.id);
                    let allow_mcp = meta.is_some_and(|m| m.allow_mcp);
                    let allow_mcp_exec = meta.is_some_and(|m| m.allow_mcp_exec);
                    let allow_mcp_admin = meta.is_some_and(|m| m.allow_mcp_admin);
                    let allow_mcp_lens = meta.and_then(|m| m.allow_mcp_lens);
                    let mcp_folders = meta.map(|m| m.mcp_folders.clone()).unwrap_or_default();
                    let lens_machine_id = (!target.id.is_empty()).then(|| target.id.clone());
                    GuesthouseTargetEntry {
                        target,
                        endpoint,
                        allow_mcp,
                        allow_mcp_exec,
                        allow_mcp_admin,
                        allow_mcp_lens,
                        lens_machine_id,
                        mcp_folders,
                        supports_local_screen: true,
                    }
                })
                .collect();
            return Ok(entries);
        }

        // Metadata-only discovery (e.g. older Mac bundle without CLI): include every machine so
        // callers see locked VMs too (for ambiguity checks and closed-view blocking).
        let mut out = Vec::new();
        for meta in meta_map.into_values() {
            let endpoint = meta.remote_view_port.map(|port| DisplayEndpoint {
                addr: format!("127.0.0.1:{port}"),
                lan_addr: None,
                fingerprint: meta.remote_view_fingerprint.clone(),
                state_dir: None,
                placement: Some("mirror".into()),
                relay: None,
                relay_token: None,
                relay_tls: None,
                relay_tls_fp: None,
            });
            let mut caps = Vec::new();
            if endpoint.is_some() {
                caps.extend([
                    "observe".into(),
                    "input".into(),
                    "resize".into(),
                    "clipboard".into(),
                    "stream_token".into(),
                ]);
            }
            let lens_machine_id = (!meta.id.is_empty()).then(|| meta.id.clone());
            out.push(GuesthouseTargetEntry {
                target: Target {
                    id: meta.id,
                    name: meta.name,
                    kind: meta.kind,
                    state: TargetState::Unknown,
                    os: Some(kind_os(meta.kind).into()),
                    display: None,
                    capabilities: caps,
                    mcp_folders: Vec::new(),
                    gpu_share: None,
                },
                endpoint,
                allow_mcp: meta.allow_mcp,
                allow_mcp_exec: meta.allow_mcp_exec,
                allow_mcp_admin: meta.allow_mcp_admin,
                allow_mcp_lens: meta.allow_mcp_lens,
                lens_machine_id,
                mcp_folders: meta.mcp_folders,
                supports_local_screen: false,
            });
        }
        Ok(out)
    }

    pub async fn list_targets(&self) -> BackendResult<Vec<(Target, Option<DisplayEndpoint>)>> {
        let all = self.list_all_targets().await?;
        Ok(all
            .into_iter()
            .filter(|e| e.allow_mcp)
            .map(|e| (e.target, e.endpoint))
            .collect())
    }

    pub async fn power(&self, id: &str, action: PowerAction) -> BackendResult<PowerResponse> {
        let bin = self.require_cli()?;
        validate_identifier("target", id)?;
        match action {
            PowerAction::Start => {
                run_cli(bin, &["start", id]).await?;
                Ok(PowerResponse {
                    target_id: id.into(),
                    action,
                    state: TargetState::Running,
                    message: None,
                })
            }
            PowerAction::Stop => {
                run_cli(bin, &["stop", id]).await?;
                Ok(PowerResponse {
                    target_id: id.into(),
                    action,
                    state: TargetState::Off,
                    message: None,
                })
            }
            PowerAction::Off => {
                run_cli(bin, &["off", id]).await?;
                Ok(PowerResponse {
                    target_id: id.into(),
                    action,
                    state: TargetState::Off,
                    message: None,
                })
            }
            PowerAction::Reset => {
                run_cli(bin, &["off", id]).await?;
                run_cli(bin, &["start", id]).await?;
                Ok(PowerResponse {
                    target_id: id.into(),
                    action,
                    state: TargetState::Running,
                    message: None,
                })
            }
        }
    }

    pub async fn list_snapshots(&self, id: &str) -> BackendResult<Vec<SnapshotInfo>> {
        let bin = self.require_cli()?;
        validate_identifier("target", id)?;
        if let Ok(json_out) = ask_cli(bin, &["snapshots", id, "--json"]).await
            && let Some(snaps) = parse_snapshots_json_output(&json_out)
        {
            return Ok(snaps);
        }
        let out = run_cli(bin, &["snapshots", id]).await?;
        Ok(parse_snapshots_output(&out))
    }

    pub async fn create_snapshot(
        &self,
        id: &str,
        req: &CreateSnapshotRequest,
    ) -> BackendResult<SnapshotInfo> {
        let bin = self.require_cli()?;
        validate_identifier("target", id)?;
        validate_identifier("snapshot name", &req.name)?;
        run_cli(bin, &["take-snapshot", id, &req.name]).await?;
        Ok(SnapshotInfo {
            name: req.name.clone(),
            tag: None,
            created_at: None,
            automatic: false,
        })
    }

    pub async fn restore_snapshot(&self, id: &str, snapshot: &str) -> BackendResult<()> {
        let bin = self.require_cli()?;
        validate_identifier("target", id)?;
        validate_identifier("snapshot", snapshot)?;
        run_cli(bin, &["go-back", id, snapshot, "--yes"]).await?;
        Ok(())
    }

    pub async fn delete_target(&self, id: &str) -> BackendResult<()> {
        let bin = self.require_cli()?;
        validate_identifier("target", id)?;
        run_cli(bin, &["remove", id, "--yes"]).await?;
        Ok(())
    }

    pub async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
        #[cfg(target_os = "macos")]
        {
            Err(BackendError::NotSupported(
                "gpu_share is not supported on macOS hosts".into(),
            ))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let bin = self.require_cli()?;
            let out = run_cli(bin, &["share"]).await?;
            Ok(parse_share_output(&out, &self.list_all_targets().await?))
        }
    }

    pub(crate) fn require_cli(&self) -> BackendResult<&Path> {
        self.vm_bin.as_deref().ok_or_else(|| {
            BackendError::NotSupported(
                "guesthouse-vm CLI is not present on this host (lifecycle operations require Linux or macOS guesthouse-vm)".into(),
            )
        })
    }
}

/// A call of `guesthouse-vm` that failed. What the program wrote is for the person at this computer:
/// it can name machines the model may not know of, and the files they are kept in.
pub(crate) struct CliFailure {
    /// What it ended with, if it ran.
    code: Option<i32>,
    said: String,
    /// Its JSON answer, if it gave one.
    json: Option<FailedJson>,
    timed_out: bool,
}

#[derive(Deserialize)]
struct FailedJson {
    error: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    machines: Option<PathBuf>,
}

impl CliFailure {
    /// Whether it ended over words or options it doesn't know, before it did anything.
    pub fn is_usage(&self) -> bool {
        self.code == Some(USAGE_EXIT)
    }

    /// If it refused as the machine doesn't have the lease the command was for, or is gone: the
    /// folder of the machines it looked for it in.
    pub fn lease_ended_in(&self) -> Option<&Path> {
        let json = self
            .json
            .as_ref()
            .filter(|json| self.code == Some(LEASE_ENDED_EXIT) && json.error == "lease_ended")?;
        json.machines.as_deref()
    }

    /// Whether it made no copy that goes by itself, as a disk of it would be outside of its folder.
    pub fn is_disk_elsewhere(&self) -> bool {
        let reason = self.json.as_ref().and_then(|json| json.reason.as_deref());
        reason == Some("disk_elsewhere")
    }

    /// Whether it said itself that it failed, rather than being ended.
    pub fn ended_by_itself(&self) -> bool {
        self.code.is_some()
    }

    /// Puts what the program wrote in this program's log, where the person finds it.
    pub fn log(&self, verb: &str) {
        tracing::warn!("guesthouse-vm {verb} failed: {:?}", self.said);
    }

    fn into_error(self, verb: &str) -> BackendError {
        if self.timed_out {
            self.log(verb);
            return BackendError::Timeout(format!("guesthouse-vm {verb} timed out"));
        }
        self.log(verb);
        let hint = match verb {
            "start" => {
                "The computer may be short of free RAM or video memory, or something the machine needs is in use. "
            }
            "take-snapshot" => {
                "The machine has to be shut down, and no snapshot may have that name yet. "
            }
            "go-back" => {
                "The machine has to be shut down, and it needs a snapshot of that name or tag. "
            }
            _ => "",
        };
        BackendError::Provider(format!("guesthouse-vm {verb} failed. {hint}{IN_THE_LOG}"))
    }
}

const USAGE_EXIT: i32 = 2;
const LEASE_ENDED_EXIT: i32 = 3;

/// Where the model can send the person for the reason of a failure it isn't given itself.
pub(crate) const IN_THE_LOG: &str =
    "The reason is in ruxn-mcp's log on the computer Guesthouse runs on";

pub(crate) async fn ask_cli(bin: &Path, args: &[&str]) -> Result<String, CliFailure> {
    answer_of(bin, Command::new(bin).args(args).output().await)
}

/// The same, ended if it takes longer than `limit`.
pub(crate) async fn ask_cli_within(
    limit: Duration,
    bin: &Path,
    args: &[&str],
) -> Result<String, CliFailure> {
    let mut command = Command::new(bin);
    let asked = command.args(args).kill_on_drop(true).output();
    let output = tokio::time::timeout(limit, asked)
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
    answer_of(bin, output)
}

/// Runs `guesthouse-vm` with a hard timeout, bounded stdout/stderr, `kill_on_drop`, and reaping.
async fn ask_cli_bounded(limit: Duration, bin: &Path, args: &[&str]) -> Result<String, CliFailure> {
    const MAX_LIST_STDOUT: usize = 4 * 1024 * 1024;
    const MAX_LIST_STDERR: usize = 16 * 1024;

    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| CliFailure {
            code: None,
            said: format!("run {}: {e}", bin.display()),
            json: None,
            timed_out: false,
        })?;
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.start_kill();
        let _ = child.wait().await;
        return Err(CliFailure {
            code: None,
            said: "missing stdout".into(),
            json: None,
            timed_out: false,
        });
    };
    let Some(mut stderr) = child.stderr.take() else {
        let _ = child.start_kill();
        let _ = child.wait().await;
        return Err(CliFailure {
            code: None,
            said: "missing stderr".into(),
            json: None,
            timed_out: false,
        });
    };

    let read_out = async move {
        let mut buf = Vec::new();
        let mut scratch = [0u8; 8192];
        loop {
            let n = stdout.read(&mut scratch).await?;
            if n == 0 {
                return Ok::<Vec<u8>, std::io::Error>(buf);
            }
            if buf.len().saturating_add(n) > MAX_LIST_STDOUT {
                return Err(std::io::Error::other("guesthouse-vm output exceeded limit"));
            }
            buf.extend_from_slice(&scratch[..n]);
        }
    };
    let read_err = async move {
        let mut buf = Vec::new();
        let mut scratch = [0u8; 4096];
        loop {
            match stderr.read(&mut scratch).await {
                Ok(0) | Err(_) => return buf,
                Ok(n) => {
                    let rem = MAX_LIST_STDERR.saturating_sub(buf.len());
                    if rem > 0 {
                        buf.extend_from_slice(&scratch[..n.min(rem)]);
                    }
                }
            }
        }
    };

    let res = tokio::time::timeout(limit, async {
        let (out_res, err_buf, status_res) = tokio::join!(read_out, read_err, child.wait());
        (out_res, err_buf, status_res)
    })
    .await;

    let (out_res, err_buf, status_res) = match res {
        Ok(triple) => triple,
        Err(_) => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            return Err(CliFailure {
                code: None,
                said: format!("run {} timed out", bin.display()),
                json: None,
                timed_out: true,
            });
        }
    };
    let status = status_res.map_err(|e| CliFailure {
        code: None,
        said: format!("wait {}: {e}", bin.display()),
        json: None,
        timed_out: false,
    })?;
    let stdout_bytes = out_res.map_err(|e| CliFailure {
        code: status.code(),
        said: format!("read {}: {e}", bin.display()),
        json: None,
        timed_out: false,
    })?;
    answer_of(
        bin,
        Ok(Output {
            status,
            stdout: stdout_bytes,
            stderr: err_buf,
        }),
    )
}

fn answer_of(bin: &Path, output: std::io::Result<Output>) -> Result<String, CliFailure> {
    let output = output.map_err(|e| CliFailure {
        code: None,
        said: format!("run {}: {e}", bin.display()),
        json: None,
        timed_out: e.kind() == std::io::ErrorKind::TimedOut,
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() {
        return Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let said = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    Err(CliFailure {
        code: output.status.code(),
        said: said.to_owned(),
        json: serde_json::from_str(stdout.trim()).ok(),
        timed_out: false,
    })
}

async fn run_cli(bin: &Path, args: &[&str]) -> BackendResult<String> {
    let verb = args.first().copied().unwrap_or("");
    ask_cli(bin, args)
        .await
        .map_err(|failure| failure.into_error(verb))
}

fn remaining_until_deadline(deadline: std::time::Instant) -> BackendResult<Duration> {
    let now = std::time::Instant::now();
    if now >= deadline {
        return Err(BackendError::Timeout("guesthouse lookup timed out".into()));
    }
    Ok(deadline - now)
}

fn discover_metadata_in(dir: Option<&Path>) -> BTreeMap<String, GuesthouseMachineMeta> {
    let mut map = BTreeMap::new();
    let Some(dir) = dir else {
        return map;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(id) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            continue;
        };
        if let Some(meta) = read_machine_meta(&id, &path) {
            map.insert(id, meta);
        }
    }
    map
}

pub fn discover_guesthouse_vm() -> Option<PathBuf> {
    discover_guesthouse_helper("guesthouse-vm", "GUESTHOUSE_VM_BIN")
}

fn discover_guesthouse_helper(name: &str, env_var: &str) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(env_var).filter(|v| !v.is_empty()) {
        let path = PathBuf::from(p);
        if is_executable_file(&path) {
            return Some(path);
        }
        tracing::warn!(
            "{env_var}={} does not point to an executable regular file; falling back to default discovery",
            path.display()
        );
    }
    if let Some(found) = discover_bundled_binary(name) {
        return Some(found);
    }
    if let Some(found) = which_in_path(name) {
        return Some(found);
    }
    if let Some(found) = discover_app_helper(name) {
        return Some(found);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    let candidate = home.join(".local/lib/guesthouse/current").join(name);
    is_executable_file(&candidate).then_some(candidate)
}

fn default_machines_dir() -> Option<PathBuf> {
    machines_dir_from_env(
        std::env::var_os("GUESTHOUSE_MACHINES_DIR"),
        std::env::var_os("GUESTHOUSE_MACHINES"),
        std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")),
        std::env::var_os("XDG_DATA_HOME"),
    )
}

pub(crate) fn machines_dir_from_env(
    machines_dir: Option<OsString>,
    legacy_machines: Option<OsString>,
    home: Option<OsString>,
    xdg_data_home: Option<OsString>,
) -> Option<PathBuf> {
    if let Some(d) = machines_dir.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(d));
    }
    #[cfg(not(target_os = "macos"))]
    if let Some(d) = legacy_machines.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(d));
    }
    #[cfg(target_os = "macos")]
    let _ = legacy_machines;
    let home = home.map(PathBuf::from)?;
    #[cfg(target_os = "macos")]
    {
        let _ = xdg_data_home;
        Some(home.join("Library/Application Support/Guesthouse/Machines"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(xdg) = xdg_data_home.filter(|v| !v.is_empty()) {
            Some(PathBuf::from(xdg).join("guesthouse/machines"))
        } else {
            Some(home.join(".local/share/guesthouse/machines"))
        }
    }
}

/// Default per-VM runtime directory (`~/Library/Application Support/Guesthouse/Run` on macOS).
pub fn default_run_dir() -> Option<PathBuf> {
    run_dir_from_env(
        std::env::var_os("GUESTHOUSE_RUN_DIR"),
        std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")),
        std::env::var_os("XDG_RUNTIME_DIR"),
    )
}

pub(crate) fn run_dir_from_env(
    explicit_run_dir: Option<OsString>,
    home: Option<OsString>,
    xdg_runtime_dir: Option<OsString>,
) -> Option<PathBuf> {
    if let Some(d) = explicit_run_dir.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(d));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = xdg_runtime_dir;
        let home = home.map(PathBuf::from)?;
        Some(home.join("Library/Application Support/Guesthouse/Run"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(xdg) = xdg_runtime_dir.filter(|v| !v.is_empty()) {
            Some(PathBuf::from(xdg).join("guesthouse"))
        } else {
            let home = home.map(PathBuf::from)?;
            Some(home.join(".local/state/guesthouse/run"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machines_dir_prefers_explicit_then_legacy_env_then_default() {
        assert_eq!(
            machines_dir_from_env(
                Some(OsString::from("/explicit")),
                Some(OsString::from("/legacy")),
                Some(OsString::from("/home/u")),
                None,
            ),
            Some(PathBuf::from("/explicit"))
        );
        #[cfg(target_os = "macos")]
        {
            // Release macOS guesthouse-vm ignores GUESTHOUSE_MACHINES, so ruxn-mcp must ignore it too
            // to avoid reading consent metadata from a mismatched machine directory.
            assert_eq!(
                machines_dir_from_env(
                    Some(OsString::new()),
                    Some(OsString::from("/legacy")),
                    Some(OsString::from("/home/u")),
                    None,
                ),
                Some(PathBuf::from(
                    "/home/u/Library/Application Support/Guesthouse/Machines"
                ))
            );
            assert_eq!(
                machines_dir_from_env(None, Some(OsString::from("/legacy")), None, None),
                None
            );
            assert_eq!(
                machines_dir_from_env(None, None, Some(OsString::from("/home/u")), None),
                Some(PathBuf::from(
                    "/home/u/Library/Application Support/Guesthouse/Machines"
                ))
            );
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(
                machines_dir_from_env(
                    Some(OsString::new()),
                    Some(OsString::from("/legacy")),
                    Some(OsString::from("/home/u")),
                    None,
                ),
                Some(PathBuf::from("/legacy"))
            );
            assert_eq!(
                machines_dir_from_env(None, Some(OsString::from("/legacy")), None, None),
                Some(PathBuf::from("/legacy"))
            );
            assert_eq!(
                machines_dir_from_env(
                    None,
                    None,
                    Some(OsString::from("/home/u")),
                    Some(OsString::from("/xdg")),
                ),
                Some(PathBuf::from("/xdg/guesthouse/machines"))
            );
            assert_eq!(
                machines_dir_from_env(None, None, Some(OsString::from("/home/u")), None),
                Some(PathBuf::from("/home/u/.local/share/guesthouse/machines"))
            );
        }
    }

    #[test]
    fn run_dir_prefers_explicit_env_then_platform_default() {
        assert_eq!(
            run_dir_from_env(
                Some(OsString::from("/custom/run")),
                Some(OsString::from("/Users/u")),
                Some(OsString::from("/run/user/1000")),
            ),
            Some(PathBuf::from("/custom/run"))
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            run_dir_from_env(None, Some(OsString::from("/Users/u")), None),
            Some(PathBuf::from(
                "/Users/u/Library/Application Support/Guesthouse/Run"
            ))
        );
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            run_dir_from_env(
                None,
                Some(OsString::from("/home/u")),
                Some(OsString::from("/run/user/1000")),
            ),
            Some(PathBuf::from("/run/user/1000/guesthouse"))
        );
    }
}
