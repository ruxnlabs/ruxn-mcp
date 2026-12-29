//! Guesthouse VM provider (standalone lifecycle on Linux + metadata discovery for auto-linking).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use ruxn_api::{
    CreateSnapshotRequest, GpuShareResponse, PowerAction, PowerResponse, SnapshotInfo, Target,
    TargetState, validate_identifier,
};
use serde::Deserialize;
use tokio::process::Command;

use crate::leases::default_folder;
use crate::providers::guesthouse_agent::{
    DEFAULT_CANCEL_GRACE, DEFAULT_OUTER_GRACE, DEFAULT_UPLOAD_CANCEL_GRACE,
};
use crate::providers::guesthouse_parse::{
    GuesthouseMachineMeta, GuesthouseTargetEntry, kind_os, parse_list_json_output,
    parse_list_output, parse_share_output, parse_snapshots_json_output, parse_snapshots_output,
    read_machine_meta,
};
use crate::transport::{
    DisplayEndpoint, discover_bundled_binary, is_executable_file, which_in_path,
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
        let mut map = BTreeMap::new();
        let Some(dir) = &self.machines_dir else {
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

    pub async fn list_all_targets(&self) -> BackendResult<Vec<GuesthouseTargetEntry>> {
        let meta_map = self.discover_metadata();
        if let Some(bin) = &self.vm_bin {
            if let Ok(json_out) = ask_cli(bin, &["list", "--json"]).await
                && let Some(entries) = parse_list_json_output(&json_out, &meta_map)
            {
                return Ok(entries);
            }
            let out = run_cli(bin, &["list"]).await?;
            let entries = parse_list_output(&out, &meta_map)
                .into_iter()
                .map(|(target, endpoint)| {
                    let meta = meta_map.get(&target.id);
                    let allow_mcp = meta.is_some_and(|m| m.allow_mcp);
                    let allow_mcp_exec = meta.is_some_and(|m| m.allow_mcp_exec);
                    let allow_mcp_admin = meta.is_some_and(|m| m.allow_mcp_admin);
                    let mcp_folders = meta.map(|m| m.mcp_folders.clone()).unwrap_or_default();
                    GuesthouseTargetEntry {
                        target,
                        endpoint,
                        allow_mcp,
                        allow_mcp_exec,
                        allow_mcp_admin,
                        mcp_folders,
                        supports_local_screen: true,
                    }
                })
                .collect();
            return Ok(entries);
        }

        // Metadata-only discovery (e.g. older Mac bundle without CLI): expose allowed VMs.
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
            if meta.allow_mcp || endpoint.is_some() {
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
                    mcp_folders: meta.mcp_folders,
                    supports_local_screen: false,
                });
            }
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
        let bin = self.require_cli()?;
        let out = run_cli(bin, &["share"]).await?;
        Ok(parse_share_output(&out, &self.list_all_targets().await?))
    }

    pub(crate) fn require_cli(&self) -> BackendResult<&Path> {
        self.vm_bin.as_deref().ok_or_else(|| {
            BackendError::NotSupported(
                "guesthouse-vm CLI is not present on this host (lifecycle operations require Linux guesthouse-vm)".into(),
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

fn answer_of(bin: &Path, output: std::io::Result<Output>) -> Result<String, CliFailure> {
    let output = output.map_err(|e| CliFailure {
        code: None,
        said: format!("run {}: {e}", bin.display()),
        json: None,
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
    })
}

async fn run_cli(bin: &Path, args: &[&str]) -> BackendResult<String> {
    let verb = args.first().copied().unwrap_or("");
    ask_cli(bin, args)
        .await
        .map_err(|failure| failure.into_error(verb))
}

pub fn discover_guesthouse_vm() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("GUESTHOUSE_VM_BIN").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(p);
        if is_executable_file(&path) {
            return Some(path);
        }
    }
    if let Some(found) = discover_bundled_binary("guesthouse-vm") {
        return Some(found);
    }
    if let Some(found) = which_in_path("guesthouse-vm") {
        return Some(found);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    let candidate = home.join(".local/lib/guesthouse/current/guesthouse-vm");
    is_executable_file(&candidate).then_some(candidate)
}

fn default_machines_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("GUESTHOUSE_MACHINES_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(d));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    #[cfg(target_os = "macos")]
    {
        Some(home.join("Library/Application Support/Guesthouse/Machines"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            Some(PathBuf::from(xdg).join("guesthouse/machines"))
        } else {
            Some(home.join(".local/share/guesthouse/machines"))
        }
    }
}
