//! Guesthouse VM provider (standalone lifecycle on Linux + metadata discovery for auto-linking).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ruxn_api::{
    CreateSnapshotRequest, CreateTargetRequest, GpuShareResponse, PowerAction, PowerResponse,
    SnapshotInfo, Target, TargetState, validate_identifier,
};
use tokio::process::Command;

use crate::providers::guesthouse_agent::{
    DEFAULT_CANCEL_GRACE, DEFAULT_OUTER_GRACE, DEFAULT_UPLOAD_CANCEL_GRACE,
};
use crate::providers::guesthouse_parse::{
    GuesthouseMachineMeta, GuesthouseTargetEntry, kind_os, parse_list_json_output,
    parse_list_output, parse_share_output, parse_snapshots_output, read_machine_meta,
};
use crate::transport::{
    DisplayEndpoint, discover_bundled_binary, is_executable_file, which_in_path,
};
use crate::{BackendError, BackendResult};

/// Where the model can send the person for the reason of a failure it isn't given itself.
pub(crate) const IN_THE_LOG: &str =
    "The reason is in ruxn-mcp's log on the computer Guesthouse runs on";

#[derive(Debug, Clone)]
pub struct GuesthouseProvider {
    pub vm_bin: Option<PathBuf>,
    pub machines_dir: Option<PathBuf>,
    pub agent_outer_grace: Duration,
    pub agent_cancel_grace: Duration,
    pub agent_upload_cancel_grace: Duration,
}

impl GuesthouseProvider {
    pub fn discover() -> Self {
        Self {
            vm_bin: discover_guesthouse_vm(),
            machines_dir: default_machines_dir(),
            agent_outer_grace: DEFAULT_OUTER_GRACE,
            agent_cancel_grace: DEFAULT_CANCEL_GRACE,
            agent_upload_cancel_grace: DEFAULT_UPLOAD_CANCEL_GRACE,
        }
    }

    pub fn with_paths(vm_bin: Option<PathBuf>, machines_dir: Option<PathBuf>) -> Self {
        Self {
            vm_bin,
            machines_dir,
            agent_outer_grace: DEFAULT_OUTER_GRACE,
            agent_cancel_grace: DEFAULT_CANCEL_GRACE,
            agent_upload_cancel_grace: DEFAULT_UPLOAD_CANCEL_GRACE,
        }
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
            if let Ok(json_out) = run_cli(bin, &["list", "--json"]).await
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

    pub async fn create_throwaway(&self, req: &CreateTargetRequest) -> BackendResult<Target> {
        let bin = self.require_cli()?;
        validate_identifier("from", &req.from)?;
        let copy_name = match &req.name {
            Some(n) => {
                validate_identifier("name", n)?;
                n.clone()
            }
            None => format!("{}-{}", req.from, &uuid::Uuid::new_v4().to_string()[..8]),
        };
        let mut args = vec!["duplicate", &req.from, "--name", &copy_name];
        if req.throwaway {
            args.push("--throwaway");
        }
        if req.delete_on_stop {
            args.push("--delete-when-stopped");
        }
        run_cli(bin, &args).await?;

        if let Some(cores) = req.cores {
            let v = cores.to_string();
            let _ = run_cli(bin, &["set", &copy_name, "cores", &v]).await;
        }
        if let Some(ram) = req.ram_gib {
            let v = ram.to_string();
            let _ = run_cli(bin, &["set", &copy_name, "ram", &v]).await;
        }
        if let Some(vram) = req.vram_gib {
            let v = vram.to_string();
            let _ = run_cli(bin, &["set", &copy_name, "vram", &v]).await;
        }

        let listed = self.list_targets().await?;
        listed
            .into_iter()
            .map(|(t, _)| t)
            .find(|t| t.id == copy_name || t.name == copy_name)
            .ok_or_else(|| {
                BackendError::Provider(format!("created VM '{copy_name}' not found in list"))
            })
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
        Ok(parse_share_output(&out))
    }

    fn require_cli(&self) -> BackendResult<&Path> {
        self.vm_bin.as_deref().ok_or_else(|| {
            BackendError::NotSupported(
                "guesthouse-vm CLI is not present on this host (lifecycle operations require Linux guesthouse-vm)".into(),
            )
        })
    }
}

async fn run_cli(bin: &Path, args: &[&str]) -> BackendResult<String> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .await
        .map_err(|e| BackendError::Provider(format!("run {}: {e}", bin.display())))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(BackendError::Provider(format!(
            "{} {} failed: {detail}",
            bin.display(),
            args.first().copied().unwrap_or("")
        )));
    }
    Ok(stdout)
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
