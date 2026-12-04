//! Guesthouse VM provider (standalone lifecycle on Linux + metadata discovery for auto-linking).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ruxn_api::{
    CreateSnapshotRequest, CreateTargetRequest, GpuShareResponse, PowerAction, PowerResponse,
    SnapshotInfo, Target, TargetState, validate_identifier,
};
use tokio::process::Command;

use crate::providers::guesthouse_parse::{
    GuesthouseMachineMeta, kind_os, parse_list_output, parse_share_output, parse_snapshots_output,
    read_machine_meta,
};
use crate::transport::{DisplayEndpoint, which_in_path};
use crate::{BackendError, BackendResult};

#[derive(Debug, Clone)]
pub struct GuesthouseProvider {
    pub vm_bin: Option<PathBuf>,
    pub machines_dir: Option<PathBuf>,
}

impl GuesthouseProvider {
    pub fn discover() -> Self {
        Self {
            vm_bin: discover_guesthouse_vm(),
            machines_dir: default_machines_dir(),
        }
    }

    pub fn with_paths(vm_bin: Option<PathBuf>, machines_dir: Option<PathBuf>) -> Self {
        Self {
            vm_bin,
            machines_dir,
        }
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

    pub async fn list_targets(&self) -> BackendResult<Vec<(Target, Option<DisplayEndpoint>)>> {
        let meta_map = self.discover_metadata();
        if let Some(bin) = &self.vm_bin {
            let out = run_cli(bin, &["list"]).await?;
            let mut targets = parse_list_output(&out, &meta_map);
            for (t, _) in &mut targets {
                if !t.capabilities.contains(&"lifecycle".to_owned()) {
                    t.capabilities.extend([
                        "lifecycle".into(),
                        "throwaway".into(),
                        "snapshots".into(),
                        "gpu_share".into(),
                    ]);
                }
            }
            return Ok(targets);
        }

        // Metadata-only discovery (e.g. macOS Guesthouse app): expose VMs with remote view enabled.
        let mut out = Vec::new();
        for meta in meta_map.into_values() {
            if let Some(port) = meta.remote_view_port {
                let endpoint = DisplayEndpoint {
                    addr: format!("127.0.0.1:{port}"),
                    fingerprint: meta.remote_view_fingerprint.clone(),
                    state_dir: None,
                    placement: Some("mirror".into()),
                    relay: None,
                    relay_token: None,
                    relay_tls: None,
                    relay_tls_fp: None,
                };
                out.push((
                    Target {
                        id: meta.id,
                        name: meta.name,
                        kind: meta.kind,
                        state: TargetState::Unknown,
                        os: Some(kind_os(meta.kind).into()),
                        display: None,
                        capabilities: vec![
                            "observe".into(),
                            "input".into(),
                            "resize".into(),
                            "clipboard".into(),
                            "stream_token".into(),
                        ],
                        gpu_share: None,
                    },
                    Some(endpoint),
                ));
            }
        }
        Ok(out)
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
        if path.is_file() {
            return Some(path);
        }
    }
    if let Some(found) = which_in_path("guesthouse-vm") {
        return Some(found);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let candidate = home.join(".local/lib/guesthouse/current/guesthouse-vm");
    candidate.is_file().then_some(candidate)
}

fn default_machines_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("GUESTHOUSE_MACHINES_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(d));
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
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
