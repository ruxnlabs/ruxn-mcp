//! `LocalBackend`: composes `GuesthouseProvider`, `RemotemanProvider`, `TransportPool`, and TTL reaper.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ruxn_api::{
    CAPABILITY_CP_RECURSIVE, CAPABILITY_EXEC_STDIN, CapabilitiesResponse, ClipboardRequest,
    CpDirection, CpRequest, CpResponse, CreateSnapshotRequest, CreateTargetRequest, ExecRequest,
    ExecResponse, GpuShareResponse, InputRequest, InputResponse, PowerAction, PowerResponse,
    ScreenshotData, ScreenshotParams, SnapshotInfo, StepRequest, StreamTokenRequest,
    StreamTokenResponse, Target, validate_clipboard_request, validate_cp_request,
    validate_exec_request, validate_identifier, validate_input_request, validate_resize_request,
    validate_screenshot_params, validate_snapshot_request, validate_step_request,
};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::leases::Leases;
use crate::local_reaper::{reap_once, spawn_reaper};
use crate::local_screen::{LocalScreenEndpoint, LocalScreenPool};
use crate::providers::guesthouse::GuesthouseProvider;
use crate::providers::guesthouse_agent;
use crate::providers::guesthouse_parse::{
    GuesthouseTargetEntry, mcp_disabled_error, select_guesthouse_entry,
};
use crate::providers::guesthouse_windows::{
    WindowsGuesthouseProvider, enrich_windows_endpoint, lan_address,
};
use crate::providers::handoff::hand_off;
use crate::providers::pairing::Pairing;
use crate::providers::remoteman::RemotemanProvider;
use crate::shot_space::ShotSpaces;
use crate::transport::{
    DisplayEndpoint, DisplayTransport, TransportPool, another_run, discover_remoteman_ctl,
};
use crate::{Backend, BackendError, BackendResult, ProviderStatus, ScreenOf};

const DEFAULT_REAPER_INTERVAL: Duration = Duration::from_secs(5);

/// What a word a caller used leads to.
struct Resolved {
    entry: Option<GuesthouseTargetEntry>,
    via_windows: bool,
    /// The remote views of the machines that are off limits.
    closed: Vec<DisplayEndpoint>,
}

pub struct LocalBackend {
    guesthouse: GuesthouseProvider,
    guesthouse_win: WindowsGuesthouseProvider,
    remoteman: RemotemanProvider,
    local_pool: Arc<LocalScreenPool>,
    pool: Arc<TransportPool>,
    shots: ShotSpaces,
    leases: Arc<Leases>,
    reaper_interval: Duration,
    reaper_task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for LocalBackend {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.reaper_task.try_lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }
}

impl LocalBackend {
    pub fn discover() -> Self {
        Self::with_all_providers(
            GuesthouseProvider::discover(),
            WindowsGuesthouseProvider::discover(),
            RemotemanProvider::discover(),
            discover_remoteman_ctl(),
            DEFAULT_REAPER_INTERVAL,
        )
    }

    pub fn with_providers(
        guesthouse: GuesthouseProvider,
        remoteman: RemotemanProvider,
        ctl_bin: Option<PathBuf>,
        reaper_interval: Duration,
    ) -> Self {
        Self::with_all_providers(
            guesthouse,
            WindowsGuesthouseProvider::discover(),
            remoteman,
            ctl_bin,
            reaper_interval,
        )
    }

    pub fn with_all_providers(
        guesthouse: GuesthouseProvider,
        guesthouse_win: WindowsGuesthouseProvider,
        remoteman: RemotemanProvider,
        ctl_bin: Option<PathBuf>,
        reaper_interval: Duration,
    ) -> Self {
        let leases = Leases::new(guesthouse.copies_dir.clone());
        let backend = Self {
            guesthouse,
            guesthouse_win,
            remoteman,
            local_pool: Arc::new(LocalScreenPool::new()),
            pool: Arc::new(TransportPool::new(ctl_bin)),
            shots: ShotSpaces::default(),
            leases: Arc::new(leases),
            reaper_interval,
            reaper_task: Mutex::new(None),
        };
        if let Ok(mut guard) = backend.reaper_task.try_lock() {
            *guard = spawn_reaper(
                backend.guesthouse.clone(),
                backend.local_pool.clone(),
                backend.pool.clone(),
                backend.leases.clone(),
                reaper_interval,
            );
        }
        backend
    }

    async fn ensure_reaper(&self) {
        let mut guard = self.reaper_task.lock().await;
        if guard.is_none() {
            *guard = spawn_reaper(
                self.guesthouse.clone(),
                self.local_pool.clone(),
                self.pool.clone(),
                self.leases.clone(),
                self.reaper_interval,
            );
        }
    }

    /// Runs a single TTL reaper pass immediately (useful for deterministic tests).
    pub async fn reap_expired_now(&self) {
        reap_once(&self.guesthouse, &self.local_pool, &self.pool, &self.leases).await;
    }

    async fn gather_guesthouse_vms(&self) -> BackendResult<(Vec<GuesthouseTargetEntry>, bool)> {
        if let Ok(entries) = self.guesthouse_win.list_all_targets().await {
            return Ok((entries, true));
        }
        Ok((self.guesthouse.list_all_targets().await?, false))
    }

    async fn resolve_guesthouse_entry(&self, id: &str) -> BackendResult<Resolved> {
        let (entries, via_windows) = self.gather_guesthouse_vms().await?;
        let closed = closed_views(&entries);
        Ok(Resolved {
            entry: select_guesthouse_entry(entries, id)?,
            via_windows,
            closed,
        })
    }

    async fn resolve_display(
        &self,
        id: &str,
        enrich: bool,
    ) -> BackendResult<(String, DisplayEndpoint, bool)> {
        validate_identifier("target", id)?;
        let Resolved {
            entry,
            via_windows,
            closed,
        } = self.resolve_guesthouse_entry(id).await?;
        if let Some(entry) = entry {
            if !entry.allow_mcp {
                return Err(mcp_disabled_error(id));
            }
            let mut ep = entry.endpoint.ok_or_else(|| {
                BackendError::NotSupported(format!(
                    "VM '{}' does not have remote view enabled",
                    entry.target.name
                ))
            })?;
            if via_windows && enrich {
                let info = self
                    .guesthouse_win
                    .remote_view(&entry.target.name)
                    .await
                    .ok();
                if let Some(share) = &info {
                    match share.state.as_deref() {
                        Some("failed") => {
                            let why = share.reason.clone().unwrap_or_else(|| {
                                format!("remote view failed for VM '{}'", entry.target.name)
                            });
                            return Err(BackendError::Provider(why));
                        }
                        Some("off") => {
                            return Err(BackendError::NotSupported(format!(
                                "VM '{}' does not have remote view enabled",
                                entry.target.name
                            )));
                        }
                        _ => {}
                    }
                }
                enrich_windows_endpoint(&mut ep, info.as_ref(), lan_address());
            }
            return Ok((entry.target.name, ep, via_windows));
        }
        let hosts = self.remoteman.list_hosts();
        if let Some(h) = hosts
            .into_iter()
            .find(|h| h.id == id || h.name == id || h.addr == id)
        {
            let ep = h.to_display_endpoint();
            if closed.iter().any(|view| view.is_reached_by(&ep)) {
                return Err(mcp_disabled_error(id));
            }
            return Ok((h.name, ep, false));
        }
        Err(BackendError::NotFound(format!("target '{id}' not found")))
    }

    async fn transport_for(&self, id: &str) -> BackendResult<Arc<dyn DisplayTransport>> {
        self.target_and_transport(id).await.map(|(_, t)| t)
    }

    /// The way to the screen of what `id` leads to now, and what that is, as in [`ScreenOf`].
    async fn target_and_transport(
        &self,
        id: &str,
    ) -> BackendResult<(String, Arc<dyn DisplayTransport>)> {
        validate_identifier("target", id)?;
        let Resolved {
            entry, via_windows, ..
        } = self.resolve_guesthouse_entry(id).await?;
        if let Some(entry) = entry {
            if !entry.allow_mcp {
                return Err(mcp_disabled_error(id));
            }
            if entry.supports_local_screen {
                let local_ep = if via_windows {
                    Some(LocalScreenEndpoint::WindowsPipe {
                        machine_name: entry.target.name.clone(),
                        provider: self.guesthouse_win.clone(),
                    })
                } else {
                    self.guesthouse
                        .vm_bin
                        .clone()
                        .map(|vm_bin| LocalScreenEndpoint::Subprocess {
                            vm_bin,
                            machine_id: entry.target.id.clone(),
                        })
                };
                if let Some(ep) = local_ep {
                    match self.local_pool.get_or_create(&entry.target.id, ep).await {
                        Ok(t) => return Ok((entry.target.id, t)),
                        Err(BackendError::NotSupported(_)) if entry.endpoint.is_some() => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            let endpoint = entry.endpoint.ok_or_else(|| {
                BackendError::NotSupported(format!(
                    "VM '{}' has neither local mcp-screen nor remote view enabled",
                    entry.target.name
                ))
            })?;
            let t = self.pool.get_or_create(&entry.target.id, endpoint).await?;
            return Ok((entry.target.id, t));
        }
        let (_, endpoint, _) = self.resolve_display(id, false).await?;
        let target = endpoint.addr.clone();
        Ok((target, self.pool.get_or_create(id, endpoint).await?))
    }

    async fn resolve_guesthouse_id(&self, id: &str) -> BackendResult<(String, bool)> {
        validate_identifier("target", id)?;
        let Resolved {
            entry, via_windows, ..
        } = self.resolve_guesthouse_entry(id).await?;
        if let Some(entry) = entry {
            if !entry.allow_mcp {
                return Err(mcp_disabled_error(id));
            }
            return Ok((entry.target.id, via_windows));
        }
        if self
            .remoteman
            .list_hosts()
            .iter()
            .any(|h| h.id == id || h.name == id || h.addr == id)
        {
            return Err(BackendError::NotSupported(format!(
                "target '{id}' is a physical/remote host without VM lifecycle support"
            )));
        }
        Err(BackendError::NotFound(format!("target '{id}' not found")))
    }

    async fn resolve_agent_target(
        &self,
        id: &str,
    ) -> BackendResult<(GuesthouseTargetEntry, &std::path::Path)> {
        let Resolved {
            entry, via_windows, ..
        } = self.resolve_guesthouse_entry(id).await?;
        if let Some(entry) = entry {
            if via_windows {
                return Err(BackendError::NotSupported(
                    "Windows host local MCP exec/cp is not supported yet".into(),
                ));
            }
            if !entry.allow_mcp {
                return Err(mcp_disabled_error(id));
            }
            let vm_bin = self.guesthouse.vm_bin.as_deref().ok_or_else(|| {
                BackendError::NotSupported("guesthouse-vm CLI is not present on this host".into())
            })?;
            return Ok((entry, vm_bin));
        }
        if self
            .remoteman
            .list_hosts()
            .iter()
            .any(|h| h.id == id || h.name == id || h.addr == id)
        {
            return Err(BackendError::NotSupported(format!(
                "target '{id}' is a physical/remote host without Guesthouse guest agent support"
            )));
        }
        Err(BackendError::NotFound(format!("target '{id}' not found")))
    }
}

/// The remote views of the machines that are off limits. Paired with remoteman, or written down in
/// hosts.json, such a machine is a host like any other, and is off limits as one too.
fn closed_views(machines: &[GuesthouseTargetEntry]) -> Vec<DisplayEndpoint> {
    let closed = machines.iter().filter(|m| !m.allow_mcp);
    closed.filter_map(|m| m.endpoint.clone()).collect()
}

fn push_cap(caps: &mut Vec<String>, cap: &str) {
    if !caps.iter().any(|c| c == cap) {
        caps.push(cap.to_owned());
    }
}

#[async_trait]
impl Backend for LocalBackend {
    async fn capabilities(&self) -> BackendResult<CapabilitiesResponse> {
        let mut features = Vec::new();
        if self.guesthouse.has_lifecycle() || self.guesthouse_win.is_available().await {
            features.extend([
                "lifecycle".to_owned(),
                "throwaway".to_owned(),
                "snapshots".to_owned(),
                "gpu_share".to_owned(),
                "observe".to_owned(),
                "input".to_owned(),
                "resize".to_owned(),
                "clipboard".to_owned(),
                "stream_token".to_owned(),
            ]);
        }
        if self.guesthouse.has_lifecycle() {
            features.extend([
                "exec".to_owned(),
                CAPABILITY_EXEC_STDIN.to_owned(),
                "cp".to_owned(),
                CAPABILITY_CP_RECURSIVE.to_owned(),
            ]);
        }
        if self.pool.ctl_bin().is_some() {
            for cap in ["observe", "input", "resize", "clipboard", "stream_token"] {
                if !features.iter().any(|c| c == cap) {
                    features.push(cap.to_owned());
                }
            }
        }
        Ok(CapabilitiesResponse {
            version: ruxn_api::API_VERSION.to_owned(),
            features,
        })
    }

    async fn list_targets(&self) -> BackendResult<Vec<Target>> {
        let mut targets = Vec::new();
        let has_ctl = self.pool.ctl_bin().is_some();
        let has_agent_cli = self.guesthouse.has_lifecycle();
        let (entries, via_windows) = self.gather_guesthouse_vms().await?;
        let closed = closed_views(&entries);
        for entry in entries.into_iter().filter(|e| e.allow_mcp) {
            let mut vm = entry.target;
            if entry.supports_local_screen || (entry.endpoint.is_some() && has_ctl) {
                for cap in ["observe", "input", "resize", "clipboard"] {
                    if !vm.capabilities.iter().any(|c| c == cap) {
                        vm.capabilities.push(cap.to_owned());
                    }
                }
            }
            if entry.endpoint.is_some() && !vm.capabilities.iter().any(|c| c == "stream_token") {
                vm.capabilities.push("stream_token".to_owned());
            }
            if !via_windows && has_agent_cli {
                if entry.allow_mcp_exec {
                    push_cap(&mut vm.capabilities, "exec");
                    if entry.allow_mcp_admin {
                        push_cap(&mut vm.capabilities, "exec_admin");
                    }
                }
                if entry.mcp_folders.iter().any(|f| f.mode.allows_upload()) {
                    push_cap(&mut vm.capabilities, "cp_upload");
                }
                if entry.mcp_folders.iter().any(|f| f.mode.allows_download()) {
                    push_cap(&mut vm.capabilities, "cp_download");
                }
                vm.mcp_folders = entry.mcp_folders;
            } else {
                vm.mcp_folders.clear();
            }
            targets.push(vm);
        }
        for host in self.remoteman.list_hosts() {
            let ep = host.to_display_endpoint();
            if closed.iter().any(|view| view.is_reached_by(&ep)) {
                continue;
            }
            if !targets.iter().any(|t| t.id == host.id) {
                targets.push(host.to_target());
            }
        }
        Ok(targets)
    }

    async fn create_target(&self, req: CreateTargetRequest) -> BackendResult<Target> {
        if req.network_policy.is_some() {
            return Err(BackendError::NotSupported(
                "network_policy is only supported by ruxn-fleet".into(),
            ));
        }
        if req.warm_pool.is_some() {
            return Err(BackendError::NotSupported(
                "warm_pool is only supported by ruxn-fleet".into(),
            ));
        }
        if req.relay_token.is_some() {
            return Err(BackendError::NotSupported(
                "relay_token is only supported by ruxn-fleet".into(),
            ));
        }
        if req.ttl_seconds.is_some() {
            self.ensure_reaper().await;
        }
        let copy = self.guesthouse.duplicate(&req, &self.leases).await?;
        self.guesthouse.set_up_copy(&copy, &req).await
    }

    async fn power_target(&self, id: &str, action: PowerAction) -> BackendResult<PowerResponse> {
        let (vm_id, via_windows) = self.resolve_guesthouse_id(id).await?;
        if matches!(action, PowerAction::Stop | PowerAction::Off) {
            self.shots.forget(id).await;
            self.local_pool.evict(id).await;
            self.local_pool.evict(&vm_id).await;
            self.pool.evict(id).await;
            self.pool.evict(&vm_id).await;
        }
        if via_windows {
            self.guesthouse_win.power(&vm_id, action).await
        } else {
            self.guesthouse.power(&vm_id, action).await
        }
    }

    async fn list_snapshots(&self, id: &str) -> BackendResult<Vec<SnapshotInfo>> {
        let (vm_id, via_windows) = self.resolve_guesthouse_id(id).await?;
        if via_windows {
            self.guesthouse_win.list_snapshots(&vm_id).await
        } else {
            self.guesthouse.list_snapshots(&vm_id).await
        }
    }

    async fn create_snapshot(
        &self,
        id: &str,
        req: CreateSnapshotRequest,
    ) -> BackendResult<SnapshotInfo> {
        validate_snapshot_request(&req)?;
        let (vm_id, via_windows) = self.resolve_guesthouse_id(id).await?;
        if via_windows {
            self.guesthouse_win.create_snapshot(&vm_id, &req).await
        } else {
            self.guesthouse.create_snapshot(&vm_id, &req).await
        }
    }

    async fn restore_snapshot(&self, id: &str, snapshot: &str) -> BackendResult<()> {
        let (vm_id, via_windows) = self.resolve_guesthouse_id(id).await?;
        if via_windows {
            self.guesthouse_win.restore_snapshot(&vm_id, snapshot).await
        } else {
            self.guesthouse.restore_snapshot(&vm_id, snapshot).await
        }
    }

    async fn delete_target(&self, id: &str) -> BackendResult<()> {
        let (vm_id, via_windows) = self.resolve_guesthouse_id(id).await?;
        self.local_pool.evict(id).await;
        self.local_pool.evict(&vm_id).await;
        self.pool.evict(id).await;
        self.pool.evict(&vm_id).await;
        if via_windows {
            return self.guesthouse_win.delete_target(&vm_id).await;
        }
        // If it is a copy whose time runs, its lease goes with it, and it is forgotten once that is up.
        self.guesthouse.delete_target(&vm_id).await
    }

    async fn screenshot(
        &self,
        id: &str,
        params: ScreenshotParams,
    ) -> BackendResult<ScreenshotData> {
        validate_screenshot_params(&params)?;
        let t = self.transport_for(id).await?;
        self.shots.screenshot(id, t.as_ref(), params).await
    }

    async fn input(&self, id: &str, req: InputRequest) -> BackendResult<InputResponse> {
        validate_input_request(&req)?;
        let t = self.transport_for(id).await?;
        self.shots.input(id, t.as_ref(), req).await
    }

    async fn screen_of(&self, id: &str) -> BackendResult<Option<ScreenOf>> {
        let (target, t) = self.target_and_transport(id).await?;
        let run = t.run().await?;
        Ok(Some(ScreenOf { target, run }))
    }

    async fn input_for(
        &self,
        id: &str,
        screen: Option<&ScreenOf>,
        req: InputRequest,
    ) -> BackendResult<InputResponse> {
        let Some(screen) = screen else {
            return self.input(id, req).await;
        };
        validate_input_request(&req)?;
        let (target, t) = self.target_and_transport(id).await?;
        if target != screen.target {
            return Err(another_run());
        }
        t.input_for(screen.run.as_deref(), req).await
    }

    async fn step(&self, id: &str, req: StepRequest) -> BackendResult<ScreenshotData> {
        validate_step_request(&req)?;
        let t = self.transport_for(id).await?;
        let input = InputRequest {
            coord_space: req.coord_space,
            actions: req.actions,
        };
        self.shots.input(id, t.as_ref(), input).await?;
        if let Some(ms) = req.settle_ms
            && ms > 0
        {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        self.shots.screenshot(id, t.as_ref(), req.screenshot).await
    }

    async fn resize(
        &self,
        id: &str,
        req: ruxn_api::ResizeRequest,
    ) -> BackendResult<ruxn_api::ResizeResponse> {
        validate_resize_request(&req)?;
        let t = self.transport_for(id).await?;
        t.resize(req).await
    }

    async fn clipboard(&self, id: &str, req: ClipboardRequest) -> BackendResult<()> {
        validate_clipboard_request(&req)?;
        let t = self.transport_for(id).await?;
        t.clipboard(req).await
    }

    async fn stream_token(
        &self,
        id: &str,
        req: StreamTokenRequest,
    ) -> BackendResult<StreamTokenResponse> {
        let (name, ep, _) = self.resolve_display(id, true).await?;
        Ok(hand_off(id, name, ep, &req))
    }

    async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
        self.guesthouse.gpu_share().await
    }

    async fn exec_target(&self, id: &str, req: ExecRequest) -> BackendResult<ExecResponse> {
        validate_identifier("target", id)?;
        validate_exec_request(&req)?;
        let (entry, vm_bin) = self.resolve_agent_target(id).await?;
        if !entry.allow_mcp_exec {
            return Err(BackendError::Forbidden(format!(
                "MCP exec is disabled for VM '{}'. Enable it with `guesthouse-vm set {} allow-mcp-exec on`.",
                entry.target.name, entry.target.id
            )));
        }
        if req.admin && !entry.allow_mcp_admin {
            return Err(BackendError::Forbidden(format!(
                "MCP admin exec is disabled for VM '{}'. Enable it with `guesthouse-vm set {} allow-mcp-admin on`.",
                entry.target.name, entry.target.id
            )));
        }
        guesthouse_agent::run_exec_with_grace(
            vm_bin,
            &entry.target.id,
            &req,
            self.guesthouse.agent_outer_grace,
            self.guesthouse.agent_cancel_grace,
        )
        .await
    }

    async fn cp_target(&self, id: &str, req: CpRequest) -> BackendResult<CpResponse> {
        validate_identifier("target", id)?;
        validate_cp_request(&req)?;
        let (entry, vm_bin) = self.resolve_agent_target(id).await?;
        let folder = entry
            .mcp_folders
            .iter()
            .find(|f| f.name == req.folder)
            .ok_or_else(|| {
                BackendError::Forbidden(format!(
                    "MCP folder '{}' is not allowlisted for VM '{}'",
                    req.folder, entry.target.name
                ))
            })?;
        let allowed = match req.direction {
            CpDirection::Upload => folder.mode.allows_upload(),
            CpDirection::Download => folder.mode.allows_download(),
        };
        if !allowed {
            let need = match req.direction {
                CpDirection::Upload => "read or read_write",
                CpDirection::Download => "write or read_write",
            };
            return Err(BackendError::Forbidden(format!(
                "MCP folder '{}' on VM '{}' does not allow {} (requires {} mode)",
                req.folder,
                entry.target.name,
                req.direction.as_str(),
                need
            )));
        }
        if !folder.hidden && ruxn_api::path_has_hidden_component(&req.host_path) {
            return Err(BackendError::Forbidden(format!(
                "MCP folder '{}' on VM '{}' does not allow hidden files or directories",
                req.folder, entry.target.name
            )));
        }
        let cancel_grace = match req.direction {
            CpDirection::Upload => self.guesthouse.agent_upload_cancel_grace,
            CpDirection::Download => self.guesthouse.agent_cancel_grace,
        };
        guesthouse_agent::run_cp_with_grace(
            vm_bin,
            &entry.target.id,
            &req,
            self.guesthouse.agent_outer_grace,
            cancel_grace,
        )
        .await
    }

    async fn open_pairing(&self, id: &str, seconds: u64) -> BackendResult<Pairing> {
        // By its id: guesthouse-vm would take a name for the machine that has it as its id.
        let (vm_id, via_windows) = self.resolve_guesthouse_id(id).await?;
        self.resolve_display(&vm_id, false).await?;
        if via_windows {
            Pairing::open_windows(self.guesthouse_win.clone(), vm_id, seconds).await
        } else {
            Pairing::open(self.guesthouse.vm_bin.as_deref(), &vm_id, seconds).await
        }
    }

    async fn status_summary(&self) -> ProviderStatus {
        let remoteman_hosts = self.remoteman.list_hosts().len();
        let (guesthouse_vm, guesthouse_machines) =
            if let Ok(entries) = self.guesthouse_win.list_all_targets().await {
                let allowed = entries.iter().filter(|e| e.allow_mcp).count();
                (
                    Some(format!("pipe:{}", self.guesthouse_win.pipe_label())),
                    allowed,
                )
            } else {
                let meta = self.guesthouse.discover_metadata();
                let allowed = meta.values().filter(|m| m.allow_mcp).count();
                (
                    self.guesthouse
                        .vm_bin
                        .as_ref()
                        .map(|p| p.display().to_string()),
                    allowed,
                )
            };
        ProviderStatus {
            backend_name: "local".into(),
            guesthouse_vm,
            remoteman_ctl: self.pool.ctl_bin().map(|p| p.display().to_string()),
            remoteman_hosts,
            guesthouse_machines,
            endpoint: None,
        }
    }
}
