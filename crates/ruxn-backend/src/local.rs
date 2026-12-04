//! `LocalBackend`: composes `GuesthouseProvider`, `RemotemanProvider`, `TransportPool`, and TTL reaper.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ruxn_api::{
    CapabilitiesResponse, ClipboardRequest, CreateSnapshotRequest, CreateTargetRequest,
    GpuShareResponse, InputRequest, InputResponse, PowerAction, PowerResponse, ScreenshotData,
    ScreenshotParams, SnapshotInfo, StepRequest, StreamTokenRequest, StreamTokenResponse, Target,
    validate_clipboard_request, validate_identifier, validate_input_request,
    validate_resize_request, validate_screenshot_params, validate_snapshot_request,
    validate_step_request,
};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::providers::guesthouse::GuesthouseProvider;
use crate::providers::remoteman::{RemotemanHost, RemotemanProvider};
use crate::transport::{DisplayEndpoint, DisplayTransport, TransportPool, discover_remoteman_ctl};
use crate::{Backend, BackendError, BackendResult, ProviderStatus};

const DEFAULT_REAPER_INTERVAL: Duration = Duration::from_secs(5);

pub struct LocalBackend {
    guesthouse: GuesthouseProvider,
    remoteman: RemotemanProvider,
    pool: Arc<TransportPool>,
    ttl_deadlines: Arc<Mutex<HashMap<String, Instant>>>,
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
        Self::with_providers(
            GuesthouseProvider::discover(),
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
        let backend = Self {
            guesthouse,
            remoteman,
            pool: Arc::new(TransportPool::new(ctl_bin)),
            ttl_deadlines: Arc::new(Mutex::new(HashMap::new())),
            reaper_interval,
            reaper_task: Mutex::new(None),
        };
        if let Ok(mut guard) = backend.reaper_task.try_lock() {
            *guard = Self::try_spawn_reaper(
                backend.guesthouse.clone(),
                backend.pool.clone(),
                backend.ttl_deadlines.clone(),
                reaper_interval,
            );
        }
        backend
    }

    fn try_spawn_reaper(
        guesthouse: GuesthouseProvider,
        pool: Arc<TransportPool>,
        deadlines: Arc<Mutex<HashMap<String, Instant>>>,
        interval: Duration,
    ) -> Option<JoinHandle<()>> {
        tokio::runtime::Handle::try_current().ok().map(|_| {
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    pool.reap_idle().await;
                    let now = Instant::now();
                    let expired: Vec<String> = {
                        let guard = deadlines.lock().await;
                        guard
                            .iter()
                            .filter(|(_, dl)| **dl <= now)
                            .map(|(id, _)| id.clone())
                            .collect()
                    };
                    for id in expired {
                        pool.evict(&id).await;
                        let _ = guesthouse.power(&id, PowerAction::Off).await;
                        let _ = guesthouse.delete_target(&id).await;
                        deadlines.lock().await.remove(&id);
                    }
                }
            })
        })
    }

    async fn ensure_reaper(&self) {
        let mut guard = self.reaper_task.lock().await;
        if guard.is_none() {
            *guard = Self::try_spawn_reaper(
                self.guesthouse.clone(),
                self.pool.clone(),
                self.ttl_deadlines.clone(),
                self.reaper_interval,
            );
        }
    }

    /// Runs a single TTL reaper pass immediately (useful for deterministic tests).
    pub async fn reap_expired_now(&self) {
        let now = Instant::now();
        let expired: Vec<String> = {
            let guard = self.ttl_deadlines.lock().await;
            guard
                .iter()
                .filter(|(_, dl)| **dl <= now)
                .map(|(id, _)| id.clone())
                .collect()
        };
        for id in expired {
            self.pool.evict(&id).await;
            let _ = self.guesthouse.power(&id, PowerAction::Off).await;
            let _ = self.guesthouse.delete_target(&id).await;
            self.ttl_deadlines.lock().await.remove(&id);
        }
    }

    async fn resolve_display(&self, id: &str) -> BackendResult<(String, DisplayEndpoint)> {
        validate_identifier("target", id)?;
        let vm_list = self.guesthouse.list_targets().await?;
        for (target, ep_opt) in vm_list {
            if target.id == id || target.name == id {
                let ep = ep_opt.ok_or_else(|| {
                    BackendError::NotSupported(format!(
                        "VM '{}' does not have remote view enabled",
                        target.name
                    ))
                })?;
                return Ok((target.name, ep));
            }
        }
        let hosts = self.remoteman.list_hosts();
        if let Some(h) = hosts
            .into_iter()
            .find(|h| h.id == id || h.name == id || h.addr == id)
        {
            return Ok((
                h.name,
                DisplayEndpoint {
                    addr: h.addr,
                    fingerprint: h.fingerprint,
                    state_dir: h.state_dir,
                    placement: h.placement,
                    relay: h.relay,
                    relay_token: h.relay_token,
                    relay_tls: h.relay_tls,
                    relay_tls_fp: h.relay_tls_fp,
                },
            ));
        }
        Err(BackendError::NotFound(format!("target '{id}' not found")))
    }

    async fn transport_for(&self, id: &str) -> BackendResult<Arc<dyn DisplayTransport>> {
        let (_, endpoint) = self.resolve_display(id).await?;
        self.pool.get_or_create(id, endpoint).await
    }

    async fn resolve_guesthouse_id(&self, id: &str) -> BackendResult<String> {
        validate_identifier("target", id)?;
        let vms = self.guesthouse.list_targets().await?;
        if let Some((t, _)) = vms.into_iter().find(|(t, _)| t.id == id || t.name == id) {
            return Ok(t.id);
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
}

#[async_trait]
impl Backend for LocalBackend {
    async fn capabilities(&self) -> BackendResult<CapabilitiesResponse> {
        let mut features = Vec::new();
        if self.guesthouse.has_lifecycle() {
            features.extend([
                "lifecycle".to_owned(),
                "throwaway".to_owned(),
                "snapshots".to_owned(),
                "gpu_share".to_owned(),
            ]);
        }
        if self.pool.ctl_bin().is_some() {
            features.extend([
                "observe".to_owned(),
                "input".to_owned(),
                "resize".to_owned(),
                "clipboard".to_owned(),
                "stream_token".to_owned(),
            ]);
        }
        Ok(CapabilitiesResponse {
            version: ruxn_api::API_VERSION.to_owned(),
            features,
        })
    }

    async fn list_targets(&self) -> BackendResult<Vec<Target>> {
        let mut targets = Vec::new();
        let has_ctl = self.pool.ctl_bin().is_some();
        for (mut vm, ep) in self.guesthouse.list_targets().await? {
            if ep.is_some() && has_ctl {
                for cap in ["observe", "input", "resize", "clipboard", "stream_token"] {
                    if !vm.capabilities.iter().any(|c| c == cap) {
                        vm.capabilities.push(cap.to_owned());
                    }
                }
            }
            targets.push(vm);
        }
        for host in self.remoteman.list_hosts() {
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
        let target = self.guesthouse.create_throwaway(&req).await?;
        if let Some(ttl) = req.ttl_seconds {
            self.ensure_reaper().await;
            let deadline = Instant::now() + Duration::from_secs(ttl);
            self.ttl_deadlines
                .lock()
                .await
                .insert(target.id.clone(), deadline);
        }
        Ok(target)
    }

    async fn power_target(&self, id: &str, action: PowerAction) -> BackendResult<PowerResponse> {
        let vm_id = self.resolve_guesthouse_id(id).await?;
        if matches!(action, PowerAction::Stop | PowerAction::Off) {
            self.pool.evict(id).await;
            self.pool.evict(&vm_id).await;
        }
        self.guesthouse.power(&vm_id, action).await
    }

    async fn list_snapshots(&self, id: &str) -> BackendResult<Vec<SnapshotInfo>> {
        let vm_id = self.resolve_guesthouse_id(id).await?;
        self.guesthouse.list_snapshots(&vm_id).await
    }

    async fn create_snapshot(
        &self,
        id: &str,
        req: CreateSnapshotRequest,
    ) -> BackendResult<SnapshotInfo> {
        validate_snapshot_request(&req)?;
        let vm_id = self.resolve_guesthouse_id(id).await?;
        self.guesthouse.create_snapshot(&vm_id, &req).await
    }

    async fn restore_snapshot(&self, id: &str, snapshot: &str) -> BackendResult<()> {
        let vm_id = self.resolve_guesthouse_id(id).await?;
        self.guesthouse.restore_snapshot(&vm_id, snapshot).await
    }

    async fn delete_target(&self, id: &str) -> BackendResult<()> {
        let vm_id = self.resolve_guesthouse_id(id).await?;
        self.pool.evict(id).await;
        self.pool.evict(&vm_id).await;
        self.ttl_deadlines.lock().await.remove(&vm_id);
        self.guesthouse.delete_target(&vm_id).await
    }

    async fn screenshot(
        &self,
        id: &str,
        params: ScreenshotParams,
    ) -> BackendResult<ScreenshotData> {
        validate_screenshot_params(&params)?;
        let t = self.transport_for(id).await?;
        t.screenshot(params).await
    }

    async fn input(&self, id: &str, req: InputRequest) -> BackendResult<InputResponse> {
        validate_input_request(&req)?;
        let t = self.transport_for(id).await?;
        t.input(req).await
    }

    async fn step(&self, id: &str, req: StepRequest) -> BackendResult<ScreenshotData> {
        validate_step_request(&req)?;
        let t = self.transport_for(id).await?;
        t.input(InputRequest {
            coord_space: req.coord_space,
            actions: req.actions,
        })
        .await?;
        if let Some(ms) = req.settle_ms
            && ms > 0
        {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        t.screenshot(req.screenshot).await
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
        let (name, ep) = self.resolve_display(id).await?;
        let host = RemotemanHost {
            id: id.to_owned(),
            name,
            addr: ep.addr,
            os: None,
            fingerprint: ep.fingerprint.clone(),
            placement: ep.placement,
            state_dir: ep.state_dir,
            relay: ep.relay.clone(),
            relay_token: None,
            relay_tls: ep.relay_tls,
            relay_tls_fp: ep.relay_tls_fp,
        };
        Ok(StreamTokenResponse {
            mode: req.mode,
            remoteman_uri: host.remoteman_uri(),
            fingerprint: ep.fingerprint,
            relay_url: ep.relay,
            token: None,
            expires_at: None,
        })
    }

    async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
        self.guesthouse.gpu_share().await
    }

    async fn status_summary(&self) -> ProviderStatus {
        let remoteman_hosts = self.remoteman.list_hosts().len();
        let guesthouse_machines = self.guesthouse.discover_metadata().len();
        ProviderStatus {
            backend_name: "local".into(),
            guesthouse_vm: self
                .guesthouse
                .vm_bin
                .as_ref()
                .map(|p| p.display().to_string()),
            remoteman_ctl: self.pool.ctl_bin().map(|p| p.display().to_string()),
            remoteman_hosts,
            guesthouse_machines,
            endpoint: None,
        }
    }
}
