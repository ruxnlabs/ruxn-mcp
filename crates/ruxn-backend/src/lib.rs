//! Pluggable backend trait and implementations (`LocalBackend` and `HttpFleetBackend`).

pub mod http;
mod leases;
pub mod local;
mod local_reaper;
pub mod local_screen;
pub mod providers;
mod shot_space;
pub mod transport;

use std::sync::Arc;

use async_trait::async_trait;
use ruxn_api::{
    CapabilitiesResponse, ClipboardRequest, CpRequest, CpResponse, CreateSnapshotRequest,
    CreateTargetRequest, ExecRequest, ExecResponse, GpuShareResponse, InputRequest, InputResponse,
    LensReportRequest, LensReportResponse, LensTimelineRequest, LensTimelineResponse, PowerAction,
    PowerResponse, ResizeRequest, ResizeResponse, ScreenshotData, ScreenshotParams, SnapshotInfo,
    StepRequest, StreamTokenRequest, StreamTokenResponse, Target, ValidationError,
};

pub use http::HttpFleetBackend;
pub use local::LocalBackend;
pub use providers::pairing::{Answer as PairAnswer, PairState, Pairing, Waiting};

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("not supported: {0}")]
    NotSupported(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("provider error: {0}")]
    Provider(String),
}

impl From<ValidationError> for BackendError {
    fn from(err: ValidationError) -> Self {
        Self::InvalidInput(err.to_string())
    }
}

pub type BackendResult<T> = Result<T, BackendError>;

#[derive(Debug, Clone)]
pub struct ProviderStatus {
    pub backend_name: String,
    pub guesthouse_vm: Option<String>,
    pub remoteman_ctl: Option<String>,
    pub lens_cli: Option<String>,
    pub remoteman_hosts: usize,
    pub guesthouse_machines: usize,
    pub endpoint: Option<String>,
}

impl ProviderStatus {
    pub fn one_line_summary(&self) -> String {
        let gh = self
            .guesthouse_vm
            .as_deref()
            .map(|p| format!("guesthouse-vm={p}"))
            .unwrap_or_else(|| format!("guesthouse-machines={}", self.guesthouse_machines));
        let rm = self
            .remoteman_ctl
            .as_deref()
            .map(|p| format!("remoteman-ctl={p}"))
            .unwrap_or_else(|| "remoteman-ctl=missing".to_owned());
        let lens = self
            .lens_cli
            .as_deref()
            .map(|p| format!("lens={p}"))
            .unwrap_or_else(|| "lens=missing".to_owned());
        if let Some(ep) = &self.endpoint {
            format!("backend={} endpoint={ep}", self.backend_name)
        } else {
            format!(
                "backend={} {gh} {rm} {lens} paired_hosts={}",
                self.backend_name, self.remoteman_hosts
            )
        }
    }
}

/// Whose screen a target's name leads to: a name, and an id too, can be another machine's later, and
/// a machine that was started again shows another screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenOf {
    /// The machine's id, or the address of a host that is none of Guesthouse's machines.
    pub target: String,
    /// The run of the machine, where that is known.
    pub run: Option<String>,
}

#[async_trait]
pub trait Backend: Send + Sync {
    async fn capabilities(&self) -> BackendResult<CapabilitiesResponse>;
    async fn list_targets(&self) -> BackendResult<Vec<Target>>;
    async fn create_target(&self, req: CreateTargetRequest) -> BackendResult<Target>;
    async fn power_target(&self, id: &str, action: PowerAction) -> BackendResult<PowerResponse>;
    async fn list_snapshots(&self, id: &str) -> BackendResult<Vec<SnapshotInfo>>;
    async fn create_snapshot(
        &self,
        id: &str,
        req: CreateSnapshotRequest,
    ) -> BackendResult<SnapshotInfo>;
    async fn restore_snapshot(&self, id: &str, snapshot: &str) -> BackendResult<()>;
    async fn delete_target(&self, id: &str) -> BackendResult<()>;
    async fn screenshot(&self, id: &str, params: ScreenshotParams)
    -> BackendResult<ScreenshotData>;
    async fn input(&self, id: &str, req: InputRequest) -> BackendResult<InputResponse>;
    /// Whose screen `id` leads to now, for input that comes later. `None` if this backend can't tell.
    async fn screen_of(&self, _id: &str) -> BackendResult<Option<ScreenOf>> {
        Ok(None)
    }
    /// Input for the screen that `screen_of` gave. Nothing is sent if `id` leads to another by now.
    async fn input_for(
        &self,
        id: &str,
        _screen: Option<&ScreenOf>,
        req: InputRequest,
    ) -> BackendResult<InputResponse> {
        self.input(id, req).await
    }
    async fn step(&self, id: &str, req: StepRequest) -> BackendResult<ScreenshotData>;
    async fn resize(&self, id: &str, req: ResizeRequest) -> BackendResult<ResizeResponse>;
    async fn clipboard(&self, id: &str, req: ClipboardRequest) -> BackendResult<()>;
    async fn stream_token(
        &self,
        id: &str,
        req: StreamTokenRequest,
    ) -> BackendResult<StreamTokenResponse>;
    async fn gpu_share(&self) -> BackendResult<GpuShareResponse>;
    async fn exec_target(&self, id: &str, _req: ExecRequest) -> BackendResult<ExecResponse> {
        Err(BackendError::NotSupported(format!(
            "exec is not supported for target '{id}'"
        )))
    }
    async fn cp_target(&self, id: &str, _req: CpRequest) -> BackendResult<CpResponse> {
        Err(BackendError::NotSupported(format!(
            "cp is not supported for target '{id}'"
        )))
    }
    async fn lens_timeline(
        &self,
        id: &str,
        _req: LensTimelineRequest,
    ) -> BackendResult<LensTimelineResponse> {
        Err(BackendError::NotSupported(format!(
            "lens_timeline is not supported for target '{id}'"
        )))
    }
    async fn lens_report(
        &self,
        id: &str,
        _req: LensReportRequest,
    ) -> BackendResult<LensReportResponse> {
        Err(BackendError::NotSupported(format!(
            "lens_report is not supported for target '{id}'"
        )))
    }
    /// Opens pairing for a target's remote view and holds it. Only a backend on the computer the
    /// target runs on can: the answer to a device that asks has to come from a person there.
    async fn open_pairing(&self, id: &str, _seconds: u64) -> BackendResult<Pairing> {
        Err(BackendError::NotSupported(format!(
            "pairing for '{id}' can't be opened from here"
        )))
    }
    /// Whether this backend exposes the `gpu_share` tool in MCP tool discovery.
    fn advertises_gpu_share(&self) -> bool {
        true
    }
    async fn status_summary(&self) -> ProviderStatus;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendMode {
    Auto,
    Local,
    Remote,
}

pub fn build_backend(mode: BackendMode) -> BackendResult<Arc<dyn Backend>> {
    let endpoint = std::env::var("RUXN_ENDPOINT")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let api_key = std::env::var("RUXN_API_KEY")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    match mode {
        BackendMode::Remote => {
            let ep = endpoint.ok_or_else(|| {
                BackendError::InvalidInput("RUXN_ENDPOINT must be set for remote backend".into())
            })?;
            Ok(Arc::new(HttpFleetBackend::new(ep, api_key)?))
        }
        BackendMode::Auto if endpoint.is_some() => {
            Ok(Arc::new(HttpFleetBackend::new(endpoint.unwrap(), api_key)?))
        }
        BackendMode::Auto | BackendMode::Local => Ok(Arc::new(LocalBackend::discover())),
    }
}
