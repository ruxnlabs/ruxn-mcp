//! `HttpFleetBackend`: maps every `Backend` operation 1:1 to `/v1/...` HTTP endpoints.

use std::fmt;

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap};
use reqwest::{Client, Method, Response, StatusCode};
use ruxn_api::{
    ApiErrorBody, CapabilitiesResponse, ClipboardRequest, CreateSnapshotRequest,
    CreateTargetRequest, GpuShareResponse, HEADER_CAPTURE_US, HEADER_DISPLAY_HEIGHT,
    HEADER_DISPLAY_WIDTH, HEADER_FRAME_NUMBER, HEADER_IDEMPOTENCY_KEY, ImageFormat, InputRequest,
    InputResponse, MAX_SCREENSHOT_BYTES, PowerAction, PowerResponse, ResizeRequest, ResizeResponse,
    ScreenshotData, ScreenshotParams, SnapshotInfo, StepRequest, StreamTokenRequest,
    StreamTokenResponse, Target, validate_clipboard_request, validate_identifier,
    validate_input_request, validate_resize_request, validate_screenshot_params,
    validate_snapshot_request, validate_step_request,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Backend, BackendError, BackendResult, ProviderStatus};

pub struct HttpFleetBackend {
    base_url: String,
    api_key: Option<String>,
    client: Client,
}

impl fmt::Debug for HttpFleetBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpFleetBackend")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl HttpFleetBackend {
    pub fn new(base_url: String, api_key: Option<String>) -> BackendResult<Self> {
        let trimmed = base_url.trim().trim_end_matches('/').to_owned();
        if trimmed.is_empty()
            || (!trimmed.starts_with("http://") && !trimmed.starts_with("https://"))
        {
            return Err(BackendError::InvalidInput(format!(
                "invalid RUXN_ENDPOINT '{trimmed}'"
            )));
        }
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .map_err(|e| BackendError::Transport(format!("http client init: {e}")))?;
        Ok(Self {
            base_url: trimmed,
            api_key,
            client,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn build_req(&self, method: Method, path: &str, idempotent: bool) -> reqwest::RequestBuilder {
        let mut req = self.client.request(method, self.url(path));
        if let Some(key) = &self.api_key {
            req = req.header(AUTHORIZATION, format!("Bearer {key}"));
        }
        if idempotent {
            req = req.header(HEADER_IDEMPOTENCY_KEY, uuid::Uuid::new_v4().to_string());
        }
        req
    }

    async fn json_call<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        idempotent: bool,
    ) -> BackendResult<R> {
        let mut req = self.build_req(method, path, idempotent);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| BackendError::Transport(format!("http request failed: {e}")))?;
        let resp = map_error_status(resp).await?;
        resp.json::<R>()
            .await
            .map_err(|e| BackendError::Provider(format!("decode json response: {e}")))
    }

    async fn empty_call<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        idempotent: bool,
    ) -> BackendResult<()> {
        let mut req = self.build_req(method, path, idempotent);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| BackendError::Transport(format!("http request failed: {e}")))?;
        let _ = map_error_status(resp).await?;
        Ok(())
    }
}

async fn map_error_status(resp: Response) -> BackendResult<Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body_text = resp.text().await.unwrap_or_default();
    let msg = serde_json::from_str::<ApiErrorBody>(&body_text)
        .map(|b| b.message)
        .unwrap_or_else(|_| {
            if body_text.trim().is_empty() {
                status.to_string()
            } else {
                body_text
            }
        });
    Err(match status {
        StatusCode::NOT_IMPLEMENTED => BackendError::NotSupported(msg),
        StatusCode::NOT_FOUND => BackendError::NotFound(msg),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            BackendError::InvalidInput(msg)
        }
        StatusCode::CONFLICT => BackendError::Conflict(msg),
        StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT => BackendError::Timeout(msg),
        _ => BackendError::Provider(format!("HTTP {status}: {msg}")),
    })
}

fn parse_binary_screenshot(
    headers: &HeaderMap,
    bytes: Vec<u8>,
    fallback_fmt: ImageFormat,
) -> BackendResult<ScreenshotData> {
    if bytes.len() > MAX_SCREENSHOT_BYTES {
        return Err(BackendError::Transport(format!(
            "screenshot {} bytes exceeds {MAX_SCREENSHOT_BYTES} limit",
            bytes.len()
        )));
    }
    let format = match headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        Some(ct) if ct.starts_with("image/png") => ImageFormat::Png,
        Some(ct) if ct.starts_with("image/webp") => ImageFormat::Webp,
        Some(ct) if ct.starts_with("image/jpeg") => ImageFormat::Jpeg,
        _ => fallback_fmt,
    };
    let width = header_u32(headers, HEADER_DISPLAY_WIDTH).unwrap_or(0);
    let height = header_u32(headers, HEADER_DISPLAY_HEIGHT).unwrap_or(0);
    let frame_number = header_u32(headers, HEADER_FRAME_NUMBER);
    let capture_us = header_u64(headers, HEADER_CAPTURE_US);
    Ok(ScreenshotData {
        bytes,
        format,
        width,
        height,
        frame_number,
        capture_us,
    })
}

fn header_u32(headers: &HeaderMap, name: &str) -> Option<u32> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
}

fn header_u64(headers: &HeaderMap, name: &str) -> Option<u64> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
}

#[async_trait]
impl Backend for HttpFleetBackend {
    async fn capabilities(&self) -> BackendResult<CapabilitiesResponse> {
        self.json_call::<(), _>(Method::GET, "/v1/capabilities", None, false)
            .await
    }

    async fn list_targets(&self) -> BackendResult<Vec<Target>> {
        self.json_call::<(), _>(Method::GET, "/v1/targets", None, false)
            .await
    }

    async fn create_target(&self, req: CreateTargetRequest) -> BackendResult<Target> {
        self.json_call(Method::POST, "/v1/targets", Some(&req), true)
            .await
    }

    async fn power_target(&self, id: &str, action: PowerAction) -> BackendResult<PowerResponse> {
        validate_identifier("target", id)?;
        let op = match action {
            PowerAction::Start => "start",
            PowerAction::Stop => "stop",
            PowerAction::Off => "off",
            PowerAction::Reset => "reset",
        };
        let path = format!("/v1/targets/{id}/{op}");
        self.json_call::<(), _>(Method::POST, &path, None, true)
            .await
    }

    async fn list_snapshots(&self, id: &str) -> BackendResult<Vec<SnapshotInfo>> {
        validate_identifier("target", id)?;
        self.json_call::<(), _>(
            Method::GET,
            &format!("/v1/targets/{id}/snapshots"),
            None,
            false,
        )
        .await
    }

    async fn create_snapshot(
        &self,
        id: &str,
        req: CreateSnapshotRequest,
    ) -> BackendResult<SnapshotInfo> {
        validate_identifier("target", id)?;
        validate_snapshot_request(&req)?;
        self.json_call(
            Method::POST,
            &format!("/v1/targets/{id}/snapshots"),
            Some(&req),
            true,
        )
        .await
    }

    async fn restore_snapshot(&self, id: &str, snapshot: &str) -> BackendResult<()> {
        validate_identifier("target", id)?;
        validate_identifier("snapshot", snapshot)?;
        self.empty_call::<()>(
            Method::POST,
            &format!("/v1/targets/{id}/snapshots/{snapshot}/restore"),
            None,
            true,
        )
        .await
    }

    async fn delete_target(&self, id: &str) -> BackendResult<()> {
        validate_identifier("target", id)?;
        self.empty_call::<()>(Method::DELETE, &format!("/v1/targets/{id}"), None, true)
            .await
    }

    async fn screenshot(
        &self,
        id: &str,
        params: ScreenshotParams,
    ) -> BackendResult<ScreenshotData> {
        validate_identifier("target", id)?;
        validate_screenshot_params(&params)?;
        let mut query = vec![("format", params.format.as_str().to_owned())];
        if let Some(q) = params.quality {
            query.push(("quality", q.to_string()));
        }
        if let Some(w) = params.max_width {
            query.push(("max_width", w.to_string()));
        }
        let resp = self
            .build_req(Method::GET, &format!("/v1/targets/{id}/screenshot"), false)
            .query(&query)
            .send()
            .await
            .map_err(|e| BackendError::Transport(format!("screenshot http failed: {e}")))?;
        let resp = map_error_status(resp).await?;
        let headers = resp.headers().clone();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| BackendError::Transport(format!("read screenshot bytes: {e}")))?
            .to_vec();
        parse_binary_screenshot(&headers, bytes, params.format)
    }

    async fn input(&self, id: &str, req: InputRequest) -> BackendResult<InputResponse> {
        validate_identifier("target", id)?;
        validate_input_request(&req)?;
        self.json_call(
            Method::POST,
            &format!("/v1/targets/{id}/input"),
            Some(&req),
            false,
        )
        .await
    }

    async fn step(&self, id: &str, req: StepRequest) -> BackendResult<ScreenshotData> {
        validate_identifier("target", id)?;
        validate_step_request(&req)?;
        let fallback_fmt = req.screenshot.format;
        let resp = self
            .build_req(Method::POST, &format!("/v1/targets/{id}/step"), false)
            .json(&req)
            .send()
            .await
            .map_err(|e| BackendError::Transport(format!("step http failed: {e}")))?;
        let resp = map_error_status(resp).await?;
        let headers = resp.headers().clone();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| BackendError::Transport(format!("read step screenshot bytes: {e}")))?
            .to_vec();
        parse_binary_screenshot(&headers, bytes, fallback_fmt)
    }

    async fn resize(&self, id: &str, req: ResizeRequest) -> BackendResult<ResizeResponse> {
        validate_identifier("target", id)?;
        validate_resize_request(&req)?;
        self.json_call(
            Method::POST,
            &format!("/v1/targets/{id}/resize"),
            Some(&req),
            false,
        )
        .await
    }

    async fn clipboard(&self, id: &str, req: ClipboardRequest) -> BackendResult<()> {
        validate_identifier("target", id)?;
        validate_clipboard_request(&req)?;
        self.empty_call(
            Method::POST,
            &format!("/v1/targets/{id}/clipboard"),
            Some(&req),
            false,
        )
        .await
    }

    async fn stream_token(
        &self,
        id: &str,
        req: StreamTokenRequest,
    ) -> BackendResult<StreamTokenResponse> {
        validate_identifier("target", id)?;
        self.json_call(
            Method::POST,
            &format!("/v1/targets/{id}/stream-token"),
            Some(&req),
            false,
        )
        .await
    }

    async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
        self.json_call::<(), _>(Method::GET, "/v1/gpu-share", None, false)
            .await
    }

    async fn status_summary(&self) -> ProviderStatus {
        ProviderStatus {
            backend_name: "http-fleet".into(),
            guesthouse_vm: None,
            remoteman_ctl: None,
            remoteman_hosts: 0,
            guesthouse_machines: 0,
            endpoint: Some(self.base_url.clone()),
        }
    }
}
