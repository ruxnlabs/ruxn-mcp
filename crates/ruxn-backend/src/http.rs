//! `HttpFleetBackend`: maps every `Backend` operation 1:1 to `/v1/...` HTTP endpoints.

use std::fmt;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap};
use reqwest::{Client, Method, Response, StatusCode};
use ruxn_api::{
    ApiErrorBody, CAPABILITY_CP_RECURSIVE, CAPABILITY_EXEC_STDIN, CapabilitiesResponse,
    ClipboardRequest, CpRequest, CpResponse, CreateSnapshotRequest, CreateTargetRequest,
    DEFAULT_CP_TIMEOUT_MS, DEFAULT_EXEC_TIMEOUT_MS, ExecRedactor, ExecRequest, ExecResponse,
    GpuShareResponse, HEADER_CAPTURE_US, HEADER_DISPLAY_HEIGHT, HEADER_DISPLAY_WIDTH,
    HEADER_FRAME_NUMBER, HEADER_IDEMPOTENCY_KEY, ImageFormat, InputRequest, InputResponse,
    LensReportRequest, LensReportResponse, LensTimelineRequest, LensTimelineResponse,
    MAX_LENS_RESPONSE_BYTES, MAX_LENS_TIMEOUT_MS, MAX_SCREENSHOT_BYTES, PowerAction, PowerResponse,
    ResizeRequest, ResizeResponse, ScreenshotData, ScreenshotParams, SnapshotInfo, StepRequest,
    StreamTokenRequest, StreamTokenResponse, Target, sanitize_cp_response, scrub_explicit_secrets,
    validate_clipboard_request, validate_cp_request, validate_cp_response, validate_exec_request,
    validate_identifier, validate_input_request, validate_lens_report_request,
    validate_lens_timeline_request, validate_resize_request, validate_screenshot_params,
    validate_snapshot_request, validate_step_request,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::providers::guesthouse_agent::normalize_exec_response_for;
use crate::providers::lens::{
    remaining_until, sanitize_and_validate_http_report, sanitize_and_validate_http_timeline,
    sanitize_lens_http_error,
};
use crate::{Backend, BackendError, BackendResult, ProviderStatus};

const MAX_JSON_RESPONSE_BYTES: usize = 256 * 1024;
const EXEC_CP_MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_FLEET_JSON_RESPONSE_BYTES: usize = MAX_SCREENSHOT_BYTES;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const AGENT_HTTP_TIMEOUT_GRACE: Duration = Duration::from_secs(30);

fn agent_http_timeout(timeout_ms: u64) -> Duration {
    Duration::from_millis(timeout_ms).saturating_add(AGENT_HTTP_TIMEOUT_GRACE)
}

/// Deducts time spent in pre-flight capability discovery from `wait_ms` (first) and `timeout_ms`
/// (second). Returns `None` once the combined budget has expired so dispatch is refused.
fn consume_deadline_budget(
    timeout_ms: &mut Option<u64>,
    default_timeout_ms: u64,
    wait_ms: &mut Option<u64>,
    elapsed_ms: u64,
) -> Option<u64> {
    let mut rem_timeout = timeout_ms.unwrap_or(default_timeout_ms);
    if elapsed_ms == 0 {
        return Some(rem_timeout.saturating_add(wait_ms.unwrap_or(0)));
    }
    let mut spent = elapsed_ms;
    if let Some(w) = *wait_ms {
        if spent < w {
            *wait_ms = Some(w - spent);
            spent = 0;
        } else {
            spent -= w;
            *wait_ms = None;
        }
    }
    if spent >= rem_timeout {
        return None;
    }
    rem_timeout -= spent;
    *timeout_ms = Some(rem_timeout);
    Some(rem_timeout.saturating_add(wait_ms.unwrap_or(0)))
}

pub struct HttpFleetBackend {
    base_url: String,
    api_key: Option<String>,
    client: Client,
    no_redirect_client: Client,
}

struct JsonCallOptions<'a> {
    idempotent: bool,
    allow_redirects: bool,
    timeout: Option<Duration>,
    max_body_bytes: usize,
    redactor: &'a ExecRedactor,
    pre_send_deadline: Option<(tokio::time::Instant, &'static str)>,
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
        let no_redirect_client = Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| BackendError::Transport(format!("http client init: {e}")))?;
        Ok(Self {
            base_url: trimmed,
            api_key,
            client,
            no_redirect_client,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn build_req_with_client(
        &self,
        client: &Client,
        method: Method,
        path: &str,
        idempotent: bool,
    ) -> reqwest::RequestBuilder {
        let mut req = client.request(method, self.url(path));
        if let Some(key) = &self.api_key {
            req = req.header(AUTHORIZATION, format!("Bearer {key}"));
        }
        if idempotent {
            req = req.header(HEADER_IDEMPOTENCY_KEY, uuid::Uuid::new_v4().to_string());
        }
        req
    }

    fn build_req(&self, method: Method, path: &str, idempotent: bool) -> reqwest::RequestBuilder {
        self.build_req_with_client(&self.client, method, path, idempotent)
    }

    fn api_key_secrets(&self) -> Vec<&str> {
        self.api_key.as_deref().into_iter().collect()
    }

    async fn json_call_with_options<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        opts: JsonCallOptions<'_>,
    ) -> BackendResult<R> {
        let client = if opts.allow_redirects {
            &self.client
        } else {
            &self.no_redirect_client
        };
        let api_secrets = self.api_key_secrets();
        let mut req = self.build_req_with_client(client, method, path, opts.idempotent);
        if let Some(t) = opts.timeout {
            req = req.timeout(t);
        }
        if let Some(b) = body {
            let encoded = serde_json::to_vec(b).map_err(|e| {
                let fallback = if opts.redactor.is_lens_strict() {
                    "failed to serialize Lens request"
                } else if opts.redactor.is_path_redacted() {
                    "failed to serialize json request during copy (<redacted>)"
                } else {
                    "failed to serialize json request during exec (<redacted>)"
                };
                BackendError::InvalidInput(opts.redactor.sanitize_decode_error(
                    &scrub_explicit_secrets(&format!("serialize json request: {e}"), &api_secrets),
                    fallback,
                ))
            })?;
            req = req.header(CONTENT_TYPE, "application/json").body(encoded);
        }
        if let Some((deadline, expired_msg)) = opts.pre_send_deadline
            && tokio::time::Instant::now() >= deadline
        {
            return Err(BackendError::Timeout(expired_msg.into()));
        }
        let resp = req.send().await.map_err(|e| {
            let fallback = if opts.redactor.is_lens_strict() {
                if e.is_timeout() {
                    "remote Lens request timed out"
                } else {
                    "remote Lens request failed"
                }
            } else {
                match (opts.redactor.is_path_redacted(), e.is_timeout()) {
                    (true, true) => "http request timed out during copy (<redacted>)",
                    (true, false) => "http request failed during copy (<redacted>)",
                    (false, true) => "http request timed out during exec (<redacted>)",
                    (false, false) => "http request failed during exec (<redacted>)",
                }
            };
            let raw = scrub_explicit_secrets(&format!("http request failed: {e}"), &api_secrets);
            let msg = opts.redactor.sanitize_peer_error(&raw, fallback);
            if e.is_timeout() {
                BackendError::Timeout(msg)
            } else {
                BackendError::Transport(msg)
            }
        })?;
        let resp = map_error_status_redacted(resp, opts.redactor, &api_secrets).await?;
        let bytes =
            read_bounded_body_redacted(resp, opts.max_body_bytes, opts.redactor, &api_secrets)
                .await?;
        serde_json::from_slice::<R>(&bytes).map_err(|e| {
            let fallback = if opts.redactor.is_lens_strict() {
                "invalid JSON response from remote Lens endpoint"
            } else if opts.redactor.is_path_redacted() {
                "failed to decode json response during copy (<redacted>)"
            } else {
                "failed to decode json response during exec (<redacted>)"
            };
            BackendError::Provider(opts.redactor.sanitize_decode_error(
                &scrub_explicit_secrets(&format!("decode json response: {e}"), &api_secrets),
                fallback,
            ))
        })
    }

    /// Ensures the remote fleet advertises `feature` via `GET /v1/capabilities` before dispatching
    /// requests carrying fields an older fleet server would silently ignore, bounded by the
    /// caller's remaining call-start deadline budget.
    async fn require_fleet_feature(
        &self,
        feature: &str,
        verb: &str,
        budget: Duration,
        expired_msg: &'static str,
        redactor: &ExecRedactor,
    ) -> BackendResult<()> {
        let cap_timeout = budget.min(Duration::from_secs(60));
        if cap_timeout.is_zero() {
            return Err(BackendError::Timeout(expired_msg.into()));
        }
        let fut = self.json_call_with_options::<(), _>(
            Method::GET,
            "/v1/capabilities",
            None,
            JsonCallOptions {
                idempotent: false,
                allow_redirects: false,
                timeout: Some(cap_timeout),
                max_body_bytes: MAX_JSON_RESPONSE_BYTES,
                redactor,
                pre_send_deadline: None,
            },
        );
        let caps: CapabilitiesResponse = match tokio::time::timeout(cap_timeout, fut).await {
            Ok(Ok(c)) => c,
            Err(_) | Ok(Err(BackendError::Timeout(_))) => {
                return Err(BackendError::Timeout(expired_msg.into()));
            }
            Ok(Err(BackendError::NotFound(_))) | Ok(Err(BackendError::NotSupported(_))) => {
                return Err(BackendError::NotSupported(format!(
                    "remote fleet backend does not advertise '{feature}' support, so nothing was {verb}; upgrade the fleet server"
                )));
            }
            Ok(Err(e)) => return Err(e),
        };
        if !caps.features.iter().any(|f| f == feature) {
            return Err(BackendError::NotSupported(format!(
                "remote fleet backend does not advertise '{feature}' support, so nothing was {verb}; upgrade the fleet server"
            )));
        }
        Ok(())
    }

    async fn json_call<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        idempotent: bool,
    ) -> BackendResult<R> {
        let empty = ExecRedactor::empty();
        self.json_call_with_options(
            method,
            path,
            body,
            JsonCallOptions {
                idempotent,
                allow_redirects: true,
                timeout: None,
                max_body_bytes: MAX_JSON_RESPONSE_BYTES,
                redactor: &empty,
                pre_send_deadline: None,
            },
        )
        .await
    }

    async fn fleet_json_call<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        idempotent: bool,
    ) -> BackendResult<R> {
        let empty = ExecRedactor::empty();
        self.json_call_with_options(
            method,
            path,
            body,
            JsonCallOptions {
                idempotent,
                allow_redirects: true,
                timeout: None,
                max_body_bytes: MAX_FLEET_JSON_RESPONSE_BYTES,
                redactor: &empty,
                pre_send_deadline: None,
            },
        )
        .await
    }

    /// Resolves `id` to the canonical fleet `target.id` via `GET /v1/targets` (matching exact id
    /// first, then unique name) under the shared Lens `deadline`. Falls back to `id` only when
    /// the server does not implement `GET /v1/targets` (404/405/501), still requiring strict
    /// `resp.target_id == canonical_id` on the response.
    async fn resolve_lens_target_id_within(
        &self,
        id: &str,
        deadline: Instant,
        pre_send_deadline: tokio::time::Instant,
        redactor: &ExecRedactor,
    ) -> BackendResult<String> {
        let remaining = remaining_until(deadline)?;
        let secrets = self.api_key_secrets();
        let res = self
            .json_call_with_options::<(), Vec<Target>>(
                Method::GET,
                "/v1/targets",
                None,
                JsonCallOptions {
                    idempotent: false,
                    allow_redirects: false,
                    timeout: Some(remaining),
                    max_body_bytes: MAX_FLEET_JSON_RESPONSE_BYTES,
                    redactor,
                    pre_send_deadline: Some((pre_send_deadline, "lens request timed out")),
                },
            )
            .await;
        let targets = match res {
            Ok(list) => list,
            Err(BackendError::NotFound(_) | BackendError::NotSupported(_)) => {
                return Ok(id.to_owned());
            }
            Err(BackendError::Provider(ref msg)) if msg.starts_with("HTTP 405") => {
                return Ok(id.to_owned());
            }
            Err(err) => return Err(sanitize_lens_http_error(err, &secrets)),
        };
        if let Some(exact) = targets.iter().find(|t| t.id == id) {
            return Ok(exact.id.clone());
        }
        let name_matches: Vec<&Target> = targets.iter().filter(|t| t.name == id).collect();
        match name_matches.len() {
            0 => Err(BackendError::NotFound(format!("target '{id}' not found"))),
            1 => Ok(name_matches[0].id.clone()),
            _ => Err(BackendError::Conflict(format!(
                "target name '{id}' is ambiguous; use its machine id"
            ))),
        }
    }

    async fn empty_call<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        idempotent: bool,
    ) -> BackendResult<()> {
        let api_secrets = self.api_key_secrets();
        let mut req = self.build_req(method, path, idempotent);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(|e| {
            BackendError::Transport(scrub_explicit_secrets(
                &format!("http request failed: {e}"),
                &api_secrets,
            ))
        })?;
        let _ = map_error_status_redacted(resp, &ExecRedactor::empty(), &api_secrets).await?;
        Ok(())
    }
}

async fn read_bounded_body(
    resp: Response,
    limit: usize,
    api_secrets: &[&str],
) -> BackendResult<Vec<u8>> {
    read_bounded_body_redacted(resp, limit, &ExecRedactor::empty(), api_secrets).await
}

async fn read_bounded_body_redacted(
    mut resp: Response,
    limit: usize,
    redactor: &ExecRedactor,
    api_secrets: &[&str],
) -> BackendResult<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > limit as u64
    {
        return Err(BackendError::Transport(format!(
            "http response {len} bytes exceeds {limit} byte limit"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        if e.is_timeout() {
            let msg = if redactor.is_lens_strict() {
                "remote Lens request timed out"
            } else if redactor.is_path_redacted() {
                "http request timed out during copy (<redacted>)"
            } else if redactor.has_secrets() {
                "http request timed out during exec (<redacted>)"
            } else {
                "read http response timed out"
            };
            BackendError::Timeout(msg.into())
        } else {
            let fallback = if redactor.is_lens_strict() {
                "remote Lens request failed"
            } else if redactor.is_path_redacted() {
                "http request failed during copy (<redacted>)"
            } else {
                "http request failed during exec (<redacted>)"
            };
            let raw = scrub_explicit_secrets(&format!("read http response: {e}"), api_secrets);
            BackendError::Transport(redactor.sanitize_peer_error(&raw, fallback))
        }
    })? {
        if buf.len().saturating_add(chunk.len()) > limit {
            return Err(BackendError::Transport(format!(
                "http response exceeded {limit} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_bounded_error_text(mut resp: Response, limit: usize) -> (String, bool, bool) {
    let expected_len = resp.content_length();
    let mut truncated = expected_len.is_some_and(|len| len > limit as u64);
    let mut timed_out = false;
    let mut buf = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = limit.saturating_sub(buf.len());
                if remaining == 0 {
                    if !chunk.is_empty() {
                        truncated = true;
                        break;
                    }
                    continue;
                }
                if chunk.len() > remaining {
                    buf.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    break;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                if e.is_timeout() {
                    timed_out = true;
                }
                truncated = true;
                break;
            }
        }
    }
    if let Some(expected) = expected_len
        && (buf.len() as u64) < expected
    {
        truncated = true;
    }
    (
        String::from_utf8_lossy(&buf).into_owned(),
        truncated,
        timed_out,
    )
}

/// Parses `ApiErrorBody.message` only when the response body is a JSON object (rejecting JSON
/// arrays or arbitrary text that serde's tuple-like struct deserialization would otherwise accept).
fn parse_api_error_message(body_text: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body_text)
        .ok()
        .filter(serde_json::Value::is_object)
        .and_then(|v| serde_json::from_value::<ApiErrorBody>(v).ok())
        .map(|b| b.message)
}

async fn map_error_status_redacted(
    resp: Response,
    redactor: &ExecRedactor,
    api_secrets: &[&str],
) -> BackendResult<Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    if status.is_redirection() {
        return Err(BackendError::Transport(format!(
            "unexpected HTTP redirect {status}; refusing to replay non-idempotent request"
        )));
    }
    let (body_text, truncated, timed_out) =
        read_bounded_error_text(resp, MAX_ERROR_BODY_BYTES).await;
    if timed_out {
        let timeout_msg = if redactor.is_lens_strict() {
            "remote Lens request timed out"
        } else if redactor.is_path_redacted() {
            "remote copy timed out (<redacted>)"
        } else if redactor.has_secrets() {
            "remote exec timed out (<redacted>)"
        } else {
            "read http error response timed out"
        };
        return Err(BackendError::Timeout(timeout_msg.into()));
    }
    let msg = if redactor.is_lens_strict() {
        if truncated {
            status.to_string()
        } else if let Some(raw_msg) = parse_api_error_message(&body_text) {
            let no_keys = scrub_explicit_secrets(&raw_msg, api_secrets);
            redactor.sanitize_peer_error(&no_keys, &status.to_string())
        } else {
            status.to_string()
        }
    } else if redactor.is_restricted() {
        // Never echo arbitrary HTTP error body bytes when stdin/env is present, or path-like
        // peer diagnostics on cp; truncated/incomplete bodies always use static fallbacks.
        let fallback = if redactor.is_path_redacted() {
            match status {
                StatusCode::NOT_IMPLEMENTED => "remote backend does not support copy (<redacted>)",
                StatusCode::FORBIDDEN => "remote backend denied copy (<redacted>)",
                StatusCode::NOT_FOUND => "remote target not found (<redacted>)",
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                    "remote backend rejected copy (<redacted>)"
                }
                StatusCode::CONFLICT => "remote backend reported conflict for copy (<redacted>)",
                StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT => {
                    "remote copy timed out (<redacted>)"
                }
                _ => "remote copy failed (<redacted>)",
            }
        } else {
            match status {
                StatusCode::NOT_IMPLEMENTED => "remote backend does not support exec (<redacted>)",
                StatusCode::FORBIDDEN => "remote backend denied exec (<redacted>)",
                StatusCode::NOT_FOUND => "remote target not found (<redacted>)",
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                    "remote backend rejected exec (<redacted>)"
                }
                StatusCode::CONFLICT => "remote backend reported conflict for exec (<redacted>)",
                StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT => {
                    "remote exec timed out (<redacted>)"
                }
                _ => "remote exec failed (<redacted>)",
            }
        };
        if truncated {
            fallback.to_owned()
        } else {
            let raw_msg = parse_api_error_message(&body_text).unwrap_or(body_text);
            let no_keys = if redactor.has_secrets() {
                raw_msg
            } else {
                scrub_explicit_secrets(&raw_msg, api_secrets)
            };
            redactor.sanitize_peer_error(&no_keys, fallback)
        }
    } else {
        let raw_msg = parse_api_error_message(&body_text).unwrap_or_else(|| {
            if body_text.trim().is_empty() {
                status.to_string()
            } else {
                body_text
            }
        });
        scrub_explicit_secrets(&raw_msg, api_secrets)
    };
    Err(match status {
        StatusCode::NOT_IMPLEMENTED => BackendError::NotSupported(msg),
        StatusCode::FORBIDDEN => BackendError::Forbidden(msg),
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
        self.fleet_json_call::<(), _>(Method::GET, "/v1/targets", None, false)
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
        self.fleet_json_call::<(), _>(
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
        let api_secrets = self.api_key_secrets();
        let resp = self
            .build_req(Method::GET, &format!("/v1/targets/{id}/screenshot"), false)
            .query(&query)
            .send()
            .await
            .map_err(|e| {
                BackendError::Transport(scrub_explicit_secrets(
                    &format!("screenshot http failed: {e}"),
                    &api_secrets,
                ))
            })?;
        let resp = map_error_status_redacted(resp, &ExecRedactor::empty(), &api_secrets).await?;
        let headers = resp.headers().clone();
        let bytes = read_bounded_body(resp, MAX_SCREENSHOT_BYTES, &api_secrets).await?;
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
        let api_secrets = self.api_key_secrets();
        let resp = self
            .build_req(Method::POST, &format!("/v1/targets/{id}/step"), false)
            .json(&req)
            .send()
            .await
            .map_err(|e| {
                BackendError::Transport(scrub_explicit_secrets(
                    &format!("step http failed: {e}"),
                    &api_secrets,
                ))
            })?;
        let resp = map_error_status_redacted(resp, &ExecRedactor::empty(), &api_secrets).await?;
        let headers = resp.headers().clone();
        let bytes = read_bounded_body(resp, MAX_SCREENSHOT_BYTES, &api_secrets).await?;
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
        self.fleet_json_call::<(), _>(Method::GET, "/v1/gpu-share", None, false)
            .await
    }

    async fn exec_target(&self, id: &str, mut req: ExecRequest) -> BackendResult<ExecResponse> {
        validate_identifier("target", id)?;
        validate_exec_request(&req)?;
        let started = tokio::time::Instant::now();
        let initial_budget_ms = req
            .timeout_ms
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_MS)
            .saturating_add(req.wait_ms.unwrap_or(0));
        let deadline = started + Duration::from_millis(initial_budget_ms);
        let redactor = ExecRedactor::from_request(&req);
        let (remaining_budget_ms, pre_send_deadline) = if req.has_stdin() {
            const EXPIRED: &str =
                "The time was up before the command was sent, so nothing was started.";
            self.require_fleet_feature(
                CAPABILITY_EXEC_STDIN,
                "run",
                deadline.saturating_duration_since(tokio::time::Instant::now()),
                EXPIRED,
                &redactor,
            )
            .await?;
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let rem = consume_deadline_budget(
                &mut req.timeout_ms,
                DEFAULT_EXEC_TIMEOUT_MS,
                &mut req.wait_ms,
                elapsed_ms,
            )
            .ok_or_else(|| BackendError::Timeout(EXPIRED.into()))?;
            (rem, Some((deadline, EXPIRED)))
        } else {
            (initial_budget_ms, None)
        };
        let timeout = agent_http_timeout(remaining_budget_ms);
        let resp: ExecResponse = self
            .json_call_with_options(
                Method::POST,
                &format!("/v1/targets/{id}/exec"),
                Some(&req),
                JsonCallOptions {
                    idempotent: false,
                    allow_redirects: false,
                    timeout: Some(timeout),
                    max_body_bytes: EXEC_CP_MAX_RESPONSE_BYTES,
                    redactor: &redactor,
                    pre_send_deadline,
                },
            )
            .await?;
        Ok(normalize_exec_response_for(resp, &redactor))
    }

    async fn cp_target(&self, id: &str, mut req: CpRequest) -> BackendResult<CpResponse> {
        validate_identifier("target", id)?;
        validate_cp_request(&req)?;
        let started = tokio::time::Instant::now();
        let initial_budget_ms = req
            .timeout_ms
            .unwrap_or(DEFAULT_CP_TIMEOUT_MS)
            .saturating_add(req.wait_ms.unwrap_or(0));
        let deadline = started + Duration::from_millis(initial_budget_ms);
        let cp_redactor = ExecRedactor::for_cp();
        let (remaining_budget_ms, pre_send_deadline) = if req.recursive {
            const EXPIRED: &str =
                "The time was up before the copy was sent, so nothing was started.";
            self.require_fleet_feature(
                CAPABILITY_CP_RECURSIVE,
                "copied",
                deadline.saturating_duration_since(tokio::time::Instant::now()),
                EXPIRED,
                &cp_redactor,
            )
            .await?;
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let rem = consume_deadline_budget(
                &mut req.timeout_ms,
                DEFAULT_CP_TIMEOUT_MS,
                &mut req.wait_ms,
                elapsed_ms,
            )
            .ok_or_else(|| BackendError::Timeout(EXPIRED.into()))?;
            (rem, Some((deadline, EXPIRED)))
        } else {
            (initial_budget_ms, None)
        };
        let timeout = agent_http_timeout(remaining_budget_ms);
        let mut resp: CpResponse = self
            .json_call_with_options(
                Method::POST,
                &format!("/v1/targets/{id}/cp"),
                Some(&req),
                JsonCallOptions {
                    idempotent: false,
                    allow_redirects: false,
                    timeout: Some(timeout),
                    max_body_bytes: EXEC_CP_MAX_RESPONSE_BYTES,
                    redactor: &cp_redactor,
                    pre_send_deadline,
                },
            )
            .await?;
        validate_cp_response(&resp).map_err(|e| BackendError::Transport(e.to_string()))?;
        sanitize_cp_response(&mut resp);
        Ok(resp)
    }

    async fn lens_timeline(
        &self,
        id: &str,
        req: LensTimelineRequest,
    ) -> BackendResult<LensTimelineResponse> {
        validate_identifier("target", id)?;
        validate_lens_timeline_request(&req)?;
        let budget = Duration::from_millis(MAX_LENS_TIMEOUT_MS);
        let deadline = Instant::now() + budget;
        let pre_send_deadline = tokio::time::Instant::now() + budget;
        let redactor = ExecRedactor::for_lens();
        let secrets = self.api_key_secrets();
        let canonical_id = self
            .resolve_lens_target_id_within(id, deadline, pre_send_deadline, &redactor)
            .await?;
        let remaining = remaining_until(deadline)?;
        let resp: LensTimelineResponse = self
            .json_call_with_options(
                Method::POST,
                &format!("/v1/targets/{canonical_id}/lens/timeline"),
                Some(&req),
                JsonCallOptions {
                    idempotent: false,
                    allow_redirects: false,
                    timeout: Some(remaining),
                    max_body_bytes: MAX_LENS_RESPONSE_BYTES,
                    redactor: &redactor,
                    pre_send_deadline: Some((pre_send_deadline, "lens request timed out")),
                },
            )
            .await
            .map_err(|e| sanitize_lens_http_error(e, &secrets))?;
        sanitize_and_validate_http_timeline(resp, &canonical_id, &req)
    }

    async fn lens_report(
        &self,
        id: &str,
        req: LensReportRequest,
    ) -> BackendResult<LensReportResponse> {
        validate_identifier("target", id)?;
        validate_lens_report_request(&req)?;
        let budget = Duration::from_millis(MAX_LENS_TIMEOUT_MS);
        let deadline = Instant::now() + budget;
        let pre_send_deadline = tokio::time::Instant::now() + budget;
        let redactor = ExecRedactor::for_lens();
        let secrets = self.api_key_secrets();
        let canonical_id = self
            .resolve_lens_target_id_within(id, deadline, pre_send_deadline, &redactor)
            .await?;
        let remaining = remaining_until(deadline)?;
        let resp: LensReportResponse = self
            .json_call_with_options(
                Method::POST,
                &format!("/v1/targets/{canonical_id}/lens/report"),
                Some(&req),
                JsonCallOptions {
                    idempotent: false,
                    allow_redirects: false,
                    timeout: Some(remaining),
                    max_body_bytes: MAX_LENS_RESPONSE_BYTES,
                    redactor: &redactor,
                    pre_send_deadline: Some((pre_send_deadline, "lens request timed out")),
                },
            )
            .await
            .map_err(|e| sanitize_lens_http_error(e, &secrets))?;
        sanitize_and_validate_http_report(resp, &canonical_id, &req)
    }

    async fn status_summary(&self) -> ProviderStatus {
        ProviderStatus {
            backend_name: "http-fleet".into(),
            guesthouse_vm: None,
            remoteman_ctl: None,
            lens_cli: None,
            remoteman_hosts: 0,
            guesthouse_machines: 0,
            endpoint: Some(self.base_url.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_http_timeouts_exceed_command_and_copy_defaults() {
        let exec_timeout = agent_http_timeout(DEFAULT_EXEC_TIMEOUT_MS);
        assert_eq!(exec_timeout, Duration::from_secs(630));
        assert!(exec_timeout > Duration::from_millis(DEFAULT_EXEC_TIMEOUT_MS));

        let cp_timeout = agent_http_timeout(DEFAULT_CP_TIMEOUT_MS);
        assert_eq!(cp_timeout, Duration::from_secs(150));
        assert!(cp_timeout > Duration::from_millis(DEFAULT_CP_TIMEOUT_MS));
    }

    #[tokio::test]
    async fn lens_error_body_read_timeout_returns_timeout_without_leaking() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let hdr = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        });

        let client = Client::builder()
            .timeout(Duration::from_millis(120))
            .build()
            .unwrap();
        let resp = client
            .get(format!("http://{addr}/v1/targets"))
            .send()
            .await
            .unwrap();
        let err = map_error_status_redacted(resp, &ExecRedactor::for_lens(), &["secret-key"])
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Timeout(_)), "{err:?}");
        assert_eq!(err.to_string(), "timeout: remote Lens request timed out");
        server.abort();
    }
}
