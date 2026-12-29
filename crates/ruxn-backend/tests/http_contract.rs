use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use ruxn_api::{
    ApiErrorBody, CapabilitiesResponse, ClipboardRequest, CoordSpace, CpDirection, CpRequest,
    CpResponse, CreateSnapshotRequest, CreateTargetRequest, ExecRequest, ExecResponse,
    GpuCardShare, GpuShareResponse, HEADER_CAPTURE_US, HEADER_DISPLAY_HEIGHT, HEADER_DISPLAY_WIDTH,
    HEADER_FRAME_NUMBER, HEADER_IDEMPOTENCY_KEY, ImageFormat, InputAction, InputRequest,
    InputResponse, LENS_SCHEMA_VERSION, LensArtifactRef, LensEvent, LensEventSource, LensNextStep,
    LensReportContext, LensReportRequest, LensReportResponse, LensReportTiming,
    LensTimelineRequest, LensTimelineResponse, LensTimelineSummary, MAX_LENS_RESPONSE_BYTES,
    McpFolderMode, McpFolderSummary, MouseButton, PowerAction, PowerResponse, ResizeRequest,
    ResizeResponse, ScreenshotParams, SnapshotInfo, StepRequest, StreamMode, StreamTokenRequest,
    StreamTokenResponse, Target, TargetKind, TargetState,
};
use ruxn_backend::{Backend, BackendError, HttpFleetBackend};
use serde::Deserialize;

#[derive(Default)]
struct MockState {
    calls: Vec<String>,
    idempotency_keys: Vec<String>,
    auth_headers: Vec<String>,
}

type Shared = Arc<Mutex<MockState>>;

fn record(state: &Shared, label: &str, headers: &HeaderMap) {
    let mut s = state.lock().unwrap();
    s.calls.push(label.to_owned());
    if let Some(k) = headers
        .get(HEADER_IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
    {
        s.idempotency_keys.push(k.to_owned());
    }
    if let Some(a) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        s.auth_headers.push(a.to_owned());
    }
}

async fn get_caps(State(s): State<Shared>, headers: HeaderMap) -> Json<CapabilitiesResponse> {
    record(&s, "GET /v1/capabilities", &headers);
    Json(CapabilitiesResponse {
        version: "v1".into(),
        features: vec!["lifecycle".into(), "observe".into(), "input".into()],
    })
}

async fn get_targets(State(s): State<Shared>, headers: HeaderMap) -> Json<Vec<Target>> {
    record(&s, "GET /v1/targets", &headers);
    Json(vec![Target {
        id: "t1".into(),
        name: "win-1".into(),
        kind: TargetKind::Windows,
        state: TargetState::Running,
        os: Some("windows".into()),
        display: None,
        capabilities: vec!["lifecycle".into(), "observe".into()],
        mcp_folders: vec![McpFolderSummary {
            name: "in".into(),
            mode: McpFolderMode::Read,
            hidden: false,
        }],
        gpu_share: None,
    }])
}

async fn post_targets(
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(req): Json<CreateTargetRequest>,
) -> Response {
    record(&s, "POST /v1/targets", &headers);
    if req.from == "unsupported" {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(ApiErrorBody {
                code: "not_supported".into(),
                message: "warm pool disabled".into(),
            }),
        )
            .into_response();
    }
    (
        StatusCode::CREATED,
        Json(Target {
            id: req.name.unwrap_or_else(|| "clone-1".into()),
            name: "clone-1".into(),
            kind: TargetKind::Windows,
            state: TargetState::Off,
            os: Some("windows".into()),
            display: None,
            capabilities: vec!["lifecycle".into()],
            mcp_folders: vec![],
            gpu_share: None,
        }),
    )
        .into_response()
}

async fn post_power(
    State(s): State<Shared>,
    Path((id, op)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    record(&s, &format!("POST /v1/targets/{id}/{op}"), &headers);
    if id == "missing" {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiErrorBody {
                code: "not_found".into(),
                message: "target not found".into(),
            }),
        )
            .into_response();
    }
    let action = match op.as_str() {
        "start" => PowerAction::Start,
        "stop" => PowerAction::Stop,
        "off" => PowerAction::Off,
        _ => PowerAction::Reset,
    };
    Json(PowerResponse {
        target_id: id,
        action,
        state: TargetState::Running,
        message: None,
    })
    .into_response()
}

async fn get_snapshots(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Json<Vec<SnapshotInfo>> {
    record(&s, &format!("GET /v1/targets/{id}/snapshots"), &headers);
    Json(vec![SnapshotInfo {
        name: "clean".into(),
        tag: Some("snap1".into()),
        created_at: None,
        automatic: false,
    }])
}

async fn post_snapshots(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<CreateSnapshotRequest>,
) -> (StatusCode, Json<SnapshotInfo>) {
    record(&s, &format!("POST /v1/targets/{id}/snapshots"), &headers);
    (
        StatusCode::CREATED,
        Json(SnapshotInfo {
            name: req.name,
            tag: Some("snap2".into()),
            created_at: None,
            automatic: false,
        }),
    )
}

async fn restore_snapshot(
    State(s): State<Shared>,
    Path((id, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> StatusCode {
    record(
        &s,
        &format!("POST /v1/targets/{id}/snapshots/{name}/restore"),
        &headers,
    );
    StatusCode::NO_CONTENT
}

async fn delete_target(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> StatusCode {
    record(&s, &format!("DELETE /v1/targets/{id}"), &headers);
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
struct ShotQ {
    format: Option<String>,
}

async fn get_screenshot(
    State(s): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<ShotQ>,
    headers: HeaderMap,
) -> Response {
    record(&s, &format!("GET /v1/targets/{id}/screenshot"), &headers);
    let mut resp = Response::new(Bytes::from_static(&[0xFF, 0xD8, 0xFF, 0xE0]).into());
    let h = resp.headers_mut();
    let ct = match q.format.as_deref() {
        Some("png") => "image/png",
        _ => "image/jpeg",
    };
    h.insert("content-type", HeaderValue::from_static(ct));
    h.insert(HEADER_DISPLAY_WIDTH, HeaderValue::from_static("1280"));
    h.insert(HEADER_DISPLAY_HEIGHT, HeaderValue::from_static("800"));
    h.insert(HEADER_FRAME_NUMBER, HeaderValue::from_static("42"));
    h.insert(HEADER_CAPTURE_US, HeaderValue::from_static("987654"));
    resp
}

async fn post_input(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<InputRequest>,
) -> Json<InputResponse> {
    record(&s, &format!("POST /v1/targets/{id}/input"), &headers);
    Json(InputResponse {
        dispatched: req.actions.len(),
    })
}

async fn post_step(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(_req): Json<StepRequest>,
) -> Response {
    record(&s, &format!("POST /v1/targets/{id}/step"), &headers);
    let mut resp = Response::new(Bytes::from_static(&[0xFF, 0xD8, 0xFF, 0xE1]).into());
    let h = resp.headers_mut();
    h.insert("content-type", HeaderValue::from_static("image/jpeg"));
    h.insert(HEADER_DISPLAY_WIDTH, HeaderValue::from_static("1280"));
    h.insert(HEADER_DISPLAY_HEIGHT, HeaderValue::from_static("800"));
    h.insert(HEADER_FRAME_NUMBER, HeaderValue::from_static("43"));
    h.insert(HEADER_CAPTURE_US, HeaderValue::from_static("987999"));
    resp
}

async fn post_resize(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ResizeRequest>,
) -> Json<ResizeResponse> {
    record(&s, &format!("POST /v1/targets/{id}/resize"), &headers);
    Json(ResizeResponse {
        width: req.width,
        height: req.height,
    })
}

async fn post_clipboard(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(_req): Json<ClipboardRequest>,
) -> StatusCode {
    record(&s, &format!("POST /v1/targets/{id}/clipboard"), &headers);
    StatusCode::NO_CONTENT
}

async fn post_stream_token(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<StreamTokenRequest>,
) -> Json<StreamTokenResponse> {
    record(&s, &format!("POST /v1/targets/{id}/stream-token"), &headers);
    Json(StreamTokenResponse {
        mode: req.mode,
        remoteman_uri: "remoteman://pair?v=0&name=win-1&addr=10.0.0.1:7791".into(),
        fingerprint: Some("abcd".into()),
        relay_url: Some("https://relay.example".into()),
        token: Some("tok".into()),
        expires_at: None,
        next: None,
    })
}

async fn get_gpu_share(State(s): State<Shared>, headers: HeaderMap) -> Json<GpuShareResponse> {
    record(&s, "GET /v1/gpu-share", &headers);
    Json(GpuShareResponse {
        cards: vec![GpuCardShare {
            name: "RTX 5090".into(),
            note: None,
            whole_card: "40%".into(),
            machines: vec![],
        }],
        raw_text: None,
    })
}

async fn post_exec(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ExecRequest>,
) -> Response {
    record(&s, &format!("POST /v1/targets/{id}/exec"), &headers);
    assert!(
        !headers.contains_key(HEADER_IDEMPOTENCY_KEY),
        "exec must never send Idempotency-Key"
    );
    if id == "forbidden" {
        let echoed = req.env.values().next().cloned().unwrap_or_default();
        return (
            StatusCode::FORBIDDEN,
            Json(ApiErrorBody {
                code: "forbidden".into(),
                message: format!("exec disabled {echoed}"),
            }),
        )
            .into_response();
    }
    Json(ExecResponse {
        exit_code: Some(0),
        error: None,
        duration_ms: 12,
        stdout: format!("ran {}", req.command),
        stderr: String::new(),
        truncated: false,
        message: None,
        killed_children: false,
    })
    .into_response()
}

async fn post_cp(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<CpRequest>,
) -> Response {
    record(&s, &format!("POST /v1/targets/{id}/cp"), &headers);
    assert!(
        !headers.contains_key(HEADER_IDEMPOTENCY_KEY),
        "cp must never send Idempotency-Key"
    );
    if id == "forbidden" {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiErrorBody {
                code: "forbidden".into(),
                message: format!("folder '{}' denied", req.folder),
            }),
        )
            .into_response();
    }
    Json(CpResponse {
        bytes: 2048,
        error: None,
        message: None,
        files: Some(1),
        skipped: Vec::new(),
        skipped_total: None,
    })
    .into_response()
}

fn sample_lens_event(id: &str, vm: &str, kind: &str, data: serde_json::Value) -> LensEvent {
    LensEvent {
        id: id.into(),
        ts_ns: 1_000_000,
        guest_ts_ns: None,
        source: LensEventSource::Host,
        vm: vm.into(),
        kind: kind.into(),
        pid: Some(100),
        proc: Some("game.exe".into()),
        data,
    }
}

fn sample_lens_timeline(target_id: &str, run_id: &str) -> LensTimelineResponse {
    LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: target_id.into(),
        vm: "win-1".into(),
        run_id: run_id.into(),
        summary: LensTimelineSummary {
            total_events_in_file: 1,
            matched_events: 1,
            returned_events: 1,
            truncated: false,
            time_range_ns: Some([1_000_000, 1_000_000]),
            counts_by_kind: Default::default(),
            counts_by_source: Default::default(),
            redactions_applied: 0,
        },
        events: vec![sample_lens_event(
            "h4101-1",
            "win-1",
            "gpu.vram",
            serde_json::json!({"used_bytes": 4096}),
        )],
        truncated: false,
        warnings: vec![],
        next: vec![LensNextStep {
            tool: "lens_report".into(),
            arguments: serde_json::json!({
                "target_id": target_id,
                "run_id": run_id,
                "event_id": "h4101-1",
            }),
            reason: "Inspect VRAM pressure".into(),
        }],
    }
}

fn sample_lens_report(target_id: &str, run_id: &str, event_id: &str) -> LensReportResponse {
    LensReportResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: target_id.into(),
        vm: "win-1".into(),
        run_id: run_id.into(),
        event: sample_lens_event(
            event_id,
            "win-1",
            "crash.dump",
            serde_json::json!({"code": 1}),
        ),
        timing: Some(LensReportTiming {
            run_start_ns: Some(500_000),
            rel_ms: Some(0.5),
            clock_delta_ns: Some(0),
        }),
        facts: Some(serde_json::json!({"summary": "dump captured"})),
        artifacts: vec![LensArtifactRef {
            reference: format!("host-dump:{event_id}"),
            kind: Some("crash.dump".into()),
            exists: true,
            size_bytes: Some(2048),
            policy: "local_only".into(),
        }],
        symbols: Some(serde_json::json!({
            "resolution_mode": "module_offset_fallback",
            "frames": [{"module": "game.exe", "offset": "0x10"}]
        })),
        frame_diagnostics: Some(serde_json::json!({"dropped_frames": 2})),
        context: LensReportContext {
            window_ns: Some(5_000_000_000),
            before: vec![sample_lens_event(
                "h4101-0",
                "win-1",
                "gpu.vram",
                serde_json::json!({"used_bytes": 1024}),
            )],
            after: vec![],
            truncated_before: false,
            truncated_after: false,
        },
        redactions_applied: 0,
        truncated: false,
        warnings: vec![],
        next: vec![],
    }
}

fn lens_error_response(id: &str, headers: &HeaderMap) -> Option<Response> {
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    match id {
        "bad-input" => Some(
            (
                StatusCode::BAD_REQUEST,
                Json(ApiErrorBody {
                    code: "invalid_input".into(),
                    message: format!("bad lens query {bearer}"),
                }),
            )
                .into_response(),
        ),
        "forbidden" => Some(
            (
                StatusCode::FORBIDDEN,
                Json(ApiErrorBody {
                    code: "forbidden".into(),
                    message: format!("lens disabled for target using key {bearer}"),
                }),
            )
                .into_response(),
        ),
        "missing" => Some(
            (
                StatusCode::NOT_FOUND,
                Json(ApiErrorBody {
                    code: "not_found".into(),
                    message: "lens run not found".into(),
                }),
            )
                .into_response(),
        ),
        "unsupported" => Some(
            (
                StatusCode::NOT_IMPLEMENTED,
                Json(ApiErrorBody {
                    code: "not_supported".into(),
                    message: "lens CLI not installed".into(),
                }),
            )
                .into_response(),
        ),
        "provider-err" => Some(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiErrorBody {
                    code: "internal".into(),
                    message: format!("upstream crash with {bearer}"),
                }),
            )
                .into_response(),
        ),
        _ => None,
    }
}

async fn post_lens_timeline(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<LensTimelineRequest>,
) -> Response {
    record(
        &s,
        &format!("POST /v1/targets/{id}/lens/timeline"),
        &headers,
    );
    assert!(
        !headers.contains_key(HEADER_IDEMPOTENCY_KEY),
        "lens_timeline must never send Idempotency-Key"
    );
    if let Some(err) = lens_error_response(&id, &headers) {
        return err;
    }
    let run_id = req.run_id.unwrap_or_else(|| "run-1".into());
    Json(sample_lens_timeline(&id, &run_id)).into_response()
}

async fn post_lens_report(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<LensReportRequest>,
) -> Response {
    record(&s, &format!("POST /v1/targets/{id}/lens/report"), &headers);
    assert!(
        !headers.contains_key(HEADER_IDEMPOTENCY_KEY),
        "lens_report must never send Idempotency-Key"
    );
    if let Some(err) = lens_error_response(&id, &headers) {
        return err;
    }
    let run_id = req.run_id.unwrap_or_else(|| "run-1".into());
    Json(sample_lens_report(&id, &run_id, &req.event_id)).into_response()
}

#[tokio::test]
async fn http_fleet_backend_covers_all_v1_endpoints() {
    let state = Shared::default();
    let app = Router::new()
        .route("/v1/capabilities", get(get_caps))
        .route("/v1/targets", get(get_targets).post(post_targets))
        .route("/v1/targets/{id}", delete(delete_target))
        .route("/v1/targets/{id}/{op}", post(post_power))
        .route(
            "/v1/targets/{id}/snapshots",
            get(get_snapshots).post(post_snapshots),
        )
        .route(
            "/v1/targets/{id}/snapshots/{name}/restore",
            post(restore_snapshot),
        )
        .route("/v1/targets/{id}/screenshot", get(get_screenshot))
        .route("/v1/targets/{id}/input", post(post_input))
        .route("/v1/targets/{id}/step", post(post_step))
        .route("/v1/targets/{id}/resize", post(post_resize))
        .route("/v1/targets/{id}/clipboard", post(post_clipboard))
        .route("/v1/targets/{id}/stream-token", post(post_stream_token))
        .route("/v1/targets/{id}/exec", post(post_exec))
        .route("/v1/targets/{id}/cp", post(post_cp))
        .route("/v1/targets/{id}/lens/timeline", post(post_lens_timeline))
        .route("/v1/targets/{id}/lens/report", post(post_lens_report))
        .route("/v1/gpu-share", get(get_gpu_share))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend =
        HttpFleetBackend::new(format!("http://{addr}"), Some("super-secret-key".into())).unwrap();
    let dbg = format!("{backend:?}");
    assert!(!dbg.contains("super-secret-key"));
    assert!(dbg.contains("<redacted>"));

    assert_eq!(backend.capabilities().await.unwrap().version, "v1");
    assert_eq!(backend.list_targets().await.unwrap()[0].id, "t1");

    let created = backend
        .create_target(CreateTargetRequest {
            from: "win-base".into(),
            name: Some("clone-a".into()),
            throwaway: true,
            delete_on_stop: true,
            ttl_seconds: None,
            cores: None,
            ram_gib: None,
            vram_gib: None,
            display: None,
            network_policy: None,
            warm_pool: None,
            relay_token: None,
        })
        .await
        .unwrap();
    assert_eq!(created.id, "clone-a");

    let err_501 = backend
        .create_target(CreateTargetRequest {
            from: "unsupported".into(),
            name: None,
            throwaway: true,
            delete_on_stop: true,
            ttl_seconds: None,
            cores: None,
            ram_gib: None,
            vram_gib: None,
            display: None,
            network_policy: None,
            warm_pool: None,
            relay_token: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_501, BackendError::NotSupported(_)));

    let err_404 = backend
        .power_target("missing", PowerAction::Start)
        .await
        .unwrap_err();
    assert!(matches!(err_404, BackendError::NotFound(_)));

    backend
        .power_target("t1", PowerAction::Start)
        .await
        .unwrap();
    assert_eq!(backend.list_snapshots("t1").await.unwrap()[0].name, "clean");
    backend
        .create_snapshot("t1", CreateSnapshotRequest { name: "s2".into() })
        .await
        .unwrap();
    backend.restore_snapshot("t1", "clean").await.unwrap();

    let shot = backend
        .screenshot("t1", ScreenshotParams::default())
        .await
        .unwrap();
    assert_eq!(shot.bytes, vec![0xFF, 0xD8, 0xFF, 0xE0]);
    assert_eq!((shot.width, shot.height), (1280, 800));
    assert_eq!(shot.frame_number, Some(42));
    assert_eq!(shot.capture_us, Some(987654));
    assert_eq!(shot.format, ImageFormat::Jpeg);

    let inp = backend
        .input(
            "t1",
            InputRequest {
                coord_space: CoordSpace::Pixels,
                actions: vec![InputAction::Click {
                    x: Some(10.0),
                    y: Some(20.0),
                    button: MouseButton::Left,
                }],
            },
        )
        .await
        .unwrap();
    assert_eq!(inp.dispatched, 1);

    let step = backend
        .step(
            "t1",
            StepRequest {
                coord_space: CoordSpace::Pixels,
                actions: vec![InputAction::Key {
                    key: "enter".into(),
                }],
                settle_ms: Some(100),
                screenshot: ScreenshotParams::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(step.frame_number, Some(43));

    let res = backend
        .resize(
            "t1",
            ResizeRequest {
                width: 1920,
                height: 1080,
                scale: None,
                refresh: None,
            },
        )
        .await
        .unwrap();
    assert_eq!((res.width, res.height), (1920, 1080));

    backend
        .clipboard(
            "t1",
            ClipboardRequest {
                op: "set".into(),
                text: "hello".into(),
            },
        )
        .await
        .unwrap();
    let tok = backend
        .stream_token(
            "t1",
            StreamTokenRequest {
                mode: StreamMode::Control,
            },
        )
        .await
        .unwrap();
    assert_eq!(tok.mode, StreamMode::Control);
    assert_eq!(backend.gpu_share().await.unwrap().cards.len(), 1);

    let exec_ok = backend
        .exec_target(
            "t1",
            ExecRequest {
                command: "/bin/echo".into(),
                args: vec!["ok".into()],
                cwd: None,
                env: Default::default(),
                admin: false,
                desktop: false,
                stdin: None,
                stdin_base64: None,
                timeout_ms: Some(10_000),
                wait_ms: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(exec_ok.exit_code, Some(0));
    assert_eq!(exec_ok.stdout, "ran /bin/echo");

    let secret_env = "http-secret-value-42";
    let mut env = std::collections::BTreeMap::new();
    env.insert("TOKEN".into(), secret_env.into());
    let exec_403 = backend
        .exec_target(
            "forbidden",
            ExecRequest {
                command: "/bin/echo".into(),
                args: vec![],
                cwd: None,
                env,
                admin: false,
                desktop: false,
                stdin: None,
                stdin_base64: None,
                timeout_ms: Some(10_000),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(exec_403, BackendError::Forbidden(_)));
    assert!(
        !exec_403.to_string().contains(secret_env),
        "leaked env secret in HTTP error: {exec_403}"
    );

    let cp_ok = backend
        .cp_target(
            "t1",
            CpRequest {
                direction: CpDirection::Upload,
                folder: "in".into(),
                host_path: "a.bin".into(),
                guest_path: "/tmp/a.bin".into(),
                recursive: false,
                timeout_ms: Some(10_000),
                wait_ms: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(cp_ok.bytes, 2048);

    let cp_403 = backend
        .cp_target(
            "forbidden",
            CpRequest {
                direction: CpDirection::Download,
                folder: "out".into(),
                host_path: "b.bin".into(),
                guest_path: "/tmp/b.bin".into(),
                recursive: false,
                timeout_ms: Some(10_000),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(cp_403, BackendError::Forbidden(_)));

    let lens_tl = backend
        .lens_timeline(
            "t1",
            LensTimelineRequest {
                run_id: Some("run-7".into()),
                source: Some(LensEventSource::Host),
                kind: Some("gpu.vram".into()),
                limit: Some(50),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(lens_tl.schema_version, LENS_SCHEMA_VERSION);
    assert_eq!(lens_tl.target_id, "t1");
    assert_eq!(lens_tl.run_id, "run-7");
    assert_eq!(lens_tl.events[0].id, "h4101-1");

    let lens_rep = backend
        .lens_report(
            "t1",
            LensReportRequest {
                event_id: "h4101-1".into(),
                run_id: Some("run-7".into()),
                window: Some("5s".into()),
                context_limit: Some(10),
            },
        )
        .await
        .unwrap();
    assert_eq!(lens_rep.schema_version, LENS_SCHEMA_VERSION);
    assert_eq!(lens_rep.target_id, "t1");
    assert_eq!(lens_rep.run_id, "run-7");
    assert_eq!(lens_rep.event.id, "h4101-1");

    backend.delete_target("t1").await.unwrap();

    let s = state.lock().unwrap();
    assert!(!s.idempotency_keys.is_empty());
    assert!(
        s.auth_headers
            .iter()
            .all(|h| h == "Bearer super-secret-key")
    );
    server.abort();
}

#[tokio::test]
async fn http_exec_and_cp_do_not_follow_307_redirects() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct RedirectCounts {
        exec_posts: AtomicUsize,
        cp_posts: AtomicUsize,
    }

    let counts = Arc::new(RedirectCounts::default());

    let exec_redirect = {
        let c = counts.clone();
        move || {
            let c = c.clone();
            async move {
                c.exec_posts.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(
                        axum::http::header::LOCATION,
                        HeaderValue::from_static("/v1/targets/redirected/exec"),
                    )],
                )
            }
        }
    };
    let exec_target_route = {
        let c = counts.clone();
        move || {
            let c = c.clone();
            async move {
                c.exec_posts.fetch_add(1, Ordering::SeqCst);
                Json(ExecResponse {
                    exit_code: Some(0),
                    error: None,
                    duration_ms: 1,
                    stdout: "replayed".into(),
                    stderr: String::new(),
                    truncated: false,
                    message: None,
                    killed_children: false,
                })
            }
        }
    };
    let cp_redirect = {
        let c = counts.clone();
        move || {
            let c = c.clone();
            async move {
                c.cp_posts.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(
                        axum::http::header::LOCATION,
                        HeaderValue::from_static("/v1/targets/redirected/cp"),
                    )],
                )
            }
        }
    };
    let cp_target_route = {
        let c = counts.clone();
        move || {
            let c = c.clone();
            async move {
                c.cp_posts.fetch_add(1, Ordering::SeqCst);
                Json(CpResponse {
                    bytes: 1,
                    error: None,
                    message: None,
                    files: None,
                    skipped: Vec::new(),
                    skipped_total: None,
                })
            }
        }
    };

    let app = Router::new()
        .route("/v1/targets/redirected/exec", post(exec_target_route))
        .route("/v1/targets/{id}/exec", post(exec_redirect))
        .route("/v1/targets/redirected/cp", post(cp_target_route))
        .route("/v1/targets/{id}/cp", post(cp_redirect));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    let exec_err = backend
        .exec_target(
            "t1",
            ExecRequest {
                command: "/bin/true".into(),
                args: vec![],
                cwd: None,
                env: Default::default(),
                admin: false,
                desktop: false,
                stdin: None,
                stdin_base64: None,
                timeout_ms: Some(5000),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(exec_err, BackendError::Transport(_)), "{exec_err}");
    assert!(exec_err.to_string().contains("307"), "{exec_err}");
    assert_eq!(
        counts.exec_posts.load(Ordering::SeqCst),
        1,
        "exec POST must not be replayed across 307 redirect"
    );

    let cp_err = backend
        .cp_target(
            "t1",
            CpRequest {
                direction: CpDirection::Upload,
                folder: "in".into(),
                host_path: "a.bin".into(),
                guest_path: "/tmp/a.bin".into(),
                recursive: false,
                timeout_ms: Some(5000),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(cp_err, BackendError::Transport(_)), "{cp_err}");
    assert!(cp_err.to_string().contains("307"), "{cp_err}");
    assert_eq!(
        counts.cp_posts.load(Ordering::SeqCst),
        1,
        "cp POST must not be replayed across 307 redirect"
    );

    server.abort();
}

#[tokio::test]
async fn http_list_targets_allows_large_fleet_payload_over_256kib() {
    let targets: Vec<Target> = (0..2_500)
        .map(|i| Target {
            id: format!("vm-{i:04}"),
            name: format!("Fleet Worker VM {i:04}"),
            kind: TargetKind::Linux,
            state: TargetState::Running,
            os: Some("linux".into()),
            display: None,
            capabilities: vec![
                "lifecycle".into(),
                "observe".into(),
                "input".into(),
                "exec".into(),
            ],
            mcp_folders: vec![McpFolderSummary {
                name: "workspace".into(),
                mode: McpFolderMode::ReadWrite,
                hidden: true,
            }],
            gpu_share: None,
        })
        .collect();
    let payload_bytes = serde_json::to_vec(&targets).unwrap().len();
    assert!(
        payload_bytes > 256 * 1024,
        "test fixture must exceed 256 KiB (was {payload_bytes} bytes)"
    );

    let shared_targets = Arc::new(targets);
    let app = Router::new().route(
        "/v1/targets",
        get({
            let t = shared_targets.clone();
            move || {
                let t = t.clone();
                async move { Json((*t).clone()) }
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();
    let got = backend.list_targets().await.unwrap();
    assert_eq!(got.len(), 2_500);
    assert_eq!(got[0].id, "vm-0000");
    assert_eq!(got[2_499].id, "vm-2499");

    server.abort();
}

#[tokio::test]
async fn http_exec_allows_two_32kib_escaped_streams_and_rejects_over_512kib() {
    let stream = "\u{0001}".repeat(ruxn_api::MCP_STREAM_LIMIT);
    let ok_resp = ExecResponse {
        exit_code: Some(0),
        error: None,
        duration_ms: 20,
        stdout: stream.clone(),
        stderr: stream,
        truncated: false,
        message: None,
        killed_children: false,
    };
    let ok_wire_len = serde_json::to_vec(&ok_resp).unwrap().len();
    assert!(
        ok_wire_len > 256 * 1024 && ok_wire_len < 512 * 1024,
        "expected ~393 KiB JSON, got {ok_wire_len} bytes"
    );

    let over_resp = ExecResponse {
        exit_code: Some(0),
        error: None,
        duration_ms: 1,
        stdout: "a".repeat(512 * 1024 + 64),
        stderr: String::new(),
        truncated: false,
        message: None,
        killed_children: false,
    };
    assert!(serde_json::to_vec(&over_resp).unwrap().len() > 512 * 1024);

    let ok_shared = Arc::new(ok_resp);
    let over_shared = Arc::new(over_resp);
    let app = Router::new()
        .route(
            "/v1/targets/escaped/exec",
            post({
                let r = ok_shared.clone();
                move || {
                    let r = r.clone();
                    async move { Json((*r).clone()) }
                }
            }),
        )
        .route(
            "/v1/targets/oversized/exec",
            post({
                let r = over_shared.clone();
                move || {
                    let r = r.clone();
                    async move { Json((*r).clone()) }
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();
    let req = || ExecRequest {
        command: "/bin/cat".into(),
        args: vec![],
        cwd: None,
        env: Default::default(),
        admin: false,
        desktop: false,
        stdin: None,
        stdin_base64: None,
        timeout_ms: Some(5000),
        wait_ms: None,
    };

    let got = backend.exec_target("escaped", req()).await.unwrap();
    assert_eq!(got.exit_code, Some(0));
    assert!(!got.truncated);
    assert_eq!(got.stdout.len(), ruxn_api::MCP_STREAM_LIMIT);
    assert_eq!(got.stderr.len(), ruxn_api::MCP_STREAM_LIMIT);
    assert!(got.stdout.bytes().all(|b| b == 1));
    assert!(got.stderr.bytes().all(|b| b == 1));

    let err = backend.exec_target("oversized", req()).await.unwrap_err();
    assert!(matches!(err, BackendError::Transport(_)), "{err}");
    assert!(err.to_string().contains("limit"), "{err}");

    server.abort();
}

#[tokio::test]
async fn http_lens_maps_error_statuses_validates_inputs_and_redacts_api_key() {
    let state = Shared::default();
    let app = Router::new()
        .route("/v1/targets/{id}/lens/timeline", post(post_lens_timeline))
        .route("/v1/targets/{id}/lens/report", post(post_lens_report))
        .route(
            "/v1/targets/bad-json/lens/timeline",
            post(|headers: HeaderMap| async move {
                let bearer = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                (StatusCode::OK, format!("not-json-{bearer}"))
            }),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let api_key = "lens-api-secret-987654";
    let backend = HttpFleetBackend::new(format!("http://{addr}"), Some(api_key.into())).unwrap();

    // Client-side validation rejects invalid inputs before sending any HTTP request.
    let bad_target = backend
        .lens_timeline("../escape", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(bad_target, BackendError::InvalidInput(_)));

    let bad_window = backend
        .lens_timeline(
            "t1",
            LensTimelineRequest {
                window: Some("5s".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_window, BackendError::InvalidInput(_)));

    let bad_event = backend
        .lens_report(
            "t1",
            LensReportRequest {
                event_id: "--bad".into(),
                run_id: None,
                window: None,
                context_limit: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_event, BackendError::InvalidInput(_)));
    assert!(
        state.lock().unwrap().calls.is_empty(),
        "invalid inputs must fail before network I/O"
    );

    let report_req = || LensReportRequest {
        event_id: "h4101-1".into(),
        run_id: None,
        window: None,
        context_limit: None,
    };

    // 400 InvalidInput (with API key redaction)
    let tl_400 = backend
        .lens_timeline("bad-input", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(tl_400, BackendError::InvalidInput(_)), "{tl_400}");
    assert!(!tl_400.to_string().contains(api_key), "{tl_400}");
    assert!(tl_400.to_string().contains("<redacted>"), "{tl_400}");

    let rep_400 = backend
        .lens_report("bad-input", report_req())
        .await
        .unwrap_err();
    assert!(
        matches!(rep_400, BackendError::InvalidInput(_)),
        "{rep_400}"
    );
    assert!(!rep_400.to_string().contains(api_key), "{rep_400}");

    // 403 Forbidden (with API key redaction)
    let tl_403 = backend
        .lens_timeline("forbidden", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(tl_403, BackendError::Forbidden(_)), "{tl_403}");
    assert!(!tl_403.to_string().contains(api_key), "{tl_403}");
    assert!(tl_403.to_string().contains("<redacted>"), "{tl_403}");

    let rep_403 = backend
        .lens_report("forbidden", report_req())
        .await
        .unwrap_err();
    assert!(matches!(rep_403, BackendError::Forbidden(_)), "{rep_403}");
    assert!(!rep_403.to_string().contains(api_key), "{rep_403}");

    // 404 NotFound
    let tl_404 = backend
        .lens_timeline("missing", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(tl_404, BackendError::NotFound(_)), "{tl_404}");

    let rep_404 = backend
        .lens_report("missing", report_req())
        .await
        .unwrap_err();
    assert!(matches!(rep_404, BackendError::NotFound(_)), "{rep_404}");

    // 501 NotSupported
    let tl_501 = backend
        .lens_timeline("unsupported", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(tl_501, BackendError::NotSupported(_)), "{tl_501}");

    let rep_501 = backend
        .lens_report("unsupported", report_req())
        .await
        .unwrap_err();
    assert!(
        matches!(rep_501, BackendError::NotSupported(_)),
        "{rep_501}"
    );

    // 500 Provider error redacts API key
    let tl_500 = backend
        .lens_timeline("provider-err", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(tl_500, BackendError::Provider(_)), "{tl_500}");
    assert!(!tl_500.to_string().contains(api_key), "{tl_500}");
    assert!(tl_500.to_string().contains("<redacted>"), "{tl_500}");

    // Malformed JSON error redacts API key
    let bad_json = backend
        .lens_timeline("bad-json", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(bad_json, BackendError::Provider(_)), "{bad_json}");
    assert!(!bad_json.to_string().contains(api_key), "{bad_json}");

    server.abort();
}

#[tokio::test]
async fn http_lens_validates_schema_event_id_and_blocks_possible_causes() {
    let app = Router::new()
        .route(
            "/v1/targets/bad-schema/lens/timeline",
            post(|| async {
                let mut resp = sample_lens_timeline("bad-schema", "run-1");
                resp.schema_version = 2;
                Json(resp)
            }),
        )
        .route(
            "/v1/targets/bad-schema/lens/report",
            post(|| async {
                let mut resp = sample_lens_report("bad-schema", "run-1", "h4101-1");
                resp.schema_version = 99;
                Json(resp)
            }),
        )
        .route(
            "/v1/targets/wrong-event/lens/report",
            post(|| async { Json(sample_lens_report("wrong-event", "run-1", "h9999-9")) }),
        )
        .route(
            "/v1/targets/causes-event/lens/timeline",
            post(|| async {
                let mut resp = sample_lens_timeline("causes-event", "run-1");
                resp.events[0].data = serde_json::json!({
                    "used_bytes": 1,
                    "nested": {"possible_causes": ["guess"]}
                });
                Json(resp)
            }),
        )
        .route(
            "/v1/targets/causes-event/lens/report",
            post(|| async {
                let mut resp = sample_lens_report("causes-event", "run-1", "h4101-1");
                resp.event.data = serde_json::json!({"possible_causes": ["guess"]});
                Json(resp)
            }),
        )
        .route(
            "/v1/targets/causes-context/lens/report",
            post(|| async {
                let mut resp = sample_lens_report("causes-context", "run-1", "h4101-1");
                resp.context.after.push(sample_lens_event(
                    "h4101-2",
                    "win-1",
                    "gpu.vram",
                    serde_json::json!({"possible_causes": ["ctx-guess"]}),
                ));
                Json(resp)
            }),
        )
        .route(
            "/v1/targets/causes-meta/lens/report",
            post(|| async {
                let mut resp = sample_lens_report("causes-meta", "run-1", "h4101-1");
                resp.facts = Some(serde_json::json!({
                    "summary": "ok",
                    "possible_causes": ["strip-me"]
                }));
                resp.symbols = Some(serde_json::json!({
                    "frames": [{"module": "game.exe", "possible_causes": ["strip-frame"]}]
                }));
                resp.frame_diagnostics = Some(serde_json::json!({
                    "dropped_frames": 1,
                    "Possible_Causes": ["strip-diag"]
                }));
                Json(resp)
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();
    let report_req = || LensReportRequest {
        event_id: "h4101-1".into(),
        run_id: None,
        window: None,
        context_limit: None,
    };

    let err = backend
        .lens_timeline("bad-schema", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Provider(_)), "{err}");
    assert!(err.to_string().contains("schema_version"), "{err}");

    let err = backend
        .lens_report("bad-schema", report_req())
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Provider(_)), "{err}");
    assert!(err.to_string().contains("schema_version"), "{err}");

    let err = backend
        .lens_report("wrong-event", report_req())
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Provider(_)), "{err}");
    assert!(err.to_string().contains("event_id"), "{err}");

    let err = backend
        .lens_timeline("causes-event", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Provider(_)), "{err}");
    assert!(err.to_string().contains("possible_causes"), "{err}");

    let err = backend
        .lens_report("causes-event", report_req())
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Provider(_)), "{err}");
    assert!(err.to_string().contains("possible_causes"), "{err}");

    let err = backend
        .lens_report("causes-context", report_req())
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Provider(_)), "{err}");
    assert!(err.to_string().contains("possible_causes"), "{err}");

    let stripped = backend
        .lens_report("causes-meta", report_req())
        .await
        .unwrap();
    let serialized = serde_json::to_string(&stripped).unwrap();
    assert!(
        !serialized.to_ascii_lowercase().contains("possible_causes"),
        "metadata possible_causes must be stripped: {serialized}"
    );
    assert_eq!(stripped.facts.unwrap()["summary"], "ok");
    assert_eq!(stripped.frame_diagnostics.unwrap()["dropped_frames"], 1);

    server.abort();
}

#[tokio::test]
async fn http_lens_does_not_follow_307_redirects() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct RedirectCounts {
        timeline_posts: AtomicUsize,
        report_posts: AtomicUsize,
    }

    let counts = Arc::new(RedirectCounts::default());

    let tl_redirect = {
        let c = counts.clone();
        move || {
            let c = c.clone();
            async move {
                c.timeline_posts.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(
                        axum::http::header::LOCATION,
                        HeaderValue::from_static("/v1/targets/redirected/lens/timeline"),
                    )],
                )
            }
        }
    };
    let tl_replayed = {
        let c = counts.clone();
        move || {
            let c = c.clone();
            async move {
                c.timeline_posts.fetch_add(1, Ordering::SeqCst);
                Json(sample_lens_timeline("redirected", "run-1"))
            }
        }
    };
    let rep_redirect = {
        let c = counts.clone();
        move || {
            let c = c.clone();
            async move {
                c.report_posts.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(
                        axum::http::header::LOCATION,
                        HeaderValue::from_static("/v1/targets/redirected/lens/report"),
                    )],
                )
            }
        }
    };
    let rep_replayed = {
        let c = counts.clone();
        move || {
            let c = c.clone();
            async move {
                c.report_posts.fetch_add(1, Ordering::SeqCst);
                Json(sample_lens_report("redirected", "run-1", "h4101-1"))
            }
        }
    };

    let app = Router::new()
        .route("/v1/targets/redirected/lens/timeline", post(tl_replayed))
        .route("/v1/targets/{id}/lens/timeline", post(tl_redirect))
        .route("/v1/targets/redirected/lens/report", post(rep_replayed))
        .route("/v1/targets/{id}/lens/report", post(rep_redirect));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    let tl_err = backend
        .lens_timeline("t1", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(tl_err, BackendError::Transport(_)), "{tl_err}");
    assert!(tl_err.to_string().contains("307"), "{tl_err}");
    assert_eq!(
        counts.timeline_posts.load(Ordering::SeqCst),
        1,
        "lens_timeline POST must not be replayed across 307 redirect"
    );

    let rep_err = backend
        .lens_report(
            "t1",
            LensReportRequest {
                event_id: "h4101-1".into(),
                run_id: None,
                window: None,
                context_limit: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(rep_err, BackendError::Transport(_)), "{rep_err}");
    assert!(rep_err.to_string().contains("307"), "{rep_err}");
    assert_eq!(
        counts.report_posts.load(Ordering::SeqCst),
        1,
        "lens_report POST must not be replayed across 307 redirect"
    );

    server.abort();
}

#[tokio::test]
async fn http_lens_rejects_oversized_responses_over_128kib() {
    let mut big_tl = sample_lens_timeline("oversized", "run-1");
    big_tl.events[0].data = serde_json::json!({
        "blob": "x".repeat(MAX_LENS_RESPONSE_BYTES + 256)
    });
    assert!(serde_json::to_vec(&big_tl).unwrap().len() > MAX_LENS_RESPONSE_BYTES);

    let mut big_rep = sample_lens_report("oversized", "run-1", "h4101-1");
    big_rep.facts = Some(serde_json::json!({
        "blob": "y".repeat(MAX_LENS_RESPONSE_BYTES + 256)
    }));
    assert!(serde_json::to_vec(&big_rep).unwrap().len() > MAX_LENS_RESPONSE_BYTES);

    let big_tl_shared = Arc::new(big_tl);
    let big_rep_shared = Arc::new(big_rep);
    let app = Router::new()
        .route(
            "/v1/targets/oversized/lens/timeline",
            post({
                let r = big_tl_shared.clone();
                move || {
                    let r = r.clone();
                    async move { Json((*r).clone()) }
                }
            }),
        )
        .route(
            "/v1/targets/oversized/lens/report",
            post({
                let r = big_rep_shared.clone();
                move || {
                    let r = r.clone();
                    async move { Json((*r).clone()) }
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    let tl_err = backend
        .lens_timeline("oversized", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(tl_err, BackendError::Transport(_)), "{tl_err}");
    assert!(tl_err.to_string().contains("limit"), "{tl_err}");

    let rep_err = backend
        .lens_report(
            "oversized",
            LensReportRequest {
                event_id: "h4101-1".into(),
                run_id: None,
                window: None,
                context_limit: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(rep_err, BackendError::Transport(_)), "{rep_err}");
    assert!(rep_err.to_string().contains("limit"), "{rep_err}");

    server.abort();
}

#[tokio::test]
async fn http_lens_enforces_ownership_sanitization_pretty_cap_and_error_scrubbing() {
    let app = Router::new()
        .route(
            "/v1/targets/wrong-target/lens/timeline",
            post(|| async { Json(sample_lens_timeline("other-vm", "run-1")) }),
        )
        .route(
            "/v1/targets/wrong-run/lens/timeline",
            post(|| async { Json(sample_lens_timeline("wrong-run", "run-999")) }),
        )
        .route(
            "/v1/targets/foreign-ev/lens/timeline",
            post(|| async {
                let mut resp = sample_lens_timeline("foreign-ev", "run-1");
                resp.events[0].vm = "other-vm".into();
                Json(resp)
            }),
        )
        .route(
            "/v1/targets/foreign-ctx/lens/report",
            post(|| async {
                let mut resp = sample_lens_report("foreign-ctx", "run-1", "h4101-1");
                resp.context.after.push(sample_lens_event(
                    "h4101-2",
                    "other-vm",
                    "gpu.vram",
                    serde_json::json!({"used_bytes": 1}),
                ));
                Json(resp)
            }),
        )
        .route(
            "/v1/targets/dirty/lens/report",
            post(|| async {
                let mut resp = sample_lens_report("dirty", "run-1", "h4101-1");
                resp.event.data = serde_json::json!({
                    "cmdline": "app --token ghp_remotetest000000000000",
                    "raw_dump": "TVqQAAMAAAA",
                    "dump_path": "/custom/host/crash.dmp",
                    "note": "saved in /custom/host/events.jsonl and C:\\Users\\op\\a.dmp"
                });
                resp.facts = Some(serde_json::json!({
                    "api_key": "remote-plain-secret",
                    "note": "loaded D:\\secret\\dump.dmp and \\\\server\\share\\a.dmp",
                    "raw_dump": "TVqQAAMAAAA"
                }));
                resp.symbols = Some(serde_json::json!({
                    "pdb_paths_used": ["/custom/pdb/app.pdb"],
                    "frames": [
                        {"module": "a.exe", "source_file": "src/main.c"},
                        {"module": "a.exe", "source_file": "/custom/src/secret.c"},
                        {"module": "a.exe", "source_file": "../outside/secret.c"}
                    ]
                }));
                resp.warnings = vec!["failed at /custom/host/store with Bearer remote.bearer.tok".into()];
                resp.next = vec![
                    ruxn_api::LensNextStep {
                        tool: "lens_timeline".into(),
                        arguments: serde_json::json!({"target_id": "other-vm", "run_id": "run-1"}),
                        reason: "wrong target".into(),
                    },
                    ruxn_api::LensNextStep {
                        tool: "exec".into(),
                        arguments: serde_json::json!({"target_id": "dirty", "command": "whoami"}),
                        reason: "forbidden tool".into(),
                    },
                    ruxn_api::LensNextStep {
                        tool: "lens_timeline".into(),
                        arguments: serde_json::json!({
                            "target_id": "dirty",
                            "run_id": "run-1",
                            "proc": "ghp_remotetest000000000000"
                        }),
                        reason: "secret proc".into(),
                    },
                    ruxn_api::LensNextStep {
                        tool: "lens_timeline".into(),
                        arguments: serde_json::json!({
                            "target_id": "dirty",
                            "run_id": "run-1",
                            "kind": "gpu.vram"
                        }),
                        reason: "Check /custom/host/events.jsonl".into(),
                    },
                ];
                Json(resp)
            }),
        )
        .route(
            "/v1/targets/pretty500/lens/timeline",
            post(|| async {
                let mut resp = sample_lens_timeline("pretty500", "run-1");
                resp.events = (1..=500u64)
                    .map(|n| {
                        sample_lens_event(
                            &format!("h4101-{n}"),
                            "win-1",
                            "gpu.present",
                            serde_json::json!({"layer": "present_token", "context": 2, "token": [1, 0, n]}),
                        )
                    })
                    .collect();
                resp.summary.total_events_in_file = 500;
                resp.summary.matched_events = 500;
                resp.summary.returned_events = 500;
                Json(resp)
            }),
        )
        .route(
            "/v1/targets/leaky-err/lens/timeline",
            post(|| async {
                (
                    StatusCode::FORBIDDEN,
                    Json(ApiErrorBody {
                        code: "forbidden".into(),
                        message: "denied /home/operator/store/events.jsonl with ghp_errtok000000000000 and D:\\secret\\a.dmp".into(),
                    }),
                )
            }),
        )
        .route(
            "/v1/targets/bad-json-secret/lens/report",
            post(|| async {
                (
                    StatusCode::OK,
                    "not-json /home/operator/secret ghp_jsontok000000000000",
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    // Ownership rejections
    assert!(matches!(
        backend
            .lens_timeline("wrong-target", LensTimelineRequest::default())
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        backend
            .lens_timeline(
                "wrong-run",
                LensTimelineRequest {
                    run_id: Some("run-7".into()),
                    ..Default::default()
                }
            )
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        backend
            .lens_timeline("foreign-ev", LensTimelineRequest::default())
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        backend
            .lens_report(
                "foreign-ctx",
                LensReportRequest {
                    event_id: "h4101-1".into(),
                    run_id: None,
                    window: None,
                    context_limit: None,
                }
            )
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));

    // Full remote sanitization (secrets, host paths, dumps, frame source_file, next steps)
    let clean = backend
        .lens_report(
            "dirty",
            LensReportRequest {
                event_id: "h4101-1".into(),
                run_id: Some("run-1".into()),
                window: None,
                context_limit: None,
            },
        )
        .await
        .unwrap();
    let clean_json = serde_json::to_string(&clean).unwrap();
    for bad in [
        "ghp_remotetest",
        "remote-plain-secret",
        "remote.bearer.tok",
        "TVqQAAMAAAA",
        "/custom/",
        "D:\\secret",
        "\\\\server\\share",
        "C:\\Users\\op",
        "pdb_paths_used",
        "raw_dump",
        "dump_path",
        "other-vm",
        "whoami",
    ] {
        assert!(!clean_json.contains(bad), "leaked {bad:?} in {clean_json}");
    }
    let frames = clean.symbols.as_ref().unwrap()["frames"]
        .as_array()
        .unwrap();
    assert_eq!(frames[0]["source_file"], "src/main.c");
    assert_eq!(frames[1]["source_file"], "<host-path>");
    assert_eq!(frames[2]["source_file"], "<host-path>");
    assert_eq!(clean.next.len(), 1);
    assert_eq!(clean.next[0].tool, "lens_timeline");
    assert_eq!(clean.next[0].arguments["target_id"], "dirty");

    // Pretty-printed 128 KiB cap enforced on HTTP responses too
    let trimmed = backend
        .lens_timeline(
            "pretty500",
            LensTimelineRequest {
                limit: Some(500),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let pretty_len = serde_json::to_vec_pretty(&trimmed).unwrap().len();
    assert!(
        pretty_len <= MAX_LENS_RESPONSE_BYTES,
        "HTTP pretty-printed response was {pretty_len} bytes"
    );
    assert!(trimmed.truncated && trimmed.summary.truncated);
    assert!(trimmed.events.len() < 500 && !trimmed.events.is_empty());

    // HTTP error bodies and malformed JSON responses never leak host paths or secrets
    let leaky_err = backend
        .lens_timeline("leaky-err", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(leaky_err, BackendError::Forbidden(_)));
    let err_str = leaky_err.to_string();
    assert!(!err_str.contains("/home/operator"), "{err_str}");
    assert!(!err_str.contains("ghp_errtok"), "{err_str}");
    assert!(!err_str.contains("D:\\secret"), "{err_str}");

    let bad_json = backend
        .lens_report(
            "bad-json-secret",
            LensReportRequest {
                event_id: "h4101-1".into(),
                run_id: None,
                window: None,
                context_limit: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_json, BackendError::Provider(_)));
    let bad_str = bad_json.to_string();
    assert!(!bad_str.contains("/home/operator"), "{bad_str}");
    assert!(!bad_str.contains("ghp_jsontok"), "{bad_str}");

    server.abort();
}

#[tokio::test]
async fn http_lens_resolves_renamed_vm_blocks_name_reuse_and_discards_raw_error_bodies() {
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));

    let targets_route = || async {
        Json(vec![
            Target {
                id: "vm-old".into(),
                name: "work-renamed".into(),
                kind: TargetKind::Windows,
                state: TargetState::Running,
                os: Some("windows".into()),
                display: None,
                capabilities: vec!["lens_timeline".into(), "lens_report".into()],
                mcp_folders: vec![],
                gpu_share: None,
            },
            Target {
                id: "vm-new".into(),
                name: "work".into(),
                kind: TargetKind::Windows,
                state: TargetState::Running,
                os: Some("windows".into()),
                display: None,
                capabilities: vec!["lens_timeline".into(), "lens_report".into()],
                mcp_folders: vec![],
                gpu_share: None,
            },
            Target {
                id: "vm-dup-1".into(),
                name: "dup".into(),
                kind: TargetKind::Linux,
                state: TargetState::Running,
                os: Some("linux".into()),
                display: None,
                capabilities: vec![],
                mcp_folders: vec![],
                gpu_share: None,
            },
            Target {
                id: "vm-dup-2".into(),
                name: "dup".into(),
                kind: TargetKind::Linux,
                state: TargetState::Running,
                os: Some("linux".into()),
                display: None,
                capabilities: vec![],
                mcp_folders: vec![],
                gpu_share: None,
            },
            Target {
                id: "vm-html-err".into(),
                name: "html-err".into(),
                kind: TargetKind::Linux,
                state: TargetState::Running,
                os: Some("linux".into()),
                display: None,
                capabilities: vec![],
                mcp_folders: vec![],
                gpu_share: None,
            },
            Target {
                id: "vm-array-err".into(),
                name: "array-err".into(),
                kind: TargetKind::Linux,
                state: TargetState::Running,
                os: Some("linux".into()),
                display: None,
                capabilities: vec![],
                mcp_folders: vec![],
                gpu_share: None,
            },
        ])
    };

    let c_old = calls.clone();
    let c_new = calls.clone();
    let app = Router::new()
        .route("/v1/targets", get(targets_route))
        .route(
            "/v1/targets/vm-old/lens/timeline",
            post(move || {
                let c = c_old.clone();
                async move {
                    c.lock().unwrap().push("vm-old".into());
                    // Store still records the original VM name `work`, while `target_id` is `vm-old`.
                    let mut resp = sample_lens_timeline("vm-old", "run-1");
                    resp.vm = "work".into();
                    resp.events[0].vm = "work".into();
                    Json(resp)
                }
            }),
        )
        .route(
            "/v1/targets/vm-new/lens/timeline",
            post(move || {
                let c = c_new.clone();
                async move {
                    c.lock().unwrap().push("vm-new".into());
                    // Buggy/malicious server returns `vm-old`'s store response (with `vm: "work"`).
                    let mut resp = sample_lens_timeline("vm-old", "run-1");
                    resp.vm = "work".into();
                    resp.events[0].vm = "work".into();
                    Json(resp)
                }
            }),
        )
        .route(
            "/v1/targets/vm-html-err/lens/timeline",
            post(|| async {
                (
                    StatusCode::BAD_GATEWAY,
                    "<html><body>proxy trace /internal/secret raw-html-body-leak</body></html>",
                )
            }),
        )
        .route(
            "/v1/targets/vm-array-err/lens/timeline",
            post(|| async {
                (
                    StatusCode::BAD_GATEWAY,
                    r#"["err","leaked-json-array-secret-body"]"#,
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    // 1. Renamed VM (`work-renamed` -> `vm-old`, stored under old name `work`) succeeds.
    let renamed = backend
        .lens_timeline("work-renamed", LensTimelineRequest::default())
        .await
        .unwrap();
    assert_eq!(renamed.target_id, "vm-old");
    assert_eq!(renamed.vm, "work");

    // 2. Replacement VM (`work` -> `vm-new`) MUST reject a response bearing `target_id: "vm-old"`
    // even though `resp.vm == "work"`.
    let swapped = backend
        .lens_timeline("work", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(swapped, BackendError::Forbidden(_)), "{swapped:?}");

    // 3. Ambiguous name and unknown target fail before calling any `/lens/` endpoint.
    let call_count_before = calls.lock().unwrap().len();
    let dup = backend
        .lens_timeline("dup", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(dup, BackendError::Conflict(_)), "{dup:?}");
    let ghost = backend
        .lens_timeline("ghost", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(ghost, BackendError::NotFound(_)), "{ghost:?}");
    assert_eq!(calls.lock().unwrap().len(), call_count_before);

    // 4. Non-ApiErrorBody HTTP error responses discard raw HTML/text body completely.
    let html_err = backend
        .lens_timeline("html-err", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(
        matches!(html_err, BackendError::Provider(_)),
        "{html_err:?}"
    );
    let msg = html_err.to_string();
    assert!(msg.contains("502"), "{msg}");
    assert!(!msg.contains("raw-html-body-leak"), "{msg}");
    assert!(!msg.contains("/internal/secret"), "{msg}");
    assert!(!msg.contains("<html>"), "{msg}");

    // 5. JSON array error responses (`["code", "msg"]`) are NOT objects and must be discarded too.
    let arr_err = backend
        .lens_timeline("array-err", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(arr_err, BackendError::Provider(_)), "{arr_err:?}");
    let arr_msg = arr_err.to_string();
    assert!(arr_msg.contains("502"), "{arr_msg}");
    assert!(
        !arr_msg.contains("leaked-json-array-secret-body"),
        "{arr_msg}"
    );

    server.abort();
}

#[tokio::test]
async fn http_unified_error_redaction_covers_truncated_lens_arrays_and_api_key() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Truncated Lens error body whose received prefix IS still valid `ApiErrorBody` JSON
    // (server advertises Content-Length: 153 bytes = body.len() + 100, then closes after sending
    // the complete 53-byte JSON object). If the `truncated` guard were missing,
    // `parse_api_error_message` would surface `leaked-truncated-body`; with the guard active, only
    // the generic status line is returned.
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let raw_server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let first = head.lines().next().unwrap_or("");
                    if first.starts_with("GET /v1/targets ") {
                        let body = r#"[{"id":"vm-1","name":"vm-1","kind":"windows","state":"running","capabilities":["lens_timeline"]}]"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let body = r#"{"code":"internal","message":"leaked-truncated-body"}"#;
                        let resp = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len() + 100
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });
        let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();
        let trunc_err = backend
            .lens_timeline("vm-1", LensTimelineRequest::default())
            .await
            .unwrap_err();
        assert!(
            matches!(trunc_err, BackendError::Provider(_)),
            "{trunc_err:?}"
        );
        let trunc_msg = trunc_err.to_string();
        assert!(trunc_msg.contains("500"), "{trunc_msg}");
        assert!(!trunc_msg.contains("leaked-truncated-body"), "{trunc_msg}");
        raw_server.abort();
    }

    let api_key = "ruxn-secret-non-lens-api-key-999";
    let app = Router::new()
        .route(
            "/v1/targets/vm-1/exec",
            post(|| async {
                // Element [1] is an exact KNOWN_SAFE_PEER_DIAGNOSTICS sentence. If serde
                // tuple-deserialized the JSON array as ApiErrorBody, it would pass through
                // verbatim; rejecting non-object ApiErrorBody forces the static fallback instead.
                (
                    StatusCode::BAD_REQUEST,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    r#"["invalid","The request has a field that its op doesn't take."]"#,
                )
                    .into_response()
            }),
        )
        .route(
            "/v1/targets/vm-1/cp",
            post(|| async {
                // Element [1] is an exact safe structured cp entry notice. If serde
                // tuple-deserialized the JSON array as ApiErrorBody, it would pass through
                // verbatim; rejecting non-object ApiErrorBody keeps the raw slash-bearing array,
                // which sanitize_cp_peer_diagnostic replaces with the static copy fallback.
                (
                    StatusCode::BAD_REQUEST,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    r#"["invalid","\"sub/.git\" is hidden."]"#,
                )
                    .into_response()
            }),
        )
        .route(
            "/v1/targets/vm-1/start",
            post({
                let key = api_key.to_owned();
                move || {
                    let key = key.clone();
                    async move {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(ApiErrorBody {
                                code: "internal".into(),
                                message: format!("upstream rejected token {key}"),
                            }),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/v1/targets/vm-1/stop",
            post(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    r#"["invalid","tuple-element-only"]"#,
                )
                    .into_response()
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), Some(api_key.into())).unwrap();

    // 2. JSON array error body on exec (with env secret) is NOT tuple-deserialized as
    // ApiErrorBody, so a known-safe sentence inside element [1] does NOT pass through.
    let mut env = std::collections::BTreeMap::new();
    env.insert("TOK".into(), "env-secret-123".into());
    let exec_err = backend
        .exec_target(
            "vm-1",
            ExecRequest {
                command: "echo".into(),
                args: vec![],
                cwd: None,
                env,
                admin: false,
                desktop: false,
                stdin: None,
                stdin_base64: None,
                timeout_ms: Some(5000),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(exec_err, BackendError::InvalidInput(_)),
        "{exec_err:?}"
    );
    assert_eq!(
        exec_err.to_string(),
        "invalid input: remote backend rejected exec (<redacted>)"
    );

    // 3. JSON array error body on cp is NOT tuple-deserialized as ApiErrorBody, so a structured
    // entry notice inside element [1] does NOT pass through.
    let cp_err = backend
        .cp_target(
            "vm-1",
            CpRequest {
                direction: CpDirection::Upload,
                folder: "in".into(),
                host_path: "a.bin".into(),
                guest_path: "/tmp/a.bin".into(),
                recursive: false,
                timeout_ms: Some(5000),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(cp_err, BackendError::InvalidInput(_)),
        "{cp_err:?}"
    );
    assert_eq!(
        cp_err.to_string(),
        "invalid input: remote backend rejected copy (<redacted>)"
    );

    // 4. Non-Lens HTTP error (`power_target` Start) scrubs `self.api_key`.
    let power_err = backend
        .power_target("vm-1", PowerAction::Start)
        .await
        .unwrap_err();
    let power_msg = power_err.to_string();
    assert!(!power_msg.contains(api_key), "{power_msg}");
    assert!(power_msg.contains("<redacted>"), "{power_msg}");

    // 5. Unrestricted endpoint (`power_target` Stop) does NOT unwrap a JSON array as ApiErrorBody.
    let stop_err = backend
        .power_target("vm-1", PowerAction::Stop)
        .await
        .unwrap_err();
    assert_eq!(
        stop_err.to_string(),
        r#"invalid input: ["invalid","tuple-element-only"]"#
    );

    server.abort();
}
