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
    InputResponse, McpFolderMode, McpFolderSummary, MouseButton, PowerAction, PowerResponse,
    ResizeRequest, ResizeResponse, ScreenshotParams, SnapshotInfo, StepRequest, StreamMode,
    StreamTokenRequest, StreamTokenResponse, Target, TargetKind, TargetState,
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
    })
    .into_response()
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
