use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use ruxn_api::{
    ApiErrorBody, CapabilitiesResponse, ClipboardRequest, CoordSpace, CreateSnapshotRequest,
    CreateTargetRequest, GpuCardShare, GpuShareResponse, HEADER_CAPTURE_US, HEADER_DISPLAY_HEIGHT,
    HEADER_DISPLAY_WIDTH, HEADER_FRAME_NUMBER, HEADER_IDEMPOTENCY_KEY, ImageFormat, InputAction,
    InputRequest, InputResponse, MouseButton, PowerAction, PowerResponse, ResizeRequest,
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
