use std::sync::Arc;

use async_trait::async_trait;
use ruxn_api::{
    CapabilitiesResponse, ClipboardRequest, CreateSnapshotRequest, CreateTargetRequest,
    GpuShareResponse, ImageFormat, InputAction, InputRequest, InputResponse, PowerAction,
    PowerResponse, ResizeRequest, ResizeResponse, ScreenshotData, ScreenshotParams, SnapshotInfo,
    StepRequest, StreamMode, StreamTokenRequest, StreamTokenResponse, Target, TargetKind,
    TargetState,
};
use ruxn_backend::{Backend, BackendError, BackendResult, ProviderStatus};
use ruxn_mcp::mcp::McpServer;
use serde_json::Value;

#[derive(Default)]
struct StubBackend {
    typed: std::sync::Mutex<Vec<InputAction>>,
}

#[async_trait]
impl Backend for StubBackend {
    async fn capabilities(&self) -> BackendResult<CapabilitiesResponse> {
        Ok(CapabilitiesResponse {
            version: "v1".into(),
            features: vec!["observe".into(), "input".into()],
        })
    }

    async fn list_targets(&self) -> BackendResult<Vec<Target>> {
        Ok(vec![Target {
            id: "mini".into(),
            name: "Mac mini".into(),
            kind: TargetKind::Host,
            state: TargetState::Online,
            os: Some("macos".into()),
            display: None,
            capabilities: vec!["observe".into(), "input".into()],
            gpu_share: None,
        }])
    }

    async fn create_target(&self, _req: CreateTargetRequest) -> BackendResult<Target> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn power_target(&self, _id: &str, _action: PowerAction) -> BackendResult<PowerResponse> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn list_snapshots(&self, _id: &str) -> BackendResult<Vec<SnapshotInfo>> {
        Ok(vec![])
    }

    async fn create_snapshot(
        &self,
        _id: &str,
        _req: CreateSnapshotRequest,
    ) -> BackendResult<SnapshotInfo> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn restore_snapshot(&self, _id: &str, _snapshot: &str) -> BackendResult<()> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn delete_target(&self, _id: &str) -> BackendResult<()> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn screenshot(
        &self,
        _id: &str,
        params: ScreenshotParams,
    ) -> BackendResult<ScreenshotData> {
        Ok(ScreenshotData {
            bytes: vec![0xFF, 0xD8, 0xFF, 0xD9],
            format: params.format,
            width: 1280,
            height: 800,
            frame_number: Some(7),
            capture_us: Some(1234),
        })
    }

    async fn input(&self, _id: &str, req: InputRequest) -> BackendResult<InputResponse> {
        self.typed
            .lock()
            .unwrap()
            .extend(req.actions.iter().cloned());
        Ok(InputResponse {
            dispatched: req.actions.len(),
        })
    }

    async fn step(&self, _id: &str, req: StepRequest) -> BackendResult<ScreenshotData> {
        Ok(ScreenshotData {
            bytes: vec![0xFF, 0xD8, 0xFF, 0xD9],
            format: req.screenshot.format,
            width: 1280,
            height: 800,
            frame_number: Some(8),
            capture_us: Some(2345),
        })
    }

    async fn resize(&self, _id: &str, req: ResizeRequest) -> BackendResult<ResizeResponse> {
        Ok(ResizeResponse {
            width: req.width,
            height: req.height,
        })
    }

    async fn clipboard(&self, _id: &str, _req: ClipboardRequest) -> BackendResult<()> {
        Ok(())
    }

    async fn stream_token(
        &self,
        _id: &str,
        req: StreamTokenRequest,
    ) -> BackendResult<StreamTokenResponse> {
        Ok(StreamTokenResponse {
            mode: req.mode,
            remoteman_uri: "remoteman://pair?v=0&name=mini&addr=10.0.0.2:7791".into(),
            fingerprint: Some("deadbeef".into()),
            relay_url: None,
            token: None,
            expires_at: None,
            next: None,
        })
    }

    async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
        Ok(GpuShareResponse {
            cards: vec![],
            raw_text: Some("none".into()),
        })
    }

    async fn status_summary(&self) -> ProviderStatus {
        ProviderStatus {
            backend_name: "stub".into(),
            guesthouse_vm: None,
            remoteman_ctl: None,
            remoteman_hosts: 1,
            guesthouse_machines: 0,
            endpoint: None,
        }
    }
}

#[tokio::test]
async fn mcp_server_lists_all_its_tools_and_dispatches_calls() {
    let server = McpServer::new(Arc::new(StubBackend::default()));

    let init = server
        .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .await
        .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "ruxn-mcp");

    let tools = server
        .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)
        .await
        .unwrap();
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names.len(), 11);
    for expected in [
        "list_targets",
        "create_throwaway",
        "power_target",
        "snapshot_target",
        "screenshot",
        "act",
        "resize_display",
        "clipboard",
        "human_takeover",
        "gpu_share",
        "secure_input",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }

    let shot = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"screenshot","arguments":{"target_id":"mini"}}}"#,
        )
        .await
        .unwrap();
    let content = shot["result"]["content"].as_array().unwrap();
    assert_eq!(content[0]["type"], "image");
    assert_eq!(content[0]["mimeType"], ImageFormat::Jpeg.mime_type());
    let meta: Value = serde_json::from_str(content[1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(meta["width"], 1280);
    assert_eq!(meta["height"], 800);

    let act_step = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"act","arguments":{"target_id":"mini","actions":[{"type":"click","x":10,"y":20}],"return_screenshot":true,"settle_ms":50}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(act_step["result"]["content"][0]["type"], "image");

    let takeover = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"human_takeover","arguments":{"target_id":"mini","mode":"control"}}}"#,
        )
        .await
        .unwrap();
    let tok_text = takeover["result"]["content"][0]["text"].as_str().unwrap();
    assert!(tok_text.contains("remoteman://pair?v=0"));
    assert_eq!(StreamMode::Control, StreamMode::Control);
}

async fn http(port: u16, host: &str, request: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = request.replace("HOST", host);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}

async fn call(server: &McpServer, arguments: Value) -> Value {
    let line = serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "secure_input", "arguments": arguments}});
    let answer = server.handle_line(&line.to_string()).await.unwrap();
    assert_eq!(answer["result"]["isError"], false, "{answer}");
    serde_json::from_str(answer["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn a_secure_input_is_typed_by_the_person_and_never_shown_to_the_caller() {
    let backend = Arc::new(StubBackend::default());
    let server = McpServer::new(backend.clone());
    let asked = call(
        &server,
        serde_json::json!({"target_id": "mini", "label": "sudo <password>", "press_enter": true}),
    )
    .await;
    let url = asked["url"].as_str().unwrap();
    let id = asked["request_id"].as_str().unwrap();
    let rest = url.strip_prefix("http://127.0.0.1:").unwrap();
    let (port, path) = rest.split_once('/').unwrap();
    let port: u16 = port.parse().unwrap();
    let host = format!("127.0.0.1:{port}");
    let get = format!("GET /{path} HTTP/1.1\r\nHost: HOST\r\nConnection: close\r\n\r\n");

    let page = http(port, &host, &get).await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(page.contains("sudo &lt;password&gt;") && page.contains("type=\"password\""));
    assert!(page.contains("cache-control: no-store"));
    // A name that only points at this computer is not this computer.
    assert!(
        http(port, "evil.example", &get)
            .await
            .starts_with("HTTP/1.1 403")
    );

    let pending = call(
        &server,
        serde_json::json!({"request_id": id, "wait_seconds": 0}),
    )
    .await;
    assert_eq!(pending["status"], "pending");

    let body = "value=s3cret%2Bword&enter=on";
    let post = format!(
        "POST /{path} HTTP/1.1\r\nHost: HOST\r\nConnection: close\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let sent = http(port, &host, &post).await;
    assert!(
        sent.starts_with("HTTP/1.1 200") && sent.contains("Typed into mini"),
        "{sent}"
    );
    assert!(!sent.contains("s3cret"));

    let done = call(
        &server,
        serde_json::json!({"request_id": id, "wait_seconds": 5}),
    )
    .await;
    assert_eq!(done, serde_json::json!({"status": "entered"}));
    let typed = backend.typed.lock().unwrap().clone();
    assert_eq!(
        typed,
        vec![
            InputAction::Text {
                text: "s3cret+word".into()
            },
            InputAction::Key {
                key: "enter".into()
            },
        ]
    );
    // Used once: the same link types nothing more.
    assert!(http(port, &host, &post).await.starts_with("HTTP/1.1 410"));
    assert_eq!(backend.typed.lock().unwrap().len(), 2);
}
