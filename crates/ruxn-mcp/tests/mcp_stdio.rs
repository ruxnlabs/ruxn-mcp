use std::sync::Arc;

use async_trait::async_trait;
use ruxn_api::{
    CapabilitiesResponse, ClipboardRequest, CreateSnapshotRequest, CreateTargetRequest,
    GpuShareResponse, ImageFormat, InputRequest, InputResponse, PowerAction, PowerResponse,
    ResizeRequest, ResizeResponse, ScreenshotData, ScreenshotParams, SnapshotInfo, StepRequest,
    StreamMode, StreamTokenRequest, StreamTokenResponse, Target, TargetKind, TargetState,
};
use ruxn_backend::{Backend, BackendError, BackendResult, ProviderStatus};
use ruxn_mcp::mcp::McpServer;
use serde_json::Value;

struct StubBackend;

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
async fn mcp_server_lists_all_10_tools_and_dispatches_calls() {
    let server = McpServer::new(Arc::new(StubBackend));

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
    assert_eq!(names.len(), 10);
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
