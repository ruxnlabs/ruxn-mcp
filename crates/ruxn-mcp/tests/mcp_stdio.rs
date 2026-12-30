use std::sync::Arc;

use async_trait::async_trait;
use ruxn_api::{
    CapabilitiesResponse, ClipboardRequest, CpDirection, CpRequest, CpResponse,
    CreateSnapshotRequest, CreateTargetRequest, ExecRequest, ExecResponse, GpuShareResponse,
    ImageFormat, InputAction, InputRequest, InputResponse, LENS_SCHEMA_VERSION, LensArtifactRef,
    LensEvent, LensEventSource, LensNextStep, LensReportContext, LensReportRequest,
    LensReportResponse, LensReportTiming, LensTimelineRequest, LensTimelineResponse,
    LensTimelineSummary, PowerAction, PowerResponse, ResizeRequest, ResizeResponse, ScreenshotData,
    ScreenshotParams, SnapshotInfo, StepRequest, StreamMode, StreamTokenRequest,
    StreamTokenResponse, Target, TargetKind, TargetState,
};
use ruxn_backend::{Backend, BackendError, BackendResult, Pairing, ProviderStatus};
use ruxn_mcp::http_access::HttpKey;
use ruxn_mcp::mcp::{McpServer, serve_http};
use serde_json::Value;

#[derive(Default)]
struct StubBackend {
    typed: std::sync::Mutex<Vec<InputAction>>,
    exec_calls: std::sync::Mutex<Vec<(String, ExecRequest)>>,
    cp_calls: std::sync::Mutex<Vec<(String, CpRequest)>>,
    lens_timeline_calls: std::sync::Mutex<Vec<(String, LensTimelineRequest)>>,
    lens_report_calls: std::sync::Mutex<Vec<(String, LensReportRequest)>>,
    /// A program that stands in for `guesthouse-vm mcp-pair`.
    pairs_with: Option<std::path::PathBuf>,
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
            mcp_folders: vec![],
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

    async fn exec_target(&self, id: &str, req: ExecRequest) -> BackendResult<ExecResponse> {
        self.exec_calls
            .lock()
            .unwrap()
            .push((id.to_owned(), req.clone()));
        if id == "leak-err" {
            let secret = req.env.values().next().cloned().unwrap_or_default();
            return Err(BackendError::Provider(format!("boom {secret}")));
        }
        if id == "max-exec" {
            let limit = ruxn_api::MCP_STREAM_LIMIT;
            return Ok(ExecResponse {
                exit_code: Some(1),
                error: Some(ruxn_api::ExecErrorKind::Timeout),
                duration_ms: 600_000,
                stdout: format!("HEAD_OUT\n{}\nTAIL_OUT", "\u{0001}".repeat(limit - 20)),
                stderr: format!("HEAD_ERR\n{}\nTAIL_ERR", "\"\\\n".repeat((limit - 20) / 3)),
                truncated: false,
                message: Some(format!("MSG_HEAD {} MSG_TAIL", "\u{0007}".repeat(4_000))),
                killed_children: true,
            });
        }
        Ok(ExecResponse {
            exit_code: Some(0),
            error: None,
            duration_ms: 5,
            stdout: format!("cmd={}", req.command),
            stderr: String::new(),
            truncated: false,
            message: None,
            killed_children: false,
        })
    }

    async fn cp_target(&self, id: &str, req: CpRequest) -> BackendResult<CpResponse> {
        self.cp_calls
            .lock()
            .unwrap()
            .push((id.to_owned(), req.clone()));
        if id == "max-cp" {
            return Ok(CpResponse {
                bytes: 4096,
                error: Some(ruxn_api::ExecErrorKind::StartFailed),
                message: Some(format!("CP_HEAD {} CP_TAIL", "x".repeat(4_000))),
                files: Some(12),
                skipped: (0..500)
                    .map(|i| format!("dir/skipped-{}-{i}.bin", "n".repeat(120)))
                    .collect(),
                skipped_total: None,
            });
        }
        Ok(CpResponse {
            bytes: match req.direction {
                CpDirection::Upload => 123,
                CpDirection::Download => 456,
            },
            error: None,
            message: None,
            files: Some(if req.recursive { 2 } else { 1 }),
            skipped: Vec::new(),
            skipped_total: None,
        })
    }

    async fn lens_timeline(
        &self,
        id: &str,
        req: LensTimelineRequest,
    ) -> BackendResult<LensTimelineResponse> {
        self.lens_timeline_calls
            .lock()
            .unwrap()
            .push((id.to_owned(), req.clone()));
        let run_id = req.run_id.unwrap_or_else(|| "run-latest".into());
        let event = LensEvent {
            id: "h4101-1".into(),
            ts_ns: 1_000_000,
            guest_ts_ns: None,
            source: req.source.unwrap_or(LensEventSource::Host),
            vm: id.to_owned(),
            kind: req.kind.unwrap_or_else(|| "gpu.vram".into()),
            pid: req.pid,
            proc: req.proc,
            data: serde_json::json!({"used_bytes": 1024}),
        };
        Ok(LensTimelineResponse {
            schema_version: LENS_SCHEMA_VERSION,
            target_id: id.to_owned(),
            vm: id.to_owned(),
            run_id: run_id.clone(),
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
            events: vec![event],
            truncated: false,
            warnings: vec![],
            next: vec![LensNextStep {
                tool: "lens_report".into(),
                arguments: serde_json::json!({
                    "target_id": id,
                    "run_id": run_id,
                    "event_id": "h4101-1",
                }),
                reason: "Inspect event h4101-1".into(),
            }],
        })
    }

    async fn lens_report(
        &self,
        id: &str,
        req: LensReportRequest,
    ) -> BackendResult<LensReportResponse> {
        self.lens_report_calls
            .lock()
            .unwrap()
            .push((id.to_owned(), req.clone()));
        let run_id = req.run_id.unwrap_or_else(|| "run-latest".into());
        Ok(LensReportResponse {
            schema_version: LENS_SCHEMA_VERSION,
            target_id: id.to_owned(),
            vm: id.to_owned(),
            run_id,
            event: LensEvent {
                id: req.event_id.clone(),
                ts_ns: 2_000_000,
                guest_ts_ns: Some(2_000_100),
                source: LensEventSource::Guest,
                vm: id.to_owned(),
                kind: "crash.dump".into(),
                pid: Some(4242),
                proc: Some("game.exe".into()),
                data: serde_json::json!({"exit_code": 1}),
            },
            timing: Some(LensReportTiming {
                run_start_ns: Some(1_000_000),
                rel_ms: Some(1.0),
                clock_delta_ns: Some(100),
            }),
            facts: Some(serde_json::json!({"summary": "process exited"})),
            artifacts: vec![LensArtifactRef {
                reference: format!("host-dump:{}", req.event_id),
                kind: Some("crash.dump".into()),
                exists: true,
                size_bytes: Some(4096),
                policy: "local_only".into(),
            }],
            symbols: None,
            frame_diagnostics: None,
            context: LensReportContext::default(),
            redactions_applied: 0,
            truncated: false,
            warnings: vec![],
            next: vec![],
        })
    }

    async fn open_pairing(&self, id: &str, seconds: u64) -> BackendResult<Pairing> {
        Pairing::open(self.pairs_with.as_deref(), id, seconds).await
    }

    async fn status_summary(&self) -> ProviderStatus {
        ProviderStatus {
            backend_name: "stub".into(),
            guesthouse_vm: None,
            remoteman_ctl: None,
            lens_cli: None,
            remoteman_hosts: 1,
            guesthouse_machines: 0,
            endpoint: None,
        }
    }
}

#[tokio::test]
async fn mcp_server_lists_all_its_tools_and_dispatches_calls() {
    let backend = Arc::new(StubBackend::default());
    let server = McpServer::new(backend.clone());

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
    assert_eq!(names.len(), 16);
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
        "exec",
        "cp",
        "lens_timeline",
        "lens_report",
        "secure_input",
        "pair_device",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }

    let exec_desc = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "exec")
        .and_then(|t| t["description"].as_str())
        .unwrap();
    assert!(exec_desc.contains("600000 ms"), "{exec_desc}");
    assert!(!exec_desc.contains("60000 ms"), "{exec_desc}");
    assert!(exec_desc.contains("shorter timeout_ms"), "{exec_desc}");

    let cp_desc = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "cp")
        .and_then(|t| t["description"].as_str())
        .unwrap();
    assert!(cp_desc.contains("120000 ms"), "{cp_desc}");
    assert!(cp_desc.contains("600000 ms"), "{cp_desc}");

    let lens_tl_tool = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "lens_timeline")
        .unwrap();
    let lens_tl_desc = lens_tl_tool["description"].as_str().unwrap();
    assert!(lens_tl_desc.contains("Read-only"), "{lens_tl_desc}");
    assert!(lens_tl_desc.contains("Off by default"), "{lens_tl_desc}");
    assert!(lens_tl_desc.contains("possible_causes"), "{lens_tl_desc}");
    assert!(lens_tl_desc.contains("lens_report"), "{lens_tl_desc}");
    let lens_tl_props = lens_tl_tool["inputSchema"]["properties"]
        .as_object()
        .unwrap();
    assert!(lens_tl_props.contains_key("target_id"));
    assert!(lens_tl_props.contains_key("run_id"));
    assert!(!lens_tl_props.contains_key("events"));
    assert!(!lens_tl_props.contains_key("store"));
    assert!(!lens_tl_props.contains_key("pdb_path"));
    assert!(!lens_tl_props.contains_key("command"));

    let lens_rep_tool = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "lens_report")
        .unwrap();
    let lens_rep_desc = lens_rep_tool["description"].as_str().unwrap();
    assert!(lens_rep_desc.contains("Read-only"), "{lens_rep_desc}");
    assert!(lens_rep_desc.contains("Off by default"), "{lens_rep_desc}");
    assert!(lens_rep_desc.contains("possible_causes"), "{lens_rep_desc}");
    assert!(lens_rep_desc.contains("lens_timeline"), "{lens_rep_desc}");
    let lens_rep_props = lens_rep_tool["inputSchema"]["properties"]
        .as_object()
        .unwrap();
    assert!(lens_rep_props.contains_key("target_id"));
    assert!(lens_rep_props.contains_key("event_id"));
    assert!(!lens_rep_props.contains_key("events"));
    assert!(!lens_rep_props.contains_key("artifacts_dir"));
    assert!(!lens_rep_props.contains_key("pdb_path"));
    assert!(!lens_rep_props.contains_key("lenient"));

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

    // exec with target_id
    let exec_res = call_tool(
        &server,
        "exec",
        serde_json::json!({"target_id": "mini", "command": "/bin/uname", "args": ["-a"]}),
    )
    .await;
    assert_eq!(exec_res["exit_code"], 0);
    assert_eq!(exec_res["stdout"], "cmd=/bin/uname");

    // exec with vm alias
    let exec_alias = call_tool(
        &server,
        "exec",
        serde_json::json!({"vm": "alias-vm", "command": "/bin/id", "admin": true}),
    )
    .await;
    assert_eq!(exec_alias["stdout"], "cmd=/bin/id");

    // exec error never leaks env values
    let leak_line = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "exec",
            "arguments": {
                "target_id": "leak-err",
                "command": "/bin/true",
                "env": {"SECRET": "mcp-secret-999"}
            }
        }
    });
    let leak_resp = server.handle_line(&leak_line.to_string()).await.unwrap();
    assert_eq!(leak_resp["result"]["isError"], true);
    let err_txt = leak_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!err_txt.contains("mcp-secret-999"), "{err_txt}");
    assert!(err_txt.contains("<redacted>"), "{err_txt}");

    // cp with target_id and with vm alias
    let cp_up = call_tool(
        &server,
        "cp",
        serde_json::json!({
            "target_id": "mini",
            "direction": "upload",
            "folder": "in",
            "host_path": "a.txt",
            "guest_path": "/tmp/a.txt"
        }),
    )
    .await;
    assert_eq!(cp_up["bytes"], 123);

    let cp_down = call_tool(
        &server,
        "cp",
        serde_json::json!({
            "vm": "alias-vm",
            "direction": "download",
            "folder": "out",
            "host_path": "b.txt",
            "guest_path": "/tmp/b.txt"
        }),
    )
    .await;
    assert_eq!(cp_down["bytes"], 456);

    {
        let exec_calls = backend.exec_calls.lock().unwrap();
        assert_eq!(exec_calls[0].0, "mini");
        assert_eq!(exec_calls[1].0, "alias-vm");
        assert!(exec_calls[1].1.admin);
        let cp_calls = backend.cp_calls.lock().unwrap();
        assert_eq!(cp_calls[0].0, "mini");
        assert_eq!(cp_calls[1].0, "alias-vm");
    }

    // lens_timeline with target_id and with vm alias
    let tl_primary = call_tool(
        &server,
        "lens_timeline",
        serde_json::json!({
            "target_id": "mini",
            "kind": "gpu.vram",
            "limit": 25
        }),
    )
    .await;
    assert_eq!(tl_primary["schema_version"], LENS_SCHEMA_VERSION);
    assert_eq!(tl_primary["target_id"], "mini");
    assert_eq!(tl_primary["events"][0]["id"], "h4101-1");

    let tl_alias = call_tool(
        &server,
        "lens_timeline",
        serde_json::json!({
            "vm": "alias-vm",
            "run_id": "run-42",
            "source": "guest",
            "last": "5s"
        }),
    )
    .await;
    assert_eq!(tl_alias["target_id"], "alias-vm");
    assert_eq!(tl_alias["run_id"], "run-42");

    // lens_report with target_id/event_id and with vm/id aliases
    let rep_primary = call_tool(
        &server,
        "lens_report",
        serde_json::json!({
            "target_id": "mini",
            "event_id": "h4101-1",
            "context_limit": 5
        }),
    )
    .await;
    assert_eq!(rep_primary["schema_version"], LENS_SCHEMA_VERSION);
    assert_eq!(rep_primary["target_id"], "mini");
    assert_eq!(rep_primary["event"]["id"], "h4101-1");

    let rep_alias = call_tool(
        &server,
        "lens_report",
        serde_json::json!({
            "vm": "alias-vm",
            "id": "g4101-2",
            "run_id": "run-42",
            "window": "500ms"
        }),
    )
    .await;
    assert_eq!(rep_alias["target_id"], "alias-vm");
    assert_eq!(rep_alias["run_id"], "run-42");
    assert_eq!(rep_alias["event"]["id"], "g4101-2");

    let tl_calls = backend.lens_timeline_calls.lock().unwrap();
    assert_eq!(tl_calls.len(), 2);
    assert_eq!(tl_calls[0].0, "mini");
    assert_eq!(tl_calls[0].1.kind.as_deref(), Some("gpu.vram"));
    assert_eq!(tl_calls[0].1.limit, Some(25));
    assert_eq!(tl_calls[1].0, "alias-vm");
    assert_eq!(tl_calls[1].1.run_id.as_deref(), Some("run-42"));
    assert_eq!(tl_calls[1].1.source, Some(LensEventSource::Guest));
    assert_eq!(tl_calls[1].1.last.as_deref(), Some("5s"));

    let rep_calls = backend.lens_report_calls.lock().unwrap();
    assert_eq!(rep_calls.len(), 2);
    assert_eq!(rep_calls[0].0, "mini");
    assert_eq!(rep_calls[0].1.event_id, "h4101-1");
    assert_eq!(rep_calls[0].1.context_limit, Some(5));
    assert_eq!(rep_calls[1].0, "alias-vm");
    assert_eq!(rep_calls[1].1.event_id, "g4101-2");
    assert_eq!(rep_calls[1].1.run_id.as_deref(), Some("run-42"));
    assert_eq!(rep_calls[1].1.window.as_deref(), Some("500ms"));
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

#[tokio::test]
async fn http_calls_need_the_key_and_a_loopback_name() {
    let key = "0123456789abcdef0123456789abcdef";
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = McpServer::new(Arc::new(StubBackend::default()));
    let serving = tokio::spawn(serve_http(server, listener, HttpKey::new(key).unwrap()));

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_targets"}}"#;
    let ask = |extra: String| {
        format!(
            "POST /mcp HTTP/1.1\r\nHost: HOST\r\nConnection: close\r\n{extra}\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let here = format!("127.0.0.1:{port}");
    let with_key = format!("Authorization: Bearer {key}\r\n");
    let status = |answer: String| answer.split(' ').nth(1).unwrap().to_owned();

    let answer = http(port, &here, &ask(with_key.clone())).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.contains("mini"), "{answer}");

    let refused = http(port, &here, &ask(String::new())).await;
    assert!(refused.to_lowercase().contains("www-authenticate: bearer"));
    assert!(!refused.contains("mini"), "{refused}");
    assert_eq!(status(refused), "401");
    let wrong = "Authorization: Bearer 0123456789abcdef0123456789abcdee\r\n";
    assert_eq!(status(http(port, &here, &ask(wrong.into())).await), "401");

    let named = http(port, "evil.example", &ask(with_key.clone())).await;
    assert_eq!(status(named), "403");
    let page = ask(format!("{with_key}Origin: https://evil.example\r\n"));
    assert_eq!(status(http(port, &here, &page).await), "403");
    serving.abort();
}

#[test]
fn http_does_not_start_without_a_key() {
    for listen in ["127.0.0.1:0", "0.0.0.0:0"] {
        let started = std::process::Command::new(env!("CARGO_BIN_EXE_ruxn-mcp"))
            .args([
                "--backend",
                "local",
                "--transport",
                "http",
                "--listen",
                listen,
            ])
            .env_remove("RUXN_MCP_HTTP_KEY")
            .output()
            .unwrap();
        assert!(!started.status.success());
        let said = String::from_utf8_lossy(&started.stderr);
        assert!(said.contains("needs a key"), "{said}");
    }
}

async fn call(server: &McpServer, arguments: Value) -> Value {
    call_tool(server, "secure_input", arguments).await
}

async fn call_tool(server: &McpServer, name: &str, arguments: Value) -> Value {
    let line = serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}});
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

#[cfg(unix)]
fn stand_in_for_guesthouse() -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let folder = std::env::temp_dir().join(format!("ruxn-mcp-pair-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let program = folder.join("guesthouse-vm");
    let script = r#"#!/bin/sh
echo '{"pairing":true}'
sleep 1
echo '{"pairing":false,"pending":{"name":"<b>phone</b>","code":"123 456","fingerprint":"f1","seconds":50}}'
read word
case "$word" in accept) how=paired ;; decline) how=declined ;; *) how=asked ;; esac
echo "{\"pairing\":false,\"closed_reason\":\"$how\"}"
"#;
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    program
}

#[cfg(unix)]
#[tokio::test]
async fn a_device_is_let_in_by_the_person_on_the_page_and_the_caller_learns_only_how_it_ended() {
    let backend = Arc::new(StubBackend {
        pairs_with: Some(stand_in_for_guesthouse()),
        ..StubBackend::default()
    });
    let server = McpServer::new(backend);
    let ask = serde_json::json!({"target_id": "mini"});
    let opened = call_tool(&server, "pair_device", ask.clone()).await;
    let id = opened["request_id"].as_str().unwrap();
    let link = opened["device_link"].as_str().unwrap();
    assert!(link.starts_with("remoteman://"));
    let url = opened["approve_url"].as_str().unwrap();
    let rest = url.strip_prefix("http://127.0.0.1:").unwrap();
    let (port, path) = rest.split_once('/').unwrap();
    let port: u16 = port.parse().unwrap();
    let host = format!("127.0.0.1:{port}");
    let get = format!("GET /{path} HTTP/1.1\r\nHost: HOST\r\nConnection: close\r\n\r\n");
    let post = |body: &str, origin: &str| {
        format!(
            "POST /{path} HTTP/1.1\r\nHost: HOST\r\nConnection: close\r\n{origin}\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let wait = |seconds: u64| {
        let ask = serde_json::json!({"request_id": id, "wait_seconds": seconds});
        call_tool(&server, "pair_device", ask)
    };

    // A second ask for the same machine is the same pairing, not another.
    let again = call_tool(&server, "pair_device", ask).await;
    assert_eq!(again["request_id"], opened["request_id"]);
    let page = http(port, &host, &get).await;
    assert!(
        page.starts_with("HTTP/1.1 200") && page.contains("Waiting for a device"),
        "{page}"
    );
    assert!(
        http(port, "evil.example", &get)
            .await
            .starts_with("HTTP/1.1 403")
    );

    // The device comes. The caller is told that one waits, and nothing a device said of itself.
    let came = wait(20).await;
    assert_eq!(came, serde_json::json!({"status": "device_waiting"}));
    let page = http(port, &host, &get).await;
    assert!(
        page.contains("123 456") && page.contains("&lt;b&gt;phone&lt;/b&gt;"),
        "{page}"
    );

    // An answer from another site, and one for a device the page did not show, change nothing.
    let other_site = post("answer=accept&device=f1", "Origin: https://example.com\r\n");
    assert!(
        http(port, &host, &other_site)
            .await
            .starts_with("HTTP/1.1 403")
    );
    let other_device = http(port, &host, &post("answer=accept&device=f2", "")).await;
    assert!(other_device.starts_with("HTTP/1.1 303"), "{other_device}");
    assert_eq!(
        wait(0).await,
        serde_json::json!({"status": "device_waiting"})
    );

    let accepted = http(port, &host, &post("answer=accept&device=f1", "")).await;
    assert!(accepted.starts_with("HTTP/1.1 303"), "{accepted}");
    assert_eq!(wait(5).await, serde_json::json!({"status": "paired"}));
    let page = http(port, &host, &get).await;
    assert!(
        page.contains("was let in") && !page.contains("<form"),
        "{page}"
    );
}

#[tokio::test]
async fn shutdown_closes_open_windows_pairing_and_empty_fingerprint_cannot_be_accepted() {
    use ruxn_backend::LocalBackend;
    use ruxn_backend::providers::guesthouse::GuesthouseProvider;
    use ruxn_backend::providers::guesthouse_windows::{
        ControlPipeTransport, WindowsGuesthouseProvider,
    };
    use ruxn_backend::providers::remoteman::RemotemanProvider;
    use std::time::Duration;
    use tokio::sync::Mutex;

    struct MockWinPairPipe {
        seen: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl ControlPipeTransport for MockWinPairPipe {
        fn pipe_label(&self) -> String {
            "mock-win-pair".into()
        }

        async fn ask(&self, req: Value) -> BackendResult<Value> {
            let ask = req["ask"].as_str().unwrap_or("").to_owned();
            self.seen.lock().await.push(ask.clone());
            Ok(match ask.as_str() {
                "status" => serde_json::json!({
                    "answer": "status",
                    "protocol": 2,
                    "machines": [
                        {"name": "win11", "system": "windows", "state": "running", "allow_mcp": true, "remote_view": true, "remote_port": 7792}
                    ],
                    "cards": []
                }),
                "remote_view" => serde_json::json!({
                    "answer": "share",
                    "info": {
                        "machine": "win11",
                        "state": "listening",
                        "port": 7792,
                        "fingerprint": "deadbeef1234",
                        "pairing": false,
                        "pending": {"name": "Phone", "code": "123 456", "fingerprint": "", "seconds": 50}
                    }
                }),
                "share" => serde_json::json!({
                    "answer": "share",
                    "info": {
                        "machine": "win11",
                        "state": "listening",
                        "port": 7792,
                        "fingerprint": "deadbeef1234",
                        "pairing": false,
                        "pending": {"name": "Phone", "code": "123 456", "fingerprint": "", "seconds": 50}
                    }
                }),
                "pair_close" => serde_json::json!({
                    "answer": "share",
                    "info": {"pairing": false, "closed_reason": "asked"}
                }),
                _ => serde_json::json!({"answer": "refused", "reason": "unexpected"}),
            })
        }
    }

    let pipe = Arc::new(MockWinPairPipe {
        seen: Mutex::default(),
    });
    let dir = std::env::temp_dir().join(format!("ruxn-mcp-winpair-{}", std::process::id()));
    let backend = Arc::new(LocalBackend::with_all_providers(
        GuesthouseProvider::with_paths(None, None),
        WindowsGuesthouseProvider::with_transport(pipe.clone()),
        RemotemanProvider::with_paths(dir.join("rm"), dir.join("hosts.json")),
        None,
        Duration::from_secs(60),
    ));
    let server = McpServer::new(backend);
    let opened = call_tool(
        &server,
        "pair_device",
        serde_json::json!({"target_id": "win11"}),
    )
    .await;
    let url = opened["approve_url"].as_str().unwrap();
    let rest = url.strip_prefix("http://127.0.0.1:").unwrap();
    let (port, path) = rest.split_once('/').unwrap();
    let port: u16 = port.parse().unwrap();
    let host = format!("127.0.0.1:{port}");
    let body = "answer=accept&device=";
    let post = format!(
        "POST /{path} HTTP/1.1\r\nHost: HOST\r\nConnection: close\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let resp = http(port, &host, &post).await;
    assert!(resp.starts_with("HTTP/1.1 303"), "{resp}");
    assert!(
        !pipe.seen.lock().await.iter().any(|s| s == "pair_accept"),
        "empty device fingerprint must not be accepted"
    );

    server.shutdown().await;
    assert!(
        pipe.seen.lock().await.iter().any(|s| s == "pair_close"),
        "shutdown must close open pairings"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn stdio_cancellation_interrupts_inflight_exec_and_unblocks_ping() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    use ruxn_backend::LocalBackend;
    use ruxn_backend::providers::guesthouse::GuesthouseProvider;
    use ruxn_backend::providers::remoteman::RemotemanProvider;
    use ruxn_mcp::mcp::run_stdio_io;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let dir = std::env::temp_dir().join(format!(
        "ruxn-mcp-cancel-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let started_file = dir.join("started");
    let eof_file = dir.join("eof");
    let mock_bin = dir.join("guesthouse-vm");
    let script = format!(
        r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r _req
    printf '%s\n' "started" > "{started}"
    (
      sleep 1.5 </dev/null >/dev/null 2>&1 &
      spid=$!
      trap 'kill "$spid" 2>/dev/null; exit 0' TERM
      wait "$spid"
      kill -TERM $$ 2>/dev/null || true
    ) </dev/null >/dev/null 2>&1 &
    timer_pid=$!
    cat >/dev/null
    kill "$timer_pid" 2>/dev/null || true
    printf '%s\n' "eof" > "{eof}"
    exit 0
    ;;
esac
"#,
        started = started_file.display(),
        eof = eof_file.display(),
    );
    std::fs::write(&mock_bin, script).unwrap();
    std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let backend = Arc::new(LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(dir.join("rm"), dir.join("hosts.json")),
        None,
        Duration::from_secs(60),
    ));
    let server = McpServer::new(backend);

    let (mut client_in, server_stdin) = tokio::io::duplex(64 * 1024);
    let (server_stdout, client_out) = tokio::io::duplex(64 * 1024);

    let stdio_task = tokio::spawn(run_stdio_io(server, server_stdin, server_stdout));
    let mut out_lines = BufReader::new(client_out).lines();

    let exec_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "exec",
            "arguments": {
                "target_id": "work",
                "command": "/bin/sleep",
                "args": ["1.5"],
                "timeout_ms": 5000
            }
        }
    });
    client_in
        .write_all(format!("{exec_req}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    // Wait until the mock mcp-agent subprocess has actually started, then let it run ~150 ms.
    let wait_start = Instant::now();
    while !started_file.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(3),
            "mock mcp-agent never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Send notifications/cancelled for request 10 followed immediately by ping (id 11).
    let cancel_start = Instant::now();
    let cancel_notif = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 10, "reason": "user cancelled" }
    });
    let ping_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "ping",
        "params": {}
    });
    client_in
        .write_all(format!("{cancel_notif}\n{ping_req}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    // 1. ping responds promptly (< 300 ms, NOT blocked behind the 1.5 s exec).
    let line = tokio::time::timeout(Duration::from_millis(300), out_lines.next_line())
        .await
        .expect("ping timed out waiting behind exec")
        .unwrap()
        .expect("stdout closed before ping response");
    let ping_elapsed = cancel_start.elapsed();
    let ping_val: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        ping_val["id"], 11,
        "unexpected response before ping: {line}"
    );
    assert_eq!(ping_val["result"], serde_json::json!({}));
    assert!(
        ping_elapsed < Duration::from_millis(300),
        "ping took too long: {ping_elapsed:?}"
    );

    // 2. Mock child observes stdin EOF and exits promptly (well under 1.5 s).
    while !eof_file.exists() {
        assert!(
            cancel_start.elapsed() < Duration::from_millis(800),
            "mock child did not observe stdin EOF promptly ({:?})",
            cancel_start.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(std::fs::read_to_string(&eof_file).unwrap().trim(), "eof");

    // 3. Close stdin, wait for server shutdown, and assert NO response for cancelled id 10.
    drop(client_in);
    stdio_task.await.unwrap().unwrap();

    let mut extra_lines = Vec::new();
    while let Some(extra) = out_lines.next_line().await.unwrap() {
        extra_lines.push(extra);
    }
    assert!(
        extra_lines.is_empty(),
        "cancelled exec must not produce any response, got: {extra_lines:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn stdio_rejects_duplicate_inflight_request_id_without_disturbing_first() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    use ruxn_backend::LocalBackend;
    use ruxn_backend::providers::guesthouse::GuesthouseProvider;
    use ruxn_backend::providers::remoteman::RemotemanProvider;
    use ruxn_mcp::mcp::run_stdio_io;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let dir = std::env::temp_dir().join(format!(
        "ruxn-mcp-dup-id-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let started_file = dir.join("started");
    let release_file = dir.join("release");
    let done_file = dir.join("done");
    let eof_file = dir.join("early_eof");
    let mock_bin = dir.join("guesthouse-vm");
    let script = format!(
        r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r _req
    printf 'started\n' > "{started}"
    (
      cat >/dev/null
      if [ ! -f "{done}" ]; then
        printf 'early-eof\n' > "{eof}"
      fi
    ) </dev/stdin >/dev/null 2>&1 &
    watcher=$!
    i=0
    while [ ! -f "{release}" ] && [ "$i" -lt 250 ]; do
      sleep 0.02
      i=$((i + 1))
    done
    printf 'done\n' > "{done}"
    kill "$watcher" 2>/dev/null || true
    printf '%s\n' '{{"ok":true,"result":{{"exit_code":0,"error":null,"duration_ms":50,"stdout":"first-ok","stderr":"","truncated":false}}}}'
    ;;
esac
"#,
        started = started_file.display(),
        release = release_file.display(),
        done = done_file.display(),
        eof = eof_file.display(),
    );
    std::fs::write(&mock_bin, script).unwrap();
    std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let backend = Arc::new(LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(dir.join("rm"), dir.join("hosts.json")),
        None,
        Duration::from_secs(60),
    ));
    let server = McpServer::new(backend);

    let (mut client_in, server_stdin) = tokio::io::duplex(64 * 1024);
    let (server_stdout, client_out) = tokio::io::duplex(64 * 1024);
    let stdio_task = tokio::spawn(run_stdio_io(server, server_stdin, server_stdout));
    let mut out_lines = BufReader::new(client_out).lines();

    let first_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "exec",
            "arguments": {
                "target_id": "work",
                "command": "/bin/sleep",
                "args": ["1"],
                "timeout_ms": 5000
            }
        }
    });
    client_in
        .write_all(format!("{first_req}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    let wait_start = Instant::now();
    while !started_file.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(3),
            "first mcp-agent never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Send a second tools/call with the same in-flight id: 42.
    let dup_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "list_targets",
            "arguments": {}
        }
    });
    client_in
        .write_all(format!("{dup_req}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    // Duplicate immediately returns JSON-RPC error -32600.
    let dup_line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await
        .expect("timed out waiting for duplicate-id error")
        .unwrap()
        .expect("stdout closed before duplicate-id error");
    let dup_val: Value = serde_json::from_str(&dup_line).unwrap();
    assert_eq!(dup_val["id"], 42);
    assert_eq!(dup_val["error"]["code"], -32600, "{dup_val}");

    // Ensure the first call did not receive early stdin EOF while still running.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !eof_file.exists(),
        "duplicate id disturbed the running call and closed its stdin"
    );

    // Let the first call complete normally.
    std::fs::write(&release_file, "go\n").unwrap();
    let first_line = tokio::time::timeout(Duration::from_secs(3), out_lines.next_line())
        .await
        .expect("timed out waiting for first call completion")
        .unwrap()
        .expect("stdout closed before first call response");
    let first_val: Value = serde_json::from_str(&first_line).unwrap();
    assert_eq!(first_val["id"], 42);
    assert_eq!(first_val["result"]["isError"], false, "{first_val}");
    let body: Value =
        serde_json::from_str(first_val["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["stdout"], "first-ok");
    assert!(
        !eof_file.exists(),
        "first call observed early stdin EOF before completion"
    );

    // Once id 42 has completed, reusing id 42 succeeds cleanly.
    client_in
        .write_all(format!("{dup_req}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();
    let reused_line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await
        .expect("timed out waiting for reused id 42 response")
        .unwrap()
        .expect("stdout closed before reused id 42 response");
    let reused_val: Value = serde_json::from_str(&reused_line).unwrap();
    assert_eq!(reused_val["id"], 42);
    assert_eq!(reused_val["result"]["isError"], false, "{reused_val}");

    drop(client_in);
    stdio_task.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stdio_drains_pending_tools_call_before_shutdown_on_stdin_eof() {
    use ruxn_mcp::mcp::run_stdio_io;
    use std::time::Duration;

    struct DelayedBackend(StubBackend);

    #[async_trait]
    impl Backend for DelayedBackend {
        async fn capabilities(&self) -> BackendResult<CapabilitiesResponse> {
            self.0.capabilities().await
        }
        async fn list_targets(&self) -> BackendResult<Vec<Target>> {
            tokio::time::sleep(Duration::from_millis(80)).await;
            self.0.list_targets().await
        }
        async fn create_target(&self, req: CreateTargetRequest) -> BackendResult<Target> {
            self.0.create_target(req).await
        }
        async fn power_target(
            &self,
            id: &str,
            action: PowerAction,
        ) -> BackendResult<PowerResponse> {
            self.0.power_target(id, action).await
        }
        async fn list_snapshots(&self, id: &str) -> BackendResult<Vec<SnapshotInfo>> {
            self.0.list_snapshots(id).await
        }
        async fn create_snapshot(
            &self,
            id: &str,
            req: CreateSnapshotRequest,
        ) -> BackendResult<SnapshotInfo> {
            self.0.create_snapshot(id, req).await
        }
        async fn restore_snapshot(&self, id: &str, snapshot: &str) -> BackendResult<()> {
            self.0.restore_snapshot(id, snapshot).await
        }
        async fn delete_target(&self, id: &str) -> BackendResult<()> {
            self.0.delete_target(id).await
        }
        async fn screenshot(
            &self,
            id: &str,
            params: ScreenshotParams,
        ) -> BackendResult<ScreenshotData> {
            self.0.screenshot(id, params).await
        }
        async fn input(&self, id: &str, req: InputRequest) -> BackendResult<InputResponse> {
            self.0.input(id, req).await
        }
        async fn step(&self, id: &str, req: StepRequest) -> BackendResult<ScreenshotData> {
            self.0.step(id, req).await
        }
        async fn resize(&self, id: &str, req: ResizeRequest) -> BackendResult<ResizeResponse> {
            self.0.resize(id, req).await
        }
        async fn clipboard(&self, id: &str, req: ClipboardRequest) -> BackendResult<()> {
            self.0.clipboard(id, req).await
        }
        async fn stream_token(
            &self,
            id: &str,
            req: StreamTokenRequest,
        ) -> BackendResult<StreamTokenResponse> {
            self.0.stream_token(id, req).await
        }
        async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
            self.0.gpu_share().await
        }
        async fn exec_target(&self, id: &str, req: ExecRequest) -> BackendResult<ExecResponse> {
            self.0.exec_target(id, req).await
        }
        async fn cp_target(&self, id: &str, req: CpRequest) -> BackendResult<CpResponse> {
            self.0.cp_target(id, req).await
        }
        async fn status_summary(&self) -> ProviderStatus {
            self.0.status_summary().await
        }
    }

    let server = McpServer::new(Arc::new(DelayedBackend(StubBackend::default())));
    let input = b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"list_targets\",\"arguments\":{}}}\n";
    let (server_stdout, mut client_out) = tokio::io::duplex(64 * 1024);

    let reader = std::io::Cursor::new(&input[..]);
    run_stdio_io(server, reader, server_stdout).await.unwrap();

    use tokio::io::AsyncReadExt;
    let mut output = String::new();
    client_out.read_to_string(&mut output).await.unwrap();
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected exactly one response line, got: {output:?}"
    );
    let resp: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(resp["id"], 7);
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let body: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["targets"][0]["id"], "mini");
}

#[cfg(unix)]
#[tokio::test]
async fn stdio_rejects_duplicate_inflight_id_across_all_methods_without_disturbing_exec() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    use ruxn_backend::LocalBackend;
    use ruxn_backend::providers::guesthouse::GuesthouseProvider;
    use ruxn_backend::providers::remoteman::RemotemanProvider;
    use ruxn_mcp::mcp::run_stdio_io;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let dir = std::env::temp_dir().join(format!(
        "ruxn-mcp-dup-all-methods-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let started_file = dir.join("started");
    let release_file = dir.join("release");
    let done_file = dir.join("done");
    let eof_file = dir.join("early_eof");
    let mock_bin = dir.join("guesthouse-vm");
    let script = format!(
        r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r _req
    printf 'started\n' > "{started}"
    (
      cat >/dev/null
      if [ ! -f "{done}" ]; then
        printf 'early-eof\n' > "{eof}"
      fi
    ) </dev/stdin >/dev/null 2>&1 &
    watcher=$!
    i=0
    while [ ! -f "{release}" ] && [ "$i" -lt 250 ]; do
      sleep 0.02
      i=$((i + 1))
    done
    printf 'done\n' > "{done}"
    kill "$watcher" 2>/dev/null || true
    printf '%s\n' '{{"ok":true,"result":{{"exit_code":0,"error":null,"duration_ms":50,"stdout":"exec-42-ok","stderr":"","truncated":false}}}}'
    ;;
esac
"#,
        started = started_file.display(),
        release = release_file.display(),
        done = done_file.display(),
        eof = eof_file.display(),
    );
    std::fs::write(&mock_bin, script).unwrap();
    std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let backend = Arc::new(LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(dir.join("rm"), dir.join("hosts.json")),
        None,
        Duration::from_secs(60),
    ));
    let server = McpServer::new(backend);

    let (mut client_in, server_stdin) = tokio::io::duplex(64 * 1024);
    let (server_stdout, client_out) = tokio::io::duplex(64 * 1024);
    let stdio_task = tokio::spawn(run_stdio_io(server, server_stdin, server_stdout));
    let mut out_lines = BufReader::new(client_out).lines();

    let exec_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "exec",
            "arguments": {
                "target_id": "work",
                "command": "/bin/sleep",
                "args": ["1"],
                "timeout_ms": 5000
            }
        }
    });
    client_in
        .write_all(format!("{exec_req}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    let wait_start = Instant::now();
    while !started_file.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(3),
            "mock mcp-agent never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // While exec (id: 42) is active, ping, initialize, tools/list, and unknown methods with id: 42
    // must all be rejected immediately with -32600 without disturbing exec.
    for method in ["ping", "initialize", "tools/list", "unknown/method"] {
        let dup_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": method,
            "params": {}
        });
        client_in
            .write_all(format!("{dup_req}\n").as_bytes())
            .await
            .unwrap();
        client_in.flush().await.unwrap();

        let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for duplicate error on {method}"))
            .unwrap()
            .unwrap_or_else(|| panic!("stdout closed before duplicate error on {method}"));
        let val: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(val["id"], 42, "method {method}: {val}");
        assert_eq!(val["error"]["code"], -32600, "method {method}: {val}");
    }

    // ping with a fresh id (43) succeeds immediately while exec (42) is still running.
    let ping_43 = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 43,
        "method": "ping",
        "params": {}
    });
    let ping_start = Instant::now();
    client_in
        .write_all(format!("{ping_43}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    let ping_line = tokio::time::timeout(Duration::from_millis(500), out_lines.next_line())
        .await
        .expect("ping id 43 timed out while exec id 42 was active")
        .unwrap()
        .expect("stdout closed before ping id 43 response");
    let ping_val: Value = serde_json::from_str(&ping_line).unwrap();
    assert_eq!(ping_val["id"], 43, "{ping_val}");
    assert_eq!(ping_val["result"], serde_json::json!({}), "{ping_val}");
    assert!(
        ping_start.elapsed() < Duration::from_millis(500),
        "ping id 43 took too long: {:?}",
        ping_start.elapsed()
    );

    // Original exec (id: 42) must still be undisturbed.
    assert!(
        !eof_file.exists(),
        "duplicate id checks disturbed active exec and closed its stdin"
    );

    // Release active exec and verify it completes normally.
    std::fs::write(&release_file, "go\n").unwrap();
    let exec_line = tokio::time::timeout(Duration::from_secs(3), out_lines.next_line())
        .await
        .expect("timed out waiting for exec id 42 completion")
        .unwrap()
        .expect("stdout closed before exec id 42 response");
    let exec_val: Value = serde_json::from_str(&exec_line).unwrap();
    assert_eq!(exec_val["id"], 42, "{exec_val}");
    assert_eq!(exec_val["result"]["isError"], false, "{exec_val}");
    let body: Value =
        serde_json::from_str(exec_val["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["stdout"], "exec-42-ok");
    assert!(
        !eof_file.exists(),
        "exec id 42 observed early stdin EOF before completion"
    );

    // Once exec id 42 has completed, ping with id 42 succeeds cleanly.
    let ping_42 = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "ping",
        "params": {}
    });
    client_in
        .write_all(format!("{ping_42}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();
    let reused_line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await
        .expect("timed out waiting for reused id 42 ping")
        .unwrap()
        .expect("stdout closed before reused id 42 ping");
    let reused_val: Value = serde_json::from_str(&reused_line).unwrap();
    assert_eq!(reused_val["id"], 42, "{reused_val}");
    assert_eq!(reused_val["result"], serde_json::json!({}), "{reused_val}");

    drop(client_in);
    stdio_task.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn handle_line_rejects_duplicate_inflight_id_across_all_methods() {
    use tokio::sync::Notify;

    struct BlockingExecBackend {
        inner: StubBackend,
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl Backend for BlockingExecBackend {
        async fn capabilities(&self) -> BackendResult<CapabilitiesResponse> {
            self.inner.capabilities().await
        }
        async fn list_targets(&self) -> BackendResult<Vec<Target>> {
            self.inner.list_targets().await
        }
        async fn create_target(&self, req: CreateTargetRequest) -> BackendResult<Target> {
            self.inner.create_target(req).await
        }
        async fn power_target(
            &self,
            id: &str,
            action: PowerAction,
        ) -> BackendResult<PowerResponse> {
            self.inner.power_target(id, action).await
        }
        async fn list_snapshots(&self, id: &str) -> BackendResult<Vec<SnapshotInfo>> {
            self.inner.list_snapshots(id).await
        }
        async fn create_snapshot(
            &self,
            id: &str,
            req: CreateSnapshotRequest,
        ) -> BackendResult<SnapshotInfo> {
            self.inner.create_snapshot(id, req).await
        }
        async fn restore_snapshot(&self, id: &str, snapshot: &str) -> BackendResult<()> {
            self.inner.restore_snapshot(id, snapshot).await
        }
        async fn delete_target(&self, id: &str) -> BackendResult<()> {
            self.inner.delete_target(id).await
        }
        async fn screenshot(
            &self,
            id: &str,
            params: ScreenshotParams,
        ) -> BackendResult<ScreenshotData> {
            self.inner.screenshot(id, params).await
        }
        async fn input(&self, id: &str, req: InputRequest) -> BackendResult<InputResponse> {
            self.inner.input(id, req).await
        }
        async fn step(&self, id: &str, req: StepRequest) -> BackendResult<ScreenshotData> {
            self.inner.step(id, req).await
        }
        async fn resize(&self, id: &str, req: ResizeRequest) -> BackendResult<ResizeResponse> {
            self.inner.resize(id, req).await
        }
        async fn clipboard(&self, id: &str, req: ClipboardRequest) -> BackendResult<()> {
            self.inner.clipboard(id, req).await
        }
        async fn stream_token(
            &self,
            id: &str,
            req: StreamTokenRequest,
        ) -> BackendResult<StreamTokenResponse> {
            self.inner.stream_token(id, req).await
        }
        async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
            self.inner.gpu_share().await
        }
        async fn exec_target(&self, id: &str, req: ExecRequest) -> BackendResult<ExecResponse> {
            self.started.notify_one();
            self.release.notified().await;
            self.inner.exec_target(id, req).await
        }
        async fn cp_target(&self, id: &str, req: CpRequest) -> BackendResult<CpResponse> {
            self.inner.cp_target(id, req).await
        }
        async fn status_summary(&self) -> ProviderStatus {
            self.inner.status_summary().await
        }
    }

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let server = McpServer::new(Arc::new(BlockingExecBackend {
        inner: StubBackend::default(),
        started: started.clone(),
        release: release.clone(),
    }));

    let started_wait = started.notified();
    let srv_exec = server.clone();
    let exec_task = tokio::spawn(async move {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "exec",
                "arguments": {
                    "target_id": "mini",
                    "command": "/bin/true"
                }
            }
        });
        srv_exec.handle_line(&req.to_string()).await
    });
    started_wait.await;

    for req in [
        serde_json::json!({"jsonrpc": "2.0", "id": 42, "method": "ping", "params": {}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 42, "method": "initialize", "params": {}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 42, "method": "tools/list", "params": {}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 42, "method": "unknown/method", "params": {}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {}}),
    ] {
        let resp = server.handle_line(&req.to_string()).await.unwrap();
        assert_eq!(resp["id"], 42, "{resp}");
        assert_eq!(resp["error"]["code"], -32600, "{resp}");
    }

    let ping_43 = server
        .handle_line(r#"{"jsonrpc":"2.0","id":43,"method":"ping","params":{}}"#)
        .await
        .unwrap();
    assert_eq!(ping_43["id"], 43, "{ping_43}");
    assert_eq!(ping_43["result"], serde_json::json!({}), "{ping_43}");

    release.notify_one();
    let exec_resp = exec_task.await.unwrap().unwrap();
    assert_eq!(exec_resp["id"], 42, "{exec_resp}");
    assert_eq!(exec_resp["result"]["isError"], false, "{exec_resp}");

    let ping_42 = server
        .handle_line(r#"{"jsonrpc":"2.0","id":42,"method":"ping","params":{}}"#)
        .await
        .unwrap();
    assert_eq!(ping_42["id"], 42, "{ping_42}");
    assert_eq!(ping_42["result"], serde_json::json!({}), "{ping_42}");
}

struct ControlledAgentBackend {
    inner: StubBackend,
    exec_started: Arc<tokio::sync::Notify>,
    exec_release: Arc<tokio::sync::Notify>,
    cp_started: Arc<tokio::sync::Notify>,
    cp_release: Arc<tokio::sync::Notify>,
    list_delay: std::time::Duration,
}

impl ControlledAgentBackend {
    fn new(list_delay: std::time::Duration) -> Self {
        Self {
            inner: StubBackend::default(),
            exec_started: Arc::new(tokio::sync::Notify::new()),
            exec_release: Arc::new(tokio::sync::Notify::new()),
            cp_started: Arc::new(tokio::sync::Notify::new()),
            cp_release: Arc::new(tokio::sync::Notify::new()),
            list_delay,
        }
    }
}

#[async_trait]
impl Backend for ControlledAgentBackend {
    async fn capabilities(&self) -> BackendResult<CapabilitiesResponse> {
        self.inner.capabilities().await
    }
    async fn list_targets(&self) -> BackendResult<Vec<Target>> {
        if !self.list_delay.is_zero() {
            tokio::time::sleep(self.list_delay).await;
        }
        self.inner.list_targets().await
    }
    async fn create_target(&self, req: CreateTargetRequest) -> BackendResult<Target> {
        self.inner.create_target(req).await
    }
    async fn power_target(&self, id: &str, action: PowerAction) -> BackendResult<PowerResponse> {
        self.inner.power_target(id, action).await
    }
    async fn list_snapshots(&self, id: &str) -> BackendResult<Vec<SnapshotInfo>> {
        self.inner.list_snapshots(id).await
    }
    async fn create_snapshot(
        &self,
        id: &str,
        req: CreateSnapshotRequest,
    ) -> BackendResult<SnapshotInfo> {
        self.inner.create_snapshot(id, req).await
    }
    async fn restore_snapshot(&self, id: &str, snapshot: &str) -> BackendResult<()> {
        self.inner.restore_snapshot(id, snapshot).await
    }
    async fn delete_target(&self, id: &str) -> BackendResult<()> {
        self.inner.delete_target(id).await
    }
    async fn screenshot(
        &self,
        id: &str,
        params: ScreenshotParams,
    ) -> BackendResult<ScreenshotData> {
        self.inner.screenshot(id, params).await
    }
    async fn input(&self, id: &str, req: InputRequest) -> BackendResult<InputResponse> {
        self.inner.input(id, req).await
    }
    async fn step(&self, id: &str, req: StepRequest) -> BackendResult<ScreenshotData> {
        self.inner.step(id, req).await
    }
    async fn resize(&self, id: &str, req: ResizeRequest) -> BackendResult<ResizeResponse> {
        self.inner.resize(id, req).await
    }
    async fn clipboard(&self, id: &str, req: ClipboardRequest) -> BackendResult<()> {
        self.inner.clipboard(id, req).await
    }
    async fn stream_token(
        &self,
        id: &str,
        req: StreamTokenRequest,
    ) -> BackendResult<StreamTokenResponse> {
        self.inner.stream_token(id, req).await
    }
    async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
        self.inner.gpu_share().await
    }
    async fn exec_target(&self, id: &str, req: ExecRequest) -> BackendResult<ExecResponse> {
        self.exec_started.notify_one();
        self.exec_release.notified().await;
        self.inner.exec_target(id, req).await
    }
    async fn cp_target(&self, id: &str, req: CpRequest) -> BackendResult<CpResponse> {
        self.cp_started.notify_one();
        self.cp_release.notified().await;
        self.inner.cp_target(id, req).await
    }
    async fn status_summary(&self) -> ProviderStatus {
        self.inner.status_summary().await
    }
}

#[tokio::test]
async fn stdio_emits_progress_for_exec_and_cp_with_token_and_stops_after_result() {
    use ruxn_mcp::mcp::run_stdio_io;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let backend = Arc::new(ControlledAgentBackend::new(Duration::ZERO));
    let server = McpServer::new(backend.clone()).with_progress_interval(Duration::from_millis(25));

    let (mut client_in, server_stdin) = tokio::io::duplex(64 * 1024);
    let (server_stdout, client_out) = tokio::io::duplex(64 * 1024);
    let stdio_task = tokio::spawn(run_stdio_io(server, server_stdin, server_stdout));
    let mut out_lines = BufReader::new(client_out).lines();

    // 1. exec with string progressToken
    let exec_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {
            "name": "exec",
            "arguments": {"target_id": "mini", "command": "/bin/sleep", "args": ["1"]},
            "_meta": {"progressToken": "exec-tok-1"}
        }
    });
    client_in
        .write_all(format!("{exec_req}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    let mut exec_steps = Vec::new();
    while exec_steps.len() < 2 {
        let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
            .await
            .expect("timed out waiting for exec progress notification")
            .unwrap()
            .expect("stdout closed before exec progress notification");
        let msg: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(msg["jsonrpc"], "2.0");
        assert!(
            msg.get("id").is_none(),
            "notification must have no id: {msg}"
        );
        assert_eq!(msg["method"], "notifications/progress", "{msg}");
        assert_eq!(msg["params"]["progressToken"], "exec-tok-1", "{msg}");
        let step = msg["params"]["progress"].as_u64().unwrap();
        exec_steps.push(step);
    }
    assert!(
        exec_steps[0] > 0 && exec_steps[1] > exec_steps[0],
        "progress must strictly increase: {exec_steps:?}"
    );

    // Finish exec and read until its final response.
    backend.exec_release.notify_one();
    let mut last_step = *exec_steps.last().unwrap();
    loop {
        let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
            .await
            .expect("timed out waiting for exec result")
            .unwrap()
            .expect("stdout closed before exec result");
        let msg: Value = serde_json::from_str(&line).unwrap();
        if msg.get("method").and_then(Value::as_str) == Some("notifications/progress") {
            let step = msg["params"]["progress"].as_u64().unwrap();
            assert!(
                step > last_step,
                "progress must increase: {step} <= {last_step}"
            );
            last_step = step;
            continue;
        }
        assert_eq!(msg["id"], 100, "{msg}");
        assert_eq!(msg["result"]["isError"], false, "{msg}");
        break;
    }

    // Keep stdin open across several intervals, then ping: no progress may arrive after the result.
    tokio::time::sleep(Duration::from_millis(100)).await;
    client_in
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"ping\",\"params\":{}}\n")
        .await
        .unwrap();
    client_in.flush().await.unwrap();
    let after_exec = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await
        .expect("timed out waiting for ping after exec")
        .unwrap()
        .expect("stdout closed before ping after exec");
    let after_exec_val: Value = serde_json::from_str(&after_exec).unwrap();
    assert_eq!(
        after_exec_val["id"], 101,
        "unexpected message after exec result: {after_exec_val}"
    );

    // 2. cp with integer progressToken
    let cp_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 102,
        "method": "tools/call",
        "params": {
            "name": "cp",
            "arguments": {
                "target_id": "mini",
                "direction": "upload",
                "folder": "in",
                "host_path": "a.bin",
                "guest_path": "/tmp/a.bin"
            },
            "_meta": {"progressToken": 77}
        }
    });
    client_in
        .write_all(format!("{cp_req}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    let mut cp_steps = Vec::new();
    while cp_steps.len() < 2 {
        let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
            .await
            .expect("timed out waiting for cp progress notification")
            .unwrap()
            .expect("stdout closed before cp progress notification");
        let msg: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(msg["jsonrpc"], "2.0");
        assert!(msg.get("id").is_none(), "{msg}");
        assert_eq!(msg["method"], "notifications/progress", "{msg}");
        assert_eq!(msg["params"]["progressToken"], 77, "{msg}");
        cp_steps.push(msg["params"]["progress"].as_u64().unwrap());
    }
    assert!(
        cp_steps[0] > 0 && cp_steps[1] > cp_steps[0],
        "cp progress must strictly increase: {cp_steps:?}"
    );

    backend.cp_release.notify_one();
    let mut last_cp_step = *cp_steps.last().unwrap();
    loop {
        let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
            .await
            .expect("timed out waiting for cp result")
            .unwrap()
            .expect("stdout closed before cp result");
        let msg: Value = serde_json::from_str(&line).unwrap();
        if msg.get("method").and_then(Value::as_str) == Some("notifications/progress") {
            let step = msg["params"]["progress"].as_u64().unwrap();
            assert!(
                step > last_cp_step,
                "cp progress must increase: {step} <= {last_cp_step}"
            );
            last_cp_step = step;
            continue;
        }
        assert_eq!(msg["id"], 102, "{msg}");
        assert_eq!(msg["result"]["isError"], false, "{msg}");
        break;
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    client_in
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":103,\"method\":\"ping\",\"params\":{}}\n")
        .await
        .unwrap();
    client_in.flush().await.unwrap();
    let after_cp = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await
        .expect("timed out waiting for ping after cp")
        .unwrap()
        .expect("stdout closed before ping after cp");
    let after_cp_val: Value = serde_json::from_str(&after_cp).unwrap();
    assert_eq!(
        after_cp_val["id"], 103,
        "unexpected message after cp result: {after_cp_val}"
    );

    drop(client_in);
    stdio_task.await.unwrap().unwrap();
    assert!(out_lines.next_line().await.unwrap().is_none());
}

#[tokio::test]
async fn stdio_emits_no_progress_without_valid_token_or_for_other_tools() {
    use ruxn_mcp::mcp::run_stdio_io;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let backend = Arc::new(ControlledAgentBackend::new(Duration::from_millis(80)));
    let server = McpServer::new(backend.clone()).with_progress_interval(Duration::from_millis(20));

    let (mut client_in, server_stdin) = tokio::io::duplex(64 * 1024);
    let (server_stdout, client_out) = tokio::io::duplex(64 * 1024);
    let stdio_task = tokio::spawn(run_stdio_io(server, server_stdin, server_stdout));
    let mut out_lines = BufReader::new(client_out).lines();

    // 1. exec without _meta
    let exec_no_meta = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 200,
        "method": "tools/call",
        "params": {
            "name": "exec",
            "arguments": {"target_id": "mini", "command": "/bin/true"}
        }
    });
    let started = backend.exec_started.notified();
    client_in
        .write_all(format!("{exec_no_meta}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();
    started.await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    backend.exec_release.notify_one();

    let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let val: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        val["id"], 200,
        "expected direct exec result with no progress: {val}"
    );

    // 2. cp without progressToken (invalid null token)
    let cp_null_tok = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 201,
        "method": "tools/call",
        "params": {
            "name": "cp",
            "arguments": {
                "target_id": "mini",
                "direction": "download",
                "folder": "out",
                "host_path": "b.bin",
                "guest_path": "/tmp/b.bin"
            },
            "_meta": {"progressToken": null}
        }
    });
    let started = backend.cp_started.notified();
    client_in
        .write_all(format!("{cp_null_tok}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();
    started.await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    backend.cp_release.notify_one();

    let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let val: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        val["id"], 201,
        "expected direct cp result with no progress: {val}"
    );

    // 3. non-exec/cp tool even with a valid progressToken emits no progress notifications
    let list_with_tok = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 202,
        "method": "tools/call",
        "params": {
            "name": "list_targets",
            "arguments": {},
            "_meta": {"progressToken": "list-tok"}
        }
    });
    client_in
        .write_all(format!("{list_with_tok}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let val: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        val["id"], 202,
        "non-exec/cp tool must not emit progress notifications: {val}"
    );

    drop(client_in);
    stdio_task.await.unwrap().unwrap();
    assert!(out_lines.next_line().await.unwrap().is_none());
}

#[tokio::test]
async fn stdio_stops_progress_notifications_after_cancel_for_exec_and_cp() {
    use ruxn_mcp::mcp::run_stdio_io;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let backend = Arc::new(ControlledAgentBackend::new(Duration::ZERO));
    let server = McpServer::new(backend.clone()).with_progress_interval(Duration::from_millis(25));

    let (mut client_in, server_stdin) = tokio::io::duplex(64 * 1024);
    let (server_stdout, client_out) = tokio::io::duplex(64 * 1024);
    let stdio_task = tokio::spawn(run_stdio_io(server, server_stdin, server_stdout));
    let mut out_lines = BufReader::new(client_out).lines();

    for (req_id, ping1_id, ping2_id, req) in [
        (
            300,
            301,
            302,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 300,
                "method": "tools/call",
                "params": {
                    "name": "exec",
                    "arguments": {"target_id": "mini", "command": "/bin/sleep", "args": ["60"]},
                    "_meta": {"progressToken": "cancel-exec"}
                }
            }),
        ),
        (
            310,
            311,
            312,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 310,
                "method": "tools/call",
                "params": {
                    "name": "cp",
                    "arguments": {
                        "target_id": "mini",
                        "direction": "upload",
                        "folder": "in",
                        "host_path": "big.bin",
                        "guest_path": "/tmp/big.bin"
                    },
                    "_meta": {"progressToken": "cancel-cp"}
                }
            }),
        ),
    ] {
        client_in
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        client_in.flush().await.unwrap();

        // Wait until at least two progress notifications have arrived.
        for expected_min in 1..=2u64 {
            let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
                .await
                .expect("timed out waiting for pre-cancel progress")
                .unwrap()
                .expect("stdout closed before pre-cancel progress");
            let msg: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(msg["method"], "notifications/progress", "{msg}");
            assert!(msg["params"]["progress"].as_u64().unwrap() >= expected_min);
        }

        // Cancel the request and send a ping fence right after it.
        let cancel = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": req_id, "reason": "stopped"}
        });
        let ping1 = serde_json::json!({
            "jsonrpc": "2.0",
            "id": ping1_id,
            "method": "ping",
            "params": {}
        });
        client_in
            .write_all(format!("{cancel}\n{ping1}\n").as_bytes())
            .await
            .unwrap();
        client_in.flush().await.unwrap();

        // Drain any progress notification queued before the server read cancel, until ping1 arrives.
        loop {
            let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
                .await
                .expect("timed out waiting for ping1 after cancel")
                .unwrap()
                .expect("stdout closed before ping1 after cancel");
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg.get("method").and_then(Value::as_str) == Some("notifications/progress") {
                continue;
            }
            assert_eq!(
                msg["id"], ping1_id,
                "cancelled request {req_id} must not return a result: {msg}"
            );
            break;
        }

        // Wait several progress intervals and send ping2: ZERO progress notifications may follow.
        tokio::time::sleep(Duration::from_millis(110)).await;
        let ping2 = serde_json::json!({
            "jsonrpc": "2.0",
            "id": ping2_id,
            "method": "ping",
            "params": {}
        });
        client_in
            .write_all(format!("{ping2}\n").as_bytes())
            .await
            .unwrap();
        client_in.flush().await.unwrap();

        let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
            .await
            .expect("timed out waiting for ping2")
            .unwrap()
            .expect("stdout closed before ping2");
        let val: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            val["id"], ping2_id,
            "unexpected notification or response after cancel of {req_id}: {val}"
        );
    }

    drop(client_in);
    stdio_task.await.unwrap().unwrap();
    assert!(out_lines.next_line().await.unwrap().is_none());
}

#[tokio::test]
async fn largest_exec_and_cp_mcp_responses_stay_within_40000_chars() {
    let backend = Arc::new(StubBackend::default());
    let server = McpServer::new(backend);
    let max_bytes = ruxn_api::MAX_MCP_TOOL_RESPONSE_BYTES;

    let exec_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "exec",
            "arguments": {"target_id": "max-exec", "command": "/bin/sh"}
        }
    })
    .to_string();
    let exec_resp = server.handle_line(&exec_req).await.unwrap();
    assert_eq!(exec_resp["result"]["isError"], false, "{exec_resp}");
    let exec_text = exec_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !exec_text.contains('\n'),
        "exec must emit compact single-line JSON"
    );
    assert!(
        exec_text.len() <= max_bytes && exec_text.chars().count() <= max_bytes,
        "max exec MCP payload exceeded cap: {} bytes / {} chars > {max_bytes}",
        exec_text.len(),
        exec_text.chars().count()
    );
    let exec_val: Value = serde_json::from_str(exec_text).unwrap();
    assert_eq!(exec_val["truncated"], true);
    let stdout = exec_val["stdout"].as_str().unwrap();
    let stderr = exec_val["stderr"].as_str().unwrap();
    assert!(stdout.starts_with("HEAD_OUT\n") && stdout.ends_with("\nTAIL_OUT"));
    assert!(stdout.contains("truncated: omitted "));
    assert!(stderr.starts_with("HEAD_ERR\n") && stderr.ends_with("\nTAIL_ERR"));
    assert!(stderr.contains("truncated: omitted "));

    let cp_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "cp",
            "arguments": {
                "target_id": "max-cp",
                "direction": "upload",
                "folder": "work",
                "host_path": "a.bin",
                "guest_path": "/tmp/a.bin"
            }
        }
    })
    .to_string();
    let cp_resp = server.handle_line(&cp_req).await.unwrap();
    assert_eq!(cp_resp["result"]["isError"], false, "{cp_resp}");
    let cp_text = cp_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !cp_text.contains('\n'),
        "cp must emit compact single-line JSON"
    );
    assert!(
        cp_text.len() <= max_bytes && cp_text.chars().count() <= max_bytes,
        "max cp MCP payload exceeded cap: {} bytes / {} chars > {max_bytes}",
        cp_text.len(),
        cp_text.chars().count()
    );
    let cp_val: Value = serde_json::from_str(cp_text).unwrap();
    assert_eq!(cp_val["bytes"], 4096);
    assert_eq!(cp_val["skipped_total"], 500);
    let skipped = cp_val["skipped"].as_array().unwrap();
    assert!(
        !skipped.is_empty() && skipped.len() <= ruxn_api::MAX_CP_SKIPPED_ENTRIES,
        "skipped len={}",
        skipped.len()
    );
    assert!(cp_val["message"].as_str().unwrap().starts_with("CP_HEAD "));
    assert!(cp_val["message"].as_str().unwrap().ends_with(" CP_TAIL"));
}

#[tokio::test]
async fn list_targets_snapshot_target_and_gpu_share_emit_compact_json() {
    let backend = Arc::new(StubBackend::default());
    let server = McpServer::new(backend);

    for (id, name, args) in [
        (10, "list_targets", serde_json::json!({})),
        (
            11,
            "snapshot_target",
            serde_json::json!({"target_id": "mini", "op": "list"}),
        ),
        (12, "gpu_share", serde_json::json!({})),
    ] {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args}
        })
        .to_string();
        let resp = server.handle_line(&req).await.unwrap();
        assert_eq!(resp["result"]["isError"], false, "{name}: {resp}");
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            !text.contains('\n'),
            "{name} must emit single-line compact JSON: {text}"
        );
        let _: Value = serde_json::from_str(text).expect("valid JSON");
    }
}
