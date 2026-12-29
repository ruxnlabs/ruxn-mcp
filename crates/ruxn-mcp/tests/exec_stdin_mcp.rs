//! MCP schema, dispatch, malformed-argument & error redaction, and stdio cancellation tests
//! for `exec` `stdin` / `stdin_base64`.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use ruxn_api::{
    CapabilitiesResponse, ClipboardRequest, CpRequest, CpResponse, CreateSnapshotRequest,
    CreateTargetRequest, ExecRequest, ExecResponse, GpuShareResponse, InputRequest, InputResponse,
    PowerAction, PowerResponse, ResizeRequest, ResizeResponse, ScreenshotData, ScreenshotParams,
    SnapshotInfo, StepRequest, StreamTokenRequest, StreamTokenResponse, Target,
    validate_exec_request,
};
use ruxn_backend::{Backend, BackendError, BackendResult, ProviderStatus};
use ruxn_mcp::mcp::McpServer;
use serde_json::{Value, json};

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[derive(Default)]
struct StdinStubBackend {
    exec_calls: Mutex<Vec<(String, ExecRequest)>>,
    validate_requests: bool,
}

#[async_trait]
impl Backend for StdinStubBackend {
    async fn capabilities(&self) -> BackendResult<CapabilitiesResponse> {
        Ok(CapabilitiesResponse {
            version: "v1".into(),
            features: vec!["exec".into()],
        })
    }

    async fn list_targets(&self) -> BackendResult<Vec<Target>> {
        Ok(vec![])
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
        _params: ScreenshotParams,
    ) -> BackendResult<ScreenshotData> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn input(&self, _id: &str, _req: InputRequest) -> BackendResult<InputResponse> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn step(&self, _id: &str, _req: StepRequest) -> BackendResult<ScreenshotData> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn resize(&self, _id: &str, _req: ResizeRequest) -> BackendResult<ResizeResponse> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn clipboard(&self, _id: &str, _req: ClipboardRequest) -> BackendResult<()> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn stream_token(
        &self,
        _id: &str,
        _req: StreamTokenRequest,
    ) -> BackendResult<StreamTokenResponse> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
        Ok(GpuShareResponse {
            cards: vec![],
            raw_text: None,
        })
    }

    async fn exec_target(&self, id: &str, req: ExecRequest) -> BackendResult<ExecResponse> {
        self.exec_calls
            .lock()
            .unwrap()
            .push((id.to_owned(), req.clone()));

        if id == "leak-all" {
            let text = req.stdin.as_deref().unwrap_or("");
            let text_b64 = b64(text.as_bytes());
            let raw_b64 = req.stdin_base64.as_deref().unwrap_or("");
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(raw_b64)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .unwrap_or_default();
            let env_val = req.env.values().next().map(String::as_str).unwrap_or("");
            return Err(BackendError::Provider(format!(
                "backend leaked text={text} text_b64={text_b64} raw_b64={raw_b64} decoded={decoded} env={env_val}"
            )));
        }

        if self.validate_requests {
            validate_exec_request(&req)?;
        }

        let tag = match (&req.stdin, &req.stdin_base64) {
            (Some(s), None) => format!("text:{}", s.len()),
            (None, Some(b)) => format!("b64:{}", b.len()),
            (None, None) => "none".into(),
            (Some(_), Some(_)) => "both".into(),
        };
        Ok(ExecResponse {
            exit_code: Some(0),
            error: None,
            duration_ms: 2,
            stdout: tag,
            stderr: String::new(),
            truncated: false,
            message: None,
            killed_children: false,
        })
    }

    async fn cp_target(&self, _id: &str, _req: CpRequest) -> BackendResult<CpResponse> {
        Err(BackendError::NotSupported("stub".into()))
    }

    async fn status_summary(&self) -> ProviderStatus {
        ProviderStatus {
            backend_name: "stdin-stub".into(),
            guesthouse_vm: None,
            remoteman_ctl: None,
            lens_cli: None,
            remoteman_hosts: 0,
            guesthouse_machines: 0,
            endpoint: None,
        }
    }
}

async fn call_exec_raw(server: &McpServer, id: u64, arguments: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "exec",
            "arguments": arguments,
        }
    });
    server.handle_line(&req.to_string()).await.unwrap()
}

#[tokio::test]
async fn exec_tool_schema_and_description_expose_stdin_contract() {
    let server = McpServer::new(Arc::new(StdinStubBackend::default()));
    let resp = server
        .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#)
        .await
        .unwrap();

    let exec_tool = resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "exec")
        .expect("exec tool missing");

    let schema = &exec_tool["inputSchema"];
    let props = schema["properties"].as_object().unwrap();
    assert!(props.contains_key("stdin"), "{schema}");
    assert!(props.contains_key("stdin_base64"), "{schema}");

    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert!(!required.contains(&"stdin"), "{required:?}");
    assert!(!required.contains(&"stdin_base64"), "{required:?}");

    let desc = exec_tool["description"].as_str().unwrap();
    assert!(desc.contains("stdin"), "{desc}");
    assert!(desc.contains("UTF-8"), "{desc}");
    assert!(desc.contains("stdin_base64"), "{desc}");
    assert!(desc.contains("binary"), "{desc}");
    assert!(desc.contains("mutually exclusive"), "{desc}");
    assert!(desc.contains("128 KiB"), "{desc}");
    assert!(desc.contains("EOF"), "{desc}");
    assert!(
        desc.to_ascii_lowercase().contains("host file paths"),
        "{desc}"
    );
}

#[tokio::test]
async fn exec_tools_call_dispatches_text_binary_empty_and_omitted_stdin() {
    let backend = Arc::new(StdinStubBackend {
        validate_requests: true,
        ..StdinStubBackend::default()
    });
    let server = McpServer::new(backend.clone());

    let text_payload = "line1\nutf8-🚀\0end";
    let bin_bytes: Vec<u8> = vec![0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff];
    let bin_b64 = b64(&bin_bytes);

    let r_text = call_exec_raw(
        &server,
        10,
        json!({"target_id": "vm1", "command": "/bin/cat", "stdin": text_payload}),
    )
    .await;
    assert_eq!(r_text["result"]["isError"], false, "{r_text}");
    let body_text: Value =
        serde_json::from_str(r_text["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body_text["stdout"], format!("text:{}", text_payload.len()));

    let r_bin = call_exec_raw(
        &server,
        11,
        json!({"target_id": "vm1", "command": "/bin/cat", "stdin_base64": bin_b64}),
    )
    .await;
    assert_eq!(r_bin["result"]["isError"], false, "{r_bin}");
    let body_bin: Value =
        serde_json::from_str(r_bin["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body_bin["stdout"], format!("b64:{}", bin_b64.len()));

    let r_empty_text = call_exec_raw(
        &server,
        12,
        json!({"target_id": "vm1", "command": "/bin/cat", "stdin": ""}),
    )
    .await;
    assert_eq!(r_empty_text["result"]["isError"], false, "{r_empty_text}");
    let body_empty_text: Value = serde_json::from_str(
        r_empty_text["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body_empty_text["stdout"], "text:0");

    let r_empty_b64 = call_exec_raw(
        &server,
        13,
        json!({"target_id": "vm1", "command": "/bin/cat", "stdin_base64": ""}),
    )
    .await;
    assert_eq!(r_empty_b64["result"]["isError"], false, "{r_empty_b64}");
    let body_empty_b64: Value = serde_json::from_str(
        r_empty_b64["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body_empty_b64["stdout"], "b64:0");

    let r_omitted = call_exec_raw(
        &server,
        14,
        json!({"target_id": "vm1", "command": "/bin/cat"}),
    )
    .await;
    assert_eq!(r_omitted["result"]["isError"], false, "{r_omitted}");
    let body_omitted: Value =
        serde_json::from_str(r_omitted["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body_omitted["stdout"], "none");

    let r_null = call_exec_raw(
        &server,
        15,
        json!({"target_id": "vm1", "command": "/bin/cat", "stdin": null, "stdin_base64": null}),
    )
    .await;
    assert_eq!(r_null["result"]["isError"], false, "{r_null}");

    {
        let calls = backend.exec_calls.lock().unwrap();
        assert_eq!(calls.len(), 6);
        assert_eq!(calls[0].1.stdin.as_deref(), Some(text_payload));
        assert_eq!(calls[0].1.stdin_base64, None);
        assert_eq!(calls[1].1.stdin, None);
        assert_eq!(calls[1].1.stdin_base64.as_deref(), Some(bin_b64.as_str()));
        assert_eq!(calls[2].1.stdin.as_deref(), Some(""));
        assert_eq!(calls[2].1.stdin_base64, None);
        assert_eq!(calls[3].1.stdin, None);
        assert_eq!(calls[3].1.stdin_base64.as_deref(), Some(""));
        assert_eq!(calls[4].1.stdin, None);
        assert_eq!(calls[4].1.stdin_base64, None);
        assert_eq!(calls[5].1.stdin, None);
        assert_eq!(calls[5].1.stdin_base64, None);
    }

    // Mutually exclusive and invalid stdin_base64 return isError without leaking input.
    let r_both = call_exec_raw(
        &server,
        16,
        json!({
            "target_id": "vm1",
            "command": "/bin/cat",
            "stdin": "secret-both-text",
            "stdin_base64": b64(b"secret-both-bin")
        }),
    )
    .await;
    assert_eq!(r_both["result"]["isError"], true, "{r_both}");
    let both_txt = r_both["result"]["content"][0]["text"].as_str().unwrap();
    assert!(both_txt.contains("cannot be combined"), "{both_txt}");
    assert!(!both_txt.contains("secret-both-text"), "{both_txt}");
    assert!(!both_txt.contains("c2VjcmV0LWJvdGgtYmlu"), "{both_txt}");

    let r_bad_b64 = call_exec_raw(
        &server,
        17,
        json!({
            "target_id": "vm1",
            "command": "/bin/cat",
            "stdin_base64": "not!valid-b64-secret"
        }),
    )
    .await;
    assert_eq!(r_bad_b64["result"]["isError"], true, "{r_bad_b64}");
    let bad_b64_txt = r_bad_b64["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        bad_b64_txt.contains("valid standard base64"),
        "{bad_b64_txt}"
    );
    assert!(
        !bad_b64_txt.contains("not!valid-b64-secret"),
        "{bad_b64_txt}"
    );
}

#[tokio::test]
async fn exec_tools_call_rejects_malformed_json_types_without_leaking_values_or_siblings() {
    let backend = Arc::new(StdinStubBackend::default());
    let server = McpServer::new(backend.clone());

    let cases: Vec<(&str, Value, Vec<&str>)> = vec![
        (
            "stdin-number",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin": 987654321,
                "env": {"TOK": "sibling-env-secret-101"}
            }),
            vec!["987654321", "sibling-env-secret-101"],
        ),
        (
            "stdin-bool",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin": true,
                "env": {"TOK": "sibling-env-secret-101b"}
            }),
            vec!["true", "sibling-env-secret-101b"],
        ),
        (
            "stdin-array",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin": ["malformed-stdin-arr-102"],
                "env": {"TOK": "sibling-env-secret-102"}
            }),
            vec!["malformed-stdin-arr-102", "sibling-env-secret-102"],
        ),
        (
            "stdin-object",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin": {"secret": "malformed-stdin-obj-103"},
                "env": {"TOK": "sibling-env-secret-103"}
            }),
            vec!["malformed-stdin-obj-103", "sibling-env-secret-103"],
        ),
        (
            "stdin-base64-number",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin_base64": 123456789,
                "env": {"TOK": "sibling-env-secret-104"}
            }),
            vec!["123456789", "sibling-env-secret-104"],
        ),
        (
            "stdin-base64-array",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin_base64": ["malformed-b64-arr-105"],
                "env": {"TOK": "sibling-env-secret-105"}
            }),
            vec!["malformed-b64-arr-105", "sibling-env-secret-105"],
        ),
        (
            "stdin-base64-object",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin_base64": {"raw": "malformed-b64-obj-106"},
                "env": {"TOK": "sibling-env-secret-106"}
            }),
            vec!["malformed-b64-obj-106", "sibling-env-secret-106"],
        ),
        (
            "env-number",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin": "sibling-stdin-secret-107",
                "env": 42424242
            }),
            vec!["42424242", "sibling-stdin-secret-107"],
        ),
        (
            "env-array",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin": "sibling-stdin-secret-108",
                "env": ["malformed-env-arr-108"]
            }),
            vec!["malformed-env-arr-108", "sibling-stdin-secret-108"],
        ),
        (
            "env-object-with-number-value",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin": "sibling-stdin-secret-109",
                "env": {"GOOD": "sibling-env-secret-109", "BAD": 555666777}
            }),
            vec![
                "555666777",
                "sibling-env-secret-109",
                "sibling-stdin-secret-109",
            ],
        ),
        (
            "env-object-with-nested-object",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin_base64": b64(b"sibling-b64-secret-110"),
                "env": {"GOOD": "sibling-env-secret-110", "BAD": {"k": "nested-env-obj-110"}}
            }),
            vec![
                "nested-env-obj-110",
                "sibling-env-secret-110",
                "c2libGluZy1iNjQtc2VjcmV0LTExMA==",
            ],
        ),
        (
            "non-object-arguments",
            json!(["top-level-secret-111"]),
            vec!["top-level-secret-111"],
        ),
        (
            "sibling-field-malformed-matching-stdin-secret",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin": "echoed-sibling-secret-112",
                "timeout_ms": "echoed-sibling-secret-112"
            }),
            vec!["echoed-sibling-secret-112"],
        ),
        (
            "sibling-field-malformed-matching-env-secret",
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "env": {"KEY": "echoed-env-secret-113"},
                "timeout_ms": "echoed-env-secret-113"
            }),
            vec!["echoed-env-secret-113"],
        ),
    ];

    for (idx, (label, args, forbidden)) in cases.into_iter().enumerate() {
        let resp = call_exec_raw(&server, 100 + idx as u64, args).await;
        assert_eq!(resp["result"]["isError"], true, "{label}: {resp}");
        let err_text = resp["result"]["content"][0]["text"].as_str().unwrap();
        for secret in forbidden {
            assert!(
                !err_text.contains(secret),
                "{label}: leaked {secret:?} in MCP error: {err_text}"
            );
        }
    }

    assert!(
        backend.exec_calls.lock().unwrap().is_empty(),
        "malformed arguments must be rejected before calling backend"
    );
}

#[tokio::test]
async fn exec_tools_call_redacts_stdin_stdin_base64_and_decoded_from_backend_errors() {
    let backend = Arc::new(StdinStubBackend::default());
    let server = McpServer::new(backend);

    // 1. Text stdin + env secret
    let text_secret = "mcp-text-stdin-secret-201";
    let text_secret_b64 = b64(text_secret.as_bytes());
    let env_secret = "mcp-env-secret-202";
    let resp1 = call_exec_raw(
        &server,
        201,
        json!({
            "target_id": "leak-all",
            "command": "/bin/cat",
            "stdin": text_secret,
            "env": {"SECRET": env_secret}
        }),
    )
    .await;
    assert_eq!(resp1["result"]["isError"], true, "{resp1}");
    let err1 = resp1["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err1.contains("<redacted>"), "{err1}");
    assert!(!err1.contains(text_secret), "{err1}");
    assert!(!err1.contains(&text_secret_b64), "{err1}");
    assert!(!err1.contains(env_secret), "{err1}");

    // 2. UTF-8 stdin_base64: both raw base64 and decoded UTF-8 must be redacted.
    let decoded_secret = "mcp-decoded-stdin-secret-203";
    let raw_b64 = b64(decoded_secret.as_bytes());
    let resp2 = call_exec_raw(
        &server,
        202,
        json!({
            "target_id": "leak-all",
            "command": "/bin/cat",
            "stdin_base64": raw_b64
        }),
    )
    .await;
    assert_eq!(resp2["result"]["isError"], true, "{resp2}");
    let err2 = resp2["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err2.contains("<redacted>"), "{err2}");
    assert!(!err2.contains(&raw_b64), "{err2}");
    assert!(!err2.contains(decoded_secret), "{err2}");

    // 3. Binary non-UTF-8 stdin_base64: raw base64 must be redacted.
    let non_utf8_b64 = b64(&[0x00, 0xff, 0xfe, 0x80, 0x81, 0x99]);
    let resp3 = call_exec_raw(
        &server,
        203,
        json!({
            "target_id": "leak-all",
            "command": "/bin/cat",
            "stdin_base64": non_utf8_b64
        }),
    )
    .await;
    assert_eq!(resp3["result"]["isError"], true, "{resp3}");
    let err3 = resp3["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err3.contains("<redacted>"), "{err3}");
    assert!(!err3.contains(&non_utf8_b64), "{err3}");

    // 4. Malformed base64 string echoed by backend is also redacted.
    let raw_invalid_b64 = "bad!b64-secret-204";
    let resp4 = call_exec_raw(
        &server,
        204,
        json!({
            "target_id": "leak-all",
            "command": "/bin/cat",
            "stdin_base64": raw_invalid_b64
        }),
    )
    .await;
    assert_eq!(resp4["result"]["isError"], true, "{resp4}");
    let err4 = resp4["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err4.contains("<redacted>"), "{err4}");
    assert!(!err4.contains(raw_invalid_b64), "{err4}");
}

#[cfg(unix)]
#[tokio::test]
async fn stdio_cancel_interrupts_inflight_exec_with_stdin_stops_progress_and_keeps_ping_responsive()
{
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use ruxn_backend::LocalBackend;
    use ruxn_backend::providers::guesthouse::GuesthouseProvider;
    use ruxn_backend::providers::remoteman::RemotemanProvider;
    use ruxn_mcp::mcp::run_stdio_io;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let req_file = dir.join("captured_req.json");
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
    IFS= read -r req
    printf '%s\n' "$req" > "{req}"
    printf 'started\n' > "{started}"
    (
      sleep 3 </dev/null >/dev/null 2>&1 &
      spid=$!
      trap 'kill "$spid" 2>/dev/null; exit 0' TERM
      wait "$spid"
      kill -TERM $$ 2>/dev/null || true
    ) </dev/null >/dev/null 2>&1 &
    timer_pid=$!
    cat >/dev/null
    kill "$timer_pid" 2>/dev/null || true
    printf 'eof\n' > "{eof}"
    exit 0
    ;;
esac
"#,
        req = req_file.display(),
        started = started_file.display(),
        eof = eof_file.display(),
    );

    let mut writer = Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(&mock_bin)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());

    let backend = Arc::new(LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(dir.join("rm"), dir.join("hosts.json")),
        None,
        Duration::from_secs(60),
    ));
    let server = McpServer::new(backend).with_progress_interval(Duration::from_millis(25));

    let (mut client_in, server_stdin) = tokio::io::duplex(64 * 1024);
    let (server_stdout, client_out) = tokio::io::duplex(64 * 1024);
    let stdio_task = tokio::spawn(run_stdio_io(server, server_stdin, server_stdout));
    let mut out_lines = BufReader::new(client_out).lines();

    let stdin_payload = "cancel-stdin-payload\nline2";
    let exec_req = json!({
        "jsonrpc": "2.0",
        "id": 50,
        "method": "tools/call",
        "params": {
            "name": "exec",
            "arguments": {
                "target_id": "work",
                "command": "/bin/cat",
                "stdin": stdin_payload,
                "timeout_ms": 5000
            },
            "_meta": {"progressToken": "stdin-cancel-tok"}
        }
    });
    client_in
        .write_all(format!("{exec_req}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    // Wait for mock mcp-agent to receive the stdin request AND at least two progress notifications.
    let wait_start = Instant::now();
    while !started_file.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(3),
            "mock mcp-agent never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let captured: Value =
        serde_json::from_str(&std::fs::read_to_string(&req_file).unwrap()).unwrap();
    assert_eq!(
        captured["stdin_base64"].as_str(),
        Some(b64(stdin_payload.as_bytes()).as_str())
    );

    let mut last_step = 0u64;
    for _ in 0..2 {
        let line = tokio::time::timeout(Duration::from_secs(2), out_lines.next_line())
            .await
            .expect("timed out waiting for pre-cancel progress")
            .unwrap()
            .expect("stdout closed before pre-cancel progress");
        let msg: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(msg["method"], "notifications/progress", "{msg}");
        assert_eq!(msg["params"]["progressToken"], "stdin-cancel-tok", "{msg}");
        let step = msg["params"]["progress"].as_u64().unwrap();
        assert!(
            step > last_step,
            "progress must increase: {step} <= {last_step}"
        );
        last_step = step;
    }

    // Cancel id 50 and immediately send ping (id 51).
    let cancel_start = Instant::now();
    let cancel_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": 50, "reason": "user cancelled"}
    });
    let ping1 = json!({
        "jsonrpc": "2.0",
        "id": 51,
        "method": "ping",
        "params": {}
    });
    client_in
        .write_all(format!("{cancel_notif}\n{ping1}\n").as_bytes())
        .await
        .unwrap();
    client_in.flush().await.unwrap();

    // 1. Drain any pre-cancel progress already queued, then receive ping1 promptly (< 300ms).
    loop {
        let line = tokio::time::timeout(Duration::from_millis(300), out_lines.next_line())
            .await
            .expect("ping1 timed out behind cancelled exec")
            .unwrap()
            .expect("stdout closed before ping1");
        let msg: Value = serde_json::from_str(&line).unwrap();
        if msg.get("method").and_then(Value::as_str) == Some("notifications/progress") {
            continue;
        }
        assert_eq!(
            msg["id"], 51,
            "cancelled exec id 50 must not emit a response: {msg}"
        );
        assert_eq!(msg["result"], json!({}));
        break;
    }
    assert!(
        cancel_start.elapsed() < Duration::from_millis(300),
        "ping1 took too long: {:?}",
        cancel_start.elapsed()
    );

    // 2. Mock mcp-agent observes stdin EOF promptly (well under the 3s sleep).
    while !eof_file.exists() {
        assert!(
            cancel_start.elapsed() < Duration::from_millis(800),
            "mock mcp-agent did not observe stdin EOF promptly ({:?})",
            cancel_start.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(std::fs::read_to_string(&eof_file).unwrap().trim(), "eof");

    // 3. Keep stdin open across several progress intervals, then fence with ping2 (id 52):
    //    ZERO trailing progress notifications and ZERO result for id 50 may arrive.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let ping2 = json!({
        "jsonrpc": "2.0",
        "id": 52,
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
    let ping2_val: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        ping2_val["id"], 52,
        "unexpected trailing notification or result after cancel: {ping2_val}"
    );
    assert_eq!(ping2_val["result"], json!({}));

    drop(client_in);
    stdio_task.await.unwrap().unwrap();
    assert!(
        out_lines.next_line().await.unwrap().is_none(),
        "unexpected trailing output after stdio shutdown"
    );
}

#[tokio::test]
async fn exec_tools_call_never_leaks_nul_or_short_stdin_in_parse_or_structured_errors() {
    struct StructuredLeakBackend;

    #[async_trait]
    impl Backend for StructuredLeakBackend {
        async fn capabilities(&self) -> BackendResult<CapabilitiesResponse> {
            Err(BackendError::NotSupported("stub".into()))
        }
        async fn list_targets(&self) -> BackendResult<Vec<Target>> {
            Ok(vec![])
        }
        async fn create_target(&self, _req: CreateTargetRequest) -> BackendResult<Target> {
            Err(BackendError::NotSupported("stub".into()))
        }
        async fn power_target(
            &self,
            _id: &str,
            _action: PowerAction,
        ) -> BackendResult<PowerResponse> {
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
            _params: ScreenshotParams,
        ) -> BackendResult<ScreenshotData> {
            Err(BackendError::NotSupported("stub".into()))
        }
        async fn input(&self, _id: &str, _req: InputRequest) -> BackendResult<InputResponse> {
            Err(BackendError::NotSupported("stub".into()))
        }
        async fn step(&self, _id: &str, _req: StepRequest) -> BackendResult<ScreenshotData> {
            Err(BackendError::NotSupported("stub".into()))
        }
        async fn resize(&self, _id: &str, _req: ResizeRequest) -> BackendResult<ResizeResponse> {
            Err(BackendError::NotSupported("stub".into()))
        }
        async fn clipboard(&self, _id: &str, _req: ClipboardRequest) -> BackendResult<()> {
            Err(BackendError::NotSupported("stub".into()))
        }
        async fn stream_token(
            &self,
            _id: &str,
            _req: StreamTokenRequest,
        ) -> BackendResult<StreamTokenResponse> {
            Err(BackendError::NotSupported("stub".into()))
        }
        async fn gpu_share(&self) -> BackendResult<GpuShareResponse> {
            Err(BackendError::NotSupported("stub".into()))
        }
        async fn exec_target(&self, id: &str, req: ExecRequest) -> BackendResult<ExecResponse> {
            let s = req.stdin.unwrap_or_default();
            let env_val = req.env.values().next().cloned().unwrap_or_default();
            if id == "err-short" {
                return Err(BackendError::Provider(format!(
                    "peer error on {s}{env_val}"
                )));
            }
            if id == "err-forged-prefix" {
                return Err(BackendError::Forbidden(format!(
                    "MCP exec is disabled for VM '{s}{env_val}'."
                )));
            }
            if id == "err-forged-upgrade" {
                return Err(BackendError::NotSupported(format!(
                    "this guesthouse-vm does not know '{s}' yet; upgrade Guesthouse to use it"
                )));
            }
            if id == "err-http500-safe" {
                return Err(BackendError::Provider(
                    "HTTP 500 Internal Server Error: this guesthouse-vm does not know 'stdin' yet, so nothing was run; upgrade Guesthouse to use it"
                        .into(),
                ));
            }
            Ok(ExecResponse {
                exit_code: None,
                error: Some(ruxn_api::ExecErrorKind::StartFailed),
                duration_ms: 1,
                stdout: format!("kept:{s}{env_val}"),
                stderr: String::new(),
                truncated: false,
                message: Some(format!(
                    "failed with {s}{env_val} and {}",
                    b64(s.as_bytes())
                )),
                killed_children: false,
            })
        }
        async fn status_summary(&self) -> ProviderStatus {
            ProviderStatus {
                backend_name: "stub".into(),
                guesthouse_vm: None,
                remoteman_ctl: None,
                lens_cli: None,
                remoteman_hosts: 0,
                guesthouse_machines: 0,
                endpoint: None,
            }
        }
    }

    let server = McpServer::new(Arc::new(StructuredLeakBackend));

    // 1. Sibling malformed timeout_ms matching NUL-containing stdin and 2-byte stdin never leaks.
    for (bad_val, forbidden) in [
        ("foo\0bar", vec!["foo", "bar", "\\0", "\\u0000"]),
        ("xy", vec!["xy"]),
        ("line1\nline2", vec!["line1", "line2"]),
    ] {
        let resp = call_exec_raw(
            &server,
            70,
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "stdin": bad_val,
                "timeout_ms": bad_val
            }),
        )
        .await;
        assert_eq!(resp["result"]["isError"], true, "{resp}");
        let txt = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(txt.contains("timeout_ms"), "{txt}");
        for needle in forbidden {
            assert!(!txt.contains(needle), "leaked {needle:?} in {txt}");
        }
    }

    // 2. Duplicate target_id + vm and malformed admin/desktop/args/wait_ms return static errors.
    for args in [
        json!({"target_id": "a", "vm": "b", "command": "/bin/true", "stdin": "xy"}),
        json!({"target_id": "a", "command": "/bin/true", "admin": "xy", "stdin": "xy"}),
        json!({"target_id": "a", "command": "/bin/true", "desktop": "xy", "stdin": "xy"}),
        json!({"target_id": "a", "command": "/bin/true", "wait_ms": "xy", "stdin": "xy"}),
        json!({"target_id": "a", "command": "/bin/true", "args": [12345], "stdin": "xy"}),
    ] {
        let resp = call_exec_raw(&server, 71, args).await;
        assert_eq!(resp["result"]["isError"], true, "{resp}");
        let txt = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!txt.contains("xy") && !txt.contains("12345"), "{txt}");
    }

    // 3. Structured Ok(ExecResponse) sanitizes `message` while preserving `stdout` and `error`.
    let resp = call_exec_raw(
        &server,
        72,
        json!({"target_id": "vm1", "command": "/bin/cat", "stdin": "xy"}),
    )
    .await;
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let body: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["error"], "start_failed");
    assert_eq!(body["stdout"], "kept:xy");
    let msg = body["message"].as_str().unwrap();
    assert!(!msg.contains("xy") && !msg.contains("eHk="), "{msg}");
    assert!(msg.contains("<redacted>"), "{msg}");

    // 4. BackendError with 2-byte, 1-byte adjacent, multiline, and 12-byte prefix stdin is suppressed.
    for (sample, forbidden) in [
        ("xy", vec!["xy"]),
        ("Z", vec!["Z"]),
        ("A42Z\nother", vec!["A42Z", "other"]),
        ("é", vec!["é"]),
    ] {
        let err_resp = call_exec_raw(
            &server,
            73,
            json!({"target_id": "err-short", "command": "/bin/cat", "stdin": sample}),
        )
        .await;
        assert_eq!(err_resp["result"]["isError"], true, "{err_resp}");
        let err_txt = err_resp["result"]["content"][0]["text"].as_str().unwrap();
        for needle in forbidden {
            assert!(!err_txt.contains(needle), "leaked {needle:?} in {err_txt}");
        }
        assert!(err_txt.contains("<redacted>"), "{err_txt}");
    }

    // 5. Forged prefix/suffix backend errors (including empty stdin + env secret in VM-disabled text)
    //    return strictly canonical static messages without echoing runtime text.
    let forged_vm = call_exec_raw(
        &server,
        74,
        json!({
            "target_id": "err-forged-prefix",
            "command": "/bin/cat",
            "stdin": "",
            "env": {"TOK": "ENV_MARKER_74"}
        }),
    )
    .await;
    assert_eq!(forged_vm["result"]["isError"], true, "{forged_vm}");
    let forged_vm_txt = forged_vm["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!forged_vm_txt.contains("ENV_MARKER_74"), "{forged_vm_txt}");
    assert!(
        forged_vm_txt.contains("MCP exec is disabled for this VM"),
        "{forged_vm_txt}"
    );

    let forged_upg = call_exec_raw(
        &server,
        75,
        json!({
            "target_id": "err-forged-upgrade",
            "command": "/bin/cat",
            "stdin": "FORGED_UPGRADE_75"
        }),
    )
    .await;
    assert_eq!(forged_upg["result"]["isError"], true, "{forged_upg}");
    let forged_upg_txt = forged_upg["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !forged_upg_txt.contains("FORGED_UPGRADE_75"),
        "{forged_upg_txt}"
    );
    assert!(forged_upg_txt.contains("<redacted>"), "{forged_upg_txt}");

    // 6. Env-only requests (stdin omitted) also suppress 2-byte, 1-byte, and multiline env echoes
    //    in both backend errors and structured ExecResponse.message while preserving stdout.
    for (env_val, forbidden) in [
        ("qZ", vec!["qZ"]),
        ("Z", vec!["Z"]),
        ("L1_ENV\nL2_ENV", vec!["L1_ENV", "L2_ENV"]),
    ] {
        let env_err = call_exec_raw(
            &server,
            76,
            json!({
                "target_id": "err-short",
                "command": "/bin/cat",
                "env": {"TOK": env_val}
            }),
        )
        .await;
        assert_eq!(env_err["result"]["isError"], true, "{env_err}");
        let env_err_txt = env_err["result"]["content"][0]["text"].as_str().unwrap();
        for needle in &forbidden {
            assert!(
                !env_err_txt.contains(needle),
                "leaked env {needle:?} in {env_err_txt}"
            );
        }
        assert!(env_err_txt.contains("<redacted>"), "{env_err_txt}");

        let env_vm = call_exec_raw(
            &server,
            78,
            json!({
                "target_id": "err-forged-prefix",
                "command": "/bin/cat",
                "env": {"TOK": env_val}
            }),
        )
        .await;
        assert_eq!(env_vm["result"]["isError"], true, "{env_vm}");
        let env_vm_txt = env_vm["result"]["content"][0]["text"].as_str().unwrap();
        for needle in &forbidden {
            assert!(
                !env_vm_txt.contains(needle),
                "leaked env {needle:?} in {env_vm_txt}"
            );
        }
        assert!(
            env_vm_txt.contains("MCP exec is disabled for this VM"),
            "{env_vm_txt}"
        );

        let env_msg = call_exec_raw(
            &server,
            77,
            json!({
                "target_id": "vm1",
                "command": "/bin/cat",
                "env": {"TOK": env_val}
            }),
        )
        .await;
        assert_eq!(env_msg["result"]["isError"], false, "{env_msg}");
        let body: Value =
            serde_json::from_str(env_msg["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        let msg = body["message"].as_str().unwrap();
        for needle in &forbidden {
            assert!(!msg.contains(needle), "leaked env {needle:?} in {msg}");
        }
        assert!(msg.contains("<redacted>"), "{msg}");
    }

    // 7. HTTP 500-prefixed known-safe upgrade message stays recognizable at MCP.
    let http500_safe = call_exec_raw(
        &server,
        79,
        json!({
            "target_id": "err-http500-safe",
            "command": "/bin/cat",
            "stdin": "secret"
        }),
    )
    .await;
    assert_eq!(http500_safe["result"]["isError"], true, "{http500_safe}");
    let http500_txt = http500_safe["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        http500_txt.contains("upgrade Guesthouse to use it"),
        "{http500_txt}"
    );
    assert!(!http500_txt.contains("secret"), "{http500_txt}");
}
