//! `exec` `stdin` / `stdin_base64` wire contract, limits, redaction, mixed-version handling,
//! timeouts/cancellation, and `HttpFleetBackend` tests.

#[cfg(unix)]
mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine;
use ruxn_api::{
    ApiErrorBody, CAPABILITY_EXEC_STDIN, CapabilitiesResponse, ExecRequest, ExecResponse,
    HEADER_IDEMPOTENCY_KEY, MAX_EXEC_STDIN_BYTES,
};
use ruxn_backend::{Backend, BackendError, HttpFleetBackend};
use serde_json::Value;

fn base_exec() -> ExecRequest {
    ExecRequest {
        command: "/bin/cat".into(),
        args: Vec::new(),
        cwd: None,
        env: BTreeMap::new(),
        admin: false,
        desktop: false,
        stdin: None,
        stdin_base64: None,
        timeout_ms: Some(5_000),
        wait_ms: None,
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn exec_request_debug_redacts_stdin_stdin_base64_and_env() {
    let stdin_secret = "debug-stdin-secret-alpha";
    let decoded_b64_secret = "debug-decoded-b64-secret-beta";
    let b64_secret = b64(decoded_b64_secret.as_bytes());
    let env_secret = "debug-env-secret-gamma";

    let mut env = BTreeMap::new();
    env.insert("API_TOKEN".into(), env_secret.into());

    let req = ExecRequest {
        env,
        stdin: Some(stdin_secret.into()),
        stdin_base64: Some(b64_secret.clone()),
        ..base_exec()
    };

    for rendered in [format!("{req:?}"), format!("{req:#?}")] {
        assert!(rendered.contains("API_TOKEN"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(!rendered.contains(stdin_secret), "{rendered}");
        assert!(!rendered.contains(&b64_secret), "{rendered}");
        assert!(!rendered.contains(decoded_b64_secret), "{rendered}");
        assert!(!rendered.contains(env_secret), "{rendered}");
    }
}

#[derive(Default)]
struct HttpExecState {
    requests: Vec<(String, Value, bool)>,
}

#[tokio::test]
async fn http_fleet_exec_forwards_omits_never_sends_idempotency_key_and_redacts_errors() {
    let state = Arc::new(Mutex::new(HttpExecState::default()));

    let handler = {
        let state = state.clone();
        move |AxumPath(id): AxumPath<String>, headers: HeaderMap, Json(body): Json<Value>| {
            let state = state.clone();
            async move {
                let has_idem = headers.contains_key(HEADER_IDEMPOTENCY_KEY);
                state
                    .lock()
                    .unwrap()
                    .requests
                    .push((id.clone(), body.clone(), has_idem));

                let stdin_text = body.get("stdin").and_then(Value::as_str).unwrap_or("");
                let stdin_b64 = body
                    .get("stdin_base64")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let stdin_text_b64 = b64(stdin_text.as_bytes());
                let decoded_b64 = base64::engine::general_purpose::STANDARD
                    .decode(stdin_b64)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .unwrap_or_default();

                match id.as_str() {
                    "err-403-json" => (
                        StatusCode::FORBIDDEN,
                        Json(ApiErrorBody {
                            code: "forbidden".into(),
                            message: format!(
                                "denied text={stdin_text} text_b64={stdin_text_b64} raw_b64={stdin_b64} decoded={decoded_b64}"
                            ),
                        }),
                    )
                        .into_response(),
                    "err-500-json" => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ApiErrorBody {
                            code: "internal".into(),
                            message: format!(
                                "boom text={stdin_text} text_b64={stdin_text_b64} raw_b64={stdin_b64} decoded={decoded_b64}"
                            ),
                        }),
                    )
                        .into_response(),
                    "err-500-plain" => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!(
                            "plain crash text={stdin_text} text_b64={stdin_text_b64} raw_b64={stdin_b64} decoded={decoded_b64}"
                        ),
                    )
                        .into_response(),
                    _ => (
                        StatusCode::OK,
                        Json(ExecResponse {
                            exit_code: Some(0),
                            error: None,
                            duration_ms: 4,
                            stdout: format!("ok:{id}"),
                            stderr: String::new(),
                            truncated: false,
                            message: None,
                            killed_children: false,
                        }),
                    )
                        .into_response(),
                }
            }
        }
    };

    let app = Router::new()
        .route(
            "/v1/capabilities",
            get(|| async {
                Json(CapabilitiesResponse {
                    version: "v1".into(),
                    features: vec!["exec".into(), CAPABILITY_EXEC_STDIN.into()],
                })
            }),
        )
        .route("/v1/targets/{id}/exec", post(handler));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    // 1. Omitted stdin leaves both fields absent on HTTP wire.
    let resp = backend.exec_target("t1", base_exec()).await.unwrap();
    assert_eq!(resp.exit_code, Some(0));

    // 2. Text stdin forwarded cleanly.
    let resp = backend
        .exec_target(
            "t1",
            ExecRequest {
                stdin: Some("hello\nutf8-🚀\0tail".into()),
                ..base_exec()
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.exit_code, Some(0));

    // 3. Binary stdin_base64 forwarded cleanly.
    let binary_b64 = b64(&[0x00, 0x01, 0x80, 0xfe, 0xff]);
    let resp = backend
        .exec_target(
            "t1",
            ExecRequest {
                stdin_base64: Some(binary_b64.clone()),
                ..base_exec()
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.exit_code, Some(0));

    // 4. Explicit empty stdin and stdin_base64 are forwarded as "".
    backend
        .exec_target(
            "t1",
            ExecRequest {
                stdin: Some(String::new()),
                ..base_exec()
            },
        )
        .await
        .unwrap();
    backend
        .exec_target(
            "t1",
            ExecRequest {
                stdin_base64: Some(String::new()),
                ..base_exec()
            },
        )
        .await
        .unwrap();

    {
        let recorded = state.lock().unwrap();
        assert_eq!(recorded.requests.len(), 5);
        assert!(
            recorded.requests.iter().all(|(_, _, idem)| !idem),
            "exec must never send Idempotency-Key"
        );
        assert!(recorded.requests[0].1.get("stdin").is_none());
        assert!(recorded.requests[0].1.get("stdin_base64").is_none());

        assert_eq!(recorded.requests[1].1["stdin"], "hello\nutf8-🚀\0tail");
        assert!(recorded.requests[1].1.get("stdin_base64").is_none());

        assert!(recorded.requests[2].1.get("stdin").is_none());
        assert_eq!(recorded.requests[2].1["stdin_base64"], binary_b64);

        assert_eq!(recorded.requests[3].1["stdin"], "");
        assert!(recorded.requests[3].1.get("stdin_base64").is_none());

        assert!(recorded.requests[4].1.get("stdin").is_none());
        assert_eq!(recorded.requests[4].1["stdin_base64"], "");
    }

    // 5. Invalid requests fail before hitting HTTP server and leak nothing.
    let count_before_invalid = state.lock().unwrap().requests.len();
    let bad_reqs = [
        ExecRequest {
            stdin: Some("secret-combined-text".into()),
            stdin_base64: Some(b64(b"secret-combined-b64")),
            ..base_exec()
        },
        ExecRequest {
            stdin_base64: Some("invalid!secret@b64".into()),
            ..base_exec()
        },
        ExecRequest {
            stdin: Some(format!(
                "secret-too-large-{}",
                "x".repeat(MAX_EXEC_STDIN_BYTES)
            )),
            ..base_exec()
        },
    ];
    for bad in bad_reqs {
        let err = backend.exec_target("t1", bad).await.unwrap_err();
        assert!(matches!(err, BackendError::InvalidInput(_)), "{err}");
        let text = err.to_string();
        assert!(!text.contains("secret-"), "leaked secret: {text}");
        assert!(!text.contains("invalid!"), "leaked secret: {text}");
    }
    assert_eq!(
        state.lock().unwrap().requests.len(),
        count_before_invalid,
        "invalid stdin must be rejected before issuing HTTP request"
    );

    // 6. HTTP 403 and 500 error bodies redact stdin, base64(stdin), stdin_base64, and decoded UTF-8.
    let text_secret = "http-stdin-secret-text-901";
    let text_secret_b64 = b64(text_secret.as_bytes());
    for (target, expect_forbidden) in [
        ("err-403-json", true),
        ("err-500-json", false),
        ("err-500-plain", false),
    ] {
        let err = backend
            .exec_target(
                target,
                ExecRequest {
                    stdin: Some(text_secret.into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        if expect_forbidden {
            assert!(matches!(err, BackendError::Forbidden(_)), "{err}");
        } else {
            assert!(matches!(err, BackendError::Provider(_)), "{err}");
        }
        let msg = err.to_string();
        assert!(msg.contains("<redacted>"), "{target}: {msg}");
        assert!(!msg.contains(text_secret), "{target}: {msg}");
        assert!(!msg.contains(&text_secret_b64), "{target}: {msg}");
    }

    let decoded_secret = "http-decoded-b64-secret-902";
    let raw_b64_secret = b64(decoded_secret.as_bytes());
    for (target, expect_forbidden) in [
        ("err-403-json", true),
        ("err-500-json", false),
        ("err-500-plain", false),
    ] {
        let err = backend
            .exec_target(
                target,
                ExecRequest {
                    stdin_base64: Some(raw_b64_secret.clone()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        if expect_forbidden {
            assert!(matches!(err, BackendError::Forbidden(_)), "{err}");
        } else {
            assert!(matches!(err, BackendError::Provider(_)), "{err}");
        }
        let msg = err.to_string();
        assert!(msg.contains("<redacted>"), "{target}: {msg}");
        assert!(!msg.contains(&raw_b64_secret), "{target}: {msg}");
        assert!(!msg.contains(decoded_secret), "{target}: {msg}");
    }

    assert!(
        state
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(_, _, idem)| !idem),
        "none of the exec requests may include Idempotency-Key"
    );

    server.abort();
}

#[tokio::test]
async fn http_fleet_exec_with_stdin_refuses_307_redirect_without_replaying() {
    #[derive(Default)]
    struct Counts {
        primary: AtomicUsize,
        redirected: AtomicUsize,
    }
    let counts = Arc::new(Counts::default());

    let primary_route = |State(c): State<Arc<Counts>>| async move {
        c.primary.fetch_add(1, Ordering::SeqCst);
        (
            StatusCode::TEMPORARY_REDIRECT,
            [(
                axum::http::header::LOCATION,
                HeaderValue::from_static("/v1/targets/redirected/exec"),
            )],
        )
    };
    let redirected_route = |State(c): State<Arc<Counts>>| async move {
        c.redirected.fetch_add(1, Ordering::SeqCst);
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
    };

    let app = Router::new()
        .route(
            "/v1/capabilities",
            get(|| async {
                Json(CapabilitiesResponse {
                    version: "v1".into(),
                    features: vec!["exec".into(), CAPABILITY_EXEC_STDIN.into()],
                })
            }),
        )
        .route("/v1/targets/redirected/exec", post(redirected_route))
        .route("/v1/targets/{id}/exec", post(primary_route))
        .with_state(counts.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    for req in [
        ExecRequest {
            stdin: Some("do-not-replay-text".into()),
            ..base_exec()
        },
        ExecRequest {
            stdin_base64: Some(b64(b"do-not-replay-bin")),
            ..base_exec()
        },
    ] {
        let err = backend.exec_target("t1", req).await.unwrap_err();
        assert!(matches!(err, BackendError::Transport(_)), "{err}");
        assert!(err.to_string().contains("307"), "{err}");
    }

    assert_eq!(counts.primary.load(Ordering::SeqCst), 2);
    assert_eq!(
        counts.redirected.load(Ordering::SeqCst),
        0,
        "exec with stdin must never replay across 307 redirect"
    );

    server.abort();
}

#[cfg(unix)]
mod unix_agent {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use base64::Engine;
    use ruxn_api::{ExecErrorKind, ExecRequest, MAX_EXEC_STDIN_BASE64_BYTES, MAX_EXEC_STDIN_BYTES};
    use ruxn_backend::providers::guesthouse::GuesthouseProvider;
    use ruxn_backend::providers::remoteman::RemotemanProvider;
    use ruxn_backend::{Backend, BackendError, LocalBackend};
    use serde_json::Value;

    use crate::common::write_program;
    use crate::{b64, base_exec};

    const LIST_JSON: &str = r#"[{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":true,"mcp_folders":[],"remote_view":null},{"id":"no-exec","name":"NoExec","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":false,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}]"#;

    fn backend_with_script(
        root: &Path,
        agent_body: &str,
        outer_grace: Duration,
        cancel_grace: Duration,
    ) -> LocalBackend {
        let bin = root.join("guesthouse-vm");
        write_program(
            &bin,
            &format!(
                r#"#!/bin/sh
case "$1" in
  list)
    printf '%s\n' '{list_json}'
    ;;
  mcp-agent)
    printf '%s\n' "$*" >> "{argv_log}"
    {agent_body}
    ;;
esac
"#,
                list_json = LIST_JSON,
                argv_log = root.join("argv.log").display(),
            ),
        );
        LocalBackend::with_providers(
            GuesthouseProvider::with_paths(Some(bin), None)
                .with_agent_timeouts(outer_grace, cancel_grace),
            RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
            None,
            Duration::from_secs(60),
        )
    }

    fn read_wire_lines(path: &Path) -> Vec<Vec<u8>> {
        let raw = std::fs::read(path).unwrap();
        raw.split_inclusive(|&b| b == b'\n')
            .map(|slice| slice.to_vec())
            .collect()
    }

    fn read_wire_json(path: &Path) -> Vec<Value> {
        read_wire_lines(path)
            .into_iter()
            .map(|line| serde_json::from_slice(&line).unwrap())
            .collect()
    }

    fn invocation_count(root: &Path) -> usize {
        let path = root.join("argv.log");
        match std::fs::read_to_string(&path) {
            Ok(s) => s.lines().count(),
            Err(_) => 0,
        }
    }

    #[tokio::test]
    async fn text_stdin_normalizes_to_stdin_base64_and_omitted_stdin_is_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let req_log = tmp.path().join("requests.jsonl");
        let agent_body = format!(
            r#"IFS= read -r req
printf '%s\n' "$req" >> "{log}"
printf '%s\n' '{{"ok":true,"result":{{"exit_code":0,"error":null,"duration_ms":3,"stdout":"roundtrip-ok","stderr":"","truncated":false}}}}'"#,
            log = req_log.display()
        );
        let backend = backend_with_script(
            tmp.path(),
            &agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        // 1. Omitted stdin omits stdin_base64 completely.
        let resp_none = backend.exec_target("work", base_exec()).await.unwrap();
        assert_eq!(resp_none.exit_code, Some(0));
        assert_eq!(resp_none.stdout, "roundtrip-ok");

        // 2. UTF-8 text with emoji, CRLF/LF newlines, NUL byte, quotes, and backslashes.
        let text = "héllo 🌍\nline2\r\nwith\0nul\t\"quotes\"\\slash";
        let resp_text = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some(text.into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        assert_eq!(resp_text.exit_code, Some(0));
        assert_eq!(resp_text.stdout, "roundtrip-ok");

        let sent = read_wire_json(&req_log);
        assert_eq!(sent.len(), 2);

        assert!(sent[0].get("stdin").is_none(), "{}", sent[0]);
        assert!(sent[0].get("stdin_base64").is_none(), "{}", sent[0]);

        assert!(sent[1].get("stdin").is_none(), "{}", sent[1]);
        let wire_b64 = sent[1]["stdin_base64"].as_str().unwrap();
        assert_eq!(wire_b64, b64(text.as_bytes()));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(wire_b64)
            .unwrap();
        assert_eq!(decoded, text.as_bytes());
    }

    #[tokio::test]
    async fn binary_stdin_base64_and_explicit_empty_stdin_wire_contract() {
        let tmp = tempfile::tempdir().unwrap();
        let req_log = tmp.path().join("requests.jsonl");
        let agent_body = format!(
            r#"IFS= read -r req
printf '%s\n' "$req" >> "{log}"
printf '%s\n' '{{"ok":true,"result":{{"exit_code":0,"error":null,"duration_ms":2,"stdout":"ok","stderr":"","truncated":false}}}}'"#,
            log = req_log.display()
        );
        let backend = backend_with_script(
            tmp.path(),
            &agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let all_bytes: Vec<u8> = (0x00u8..=0xffu8).collect();
        let all_b64 = b64(&all_bytes);

        backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin_base64: Some(all_b64.clone()),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some(String::new()),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin_base64: Some(String::new()),
                    ..base_exec()
                },
            )
            .await
            .unwrap();

        let sent = read_wire_json(&req_log);
        assert_eq!(sent.len(), 3);

        assert!(sent[0].get("stdin").is_none());
        assert_eq!(sent[0]["stdin_base64"].as_str(), Some(all_b64.as_str()));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(sent[0]["stdin_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded, all_bytes);

        assert!(sent[1].get("stdin").is_none());
        assert_eq!(
            sent[1].get("stdin_base64").and_then(Value::as_str),
            Some("")
        );

        assert!(sent[2].get("stdin").is_none());
        assert_eq!(
            sent[2].get("stdin_base64").and_then(Value::as_str),
            Some("")
        );
    }

    #[tokio::test]
    async fn near_max_open_and_exact_128kib_nul_stdin_fits_under_256kib_wire_line() {
        let tmp = tempfile::tempdir().unwrap();
        let req_log = tmp.path().join("requests.jsonl");
        let agent_body = format!(
            r#"IFS= read -r req
printf '%s\n' "$req" >> "{log}"
printf '%s\n' '{{"ok":true,"result":{{"exit_code":0,"error":null,"duration_ms":9,"stdout":"max-ok","stderr":"","truncated":false}}}}'"#,
            log = req_log.display()
        );
        let backend = backend_with_script(
            tmp.path(),
            &agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let large_arg = "a".repeat(60_000);
        let max_nul_stdin = "\0".repeat(MAX_EXEC_STDIN_BYTES);

        let resp = backend
            .exec_target(
                "work",
                ExecRequest {
                    args: vec![large_arg.clone()],
                    desktop: true,
                    wait_ms: Some(30_000),
                    stdin: Some(max_nul_stdin),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.exit_code, Some(0));
        assert_eq!(resp.stdout, "max-ok");

        // Also verify exact 128 KiB binary stdin_base64 alongside ~60 KiB args.
        let max_bin = vec![0xffu8; MAX_EXEC_STDIN_BYTES];
        let resp_bin = backend
            .exec_target(
                "work",
                ExecRequest {
                    args: vec![large_arg.clone()],
                    stdin_base64: Some(b64(&max_bin)),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        assert_eq!(resp_bin.exit_code, Some(0));

        let raw_lines = read_wire_lines(&req_log);
        assert_eq!(raw_lines.len(), 2);

        for (idx, line) in raw_lines.iter().enumerate() {
            assert!(
                line.len() <= 256 * 1024,
                "wire line {idx} exceeded 256 KiB: {} bytes",
                line.len()
            );
            assert!(
                line.len() > 230_000,
                "wire line {idx} unexpectedly short: {} bytes",
                line.len()
            );
        }

        let first: Value = serde_json::from_slice(&raw_lines[0]).unwrap();
        assert_eq!(first["args"][0].as_str().unwrap().len(), 60_000);
        assert_eq!(first["desktop"], true);
        assert_eq!(first["wait_ms"], 30_000);
        let first_b64 = first["stdin_base64"].as_str().unwrap();
        assert_eq!(first_b64.len(), MAX_EXEC_STDIN_BASE64_BYTES);
        let decoded_nul = base64::engine::general_purpose::STANDARD
            .decode(first_b64)
            .unwrap();
        assert_eq!(decoded_nul.len(), MAX_EXEC_STDIN_BYTES);
        assert!(decoded_nul.iter().all(|&b| b == 0));

        let second: Value = serde_json::from_slice(&raw_lines[1]).unwrap();
        let second_b64 = second["stdin_base64"].as_str().unwrap();
        assert_eq!(second_b64.len(), MAX_EXEC_STDIN_BASE64_BYTES);
        let decoded_ff = base64::engine::general_purpose::STANDARD
            .decode(second_b64)
            .unwrap();
        assert_eq!(decoded_ff, max_bin);
    }

    #[tokio::test]
    async fn invalid_oversized_combined_stdin_and_disabled_exec_fail_before_spawning_mcp_agent() {
        let tmp = tempfile::tempdir().unwrap();
        let agent_body = r#"IFS= read -r _req
printf '%s\n' '{"ok":true,"result":{"exit_code":0,"error":null,"duration_ms":1,"stdout":"","stderr":"","truncated":false}}'"#;
        let backend = backend_with_script(
            tmp.path(),
            agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let over_text = format!("SECRET_OVER_TEXT_{}", "x".repeat(MAX_EXEC_STDIN_BYTES));
        let over_1_b64 = b64(&vec![0xab; MAX_EXEC_STDIN_BYTES + 1]);
        assert_eq!(over_1_b64.len(), MAX_EXEC_STDIN_BASE64_BYTES);
        let over_b64_chars = "A".repeat(MAX_EXEC_STDIN_BASE64_BYTES + 4);

        let invalid_cases: Vec<(&str, ExecRequest, Vec<&str>)> = vec![
            (
                "over-128kib-text",
                ExecRequest {
                    stdin: Some(over_text),
                    ..base_exec()
                },
                vec!["SECRET_OVER_TEXT", "xxxx"],
            ),
            (
                "exact-128kib-plus-1-text",
                ExecRequest {
                    stdin: Some("s".repeat(MAX_EXEC_STDIN_BYTES + 1)),
                    ..base_exec()
                },
                vec!["ssss"],
            ),
            (
                "exact-128kib-plus-1-b64",
                ExecRequest {
                    stdin_base64: Some(over_1_b64),
                    ..base_exec()
                },
                vec!["q6ur"],
            ),
            (
                "over-max-b64-chars",
                ExecRequest {
                    stdin_base64: Some(over_b64_chars),
                    ..base_exec()
                },
                vec!["AAAA"],
            ),
            (
                "bad-alphabet-b64",
                ExecRequest {
                    stdin_base64: Some("secret!not@base64#val".into()),
                    ..base_exec()
                },
                vec!["secret", "not@base64"],
            ),
            (
                "missing-padding-b64",
                ExecRequest {
                    stdin_base64: Some("c2VjcmV0MQ".into()),
                    ..base_exec()
                },
                vec!["c2VjcmV0MQ"],
            ),
            (
                "trailing-newline-b64",
                ExecRequest {
                    stdin_base64: Some("c2VjcmV0MQ==\n".into()),
                    ..base_exec()
                },
                vec!["c2VjcmV0MQ"],
            ),
            (
                "embedded-whitespace-b64",
                ExecRequest {
                    stdin_base64: Some("c2Vj cmV0".into()),
                    ..base_exec()
                },
                vec!["c2Vj", "cmV0"],
            ),
            (
                "url-safe-alphabet-b64",
                ExecRequest {
                    stdin_base64: Some("-__-".into()),
                    ..base_exec()
                },
                vec!["-__-"],
            ),
            (
                "non-canonical-trailing-bits-b64",
                ExecRequest {
                    stdin_base64: Some("c2VjAB==".into()),
                    ..base_exec()
                },
                vec!["c2VjAB=="],
            ),
            (
                "mutual-exclusion",
                ExecRequest {
                    stdin: Some("secret-text-both".into()),
                    stdin_base64: Some(b64(b"secret-b64-both")),
                    ..base_exec()
                },
                vec![
                    "secret-text-both",
                    "c2VjcmV0LWI2NC1ib3Ro",
                    "secret-b64-both",
                ],
            ),
        ];

        for (label, req, forbidden_substrings) in invalid_cases {
            let err = backend.exec_target("work", req).await.unwrap_err();
            assert!(
                matches!(err, BackendError::InvalidInput(_)),
                "{label}: expected InvalidInput, got {err:?}"
            );
            let msg = err.to_string();
            for secret in forbidden_substrings {
                assert!(
                    !msg.contains(secret),
                    "{label}: leaked {secret:?} in error: {msg}"
                );
            }
        }

        // allow_mcp_exec: false fails with Forbidden before spawning mcp-agent.
        let forbidden = backend
            .exec_target(
                "no-exec",
                ExecRequest {
                    stdin: Some("secret-for-disabled-vm".into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(forbidden, BackendError::Forbidden(_)),
            "{forbidden}"
        );
        assert!(!forbidden.to_string().contains("secret-for-disabled-vm"));

        assert_eq!(
            invocation_count(tmp.path()),
            0,
            "mcp-agent must never be spawned for invalid stdin or allow_mcp_exec=false"
        );
    }

    #[tokio::test]
    async fn local_backend_never_passes_stdin_in_argv_and_redacts_agent_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let text_secret = "local-stdin-secret-text-321";
        let text_secret_b64 = b64(text_secret.as_bytes());
        let decoded_secret = "local-decoded-b64-secret-654";
        let raw_b64_secret = b64(decoded_secret.as_bytes());

        // 1. JSON error envelope echoing all secret forms.
        let env_dir = tmp.path().join("envelope");
        std::fs::create_dir_all(&env_dir).unwrap();
        let agent_envelope = format!(
            r#"IFS= read -r _req
printf '%s\n' '{{"ok":false,"code":"error","message":"failed with {text_secret} {text_secret_b64} {raw_b64_secret} {decoded_secret}"}}'"#
        );
        let backend_env = backend_with_script(
            &env_dir,
            &agent_envelope,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let err_text = backend_env
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some(text_secret.into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err_text, BackendError::Provider(_)), "{err_text}");
        let msg_text = err_text.to_string();
        assert!(msg_text.contains("<redacted>"), "{msg_text}");
        assert!(!msg_text.contains(text_secret), "{msg_text}");
        assert!(!msg_text.contains(&text_secret_b64), "{msg_text}");

        let err_b64 = backend_env
            .exec_target(
                "work",
                ExecRequest {
                    stdin_base64: Some(raw_b64_secret.clone()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err_b64, BackendError::Provider(_)), "{err_b64}");
        let msg_b64 = err_b64.to_string();
        assert!(msg_b64.contains("<redacted>"), "{msg_b64}");
        assert!(!msg_b64.contains(&raw_b64_secret), "{msg_b64}");
        assert!(!msg_b64.contains(decoded_secret), "{msg_b64}");

        let argv_logged = std::fs::read_to_string(env_dir.join("argv.log")).unwrap();
        assert_eq!(
            argv_logged.lines().collect::<Vec<_>>(),
            vec!["mcp-agent work", "mcp-agent work"]
        );
        assert!(!argv_logged.contains(text_secret));
        assert!(!argv_logged.contains(&text_secret_b64));
        assert!(!argv_logged.contains(&raw_b64_secret));
        assert!(!argv_logged.contains(decoded_secret));

        // 2. Empty stdout + stderr echoing secrets.
        let stderr_dir = tmp.path().join("stderr");
        std::fs::create_dir_all(&stderr_dir).unwrap();
        let agent_stderr = format!(
            r#"IFS= read -r _req
printf '%s\n' "mcp-agent: exploded {text_secret} {text_secret_b64} {raw_b64_secret} {decoded_secret}" >&2
exit 1"#
        );
        let backend_stderr = backend_with_script(
            &stderr_dir,
            &agent_stderr,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let err_s1 = backend_stderr
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some(text_secret.into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        let s1 = err_s1.to_string();
        assert!(s1.contains("<redacted>"), "{s1}");
        assert!(!s1.contains(text_secret), "{s1}");
        assert!(!s1.contains(&text_secret_b64), "{s1}");

        let err_s2 = backend_stderr
            .exec_target(
                "work",
                ExecRequest {
                    stdin_base64: Some(raw_b64_secret.clone()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        let s2 = err_s2.to_string();
        assert!(s2.contains("<redacted>"), "{s2}");
        assert!(!s2.contains(&raw_b64_secret), "{s2}");
        assert!(!s2.contains(decoded_secret), "{s2}");
    }

    #[tokio::test]
    async fn older_guesthouse_vm_unknown_field_maps_to_not_supported_without_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let agent_body = r#"IFS= read -r req
case "$req" in
  *stdin_base64*|*desktop*|*wait_ms*)
    printf '%s\n' '{"ok":false,"code":"invalid_argument","message":"The request has a field that its op doesn'"'"'t take."}'
    ;;
  *)
    printf '%s\n' '{"ok":true,"result":{"exit_code":0,"error":null,"duration_ms":1,"stdout":"ok","stderr":"","truncated":false}}'
    ;;
esac"#;
        let backend = backend_with_script(
            tmp.path(),
            agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        // Plain stdin
        let err = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some("hello".into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::NotSupported(_)), "{err}");
        let msg = err.to_string();
        assert!(msg.contains("'stdin'"), "{msg}");
        assert!(msg.contains("nothing was run; upgrade Guesthouse"), "{msg}");
        assert_eq!(invocation_count(tmp.path()), 1);

        // Stdin text literally "field" must NOT break UNKNOWN_FIELD classification.
        let err_field = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some("field".into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_field, BackendError::NotSupported(_)),
            "{err_field}"
        );
        assert!(err_field.to_string().contains("'stdin'"), "{err_field}");
        assert_eq!(invocation_count(tmp.path()), 2);

        // stdin_base64 encoding "field" must also classify as NotSupported.
        let err_field_b64 = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin_base64: Some(b64(b"field")),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_field_b64, BackendError::NotSupported(_)),
            "{err_field_b64}"
        );
        assert!(
            err_field_b64.to_string().contains("'stdin'"),
            "{err_field_b64}"
        );
        assert_eq!(invocation_count(tmp.path()), 3);

        // Explicit empty stdin also maps to NotSupported naming 'stdin'.
        let err_empty = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some(String::new()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_empty, BackendError::NotSupported(_)),
            "{err_empty}"
        );
        assert!(err_empty.to_string().contains("'stdin'"), "{err_empty}");
        assert_eq!(invocation_count(tmp.path()), 4);

        // Combined desktop + wait_ms + stdin("field") names all three features.
        let err_all = backend
            .exec_target(
                "work",
                ExecRequest {
                    desktop: true,
                    wait_ms: Some(1_000),
                    stdin: Some("field".into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_all, BackendError::NotSupported(_)),
            "{err_all}"
        );
        let all_msg = err_all.to_string();
        assert!(all_msg.contains("'desktop'"), "{all_msg}");
        assert!(all_msg.contains("'wait_ms'"), "{all_msg}");
        assert!(all_msg.contains("'stdin'"), "{all_msg}");
        assert!(
            all_msg.contains("nothing was run; upgrade Guesthouse"),
            "{all_msg}"
        );
        assert_eq!(invocation_count(tmp.path()), 5);
    }

    #[tokio::test]
    async fn newer_guesthouse_vm_with_older_guest_surfaces_start_failed_without_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let upgrade_msg = "This guest can't take standard input for a command yet, so update Guesthouse Tools in the guest. If it has the newest, shut the machine down and start it again.";
        let agent_body = format!(
            r#"IFS= read -r _req
printf '%s\n' '{{"ok":true,"result":{{"exit_code":null,"error":"start_failed","message":"{msg}","duration_ms":0,"stdout":"","stderr":"","truncated":false}}}}'"#,
            msg = upgrade_msg.replace('\'', r#"'"'"'"#)
        );
        let backend = backend_with_script(
            tmp.path(),
            &agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let resp = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some("hello".into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap();

        assert_eq!(resp.exit_code, None);
        assert_eq!(resp.error, Some(ruxn_api::ExecErrorKind::StartFailed));
        assert_eq!(resp.duration_ms, 0);
        assert!(resp.stdout.is_empty());
        assert!(resp.stderr.is_empty());
        assert!(!resp.truncated);
        assert_eq!(resp.message.as_deref(), Some(upgrade_msg));
        assert_eq!(
            invocation_count(tmp.path()),
            1,
            "older-guest start_failed must not be retried"
        );
    }

    #[tokio::test]
    async fn size_limit_exceeded_and_permission_denied_envelopes_map_and_redact() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = "envelope-secret-token-777";
        let secret_b64 = b64(secret.as_bytes());
        let agent_body = format!(
            r#"IFS= read -r req
case "$req" in
  *size-case*)
    printf '%s\n' '{{"ok":false,"code":"size_limit_exceeded","message":"stdin too large: {secret} {secret_b64}"}}'
    ;;
  *perm-case*)
    printf '%s\n' '{{"ok":false,"code":"permission_denied","message":"unprivileged exec disabled: {secret} {secret_b64}"}}'
    ;;
  *)
    printf '%s\n' '{{"ok":false,"code":"invalid_argument","message":"bad stdin_base64: {secret} {secret_b64}"}}'
    ;;
esac"#
        );
        let backend = backend_with_script(
            tmp.path(),
            &agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let err_size = backend
            .exec_target(
                "work",
                ExecRequest {
                    command: "size-case".into(),
                    stdin: Some(secret.into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_size, BackendError::InvalidInput(_)),
            "{err_size}"
        );
        assert!(err_size.to_string().contains("<redacted>"), "{err_size}");
        assert!(!err_size.to_string().contains(secret), "{err_size}");
        assert!(!err_size.to_string().contains(&secret_b64), "{err_size}");

        let err_perm = backend
            .exec_target(
                "work",
                ExecRequest {
                    command: "perm-case".into(),
                    stdin_base64: Some(secret_b64.clone()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err_perm, BackendError::Forbidden(_)), "{err_perm}");
        assert!(err_perm.to_string().contains("<redacted>"), "{err_perm}");
        assert!(!err_perm.to_string().contains(secret), "{err_perm}");
        assert!(!err_perm.to_string().contains(&secret_b64), "{err_perm}");

        let err_invalid = backend
            .exec_target(
                "work",
                ExecRequest {
                    command: "invalid-case".into(),
                    stdin: Some(secret.into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_invalid, BackendError::InvalidInput(_)),
            "{err_invalid}"
        );
        assert!(!err_invalid.to_string().contains(secret), "{err_invalid}");
        assert!(
            !err_invalid.to_string().contains(&secret_b64),
            "{err_invalid}"
        );

        assert_eq!(invocation_count(tmp.path()), 3);
    }

    #[tokio::test]
    async fn exec_with_stdin_wait_ms_extends_budget_and_times_out_without_wait_ms() {
        let tmp = tempfile::tempdir().unwrap();
        let agent_body = r#"IFS= read -r _req
sleep 0.35
printf '%s\n' '{"ok":true,"result":{"exit_code":0,"error":null,"duration_ms":350,"stdout":"waited-ok","stderr":"","truncated":false}}'"#;
        let backend = backend_with_script(
            tmp.path(),
            agent_body,
            Duration::from_millis(50),
            Duration::from_millis(50),
        );

        let waited = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some("wait-payload".into()),
                    timeout_ms: Some(50),
                    wait_ms: Some(5_000),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        assert_eq!(waited.exit_code, Some(0));
        assert_eq!(waited.stdout, "waited-ok");
        assert_eq!(invocation_count(tmp.path()), 1);

        let timed_out = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some("wait-payload".into()),
                    timeout_ms: Some(50),
                    wait_ms: None,
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(timed_out, BackendError::Timeout(_)), "{timed_out}");
        assert_eq!(
            invocation_count(tmp.path()),
            2,
            "timeout must not trigger an auto-retry"
        );
    }

    #[tokio::test]
    async fn exec_with_stdin_outer_timeout_sends_stdin_eof_and_returns_structured_cancelled() {
        let tmp = tempfile::tempdir().unwrap();
        let req_log = tmp.path().join("cancel-req.jsonl");
        let agent_body = format!(
            r#"IFS= read -r req
printf '%s\n' "$req" > "{log}"
cat >/dev/null
printf '%s\n' '{{"ok":true,"result":{{"exit_code":null,"error":"cancelled","duration_ms":100,"stdout":"","stderr":"","truncated":false,"message":"cancelled after host closed stdin"}}}}'"#,
            log = req_log.display()
        );
        let backend = backend_with_script(
            tmp.path(),
            &agent_body,
            Duration::from_millis(50),
            Duration::from_secs(2),
        );

        let resp = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some("cancel-grace-payload".into()),
                    timeout_ms: Some(50),
                    ..base_exec()
                },
            )
            .await
            .unwrap();

        assert_eq!(resp.exit_code, None);
        assert_eq!(resp.error, Some(ExecErrorKind::Cancelled));
        assert_eq!(invocation_count(tmp.path()), 1);

        let sent = read_wire_json(&req_log);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0]["stdin_base64"].as_str(),
            Some(b64(b"cancel-grace-payload").as_str())
        );
    }

    #[tokio::test]
    async fn exec_with_stdin_unresponsive_hang_times_out_reaps_child_without_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("child.pid");
        let agent_body = format!(
            r#"printf '%s\n' "$$" > "{pid}"
IFS= read -r _req
exec sleep 30"#,
            pid = pid_file.display()
        );
        let backend = backend_with_script(
            tmp.path(),
            &agent_body,
            Duration::from_millis(50),
            Duration::from_millis(100),
        );

        let err = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some("hang-payload".into()),
                    timeout_ms: Some(50),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Timeout(_)), "{err}");
        assert_eq!(invocation_count(tmp.path()), 1);

        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        #[cfg(target_os = "linux")]
        {
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                let state = stat
                    .rsplit_once(") ")
                    .and_then(|(_, rest)| rest.chars().next());
                assert_ne!(state, Some('Z'), "child {pid} left as zombie: {stat}");
                assert!(
                    !stat.contains("(sleep)") && !stat.contains("(guesthouse-vm"),
                    "child {pid} was not killed/reaped: {stat}"
                );
            }
        }
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("/bin/ps")
                .args(["-o", "state=,comm=", "-p", &pid.to_string()])
                .output()
                .unwrap();
            if out.status.success() {
                let line = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !line.is_empty() {
                    assert!(
                        !line.starts_with('Z'),
                        "child {pid} left as zombie (ps: {line})"
                    );
                    assert!(
                        !line.contains("sleep") && !line.contains("guesthouse-vm"),
                        "child {pid} was not killed/reaped (ps: {line})"
                    );
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = pid;
    }

    #[tokio::test]
    async fn exec_with_stdin_future_drop_closes_stdin_eof_and_reaps_child() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("child.pid");
        let started_file = tmp.path().join("started");
        let eof_file = tmp.path().join("eof");
        let agent_body = format!(
            r#"printf '%s\n' "$$" > "{pid}"
IFS= read -r _req
printf 'started\n' > "{started}"
cat >/dev/null
printf 'eof\n' > "{eof}"
exec sleep 30"#,
            pid = pid_file.display(),
            started = started_file.display(),
            eof = eof_file.display(),
        );
        let backend = Arc::new(backend_with_script(
            tmp.path(),
            &agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        ));

        let b = backend.clone();
        let task = tokio::spawn(async move {
            b.exec_target(
                "work",
                ExecRequest {
                    stdin: Some("drop-reap-payload".into()),
                    timeout_ms: Some(5_000),
                    ..base_exec()
                },
            )
            .await
        });

        let wait_start = Instant::now();
        while !started_file.exists() {
            assert!(
                wait_start.elapsed() < Duration::from_secs(3),
                "mock mcp-agent never started"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!task.is_finished());

        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        let eof_deadline = Instant::now() + Duration::from_secs(2);
        while !eof_file.exists() {
            assert!(
                Instant::now() < eof_deadline,
                "dropping exec future did not close mcp-agent stdin EOF"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        #[cfg(target_os = "linux")]
        {
            let reap_deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                    Err(_) => break,
                    Ok(stat) => {
                        let state = stat
                            .rsplit_once(") ")
                            .and_then(|(_, rest)| rest.chars().next());
                        let still_ours = state == Some('Z')
                            || stat.contains("(sleep)")
                            || stat.contains("(guesthouse-vm");
                        if !still_ours {
                            break;
                        }
                        assert!(
                            Instant::now() < reap_deadline,
                            "child {pid} left alive or zombie after future drop: {stat}"
                        );
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let reap_deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let out = std::process::Command::new("/bin/ps")
                    .args(["-o", "state=,comm=", "-p", &pid.to_string()])
                    .output()
                    .unwrap();
                let line = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !out.status.success() || line.is_empty() {
                    break;
                }
                let still_ours = line.starts_with('Z')
                    || line.contains("sleep")
                    || line.contains("guesthouse-vm");
                if !still_ours {
                    break;
                }
                assert!(
                    Instant::now() < reap_deadline,
                    "child {pid} left alive or zombie after future drop (ps: {line})"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = pid;
    }

    #[tokio::test]
    async fn structured_response_message_short_escaped_and_truncated_stderr_are_redacted() {
        let tmp = tempfile::tempdir().unwrap();
        // 1. Structured ok:true ExecResponse with error="start_failed" echoing short, multiline, and b64 stdin
        let structured_body = r#"IFS= read -r req
printf '%s\n' "$req" >> "$(dirname "$0")/asked.jsonl"
case "$req" in
  *'"stdin_base64":"eHk="'*)
    printf '%s\n' '{"ok":true,"result":{"exit_code":null,"error":"start_failed","duration_ms":2,"stdout":"out-xy","stderr":"err-xy","truncated":false,"message":"failed on xy and eHk="}}'
    ;;
  *)
    printf '%s\n' '{"ok":true,"result":{"exit_code":null,"error":"start_failed","duration_ms":2,"stdout":"out-ml","stderr":"","truncated":false,"message":"json=\"line1\\nfoo\\u0000bar\" rust=\"line1\\nfoo\\0bar\""}}'
    ;;
esac"#;
        let backend = backend_with_script(
            tmp.path(),
            structured_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let r2 = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some("xy".into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        assert_eq!(r2.error, Some(ExecErrorKind::StartFailed));
        assert_eq!(r2.stdout, "out-xy");
        assert_eq!(r2.stderr, "err-xy");
        let m2 = r2.message.as_deref().unwrap();
        assert!(!m2.contains("xy") && !m2.contains("eHk="), "{m2}");
        assert!(m2.contains("<redacted>"), "{m2}");

        let r_esc = backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some("line1\nfoo\0bar".into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        assert_eq!(r_esc.stdout, "out-ml");
        let m_esc = r_esc.message.as_deref().unwrap();
        assert!(!m_esc.contains("foo") && !m_esc.contains("bar"), "{m_esc}");
        assert!(m_esc.contains("<redacted>"), "{m_esc}");

        // 2. Truncated >16 KiB stderr echoing a 70,000-byte stdin must fall back safely without leaking prefix.
        let tmp_err = tempfile::tempdir().unwrap();
        let huge_marker = format!("STDERR-PREFIX-{}", "Q".repeat(69_986));
        let fixture = tmp_err.path().join("huge.stderr");
        std::fs::write(&fixture, &huge_marker).unwrap();
        let stderr_body = format!(
            r#"IFS= read -r _req
cat "{fixture}" >&2
exit 1"#,
            fixture = fixture.display(),
        );
        let stderr_backend = backend_with_script(
            tmp_err.path(),
            &stderr_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );
        let err = stderr_backend
            .exec_target(
                "work",
                ExecRequest {
                    stdin: Some(huge_marker),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        let err_str = err.to_string();
        assert!(matches!(err, BackendError::Provider(_)), "{err_str}");
        // 3. Adversarial stderr echoes: short first line (A42Z\nother), adjacent single char (fooZbar),
        //    ASCII-escaped Unicode (\u00e9), 12-byte prefix of 70 KiB input, and 300-byte multiline preview.
        for (label, stdin_val, stderr_msg, forbidden) in [
            (
                "short-first-line",
                "A42Z\nother".to_owned(),
                "mock: A42Z".to_owned(),
                vec!["A42Z"],
            ),
            (
                "adjacent-single-char",
                "Z".to_owned(),
                "mock: fooZbar".to_owned(),
                vec!["fooZbar", "Z"],
            ),
            (
                "unicode-escape",
                "é".to_owned(),
                r"mock: \u00e9".to_owned(),
                vec![r"\u00e9", "é"],
            ),
            (
                "twelve-byte-prefix-of-70k",
                format!("TWELVE_12345{}", "x".repeat(70_000)),
                "mock: TWELVE_12345".to_owned(),
                vec!["TWELVE_12345"],
            ),
            (
                "multiline-300-preview",
                format!("FIRST_LINE_SECRET\nSECOND_LINE_SECRET\n{}", "y".repeat(500)),
                "mock: FIRST_LINE_SECRET\nSECOND_LINE_SECRET".to_owned(),
                vec!["FIRST_LINE_SECRET", "SECOND_LINE_SECRET"],
            ),
        ] {
            let tmp_adv = tempfile::tempdir().unwrap();
            let err_file = tmp_adv.path().join("adv.stderr");
            std::fs::write(&err_file, &stderr_msg).unwrap();
            let body = format!(
                "IFS= read -r _req\ncat \"{}\" >&2\nexit 1",
                err_file.display()
            );
            let adv_backend = backend_with_script(
                tmp_adv.path(),
                &body,
                Duration::from_secs(5),
                Duration::from_millis(200),
            );
            let err = adv_backend
                .exec_target(
                    "work",
                    ExecRequest {
                        stdin: Some(stdin_val),
                        ..base_exec()
                    },
                )
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("<redacted>"), "{label}: {err}");
            for needle in forbidden {
                assert!(!err.contains(needle), "{label}: leaked {needle:?} in {err}");
            }
        }
    }

    #[tokio::test]
    async fn exact_65536_byte_v2_open_with_128kib_stdin_passes_and_65537_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let agent_body = r#"IFS= read -r req
printf '%s\n' "$req" >> "$(dirname "$0")/asked.jsonl"
printf '%s\n' '{"ok":true,"result":{"exit_code":0,"error":null,"duration_ms":3,"stdout":"ok","stderr":"","truncated":false}}'"#;
        let backend = backend_with_script(
            tmp.path(),
            agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let exact_ok = ExecRequest {
            command: "x".into(),
            args: vec!["a".repeat(65_460)],
            cwd: None,
            env: Default::default(),
            admin: false,
            desktop: false,
            stdin: Some("\0".repeat(MAX_EXEC_STDIN_BYTES)),
            stdin_base64: None,
            timeout_ms: None,
            wait_ms: None,
        };
        let resp = backend.exec_target("work", exact_ok).await.unwrap();
        assert_eq!(resp.exit_code, Some(0));
        assert_eq!(invocation_count(tmp.path()), 1);

        let raw_line = std::fs::read(tmp.path().join("asked.jsonl")).unwrap();
        assert!(
            raw_line.len() <= 256 * 1024,
            "wire line exceeded 256 KiB: {} bytes",
            raw_line.len()
        );

        let over_one = ExecRequest {
            command: "x".into(),
            args: vec!["a".repeat(65_461)],
            cwd: None,
            env: Default::default(),
            admin: false,
            desktop: false,
            stdin: Some("\0".repeat(MAX_EXEC_STDIN_BYTES)),
            stdin_base64: None,
            timeout_ms: None,
            wait_ms: None,
        };
        let err = backend.exec_target("work", over_one).await.unwrap_err();
        assert!(matches!(err, BackendError::InvalidInput(_)), "{err:?}");
        assert_eq!(
            invocation_count(tmp.path()),
            1,
            "65537-byte v2 OPEN must fail before spawning mcp-agent"
        );
    }

    #[tokio::test]
    async fn env_only_short_and_multiline_stderr_and_messages_are_redacted() {
        let tmp = tempfile::tempdir().unwrap();
        let agent_body = r#"IFS= read -r req
case "$req" in
  *"/bin/env-stderr"*)
    printf '%s\n' 'mock: L1_ENV_SECRET' >&2
    exit 1
    ;;
  *"/bin/env-err"*)
    printf '%s\n' '{"ok":false,"code":"invalid_argument","message":"value [qZ] was refused"}'
    ;;
  *"/bin/env-msg"*)
    printf '%s\n' '{"ok":true,"result":{"exit_code":null,"error":"start_failed","duration_ms":2,"stdout":"out-kept","stderr":"","truncated":false,"message":"value [qZ] was refused"}}'
    ;;
esac"#;
        let backend = backend_with_script(
            tmp.path(),
            agent_body,
            Duration::from_secs(5),
            Duration::from_millis(200),
        );

        let err_ml = backend
            .exec_target(
                "work",
                ExecRequest {
                    command: "/bin/env-stderr".into(),
                    env: std::collections::BTreeMap::from([(
                        "TOK".into(),
                        "L1_ENV_SECRET\nL2_ENV_SECRET".into(),
                    )]),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(!err_ml.contains("L1_ENV_SECRET"), "{err_ml}");
        assert!(err_ml.contains("<redacted>"), "{err_ml}");

        let err_2b = backend
            .exec_target(
                "work",
                ExecRequest {
                    command: "/bin/env-err".into(),
                    env: std::collections::BTreeMap::from([("TOK".into(), "qZ".into())]),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(!err_2b.contains("qZ"), "{err_2b}");
        assert!(err_2b.contains("<redacted>"), "{err_2b}");

        let resp_2b = backend
            .exec_target(
                "work",
                ExecRequest {
                    command: "/bin/env-msg".into(),
                    env: std::collections::BTreeMap::from([("TOK".into(), "qZ".into())]),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        assert_eq!(resp_2b.stdout, "out-kept");
        assert_eq!(resp_2b.error, Some(ExecErrorKind::StartFailed));
        let msg = resp_2b.message.as_deref().unwrap();
        assert!(!msg.contains("qZ"), "{msg}");
        assert!(msg.contains("<redacted>"), "{msg}");
    }
}

#[tokio::test]
async fn http_fleet_exec_redacts_structured_message_short_escaped_and_truncated_70k_errors() {
    let app = Router::new()
        .route(
            "/v1/capabilities",
            get(|| async {
                Json(CapabilitiesResponse {
                    version: "v1".into(),
                    features: vec!["exec".into(), CAPABILITY_EXEC_STDIN.into()],
                })
            }),
        )
        .route(
            "/v1/targets/structured/exec",
            post(|Json(req): Json<ExecRequest>| async move {
                let raw = req.stdin.unwrap_or_default();
                let b64_s = b64(raw.as_bytes());
                Json(ExecResponse {
                    exit_code: None,
                    error: Some(ruxn_api::ExecErrorKind::StartFailed),
                    duration_ms: 4,
                    stdout: format!("cmd-out:{raw}"),
                    stderr: String::new(),
                    truncated: false,
                    message: Some(format!(
                        "peer failed: raw={raw} json={} b64={b64_s}",
                        serde_json::to_string(&raw).unwrap()
                    )),
                    killed_children: false,
                })
            }),
        )
        .route(
            "/v1/targets/structured-prefix12/exec",
            post(|Json(req): Json<ExecRequest>| async move {
                let raw = req.stdin.unwrap_or_default();
                let p12: String = raw.chars().take(12).collect();
                Json(ExecResponse {
                    exit_code: None,
                    error: Some(ruxn_api::ExecErrorKind::StartFailed),
                    duration_ms: 4,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    message: Some(format!("short-prefix: {p12}")),
                    killed_children: false,
                })
            }),
        )
        .route(
            "/v1/targets/echo500/exec",
            post(|Json(req): Json<ExecRequest>| async move {
                let raw = req.stdin.unwrap_or_default();
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("raw={raw} json={}", serde_json::to_string(&raw).unwrap()),
                )
            }),
        )
        .route(
            "/v1/targets/prefix500/exec",
            post(|Json(req): Json<ExecRequest>| async move {
                let raw = req.stdin.unwrap_or_default();
                let prefix = &raw[..raw.len().min(300)];
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiErrorBody {
                        code: "error".into(),
                        message: format!("truncated-by-peer: {prefix}"),
                    }),
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    // 1. Structured start_failed ExecResponse sanitizes message while keeping stdout
    for sample in ["xy", "line1\nline2\0end"] {
        let resp = backend
            .exec_target(
                "structured",
                ExecRequest {
                    stdin: Some(sample.into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.error, Some(ruxn_api::ExecErrorKind::StartFailed));
        assert_eq!(resp.stdout, format!("cmd-out:{sample}"));
        let msg = resp.message.as_deref().unwrap();
        assert!(!msg.contains(sample), "leaked raw stdin: {msg}");
        assert!(!msg.contains(&b64(sample.as_bytes())), "leaked b64: {msg}");
        assert!(msg.contains("<redacted>"), "{msg}");
    }

    // 2. Two-byte stdin & JSON-escaped multiline stdin in HTTP 500 error body
    for sample in ["xy", "alpha\nbeta\ngamma"] {
        let err = backend
            .exec_target(
                "echo500",
                ExecRequest {
                    stdin: Some(sample.into()),
                    ..base_exec()
                },
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.contains(sample), "leaked raw stdin: {err}");
        let json_inner = serde_json::to_string(sample).unwrap();
        let json_inner = json_inner.trim_matches('"');
        assert!(
            !err.contains(json_inner),
            "leaked JSON-escaped stdin: {err}"
        );
    }

    // 3. 70,000-byte stdin echoed by HTTP 500 (>64 KiB client truncation) and peer-truncated 300-byte prefix
    let big_70k = format!("BIG70K-PREFIX-{}", "Z".repeat(69_986));
    let err_trunc = backend
        .exec_target(
            "echo500",
            ExecRequest {
                stdin: Some(big_70k.clone()),
                ..base_exec()
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !err_trunc.contains("BIG70K-PREFIX") && !err_trunc.contains("ZZZZZZ"),
        "leaked truncated 70k prefix: {err_trunc}"
    );
    assert!(
        err_trunc.len() < 256,
        "diagnostic unexpectedly huge: {}",
        err_trunc.len()
    );

    let err_peer_prefix = backend
        .exec_target(
            "prefix500",
            ExecRequest {
                stdin: Some(big_70k.clone()),
                ..base_exec()
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !err_peer_prefix.contains("BIG70K-PREFIX") && !err_peer_prefix.contains("ZZZZZZ"),
        "leaked peer-truncated 70k prefix: {err_peer_prefix}"
    );
    assert!(err_peer_prefix.contains("<redacted"), "{err_peer_prefix}");

    // 4. 12-byte prefix of 70k input in structured ExecResponse.message, 300-byte multiline preview,
    //    and adjacent single-char / Unicode-escaped echoes are all suppressed.
    let resp_p12 = backend
        .exec_target(
            "structured-prefix12",
            ExecRequest {
                stdin: Some(big_70k),
                ..base_exec()
            },
        )
        .await
        .unwrap();
    let msg_p12 = resp_p12.message.as_deref().unwrap();
    assert!(
        !msg_p12.contains("BIG70K-PREFI"),
        "leaked 12-byte prefix: {msg_p12}"
    );
    assert!(msg_p12.contains("<redacted>"), "{msg_p12}");

    let ml_300 = format!("LINE1_SECRET\nLINE2_SECRET\n{}", "m".repeat(400));
    let err_ml = backend
        .exec_target(
            "prefix500",
            ExecRequest {
                stdin: Some(ml_300),
                ..base_exec()
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !err_ml.contains("LINE1_SECRET") && !err_ml.contains("LINE2_SECRET"),
        "leaked multiline preview: {err_ml}"
    );

    server.abort();
}

#[tokio::test]
async fn http_fleet_rejects_stdin_when_older_fleet_lacks_exec_stdin_capability() {
    let posts = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route(
            "/v1/capabilities",
            get(|| async {
                Json(CapabilitiesResponse {
                    version: "v1".into(),
                    features: vec!["lifecycle".into(), "exec".into(), "cp".into()],
                })
            }),
        )
        .route(
            "/v1/targets/{id}/exec",
            post({
                let posts = posts.clone();
                move |Json(req): Json<ExecRequest>| {
                    let posts = posts.clone();
                    async move {
                        posts.fetch_add(1, Ordering::SeqCst);
                        Json(ExecResponse {
                            exit_code: Some(0),
                            error: None,
                            duration_ms: 1,
                            stdout: format!("ran:{}", req.command),
                            stderr: String::new(),
                            truncated: false,
                            message: None,
                            killed_children: false,
                        })
                    }
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    // Legacy exec without stdin still works without requiring exec_stdin.
    let ok = backend.exec_target("t1", base_exec()).await.unwrap();
    assert_eq!(ok.exit_code, Some(0));
    assert_eq!(posts.load(Ordering::SeqCst), 1);

    // Any exec carrying stdin or stdin_base64 (even empty "") is rejected before POST.
    for req in [
        ExecRequest {
            stdin: Some("hello".into()),
            ..base_exec()
        },
        ExecRequest {
            stdin: Some(String::new()),
            ..base_exec()
        },
        ExecRequest {
            stdin_base64: Some(b64(b"bin")),
            ..base_exec()
        },
        ExecRequest {
            stdin_base64: Some(String::new()),
            ..base_exec()
        },
    ] {
        let err = backend.exec_target("t1", req).await.unwrap_err();
        assert!(matches!(err, BackendError::NotSupported(_)), "{err:?}");
        assert!(err.to_string().contains(CAPABILITY_EXEC_STDIN), "{err}");
    }
    assert_eq!(
        posts.load(Ordering::SeqCst),
        1,
        "older fleet must never receive POST /exec when stdin is requested"
    );

    server.abort();
}

#[tokio::test]
async fn http_fleet_preserves_known_safe_400_and_501_refusals_but_redacts_tainted_ones() {
    let app = Router::new()
        .route(
            "/v1/capabilities",
            get(|| async {
                Json(CapabilitiesResponse {
                    version: "v1".into(),
                    features: vec!["exec".into(), CAPABILITY_EXEC_STDIN.into()],
                })
            }),
        )
        .route(
            "/v1/targets/safe-400/exec",
            post(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    Json(ApiErrorBody {
                        code: "invalid_argument".into(),
                        message: "stdin_base64 has to be valid base64 text.".into(),
                    }),
                )
            }),
        )
        .route(
            "/v1/targets/safe-501/exec",
            post(|| async {
                (
                    StatusCode::NOT_IMPLEMENTED,
                    Json(ApiErrorBody {
                        code: "unsupported".into(),
                        message: "this guesthouse-vm does not know 'stdin' yet, so nothing was run; upgrade Guesthouse to use it".into(),
                    }),
                )
            }),
        )
        .route(
            "/v1/targets/tainted-501/exec",
            post(|Json(req): Json<ExecRequest>| async move {
                let s = req.stdin.unwrap_or_default();
                (
                    StatusCode::NOT_IMPLEMENTED,
                    Json(ApiErrorBody {
                        code: "unsupported".into(),
                        message: format!(
                            "this guesthouse-vm does not know 'stdin' yet, so nothing was run; upgrade Guesthouse to use it ({s})"
                        ),
                    }),
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    let err_400 = backend
        .exec_target(
            "safe-400",
            ExecRequest {
                stdin: Some("hello".into()),
                ..base_exec()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_400, BackendError::InvalidInput(_)),
        "{err_400}"
    );
    assert!(
        err_400
            .to_string()
            .contains("stdin_base64 has to be valid base64 text."),
        "{err_400}"
    );

    let err_501 = backend
        .exec_target(
            "safe-501",
            ExecRequest {
                stdin: Some("hello".into()),
                ..base_exec()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_501, BackendError::NotSupported(_)),
        "{err_501}"
    );
    assert!(
        err_501.to_string().contains("upgrade Guesthouse to use it"),
        "{err_501}"
    );

    let err_tainted = backend
        .exec_target(
            "tainted-501",
            ExecRequest {
                stdin: Some("SECRET_MARKER_501".into()),
                ..base_exec()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_tainted, BackendError::NotSupported(_)),
        "{err_tainted}"
    );
    assert!(
        !err_tainted.to_string().contains("SECRET_MARKER_501"),
        "{err_tainted}"
    );
    assert!(
        err_tainted.to_string().contains("<redacted>"),
        "{err_tainted}"
    );

    server.abort();
}

#[tokio::test]
async fn http_fleet_incomplete_error_bodies_and_short_env_values_are_redacted() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = head.lines().next().unwrap_or("");
                if first_line.starts_with("GET /v1/capabilities ") {
                    let body = r#"{"version":"v1","features":["exec","exec_stdin"]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if first_line.contains("/v1/targets/short-cl-400/exec") {
                    let body = r#"{"code":"invalid_argument","message":"stdin_base64 has to be valid base64 text."}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len() + 200,
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if first_line.contains("/v1/targets/unterminated-chunk-501/exec") {
                    let body = r#"{"code":"unsupported","message":"this guesthouse-vm does not know 'stdin' yet, so nothing was run; upgrade Guesthouse to use it"}"#;
                    let resp = format!(
                        "HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if first_line.contains("/v1/targets/short-cl-env/exec") {
                    let body = "error: FAKE_TOK_123";
                    let resp = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len() + 100,
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if first_line.contains("/v1/targets/env-short-2b/exec") {
                    let body = r#"{"code":"invalid_argument","message":"value [qZ] was refused"}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if first_line.contains("/v1/targets/env-msg-2b/exec") {
                    let body = r#"{"exit_code":null,"error":"start_failed","duration_ms":3,"stdout":"kept-env-out","stderr":"","truncated":false,"message":"value [qZ] was refused"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    // 1. Premature close before Content-Length on 400 must NOT preserve known-safe message.
    let err_cl = backend
        .exec_target(
            "short-cl-400",
            ExecRequest {
                stdin: Some("hello".into()),
                ..base_exec()
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !err_cl.contains("stdin_base64 has to be valid base64 text."),
        "incomplete 400 body treated as complete: {err_cl}"
    );
    assert!(err_cl.contains("<redacted>"), "{err_cl}");

    // 2. Missing terminating HTTP chunk on 501 must NOT preserve known-safe message.
    let err_chunk = backend
        .exec_target(
            "unterminated-chunk-501",
            ExecRequest {
                stdin: Some("hello".into()),
                ..base_exec()
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !err_chunk.contains("upgrade Guesthouse"),
        "unterminated chunked 501 body treated as complete: {err_chunk}"
    );
    assert!(err_chunk.contains("<redacted>"), "{err_chunk}");

    // 3. Premature close with env (stdin omitted) must NOT leak partial prefix of env value.
    let err_env_trunc = backend
        .exec_target(
            "short-cl-env",
            ExecRequest {
                env: std::collections::BTreeMap::from([(
                    "TOK".into(),
                    "FAKE_TOK_123456789".into(),
                )]),
                ..base_exec()
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !err_env_trunc.contains("FAKE_TOK"),
        "leaked partial env value: {err_env_trunc}"
    );
    assert!(err_env_trunc.contains("<redacted>"), "{err_env_trunc}");

    // 4. Complete HTTP 400 and structured ExecResponse.message with 2-byte env value (stdin omitted).
    let err_2b = backend
        .exec_target(
            "env-short-2b",
            ExecRequest {
                env: std::collections::BTreeMap::from([("TOK".into(), "qZ".into())]),
                ..base_exec()
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(!err_2b.contains("qZ"), "leaked 2-byte env: {err_2b}");
    assert!(err_2b.contains("<redacted>"), "{err_2b}");

    let resp_2b = backend
        .exec_target(
            "env-msg-2b",
            ExecRequest {
                env: std::collections::BTreeMap::from([("TOK".into(), "qZ".into())]),
                ..base_exec()
            },
        )
        .await
        .unwrap();
    assert_eq!(resp_2b.stdout, "kept-env-out");
    let msg_2b = resp_2b.message.as_deref().unwrap();
    assert!(!msg_2b.contains("qZ"), "leaked 2-byte env in msg: {msg_2b}");
    assert!(msg_2b.contains("<redacted>"), "{msg_2b}");

    server.abort();
}

#[tokio::test]
async fn http_fleet_exec_with_stdin_accounts_for_capability_delay_in_deadline() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(250));
    let exec_posts = Arc::new(AtomicUsize::new(0));
    let last_req = Arc::new(Mutex::new(None::<Value>));

    let app = Router::new()
        .route(
            "/v1/capabilities",
            get({
                let delay_ms = delay_ms.clone();
                move || {
                    let delay_ms = delay_ms.clone();
                    async move {
                        let d = delay_ms.load(Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(d)).await;
                        Json(CapabilitiesResponse {
                            version: "v1".into(),
                            features: vec!["exec".into(), CAPABILITY_EXEC_STDIN.into()],
                        })
                    }
                }
            }),
        )
        .route(
            "/v1/targets/{id}/exec",
            post({
                let exec_posts = exec_posts.clone();
                let last_req = last_req.clone();
                move |Json(body): Json<Value>| {
                    let exec_posts = exec_posts.clone();
                    let last_req = last_req.clone();
                    async move {
                        exec_posts.fetch_add(1, Ordering::SeqCst);
                        *last_req.lock().unwrap() = Some(body);
                        Json(ExecResponse {
                            exit_code: Some(0),
                            error: None,
                            duration_ms: 1,
                            stdout: "ok".into(),
                            stderr: String::new(),
                            truncated: false,
                            message: None,
                            killed_children: false,
                        })
                    }
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    // 1. Slow capability probe (250 ms) with timeout_ms=50 and no wait_ms must time out before
    //    dispatching POST /exec.
    let started = std::time::Instant::now();
    let err = backend
        .exec_target(
            "t1",
            ExecRequest {
                stdin: Some("hello".into()),
                timeout_ms: Some(50),
                wait_ms: None,
                ..base_exec()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Timeout(_)), "{err:?}");
    assert!(err.to_string().contains("nothing was started"), "{err}");
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "capability timeout overshot budget: {:?}",
        started.elapsed()
    );
    assert_eq!(
        exec_posts.load(Ordering::SeqCst),
        0,
        "expired budget must never dispatch POST /exec"
    );

    // 2. When capability probe completes within budget (80 ms of 250 ms), remaining timeout_ms
    //    sent on POST /exec is reduced accordingly.
    delay_ms.store(80, Ordering::SeqCst);
    let ok = backend
        .exec_target(
            "t1",
            ExecRequest {
                stdin: Some("hello".into()),
                timeout_ms: Some(250),
                wait_ms: None,
                ..base_exec()
            },
        )
        .await
        .unwrap();
    assert_eq!(ok.exit_code, Some(0));
    assert_eq!(exec_posts.load(Ordering::SeqCst), 1);
    let posted_timeout = last_req.lock().unwrap().as_ref().unwrap()["timeout_ms"]
        .as_u64()
        .unwrap();
    assert!(
        (1..=190).contains(&posted_timeout),
        "expected reduced timeout_ms after 80ms cap probe, got {posted_timeout}"
    );

    // 3. When wait_ms is set (200 ms) alongside timeout_ms (50 ms), 80 ms cap delay comes out of
    //    wait_ms first while preserving timeout_ms.
    let ok_wait = backend
        .exec_target(
            "t1",
            ExecRequest {
                stdin: Some("hello".into()),
                timeout_ms: Some(50),
                wait_ms: Some(200),
                ..base_exec()
            },
        )
        .await
        .unwrap();
    assert_eq!(ok_wait.exit_code, Some(0));
    let body = last_req.lock().unwrap().clone().unwrap();
    assert_eq!(body["timeout_ms"].as_u64(), Some(50));
    let posted_wait = body["wait_ms"].as_u64().unwrap();
    assert!(
        (1..=140).contains(&posted_wait),
        "expected reduced wait_ms after 80ms cap probe, got {posted_wait}"
    );

    // 4. Tight boundary: 47 ms capability delay + 128 KiB NUL stdin under a 50 ms budget must
    //    never dispatch POST /exec after the deadline has expired.
    delay_ms.store(47, Ordering::SeqCst);
    let nul_128k = "\0".repeat(MAX_EXEC_STDIN_BYTES);
    for _ in 0..4 {
        let before_posts = exec_posts.load(Ordering::SeqCst);
        let call_start = std::time::Instant::now();
        let res = backend
            .exec_target(
                "t1",
                ExecRequest {
                    stdin: Some(nul_128k.clone()),
                    timeout_ms: Some(50),
                    wait_ms: None,
                    ..base_exec()
                },
            )
            .await;
        match res {
            Err(BackendError::Timeout(_)) => {
                assert_eq!(
                    exec_posts.load(Ordering::SeqCst),
                    before_posts,
                    "expired pre-send deadline must never dispatch POST /exec"
                );
            }
            Ok(_) => {
                assert!(
                    call_start.elapsed() < Duration::from_millis(65),
                    "POST /exec succeeded well after 50ms budget: {:?}",
                    call_start.elapsed()
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }

    server.abort();
}

#[tokio::test]
async fn http_fleet_stalled_capability_response_bodies_preserve_timeout_classification() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mode = Arc::new(AtomicUsize::new(0));
    let exec_posts = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn({
        let mode = mode.clone();
        let exec_posts = exec_posts.clone();
        async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mode = mode.clone();
                let exec_posts = exec_posts.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let first = head.lines().next().unwrap_or("");
                    if first.starts_with("POST ") {
                        exec_posts.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    if mode.load(Ordering::SeqCst) == 0 {
                        // Send 200 headers immediately, then stall body past 50 ms budget.
                        let body = r#"{"version":"v1","features":["exec","exec_stdin"]}"#;
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        let _ = sock.write_all(body.as_bytes()).await;
                    } else {
                        // Send 500 headers immediately, then stall error body past 50 ms budget.
                        let hdr = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: 40\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        }
    });

    let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

    for (m, label) in [(0, "stalled-200-body"), (1, "stalled-500-body")] {
        mode.store(m, Ordering::SeqCst);
        let err = backend
            .exec_target(
                "t1",
                ExecRequest {
                    stdin: Some("hello".into()),
                    timeout_ms: Some(50),
                    wait_ms: None,
                    ..base_exec()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, BackendError::Timeout(_)),
            "{label}: expected Timeout, got {err:?}"
        );
        assert!(
            err.to_string().contains("nothing was started"),
            "{label}: {err}"
        );
    }
    assert_eq!(exec_posts.load(Ordering::SeqCst), 0);

    server.abort();
}
