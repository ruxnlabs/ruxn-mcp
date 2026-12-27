#![cfg(windows)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::windows::named_pipe::ServerOptions;

fn unique_pipe(tag: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(r"\\.\pipe\ruxn-e2e-{tag}-{}-{nanos}", std::process::id())
}

#[tokio::test]
async fn ruxn_mcp_stdio_drives_windows_pipe_and_gating_end_to_end() {
    let ctl_pipe = unique_pipe("ctl");
    let scr_pipe = unique_pipe("scr");

    let ctl_pipe_srv = ctl_pipe.clone();
    let scr_pipe_for_ctl = scr_pipe.clone();
    tokio::spawn(async move {
        loop {
            let server = match ServerOptions::new().create(&ctl_pipe_srv) {
                Ok(s) => s,
                Err(_) => break,
            };
            if server.connect().await.is_err() {
                break;
            }
            let reply_pipe = scr_pipe_for_ctl.clone();
            tokio::spawn(async move {
                let (r, mut w) = tokio::io::split(server);
                let mut reader = TokioBufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let req: Value = serde_json::from_str(&line).unwrap_or_default();
                    let resp = match req["ask"].as_str().unwrap_or("") {
                        "status" => json!({
                            "answer": "status",
                            "protocol": 2,
                            "machines": [
                                {"name": "lab-win", "system": "windows", "state": "running", "allow_mcp": true, "remote_view": true, "remote_port": 7792},
                                {"name": "locked-win", "system": "windows", "state": "running", "allow_mcp": false, "remote_view": true, "remote_port": 7793}
                            ],
                            "cards": []
                        }),
                        "mcp_screen" => json!({"answer": "mcp_screen", "pipe": reply_pipe}),
                        "remote_view" => json!({
                            "answer": "share",
                            "info": {
                                "machine": "lab-win",
                                "state": "listening",
                                "port": 7792,
                                "fingerprint": "deadbeef1234",
                                "pairing": true
                            }
                        }),
                        "share" => json!({
                            "answer": "share",
                            "info": {
                                "machine": "lab-win",
                                "state": "listening",
                                "port": 7792,
                                "fingerprint": "deadbeef1234",
                                "pairing": true
                            }
                        }),
                        "pair_close" => json!({
                            "answer": "share",
                            "info": {
                                "machine": "lab-win",
                                "state": "listening",
                                "port": 7792,
                                "fingerprint": "deadbeef1234",
                                "pairing": false,
                                "closed_reason": "asked"
                            }
                        }),
                        _ => json!({"answer": "refused", "reason": "unexpected"}),
                    };
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let _ = w.write_all(&out).await;
                    let _ = w.flush().await;
                }
            });
        }
    });

    let scr_pipe_srv = scr_pipe.clone();
    tokio::spawn(async move {
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&scr_pipe_srv)
            .unwrap();
        if server.connect().await.is_ok() {
            let (r, mut w) = tokio::io::split(server);
            let mut reader = TokioBufReader::new(r);
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let req: Value = serde_json::from_str(&line).unwrap();
                let id = req["id"].as_u64().unwrap_or(0);
                let resp = match req["op"].as_str().unwrap_or("") {
                    "connect" => json!({"id": id, "ok": true, "width": 800, "height": 600}),
                    "screenshot" => {
                        let b64 = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG-MOCK");
                        json!({
                            "id": id,
                            "ok": true,
                            "format": "png",
                            "width": 800,
                            "height": 600,
                            "frame_number": 1,
                            "capture_us": 42,
                            "data": b64
                        })
                    }
                    "input" => json!({"id": id, "ok": true, "dispatched": 1}),
                    "clipboard" => json!({"id": id, "ok": true}),
                    "disconnect" => {
                        let mut out = serde_json::to_vec(&json!({"id": id, "ok": true})).unwrap();
                        out.push(b'\n');
                        let _ = w.write_all(&out).await;
                        break;
                    }
                    _ => json!({"id": id, "ok": true}),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                let _ = w.write_all(&out).await;
                let _ = w.flush().await;
                line.clear();
            }
        }
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let child = tokio::task::spawn_blocking(move || {
        let mut proc = Command::new(env!("CARGO_BIN_EXE_ruxn-mcp"))
            .args(["--transport", "stdio", "--backend", "local"])
            .env("GUESTHOUSE_PIPE", &ctl_pipe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn ruxn-mcp");

        let mut stdin = proc.stdin.take().unwrap();
        let mut stdout = BufReader::new(proc.stdout.take().unwrap());

        let reqs = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_targets","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"screenshot","arguments":{"target_id":"lab-win","format":"png"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"act","arguments":{"target_id":"lab-win","coord_space":"pixels","actions":[{"type":"key","key":"enter"}]}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"screenshot","arguments":{"target_id":"locked-win","format":"png"}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"clipboard","arguments":{"target_id":"lab-win","text":"hello windows"}}}),
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"human_takeover","arguments":{"target_id":"lab-win"}}}),
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"pair_device","arguments":{"target_id":"lab-win","open_seconds":60}}}),
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"human_takeover","arguments":{"target_id":"locked-win"}}}),
            json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"pair_device","arguments":{"target_id":"locked-win","open_seconds":60}}}),
        ];
        for req in &reqs {
            writeln!(stdin, "{req}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            let resp: Value = serde_json::from_str(&line).unwrap();
            match resp["id"].as_u64().unwrap() {
                1 => assert_eq!(resp["result"]["serverInfo"]["name"], "ruxn-mcp"),
                2 => assert!(resp["result"]["tools"].as_array().unwrap().len() >= 10),
                3 => {
                    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
                    assert!(text.contains("lab-win"), "missing allowed VM: {text}");
                    assert!(!text.contains("locked-win"), "leaked locked VM: {text}");
                }
                4 => {
                    assert_eq!(resp["result"]["isError"], false);
                    assert_eq!(resp["result"]["content"][0]["type"], "image");
                }
                5 => {
                    assert_eq!(resp["result"]["isError"], false);
                    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
                    assert!(text.contains("\"dispatched\": 1"), "unexpected act: {text}");
                }
                6 => {
                    assert_eq!(resp["result"]["isError"], true);
                    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
                    assert!(text.contains("Allow MCP control"), "unexpected denial: {text}");
                }
                7 => {
                    assert_eq!(resp["result"]["isError"], false);
                }
                8 => {
                    assert_eq!(resp["result"]["isError"], false);
                    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
                    assert!(text.contains("deadbeef1234"), "missing fingerprint: {text}");
                    assert!(text.contains("7792"), "missing port: {text}");
                }
                9 => {
                    assert_eq!(resp["result"]["isError"], false);
                    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
                    assert!(text.contains("approve_url"), "missing approve_url: {text}");
                    assert!(text.contains("deadbeef1234"), "missing fingerprint in pair_device: {text}");
                }
                10 | 11 => {
                    assert_eq!(resp["result"]["isError"], true);
                    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
                    assert!(text.contains("Allow MCP control"), "unexpected denial: {text}");
                }
                other => panic!("unexpected id {other}"),
            }
        }
        drop(stdin);
        let status = proc.wait().unwrap();
        assert!(status.success());
    })
    .await;
    child.unwrap();
}
