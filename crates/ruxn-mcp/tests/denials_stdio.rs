//! End-to-end stdio denial tests against the compiled `ruxn-mcp` binary.
//!
//! Verifies path-traversal denials on `cp`, `admin: true` and opt-in refusals on `exec`,
//! clean MCP tool-result error framing (plain text with `isError: true`, no JSON-RPC error),
//! zero host-path/stderr leakage, and that pre-flight refusals never invoke `mcp-agent`.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};

struct StdioHarness {
    dir: tempfile::TempDir,
    agent_calls: PathBuf,
    agent_stdin: PathBuf,
    client: StdioClient,
}

struct StdioClient {
    process: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Drop for StdioClient {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl StdioClient {
    fn send_request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        writeln!(self.stdin, "{req}").unwrap();
        self.stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            let n = self.stdout.read_line(&mut line).unwrap();
            assert_ne!(n, 0, "ruxn-mcp exited before answering request {id}");
            let val: Value = serde_json::from_str(line.trim()).unwrap_or_else(|e| {
                panic!("ruxn-mcp emitted non-JSON line on stdout: {e}: {line:?}")
            });
            if val.get("id") == Some(&json!(id)) {
                return val;
            }
        }
    }

    fn send_notification(&mut self, method: &str, params: Value) {
        let note = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        writeln!(self.stdin, "{note}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        self.send_request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
    }
}

/// Write an executable script via a child process so the parent never holds the file open
/// for writing when exec'd (avoids ETXTBSY races).
fn write_exec_script(path: &Path, body: &str) {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
}

impl StdioHarness {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("secret-home-user");
        std::fs::create_dir_all(&home).unwrap();
        let agent_calls = dir.path().join("agent-calls.log");
        let agent_stdin = dir.path().join("agent-stdin.log");
        let mock_bin = dir.path().join("guesthouse-vm");

        let script = format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      cat <<'JSON'
[
  {{"id":"locked","name":"Locked","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":false,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}},
  {{"id":"uservm","name":"UserVM","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[{{"name":"in","mode":"read"}},{{"name":"out","mode":"write"}},{{"name":"rw","mode":"read_write"}}],"remote_view":null}},
  {{"id":"agentdeny","name":"AgentDeny","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":true,"mcp_folders":[{{"name":"rw","mode":"read_write"}}],"remote_view":null}},
  {{"id":"dyldvm","name":"DyldVM","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}},
  {{"id":"stderrvm","name":"StderrVM","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[{{"name":"rw","mode":"read_write"}}],"remote_view":null}}
]
JSON
      exit 0
    fi
    exit 1
    ;;
  mcp-agent)
    printf '%s\n' "$*" >> "{calls}"
    IFS= read -r line
    printf '%s\n' "$line" >> "{stdin}"
    case "$2" in
      dyldvm)
        printf '%s\n' 'dyld[4242]: Library not loaded: /Users/secretuser/Applications/Guesthouse.app/Contents/Helpers/libx.dylib' >&2
        exit 1
        ;;
      stderrvm)
        printf '%s\n' "mcp-agent: unknown machine 'SecretLab' owned by secretuser" >&2
        exit 1
        ;;
      agentdeny)
        case "$line" in
          *'"admin":true'*'"op":"exec"'*|*'"op":"exec"'*'"admin":true'*)
            printf '%s\n' '{{"ok":false,"code":"permission_denied","message":"admin exec is disabled on guest policy"}}'
            exit 0
            ;;
          *'"host_path":"link/secret.txt"'*)
            printf '%s\n' '{{"ok":false,"code":"permission_denied","message":"symlink escapes allowlisted folder"}}'
            exit 0
            ;;
          *'"host_path":"leak/secret.txt"'*)
            printf '%s\n' '{{"ok":false,"code":"permission_denied","message":"cannot open /Users/secretuser/Library/Application Support/Guesthouse/secret.txt"}}'
            exit 0
            ;;
          *'"host_path":"leak/custom.txt"'*)
            printf '%s\n' '{{"ok":false,"code":"permission_denied","message":"cannot open `/data/team/file.txt`"}}'
            exit 0
            ;;
          *'"host_path":"leak/unicode.txt"'*)
            printf '%s\n' '{{"ok":false,"code":"permission_denied","message":"cannot open /über/geheim.txt"}}'
            exit 0
            ;;
          *'"host_path":"%2e%2e%2fx"'*)
            printf '%s\n' '{{"ok":false,"code":"not_found","message":"host file does not exist"}}'
            exit 0
            ;;
        esac
        ;;
    esac
    printf '%s\n' '{{"ok":true,"result":{{"exit_code":0,"error":null,"duration_ms":1,"stdout":"ok","stderr":"","truncated":false}}}}'
    ;;
  *)
    exit 1
    ;;
esac
"#,
            calls = agent_calls.display(),
            stdin = agent_stdin.display(),
        );
        write_exec_script(&mock_bin, &script);

        let mut process = Command::new(env!("CARGO_BIN_EXE_ruxn-mcp"))
            .args(["--backend", "local", "--transport", "stdio"])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &home)
            .env("GUESTHOUSE_VM_BIN", &mock_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut client = StdioClient {
            stdin: process.stdin.take().unwrap(),
            stdout: BufReader::new(process.stdout.take().unwrap()),
            process,
            next_id: 1,
        };
        let init = client.send_request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "denials-stdio-test", "version": "1.0" },
            }),
        );
        assert!(init.get("error").is_none(), "initialize failed: {init}");
        assert!(init.get("result").is_some(), "missing init result: {init}");
        client.send_notification("notifications/initialized", json!({}));

        Self {
            dir,
            agent_calls,
            agent_stdin,
            client,
        }
    }

    fn assert_tool_error(&self, resp: &Value, expected_prefix: &str) -> String {
        assert!(
            resp.get("error").is_none(),
            "tool denial must return MCP tool result (isError: true), not JSON-RPC error: {resp}"
        );
        let result = resp
            .get("result")
            .unwrap_or_else(|| panic!("missing result object: {resp}"));
        assert_eq!(
            result.get("isError"),
            Some(&Value::Bool(true)),
            "expected isError=true: {resp}"
        );
        let content = result["content"]
            .as_array()
            .unwrap_or_else(|| panic!("missing content array: {resp}"));
        assert_eq!(content.len(), 1, "expected single text block: {resp}");
        assert_eq!(content[0]["type"], "text", "{resp}");
        let text = content[0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("missing text payload: {resp}"))
            .to_owned();
        assert!(
            text.starts_with(expected_prefix),
            "expected prefix {expected_prefix:?}, got {text:?}"
        );
        assert!(
            !text.contains("secret-home-user")
                && !text.contains(&self.dir.path().display().to_string()),
            "error text leaked host path: {text:?}"
        );
        text
    }

    fn agent_call_count(&self) -> usize {
        std::fs::read_to_string(&self.agent_calls)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
}

#[test]
fn stdio_cp_denies_path_traversal_allowlist_and_symlinks() {
    let mut h = StdioHarness::new();

    // 1. Path traversal, absolute paths, Darwin /System/Volumes/Data, and backslashes
    //    must be rejected pre-flight for both upload and download without spawning mcp-agent.
    let traversal_paths = [
        "../secret.txt",
        "sub/../../secret.txt",
        "/etc/passwd",
        "/System/Volumes/Data/etc/hosts",
        r"sub\escape.txt",
        r"C:\Windows\win.ini",
        "",
    ];
    for direction in ["upload", "download"] {
        for bad_path in traversal_paths {
            let resp = h.client.call_tool(
                "cp",
                json!({
                    "target_id": "uservm",
                    "direction": direction,
                    "folder": "rw",
                    "host_path": bad_path,
                    "guest_path": "/tmp/out.txt",
                }),
            );
            h.assert_tool_error(&resp, "invalid input:");
        }
    }

    // 2. Unallowlisted folder and direction mismatches must return forbidden pre-flight.
    for (folder, direction) in [
        ("not-allowlisted", "upload"),
        ("in", "download"),
        ("out", "upload"),
    ] {
        let resp = h.client.call_tool(
            "cp",
            json!({
                "target_id": "uservm",
                "direction": direction,
                "folder": folder,
                "host_path": "ok.txt",
                "guest_path": "/tmp/ok.txt",
            }),
        );
        h.assert_tool_error(&resp, "forbidden:");
    }
    assert_eq!(
        h.agent_call_count(),
        0,
        "pre-flight cp denials must never spawn mcp-agent"
    );

    // 3. Symlink escape refused by mcp-agent maps cleanly to forbidden plain text.
    let symlink_resp = h.client.call_tool(
        "cp",
        json!({
            "target_id": "agentdeny",
            "direction": "upload",
            "folder": "rw",
            "host_path": "link/secret.txt",
            "guest_path": "/tmp/secret.txt",
        }),
    );
    let msg = h.assert_tool_error(&symlink_resp, "forbidden:");
    assert!(msg.contains("symlink"), "{msg}");
    assert_eq!(h.agent_call_count(), 1);

    // 4. Structured agent error containing a host path must be scrubbed to a generic refusal.
    let leak_resp = h.client.call_tool(
        "cp",
        json!({
            "target_id": "agentdeny",
            "direction": "upload",
            "folder": "rw",
            "host_path": "leak/secret.txt",
            "guest_path": "/tmp/secret.txt",
        }),
    );
    let leak_msg = h.assert_tool_error(&leak_resp, "forbidden:");
    assert!(leak_msg.contains("ruxn-mcp's log"), "{leak_msg}");
    assert!(
        !leak_msg.contains("secretuser") && !leak_msg.contains("/Users/"),
        "structured agent error leaked host path: {leak_msg:?}"
    );
    let custom_leak_resp = h.client.call_tool(
        "cp",
        json!({
            "target_id": "agentdeny",
            "direction": "upload",
            "folder": "rw",
            "host_path": "leak/custom.txt",
            "guest_path": "/tmp/custom.txt",
        }),
    );
    let custom_leak_msg = h.assert_tool_error(&custom_leak_resp, "forbidden:");
    assert!(
        custom_leak_msg.contains("ruxn-mcp's log"),
        "{custom_leak_msg}"
    );
    assert!(
        !custom_leak_msg.contains("/data/team/file.txt") && !custom_leak_msg.contains("/data/"),
        "structured agent error leaked backtick-quoted Unix path: {custom_leak_msg:?}"
    );
    let unicode_leak_resp = h.client.call_tool(
        "cp",
        json!({
            "target_id": "agentdeny",
            "direction": "upload",
            "folder": "rw",
            "host_path": "leak/unicode.txt",
            "guest_path": "/tmp/unicode.txt",
        }),
    );
    let unicode_leak_msg = h.assert_tool_error(&unicode_leak_resp, "forbidden:");
    assert!(
        unicode_leak_msg.contains("ruxn-mcp's log"),
        "{unicode_leak_msg}"
    );
    assert!(
        !unicode_leak_msg.contains("über") && !unicode_leak_msg.contains("geheim"),
        "structured agent error leaked non-ASCII Unix path: {unicode_leak_msg:?}"
    );
    assert_eq!(h.agent_call_count(), 4);

    // 5. Percent-encoded text is NOT URL-decoded; passed literally to mcp-agent and treated as a normal path.
    let encoded_resp = h.client.call_tool(
        "cp",
        json!({
            "target_id": "agentdeny",
            "direction": "upload",
            "folder": "rw",
            "host_path": "%2e%2e%2fx",
            "guest_path": "/tmp/x",
        }),
    );
    h.assert_tool_error(&encoded_resp, "not found:");
    assert_eq!(h.agent_call_count(), 5);
    let stdin_lines: Vec<Value> = std::fs::read_to_string(&h.agent_stdin)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(stdin_lines[4]["host_path"], "%2e%2e%2fx");
}

#[test]
fn stdio_exec_denies_admin_and_opt_in_and_hides_dyld_stderr() {
    let mut h = StdioHarness::new();

    // 1. Exec disabled on VM -> forbidden before spawning mcp-agent.
    let locked_resp = h.client.call_tool(
        "exec",
        json!({
            "target_id": "locked",
            "command": "/bin/id",
        }),
    );
    let locked_text = h.assert_tool_error(&locked_resp, "forbidden:");
    assert!(locked_text.contains("allow-mcp-exec"), "{locked_text}");

    // 2. admin: true when allow_mcp_admin is false -> forbidden before spawning mcp-agent.
    let admin_resp = h.client.call_tool(
        "exec",
        json!({
            "target_id": "uservm",
            "command": "/bin/id",
            "admin": true,
        }),
    );
    let admin_text = h.assert_tool_error(&admin_resp, "forbidden:");
    assert!(admin_text.contains("allow-mcp-admin"), "{admin_text}");

    // 3. admin: true combined with desktop: true -> invalid input before spawning mcp-agent.
    let combo_resp = h.client.call_tool(
        "exec",
        json!({
            "target_id": "agentdeny",
            "command": "/bin/id",
            "admin": true,
            "desktop": true,
        }),
    );
    h.assert_tool_error(&combo_resp, "invalid input:");
    assert_eq!(
        h.agent_call_count(),
        0,
        "pre-flight exec denials must never spawn mcp-agent"
    );

    // 4. Agent-side permission_denied on admin: true -> forbidden plain text.
    let agent_admin_resp = h.client.call_tool(
        "exec",
        json!({
            "target_id": "agentdeny",
            "command": "/bin/id",
            "admin": true,
        }),
    );
    let agent_admin_text = h.assert_tool_error(&agent_admin_resp, "forbidden:");
    assert!(
        agent_admin_text.contains("admin exec"),
        "{agent_admin_text}"
    );
    assert_eq!(h.agent_call_count(), 1);

    // 5. Raw OS/dyld stderr and non-allowlisted prefixed stderr stay in ruxn-mcp's log.
    let dyld_resp = h.client.call_tool(
        "exec",
        json!({
            "target_id": "dyldvm",
            "command": "/bin/id",
        }),
    );
    let dyld_text = h.assert_tool_error(&dyld_resp, "provider error:");
    assert!(dyld_text.contains("ruxn-mcp's log"), "{dyld_text}");
    assert!(
        !dyld_text.contains("secretuser")
            && !dyld_text.contains("dyld")
            && !dyld_text.contains("Guesthouse.app"),
        "raw dyld stderr leaked host path: {dyld_text:?}"
    );

    let prefixed_resp = h.client.call_tool(
        "exec",
        json!({
            "target_id": "stderrvm",
            "command": "/bin/id",
        }),
    );
    let prefixed_text = h.assert_tool_error(&prefixed_resp, "provider error:");
    assert!(prefixed_text.contains("ruxn-mcp's log"), "{prefixed_text}");
    assert!(
        !prefixed_text.contains("SecretLab") && !prefixed_text.contains("secretuser"),
        "prefixed mcp-agent stderr leaked VM name or username: {prefixed_text:?}"
    );

    // Non-allowlisted prefixed stderr must also stay in ruxn-mcp's log during cp.
    let cp_prefixed_resp = h.client.call_tool(
        "cp",
        json!({
            "target_id": "stderrvm",
            "direction": "upload",
            "folder": "rw",
            "host_path": "ok.txt",
            "guest_path": "/tmp/ok.txt",
        }),
    );
    let cp_prefixed_text = h.assert_tool_error(&cp_prefixed_resp, "provider error:");
    assert!(
        cp_prefixed_text.contains("ruxn-mcp's log"),
        "{cp_prefixed_text}"
    );
    assert!(
        !cp_prefixed_text.contains("SecretLab") && !cp_prefixed_text.contains("secretuser"),
        "cp prefixed mcp-agent stderr leaked VM name or username: {cp_prefixed_text:?}"
    );

    // 6. On macOS local backend, tools/list omits gpu_share and direct calls return NotSupported.
    #[cfg(target_os = "macos")]
    {
        let listed = h.client.send_request("tools/list", json!({}));
        let names: Vec<&str> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(
            !names.contains(&"gpu_share"),
            "macOS local tools/list must omit gpu_share: {names:?}"
        );
        let direct_share = h.client.call_tool("gpu_share", json!({}));
        h.assert_tool_error(&direct_share, "not supported:");
    }
}
