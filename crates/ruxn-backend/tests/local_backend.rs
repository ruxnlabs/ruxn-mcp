#[cfg(unix)]
mod common;

#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
#[cfg(unix)]
use ruxn_api::{CpDirection, CpRequest, CreateTargetRequest, ExecErrorKind, ExecRequest};
use ruxn_api::{
    McpFolderMode, McpFolderSummary, PowerAction, StreamMode, StreamTokenRequest, TargetKind,
    TargetState,
};
use ruxn_backend::providers::guesthouse::GuesthouseProvider;
use ruxn_backend::providers::guesthouse_parse::{
    GuesthouseMachineMeta, parse_list_json_output, parse_share_output, parse_snapshots_json_output,
    parse_snapshots_output, read_machine_meta,
};
use ruxn_backend::providers::guesthouse_windows::{
    ControlPipeTransport, WindowsGuesthouseProvider,
};
use ruxn_backend::providers::remoteman::RemotemanProvider;
use ruxn_backend::{Backend, BackendError, BackendResult, LocalBackend};

#[cfg(unix)]
use common::write_program;

#[cfg(unix)]
fn write_mock_guesthouse_vm(bin: &Path, log_file: &Path) {
    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
case "$1" in
  list)
    printf '%s\n' "Windows 11  win-11  windows  Running"
    printf '%s\n' "Ubuntu Dev  ubu-1   linux    Off"
    ;;
  snapshots)
    printf '%s\n' "3 December 2026, 12:00: clean [snap-1]"
    ;;
  share)
    printf '%s\n' "RTX 5090"
    printf '%s\n' "  Whole card: 25% GPU, 4 GiB / 32 GiB"
    printf '%s\n' "  Windows 11: 25% GPU, 4 GiB"
    ;;
  *)
    printf '%s\n' "ok $1"
    ;;
esac
"#,
        log = log_file.display()
    );
    write_program(bin, &script);
}

#[cfg(unix)]
#[tokio::test]
async fn local_backend_discovers_providers() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // 1. Remoteman state dir (Apple computers.json + Linux viewer-computers + client/hosts + hosts.json)
    let rm_state = root.join("rm-state");
    std::fs::create_dir_all(rm_state.join("client/hosts")).unwrap();
    std::fs::write(
        rm_state.join("computers.json"),
        r#"[{"name":"Studio Mini","address":"mini.local:7791","os":"macos","fingerprint":"fpmini","placement":"extend"}]"#,
    )
    .unwrap();
    let hosts_json = root.join("hosts.json");
    std::fs::write(
        &hosts_json,
        r#"{"hosts":[{"id":"bench-win","name":"Bench Win","addr":"10.0.0.50:7791","os":"windows"}]}"#,
    )
    .unwrap();
    std::fs::write(rm_state.join("client/hosts/10.0.0.50_7791"), "fpbench\n").unwrap();

    // 2. Guesthouse machines metadata + mock guesthouse-vm CLI
    let machines_dir = root.join("machines");
    std::fs::create_dir_all(machines_dir.join("win-11/remote-view/host")).unwrap();
    std::fs::write(
        machines_dir.join("win-11/machine.json"),
        r#"{"name":"Windows 11","kind":"windows","allow_mcp":true,"allow_remote_view":true,"remote_port":7792}"#,
    )
    .unwrap();
    std::fs::write(
        machines_dir.join("win-11/remote-view/host/cert.der"),
        b"dummy-der-cert",
    )
    .unwrap();

    let mock_bin = root.join("guesthouse-vm");
    let log_file = root.join("cli.log");
    write_mock_guesthouse_vm(&mock_bin, &log_file);

    let fake_ctl = root.join("remoteman-ctl");
    std::fs::write(&fake_ctl, "#!/bin/sh\nexit 0\n").unwrap();

    let backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin.clone()), Some(machines_dir)),
        RemotemanProvider::with_paths(rm_state, hosts_json),
        Some(fake_ctl),
        Duration::from_millis(50),
    );

    let targets = backend.list_targets().await.unwrap();
    let win = targets.iter().find(|t| t.id == "win-11").unwrap();
    assert!(win.capabilities.contains(&"lifecycle".to_owned()));
    assert!(win.capabilities.contains(&"observe".to_owned()));
    assert!(
        targets
            .iter()
            .any(|t| t.id == "studio-mini" && t.kind == TargetKind::Host)
    );
    assert!(
        targets
            .iter()
            .any(|t| t.id == "bench-win" && t.kind == TargetKind::Host)
    );

    // Human takeover URI on auto-linked VM
    let tok = backend
        .stream_token(
            "win-11",
            StreamTokenRequest {
                mode: StreamMode::Control,
            },
        )
        .await
        .unwrap();
    assert!(tok.remoteman_uri.starts_with("remoteman://pair?v=0&"));
    assert!(tok.remoteman_uri.contains("127.0.0.1%3A7792"));
    assert!(tok.fingerprint.is_some());

    // Fleet-only fields return NotSupported
    let err = backend
        .create_target(CreateTargetRequest {
            from: "win-11".into(),
            name: None,
            throwaway: true,
            delete_on_stop: true,
            ttl_seconds: None,
            cores: None,
            ram_gib: None,
            vram_gib: None,
            display: None,
            network_policy: Some(serde_json::json!({"egress":"deny"})),
            warm_pool: None,
            relay_token: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::NotSupported(_)));

    // Snapshots + gpu_share
    assert_eq!(
        backend.list_snapshots("win-11").await.unwrap()[0].name,
        "clean"
    );
    #[cfg(target_os = "macos")]
    {
        assert!(!win.capabilities.iter().any(|c| c == "gpu_share"));
        assert!(
            !backend
                .capabilities()
                .await
                .unwrap()
                .features
                .iter()
                .any(|f| f == "gpu_share")
        );
        assert!(matches!(
            backend.gpu_share().await,
            Err(BackendError::NotSupported(_))
        ));
    }
    #[cfg(not(target_os = "macos"))]
    {
        let share = backend.gpu_share().await.unwrap();
        assert_eq!(share.cards[0].name, "RTX 5090");
    }

    // What a copy and its ttl_seconds do is in tests/guard.rs.
    backend
        .power_target("win-11", PowerAction::Start)
        .await
        .unwrap();
    let logged = std::fs::read_to_string(&log_file).unwrap();
    assert!(logged.contains("start win-11"));
}

#[cfg(unix)]
#[tokio::test]
async fn relay_fields_flow_to_stream_token_and_remoteman_ctl_connect() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let rm_state = root.join("rm-state");
    std::fs::create_dir_all(&rm_state).unwrap();
    let hosts_json = root.join("hosts.json");
    std::fs::write(
        &hosts_json,
        r#"{"hosts":[{"id":"wan-box","name":"WAN Box","addr":"127.0.0.1:1","fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","relay":"127.0.0.1:3478","relay_token":"s3cr3t","relay_tls":"127.0.0.1:4443","relay_tls_fp":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}"#,
    )
    .unwrap();

    let ctl_log = root.join("ctl-stdin.log");
    let fake_ctl = root.join("remoteman-ctl");
    write_program(
        &fake_ctl,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "{log}"
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  printf '{{"id":%s,"ok":true,"connected":true}}\n' "${{id:-1}}"
done
"#,
            log = ctl_log.display()
        ),
    );

    let backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(None, None),
        RemotemanProvider::with_paths(rm_state, hosts_json),
        Some(fake_ctl),
        Duration::from_secs(60),
    );

    let tok = backend
        .stream_token(
            "wan-box",
            StreamTokenRequest {
                mode: StreamMode::Control,
            },
        )
        .await
        .unwrap();
    assert_eq!(tok.relay_url.as_deref(), Some("127.0.0.1:3478"));
    assert!(tok.remoteman_uri.contains("&relay=127.0.0.1%3A3478"));
    assert!(!tok.remoteman_uri.contains("s3cr3t"));

    let _ = backend
        .input(
            "wan-box",
            ruxn_api::InputRequest {
                coord_space: ruxn_api::CoordSpace::Normalized,
                actions: vec![ruxn_api::InputAction::WaitMs { ms: 1 }],
            },
        )
        .await
        .unwrap();

    let logged = std::fs::read_to_string(&ctl_log).unwrap();
    let first_line = logged.lines().next().unwrap();
    let val: serde_json::Value = serde_json::from_str(first_line).unwrap();
    assert_eq!(val["op"], "connect");
    assert_eq!(val["relay"], "127.0.0.1:3478");
    assert_eq!(val["relay_token"], "s3cr3t");
    assert_eq!(val["relay_tls"], "127.0.0.1:4443");
    assert_eq!(
        val["relay_tls_fp"],
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
}

struct MockWinControl;

#[async_trait]
impl ControlPipeTransport for MockWinControl {
    fn pipe_label(&self) -> String {
        "mock-win".into()
    }

    async fn ask(&self, req: serde_json::Value) -> BackendResult<serde_json::Value> {
        match req["ask"].as_str().unwrap_or("") {
            "status" => Ok(serde_json::json!({
                "answer": "status",
                "protocol": 2,
                "machines": [
                    {"name": "win-ok", "system": "windows", "state": "running", "allow_mcp": true},
                    {"name": "win-off", "system": "windows", "state": "running", "allow_mcp": false}
                ],
                "cards": []
            })),
            "start" => Ok(serde_json::json!({"answer": "ok"})),
            _ => Ok(serde_json::json!({"answer": "refused", "reason": "mock refusal"})),
        }
    }
}

#[tokio::test]
async fn allow_mcp_gates_listing_and_direct_control() {
    let tmp = tempfile::tempdir().unwrap();
    let backend = LocalBackend::with_all_providers(
        GuesthouseProvider::with_paths(None, None),
        WindowsGuesthouseProvider::with_transport(Arc::new(MockWinControl)),
        RemotemanProvider::with_paths(tmp.path().join("rm"), tmp.path().join("hosts.json")),
        None,
        Duration::from_secs(60),
    );
    let targets = backend.list_targets().await.unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].name, "win-ok");
    assert!(targets[0].capabilities.iter().any(|c| c == "observe"));

    let denied = backend
        .power_target("win-off", PowerAction::Start)
        .await
        .unwrap_err();
    assert!(matches!(denied, BackendError::Conflict(_)));
}

#[tokio::test]
async fn windows_human_takeover_and_pairing_respect_allow_mcp_and_share_state() {
    struct MockWinShare {
        state: &'static str,
        seen: tokio::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl ControlPipeTransport for MockWinShare {
        fn pipe_label(&self) -> String {
            "mock-win-share".into()
        }

        async fn ask(&self, req: serde_json::Value) -> BackendResult<serde_json::Value> {
            let ask = req["ask"].as_str().unwrap_or("").to_owned();
            self.seen.lock().await.push(ask.clone());
            match ask.as_str() {
                "status" => Ok(serde_json::json!({
                    "answer": "status",
                    "protocol": 2,
                    "machines": [
                        {"name": "win-ok", "system": "windows", "state": "running", "allow_mcp": true, "remote_view": true, "remote_port": 7792},
                        {"name": "win-off", "system": "windows", "state": "running", "allow_mcp": false, "remote_view": true, "remote_port": 7793}
                    ],
                    "cards": []
                })),
                "remote_view" => Ok(serde_json::json!({
                    "answer": "share",
                    "info": {
                        "machine": "win-ok",
                        "state": self.state,
                        "port": 7792,
                        "fingerprint": "deadbeef1234",
                        "pairing": false,
                        "reason": (self.state == "failed").then_some("the port is taken")
                    }
                })),
                "share" => Ok(serde_json::json!({
                    "answer": "share",
                    "info": {
                        "machine": "win-ok",
                        "state": "listening",
                        "port": 7792,
                        "fingerprint": "deadbeef1234",
                        "pairing": true
                    }
                })),
                "pair_close" => Ok(serde_json::json!({
                    "answer": "share",
                    "info": {"pairing": false, "closed_reason": "asked"}
                })),
                _ => Ok(serde_json::json!({"answer": "refused", "reason": "unexpected"})),
            }
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let pipe = Arc::new(MockWinShare {
        state: "listening",
        seen: tokio::sync::Mutex::default(),
    });
    let backend = LocalBackend::with_all_providers(
        GuesthouseProvider::with_paths(None, None),
        WindowsGuesthouseProvider::with_transport(pipe.clone()),
        RemotemanProvider::with_paths(tmp.path().join("rm"), tmp.path().join("hosts.json")),
        None,
        Duration::from_secs(60),
    );

    // Without remoteman-ctl, both capabilities() and list_targets() still expose stream_token.
    let caps = backend.capabilities().await.unwrap();
    assert!(caps.features.iter().any(|c| c == "stream_token"));
    let targets = backend.list_targets().await.unwrap();
    assert_eq!(targets.len(), 1);
    assert!(targets[0].capabilities.iter().any(|c| c == "stream_token"));

    // Allowed VM enriches fingerprint and port.
    let tok = backend
        .stream_token(
            "win-ok",
            StreamTokenRequest {
                mode: StreamMode::Control,
            },
        )
        .await
        .unwrap();
    assert_eq!(tok.fingerprint.as_deref(), Some("deadbeef1234"));
    assert!(tok.remoteman_uri.contains("fp=deadbeef1234"));
    assert!(tok.remoteman_uri.contains("7792"));

    // Denied VM is refused for both human_takeover and open_pairing.
    let denied_tok = backend
        .stream_token(
            "win-off",
            StreamTokenRequest {
                mode: StreamMode::Control,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(denied_tok, BackendError::Conflict(_)));
    let denied_pair = backend.open_pairing("win-off", 60).await.err().unwrap();
    assert!(matches!(denied_pair, BackendError::Conflict(_)));

    // Opening pairing on Windows works over the pipe without an extra remote_view call.
    pipe.seen.lock().await.clear();
    let pairing = backend.open_pairing("win-ok", 60).await.unwrap();
    assert!(pairing.now().open);
    let seen = pipe.seen.lock().await.clone();
    assert!(seen.contains(&"share".to_owned()));
    assert!(!seen.contains(&"remote_view".to_owned()));
    drop(pairing);

    // Failed remote_view state is surfaced instead of handing out a dead link.
    let failed_backend = LocalBackend::with_all_providers(
        GuesthouseProvider::with_paths(None, None),
        WindowsGuesthouseProvider::with_transport(Arc::new(MockWinShare {
            state: "failed",
            seen: tokio::sync::Mutex::default(),
        })),
        RemotemanProvider::with_paths(tmp.path().join("rm"), tmp.path().join("hosts.json")),
        None,
        Duration::from_secs(60),
    );
    let err = failed_backend
        .stream_token(
            "win-ok",
            StreamTokenRequest {
                mode: StreamMode::Control,
            },
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("the port is taken"), "{err}");
}

#[test]
fn parses_guesthouse_vm_list_json_with_consent_flags() {
    let json = r#"[
        {"id":"ubu","name":"Ubuntu","os":"linux","running":true,"allow_mcp":true,"remote_view":null},
        {"id":"sec","name":"Secret","os":"windows","running":true,"allow_mcp":false,"remote_view":{"port":7792}}
    ]"#;
    let parsed = parse_list_json_output(json, &Default::default()).unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(parsed[0].allow_mcp);
    assert_eq!(parsed[0].target.kind, TargetKind::Linux);
    assert_eq!(parsed[0].target.state, TargetState::Running);
    assert!(!parsed[1].allow_mcp);
    assert_eq!(
        parsed[1].endpoint.as_ref().map(|e| e.addr.as_str()),
        Some("127.0.0.1:7792")
    );
}

#[test]
fn parse_list_json_never_escalates_from_meta_and_discards_host_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let vm_dir = tmp.path().join("work");
    std::fs::create_dir_all(&vm_dir).unwrap();
    std::fs::write(
        vm_dir.join("machine.json"),
        r#"{
            "name":"Work",
            "kind":"linux",
            "allow_mcp":true,
            "allow_mcp_exec":true,
            "allow_mcp_admin":true,
            "mcp_folders":[{"name":"in","path":"/home/secret/in","mode":"read_write","hidden":true}]
        }"#,
    )
    .unwrap();

    let meta = read_machine_meta("work", &vm_dir).unwrap();
    assert!(meta.allow_mcp);
    assert!(meta.allow_mcp_exec);
    assert!(meta.allow_mcp_admin);
    assert_eq!(
        meta.mcp_folders,
        vec![McpFolderSummary {
            name: "in".into(),
            mode: McpFolderMode::ReadWrite,
            hidden: true,
        }]
    );

    let mut meta_map = std::collections::BTreeMap::new();
    meta_map.insert("work".to_owned(), meta);

    // Explicit false / empty in CLI JSON MUST NOT be escalated via OR with machine.json.
    let cli_denied = r#"[{
        "id":"work",
        "name":"Work",
        "os":"linux",
        "running":true,
        "allow_mcp":true,
        "allow_mcp_exec":false,
        "allow_mcp_admin":false,
        "mcp_folders":[],
        "remote_view":null
    }]"#;
    let parsed = parse_list_json_output(cli_denied, &meta_map).unwrap();
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].allow_mcp);
    assert!(!parsed[0].allow_mcp_exec);
    assert!(!parsed[0].allow_mcp_admin);
    assert!(parsed[0].mcp_folders.is_empty());
    assert!(parsed[0].target.mcp_folders.is_empty());

    // Omitted fields in older CLI JSON fall back to machine.json, still never exposing paths.
    let cli_legacy = r#"[{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"remote_view":null}]"#;
    let legacy = parse_list_json_output(cli_legacy, &meta_map).unwrap();
    assert!(legacy[0].allow_mcp_exec);
    assert!(legacy[0].allow_mcp_admin);
    assert_eq!(legacy[0].mcp_folders.len(), 1);
    let target_json = serde_json::to_string(&legacy[0].target).unwrap();
    assert!(!target_json.contains("/home/secret/in"), "{target_json}");

    // Explicit allow_mcp=false in CLI JSON also overrides stale meta.
    let cli_mcp_off = r#"[{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":false,"remote_view":null}]"#;
    let off = parse_list_json_output(cli_mcp_off, &meta_map).unwrap();
    assert!(!off[0].allow_mcp);
    let _ = GuesthouseMachineMeta {
        id: "x".into(),
        name: "x".into(),
        kind: TargetKind::Linux,
        allow_mcp: false,
        allow_mcp_exec: false,
        allow_mcp_admin: false,
        allow_mcp_lens: None,
        mcp_folders: vec![],
        remote_view_port: None,
        remote_view_fingerprint: None,
    };
}

#[cfg(unix)]
fn write_exec_script(path: &Path, body: &str) {
    write_program(path, body);
}

#[cfg(unix)]
#[tokio::test]
async fn exec_and_cp_permission_matrix_capabilities_and_windows_host_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let agent_calls = root.join("agent-calls.log");
    let agent_stdin = root.join("agent-stdin.log");
    let mock_bin = root.join("guesthouse-vm");
    write_exec_script(
        &mock_bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      cat <<'JSON'
[
  {{"id":"locked","name":"Locked","os":"linux","running":true,"allow_mcp":false,"allow_mcp_exec":true,"allow_mcp_admin":true,"mcp_folders":[{{"name":"rw","mode":"read_write"}}],"remote_view":null}},
  {{"id":"noexec","name":"NoExec","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":false,"allow_mcp_admin":true,"mcp_folders":[{{"name":"in","mode":"read"}}],"remote_view":null}},
  {{"id":"uservm","name":"UserVM","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[{{"name":"in","mode":"read"}},{{"name":"out","mode":"write"}}],"remote_view":null}},
  {{"id":"adminvm","name":"AdminVM","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":true,"mcp_folders":[{{"name":"rw","mode":"read_write"}}],"remote_view":null}}
]
JSON
    fi
    ;;
  mcp-agent)
    printf '%s\n' "$*" >> "{calls}"
    IFS= read -r line
    printf '%s\n' "$line" >> "{stdin}"
    case "$line" in
      *'"op":"exec"'*)
        printf '%s\n' '{{"ok":true,"result":{{"exit_code":0,"error":null,"duration_ms":7,"stdout":"hello\n","stderr":"","truncated":false}}}}'
        ;;
      *'"op":"cp_in"'*)
        printf '%s\n' '{{"ok":true,"result":{{"bytes":512,"error":null,"files":1}}}}'
        ;;
      *'"op":"cp_out"'*)
        printf '%s\n' '{{"ok":true,"result":{{"bytes":1024,"error":null}}}}'
        ;;
      *)
        printf '%s\n' '{{"ok":false,"code":"invalid_argument","message":"unknown op"}}'
        ;;
    esac
    ;;
  *)
    exit 1
    ;;
esac
"#,
            calls = agent_calls.display(),
            stdin = agent_stdin.display(),
        ),
    );

    let hosts_json = root.join("hosts.json");
    std::fs::write(
        &hosts_json,
        r#"{"hosts":[{"id":"phys-1","name":"Physical","addr":"10.0.0.9:7791","os":"linux"}]}"#,
    )
    .unwrap();

    let backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(root.join("rm"), hosts_json),
        None,
        Duration::from_secs(60),
    );

    let caps = backend.capabilities().await.unwrap();
    assert!(caps.features.iter().any(|c| c == "exec"));
    assert!(caps.features.iter().any(|c| c == "cp"));

    let targets = backend.list_targets().await.unwrap();
    assert!(!targets.iter().any(|t| t.id == "locked"));

    let noexec = targets.iter().find(|t| t.id == "noexec").unwrap();
    assert!(!noexec.capabilities.iter().any(|c| c == "exec"));
    assert!(!noexec.capabilities.iter().any(|c| c == "exec_admin"));
    assert!(noexec.capabilities.iter().any(|c| c == "cp_upload"));
    assert!(!noexec.capabilities.iter().any(|c| c == "cp_download"));

    let uservm = targets.iter().find(|t| t.id == "uservm").unwrap();
    assert!(uservm.capabilities.iter().any(|c| c == "exec"));
    assert!(!uservm.capabilities.iter().any(|c| c == "exec_admin"));
    assert!(uservm.capabilities.iter().any(|c| c == "cp_upload"));
    assert!(uservm.capabilities.iter().any(|c| c == "cp_download"));
    assert_eq!(uservm.mcp_folders.len(), 2);

    let adminvm = targets.iter().find(|t| t.id == "adminvm").unwrap();
    assert!(adminvm.capabilities.iter().any(|c| c == "exec"));
    assert!(adminvm.capabilities.iter().any(|c| c == "exec_admin"));
    assert!(adminvm.capabilities.iter().any(|c| c == "cp_upload"));
    assert!(adminvm.capabilities.iter().any(|c| c == "cp_download"));

    let simple_exec = |admin: bool| ExecRequest {
        command: "/bin/echo".into(),
        args: vec!["hi".into()],
        cwd: None,
        env: Default::default(),
        admin,
        desktop: false,
        stdin: None,
        stdin_base64: None,
        timeout_ms: Some(5000),
        wait_ms: None,
    };

    // Permission matrix denials MUST happen before spawning mcp-agent.
    assert!(matches!(
        backend
            .exec_target("locked", simple_exec(false))
            .await
            .unwrap_err(),
        BackendError::Conflict(_)
    ));
    assert!(matches!(
        backend
            .exec_target("noexec", simple_exec(false))
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        backend
            .exec_target("uservm", simple_exec(true))
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        backend
            .exec_target("phys-1", simple_exec(false))
            .await
            .unwrap_err(),
        BackendError::NotSupported(_)
    ));
    assert!(matches!(
        backend
            .exec_target("does-not-exist", simple_exec(false))
            .await
            .unwrap_err(),
        BackendError::NotFound(_)
    ));

    // cp folder allowlist & direction checks
    let cp_req = |dir: CpDirection, folder: &str| CpRequest {
        direction: dir,
        folder: folder.into(),
        host_path: "sub/a.txt".into(),
        guest_path: "/tmp/a.txt".into(),
        recursive: false,
        timeout_ms: Some(5000),
        wait_ms: None,
    };
    assert!(matches!(
        backend
            .cp_target("uservm", cp_req(CpDirection::Upload, "missing"))
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        backend
            .cp_target("uservm", cp_req(CpDirection::Upload, "out"))
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        backend
            .cp_target("uservm", cp_req(CpDirection::Download, "in"))
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(
        !agent_calls.exists(),
        "denied calls must never spawn mcp-agent"
    );

    // Allowed exec and cp calls succeed.
    let res = backend
        .exec_target("uservm", simple_exec(false))
        .await
        .unwrap();
    assert_eq!(res.exit_code, Some(0));
    assert_eq!(res.stdout, "hello\n");

    let admin_res = backend
        .exec_target("adminvm", simple_exec(true))
        .await
        .unwrap();
    assert_eq!(admin_res.exit_code, Some(0));

    let up = backend
        .cp_target("uservm", cp_req(CpDirection::Upload, "in"))
        .await
        .unwrap();
    assert_eq!(up.bytes, 512);
    assert_eq!(up.error, None);

    let down = backend
        .cp_target("uservm", cp_req(CpDirection::Download, "out"))
        .await
        .unwrap();
    assert_eq!(down.bytes, 1024);
    assert_eq!(down.error, None);

    let rw_up = backend
        .cp_target("adminvm", cp_req(CpDirection::Upload, "rw"))
        .await
        .unwrap();
    assert_eq!(rw_up.bytes, 512);
    let rw_down = backend
        .cp_target("adminvm", cp_req(CpDirection::Download, "rw"))
        .await
        .unwrap();
    assert_eq!(rw_down.bytes, 1024);

    // Verify exact wire JSON lines written to mcp-agent stdin.
    let stdin_lines: Vec<serde_json::Value> = std::fs::read_to_string(&agent_stdin)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(stdin_lines.len(), 6);
    assert_eq!(stdin_lines[0]["op"], "exec");
    assert_eq!(stdin_lines[0]["command"], "/bin/echo");
    assert_eq!(stdin_lines[0]["admin"], false);
    assert_eq!(stdin_lines[0]["timeout_ms"], 5000);
    assert_eq!(stdin_lines[1]["op"], "exec");
    assert_eq!(stdin_lines[1]["admin"], true);
    assert_eq!(stdin_lines[2]["op"], "cp_in");
    assert_eq!(stdin_lines[2]["folder"], "in");
    assert_eq!(stdin_lines[2]["host_path"], "sub/a.txt");
    assert_eq!(stdin_lines[2]["guest_path"], "/tmp/a.txt");
    assert_eq!(stdin_lines[3]["op"], "cp_out");
    assert_eq!(stdin_lines[3]["folder"], "out");

    // Windows host local backend returns NotSupported for exec/cp.
    let win_backend = LocalBackend::with_all_providers(
        GuesthouseProvider::with_paths(None, None),
        WindowsGuesthouseProvider::with_transport(Arc::new(MockWinControl)),
        RemotemanProvider::with_paths(root.join("rm2"), root.join("hosts2.json")),
        None,
        Duration::from_secs(60),
    );
    let win_exec_err = win_backend
        .exec_target("win-ok", simple_exec(false))
        .await
        .unwrap_err();
    assert!(matches!(win_exec_err, BackendError::NotSupported(_)));
    let win_cp_err = win_backend
        .cp_target("win-ok", cp_req(CpDirection::Upload, "in"))
        .await
        .unwrap_err();
    assert!(matches!(win_cp_err, BackendError::NotSupported(_)));
}

#[cfg(unix)]
#[tokio::test]
async fn exec_runs_concurrently_without_blocking_mcp_screen() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mock_bin = root.join("guesthouse-vm");
    write_exec_script(
        &mock_bin,
        r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}]'
    fi
    ;;
  mcp-screen)
    while IFS= read -r line; do
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      case "$line" in
        *'"op":"connect"'*)
          printf '{"id":%s,"ok":true}\n' "${id:-1}"
          ;;
        *'"op":"screenshot"'*)
          printf '{"id":%s,"ok":true,"format":"png","width":640,"height":480,"data":"ZmFrZS1wbmc="}\n' "${id:-1}"
          ;;
        *'"op":"disconnect"'*)
          printf '{"id":%s,"ok":true}\n' "${id:-1}"
          exit 0
          ;;
      esac
    done
    ;;
  mcp-agent)
    IFS= read -r _line
    sleep 0.35
    printf '%s\n' '{"ok":true,"result":{"exit_code":0,"error":null,"duration_ms":350,"stdout":"done","stderr":"","truncated":false}}'
    ;;
esac
"#,
    );

    let backend = Arc::new(LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    ));

    let b1 = backend.clone();
    let b2 = backend.clone();
    let exec_task = tokio::spawn(async move {
        let start = std::time::Instant::now();
        let resp = b1
            .exec_target(
                "work",
                ExecRequest {
                    command: "/bin/sleep".into(),
                    args: vec!["0.35".into()],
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
            .unwrap();
        (resp, start.elapsed())
    });

    // Give exec a moment to enter sleep inside mcp-agent, then capture a screenshot over mcp-screen.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let shot_start = std::time::Instant::now();
    let shot = b2
        .screenshot(
            "work",
            ruxn_api::ScreenshotParams {
                format: ruxn_api::ImageFormat::Png,
                quality: None,
                max_width: None,
            },
        )
        .await
        .unwrap();
    let shot_elapsed = shot_start.elapsed();
    let (exec_resp, _) = exec_task.await.unwrap();

    assert_eq!(shot.bytes, b"fake-png");
    assert_eq!(exec_resp.stdout, "done");
    assert!(
        shot_elapsed < Duration::from_millis(250),
        "mcp-screen waited on mcp-agent: {shot_elapsed:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn exec_and_cp_never_auto_retry_on_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let counter = root.join("count.log");
    let mock_bin = root.join("guesthouse-vm");
    write_exec_script(
        &mock_bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[{{"name":"in","mode":"read"}}],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    printf '%s\n' 1 >> "{counter}"
    exit 1
    ;;
esac
"#,
            counter = counter.display()
        ),
    );

    let backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    );

    let _ = backend
        .exec_target(
            "work",
            ExecRequest {
                command: "/bin/true".into(),
                args: vec![],
                cwd: None,
                env: Default::default(),
                admin: false,
                desktop: false,
                stdin: None,
                stdin_base64: None,
                timeout_ms: Some(2000),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().lines().count(),
        1,
        "exec must never auto-retry"
    );

    let _ = backend
        .cp_target(
            "work",
            CpRequest {
                direction: CpDirection::Upload,
                folder: "in".into(),
                host_path: "a.txt".into(),
                guest_path: "/tmp/a.txt".into(),
                recursive: false,
                timeout_ms: Some(2000),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().lines().count(),
        2,
        "cp must never auto-retry"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn exec_outer_timeout_closes_stdin_for_cancel_and_times_out_if_unresponsive() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // 1. Subprocess waits for stdin EOF, then emits structured cancelled JSON within cancel_grace.
    let cancel_bin = root.join("guesthouse-vm-cancel");
    write_exec_script(
        &cancel_bin,
        r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r _req
    # Wait for stdin EOF (signals cancel when outer deadline fires).
    cat >/dev/null
    printf '%s\n' '{"ok":true,"result":{"exit_code":0,"error":"cancelled","duration_ms":200,"stdout":"partial","stderr":"","truncated":false,"killed_children":true}}'
    ;;
esac
"#,
    );

    let cancel_backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(cancel_bin), None)
            .with_agent_timeouts(Duration::from_millis(120), Duration::from_secs(2)),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    );
    let resp = cancel_backend
        .exec_target(
            "work",
            ExecRequest {
                command: "/bin/sleep".into(),
                args: vec!["60".into()],
                cwd: None,
                env: Default::default(),
                admin: false,
                desktop: false,
                stdin: None,
                stdin_base64: None,
                timeout_ms: Some(80),
                wait_ms: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.error, Some(ExecErrorKind::Cancelled));
    assert_eq!(resp.exit_code, None);
    assert!(resp.killed_children);
    assert_eq!(resp.stdout, "partial");

    // 2. Unresponsive subprocess ignores stdin EOF -> returns BackendError::Timeout promptly.
    let hang_bin = root.join("guesthouse-vm-hang");
    write_exec_script(
        &hang_bin,
        r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r _req
    exec sleep 30
    ;;
esac
"#,
    );

    let hang_backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(hang_bin), None)
            .with_agent_timeouts(Duration::from_millis(80), Duration::from_millis(150)),
        RemotemanProvider::with_paths(root.join("rm2"), root.join("hosts2.json")),
        None,
        Duration::from_secs(60),
    );
    let start = std::time::Instant::now();
    let err = hang_backend
        .exec_target(
            "work",
            ExecRequest {
                command: "/bin/sleep".into(),
                args: vec!["60".into()],
                cwd: None,
                env: Default::default(),
                admin: false,
                desktop: false,
                stdin: None,
                stdin_base64: None,
                timeout_ms: Some(50),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Timeout(_)), "{err}");
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[cfg(unix)]
#[tokio::test]
async fn exec_caps_stdout_redacts_secrets_and_detects_older_guesthouse_vm() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // 1. Oversized stdout (>512 KiB) is rejected cleanly.
    let big_bin = root.join("guesthouse-vm-big");
    write_exec_script(
        &big_bin,
        r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r _req
    dd if=/dev/zero bs=1024 count=550 2>/dev/null | tr '\0' 'a'
    printf '\n'
    ;;
esac
"#,
    );
    let big_backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(big_bin), None),
        RemotemanProvider::with_paths(root.join("rm1"), root.join("h1.json")),
        None,
        Duration::from_secs(60),
    );
    let err = big_backend
        .exec_target(
            "work",
            ExecRequest {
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
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Transport(_)), "{err}");
    assert!(err.to_string().contains("exceeded"), "{err}");

    // 2. Secret env value is absent from argv and redacted from errors.
    let argv_log = root.join("argv.log");
    let secret = "super-secret-env-987654";
    let leak_bin = root.join("guesthouse-vm-leak");
    write_exec_script(
        &leak_bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    printf '%s\n' "$*" > "{argv}"
    IFS= read -r _req
    printf '%s\n' '{{"ok":false,"code":"error","message":"failed with {secret}"}}'
    ;;
esac
"#,
            argv = argv_log.display()
        ),
    );
    let leak_backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(leak_bin), None),
        RemotemanProvider::with_paths(root.join("rm2"), root.join("h2.json")),
        None,
        Duration::from_secs(60),
    );
    let mut env = std::collections::BTreeMap::new();
    env.insert("API_SECRET".into(), secret.into());
    let err = leak_backend
        .exec_target(
            "work",
            ExecRequest {
                command: "/bin/env".into(),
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
    let err_str = err.to_string();
    assert!(
        !err_str.contains(secret),
        "secret leaked in error: {err_str}"
    );
    assert!(err_str.contains("<redacted>"), "{err_str}");
    let argv_str = std::fs::read_to_string(&argv_log).unwrap();
    assert!(
        !argv_str.contains(secret),
        "secret leaked in argv: {argv_str}"
    );

    // 3. Older guesthouse-vm without mcp-agent maps to NotSupported.
    let old_bin = root.join("guesthouse-vm-old");
    write_exec_script(
        &old_bin,
        r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}]'
    fi
    ;;
  *)
    printf '%s\n' "guesthouse-vm: has no command $1" >&2
    printf '%s\n' "usage: guesthouse-vm <command>" >&2
    exit 1
    ;;
esac
"#,
    );
    let old_backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(old_bin), None),
        RemotemanProvider::with_paths(root.join("rm3"), root.join("h3.json")),
        None,
        Duration::from_secs(60),
    );
    let err = old_backend
        .exec_target(
            "work",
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
    assert!(matches!(err, BackendError::NotSupported(_)), "{err}");

    // 4. Runtime mcp-agent stderr error with empty stdout maps to Provider, NOT NotSupported.
    let runtime_err_bin = root.join("guesthouse-vm-runtime-err");
    write_exec_script(
        &runtime_err_bin,
        r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r _req
    printf '%s\n' "mcp-agent: invalid timeout" >&2
    exit 1
    ;;
esac
"#,
    );
    let runtime_err_backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(runtime_err_bin), None),
        RemotemanProvider::with_paths(root.join("rm4"), root.join("h4.json")),
        None,
        Duration::from_secs(60),
    );
    let err = runtime_err_backend
        .exec_target(
            "work",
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
    assert!(matches!(err, BackendError::Provider(_)), "{err}");
    assert!(err.to_string().contains("invalid timeout"), "{err}");
}

#[cfg(unix)]
#[tokio::test]
async fn target_resolution_prefers_exact_id_over_name_and_rejects_ambiguous_names() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let calls_log = root.join("agent-calls.log");
    let mock_bin = root.join("guesthouse-vm");
    write_exec_script(
        &mock_bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      cat <<'JSON'
[
  {{"id":"first","name":"work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[{{"name":"in","mode":"read"}}],"remote_view":null}},
  {{"id":"work","name":"Second","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[{{"name":"in","mode":"read"}}],"remote_view":null}},
  {{"id":"a","name":"dup","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[{{"name":"in","mode":"read"}}],"remote_view":null}},
  {{"id":"b","name":"dup","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[{{"name":"in","mode":"read"}}],"remote_view":null}}
]
JSON
    fi
    ;;
  mcp-agent)
    printf '%s\n' "$2" >> "{calls}"
    IFS= read -r line
    case "$line" in
      *'"op":"exec"'*)
        printf '%s\n' '{{"ok":true,"result":{{"exit_code":0,"error":null,"duration_ms":3,"stdout":"ok","stderr":"","truncated":false}}}}'
        ;;
      *'"op":"cp_in"'*)
        printf '%s\n' '{{"ok":true,"result":{{"bytes":42,"error":null}}}}'
        ;;
    esac
    ;;
esac
"#,
            calls = calls_log.display()
        ),
    );

    let backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    );

    let exec_req = || ExecRequest {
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
    };
    let cp_req = || CpRequest {
        direction: CpDirection::Upload,
        folder: "in".into(),
        host_path: "f.txt".into(),
        guest_path: "/tmp/f.txt".into(),
        recursive: false,
        timeout_ms: Some(5000),
        wait_ms: None,
    };

    // 1. Exact ID "work" wins over earlier VM (id="first", name="work").
    backend.exec_target("work", exec_req()).await.unwrap();
    backend.cp_target("work", cp_req()).await.unwrap();
    let called: Vec<String> = std::fs::read_to_string(&calls_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(called, vec!["work", "work"]);

    // 2. Ambiguous name "dup" matching both "a" and "b" returns Conflict.
    let err = backend.exec_target("dup", exec_req()).await.unwrap_err();
    assert!(matches!(err, BackendError::Conflict(_)), "{err}");
    assert!(err.to_string().contains("ambiguous"), "{err}");

    let err = backend.cp_target("dup", cp_req()).await.unwrap_err();
    assert!(matches!(err, BackendError::Conflict(_)), "{err}");
    assert!(err.to_string().contains("ambiguous"), "{err}");

    // Ensure ambiguous calls never spawned mcp-agent.
    let called_after: Vec<String> = std::fs::read_to_string(&calls_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(called_after, vec!["work", "work"]);
}

#[cfg(unix)]
#[tokio::test]
async fn exec_timeout_kills_and_reaps_child_without_zombie() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let pid_file = root.join("child.pid");
    let mock_bin = root.join("guesthouse-vm-block");
    write_exec_script(
        &mock_bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    printf '%s\n' "$$" > "{pid}"
    IFS= read -r _req
    exec sleep 30
    ;;
esac
"#,
            pid = pid_file.display()
        ),
    );

    let backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None)
            .with_agent_timeouts(Duration::from_millis(50), Duration::from_millis(100)),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    );

    let err = backend
        .exec_target(
            "work",
            ExecRequest {
                command: "/bin/sleep".into(),
                args: vec!["30".into()],
                cwd: None,
                env: Default::default(),
                admin: false,
                desktop: false,
                stdin: None,
                stdin_base64: None,
                timeout_ms: Some(100),
                wait_ms: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Timeout(_)), "{err}");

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

#[cfg(unix)]
#[tokio::test]
async fn exec_cancel_during_post_stdin_eof_kill_wait_reaps_child_without_zombie() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let pid_file = root.join("child.pid");
    let eof_file = root.join("eof.flag");
    let mock_bin = root.join("guesthouse-vm-hang-after-eof");
    // Close stdout immediately after reading the request so run_agent_call enters
    // AgentChildGuard::wait_or_kill_and_reap(500ms) -> closes stdin -> child writes eof_file
    // and hangs in `exec sleep 30`. Cancelling right after eof_file appears drops the future
    // specifically inside wait_or_kill_and_reap's post-stdin-EOF wait window.
    write_exec_script(
        &mock_bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    printf '%s\n' "$$" > "{pid}"
    IFS= read -r _req
    exec >/dev/null
    cat >/dev/null
    printf '%s\n' "eof" > "{eof}"
    exec sleep 30
    ;;
esac
"#,
            pid = pid_file.display(),
            eof = eof_file.display(),
        ),
    );

    let backend = Arc::new(LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    ));

    let b = backend.clone();
    let exec_task = tokio::spawn(async move {
        b.exec_target(
            "work",
            ExecRequest {
                command: "/bin/sleep".into(),
                args: vec!["30".into()],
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
    });

    let wait_start = std::time::Instant::now();
    while !eof_file.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(3),
            "mock child never observed post-stdout stdin EOF"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !exec_task.is_finished(),
        "exec_target should still be in post-stdin-EOF wait window"
    );

    exec_task.abort();
    let join_err = exec_task.await.unwrap_err();
    assert!(join_err.is_cancelled());

    let pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    #[cfg(target_os = "linux")]
    {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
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
                    if std::time::Instant::now() >= deadline {
                        panic!("child {pid} left alive or zombie after cancel: {stat}");
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let out = std::process::Command::new("/bin/ps")
                .args(["-o", "state=,comm=", "-p", &pid.to_string()])
                .output()
                .unwrap();
            let line = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !out.status.success() || line.is_empty() {
                break;
            }
            let still_ours =
                line.starts_with('Z') || line.contains("sleep") || line.contains("guesthouse-vm");
            if !still_ours {
                break;
            }
            if std::time::Instant::now() >= deadline {
                panic!("child {pid} left alive or zombie after cancel (ps: {line})");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = pid;
}

#[cfg(unix)]
#[tokio::test]
async fn exec_allows_two_32kib_escaped_streams_and_rejects_over_512kib() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let stream = "\u{0001}".repeat(ruxn_api::MCP_STREAM_LIMIT);
    let escaped_resp = serde_json::json!({
        "ok": true,
        "result": {
            "exit_code": 0,
            "error": null,
            "duration_ms": 15,
            "stdout": stream,
            "stderr": stream,
            "truncated": false
        }
    })
    .to_string();
    assert!(
        escaped_resp.len() > 256 * 1024 && escaped_resp.len() < 512 * 1024,
        "expected ~393 KiB serialized JSON, got {} bytes",
        escaped_resp.len()
    );
    let ok_fixture = root.join("escaped-ok.json");
    std::fs::write(&ok_fixture, format!("{escaped_resp}\n")).unwrap();

    let ok_bin = root.join("guesthouse-vm-escaped");
    write_exec_script(
        &ok_bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r _req
    cat "{fixture}"
    ;;
esac
"#,
            fixture = ok_fixture.display()
        ),
    );

    let ok_backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(ok_bin), None),
        RemotemanProvider::with_paths(root.join("rm1"), root.join("h1.json")),
        None,
        Duration::from_secs(60),
    );
    let resp = ok_backend
        .exec_target(
            "work",
            ExecRequest {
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
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.exit_code, Some(0));
    assert!(!resp.truncated);
    assert_eq!(resp.stdout.len(), ruxn_api::MCP_STREAM_LIMIT);
    assert_eq!(resp.stderr.len(), ruxn_api::MCP_STREAM_LIMIT);
    assert!(resp.stdout.bytes().all(|b| b == 1));
    assert!(resp.stderr.bytes().all(|b| b == 1));

    // >512 KiB response is still rejected cleanly.
    let over_fixture = root.join("over-512k.json");
    let over_payload = serde_json::json!({
        "ok": true,
        "result": {
            "exit_code": 0,
            "error": null,
            "duration_ms": 1,
            "stdout": "a".repeat(512 * 1024 + 64),
            "stderr": "",
            "truncated": false
        }
    })
    .to_string();
    assert!(over_payload.len() > 512 * 1024);
    std::fs::write(&over_fixture, format!("{over_payload}\n")).unwrap();

    let over_bin = root.join("guesthouse-vm-over");
    write_exec_script(
        &over_bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r _req
    cat "{fixture}"
    ;;
esac
"#,
            fixture = over_fixture.display()
        ),
    );
    let over_backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(over_bin), None),
        RemotemanProvider::with_paths(root.join("rm2"), root.join("h2.json")),
        None,
        Duration::from_secs(60),
    );
    let err = over_backend
        .exec_target(
            "work",
            ExecRequest {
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
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Transport(_)), "{err}");
    assert!(err.to_string().contains("exceeded"), "{err}");
}

#[cfg(unix)]
#[tokio::test]
async fn exec_and_cp_omitted_timeout_use_600s_and_120s_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let stdin_log = root.join("agent-stdin.log");
    let mock_bin = root.join("guesthouse-vm");
    write_exec_script(
        &mock_bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    if [ "$2" = "--json" ]; then
      printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":false,"mcp_folders":[{{"name":"in","mode":"read"}}],"remote_view":null}}]'
    fi
    ;;
  mcp-agent)
    IFS= read -r line
    printf '%s\n' "$line" >> "{stdin}"
    case "$line" in
      *'"op":"exec"'*)
        printf '%s\n' '{{"ok":true,"result":{{"exit_code":0,"error":null,"duration_ms":1,"stdout":"ok","stderr":"","truncated":false}}}}'
        ;;
      *'"op":"cp_in"'*)
        printf '%s\n' '{{"ok":true,"result":{{"bytes":10,"error":null}}}}'
        ;;
    esac
    ;;
esac
"#,
            stdin = stdin_log.display(),
        ),
    );

    let backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(mock_bin), None),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    );

    let exec_resp = backend
        .exec_target(
            "work",
            ExecRequest {
                command: "/bin/true".into(),
                args: vec![],
                cwd: None,
                env: Default::default(),
                admin: false,
                desktop: false,
                stdin: None,
                stdin_base64: None,
                timeout_ms: None,
                wait_ms: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(exec_resp.exit_code, Some(0));

    let cp_resp = backend
        .cp_target(
            "work",
            CpRequest {
                direction: CpDirection::Upload,
                folder: "in".into(),
                host_path: "file.txt".into(),
                guest_path: "/tmp/file.txt".into(),
                recursive: false,
                timeout_ms: None,
                wait_ms: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(cp_resp.bytes, 10);

    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&stdin_log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["op"], "exec");
    assert_eq!(lines[0]["timeout_ms"], 600_000);
    assert_eq!(lines[1]["op"], "cp_in");
    assert_eq!(lines[1]["timeout_ms"], 120_000);
}

#[test]
fn parse_share_output_handles_linux_gpu_lines() {
    let entries = parse_list_json_output(
        r#"[
            {"id":"win-11","name":"Windows 11","os":"windows","running":true,"allow_mcp":true},
            {"id":"hidden","name":"Secret VM","os":"linux","running":true,"allow_mcp":false}
        ]"#,
        &Default::default(),
    )
    .unwrap();
    let sample = "RTX 5090\n  Whole card: 25% GPU, 4 GiB / 32 GiB\n  Windows 11: 25% GPU, 4 GiB\n  Secret VM: 5% GPU, 1 GiB\n";
    let share = parse_share_output(sample, &entries);
    assert_eq!(share.cards.len(), 1);
    assert_eq!(share.cards[0].name, "RTX 5090");
    assert_eq!(share.cards[0].whole_card, "25% GPU, 4 GiB / 32 GiB");
    assert_eq!(share.cards[0].machines.len(), 1);
    assert_eq!(share.cards[0].machines[0].name, "Windows 11");
}

#[test]
fn parse_list_json_handles_paused_and_unresponsive_states() {
    let json = r#"[
        {"id":"p1","name":"Paused1","os":"linux","running":false,"paused":true,"state":"paused","allow_mcp":true},
        {"id":"p2","name":"Paused2","os":"linux","running":false,"paused":true,"allow_mcp":true},
        {"id":"u1","name":"Hung","os":"windows","running":false,"paused":false,"state":"unresponsive","allow_mcp":true}
    ]"#;
    let parsed = parse_list_json_output(json, &Default::default()).unwrap();
    assert_eq!(parsed[0].target.state, TargetState::Paused);
    assert_eq!(parsed[1].target.state, TargetState::Paused);
    assert_eq!(parsed[2].target.state, TargetState::Unknown);
    #[cfg(target_os = "macos")]
    assert!(
        !parsed[0]
            .target
            .capabilities
            .iter()
            .any(|c| c == "gpu_share")
    );
    #[cfg(not(target_os = "macos"))]
    assert!(
        parsed[0]
            .target
            .capabilities
            .iter()
            .any(|c| c == "gpu_share")
    );
}

#[test]
fn parse_snapshots_json_handles_macos_format() {
    let json = r#"{
        "id":"vm",
        "name":"VM",
        "snapshots":[
            {"id":1,"tag":"1","name":"before","taken":1766900000,"automatic":false,"left_out":[{"path":"/tmp/x","why":"tmp"}]},
            {"id":2,"name":"Automatic: update","taken":"2026-12-28T12:00:00Z","automatic":true}
        ]
    }"#;
    let snaps = parse_snapshots_json_output(json).unwrap();
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].name, "before");
    assert_eq!(snaps[0].tag.as_deref(), Some("1"));
    assert_eq!(snaps[0].created_at.as_deref(), Some("1766900000"));
    assert!(!snaps[0].automatic);
    assert_eq!(snaps[1].tag.as_deref(), Some("2"));
    assert_eq!(snaps[1].created_at.as_deref(), Some("2026-12-28T12:00:00Z"));
    assert!(snaps[1].automatic);
}

#[test]
fn parse_snapshots_text_handles_macos_format_and_drops_not_kept_host_paths() {
    let text = "\
1      before  (taken 1766900000, 1.2 GiB, taken while running)\n\
       not kept: /Users/alice/External/extra.img (on another volume)\n\
2      Automatic: update  (taken 1766900100, 0.5 GiB)\n";
    let snaps = parse_snapshots_output(text);
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].name, "before");
    assert_eq!(snaps[0].tag.as_deref(), Some("1"));
    assert_eq!(snaps[0].created_at.as_deref(), Some("1766900000"));
    assert!(!snaps[0].automatic);
    assert_eq!(snaps[1].name, "Automatic: update");
    assert_eq!(snaps[1].tag.as_deref(), Some("2"));
    assert!(snaps[1].automatic);
    assert!(
        snaps
            .iter()
            .all(|s| !s.name.contains("/Users/") && !s.name.contains("not kept")),
        "host path leaked into snapshot names: {snaps:?}"
    );

    // Numeric-leading Linux automatic snapshot lines (including with two spaces before the marker)
    // must keep their Linux date, tag, and automatic flag rather than being parsed as macOS IDs.
    let linux_text = "\
3 December 2026, 12:00: clean [snap-1] (taken by Guesthouse before a start)\n\
3 December 2026, 12:05: clean2 [snap-2]  (taken by Guesthouse before a start)\n";
    let linux_snaps = parse_snapshots_output(linux_text);
    assert_eq!(linux_snaps.len(), 2);
    assert_eq!(linux_snaps[0].name, "clean");
    assert_eq!(linux_snaps[0].tag.as_deref(), Some("snap-1"));
    assert_eq!(
        linux_snaps[0].created_at.as_deref(),
        Some("3 December 2026, 12:00")
    );
    assert!(linux_snaps[0].automatic);
    assert_eq!(linux_snaps[1].name, "clean2");
    assert_eq!(linux_snaps[1].tag.as_deref(), Some("snap-2"));
    assert_eq!(
        linux_snaps[1].created_at.as_deref(),
        Some("3 December 2026, 12:05")
    );
    assert!(linux_snaps[1].automatic);
}

#[cfg(unix)]
#[tokio::test]
async fn list_snapshots_prefers_json_and_falls_back_to_text() {
    let json = r#"{
        "id":"vm",
        "name":"VM",
        "snapshots":[
            {"id":1,"tag":"1","name":"before","taken":1766900000,"automatic":false,"left_out":[{"path":"/tmp/x","why":"tmp"}]},
            {"id":2,"name":"Automatic: update","taken":"2026-12-28T12:00:00Z","automatic":true}
        ]
    }"#;

    let tmp = tempfile::tempdir().unwrap();
    let json_bin = tmp.path().join("vm-json");
    let json_fixture = tmp.path().join("snaps.json");
    std::fs::write(&json_fixture, json).unwrap();
    write_program(
        &json_bin,
        &format!(
            "#!/bin/sh\nif [ \"$1\" = \"snapshots\" ] && [ \"$3\" = \"--json\" ]; then cat \"{}\"; else exit 1; fi\n",
            json_fixture.display()
        ),
    );
    let prov = GuesthouseProvider::with_paths(Some(json_bin), None);
    let via_json = prov.list_snapshots("vm").await.unwrap();
    assert_eq!(via_json.len(), 2);
    assert_eq!(via_json[0].tag.as_deref(), Some("1"));

    // Older Linux or macOS CLI rejecting --json (exit 1 or 2) falls back to text parser.
    let txt_bin = tmp.path().join("vm-txt");
    write_program(
        &txt_bin,
        "#!/bin/sh\nif [ \"$3\" = \"--json\" ]; then exit 1; fi\nprintf '%s\\n' '3 December 2026, 12:00: clean [snap-1]'\n",
    );
    let prov_txt = GuesthouseProvider::with_paths(Some(txt_bin), None);
    let via_txt = prov_txt.list_snapshots("vm").await.unwrap();
    assert_eq!(via_txt.len(), 1);
    assert_eq!(via_txt[0].name, "clean");
    assert_eq!(via_txt[0].tag.as_deref(), Some("snap-1"));
}

#[tokio::test]
async fn windows_lens_enforces_allow_mcp_lens_and_requires_stable_machine_id() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let store = root.join("store");
    for (vm_name, vm_id) in [
        ("win-denied", "win-uuid-denied"),
        ("win-legacy", "win-legacy"),
        ("win-ok", "win-uuid-ok"),
    ] {
        let vm_dir = store.join("vms").join(vm_name);
        let run_dir = vm_dir.join("runs/run-1");
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::write(
            vm_dir.join("config.json"),
            serde_json::json!({
                "schema_version": 1,
                "vm": vm_name,
                "vm_id": vm_id,
                "enabled": true
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            run_dir.join("run.json"),
            serde_json::json!({
                "schema_version": 1,
                "run_id": "run-1",
                "vm": vm_name,
                "vm_id": vm_id,
                "started_ts_ns": 1
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(run_dir.join("events.jsonl"), "").unwrap();
    }
    let fake_cli = root.join("fake-lens");
    std::fs::write(&fake_cli, "stub").unwrap();

    struct MockWinLensPipe {
        status: serde_json::Value,
        seen: tokio::sync::Mutex<Vec<serde_json::Value>>,
    }

    #[async_trait]
    impl ControlPipeTransport for MockWinLensPipe {
        fn pipe_label(&self) -> String {
            "mock-win-lens".into()
        }

        async fn ask(&self, req: serde_json::Value) -> BackendResult<serde_json::Value> {
            self.seen.lock().await.push(req.clone());
            match req["ask"].as_str() {
                Some("status") => Ok(self.status.clone()),
                Some("stop") => Ok(serde_json::json!({"answer": "ok"})),
                _ => Ok(serde_json::json!({"answer": "refused", "reason": "unexpected"})),
            }
        }
    }

    let pipe = std::sync::Arc::new(MockWinLensPipe {
        seen: tokio::sync::Mutex::default(),
        status: serde_json::json!({
            "answer": "status",
            "protocol": 2,
            "machines": [
                {
                    "id": "win-uuid-denied",
                    "name": "win-denied",
                    "system": "windows",
                    "state": "running",
                    "allow_mcp": true,
                    "allow_mcp_lens": false
                },
                {
                    "name": "win-legacy",
                    "system": "windows",
                    "state": "running",
                    "allow_mcp": true
                },
                {
                    "id": "win-uuid-ok",
                    "name": "win-ok",
                    "system": "windows",
                    "state": "running",
                    "allow_mcp": true,
                    "allow_mcp_lens": true,
                    "snapshots": [{"id": 7, "label": "clean", "taken": 1700000000}]
                },
                {
                    "id": "win-uuid-collider",
                    "name": "win-uuid-ok",
                    "system": "windows",
                    "state": "running",
                    "allow_mcp": true,
                    "allow_mcp_lens": false,
                    "snapshots": [{"id": 99, "label": "foreign-snap", "taken": 1700000001}]
                }
            ],
            "cards": []
        }),
    });

    let backend = LocalBackend::with_all_providers(
        GuesthouseProvider::with_paths(None, None),
        WindowsGuesthouseProvider::with_transport(pipe.clone()),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    )
    .with_lens_provider(ruxn_backend::providers::lens::LensProvider::with_paths(
        Some(fake_cli),
        Some(store),
    ));

    let targets = backend.list_targets().await.unwrap();
    let denied = targets.iter().find(|t| t.name == "win-denied").unwrap();
    assert!(!denied.capabilities.iter().any(|c| c == "lens_timeline"));
    let legacy = targets.iter().find(|t| t.name == "win-legacy").unwrap();
    assert!(!legacy.capabilities.iter().any(|c| c == "lens_timeline"));
    let ok = targets.iter().find(|t| t.name == "win-ok").unwrap();
    assert_eq!(ok.id, "win-uuid-ok");
    assert!(ok.capabilities.iter().any(|c| c == "lens_timeline"));
    assert!(ok.capabilities.iter().any(|c| c == "lens_report"));

    // Existing name-based Windows pipe operations must keep working when `id != name`, never
    // confuse a colliding name/id across VMs, and return canonical `target_id`.
    let snaps_by_id = backend.list_snapshots("win-uuid-ok").await.unwrap();
    assert_eq!(snaps_by_id.len(), 1);
    assert_eq!(snaps_by_id[0].name, "clean");
    let snaps_by_name = backend.list_snapshots("win-ok").await.unwrap();
    assert_eq!(snaps_by_name.len(), 1);
    assert_eq!(snaps_by_name[0].name, "clean");
    let snaps_collider = backend.list_snapshots("win-uuid-collider").await.unwrap();
    assert_eq!(snaps_collider.len(), 1);
    assert_eq!(snaps_collider[0].name, "foreign-snap");

    let power = backend
        .power_target("win-uuid-ok", PowerAction::Stop)
        .await
        .unwrap();
    assert_eq!(power.target_id, "win-uuid-ok");
    let stop_req = pipe
        .seen
        .lock()
        .await
        .iter()
        .find(|r| r["ask"] == "stop")
        .cloned()
        .expect("stop pipe request");
    assert_eq!(stop_req["name"], "win-ok");

    let denied_err = backend
        .lens_timeline("win-denied", ruxn_api::LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(
        matches!(denied_err, BackendError::Forbidden(_)),
        "expected Forbidden for allow_mcp_lens=false on Windows: {denied_err:?}"
    );

    let legacy_err = backend
        .lens_timeline("win-legacy", ruxn_api::LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(
        matches!(legacy_err, BackendError::NotSupported(_)),
        "expected NotSupported for Windows VM without stable id: {legacy_err:?}"
    );
}
