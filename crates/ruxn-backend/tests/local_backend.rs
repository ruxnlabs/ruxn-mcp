#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
#[cfg(unix)]
use ruxn_api::CreateTargetRequest;
use ruxn_api::{PowerAction, StreamMode, StreamTokenRequest, TargetKind, TargetState};
use ruxn_backend::providers::guesthouse::GuesthouseProvider;
use ruxn_backend::providers::guesthouse_parse::parse_list_json_output;
use ruxn_backend::providers::guesthouse_windows::{
    ControlPipeTransport, WindowsGuesthouseProvider,
};
use ruxn_backend::providers::remoteman::RemotemanProvider;
use ruxn_backend::{Backend, BackendError, BackendResult, LocalBackend};

#[cfg(unix)]
fn write_mock_guesthouse_vm(bin: &Path, log_file: &Path) {
    let script = format!(
        r#"#!/bin/sh
echo "$@" >> "{log}"
case "$1" in
  list)
    echo "Windows 11  win-11  windows  Running"
    echo "Ubuntu Dev  ubu-1   linux    Off"
    ;;
  duplicate)
    echo "clone-1 is made, as clone-1."
    ;;
  snapshots)
    echo "3 December 2026, 12:00: clean [snap-1]"
    ;;
  share)
    echo "RTX 5090"
    echo "  Whole card: 25% GPU, 4 GiB / 32 GiB"
    echo "  Windows 11: 25% GPU, 4 GiB"
    ;;
  *)
    echo "ok $1"
    ;;
esac
"#,
        log = log_file.display()
    );
    std::fs::write(bin, script).unwrap();
    let mut perms = std::fs::metadata(bin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(bin, perms).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn local_backend_discovers_providers_and_reaps_ttl() {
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
    let share = backend.gpu_share().await.unwrap();
    assert_eq!(share.cards[0].name, "RTX 5090");

    // Create throwaway with ttl_seconds = 0 and verify reaper runs `off` + `remove`
    let _ = backend
        .create_target(CreateTargetRequest {
            from: "win-11".into(),
            name: Some("win-11".into()),
            throwaway: true,
            delete_on_stop: true,
            ttl_seconds: Some(0),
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
    backend
        .power_target("win-11", PowerAction::Start)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    backend.reap_expired_now().await;

    let logged = std::fs::read_to_string(&log_file).unwrap();
    assert!(logged.contains("duplicate win-11 --name win-11 --throwaway --delete-when-stopped"));
    assert!(logged.contains("off win-11"));
    assert!(logged.contains("remove win-11 --yes"));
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
    std::fs::write(
        &fake_ctl,
        format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  echo "$line" >> "{log}"
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  printf '{{"id":%s,"ok":true,"connected":true}}\n' "${{id:-1}}"
done
"#,
            log = ctl_log.display()
        ),
    )
    .unwrap();
    let mut perms = std::fs::metadata(&fake_ctl).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_ctl, perms).unwrap();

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
