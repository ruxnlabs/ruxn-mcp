use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use ruxn_api::{CreateTargetRequest, PowerAction, StreamMode, StreamTokenRequest, TargetKind};
use ruxn_backend::providers::guesthouse::GuesthouseProvider;
use ruxn_backend::providers::remoteman::RemotemanProvider;
use ruxn_backend::{Backend, BackendError, LocalBackend};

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
        r#"{"name":"Windows 11","kind":"windows","allow_remote_view":true,"remote_port":7792}"#,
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
