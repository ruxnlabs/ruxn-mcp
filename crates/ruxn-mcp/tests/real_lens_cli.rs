//! `ruxn-mcp` against the real `lens` CLI binary using temporary offline V1 fixtures.
//!
//! Set `RUXN_TEST_LENS_BIN` to the path of a built `lens` binary. Without it, these tests exit
//! early and report that the real CLI contract check was skipped.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use ruxn_api::{LensEventSource, LensReportRequest, LensTimelineRequest};
use ruxn_backend::providers::guesthouse::GuesthouseProvider;
use ruxn_backend::providers::lens::LensProvider;
use ruxn_backend::providers::remoteman::RemotemanProvider;
use ruxn_backend::{Backend, BackendError, LocalBackend};
use ruxn_mcp::mcp::McpServer;
use serde_json::{Value, json};

const REAL_GPU_FIXTURE: &str = concat!(
    r#"{"id":"g4101-1","ts_ns":1798421100000000000,"guest_ts_ns":1798421100018200000,"source":"guest","vm":"bench-gpu-01","kind":"proc.start","pid":4812,"proc":"rt_pool_bench.exe","data":{"cmdline":"rt_pool_bench.exe --scenes 60 --vram-mb 4096","cwd":"C:\\lens-work\\src"}}"#,
    "\n",
    r#"{"id":"h4101-1","ts_ns":1798421100050000000,"guest_ts_ns":null,"source":"host","vm":"bench-gpu-01","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":394264576,"spilled_bytes":0,"cap_bytes":4294967296}}"#,
    "\n",
    r#"{"id":"h4101-6","ts_ns":1798421100950000000,"guest_ts_ns":null,"source":"host","vm":"bench-gpu-01","kind":"gpu.present","pid":null,"proc":null,"data":{"layer":"present_token","context":2,"token":[1,0,28]}}"#,
    "\n",
    r#"{"id":"h4101-18","ts_ns":1798421104020000000,"guest_ts_ns":null,"source":"host","vm":"bench-gpu-01","kind":"gpu.vram","pid":null,"proc":null,"data":{"cap_exceeded":true,"wanted_bytes":88510464,"used_bytes":4286578688,"cap_bytes":4294967296}}"#,
    "\n",
    r#"{"id":"g4101-2","ts_ns":1798421104072000000,"guest_ts_ns":1798421104090500000,"source":"guest","vm":"bench-gpu-01","kind":"proc.exit","pid":4812,"proc":"rt_pool_bench.exe","data":{"exit_code":2,"error":null,"duration_ms":4072}}"#,
    "\n",
);

const REAL_CRASH_FIXTURE: &str = concat!(
    r#"{"id":"g1840-1","ts_ns":1798421200100000000,"guest_ts_ns":1798421200100000000,"source":"guest","vm":"bench-win11","kind":"proc.start","pid":4120,"proc":"asset_loader.exe","data":{"cmdline":"asset_loader.exe samples\\empty_overrides.cfg","parent_pid":1840,"api_token":"ghp_realclitest000000000000"}}"#,
    "\n",
    r#"{"id":"h5201-1","ts_ns":1798421200140000000,"guest_ts_ns":null,"source":"host","vm":"bench-win11","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":1482686464,"spilled_bytes":0,"cap_bytes":4294967296}}"#,
    "\n",
    r#"{"id":"h5201-2","ts_ns":1798421200178000000,"guest_ts_ns":null,"source":"host","vm":"bench-win11","kind":"crash.dump","pid":4120,"proc":"asset_loader.exe","data":{"exception_code":"0xC0000005","module":"asset_loader.exe","offset":"0x1a40","dump_ref":"host-dump:h5201-2","pdb_required":true}}"#,
    "\n",
    r#"{"id":"g1840-2","ts_ns":1798421200184000000,"guest_ts_ns":1798421200184000000,"source":"guest","vm":"bench-win11","kind":"proc.exit","pid":4120,"proc":"asset_loader.exe","data":{"exit_code":3221225477,"error":null,"duration_ms":84}}"#,
    "\n",
);

fn real_lens_bin() -> Option<PathBuf> {
    let Some(raw) = std::env::var_os("RUXN_TEST_LENS_BIN").filter(|v| !v.is_empty()) else {
        eprintln!("RUXN_TEST_LENS_BIN is not set, so real lens CLI contract was not tested");
        return None;
    };
    let path = PathBuf::from(raw);
    assert!(
        path.is_file(),
        "RUXN_TEST_LENS_BIN does not exist: {}",
        path.display()
    );
    Some(path)
}

fn write_program(path: &Path, text: &str) {
    let mut child = Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(text.as_bytes()).unwrap();
    }
    assert!(child.wait().unwrap().success());
}

struct RealCliStand {
    dir: tempfile::TempDir,
    lens_bin: PathBuf,
}

impl RealCliStand {
    fn new(lens_bin: PathBuf) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let mock_gh = root.join("guesthouse-vm");
        write_program(
            &mock_gh,
            &format!(
                "#!/bin/sh\ncase \"$1\" in\n  list) cat \"{}/vms.json\" ;;\n  *) exit 1 ;;\nesac\n",
                root.display()
            ),
        );
        std::fs::write(
            root.join("vms.json"),
            json!([
                {"id": "vm-gpu", "name": "bench-gpu-01", "os": "windows", "running": true, "allow_mcp": true},
                {"id": "vm-win", "name": "bench-win11", "os": "windows", "running": true, "allow_mcp": true},
                {"id": "vm-bad", "name": "bench-corrupt", "os": "linux", "running": true, "allow_mcp": true}
            ])
            .to_string(),
        )
        .unwrap();

        let stand = Self { dir, lens_bin };
        stand.write_vm_run(
            "bench-gpu-01",
            "vm-gpu",
            "run-gpu-001",
            1798421100000000000,
            REAL_GPU_FIXTURE,
            true,
        );
        stand.write_vm_run(
            "bench-win11",
            "vm-win",
            "run-win-001",
            1798421200100000000,
            REAL_CRASH_FIXTURE,
            true,
        );
        // Host-local crash artifact next to events.jsonl (must stay local, never leak path/raw dump).
        let art_dir = stand
            .store_dir()
            .join("vms/bench-win11/runs/run-win-001/artifacts/h5201-2");
        std::fs::create_dir_all(&art_dir).unwrap();
        std::fs::write(
            art_dir.join("crash.dmp"),
            b"MDMP-RAW-LOCAL-ONLY-SECRET-BYTES",
        )
        .unwrap();
        std::fs::write(
            art_dir.join("manifest.json"),
            json!({
                "schema_version": 1,
                "event_id": "h5201-2",
                "local_only": true,
                "files": [{"name": "crash.dmp", "kind": "crash.dump", "size_bytes": 32}]
            })
            .to_string(),
        )
        .unwrap();

        stand.write_vm_run(
            "bench-corrupt",
            "vm-bad",
            "run-bad-001",
            1798421300000000000,
            "{\"id\":\"e1\",\"not_v1\":true,\"possible_causes\":[\"guess\"]}\n",
            false,
        );
        stand
    }

    fn store_dir(&self) -> PathBuf {
        self.dir.path().join("store")
    }

    fn write_vm_run(
        &self,
        vm_name: &str,
        vm_id: &str,
        run_id: &str,
        started_ts_ns: u64,
        jsonl: &str,
        readonly_events: bool,
    ) {
        let vm_dir = self.store_dir().join("vms").join(vm_name);
        let run_dir = vm_dir.join("runs").join(run_id);
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::write(
            vm_dir.join("config.json"),
            json!({
                "schema_version": 1,
                "vm": vm_name,
                "vm_id": vm_id,
                "enabled": true,
                "allow_raw_artifact_export": false
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            run_dir.join("run.json"),
            json!({
                "schema_version": 1,
                "run_id": run_id,
                "vm": vm_name,
                "vm_id": vm_id,
                "started_ts_ns": started_ts_ns,
                "ended_ts_ns": started_ts_ns + 5_000_000_000,
                "status": "completed",
                "event_count": jsonl.lines().count()
            })
            .to_string(),
        )
        .unwrap();
        let events_file = run_dir.join("events.jsonl");
        std::fs::write(&events_file, jsonl).unwrap();
        if readonly_events {
            std::fs::set_permissions(&events_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
    }

    fn backend(&self) -> Arc<LocalBackend> {
        let root = self.dir.path();
        Arc::new(
            LocalBackend::with_providers(
                GuesthouseProvider::with_paths(Some(root.join("guesthouse-vm")), None),
                RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
                None,
                Duration::from_secs(60),
            )
            .with_lens_provider(LensProvider::with_paths(
                Some(self.lens_bin.clone()),
                Some(self.store_dir()),
            )),
        )
    }

    fn assert_no_host_leak(&self, text: &str) {
        self.assert_no_path_or_secret_leak(text);
        assert!(!text.contains("source_file"), "leaked source_file: {text}");
        assert!(!text.contains("local_path"), "leaked local_path: {text}");
        assert!(
            !text.contains("possible_causes"),
            "leaked possible_causes: {text}"
        );
    }

    fn assert_no_path_or_secret_leak(&self, text: &str) {
        let root = self.dir.path().to_string_lossy();
        assert!(!text.contains(root.as_ref()), "leaked tempdir path: {text}");
        assert!(
            !text.contains("MDMP-RAW-LOCAL-ONLY-SECRET-BYTES"),
            "leaked raw crash dump bytes: {text}"
        );
        assert!(
            !text.contains("ghp_realclitest000000000000"),
            "leaked secret token: {text}"
        );
    }
}

#[tokio::test]
async fn real_lens_cli_timeline_and_report_contract_end_to_end() {
    let Some(lens_bin) = real_lens_bin() else {
        return;
    };
    let stand = RealCliStand::new(lens_bin);
    let backend = stand.backend();

    // 1. Default timeline on read-only 0444 events.jsonl preserves gpu.present numeric token.
    let tl = backend
        .lens_timeline("vm-gpu", LensTimelineRequest::default())
        .await
        .unwrap();
    assert_eq!(tl.schema_version, 1);
    assert_eq!(tl.target_id, "vm-gpu");
    assert_eq!(tl.vm, "bench-gpu-01");
    assert_eq!(tl.run_id, "run-gpu-001");
    assert_eq!(tl.events.len(), 5);
    let present = tl.events.iter().find(|e| e.id == "h4101-6").unwrap();
    assert_eq!(present.data["token"], json!([1, 0, 28]));
    stand.assert_no_host_leak(&serde_json::to_string(&tl).unwrap());

    // 2. Filtered timeline forwards real CLI flags cleanly.
    let filtered = backend
        .lens_timeline(
            "bench-gpu-01",
            LensTimelineRequest {
                run_id: Some("run-gpu-001".into()),
                source: Some(LensEventSource::Host),
                kind: Some("gpu.vram".into()),
                limit: Some(2),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(filtered.events.len(), 2);
    assert!(filtered.events.iter().all(|e| e.kind == "gpu.vram"));
    stand.assert_no_host_leak(&serde_json::to_string(&filtered).unwrap());

    // 3. Report on crash event via real CLI + MCP JSON-RPC end-to-end.
    let server = McpServer::new(backend.clone());
    let tl_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "lens_timeline",
            "arguments": {"target_id": "bench-win11"}
        }
    });
    let tl_rpc = server.handle_line(&tl_req.to_string()).await.unwrap();
    assert_eq!(tl_rpc["result"]["isError"], false, "{tl_rpc}");
    let tl_text = tl_rpc["result"]["content"][0]["text"].as_str().unwrap();
    stand.assert_no_host_leak(tl_text);
    let tl_val: Value = serde_json::from_str(tl_text).unwrap();
    assert_eq!(tl_val["target_id"], "vm-win");
    assert_eq!(tl_val["run_id"], "run-win-001");

    // Follow up with lens_report on h5201-2 using canonical target_id + run_id.
    let rep_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "lens_report",
            "arguments": {
                "target_id": tl_val["target_id"],
                "run_id": tl_val["run_id"],
                "event_id": "h5201-2",
                "window": "5s",
                "context_limit": 5
            }
        }
    });
    let rep_rpc = server.handle_line(&rep_req.to_string()).await.unwrap();
    assert_eq!(rep_rpc["result"]["isError"], false, "{rep_rpc}");
    let rep_text = rep_rpc["result"]["content"][0]["text"].as_str().unwrap();
    stand.assert_no_host_leak(rep_text);
    let rep_val: Value = serde_json::from_str(rep_text).unwrap();
    assert_eq!(rep_val["event"]["id"], "h5201-2");
    assert_eq!(rep_val["event"]["kind"], "crash.dump");
    assert_eq!(rep_val["event"]["data"]["dump_ref"], "host-dump:h5201-2");
    assert!(rep_val["timing"].is_object(), "missing timing: {rep_val}");
    assert!(rep_val["facts"].is_object(), "missing facts: {rep_val}");
    let artifacts = rep_val["artifacts"].as_array().unwrap();
    assert!(
        artifacts
            .iter()
            .any(|a| a["ref"] == "host-dump:h5201-2" && a["policy"] == "local_only"),
        "expected sanitized artifact ref in {artifacts:?}"
    );
    // Secret inside context proc.start event must be redacted.
    let ctx_before = rep_val["context"]["before"].as_array().unwrap();
    let start_ev = ctx_before.iter().find(|e| e["id"] == "g1840-1").unwrap();
    assert_eq!(start_ev["data"]["api_token"], "[REDACTED]");
    // Next steps must be MCP-native without host paths or raw shell commands.
    let next = rep_val["next"].as_array().unwrap();
    assert!(!next.is_empty(), "expected rewritten MCP next steps");
    for step in next {
        assert!(
            matches!(step["tool"].as_str(), Some("lens_timeline" | "lens_report")),
            "unexpected next step: {step}"
        );
        assert!(step.get("command").is_none(), "raw command leaked: {step}");
    }

    // 4. Real CLI error contracts: missing event_id -> NotFound; invalid JSONL -> Provider.
    let not_found = backend
        .lens_report(
            "vm-win",
            LensReportRequest {
                event_id: "e99999".into(),
                run_id: Some("run-win-001".into()),
                window: None,
                context_limit: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(not_found, BackendError::NotFound(_)),
        "expected NotFound, got {not_found:?}"
    );
    stand.assert_no_path_or_secret_leak(&not_found.to_string());

    let invalid = backend
        .lens_timeline("vm-bad", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(
        matches!(invalid, BackendError::Provider(_)),
        "expected Provider for invalid JSONL, got {invalid:?}"
    );
    assert!(
        invalid.to_string().contains("invalid Lens event data"),
        "{invalid}"
    );
    stand.assert_no_path_or_secret_leak(&invalid.to_string());
}

#[tokio::test]
async fn real_lens_recorder_plus_cli_end_to_end_contract() {
    let Some(lens_bin) = real_lens_bin() else {
        return;
    };
    let Some(recorder_bin) = std::env::var_os("RUXN_TEST_LENS_RECORDER_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    else {
        eprintln!(
            "RUXN_TEST_LENS_RECORDER_BIN is not set, so real lens-recorder + lens contract was not tested"
        );
        return;
    };
    assert!(
        recorder_bin.is_file(),
        "RUXN_TEST_LENS_RECORDER_BIN does not exist: {}",
        recorder_bin.display()
    );

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let store_dir = root.join("store");

    let l0_file = root.join("l0.jsonl");
    std::fs::write(
        &l0_file,
        concat!(
            r#"{"id":"h7001-1","ts_ns":1798422100050000000,"guest_ts_ns":null,"source":"host","vm":"rec-vm","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":394264576,"spilled_bytes":0,"cap_bytes":4294967296}}"#,
            "\n",
            r#"{"id":"h7001-2","ts_ns":1798422100950000000,"guest_ts_ns":null,"source":"host","vm":"rec-vm","kind":"gpu.present","pid":null,"proc":null,"data":{"layer":"present_token","context":2,"token":[1,0,28]}}"#,
            "\n",
            r#"{"id":"h7001-3","ts_ns":1798422101050000000,"guest_ts_ns":null,"source":"host","vm":"rec-vm","kind":"gpu.vram","pid":null,"proc":null,"data":{"cap_exceeded":true,"wanted_bytes":88510464,"used_bytes":4286578688,"cap_bytes":4294967296}}"#,
            "\n",
        ),
    )
    .unwrap();
    let guest_file = root.join("guest.jsonl");
    std::fs::write(
        &guest_file,
        concat!(
            r#"{"id":"g7001-1","ts_ns":1798422100000000000,"guest_ts_ns":1798422100000000000,"source":"guest","vm":"rec-vm","kind":"proc.start","pid":5100,"proc":"renderer.exe","data":{"cmdline":"renderer.exe --secret sk-ant-realrec000000000000","api_key":"realrec-secret-value"}}"#,
            "\n",
            r#"{"id":"g7001-2","ts_ns":1798422101100000000,"guest_ts_ns":1798422101100000000,"source":"guest","vm":"rec-vm","kind":"crash.dump","pid":5100,"proc":"renderer.exe","data":{"exception_code":"0xC0000005","module":"renderer.exe","offset":"0x2b10","dump_ref":"host-dump:g7001-2","pdb_required":true}}"#,
            "\n",
        ),
    )
    .unwrap();
    let raw_dump = root.join("crash.dmp");
    std::fs::write(&raw_dump, b"MDMP-REAL-RECORDER-LOCAL-ONLY-DUMP").unwrap();

    // 1. Enable Lens recording for `rec-vm` bound to `vm-rec-1`, and record a run with a local artifact.
    let enable = Command::new(&recorder_bin)
        .args([
            "config", "enable", "--vm", "rec-vm", "--vm-id", "vm-rec-1", "--store",
        ])
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        enable.status.success(),
        "lens-recorder enable failed: {}",
        String::from_utf8_lossy(&enable.stderr)
    );

    let record = Command::new(&recorder_bin)
        .args([
            "record",
            "--vm",
            "rec-vm",
            "--vm-id",
            "vm-rec-1",
            "--run-id",
            "run-rec-001",
            "--l0-file",
        ])
        .arg(&l0_file)
        .arg("--guest-file")
        .arg(&guest_file)
        .arg("--artifact")
        .arg(format!("g7001-2:{}", raw_dump.display()))
        .arg("--store")
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        record.status.success(),
        "lens-recorder record failed: {}",
        String::from_utf8_lossy(&record.stderr)
    );

    // 2. Wire mock guesthouse-vm with `vm-rec-1` (`rec-vm`) and verify MCP queries succeed cleanly.
    let mock_gh = root.join("guesthouse-vm");
    write_program(
        &mock_gh,
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n  list) cat \"{}/vms.json\" ;;\n  *) exit 1 ;;\nesac\n",
            root.display()
        ),
    );
    std::fs::write(
        root.join("vms.json"),
        json!([
            {"id": "vm-rec-1", "name": "rec-vm", "os": "windows", "running": true, "allow_mcp": true}
        ])
        .to_string(),
    )
    .unwrap();

    let backend = Arc::new(
        LocalBackend::with_providers(
            GuesthouseProvider::with_paths(Some(mock_gh), None),
            RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
            None,
            Duration::from_secs(60),
        )
        .with_lens_provider(LensProvider::with_paths(
            Some(lens_bin),
            Some(store_dir.clone()),
        )),
    );

    let targets = backend.list_targets().await.unwrap();
    let rec_target = targets.iter().find(|t| t.id == "vm-rec-1").unwrap();
    assert!(
        rec_target
            .capabilities
            .contains(&"lens_timeline".to_owned())
    );
    assert!(rec_target.capabilities.contains(&"lens_report".to_owned()));

    let tl = backend
        .lens_timeline("rec-vm", LensTimelineRequest::default())
        .await
        .unwrap();
    assert_eq!(tl.target_id, "vm-rec-1");
    assert_eq!(tl.run_id, "run-rec-001");
    assert_eq!(tl.events.len(), 5);
    assert!(
        tl.summary.time_range_ns.is_some(),
        "real CLI object time_range_ns must be preserved: {:?}",
        tl.summary
    );
    let present = tl.events.iter().find(|e| e.kind == "gpu.present").unwrap();
    assert_eq!(present.data["token"], json!([1, 0, 28]));
    let tl_str = serde_json::to_string(&tl).unwrap();
    assert!(
        !tl_str.contains(&root.to_string_lossy().to_string()),
        "{tl_str}"
    );
    assert!(!tl_str.contains("realrec-secret-value"), "{tl_str}");
    assert!(!tl_str.contains("sk-ant-realrec"), "{tl_str}");

    // Paginated timeline must preserve --offset in next step so following it fetches page 2.
    let page1 = backend
        .lens_timeline(
            "rec-vm",
            LensTimelineRequest {
                run_id: Some("run-rec-001".into()),
                limit: Some(2),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page1.events.len(), 2);
    let next_page = page1
        .next
        .iter()
        .find(|s| s.tool == "lens_timeline" && s.arguments.get("offset") == Some(&json!(2)))
        .unwrap_or_else(|| {
            panic!(
                "expected paginated next step with offset=2, got {:?}",
                page1.next
            )
        });
    assert_eq!(next_page.arguments["limit"], json!(2));
    let page2 = backend
        .lens_timeline(
            "rec-vm",
            LensTimelineRequest {
                run_id: Some("run-rec-001".into()),
                limit: Some(2),
                offset: Some(2),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page2.events.len(), 2);
    assert_ne!(page1.events[0].id, page2.events[0].id);

    let crash_id = tl
        .events
        .iter()
        .find(|e| e.kind == "crash.dump")
        .unwrap()
        .id
        .clone();
    let rep = backend
        .lens_report(
            "vm-rec-1",
            LensReportRequest {
                event_id: crash_id,
                run_id: Some(tl.run_id.clone()),
                window: Some("5s".into()),
                context_limit: Some(5),
            },
        )
        .await
        .unwrap();
    assert!(
        rep.artifacts
            .iter()
            .any(|a| (a.reference == "host-dump:g7001-2"
                || a.reference == "artifact:g7001-2/crash.dmp")
                && a.exists
                && a.size_bytes == Some(34)
                && a.policy == "local_only"),
        "expected staged crash.dmp artifact metadata in real CLI report, got {:?}",
        rep.artifacts
    );
    assert!(
        rep.symbols.is_some(),
        "expected sanitized crash symbol diagnostics from real CLI"
    );
    assert!(
        rep.next
            .iter()
            .all(|s| !s.reason.to_ascii_lowercase().contains("pdb path")),
        "host-only --pdb-path placeholder hint must be skipped: {:?}",
        rep.next
    );
    let rep_str = serde_json::to_string(&rep).unwrap();
    assert!(
        !rep_str.contains(&root.to_string_lossy().to_string()),
        "{rep_str}"
    );
    assert!(
        !rep_str.contains("MDMP-REAL-RECORDER-LOCAL-ONLY-DUMP"),
        "{rep_str}"
    );
    assert!(!rep_str.contains("local_path"), "{rep_str}");
    assert!(!rep_str.contains("pdb_paths_used"), "{rep_str}");
    assert!(!rep_str.contains("local_artifacts"), "{rep_str}");
    assert!(!rep_str.contains("possible_causes"), "{rep_str}");

    // 3. VM replacement (new machine `vm-rec-2` reuses name `rec-vm`) MUST be rejected via `vm_id`.
    std::fs::write(
        root.join("vms.json"),
        json!([
            {"id": "vm-rec-2", "name": "rec-vm", "os": "windows", "running": true, "allow_mcp": true}
        ])
        .to_string(),
    )
    .unwrap();
    let swapped = backend
        .lens_timeline("rec-vm", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(
        matches!(swapped, BackendError::Conflict(_)),
        "expected Conflict on VM replacement, got {swapped:?}"
    );

    // 4. Disabling Lens via `lens-recorder config disable` immediately blocks access for `vm-rec-1`.
    std::fs::write(
        root.join("vms.json"),
        json!([
            {"id": "vm-rec-1", "name": "rec-vm", "os": "windows", "running": true, "allow_mcp": true}
        ])
        .to_string(),
    )
    .unwrap();
    let disable = Command::new(&recorder_bin)
        .args(["config", "disable", "--vm", "rec-vm", "--store"])
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(disable.status.success());
    let disabled = backend
        .lens_timeline("vm-rec-1", LensTimelineRequest::default())
        .await
        .unwrap_err();
    assert!(
        matches!(disabled, BackendError::Forbidden(_)),
        "expected Forbidden after disable, got {disabled:?}"
    );
}

fn real_lens_and_recorder_bins() -> Option<(PathBuf, PathBuf)> {
    let lens_bin = real_lens_bin()?;
    let Some(recorder_bin) = std::env::var_os("RUXN_TEST_LENS_RECORDER_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    else {
        eprintln!(
            "RUXN_TEST_LENS_RECORDER_BIN is not set, so real lens-recorder + lens contract was not tested"
        );
        return None;
    };
    assert!(
        recorder_bin.is_file(),
        "RUXN_TEST_LENS_RECORDER_BIN does not exist: {}",
        recorder_bin.display()
    );
    Some((lens_bin, recorder_bin))
}

fn make_real_mcp_server(
    root: &Path,
    store_dir: &Path,
    lens_bin: PathBuf,
    vm_id: &str,
    vm_name: &str,
) -> McpServer {
    let mock_gh = root.join("guesthouse-vm");
    write_program(
        &mock_gh,
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n  list) cat \"{}/vms.json\" ;;\n  *) exit 1 ;;\nesac\n",
            root.display()
        ),
    );
    std::fs::write(
        root.join("vms.json"),
        json!([
            {"id": vm_id, "name": vm_name, "os": "windows", "running": true, "allow_mcp": true}
        ])
        .to_string(),
    )
    .unwrap();

    let backend = Arc::new(
        LocalBackend::with_providers(
            GuesthouseProvider::with_paths(Some(mock_gh), None),
            RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
            None,
            Duration::from_secs(60),
        )
        .with_lens_provider(LensProvider::with_paths(
            Some(lens_bin),
            Some(store_dir.to_path_buf()),
        )),
    );
    McpServer::new(backend)
}

async fn mcp_call_json(
    server: &McpServer,
    id: u64,
    name: &str,
    arguments: Value,
) -> (String, Value) {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments}
    });
    let rpc = server.handle_line(&req.to_string()).await.unwrap();
    assert_eq!(rpc["result"]["isError"], false, "{name} failed: {rpc}");
    let text = rpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let parsed: Value = serde_json::from_str(&text).unwrap();
    (text, parsed)
}

#[tokio::test]
async fn real_lens_recorder_and_cli_host_cap_warnings_reach_mcp_agent() {
    let Some((lens_bin, recorder_bin)) = real_lens_and_recorder_bins() else {
        return;
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let store_dir = root.join("store");

    let enable = Command::new(&recorder_bin)
        .args([
            "config", "enable", "--vm", "cap-vm", "--vm-id", "vm-cap-1", "--store",
        ])
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        enable.status.success(),
        "enable failed: {}",
        String::from_utf8_lossy(&enable.stderr)
    );

    // Sub-case A: Host L0 file hits daemon cap before the later guest event.
    let l0_daemon = root.join("l0-daemon.jsonl");
    let l0_daemon_content = concat!(
        r#"{"id":"h6001-1","ts_ns":1798423100050000000,"guest_ts_ns":null,"source":"host","vm":"cap-vm","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":394264576,"spilled_bytes":0,"cap_bytes":4294967296}}"#,
        "\n",
        r#"{"id":"h6001-2","ts_ns":1798423100150000000,"guest_ts_ns":null,"source":"host","vm":"cap-vm","kind":"gpu.present","pid":null,"proc":null,"data":{"layer":"present_token","context":2,"token":[1,0,9]}}"#,
        "\n",
    );
    std::fs::write(&l0_daemon, l0_daemon_content).unwrap();
    let daemon_cap_bytes = l0_daemon_content.len().to_string();
    let guest_daemon = root.join("guest-daemon.jsonl");
    std::fs::write(
        &guest_daemon,
        concat!(
            r#"{"id":"g6100-1","ts_ns":1798423102150000000,"guest_ts_ns":1798423102150000000,"source":"guest","vm":"cap-vm","kind":"proc.exit","pid":6100,"proc":"game.exe","data":{"exit_code":1,"error":null,"duration_ms":2100}}"#,
            "\n",
        ),
    )
    .unwrap();

    let rec_daemon = Command::new(&recorder_bin)
        .args([
            "record",
            "--vm",
            "cap-vm",
            "--vm-id",
            "vm-cap-1",
            "--run-id",
            "run-daemon-cap",
            "--l0-daemon-max-bytes",
            &daemon_cap_bytes,
            "--l0-file",
        ])
        .arg(&l0_daemon)
        .arg("--guest-file")
        .arg(&guest_daemon)
        .arg("--store")
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        rec_daemon.status.success(),
        "daemon-cap record failed: {}",
        String::from_utf8_lossy(&rec_daemon.stderr)
    );

    // Sub-case B: Recorder run hits --max-bytes cap and drops later events.
    let l0_run_cap = root.join("l0-runcap.jsonl");
    std::fs::write(
        &l0_run_cap,
        concat!(
            r#"{"id":"h6002-1","ts_ns":1798423200050000000,"guest_ts_ns":null,"source":"host","vm":"cap-vm","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":1000,"spilled_bytes":0,"cap_bytes":4000}}"#,
            "\n",
        ),
    )
    .unwrap();
    let guest_run_cap = root.join("guest-runcap.jsonl");
    std::fs::write(
        &guest_run_cap,
        concat!(
            r#"{"id":"g6200-1","ts_ns":1798423202050000000,"guest_ts_ns":1798423202050000000,"source":"guest","vm":"cap-vm","kind":"proc.exit","pid":6200,"proc":"worker.exe","data":{"exit_code":2,"error":null,"duration_ms":2000}}"#,
            "\n",
            r#"{"id":"g6201-1","ts_ns":1798423203050000000,"guest_ts_ns":1798423203050000000,"source":"guest","vm":"cap-vm","kind":"proc.exit","pid":6201,"proc":"dropped.exe","data":{"exit_code":3,"error":"this extra line forces cap_reached truncation in the recorder run","duration_ms":3000}}"#,
            "\n",
        ),
    )
    .unwrap();

    let rec_cap = Command::new(&recorder_bin)
        .args([
            "record",
            "--vm",
            "cap-vm",
            "--vm-id",
            "vm-cap-1",
            "--run-id",
            "run-byte-cap",
            "--max-bytes",
            "520",
            "--l0-file",
        ])
        .arg(&l0_run_cap)
        .arg("--guest-file")
        .arg(&guest_run_cap)
        .arg("--store")
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        rec_cap.status.success(),
        "run-cap record failed: {}",
        String::from_utf8_lossy(&rec_cap.stderr)
    );
    let rec_cap_json: Value = serde_json::from_slice(&rec_cap.stdout).unwrap();
    assert_eq!(
        rec_cap_json["cap_reached"], true,
        "expected cap_reached=true: {rec_cap_json}"
    );

    let server = make_real_mcp_server(root, &store_dir, lens_bin, "vm-cap-1", "cap-vm");
    let root_str = root.to_string_lossy().to_string();

    // Check daemon-cap warning in both lens_timeline and lens_report.
    let (tl_text, tl_val) = mcp_call_json(
        &server,
        1,
        "lens_timeline",
        json!({"target_id": "vm-cap-1", "run_id": "run-daemon-cap"}),
    )
    .await;
    assert!(!tl_text.contains(&root_str), "leaked host root: {tl_text}");
    let tl_warnings: Vec<&str> = tl_val["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(
        tl_warnings.iter().any(|w| {
            w.contains("daemon_l0_max_file_bytes_reached") && w.contains("do not imply GPU idle")
        }),
        "expected daemon-cap warning in lens_timeline, got {tl_warnings:?}"
    );
    let guest_ev_id = tl_val["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["source"] == "guest")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (rep_text, rep_val) = mcp_call_json(
        &server,
        2,
        "lens_report",
        json!({"target_id": "vm-cap-1", "run_id": "run-daemon-cap", "event_id": guest_ev_id}),
    )
    .await;
    assert!(
        !rep_text.contains(&root_str),
        "leaked host root: {rep_text}"
    );
    let rep_warnings: Vec<&str> = rep_val["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(
        rep_warnings.iter().any(|w| {
            w.contains("daemon_l0_max_file_bytes_reached") && w.contains("does not imply GPU idle")
        }),
        "expected daemon-cap warning in lens_report, got {rep_warnings:?}"
    );

    // Check recorder run byte-cap warning in both lens_timeline and lens_report.
    let (cap_tl_text, cap_tl_val) = mcp_call_json(
        &server,
        3,
        "lens_timeline",
        json!({"target_id": "vm-cap-1", "run_id": "run-byte-cap"}),
    )
    .await;
    assert!(
        !cap_tl_text.contains(&root_str),
        "leaked host root: {cap_tl_text}"
    );
    let cap_tl_warnings: Vec<&str> = cap_tl_val["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(
        cap_tl_warnings
            .iter()
            .any(|w| w.contains("cap_reached=true") && w.contains("later events were dropped")),
        "expected run byte-cap warning in lens_timeline, got {cap_tl_warnings:?}"
    );
    let cap_guest_id = cap_tl_val["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["source"] == "guest")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (cap_rep_text, cap_rep_val) = mcp_call_json(
        &server,
        4,
        "lens_report",
        json!({"target_id": "vm-cap-1", "run_id": "run-byte-cap", "event_id": cap_guest_id}),
    )
    .await;
    assert!(
        !cap_rep_text.contains(&root_str),
        "leaked host root: {cap_rep_text}"
    );
    let cap_rep_warnings: Vec<&str> = cap_rep_val["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(
        cap_rep_warnings
            .iter()
            .any(|w| w.contains("cap_reached=true") && w.contains("later events were dropped")),
        "expected run byte-cap warning in lens_report, got {cap_rep_warnings:?}"
    );
}

#[tokio::test]
async fn real_lens_recorder_and_cli_unresynced_vm_pause_warning_reaches_mcp_agent() {
    let Some((lens_bin, recorder_bin)) = real_lens_and_recorder_bins() else {
        return;
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let store_dir = root.join("store");

    let enable = Command::new(&recorder_bin)
        .args([
            "config",
            "enable",
            "--vm",
            "pause-vm",
            "--vm-id",
            "vm-pause-1",
            "--store",
        ])
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(enable.status.success());

    let l0_file = root.join("l0-pause.jsonl");
    std::fs::write(
        &l0_file,
        concat!(
            r#"{"id":"h7001-1","ts_ns":1798424100050000000,"guest_ts_ns":null,"source":"host","vm":"pause-vm","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":2000,"spilled_bytes":0,"cap_bytes":8000}}"#,
            "\n",
            r#"{"id":"h7001-2","ts_ns":1798424100080000000,"guest_ts_ns":null,"source":"host","vm":"pause-vm","kind":"vm.pause","pid":null,"proc":null,"data":{"state":"resumed","paused_ms":3500}}"#,
            "\n",
        ),
    )
    .unwrap();
    let guest_file = root.join("guest-pause.jsonl");
    std::fs::write(
        &guest_file,
        concat!(
            r#"{"id":"g7100-1","ts_ns":1798424100500000000,"guest_ts_ns":1798424100500000000,"source":"guest","vm":"pause-vm","kind":"proc.exit","pid":7100,"proc":"bench.exe","data":{"exit_code":1,"error":null,"duration_ms":450}}"#,
            "\n",
        ),
    )
    .unwrap();

    let rec = Command::new(&recorder_bin)
        .args([
            "record",
            "--vm",
            "pause-vm",
            "--vm-id",
            "vm-pause-1",
            "--run-id",
            "run-pause-001",
            "--l0-file",
        ])
        .arg(&l0_file)
        .arg("--guest-file")
        .arg(&guest_file)
        .arg("--store")
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        rec.status.success(),
        "pause record failed: {}",
        String::from_utf8_lossy(&rec.stderr)
    );

    let server = make_real_mcp_server(root, &store_dir, lens_bin, "vm-pause-1", "pause-vm");
    let root_str = root.to_string_lossy().to_string();

    let (tl_text, tl_val) = mcp_call_json(
        &server,
        10,
        "lens_timeline",
        json!({"target_id": "vm-pause-1", "run_id": "run-pause-001"}),
    )
    .await;
    assert!(!tl_text.contains(&root_str), "leaked host root: {tl_text}");
    let tl_warnings: Vec<&str> = tl_val["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(
        tl_warnings.iter().any(|w| {
            w.contains("vm.pause resumed")
                && w.contains("paused_ms=3500")
                && w.contains("--clock-sync")
                && w.contains("may have shifted")
        }),
        "expected un-resynced vm.pause warning in lens_timeline, got {tl_warnings:?}"
    );

    let guest_ev_id = tl_val["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["source"] == "guest")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (rep_text, rep_val) = mcp_call_json(
        &server,
        11,
        "lens_report",
        json!({"target_id": "vm-pause-1", "run_id": "run-pause-001", "event_id": guest_ev_id}),
    )
    .await;
    assert!(
        !rep_text.contains(&root_str),
        "leaked host root: {rep_text}"
    );
    let rep_warnings: Vec<&str> = rep_val["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(
        rep_warnings.iter().any(|w| {
            w.contains("vm.pause resumed")
                && w.contains("paused_ms=3500")
                && w.contains("--clock-sync")
                && w.contains("may have shifted")
        }),
        "expected un-resynced vm.pause warning in lens_report, got {rep_warnings:?}"
    );
}

#[tokio::test]
async fn real_lens_recorder_multi_vm_l0_skip_and_cli_query_end_to_end() {
    let Some((lens_bin, recorder_bin)) = real_lens_and_recorder_bins() else {
        return;
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let store_dir = root.join("store");

    let enable = Command::new(&recorder_bin)
        .args([
            "config",
            "enable",
            "--vm",
            "multi-vm",
            "--vm-id",
            "vm-multi-1",
            "--store",
        ])
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(enable.status.success());

    let l0_file = root.join("l0-multi.jsonl");
    std::fs::write(
        &l0_file,
        concat!(
            r#"{"id":"h8001-1","ts_ns":1798425100010000000,"guest_ts_ns":null,"source":"host","vm":"other-slot","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":100,"spilled_bytes":0,"cap_bytes":1000}}"#,
            "\n",
            r#"{"id":"h8001-2","ts_ns":1798425100020000000,"guest_ts_ns":null,"source":"host","vm":"run-14","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":100,"spilled_bytes":0,"cap_bytes":1000}}"#,
            "\n",
            r#"{"id":"h8001-3","ts_ns":1798425100050000000,"guest_ts_ns":null,"source":"host","vm":"run-14","kind":"gpu.present","pid":null,"proc":null,"data":{"layer":"present_token","context":1,"token":[1,0,4]}}"#,
            "\n",
        ),
    )
    .unwrap();
    let guest_file = root.join("guest-multi.jsonl");
    std::fs::write(
        &guest_file,
        concat!(
            r#"{"id":"g8100-1","ts_ns":1798425100060000000,"guest_ts_ns":1798425100060000000,"source":"guest","vm":"multi-vm","kind":"proc.start","pid":8100,"proc":"viewer.exe","data":{"cmdline":"viewer.exe"}}"#,
            "\n",
        ),
    )
    .unwrap();

    let rec = Command::new(&recorder_bin)
        .args([
            "record",
            "--vm",
            "multi-vm",
            "--vm-id",
            "vm-multi-1",
            "--run-id",
            "run-multi-001",
            "--l0-vm",
            "run-14",
            "--l0-since-ns",
            "1798425100030000000",
            "--l0-file",
        ])
        .arg(&l0_file)
        .arg("--guest-file")
        .arg(&guest_file)
        .arg("--store")
        .arg(&store_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        rec.status.success(),
        "multi-vm record failed: {}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let rec_json: Value = serde_json::from_slice(&rec.stdout).unwrap();
    assert_eq!(rec_json["l0_skipped_other_vm"], 1);
    assert_eq!(rec_json["l0_skipped_before_since"], 1);
    let rec_warnings: Vec<&str> = rec_json["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(
        rec_warnings
            .iter()
            .any(|w| w.contains("skipped 1 event(s) from other VM(s)")),
        "expected skipped-other-vm warning in recorder output: {rec_warnings:?}"
    );
    assert!(
        rec_warnings
            .iter()
            .any(|w| w.contains("before --l0-since-ns 1798425100030000000")),
        "expected skipped-before-since warning in recorder output: {rec_warnings:?}"
    );

    let server = make_real_mcp_server(root, &store_dir, lens_bin, "vm-multi-1", "multi-vm");
    let root_str = root.to_string_lossy().to_string();

    let (tl_text, tl_val) = mcp_call_json(
        &server,
        20,
        "lens_timeline",
        json!({"target_id": "vm-multi-1", "run_id": "run-multi-001"}),
    )
    .await;
    assert!(!tl_text.contains(&root_str), "leaked host root: {tl_text}");
    let tl_warnings: Vec<&str> = tl_val["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(
        tl_warnings
            .iter()
            .any(|w| w.contains("skipped 1 event(s) from other VM(s)") && w.contains("multi-vm")),
        "expected skipped-other-vm warning in lens_timeline, got {tl_warnings:?}"
    );
    assert!(
        tl_warnings
            .iter()
            .any(|w| w.contains("before --l0-since-ns") && w.contains("multi-vm")),
        "expected skipped-before-since warning in lens_timeline, got {tl_warnings:?}"
    );
    let events = tl_val["events"].as_array().unwrap();
    assert_eq!(events.len(), 2, "only kept host + guest events: {events:?}");
    assert!(events.iter().all(|e| e["vm"] == "multi-vm"));
    let host_ev_id = events.iter().find(|e| e["source"] == "host").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (rep_text, rep_val) = mcp_call_json(
        &server,
        21,
        "lens_report",
        json!({"target_id": "vm-multi-1", "run_id": "run-multi-001", "event_id": host_ev_id}),
    )
    .await;
    assert!(
        !rep_text.contains(&root_str),
        "leaked host root: {rep_text}"
    );
    assert_eq!(rep_val["event"]["kind"], "gpu.present");
    assert_eq!(rep_val["event"]["data"]["token"], json!([1, 0, 4]));
    let rep_warnings: Vec<&str> = rep_val["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert!(
        rep_warnings
            .iter()
            .any(|w| w.contains("skipped 1 event(s) from other VM(s)") && w.contains("multi-vm")),
        "expected skipped-other-vm warning in lens_report, got {rep_warnings:?}"
    );
    assert!(
        rep_warnings
            .iter()
            .any(|w| w.contains("before --l0-since-ns") && w.contains("multi-vm")),
        "expected skipped-before-since warning in lens_report, got {rep_warnings:?}"
    );
}

#[tokio::test]
async fn real_lens_cli_pagination_preserves_earlier_pages_centered_around_and_time_filters() {
    let Some(lens_bin) = real_lens_bin() else {
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let store_dir = root.join("lens-store");
    let vm_dir = store_dir.join("vms/page-vm");
    let run_dir = vm_dir.join("runs/run-page-001");
    std::fs::create_dir_all(&run_dir).unwrap();

    std::fs::write(
        vm_dir.join("config.json"),
        json!({
            "schema_version": 1,
            "vm": "page-vm",
            "vm_id": "vm-page-1",
            "enabled": true
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        run_dir.join("run.json"),
        json!({
            "schema_version": 1,
            "run_id": "run-page-001",
            "vm": "page-vm",
            "vm_id": "vm-page-1",
            "started_ts_ns": 1_798_500_000_000_000_000u64,
            "ended_ts_ns": 1_798_500_001_800_000_000u64
        })
        .to_string(),
    )
    .unwrap();

    // 1,800 valid V1 `gpu.present` events spaced 1ms apart; 500 pretty-printed events exceed
    // MCP's 128 KiB response cap and truncate cleanly to 250 events.
    let base_ts = 1_798_500_000_000_000_000u64;
    let mut jsonl = String::new();
    for i in 1..=1800u64 {
        let ev = json!({
            "id": format!("h10-{i}"),
            "ts_ns": base_ts + i * 1_000_000,
            "guest_ts_ns": null,
            "source": "host",
            "vm": "page-vm",
            "kind": "gpu.present",
            "pid": null,
            "proc": null,
            "data": {
                "layer": "present_token",
                "context": 1,
                "token": [1, 0, i]
            }
        });
        jsonl.push_str(&ev.to_string());
        jsonl.push('\n');
    }
    std::fs::write(run_dir.join("events.jsonl"), jsonl).unwrap();

    let gh_bin = root.join("guesthouse-vm");
    write_program(
        &gh_bin,
        r#"#!/bin/sh
if [ "$1" = "list" ] && [ "$2" = "--json" ]; then
  printf '%s\n' '[{"id":"vm-page-1","name":"page-vm","os":"windows","running":true,"allow_mcp":true}]'
  exit 0
fi
exit 1
"#,
    );

    let backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(gh_bin), None),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    )
    .with_lens_provider(LensProvider::with_paths(Some(lens_bin), Some(store_dir)));

    // 1. offset=600, limit=500 -> byte-cap truncates to <500 events; forward next advances
    //    without skipping, while earlier page stays at 100.
    let mid = backend
        .lens_timeline(
            "vm-page-1",
            LensTimelineRequest {
                run_id: Some("run-page-001".into()),
                limit: Some(500),
                offset: Some(600),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(mid.events[0].id, "h10-601");
    assert!(mid.events.len() < 500 && !mid.events.is_empty());
    let expected_mid_next = 600 + mid.events.len();
    assert!(
        mid.next.iter().any(|s| s.tool == "lens_timeline"
            && s.arguments.get("offset") == Some(&json!(expected_mid_next))),
        "expected forward offset {expected_mid_next}, got {:?}",
        mid.next
    );
    assert!(
        mid.next
            .iter()
            .any(|s| s.tool == "lens_timeline" && s.arguments.get("offset") == Some(&json!(100))),
        "expected preserved earlier offset 100, got {:?}",
        mid.next
    );

    // 2. Centered `--around h10-901 --window 5s --limit 500` (offset omitted):
    //    CLI centers at effective_offset=650; following the suggested forward page must resume
    //    immediately after the last returned event (no rewind to 251).
    let centered = backend
        .lens_timeline(
            "vm-page-1",
            LensTimelineRequest {
                run_id: Some("run-page-001".into()),
                around: Some("h10-901".into()),
                window: Some("5s".into()),
                limit: Some(500),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(centered.events[0].id, "h10-651");
    let expected_centered_next = 650 + centered.events.len();
    let centered_fwd = centered
        .next
        .iter()
        .find(|s| {
            s.tool == "lens_timeline"
                && s.arguments.get("offset") == Some(&json!(expected_centered_next))
        })
        .unwrap_or_else(|| {
            panic!(
                "expected centered forward offset {expected_centered_next}, got {:?}",
                centered.next
            )
        });
    assert!(
        centered
            .next
            .iter()
            .any(|s| s.tool == "lens_timeline" && s.arguments.get("offset") == Some(&json!(150))),
        "expected earlier centered offset 150, got {:?}",
        centered.next
    );
    let mut follow_obj = centered_fwd.arguments.as_object().unwrap().clone();
    follow_obj.remove("target_id");
    let follow_req: LensTimelineRequest =
        serde_json::from_value(serde_json::Value::Object(follow_obj)).unwrap();
    let centered_page2 = backend
        .lens_timeline("vm-page-1", follow_req)
        .await
        .unwrap();
    assert_eq!(
        centered_page2.events[0].id,
        format!("h10-{}", expected_centered_next + 1)
    );

    // 3. Explicit `offset: Some(0)` with `around` disables auto-centering and starts at h10-1.
    let zero_around = backend
        .lens_timeline(
            "vm-page-1",
            LensTimelineRequest {
                run_id: Some("run-page-001".into()),
                around: Some("h10-901".into()),
                window: Some("5s".into()),
                limit: Some(50),
                offset: Some(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(zero_around.events[0].id, "h10-1");

    // 4. `--since-ns` / `--until-ns` pagination preserves time bounds when following next page.
    let since_301 = base_ts + 301 * 1_000_000;
    let until_600 = base_ts + 600 * 1_000_000;
    let bounded = backend
        .lens_timeline(
            "vm-page-1",
            LensTimelineRequest {
                run_id: Some("run-page-001".into()),
                since_ns: Some(since_301),
                until_ns: Some(until_600),
                limit: Some(100),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(bounded.events[0].id, "h10-301");
    assert_eq!(bounded.events.len(), 100);
    let bounded_fwd = bounded
        .next
        .iter()
        .find(|s| s.tool == "lens_timeline" && s.arguments.get("offset") == Some(&json!(100)))
        .expect("bounded next page");
    assert_eq!(bounded_fwd.arguments["since_ns"], json!(since_301));
    assert_eq!(bounded_fwd.arguments["until_ns"], json!(until_600));
    let mut b_obj = bounded_fwd.arguments.as_object().unwrap().clone();
    b_obj.remove("target_id");
    let b_req: LensTimelineRequest =
        serde_json::from_value(serde_json::Value::Object(b_obj)).unwrap();
    let bounded_p2 = backend.lens_timeline("vm-page-1", b_req).await.unwrap();
    assert_eq!(bounded_p2.events[0].id, "h10-401");

    // 5. `--last 500ms` pagination preserves the CLI-resolved `--since` bound across pages.
    let last_p1 = backend
        .lens_timeline(
            "vm-page-1",
            LensTimelineRequest {
                run_id: Some("run-page-001".into()),
                last: Some("500ms".into()),
                limit: Some(100),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(last_p1.events[0].id, "h10-1300");
    let last_fwd = last_p1
        .next
        .iter()
        .find(|s| s.tool == "lens_timeline" && s.arguments.get("offset") == Some(&json!(100)))
        .expect("last=500ms next page");
    assert!(
        last_fwd.arguments.get("since_ns").is_some(),
        "expected resolved since_ns in last=500ms pagination: {:?}",
        last_fwd.arguments
    );
    let mut l_obj = last_fwd.arguments.as_object().unwrap().clone();
    l_obj.remove("target_id");
    let l_req: LensTimelineRequest =
        serde_json::from_value(serde_json::Value::Object(l_obj)).unwrap();
    let last_p2 = backend.lens_timeline("vm-page-1", l_req).await.unwrap();
    assert_eq!(last_p2.events[0].id, "h10-1400");

    // 6. Default `limit: None` with `around` passes `--limit 100` so the CLI centers 100 events
    //    around h10-901 (h10-851..=h10-950) instead of centering 200 and dropping the anchor.
    let default_around = backend
        .lens_timeline(
            "vm-page-1",
            LensTimelineRequest {
                run_id: Some("run-page-001".into()),
                around: Some("h10-901".into()),
                window: Some("5s".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(default_around.events.len(), 100);
    assert_eq!(default_around.events[0].id, "h10-851");
    assert!(
        default_around.events.iter().any(|e| e.id == "h10-901"),
        "anchor event h10-901 must be centered inside the default-limit slice"
    );
    assert!(
        default_around
            .next
            .iter()
            .any(|s| s.tool == "lens_timeline" && s.arguments.get("offset") == Some(&json!(950))),
        "expected next offset 950, got {:?}",
        default_around.next
    );
    assert!(
        default_around
            .next
            .iter()
            .any(|s| s.tool == "lens_timeline" && s.arguments.get("offset") == Some(&json!(750))),
        "expected earlier offset 750, got {:?}",
        default_around.next
    );
}
