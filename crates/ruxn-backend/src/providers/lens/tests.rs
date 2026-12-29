use ruxn_api::{
    LENS_SCHEMA_VERSION, LensEvent, LensEventSource, LensNextStep, LensTimelineSummary,
    MAX_LENS_OFFSET, MAX_LENS_RESPONSE_BYTES, REDACTED, sanitize_event_text, sanitize_text_strict,
};
use serde_json::{Value, json};

use super::pagination::*;
use super::sanitize::*;
use super::store::*;
use super::*;

#[test]
fn scrub_preserves_gpu_present_numeric_token_and_redacts_secrets() {
    let mut present = json!({
        "layer": "present_token",
        "context": 2,
        "token": [1, 0, 28],
        "api_token": "ghp_secret123456"
    });
    let mut count = 0;
    scrub_event_data("gpu.present", &mut present, &[], true, &mut count);
    assert_eq!(present["token"], json!([1, 0, 28]));
    assert_eq!(present["api_token"], REDACTED);
    assert_eq!(count, 1);

    let mut bad_present = json!({"token": "secret-string", "note": "host D:\\host\\dump.dmp"});
    scrub_event_data("gpu.present", &mut bad_present, &[], true, &mut count);
    assert_eq!(bad_present["token"], REDACTED);
    assert!(!bad_present["note"].as_str().unwrap().contains("dump.dmp"));

    let mut other_kind = json!({
        "token": [1, 0, 28],
        "cwd": "C:\\lens-work\\src",
        "cmdline": "app --auth Bearer eyJabc123 --key sk-ant-xyz987 AKIAIOSFODNN7EXAMPLE"
    });
    scrub_event_data("proc.start", &mut other_kind, &[], false, &mut count);
    assert_eq!(other_kind["token"], REDACTED);
    assert_eq!(other_kind["cwd"], "C:\\lens-work\\src");
    let cmdline = other_kind["cmdline"].as_str().unwrap();
    assert!(!cmdline.contains("eyJabc123"), "{cmdline}");
    assert!(!cmdline.contains("sk-ant-xyz987"), "{cmdline}");
    assert!(!cmdline.contains("AKIAIOSFODNN7EXAMPLE"), "{cmdline}");
}

#[test]
fn rewrite_next_strips_host_paths_secrets_and_unknown_commands() {
    let raw = json!([
        {
            "command": "lens report --id h5201-2 --events /home/user/.local/state/guesthouse/lens/vms/win/runs/r1/events.jsonl --pdb-path /home/user/pdb --json",
            "reason": "Inspect crash from /custom/store/events.jsonl"
        },
        {
            "command": "lens timeline --vm win --events /tmp/evil.jsonl --around h5201-2 --window 5s --kind gpu.vram --proc ghp_secret123456 --json",
            "reason": "Surrounding GPU events"
        },
        {
            "command": "cdb -z /home/user/crash.dmp",
            "reason": "Raw debugger command"
        }
    ]);
    let mut redactions = 0;
    let mut truncated = false;
    let steps = rewrite_next_steps(
        Some(&raw),
        "vm-id-1",
        "run-001",
        &["/custom/store/events.jsonl".into()],
        &mut redactions,
        &mut truncated,
    );
    assert_eq!(steps.len(), 2);
    assert!(!truncated);
    assert_eq!(steps[0].tool, "lens_report");
    assert_eq!(
        steps[0].arguments,
        json!({"target_id": "vm-id-1", "run_id": "run-001", "event_id": "h5201-2"})
    );
    assert!(!steps[0].reason.contains("/custom/store"));

    assert_eq!(steps[1].tool, "lens_timeline");
    assert!(steps[1].arguments.get("proc").is_none());
    assert_eq!(
        steps[1].arguments,
        json!({
            "target_id": "vm-id-1",
            "run_id": "run-001",
            "around": "h5201-2",
            "window": "5s",
            "kind": "gpu.vram"
        })
    );
}

#[test]
fn sanitize_metadata_strips_host_paths_raw_dumps_and_possible_causes() {
    let raw = json!({
        "resolution_mode": "module_offset_fallback",
        "pdb_paths_used": ["/home/user/symbols/app.pdb"],
        "local_artifacts": ["/custom/state/artifacts/h1-1/crash.dmp"],
        "raw_dump": "TVpQ...",
        "possible_causes": ["out of memory"],
        "note": "loaded D:\\secrets\\dump.dmp and \\\\fileserver\\share\\a.dmp and /custom/dir/x",
        "frames": [
            {"module": "app.exe", "offset": "0x1a40", "source_file": "src/main.c", "local_path": "/home/user/x"},
            {"module": "app.exe", "offset": "0x1a48", "source_file": "/custom/build/main.c"},
            {"module": "app.exe", "offset": "0x1a50", "source_file": "C:\\Users\\op\\main.c"},
            {"module": "app.exe", "offset": "0x1a58", "source_file": "../outside/main.c"}
        ]
    });
    let mut redactions = 0;
    let mut truncated = false;
    let clean = sanitize_metadata_value(
        &raw,
        &["/home/user".into()],
        &mut redactions,
        &mut truncated,
    );
    assert_eq!(clean["resolution_mode"], "module_offset_fallback");
    assert!(clean.get("pdb_paths_used").is_none());
    assert!(clean.get("local_artifacts").is_none());
    assert!(clean.get("raw_dump").is_none());
    assert!(clean.get("possible_causes").is_none());
    let note = clean["note"].as_str().unwrap();
    assert!(!note.contains("secrets"), "{note}");
    assert!(!note.contains("fileserver"), "{note}");
    assert!(!note.contains("/custom/dir"), "{note}");
    assert_eq!(clean["frames"][0]["source_file"], "src/main.c");
    assert!(clean["frames"][0].get("local_path").is_none());
    assert_eq!(clean["frames"][1]["source_file"], "<host-path>");
    assert_eq!(clean["frames"][2]["source_file"], "<host-path>");
    assert_eq!(clean["frames"][3]["source_file"], "<host-path>");
}

#[test]
fn resolve_run_sync_fails_closed_when_runs_exceed_scan_limit() {
    let dir = tempfile::tempdir().unwrap();
    let vm_dir = dir.path().join("vms/work");
    let runs_dir = vm_dir.join("runs");
    std::fs::create_dir_all(&runs_dir).unwrap();
    let cfg_path = vm_dir.join("config.json");
    std::fs::write(
        &cfg_path,
        json!({"schema_version": 1, "vm": "work", "vm_id": "vm-1", "enabled": true}).to_string(),
    )
    .unwrap();
    for i in 1..=3u64 {
        let rdir = runs_dir.join(format!("run-{i}"));
        std::fs::create_dir_all(&rdir).unwrap();
        std::fs::write(
            rdir.join("run.json"),
            json!({
                "schema_version": 1,
                "run_id": format!("run-{i}"),
                "vm": "work",
                "vm_id": "vm-1",
                "started_ts_ns": i * 100
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(rdir.join("events.jsonl"), "").unwrap();
    }
    let canonical_vm_dir = std::fs::canonicalize(&vm_dir).unwrap();
    let (_, config_identity) =
        read_bounded_regular_file(&cfg_path, &canonical_vm_dir, MAX_STORE_META_BYTES).unwrap();
    let store = ResolvedVmStore {
        vm_dir,
        canonical_vm_dir,
        store_vm: "work".into(),
        target_id: "vm-1".into(),
        machine_id: "vm-1".into(),
        config_identity,
    };
    let bindings = HashMap::new();
    let deadline = Instant::now() + Duration::from_secs(5);

    // Latest-run scan with cap=2 over 3 runs must fail closed with Conflict rather than
    // silently picking a potentially older run.
    let err = resolve_run_sync(&store, None, "work", &bindings, 2, deadline).unwrap_err();
    assert!(matches!(err, BackendError::Conflict(_)), "{err:?}");
    assert!(err.to_string().contains("run_id"), "{err}");

    // Explicit run_id still succeeds directly.
    let explicit = resolve_run_sync(&store, Some("run-3"), "work", &bindings, 2, deadline).unwrap();
    assert_eq!(explicit.run_id, "run-3");
}

#[test]
fn sanitize_scrubs_full_path_even_with_profile_prefix_and_conjunction_dirs() {
    let prefixes = vec![
        r"C:\Users\Jane Operator".to_owned(),
        "/home/user".to_owned(),
    ];
    let mut r = 0usize;
    assert_eq!(
        sanitize_event_text(
            r"C:\Users\Jane Operator\AppData\Local\secret file.ini",
            &prefixes,
            &mut r
        ),
        "<host-path>"
    );
    assert_eq!(
        sanitize_event_text(
            r"C:\Users\Jane Operator\Research and Development\secret.cfg",
            &prefixes,
            &mut r
        ),
        "<host-path>"
    );
    assert_eq!(
        sanitize_text_strict(
            r"loaded C:\Program Files\App of the Year\demo.dll and C:\Users\Jane Operator\Research and Development\a.dmp",
            &prefixes,
            &mut r
        ),
        "loaded <host-path> and <host-path>"
    );
    assert_eq!(
        sanitize_event_text(
            r"C:\Users\Jane Operator\Department of Health and Human Services\secret file copy.ini",
            &prefixes,
            &mut r
        ),
        "<host-path>"
    );
    assert_eq!(
        sanitize_text_strict(
            r"C:\Users\Jane Operator\Department of Health and Human Services\secret file copy.ini and done",
            &prefixes,
            &mut r
        ),
        "<host-path> and done"
    );
    assert_eq!(
        sanitize_text_strict(
            r"open C:\Users\Example\secret file copy.ini: Access denied",
            &prefixes,
            &mut r
        ),
        "open <host-path>: Access denied"
    );
    assert_eq!(
        sanitize_text_strict(
            "loaded /home/example/secret file copy.ini.",
            &prefixes,
            &mut r
        ),
        "loaded <host-path>."
    );
    assert_eq!(
        sanitize_text_strict(
            "loaded /home/example/secret file copy.ini. Next error.log",
            &prefixes,
            &mut r
        ),
        "loaded <host-path>. Next error.log"
    );
    assert_eq!(
        sanitize_text_strict(
            "loaded /home/example/secret file copy.ini. Retry 1/3 failed",
            &prefixes,
            &mut r
        ),
        "loaded <host-path>. Retry 1/3 failed"
    );
    assert_eq!(
        sanitize_text_strict(
            "loaded /home/example/a.dmp Retry 1/3 failed",
            &prefixes,
            &mut r
        ),
        "loaded <host-path> Retry 1/3 failed"
    );
    assert_eq!(
        sanitize_text_strict(
            "loaded /home/example/a.dmp Retry 1/3: failed",
            &prefixes,
            &mut r
        ),
        "loaded <host-path> Retry 1/3: failed"
    );
    assert_eq!(
        sanitize_event_text(r"C:\Users\Example\Backup copy.7z.001", &prefixes, &mut r),
        "<host-path>"
    );
    assert_eq!(
        sanitize_text_strict(r"C:\Users\Example\Backup copy.7z.001", &prefixes, &mut r),
        "<host-path>"
    );
    assert_eq!(
        sanitize_event_text(
            r"C:\Users\Example\Backup copy.2026-12-29.zip",
            &prefixes,
            &mut r
        ),
        "<host-path>"
    );
    assert_eq!(
        sanitize_text_strict(
            r"C:\Users\Example\Backup copy.2026-12-29.zip",
            &prefixes,
            &mut r
        ),
        "<host-path>"
    );
    assert_eq!(
        sanitize_event_text(r"C:\Users\Example\Invoice No. 12345.pdf", &prefixes, &mut r),
        "<host-path>"
    );
    assert_eq!(
        sanitize_text_strict(r"C:\Users\Example\Invoice No. 12345.pdf", &prefixes, &mut r),
        "<host-path>"
    );
    assert_eq!(
        sanitize_event_text(
            r"C:\Users\Example\Stand 31.12. 2025\report.ini",
            &prefixes,
            &mut r
        ),
        "<host-path>"
    );
    assert_eq!(
        sanitize_text_strict(
            r"C:\Users\Example\Stand 31.12. 2025\report.ini",
            &prefixes,
            &mut r
        ),
        "<host-path>"
    );
    assert_eq!(
        sanitize_text_strict(
            "/home/user/Department of Health and Human Services/secret file copy.log from /tmp/run/events.jsonl",
            &prefixes,
            &mut r
        ),
        "<host-path> from <host-path>"
    );
    // Linear-time guard: many words before a path separator must complete instantly.
    let long_path = format!(
        r"C:\Users\Jane\{}tail\secret file copy.ini",
        "word ".repeat(2_000)
    );
    assert_eq!(
        sanitize_text_strict(&long_path, &prefixes, &mut r),
        "<host-path>"
    );
}

#[test]
fn parse_timeline_summary_accepts_object_and_array_time_ranges() {
    let mut redactions = 0;
    let obj_summary = parse_timeline_summary(
        Some(&json!({
            "total_events_in_file": 2652,
            "matched_events": 2561,
            "returned_events": 20,
            "truncated": true,
            "time_range_ns": {
                "start_ns": 1798542599658203750_u64,
                "end_ns": 1798542780853259839_u64,
                "duration_ms": 181195
            },
            "counts_by_kind": {"gpu.present": 2561},
            "counts_by_source": {"host": 2561},
            "redactions_applied": 0
        })),
        20,
        false,
        &[],
        &mut redactions,
    );
    assert_eq!(
        obj_summary.time_range_ns,
        Some([1798542599658203750, 1798542780853259839])
    );

    let arr_summary = parse_timeline_summary(
        Some(&json!({
            "time_range_ns": [100_u64, 200_u64]
        })),
        2,
        false,
        &[],
        &mut redactions,
    );
    assert_eq!(arr_summary.time_range_ns, Some([100, 200]));
}

#[test]
fn rewrite_next_preserves_timeline_offset_and_skips_pdb_placeholders() {
    let raw = json!([
        {
            "command": "lens timeline --events /srv/vm/events.jsonl --vm lmcp-a --kind gpu.present --offset 20 --limit 20 --json",
            "reason": "Fetch next page of timeline events (2541 remaining)"
        },
        {
            "command": "lens timeline --events /srv/vm/events.jsonl --vm lmcp-a --offset 99999999 --limit 20 --json",
            "reason": "Out-of-bounds offset must be dropped"
        },
        {
            "command": "lens report --id g9001-2 --events /srv/vm/events.jsonl --vm lmcp-a --artifacts-dir /srv/vm/artifacts --pdb-path '<LOCAL_PDB_PATH>' --json",
            "reason": "Re-run crash report with an explicit local PDB path"
        }
    ]);
    let mut redactions = 0;
    let mut truncated = false;
    let steps = rewrite_next_steps(
        Some(&raw),
        "lmcp-a",
        "run-live-001",
        &[],
        &mut redactions,
        &mut truncated,
    );
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert_eq!(steps[0].tool, "lens_timeline");
    assert_eq!(
        steps[0].arguments,
        json!({
            "target_id": "lmcp-a",
            "run_id": "run-live-001",
            "kind": "gpu.present",
            "limit": 20,
            "offset": 20
        })
    );
}

#[test]
fn lens_store_dir_prefers_explicit_env_then_platform_default() {
    assert_eq!(
        lens_store_dir_from_env(
            Some(OsString::from("/explicit/lens")),
            Some(OsString::from("/gh/lens")),
            Some(OsString::from("/Users/u")),
            Some(OsString::from("/xdg/state")),
        ),
        Some(PathBuf::from("/explicit/lens"))
    );
    assert_eq!(
        lens_store_dir_from_env(
            Some(OsString::new()),
            Some(OsString::from("/gh/lens")),
            Some(OsString::from("/Users/u")),
            Some(OsString::from("/xdg/state")),
        ),
        Some(PathBuf::from("/gh/lens"))
    );

    assert_eq!(
        lens_store_dir_from_env(
            None,
            None,
            Some(OsString::from("/home/u")),
            Some(OsString::from("/xdg/state")),
        ),
        Some(PathBuf::from("/xdg/state/guesthouse/lens"))
    );
    assert_eq!(
        lens_store_dir_from_env(None, None, Some(OsString::from("/home/u")), None),
        Some(PathBuf::from("/home/u/.local/state/guesthouse/lens"))
    );
}

fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[test]
fn discover_lens_cli_prefers_env_then_bundled_path_app_helper_and_home() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let lens_bin = root.join("env-lens");
    let gh_lens_bin = root.join("gh-lens");
    let bundled_bin = root.join("bundled-lens");
    let path_bin = root.join("path-lens");
    let home_dir = root.join("home");
    let local_bin = home_dir.join(".local/bin/lens");
    let lib_bin = home_dir.join(".local/lib/guesthouse/current/lens");
    for file in [
        &lens_bin,
        &gh_lens_bin,
        &bundled_bin,
        &path_bin,
        &local_bin,
        &lib_bin,
    ] {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, "stub").unwrap();
        make_executable(file);
    }

    // LENS_BIN wins when it exists and is executable.
    assert_eq!(
        discover_lens_cli_with(
            Some(lens_bin.as_os_str().to_owned()),
            Some(gh_lens_bin.as_os_str().to_owned()),
            || Some(bundled_bin.clone()),
            || Some(path_bin.clone()),
            Some(home_dir.as_os_str().to_owned()),
        ),
        Some(lens_bin.clone())
    );

    // Nonexistent LENS_BIN falls back to GUESTHOUSE_LENS_BIN.
    let missing = root.join("does-not-exist");
    assert_eq!(
        discover_lens_cli_with(
            Some(missing.as_os_str().to_owned()),
            Some(gh_lens_bin.as_os_str().to_owned()),
            || Some(bundled_bin.clone()),
            || Some(path_bin.clone()),
            Some(home_dir.as_os_str().to_owned()),
        ),
        Some(gh_lens_bin.clone())
    );

    // Non-executable (0644 / 0601) GUESTHOUSE_LENS_BIN falls back through bundled -> PATH -> home.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let non_exec = root.join("non-exec-lens");
        std::fs::write(&non_exec, "not executable").unwrap();
        for mode in [0o644u32, 0o601u32] {
            std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                discover_lens_cli_with(
                    None,
                    Some(non_exec.as_os_str().to_owned()),
                    || None,
                    || Some(path_bin.clone()),
                    Some(home_dir.as_os_str().to_owned()),
                ),
                Some(path_bin.clone()),
                "mode {mode:#o} override must not shadow working binary"
            );
        }
    }

    // Without bundled/PATH, prefers executable ~/.local/bin/lens then
    // ~/.local/lib/guesthouse/current/lens (skipping non-executable ~/.local/bin/lens).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&local_bin, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            discover_lens_cli_with(
                None,
                None,
                || None,
                || None,
                Some(home_dir.as_os_str().to_owned()),
            ),
            Some(lib_bin.clone())
        );
        make_executable(&local_bin);
    }
    assert_eq!(
        discover_lens_cli_with(
            None,
            None,
            || None,
            || None,
            Some(home_dir.as_os_str().to_owned()),
        ),
        Some(local_bin.clone())
    );
    std::fs::remove_file(&local_bin).unwrap();
    assert_eq!(
        discover_lens_cli_with(
            None,
            None,
            || None,
            || None,
            Some(home_dir.as_os_str().to_owned()),
        ),
        Some(lib_bin)
    );
}

#[test]
fn scrub_host_paths_handles_unicode_backticks_and_macos_data_volume() {
    let mut r = 0usize;
    assert_eq!(
        sanitize_text_strict(
            "failed reading /Users/jörg/Library/Application Support/Guesthouse/Lens/vms/win/events.jsonl",
            &[],
            &mut r,
        ),
        "failed reading <host-path>"
    );
    assert_eq!(
        sanitize_text_strict("cannot open `/über/geheim.txt` for read", &[], &mut r),
        "cannot open `<host-path> for read"
    );
    // Non-ASCII relative path must not be mistaken for an absolute Unix path.
    assert_eq!(
        sanitize_text_strict("relative café/logs/run.txt", &[], &mut r),
        "relative café/logs/run.txt"
    );
}

#[test]
fn scrub_host_paths_handles_nfd_combining_marks_without_false_positives() {
    let mut r = 0usize;
    // NFD absolute Unix path matches NFC behavior and is redacted in full.
    assert_eq!(
        sanitize_text_strict("/u\u{0308}ber/geheim.txt", &[], &mut r),
        "<host-path>"
    );
    assert_eq!(
        sanitize_event_text("/u\u{0308}ber/geheim.txt", &[], &mut r),
        "<host-path>"
    );
    assert_eq!(
        sanitize_text_strict("/über/geheim.txt", &[], &mut r),
        "<host-path>"
    );
    // NFD macOS paths (including multi-word directories) are redacted in full.
    assert_eq!(
        sanitize_text_strict("/Users/jo\u{0308}rg/Library/foo.txt", &[], &mut r),
        "<host-path>"
    );
    assert_eq!(
        sanitize_event_text("/Users/jo\u{0308}rg/Library/foo.txt", &[], &mut r),
        "<host-path>"
    );
    assert_eq!(
        sanitize_text_strict(
            "failed reading /Users/jo\u{0308}rg/Library/Application Support/Guesthouse/Lens",
            &[],
            &mut r,
        ),
        "failed reading <host-path>"
    );
    // Relative NFD path must not be mis-redacted into `cafe\u{0301}<host-path>`.
    assert_eq!(
        sanitize_text_strict("cafe\u{0301}/sub/file.txt", &[], &mut r),
        "cafe\u{0301}/sub/file.txt"
    );
    assert_eq!(
        sanitize_event_text("cafe\u{0301}/sub/file.txt", &[], &mut r),
        "cafe\u{0301}/sub/file.txt"
    );
    assert_eq!(
        sanitize_text_strict("relative cafe\u{0301}/sub/file.txt", &[], &mut r),
        "relative cafe\u{0301}/sub/file.txt"
    );
}

#[test]
fn timeline_byte_cap_updates_and_synthesizes_pagination_offset_for_local_and_fleet() {
    let make_raw_event = |n: u64| {
        json!({
            "id": format!("h4101-{n}"),
            "ts_ns": 1_798_421_100_000_000_000u64 + n,
            "guest_ts_ns": null,
            "source": "host",
            "vm": "work",
            "kind": "gpu.present",
            "pid": null,
            "proc": null,
            "data": {
                "layer": "present_token",
                "context": 2,
                "token": [1, 0, n],
                "note": "x".repeat(120),
            }
        })
    };

    let pinned = tempfile::tempfile().unwrap();
    let identity = FileIdentity::from_metadata(&pinned.metadata().unwrap());
    let store = ResolvedVmStore {
        vm_dir: PathBuf::from("/tmp/store/vms/work"),
        canonical_vm_dir: PathBuf::from("/tmp/store/vms/work"),
        store_vm: "work".into(),
        target_id: "vm-1".into(),
        machine_id: "vm-1".into(),
        config_identity: identity.clone(),
    };
    let run = ResolvedRun {
        run_id: "run-001".into(),
        started_ts_ns: 1,
        run_dir: PathBuf::from("/tmp/store/vms/work/runs/run-001"),
        canonical_run_dir: PathBuf::from("/tmp/store/vms/work/runs/run-001"),
        events_path: PathBuf::from("/tmp/store/vms/work/runs/run-001/events.jsonl"),
        canonical_events_path: PathBuf::from("/tmp/store/vms/work/runs/run-001/events.jsonl"),
        events_identity: identity,
        run_json_bytes: Vec::new(),
        pinned_events_file: pinned,
    };

    // 1. Local path with existing pagination step and non-zero request offset:
    //    600 events exceed effective_limit (500) AND MAX_LENS_RESPONSE_BYTES -> offset must be
    //    updated to req_offset + returned_events (no skipped events).
    let req_offset = 25u32;
    let req = LensTimelineRequest {
        kind: Some("gpu.present".into()),
        limit: Some(MAX_LENS_TIMELINE_LIMIT),
        offset: Some(req_offset),
        ..LensTimelineRequest::default()
    };
    let raw_local = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "summary": {
            "total_events_in_file": 1000,
            "matched_events": 1000,
            "returned_events": 600,
            "truncated": true
        },
        "events": (1..=600u64).map(make_raw_event).collect::<Vec<_>>(),
        "warnings": [],
        "next": [
            {
                "command": "lens report --id h4101-1 --vm work --events /srv/work/events.jsonl --json",
                "reason": "Inspect first event"
            },
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --kind gpu.present --limit 500 --offset 525 --json",
                "reason": "Fetch next page"
            }
        ]
    });
    let local_resp = parse_and_sanitize_timeline(raw_local, &store, &run, &req, &[]).unwrap();
    assert!(!local_resp.events.is_empty() && local_resp.events.len() < 500);
    assert!(local_resp.truncated);
    assert!(local_resp.summary.truncated);
    assert_eq!(local_resp.summary.returned_events, local_resp.events.len());
    assert!(serialized_pretty_len(&local_resp).unwrap() <= MAX_LENS_RESPONSE_BYTES);
    let expected_next = req_offset as usize + local_resp.events.len();
    let page_step = local_resp
        .next
        .iter()
        .find(|s| {
            classify_timeline_step(s, &req, None, Some(req_offset as usize))
                == TimelineStepKind::ForwardPagination
        })
        .expect("updated pagination step");
    assert_eq!(page_step.arguments["offset"], json!(expected_next));
    assert_eq!(page_step.arguments["kind"], json!("gpu.present"));
    assert_eq!(page_step.arguments["target_id"], json!("vm-1"));
    assert_eq!(page_step.arguments["run_id"], json!("run-001"));
    // Non-pagination report step is preserved intact.
    assert!(local_resp.next.iter().any(|s| s.tool == "lens_report"));

    // 2. Local path with NO initial pagination step: byte-cap synthesizes one with filters.
    let raw_local_no_next = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "summary": {
            "total_events_in_file": 600,
            "matched_events": 600,
            "returned_events": 600,
            "truncated": false
        },
        "events": (1..=600u64).map(make_raw_event).collect::<Vec<_>>(),
        "warnings": [],
        "next": []
    });
    let synth_resp =
        parse_and_sanitize_timeline(raw_local_no_next, &store, &run, &req, &[]).unwrap();
    assert!(!synth_resp.events.is_empty() && synth_resp.events.len() < 500);
    assert!(synth_resp.truncated);
    assert_eq!(synth_resp.summary.returned_events, synth_resp.events.len());
    assert!(serialized_pretty_len(&synth_resp).unwrap() <= MAX_LENS_RESPONSE_BYTES);
    let synth_step = synth_resp
        .next
        .iter()
        .find(|s| {
            classify_timeline_step(s, &req, None, Some(req_offset as usize))
                == TimelineStepKind::ForwardPagination
        })
        .expect("synthesized pagination step");
    assert_eq!(
        synth_step.arguments["offset"],
        json!(req_offset as usize + synth_resp.events.len())
    );
    assert_eq!(synth_step.arguments["kind"], json!("gpu.present"));
    assert_eq!(
        synth_step.arguments["limit"],
        json!(MAX_LENS_TIMELINE_LIMIT)
    );
    assert_eq!(synth_step.arguments["target_id"], json!("vm-1"));
    assert_eq!(synth_step.arguments["run_id"], json!("run-001"));
}

#[test]
fn timeline_pagination_preserves_earlier_pages_centered_around_and_time_filters() {
    let make_raw_event = |n: u64| {
        json!({
            "id": format!("h10-{n}"),
            "ts_ns": 1_798_421_100_000_000_000u64 + n * 1_000_000,
            "guest_ts_ns": null,
            "source": "host",
            "vm": "work",
            "kind": "gpu.present",
            "pid": null,
            "proc": null,
            "data": {
                "layer": "present_token",
                "context": 2,
                "token": [1, 0, n],
                "note": "x".repeat(180),
            }
        })
    };

    let pinned = tempfile::tempfile().unwrap();
    let identity = FileIdentity::from_metadata(&pinned.metadata().unwrap());
    let store = ResolvedVmStore {
        vm_dir: PathBuf::from("/tmp/store/vms/work"),
        canonical_vm_dir: PathBuf::from("/tmp/store/vms/work"),
        store_vm: "work".into(),
        target_id: "vm-1".into(),
        machine_id: "vm-1".into(),
        config_identity: identity.clone(),
    };
    let run = ResolvedRun {
        run_id: "run-001".into(),
        started_ts_ns: 1,
        run_dir: PathBuf::from("/tmp/store/vms/work/runs/run-001"),
        canonical_run_dir: PathBuf::from("/tmp/store/vms/work/runs/run-001"),
        events_path: PathBuf::from("/tmp/store/vms/work/runs/run-001/events.jsonl"),
        canonical_events_path: PathBuf::from("/tmp/store/vms/work/runs/run-001/events.jsonl"),
        events_identity: identity,
        run_json_bytes: Vec::new(),
        pinned_events_file: pinned,
    };

    // 1. Rewriter recognizes `--since`/`--until`/`--from`/`--to` numeric aliases and keeps
    //    explicit `--offset 0`, while rejecting non-numeric `--since` instead of widening.
    let mut redactions = 0;
    let mut truncated = false;
    let rewritten = rewrite_next_steps(
        Some(&json!([
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --since 1000 --until 5000 --offset 100 --limit 100 --json",
                "reason": "Fetch next page of timeline events (200 remaining)"
            },
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --around h10-901 --window 5s --offset 0 --limit 500 --json",
                "reason": "Fetch earlier page of timeline events (400 before current slice)"
            },
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --since +1s --offset 100 --json",
                "reason": "Unrepresentable relative time must be dropped rather than widened"
            }
        ])),
        "vm-1",
        "run-001",
        &[],
        &mut redactions,
        &mut truncated,
    );
    assert_eq!(rewritten.len(), 2, "{rewritten:?}");
    assert_eq!(rewritten[0].arguments["since_ns"], json!(1000));
    assert_eq!(rewritten[0].arguments["until_ns"], json!(5000));
    assert_eq!(rewritten[0].arguments["offset"], json!(100));
    assert_eq!(rewritten[1].arguments["around"], json!("h10-901"));
    assert_eq!(rewritten[1].arguments["window"], json!("5s"));
    assert_eq!(rewritten[1].arguments["offset"], json!(0));

    // 2. Earlier-page link (offset=100) and unrelated timeline hint remain untouched when
    //    offset=600, limit=500 truncates to 250 events (local and fleet).
    let paged_req = LensTimelineRequest {
        limit: Some(500),
        offset: Some(600),
        ..LensTimelineRequest::default()
    };
    let raw_paged = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "filters": { "offset": 600, "limit": 500 },
        "summary": {
            "total_events_in_file": 1800,
            "matched_events": 1800,
            "returned_events": 500,
            "truncated": true
        },
        "events": (601..=1100u64).map(make_raw_event).collect::<Vec<_>>(),
        "warnings": [],
        "next": [
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --offset 1100 --limit 500 --json",
                "reason": "Fetch next page of timeline events (700 remaining)"
            },
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --offset 100 --limit 500 --json",
                "reason": "Fetch earlier page of timeline events (600 before current slice)"
            },
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --kind crash.dump --offset 50 --limit 100 --json",
                "reason": "Unrelated crash slice"
            }
        ]
    });
    let local_paged =
        parse_and_sanitize_timeline(raw_paged, &store, &run, &paged_req, &[]).unwrap();
    assert!(!local_paged.events.is_empty() && local_paged.events.len() < 500);
    let expected_fwd = 600 + local_paged.events.len();
    let offsets: Vec<(u64, &str)> = local_paged
        .next
        .iter()
        .map(|s| {
            (
                s.arguments["offset"].as_u64().unwrap(),
                s.arguments
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        offsets,
        vec![(expected_fwd as u64, ""), (100, ""), (50, "crash.dump")],
        "{local_paged:?}"
    );

    // 3. Centered `--around` uses validated CLI `filters.offset` (650), not 0, so forward
    //    next page resumes at 650 + returned_events and earlier page stays at 150.
    let around_req = LensTimelineRequest {
        around: Some("h10-901".into()),
        window: Some("5s".into()),
        limit: Some(500),
        ..LensTimelineRequest::default()
    };
    let raw_around = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "filters": {
            "around_id": "h10-901",
            "window_ns": 5_000_000_000u64,
            "offset": 650,
            "limit": 500
        },
        "summary": {
            "total_events_in_file": 1800,
            "matched_events": 1800,
            "returned_events": 500,
            "truncated": true
        },
        "events": (651..=1150u64).map(make_raw_event).collect::<Vec<_>>(),
        "warnings": [],
        "next": [
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --around h10-901 --window 5s --offset 1150 --limit 500 --json",
                "reason": "Fetch next page of timeline events (650 remaining)"
            },
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --around h10-901 --window 5s --offset 150 --limit 500 --json",
                "reason": "Fetch earlier page of timeline events (650 before current slice)"
            }
        ]
    });
    let around_out =
        parse_and_sanitize_timeline(raw_around, &store, &run, &around_req, &[]).unwrap();
    assert!(!around_out.events.is_empty() && around_out.events.len() < 500);
    assert_eq!(
        around_out.next[0].arguments["offset"],
        json!(650 + around_out.events.len())
    );
    assert_eq!(around_out.next[1].arguments["offset"], json!(150));

    // 4. `last="500ms"` CLI-resolved `--since` pagination is preserved and updated on truncation.
    let last_req = LensTimelineRequest {
        last: Some("500ms".into()),
        limit: Some(500),
        ..LensTimelineRequest::default()
    };
    let resolved_since = 1_798_421_100_300_000_000u64;
    let raw_last = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "filters": {
            "since_ns": resolved_since,
            "offset": 0,
            "limit": 500
        },
        "summary": {
            "total_events_in_file": 1000,
            "matched_events": 700,
            "returned_events": 500,
            "truncated": true
        },
        "events": (301..=800u64).map(make_raw_event).collect::<Vec<_>>(),
        "warnings": [],
        "next": [
            {
                "command": format!("lens timeline --vm work --events /srv/work/events.jsonl --since {resolved_since} --offset 500 --limit 500 --json"),
                "reason": "Fetch next page of timeline events (200 remaining)"
            }
        ]
    });
    let last_out = parse_and_sanitize_timeline(raw_last, &store, &run, &last_req, &[]).unwrap();
    assert_eq!(last_out.next.len(), 1, "{:?}", last_out.next);
    assert_eq!(
        last_out.next[0].arguments["since_ns"],
        json!(resolved_since)
    );
    assert_eq!(
        last_out.next[0].arguments["offset"],
        json!(last_out.events.len())
    );
}

#[test]
fn timeline_exact_cap_offset_growth_preserves_sole_event_and_prunes_empty_self_loop() {
    let pinned = tempfile::tempfile().unwrap();
    let identity = FileIdentity::from_metadata(&pinned.metadata().unwrap());
    let store = ResolvedVmStore {
        vm_dir: PathBuf::from("/tmp/store/vms/work"),
        canonical_vm_dir: PathBuf::from("/tmp/store/vms/work"),
        store_vm: "work".into(),
        target_id: "vm-1".into(),
        machine_id: "vm-1".into(),
        config_identity: identity.clone(),
    };
    let run = ResolvedRun {
        run_id: "run-001".into(),
        started_ts_ns: 1,
        run_dir: PathBuf::from("/tmp/store/vms/work/runs/run-001"),
        canonical_run_dir: PathBuf::from("/tmp/store/vms/work/runs/run-001"),
        events_path: PathBuf::from("/tmp/store/vms/work/runs/run-001/events.jsonl"),
        canonical_events_path: PathBuf::from("/tmp/store/vms/work/runs/run-001/events.jsonl"),
        events_identity: identity,
        run_json_bytes: Vec::new(),
        pinned_events_file: pinned,
    };

    // 1. Exact-cap response where updating an existing forward offset (99999 -> 100000) grows
    //    the JSON past MAX_LENS_RESPONSE_BYTES must shed the forward pagination hint instead
    //    of discarding the sole event (local and fleet).
    let cap_req = LensTimelineRequest {
        limit: Some(1),
        offset: Some(MAX_LENS_OFFSET - 1),
        ..LensTimelineRequest::default()
    };
    let mut probe = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 100_005,
            matched_events: 100_005,
            returned_events: 1,
            truncated: true,
            ..LensTimelineSummary::default()
        },
        events: vec![LensEvent {
            id: "h4101-1".into(),
            ts_ns: 1,
            guest_ts_ns: None,
            source: LensEventSource::Host,
            vm: "work".into(),
            kind: "proc.output".into(),
            pid: None,
            proc: None,
            data: json!({ "text": "" }),
        }],
        truncated: true,
        warnings: Vec::new(),
        next: vec![
            LensNextStep {
                tool: "lens_report".into(),
                arguments: json!({"target_id": "vm-1", "run_id": "run-001", "event_id": "h4101-1"}),
                reason: "Inspect event h4101-1".into(),
            },
            LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({"target_id": "vm-1", "run_id": "run-001", "limit": 1, "offset": MAX_LENS_OFFSET - 1}),
                reason: "Next page".into(),
            },
        ],
    };
    let base_len = serialized_pretty_len(&probe).unwrap();
    let pad_len = MAX_LENS_RESPONSE_BYTES - base_len;
    let pad = "a".repeat(pad_len);
    probe.events[0].data["text"] = json!(pad.clone());
    assert_eq!(
        serialized_pretty_len(&probe).unwrap(),
        MAX_LENS_RESPONSE_BYTES
    );

    // Local path: exact-cap offset growth preserves sole event and report hint.
    let raw_exact = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "filters": { "offset": MAX_LENS_OFFSET - 1, "limit": 1 },
        "summary": {
            "total_events_in_file": 100_005,
            "matched_events": 100_005,
            "returned_events": 2,
            "truncated": true
        },
        "events": [
            {
                "id": "h4101-1",
                "ts_ns": 1,
                "guest_ts_ns": null,
                "source": "host",
                "vm": "work",
                "kind": "proc.output",
                "pid": null,
                "proc": null,
                "data": { "text": pad }
            },
            {
                "id": "h4101-2",
                "ts_ns": 2,
                "guest_ts_ns": null,
                "source": "host",
                "vm": "work",
                "kind": "proc.output",
                "pid": null,
                "proc": null,
                "data": { "text": "extra" }
            }
        ],
        "warnings": [],
        "next": [
            {
                "command": "lens report --id h4101-1 --vm work --events /srv/work/events.jsonl --json",
                "reason": "Inspect event h4101-1"
            },
            {
                "command": format!("lens timeline --vm work --events /srv/work/events.jsonl --limit 1 --offset {} --json", MAX_LENS_OFFSET - 1),
                "reason": "Next page"
            }
        ]
    });
    let local_out = parse_and_sanitize_timeline(raw_exact, &store, &run, &cap_req, &[]).unwrap();
    assert_eq!(local_out.events.len(), 1, "sole event must be preserved");
    assert!(local_out.next.iter().any(|s| s.tool == "lens_report"));
    assert!(serialized_pretty_len(&local_out).unwrap() <= MAX_LENS_RESPONSE_BYTES);

    // 2. Already-empty upstream page at offset=23 drops self-referencing forward hint (23)
    //    while preserving earlier-page hint (0) on both local and fleet paths.
    let empty_req = LensTimelineRequest {
        limit: Some(20),
        offset: Some(23),
        ..LensTimelineRequest::default()
    };
    let raw_empty = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "filters": { "offset": 23, "limit": 20 },
        "summary": {
            "total_events_in_file": 10,
            "matched_events": 10,
            "returned_events": 0,
            "truncated": false
        },
        "events": [],
        "warnings": [],
        "next": [
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --limit 20 --offset 23 --json",
                "reason": "Fetch next page of timeline events"
            },
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --limit 20 --offset 3 --json",
                "reason": "Fetch earlier page of timeline events (23 before current slice)"
            }
        ]
    });
    let local_empty =
        parse_and_sanitize_timeline(raw_empty, &store, &run, &empty_req, &[]).unwrap();
    assert!(local_empty.events.is_empty());
    assert_eq!(local_empty.next.len(), 1, "{:?}", local_empty.next);
    assert_eq!(local_empty.next[0].arguments["offset"], json!(3));

    // 3. Mislabelled "Fetch earlier page" self-loop (offset=23 on empty page at offset=23)
    //    must still be dropped by numeric direction.
    let raw_mislabelled = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "filters": { "offset": 23, "limit": 20 },
        "summary": {
            "total_events_in_file": 10,
            "matched_events": 10,
            "returned_events": 0,
            "truncated": false
        },
        "events": [],
        "warnings": [],
        "next": [
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --limit 20 --offset 23 --json",
                "reason": "Fetch earlier page"
            },
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --limit 20 --offset 3 --json",
                "reason": "Fetch earlier page"
            }
        ]
    });
    let local_misl =
        parse_and_sanitize_timeline(raw_mislabelled, &store, &run, &empty_req, &[]).unwrap();
    assert_eq!(local_misl.next.len(), 1, "{:?}", local_misl.next);
    assert_eq!(local_misl.next[0].arguments["offset"], json!(3));
}
