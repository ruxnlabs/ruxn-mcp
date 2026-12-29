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

    #[cfg(target_os = "macos")]
    {
        assert_eq!(
            lens_store_dir_from_env(
                None,
                None,
                Some(OsString::from("/Users/u")),
                Some(OsString::from("/xdg/state")),
            ),
            Some(PathBuf::from(
                "/Users/u/Library/Application Support/Guesthouse/Lens"
            ))
        );
        assert_eq!(
            lens_store_dir_from_env(
                None,
                None,
                Some(OsString::new()),
                Some(OsString::from("/xdg/state"))
            ),
            None
        );
    }

    #[cfg(not(target_os = "macos"))]
    {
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
            || None,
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
            || None,
            Some(home_dir.as_os_str().to_owned()),
        ),
        Some(gh_lens_bin.clone())
    );

    // Nonexistent or non-executable (0644 / 0601) GUESTHOUSE_LENS_BIN falls back through
    // bundled -> PATH -> app helper -> home without shadowing a working helper.
    #[cfg(any(target_os = "macos", all(test, unix)))]
    {
        use std::os::unix::fs::PermissionsExt;

        let sys_helpers = root.join("Applications/Guesthouse.app/Contents/Helpers");
        let user_helpers = home_dir.join("Applications/Guesthouse.app/Contents/Helpers");
        std::fs::create_dir_all(&user_helpers).unwrap();
        let user_lens = user_helpers.join("lens");
        std::fs::write(&user_lens, "stub").unwrap();
        make_executable(&user_lens);

        assert_eq!(
            discover_lens_cli_with(
                None,
                Some(missing.as_os_str().to_owned()),
                || None,
                || None,
                || crate::transport::discover_app_helper_in(
                    "lens",
                    &sys_helpers,
                    Some(&user_helpers),
                ),
                Some(home_dir.as_os_str().to_owned()),
            ),
            Some(user_lens.clone())
        );

        let non_exec = root.join("non-exec-lens");
        std::fs::write(&non_exec, "not executable").unwrap();
        for mode in [0o644u32, 0o601u32] {
            std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                discover_lens_cli_with(
                    None,
                    Some(non_exec.as_os_str().to_owned()),
                    || None,
                    || None,
                    || crate::transport::discover_app_helper_in(
                        "lens",
                        &sys_helpers,
                        Some(&user_helpers),
                    ),
                    Some(home_dir.as_os_str().to_owned()),
                ),
                Some(user_lens.clone()),
                "mode {mode:#o} override must not shadow working helper"
            );
        }
    }

    // Without bundled/PATH/app helper, prefers executable ~/.local/bin/lens then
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

    let mut variants = Vec::new();
    push_sensitive_path_variants(
        &mut variants,
        Path::new("/System/Volumes/Data/Users/jörg/Library/Application Support/Guesthouse/Lens"),
    );
    assert!(
        variants
            .iter()
            .any(|p| p
                == "/System/Volumes/Data/Users/jörg/Library/Application Support/Guesthouse/Lens"),
        "{variants:?}"
    );
    assert!(
        variants
            .iter()
            .any(|p| p == "/Users/jörg/Library/Application Support/Guesthouse/Lens"),
        "{variants:?}"
    );
    variants.sort_unstable_by_key(|s| std::cmp::Reverse(s.len()));
    variants.dedup();

    let scrubbed = sanitize_text_strict(
        "prefix /System/Volumes/Data/Users/jörg/Library/Application Support/Guesthouse/Lens/vms/a and /Users/jörg/Library/Application Support/Guesthouse/Lens/vms/b",
        &variants,
        &mut r,
    );
    assert!(!scrubbed.contains("jörg"), "{scrubbed}");
    assert!(!scrubbed.contains("Application Support"), "{scrubbed}");
    assert!(!scrubbed.contains("/System/Volumes/Data"), "{scrubbed}");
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
    let make_struct_event = |n: u64| LensEvent {
        id: format!("h4101-{n}"),
        ts_ns: 1_798_421_100_000_000_000u64 + n,
        guest_ts_ns: None,
        source: LensEventSource::Host,
        vm: "work".into(),
        kind: "gpu.present".into(),
        pid: None,
        proc: None,
        data: json!({
            "layer": "present_token",
            "context": 2,
            "token": [1, 0, n],
            "note": "x".repeat(120),
        }),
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

    // 3. Fleet HTTP path with 600 events and stale pagination step (offset=525):
    let fleet_raw = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 1000,
            matched_events: 1000,
            returned_events: 600,
            truncated: true,
            ..LensTimelineSummary::default()
        },
        events: (1..=600u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "kind": "gpu.present",
                "limit": MAX_LENS_TIMELINE_LIMIT,
                "offset": 525
            }),
            reason: "Fetch next page".into(),
        }],
    };
    let fleet_resp = sanitize_and_validate_http_timeline(fleet_raw, "vm-1", &req).unwrap();
    assert!(!fleet_resp.events.is_empty() && fleet_resp.events.len() < 500);
    assert!(fleet_resp.truncated);
    assert!(fleet_resp.summary.truncated);
    assert_eq!(fleet_resp.summary.returned_events, fleet_resp.events.len());
    assert!(serialized_pretty_len(&fleet_resp).unwrap() <= MAX_LENS_RESPONSE_BYTES);
    let fleet_step = fleet_resp
        .next
        .iter()
        .find(|s| {
            classify_timeline_step(s, &req, None, Some(req_offset as usize))
                == TimelineStepKind::ForwardPagination
        })
        .expect("updated fleet pagination step");
    assert_eq!(
        fleet_step.arguments["offset"],
        json!(req_offset as usize + fleet_resp.events.len())
    );

    // 4. Stale pagination step is dropped if req_offset + returned_events > MAX_LENS_OFFSET.
    let max_offset_req = LensTimelineRequest {
        limit: Some(MAX_LENS_TIMELINE_LIMIT),
        offset: Some(MAX_LENS_OFFSET),
        ..LensTimelineRequest::default()
    };
    let fleet_at_cap = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 600,
            matched_events: 600,
            returned_events: 600,
            truncated: false,
            ..LensTimelineSummary::default()
        },
        events: (1..=600u64).map(make_struct_event).collect(),
        truncated: false,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "offset": MAX_LENS_OFFSET
            }),
            reason: "Stale page".into(),
        }],
    };
    let cap_resp =
        sanitize_and_validate_http_timeline(fleet_at_cap, "vm-1", &max_offset_req).unwrap();
    assert!(!cap_resp.events.is_empty());
    assert!(
        !cap_resp.next.iter().any(|s| {
            classify_timeline_step(s, &max_offset_req, None, Some(MAX_LENS_OFFSET as usize))
                == TimelineStepKind::ForwardPagination
        }),
        "pagination offset exceeding MAX_LENS_OFFSET must be dropped: {:?}",
        cap_resp.next
    );

    // 5. Stale forward pagination step is dropped if byte cap leaves 0 events (no loop).
    let huge_event = LensEvent {
        id: "h4101-1".into(),
        ts_ns: 1_798_421_100_000_000_001u64,
        guest_ts_ns: None,
        source: LensEventSource::Host,
        vm: "work".into(),
        kind: "gpu.present".into(),
        pid: None,
        proc: None,
        data: json!({ "blob": "a".repeat(MAX_LENS_RESPONSE_BYTES + 1024) }),
    };
    let fleet_huge = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 10,
            matched_events: 10,
            returned_events: 1,
            truncated: true,
            ..LensTimelineSummary::default()
        },
        events: vec![huge_event],
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "kind": "gpu.present",
                "offset": 26
            }),
            reason: "Next page".into(),
        }],
    };
    let empty_resp = sanitize_and_validate_http_timeline(fleet_huge, "vm-1", &req).unwrap();
    assert!(empty_resp.events.is_empty());
    assert!(empty_resp.truncated);
    assert!(
        !empty_resp.next.iter().any(|s| {
            classify_timeline_step(s, &req, None, Some(req_offset as usize))
                == TimelineStepKind::ForwardPagination
        }),
        "zero-event response must drop forward pagination step to avoid infinite loop: {:?}",
        empty_resp.next
    );
    assert!(serialized_pretty_len(&empty_resp).unwrap() <= MAX_LENS_RESPONSE_BYTES);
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
    let make_struct_event = |n: u64| LensEvent {
        id: format!("h10-{n}"),
        ts_ns: 1_798_421_100_000_000_000u64 + n * 1_000_000,
        guest_ts_ns: None,
        source: LensEventSource::Host,
        vm: "work".into(),
        kind: "gpu.present".into(),
        pid: None,
        proc: None,
        data: json!({
            "layer": "present_token",
            "context": 2,
            "token": [1, 0, n],
            "note": "x".repeat(180),
        }),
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

    let fleet_paged = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 1800,
            matched_events: 1800,
            returned_events: 500,
            truncated: true,
            ..LensTimelineSummary::default()
        },
        events: (601..=1100u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![
            LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({"target_id": "vm-1", "run_id": "run-001", "offset": 1100, "limit": 500}),
                reason: "Fetch next page of timeline events (700 remaining)".into(),
            },
            LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({"target_id": "vm-1", "run_id": "run-001", "offset": 100, "limit": 500}),
                reason: "Fetch earlier page of timeline events (600 before current slice)".into(),
            },
        ],
    };
    let fleet_paged_out =
        sanitize_and_validate_http_timeline(fleet_paged, "vm-1", &paged_req).unwrap();
    assert_eq!(
        fleet_paged_out.next[0].arguments["offset"],
        json!(600 + fleet_paged_out.events.len())
    );
    assert_eq!(fleet_paged_out.next[1].arguments["offset"], json!(100));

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

    // Fleet path: two events dropped to 1, offset 99999 -> 100000 (+1 byte > 128 KiB).
    let mut fleet_exact = probe.clone();
    fleet_exact.events.push(LensEvent {
        id: "h4101-2".into(),
        ts_ns: 2,
        guest_ts_ns: None,
        source: LensEventSource::Host,
        vm: "work".into(),
        kind: "proc.output".into(),
        pid: None,
        proc: None,
        data: json!({ "text": "extra" }),
    });
    let fleet_out = sanitize_and_validate_http_timeline(fleet_exact, "vm-1", &cap_req).unwrap();
    assert_eq!(fleet_out.events.len(), 1, "sole event must be preserved");
    assert!(fleet_out.next.iter().any(|s| s.tool == "lens_report"));
    assert!(serialized_pretty_len(&fleet_out).unwrap() <= MAX_LENS_RESPONSE_BYTES);

    // Local path: same exact-cap offset growth preserves sole event and report hint.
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

    let fleet_empty = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 10,
            matched_events: 10,
            returned_events: 0,
            truncated: false,
            ..LensTimelineSummary::default()
        },
        events: Vec::new(),
        truncated: false,
        warnings: Vec::new(),
        next: vec![
            LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({"target_id": "vm-1", "run_id": "run-001", "limit": 20, "offset": 23}),
                reason: "Fetch next page of timeline events".into(),
            },
            LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({"target_id": "vm-1", "run_id": "run-001", "limit": 20, "offset": 3}),
                reason: "Fetch earlier page of timeline events (23 before current slice)".into(),
            },
        ],
    };
    let fleet_empty_out =
        sanitize_and_validate_http_timeline(fleet_empty, "vm-1", &empty_req).unwrap();
    assert!(fleet_empty_out.events.is_empty());
    assert_eq!(fleet_empty_out.next.len(), 1, "{:?}", fleet_empty_out.next);
    assert_eq!(fleet_empty_out.next[0].arguments["offset"], json!(3));

    // 3. Mislabelled "Fetch earlier page" self-loop (offset=23 on empty page at offset=23)
    //    must still be dropped by numeric direction on both local and fleet paths.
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

    let fleet_mislabelled = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 10,
            matched_events: 10,
            returned_events: 0,
            truncated: false,
            ..LensTimelineSummary::default()
        },
        events: Vec::new(),
        truncated: false,
        warnings: Vec::new(),
        next: vec![
            LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({"target_id": "vm-1", "run_id": "run-001", "limit": 20, "offset": 23}),
                reason: "Fetch earlier page".into(),
            },
            LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({"target_id": "vm-1", "run_id": "run-001", "limit": 20, "offset": 3}),
                reason: "Fetch earlier page".into(),
            },
        ],
    };
    let fleet_misl =
        sanitize_and_validate_http_timeline(fleet_mislabelled, "vm-1", &empty_req).unwrap();
    assert_eq!(fleet_misl.next.len(), 1, "{:?}", fleet_misl.next);
    assert_eq!(fleet_misl.next[0].arguments["offset"], json!(3));
}

#[test]
fn timeline_fleet_centered_terminal_intersected_bounds_last_scope_inline_flags_and_offset_bounds() {
    let base_ts = 1_798_500_000_000_000_000u64;
    let make_struct_event = |n: u64| LensEvent {
        id: format!("h10-{n}"),
        ts_ns: base_ts + n * 1_000_000,
        guest_ts_ns: None,
        source: LensEventSource::Host,
        vm: "work".into(),
        kind: "gpu.present".into(),
        pid: None,
        proc: None,
        data: json!({
            "layer": "present_token",
            "context": 1,
            "token": [1, 0, n],
            "note": "x".repeat(180),
        }),
    };
    let make_raw_event = |n: u64| {
        json!({
            "id": format!("h10-{n}"),
            "ts_ns": base_ts + n * 1_000_000,
            "guest_ts_ns": null,
            "source": "host",
            "vm": "work",
            "kind": "gpu.present",
            "pid": null,
            "proc": null,
            "data": {
                "layer": "present_token",
                "context": 1,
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

    // 1. Centered fleet terminal slice (800 events, around=h10-780, limit=500 -> offset=300)
    //    with sole earlier hint offset=0: byte cap trims 500 -> N; forward continuation must
    //    resume at 300 + N (not 0 + N), while earlier offset=0 is preserved.
    let term_req = LensTimelineRequest {
        around: Some("h10-780".into()),
        window: Some("5s".into()),
        limit: Some(500),
        ..LensTimelineRequest::default()
    };
    let term_fleet = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 800,
            matched_events: 800,
            returned_events: 500,
            truncated: true,
            time_range_ns: Some([base_ts + 1_000_000, base_ts + 800_000_000]),
            ..LensTimelineSummary::default()
        },
        events: (301..=800u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "around": "h10-780",
                "window": "5s",
                "limit": 500,
                "offset": 0
            }),
            reason: "Fetch earlier page of timeline events (300 before current slice)".into(),
        }],
    };
    let term_out = sanitize_and_validate_http_timeline(term_fleet, "vm-1", &term_req).unwrap();
    assert!(!term_out.events.is_empty() && term_out.events.len() < 500);
    let expected_term_next = 300 + term_out.events.len();
    assert_eq!(term_out.next.len(), 2, "{:?}", term_out.next);
    assert_eq!(term_out.next[0].arguments["offset"], json!(0));
    assert_eq!(
        term_out.next[1].arguments["offset"],
        json!(expected_term_next)
    );

    // 2. Centered fleet with explicit since_ns/until_ns intersected by CLI with around window:
    //    1,800 events (1ms apart), around=h10-901, window=400ms, limit=500 -> narrowed to
    //    events 501..=1301 (801 matched), centered at offset=150 (events 651..=1150).
    let inter_req = LensTimelineRequest {
        around: Some("h10-901".into()),
        window: Some("400ms".into()),
        since_ns: Some(base_ts + 1_000_000),
        until_ns: Some(base_ts + 1_800_000_000),
        limit: Some(500),
        ..LensTimelineRequest::default()
    };
    let narrowed_since = base_ts + 501_000_000;
    let narrowed_until = base_ts + 1_301_000_000;
    let inter_fleet = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 1800,
            matched_events: 801,
            returned_events: 500,
            truncated: true,
            time_range_ns: Some([narrowed_since, narrowed_until]),
            ..LensTimelineSummary::default()
        },
        events: (651..=1150u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![
            LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({
                    "target_id": "vm-1",
                    "run_id": "run-001",
                    "around": "h10-901",
                    "window": "400ms",
                    "since_ns": narrowed_since,
                    "until_ns": narrowed_until,
                    "limit": 500,
                    "offset": 650
                }),
                reason: "Fetch next page of timeline events (151 remaining)".into(),
            },
            LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({
                    "target_id": "vm-1",
                    "run_id": "run-001",
                    "around": "h10-901",
                    "window": "400ms",
                    "since_ns": narrowed_since,
                    "until_ns": narrowed_until,
                    "limit": 500,
                    "offset": 0
                }),
                reason: "Fetch earlier page of timeline events (150 before current slice)".into(),
            },
        ],
    };
    let inter_out = sanitize_and_validate_http_timeline(inter_fleet, "vm-1", &inter_req).unwrap();
    assert!(!inter_out.events.is_empty() && inter_out.events.len() < 500);
    let expected_inter_next = 150 + inter_out.events.len();
    assert_eq!(inter_out.next.len(), 2, "{:?}", inter_out.next);
    assert_eq!(
        inter_out.next[0].arguments["offset"],
        json!(expected_inter_next)
    );
    assert_eq!(
        inter_out.next[0].arguments["since_ns"],
        json!(narrowed_since)
    );
    assert_eq!(
        inter_out.next[0].arguments["until_ns"],
        json!(narrowed_until)
    );
    assert_eq!(inter_out.next[1].arguments["offset"], json!(0));

    // 3. Fleet `last="500ms"` (events 1300..=1800) must NOT treat an unrelated absolute
    //    `since_ns` hint (event 301, offset=45) as pagination; preserve the unrelated hint
    //    and synthesize the original `last="500ms"` continuation instead.
    let last_req = LensTimelineRequest {
        last: Some("500ms".into()),
        limit: Some(500),
        ..LensTimelineRequest::default()
    };
    let unrelated_since = base_ts + 301_000_000;
    let last_fleet_unrelated = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 1800,
            matched_events: 501,
            returned_events: 500,
            truncated: true,
            time_range_ns: Some([base_ts + 1_300_000_000, base_ts + 1_800_000_000]),
            ..LensTimelineSummary::default()
        },
        events: (1300..=1799u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "since_ns": unrelated_since,
                "limit": 100,
                "offset": 45
            }),
            reason: "Unrelated earlier absolute window".into(),
        }],
    };
    let last_out =
        sanitize_and_validate_http_timeline(last_fleet_unrelated, "vm-1", &last_req).unwrap();
    assert_eq!(last_out.next.len(), 2, "{:?}", last_out.next);
    assert_eq!(
        last_out.next[0].arguments["since_ns"],
        json!(unrelated_since)
    );
    assert_eq!(last_out.next[0].arguments["offset"], json!(45));
    assert_eq!(last_out.next[1].arguments["last"], json!("500ms"));
    assert_eq!(
        last_out.next[1].arguments["offset"],
        json!(last_out.events.len())
    );

    // Genuine CLI-resolved `since_ns` (1300ms) for `last="500ms"` IS updated in fleet mode.
    let genuine_since = base_ts + 1_300_000_000;
    let last_fleet_genuine = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 1800,
            matched_events: 501,
            returned_events: 500,
            truncated: true,
            time_range_ns: Some([genuine_since, base_ts + 1_800_000_000]),
            ..LensTimelineSummary::default()
        },
        events: (1300..=1799u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "since_ns": genuine_since,
                "limit": 500,
                "offset": 500
            }),
            reason: "Fetch next page of timeline events (1 remaining)".into(),
        }],
    };
    let last_gen_out =
        sanitize_and_validate_http_timeline(last_fleet_genuine, "vm-1", &last_req).unwrap();
    assert_eq!(last_gen_out.next.len(), 1, "{:?}", last_gen_out.next);
    assert_eq!(
        last_gen_out.next[0].arguments["since_ns"],
        json!(genuine_since)
    );
    assert_eq!(
        last_gen_out.next[0].arguments["offset"],
        json!(last_gen_out.events.len())
    );

    // 4. Inline `--flag=value` time filters and unrepresentable `--last 0.5s`:
    //    valid numeric inline forms are parsed; unrepresentable forms are rejected (never widened).
    let mut redactions = 0;
    let mut truncated = false;
    let inline_steps = rewrite_next_steps(
        Some(&json!([
            {
                "command": "lens timeline --vm=work --events=/srv/e.jsonl --since-ns=1000 --until-ns=5000 --offset=100 --limit=50 --json",
                "reason": "Numeric inline bounds"
            },
            {
                "command": "lens timeline --vm=work --from=+1s --offset=100 --json",
                "reason": "Relative inline from must be rejected"
            },
            {
                "command": "lens timeline --vm=work --until=-1s --offset=100 --json",
                "reason": "Relative inline until must be rejected"
            },
            {
                "command": "lens timeline --vm=work --last 0.5s --offset 100 --json",
                "reason": "Fractional last must be rejected"
            },
            {
                "command": "lens timeline --vm=work --last=0.5s --offset=100 --json",
                "reason": "Fractional inline last must be rejected"
            },
            {
                "command": "lens report --id=h5201-2 --pdb-path=<LOCAL_PDB_PATH> --json",
                "reason": "Inline placeholder pdb path must be skipped"
            }
        ])),
        "vm-1",
        "run-001",
        &[],
        &mut redactions,
        &mut truncated,
    );
    assert_eq!(inline_steps.len(), 1, "{inline_steps:?}");
    assert_eq!(inline_steps[0].arguments["since_ns"], json!(1000));
    assert_eq!(inline_steps[0].arguments["until_ns"], json!(5000));
    assert_eq!(inline_steps[0].arguments["offset"], json!(100));
    assert_eq!(inline_steps[0].arguments["limit"], json!(50));

    // 5. Impossible nonempty CLI `filters.offset` (matched=1800, raw=500, offset=1800) must
    //    be rejected and suppress speculative continuation (no offset=2050 or guessed 250).
    let impossible_req = LensTimelineRequest {
        around: Some("h10-901".into()),
        window: Some("5s".into()),
        limit: Some(500),
        ..LensTimelineRequest::default()
    };
    let raw_impossible = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "filters": {
            "around_id": "h10-901",
            "window_ns": 5_000_000_000u64,
            "offset": 1800,
            "limit": 500
        },
        "summary": {
            "total_events_in_file": 1800,
            "matched_events": 1800,
            "returned_events": 500,
            "truncated": true
        },
        "events": (1..=500u64).map(make_raw_event).collect::<Vec<_>>(),
        "warnings": [],
        "next": []
    });
    let imp_out =
        parse_and_sanitize_timeline(raw_impossible, &store, &run, &impossible_req, &[]).unwrap();
    assert!(
        imp_out.next.is_empty(),
        "impossible filters.offset=1800 with 500 events must suppress speculative continuation: {:?}",
        imp_out.next
    );

    // 6. Nonterminal centered fleet page (events 651..=1150 out of 501..=1301) with forward
    //    hint removed and sole earlier hint offset=0 must NOT infer terminal offset 301 or
    //    emit speculative continuation; preserve offset=0 only.
    let nonterminal_fleet = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 1800,
            matched_events: 801,
            returned_events: 500,
            truncated: true,
            time_range_ns: Some([narrowed_since, narrowed_until]),
            ..LensTimelineSummary::default()
        },
        events: (651..=1150u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "around": "h10-901",
                "window": "400ms",
                "since_ns": narrowed_since,
                "until_ns": narrowed_until,
                "limit": 500,
                "offset": 0
            }),
            reason: "Fetch earlier page of timeline events (150 before current slice)".into(),
        }],
    };
    let nonterm_out =
        sanitize_and_validate_http_timeline(nonterminal_fleet, "vm-1", &inter_req).unwrap();
    assert_eq!(nonterm_out.next.len(), 1, "{:?}", nonterm_out.next);
    assert_eq!(nonterm_out.next[0].arguments["offset"], json!(0));

    // 7. Terminal centered fleet recovery must work independently of English reason wording
    //    ("Earlier events", "Back", or empty string).
    for custom_reason in ["Earlier events", "Back", ""] {
        let term_custom = LensTimelineResponse {
            schema_version: LENS_SCHEMA_VERSION,
            target_id: "vm-1".into(),
            vm: "work".into(),
            run_id: "run-001".into(),
            summary: LensTimelineSummary {
                total_events_in_file: 800,
                matched_events: 800,
                returned_events: 500,
                truncated: true,
                time_range_ns: Some([base_ts + 1_000_000, base_ts + 800_000_000]),
                ..LensTimelineSummary::default()
            },
            events: (301..=800u64).map(make_struct_event).collect(),
            truncated: true,
            warnings: Vec::new(),
            next: vec![LensNextStep {
                tool: "lens_timeline".into(),
                arguments: json!({
                    "target_id": "vm-1",
                    "run_id": "run-001",
                    "around": "h10-780",
                    "window": "5s",
                    "limit": 500,
                    "offset": 0
                }),
                reason: custom_reason.into(),
            }],
        };
        let custom_out =
            sanitize_and_validate_http_timeline(term_custom, "vm-1", &term_req).unwrap();
        assert_eq!(
            custom_out.next.len(),
            2,
            "reason={custom_reason:?}: {:?}",
            custom_out.next
        );
        assert_eq!(custom_out.next[0].arguments["offset"], json!(0));
        assert_eq!(
            custom_out.next[1].arguments["offset"],
            json!(300 + custom_out.events.len())
        );
    }

    // 8. Inline report window handling: `--context-window=500ms` maps to `window`, while
    //    unrepresentable `--window=0.5s` is rejected rather than silently widening context.
    let mut rep_red = 0;
    let mut rep_trunc = false;
    let report_steps = rewrite_next_steps(
        Some(&json!([
            {
                "command": "lens report --vm=work --id=h10-10 --context-window=500ms --context-limit=5 --json",
                "reason": "Alias context-window"
            },
            {
                "command": "lens report --vm=work --id=h10-10 --window=0.5s --json",
                "reason": "Fractional window must be rejected"
            },
            {
                "command": "lens report --vm=work --id=h10-10 --context-window=0.5s --json",
                "reason": "Fractional context-window must be rejected"
            }
        ])),
        "vm-1",
        "run-001",
        &[],
        &mut rep_red,
        &mut rep_trunc,
    );
    assert_eq!(report_steps.len(), 1, "{report_steps:?}");
    assert_eq!(report_steps[0].arguments["event_id"], json!("h10-10"));
    assert_eq!(report_steps[0].arguments["window"], json!("500ms"));
    assert_eq!(report_steps[0].arguments["context_limit"], json!(5));

    // 9. Zero `matched_events` on a nonempty slice must NOT bypass offset validation on either
    //    local or fleet paths (never inferring offset 1800 -> 2050).
    let zero_matched_fleet_fwd = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 0,
            matched_events: 0,
            returned_events: 500,
            truncated: true,
            ..LensTimelineSummary::default()
        },
        events: (1..=500u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "around": "h10-901",
                "window": "5s",
                "limit": 500,
                "offset": 2300
            }),
            reason: "Fetch next page".into(),
        }],
    };
    let zm_fwd_out =
        sanitize_and_validate_http_timeline(zero_matched_fleet_fwd, "vm-1", &impossible_req)
            .unwrap();
    assert!(
        zm_fwd_out.next.is_empty(),
        "zero matched_events with forward offset 2300 must suppress continuation: {:?}",
        zm_fwd_out.next
    );

    let zero_matched_fleet_earl = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 0,
            matched_events: 0,
            returned_events: 500,
            truncated: true,
            ..LensTimelineSummary::default()
        },
        events: (1..=500u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "around": "h10-901",
                "window": "5s",
                "limit": 500,
                "offset": 1300
            }),
            reason: "Fetch earlier page".into(),
        }],
    };
    let zm_earl_out =
        sanitize_and_validate_http_timeline(zero_matched_fleet_earl, "vm-1", &impossible_req)
            .unwrap();
    assert_eq!(zm_earl_out.next.len(), 1, "{:?}", zm_earl_out.next);
    assert_eq!(zm_earl_out.next[0].arguments["offset"], json!(1300));

    let raw_zero_matched = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "summary": {
            "total_events_in_file": 0,
            "matched_events": 0,
            "returned_events": 500,
            "truncated": true
        },
        "events": (1..=500u64).map(make_raw_event).collect::<Vec<_>>(),
        "warnings": [],
        "next": [
            {
                "command": "lens timeline --vm work --events /srv/work/events.jsonl --around h10-901 --window 5s --limit 500 --offset 2300 --json",
                "reason": "Fetch next page"
            }
        ]
    });
    let zm_local_out =
        parse_and_sanitize_timeline(raw_zero_matched, &store, &run, &impossible_req, &[]).unwrap();
    assert!(
        zm_local_out.next.is_empty(),
        "local zero matched_events must suppress speculative continuation: {:?}",
        zm_local_out.next
    );

    // 10. Leading-anchor start shortcut must also respect `matched_events >= raw_event_count`
    //     so a contradictory `matched_events == 0` response with `anchor_index < limit / 2`
    //     never invents a forward continuation from offset 0.
    let lead_zero_req = LensTimelineRequest {
        around: Some("h10-10".into()),
        window: Some("5s".into()),
        limit: Some(500),
        ..LensTimelineRequest::default()
    };
    let lead_zero_fleet = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 0,
            matched_events: 0,
            returned_events: 500,
            truncated: true,
            time_range_ns: Some([base_ts + 1_000_000, base_ts + 500_000_000]),
            ..LensTimelineSummary::default()
        },
        events: (1..=500u64).map(make_struct_event).collect(),
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "around": "h10-10",
                "window": "5s",
                "limit": 500,
                "offset": 500
            }),
            reason: "Fetch next page".into(),
        }],
    };
    let lead_zero_out =
        sanitize_and_validate_http_timeline(lead_zero_fleet, "vm-1", &lead_zero_req).unwrap();
    assert!(
        lead_zero_out.next.is_empty(),
        "leading anchor with contradictory matched_events=0 must suppress forward continuation: {:?}",
        lead_zero_out.next
    );

    // 11. Non-terminal centered fleet page with midpoint anchor (`anchor_index == limit / 2`),
    //     tied final timestamp, and a sole forward hint `700` (1700 matched, slice 201..=700)
    //     must still resolve offset=200 and advance to `200 + kept_len` (never falsely
    //     reclassifying `700` as a terminal earlier-page hint for offset=1200).
    let mid_fwd_req = LensTimelineRequest {
        around: Some("h10-451".into()),
        window: Some("5s".into()),
        limit: Some(500),
        ..LensTimelineRequest::default()
    };
    let mut tied_fwd_events: Vec<LensEvent> = (201..=700u64).map(make_struct_event).collect();
    tied_fwd_events[499].ts_ns = base_ts + 1_700_000_000;
    let mid_fwd_fleet = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: "vm-1".into(),
        vm: "work".into(),
        run_id: "run-001".into(),
        summary: LensTimelineSummary {
            total_events_in_file: 1700,
            matched_events: 1700,
            returned_events: 500,
            truncated: true,
            time_range_ns: Some([base_ts + 1_000_000, base_ts + 1_700_000_000]),
            ..LensTimelineSummary::default()
        },
        events: tied_fwd_events,
        truncated: true,
        warnings: Vec::new(),
        next: vec![LensNextStep {
            tool: "lens_timeline".into(),
            arguments: json!({
                "target_id": "vm-1",
                "run_id": "run-001",
                "around": "h10-451",
                "window": "5s",
                "limit": 500,
                "offset": 700
            }),
            reason: "Nächste Seite".into(),
        }],
    };
    let mid_fwd_out =
        sanitize_and_validate_http_timeline(mid_fwd_fleet, "vm-1", &mid_fwd_req).unwrap();
    assert!(!mid_fwd_out.events.is_empty() && mid_fwd_out.events.len() < 500);
    assert_eq!(mid_fwd_out.next.len(), 1, "{:?}", mid_fwd_out.next);
    assert_eq!(
        mid_fwd_out.next[0].arguments["offset"],
        json!(200 + mid_fwd_out.events.len())
    );

    // 12. Terminal centered slice with midpoint anchor (`anchor_index == limit / 2`) where two
    //     distinct earlier-page hints `(500, limit=500)` and `(900, limit=100)` independently
    //     corroborate offset=1000 (1500 matched, slice 1001..=1500): must resolve offset=1000
    //     regardless of German/English reasons, preserving both earlier hints plus `1000 + kept`.
    let mid_corrob_req = LensTimelineRequest {
        around: Some("h10-1251".into()),
        window: Some("5s".into()),
        limit: Some(500),
        ..LensTimelineRequest::default()
    };
    for (reason1, reason2) in [
        ("Vorherige Seite", "Letzte 100"),
        ("Vorherige Seite", "Fetch earlier page"),
        ("Fetch earlier page", "Letzte 100"),
    ] {
        let mid_corrob_fleet = LensTimelineResponse {
            schema_version: LENS_SCHEMA_VERSION,
            target_id: "vm-1".into(),
            vm: "work".into(),
            run_id: "run-001".into(),
            summary: LensTimelineSummary {
                total_events_in_file: 1500,
                matched_events: 1500,
                returned_events: 500,
                truncated: true,
                time_range_ns: Some([base_ts + 1_000_000, base_ts + 1_500_000_000]),
                ..LensTimelineSummary::default()
            },
            events: (1001..=1500u64).map(make_struct_event).collect(),
            truncated: true,
            warnings: Vec::new(),
            next: vec![
                LensNextStep {
                    tool: "lens_timeline".into(),
                    arguments: json!({
                        "target_id": "vm-1",
                        "run_id": "run-001",
                        "around": "h10-1251",
                        "window": "5s",
                        "limit": 500,
                        "offset": 500
                    }),
                    reason: reason1.into(),
                },
                LensNextStep {
                    tool: "lens_timeline".into(),
                    arguments: json!({
                        "target_id": "vm-1",
                        "run_id": "run-001",
                        "around": "h10-1251",
                        "window": "5s",
                        "limit": 100,
                        "offset": 900
                    }),
                    reason: reason2.into(),
                },
            ],
        };
        let corrob_out =
            sanitize_and_validate_http_timeline(mid_corrob_fleet, "vm-1", &mid_corrob_req).unwrap();
        assert!(!corrob_out.events.is_empty() && corrob_out.events.len() < 500);
        assert_eq!(
            corrob_out.next.len(),
            3,
            "reasons=({reason1:?}, {reason2:?}): {:?}",
            corrob_out.next
        );
        assert_eq!(corrob_out.next[0].arguments["offset"], json!(500));
        assert_eq!(corrob_out.next[1].arguments["offset"], json!(900));
        assert_eq!(
            corrob_out.next[2].arguments["offset"],
            json!(1000 + corrob_out.events.len())
        );
    }
}
