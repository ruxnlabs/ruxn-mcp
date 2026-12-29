//! `lens_timeline` and `lens_report` on the computer the machines run on: who may read which run,
//! what is asked of the `lens` CLI, and what of its answer gets out.
#![cfg(unix)]

mod common;

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use ruxn_api::{
    DEFAULT_LENS_TIMELINE_LIMIT, LensEventSource, LensReportRequest, LensTimelineRequest,
    MAX_LENS_ARTIFACTS, MAX_LENS_CONTEXT_LIMIT, MAX_LENS_FRAMES, MAX_LENS_NEXT_STEPS,
    MAX_LENS_RESPONSE_BYTES, MAX_LENS_TIMELINE_LIMIT, MAX_LENS_WARNINGS,
};
use ruxn_backend::providers::guesthouse::GuesthouseProvider;
use ruxn_backend::providers::lens::LensProvider;
use ruxn_backend::providers::remoteman::RemotemanProvider;
use ruxn_backend::{Backend, BackendError, LocalBackend};
use serde_json::{Value, json};

use common::write_program;

/// A game that runs into its VRAM cap.
const GPU_01: &str = r#"{"id":"g4101-1","ts_ns":1798421100000000000,"guest_ts_ns":1798421100018200000,"source":"guest","vm":"bench-gpu-01","kind":"proc.start","pid":4812,"proc":"rt_pool_bench.exe","data":{"cmdline":"rt_pool_bench.exe --scenes 60 --vram-mb 4096","cwd":"C:\\lens-work\\src"}}
{"id":"h4101-1","ts_ns":1798421100050000000,"guest_ts_ns":null,"source":"host","vm":"bench-gpu-01","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":394264576,"spilled_bytes":0,"cap_bytes":4294967296}}
{"id":"h4101-6","ts_ns":1798421100950000000,"guest_ts_ns":null,"source":"host","vm":"bench-gpu-01","kind":"gpu.present","pid":null,"proc":null,"data":{"layer":"present_token","context":2,"token":[1,0,28]}}
{"id":"h4101-18","ts_ns":1798421104020000000,"guest_ts_ns":null,"source":"host","vm":"bench-gpu-01","kind":"gpu.vram","pid":null,"proc":null,"data":{"cap_exceeded":true,"wanted_bytes":88510464,"used_bytes":4286578688,"cap_bytes":4294967296}}
{"id":"g4101-2","ts_ns":1798421104072000000,"guest_ts_ns":1798421104090500000,"source":"guest","vm":"bench-gpu-01","kind":"proc.exit","pid":4812,"proc":"rt_pool_bench.exe","data":{"exit_code":2,"error":null,"duration_ms":4072}}
"#;

/// A program that crashes on a null pointer.
const APP_01: &str = r#"{"id":"g1840-1","ts_ns":1798421200100000000,"guest_ts_ns":1798421200100000000,"source":"guest","vm":"bench-win11","kind":"proc.start","pid":4120,"proc":"asset_loader.exe","data":{"cmdline":"asset_loader.exe samples\\empty_overrides.cfg","parent_pid":1840}}
{"id":"h5201-1","ts_ns":1798421200140000000,"guest_ts_ns":null,"source":"host","vm":"bench-win11","kind":"gpu.vram","pid":null,"proc":null,"data":{"used_bytes":1482686464,"spilled_bytes":0,"cap_bytes":4294967296}}
{"id":"h5201-2","ts_ns":1798421200178000000,"guest_ts_ns":null,"source":"host","vm":"bench-win11","kind":"crash.dump","pid":4120,"proc":"asset_loader.exe","data":{"exception_code":"0xC0000005","module":"asset_loader.exe","offset":"0x1a40","dump_ref":"host-dump:h5201-2","pdb_required":true}}
{"id":"g1840-2","ts_ns":1798421200184000000,"guest_ts_ns":1798421200184000000,"source":"guest","vm":"bench-win11","kind":"proc.exit","pid":4120,"proc":"asset_loader.exe","data":{"exit_code":3221225477,"error":null,"duration_ms":84}}
"#;

const GITHUB: &str = "ghp_testfixture000000000000";
const SK_TOKEN: &str = "sk-ant-testfixture000000000000";
const AWS: &str = "AKIATESTFIXTURE00000";
const BEARER: &str = "testfixture.bearer.000000";
const PEM: &str = "-----BEGIN PRIVATE KEY-----\ntestfixture-not-a-key\n-----END PRIVATE KEY-----";
const PLAIN: &str = "testfixture-plain-value";

/// `guesthouse-vm` as far as it is needed here: `list` answers with `vms.json`.
const GUESTHOUSE_VM: &str = r#"#!/bin/sh
cd '@ROOT@' || exit 1
echo "$*" >> vm.log
case "$1" in
  list) cat vms.json ;;
  *) exit 1 ;;
esac
"#;

/// Writes down each argument on a line of its own, records the staged `run.json` and `events.jsonl`
/// passed via `--events`, does what `hook` says, and answers with `timeline.out` or `report.out`,
/// `stderr` and the exit code in `code`.
const LENS: &str = r#"#!/bin/sh
cd '@ROOT@' || exit 1
{ printf '%s\n' "$@"; echo '--end--'; } >> lens.log
ev=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--events" ]; then ev="$a"; break; fi
  prev="$a"
done
if [ -n "$ev" ]; then
  stage_dir="$(dirname "$ev")"
  if [ -f "$stage_dir/run.json" ]; then
    cat "$stage_dir/run.json" >> staged_runs.log
    printf '\n' >> staged_runs.log
  fi
  if [ -f "$ev" ]; then
    cat "$ev" > last_staged_events.jsonl
  fi
fi
if [ -f hook ]; then . ./hook; fi
if [ -f stderr ]; then cat stderr >&2; fi
if [ -f "$1.out" ]; then cat "$1.out"; fi
if [ -f code ]; then exit "$(cat code)"; fi
exit 0
"#;

struct Stand(tempfile::TempDir);

impl Stand {
    /// Both programs, an empty store, and no machine yet.
    fn empty() -> Self {
        let stand = Self(tempfile::tempdir().unwrap());
        let root = stand.0.path().display().to_string();
        for (name, text) in [("guesthouse-vm", GUESTHOUSE_VM), ("lens", LENS)] {
            write_program(&stand.path(name), &text.replace("@ROOT@", &root));
        }
        std::fs::create_dir_all(stand.path("store/vms")).unwrap();
        stand.vms(json!([]));
        stand
    }

    /// `bench-gpu-01` (`vm-gpu`) and `bench-win11` (`vm-app`), each with a run of its own.
    fn new() -> Self {
        let stand = Self::empty();
        stand.vms(json!([
            vm("vm-gpu", "bench-gpu-01"),
            vm("vm-app", "bench-win11")
        ]));
        stand.config("bench-gpu-01", Some("vm-gpu"), true);
        stand.run("bench-gpu-01", "run-gpu-1", Some("vm-gpu"), 100, GPU_01);
        stand.config("bench-win11", Some("vm-app"), true);
        stand.run("bench-win11", "run-app-1", Some("vm-app"), 200, APP_01);
        stand.says("timeline", &timeline("bench-gpu-01", events(GPU_01)));
        stand.says("report", &report("bench-win11", &events(APP_01), "h5201-2"));
        stand
    }

    /// One machine `work` (`vm-a`) with an explicit `vm_id`-bound store and run.
    fn bound_work() -> Self {
        let stand = Self::empty();
        stand.vms(json!([vm("vm-a", "work")]));
        stand.config("work", Some("vm-a"), true);
        stand.run(
            "work",
            "run-1",
            Some("vm-a"),
            100,
            &GPU_01.replace("bench-gpu-01", "work"),
        );
        stand.says_for("work");
        stand
    }

    /// One machine `work` whose store and runs name no machine id.
    fn name_only() -> Self {
        let stand = Self::empty();
        stand.vms(json!([vm("vm-a", "work")]));
        stand.config("work", None, true);
        stand.run(
            "work",
            "run-1",
            None,
            100,
            &GPU_01.replace("bench-gpu-01", "work"),
        );
        stand.says_for("work");
        stand
    }

    /// Answers to both commands about `h4101-18`, as if they were from a store called `name`.
    fn says_for(&self, name: &str) {
        let all = events(&GPU_01.replace("bench-gpu-01", name));
        self.says("timeline", &timeline(name, all.clone()));
        self.says("report", &report(name, &all, "h4101-18"));
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn has(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    fn vms(&self, rows: Value) {
        self.has("vms.json", &rows.to_string());
    }

    fn says(&self, command: &str, answer: &Value) {
        self.has(&format!("{command}.out"), &answer.to_string());
    }

    fn config(&self, name: &str, vm_id: Option<&str>, enabled: bool) {
        let dir = self.path("store/vms").join(name);
        std::fs::create_dir_all(dir.join("runs")).unwrap();
        let config = json!({"schema_version": 1, "vm": name, "vm_id": vm_id, "enabled": enabled});
        std::fs::write(dir.join("config.json"), config.to_string()).unwrap();
    }

    fn run(&self, name: &str, run_id: &str, vm_id: Option<&str>, started: u64, jsonl: &str) {
        self.run_meta(
            name,
            run_id,
            json!({"schema_version": 1, "run_id": run_id, "vm": name, "vm_id": vm_id,
                "started_ts_ns": started}),
        );
        std::fs::write(self.events_file(name, run_id), jsonl).unwrap();
    }

    fn run_meta(&self, name: &str, run_id: &str, meta: Value) {
        let dir = self.path("store/vms").join(name).join("runs").join(run_id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("run.json"), meta.to_string()).unwrap();
    }

    fn events_file(&self, name: &str, run_id: &str) -> PathBuf {
        let runs = self.path("store/vms").join(name).join("runs");
        runs.join(run_id).join("events.jsonl")
    }

    fn provider(&self) -> LensProvider {
        LensProvider::with_paths(Some(self.path("lens")), Some(self.path("store")))
    }

    fn backend(&self) -> LocalBackend {
        self.backend_with(self.provider())
    }

    fn backend_with(&self, lens: LensProvider) -> LocalBackend {
        LocalBackend::with_providers(
            GuesthouseProvider::with_paths(Some(self.path("guesthouse-vm")), None),
            RemotemanProvider::with_paths(self.path("rm"), self.path("hosts.json")),
            None,
            Duration::from_secs(3600),
        )
        .with_lens_provider(lens)
    }

    /// The arguments of every call of `lens` so far.
    fn asked(&self) -> Vec<Vec<String>> {
        let log = std::fs::read_to_string(self.path("lens.log")).unwrap_or_default();
        let mut calls = vec![vec![]];
        for line in log.lines() {
            match line {
                "--end--" => calls.push(vec![]),
                arg => calls.last_mut().unwrap().push(arg.to_owned()),
            }
        }
        assert_eq!(calls.pop(), Some(vec![]));
        calls
    }

    /// Verifies that `--events` in `call` points to a private staged `events.jsonl` outside the
    /// live store that was already cleaned up after the call, returning the path string.
    fn assert_staged_events_arg(&self, call: &[String]) -> String {
        let at = call
            .iter()
            .position(|a| a == "--events")
            .expect("--events arg");
        let staged = &call[at + 1];
        let p = Path::new(staged);
        assert_eq!(
            p.file_name().and_then(|n| n.to_str()),
            Some("events.jsonl"),
            "{staged}"
        );
        assert!(
            !p.starts_with(self.path("store")),
            "lens must read from a private staged copy, not the live store: {staged}"
        );
        assert!(
            !p.exists(),
            "staged snapshot directory must be deleted after the call: {staged}"
        );
        staged.clone()
    }

    /// The run the last call of `lens` was staged from, as `<store>/<run>`.
    fn last_run(&self) -> String {
        let call = self.asked().pop().expect("lens was called");
        self.assert_staged_events_arg(&call);
        let log = std::fs::read_to_string(self.path("staged_runs.log")).unwrap_or_default();
        let line = log.lines().last().expect("staged run.json was logged");
        let meta: Value = serde_json::from_str(line).unwrap();
        format!(
            "{}/{}",
            meta["vm"].as_str().unwrap(),
            meta["run_id"].as_str().unwrap()
        )
    }

    #[track_caller]
    fn never_asked(&self) {
        assert!(
            !self.path("lens.log").exists(),
            "lens was run: {:?}",
            self.asked()
        );
    }

    /// Nothing in `text` tells where on this computer anything is, or what is secret.
    #[track_caller]
    fn is_clean(&self, text: &str) {
        let root = self.0.path().display().to_string();
        for bad in [
            root.as_str(),
            "/tmp/",
            "/home/",
            "/srv/",
            "events.jsonl",
            "possible_causes",
            "raw_dump",
            "dump_base64",
            "raw_csv",
            "local_path",
            "local_artifacts",
            "pdb_paths",
            "TVqQAAMAAAA",
            "crash.dmp",
            "cdb",
            "testfixture",
            "TESTFIXTURE",
            "PRIVATE KEY",
        ] {
            assert!(!text.contains(bad), "{bad:?} is in {text}");
        }
    }
}

fn vm(id: &str, name: &str) -> Value {
    json!({"id": id, "name": name, "os": "windows", "running": true, "allow_mcp": true})
}

/// `row` with `key` set to `value`.
fn with(mut row: Value, key: &str, value: Value) -> Value {
    row[key] = value;
    row
}

fn events(jsonl: &str) -> Vec<Value> {
    let lines = jsonl.lines();
    lines.map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn timeline(vm: &str, events: Vec<Value>) -> Value {
    json!({
        "schema_version": 1, "command": "timeline", "vm": vm,
        "summary": {"total_events_in_file": events.len(), "matched_events": events.len(),
            "returned_events": events.len(), "truncated": false,
            "time_range_ns": [events.first().map(|e| e["ts_ns"].clone()),
                events.last().map(|e| e["ts_ns"].clone())],
            "counts_by_kind": {"gpu.vram": 2}, "counts_by_source": {"host": 3, "guest": 2},
            "redactions_applied": 0},
        "events": events, "warnings": [], "next": []
    })
}

/// About the event `id` of `events`, with the others as its context.
fn report(vm: &str, events: &[Value], id: &str) -> Value {
    let at = events.iter().position(|e| e["id"] == id).unwrap();
    json!({
        "schema_version": 1, "command": "report", "vm": vm, "event": events[at],
        "timing": {"run_start_ns": events[0]["ts_ns"], "rel_ms": 78.0, "clock_delta_ns": null},
        "facts": {"cap_exceeded": true},
        "artifacts": [], "symbols": null, "frame_diagnostics": null,
        "context": {"window_ns": 5_000_000_000_u64, "before": events[..at],
            "after": events[at + 1..], "truncated_before": false, "truncated_after": false},
        "redactions_applied": 0, "warnings": [], "next": []
    })
}

fn latest() -> LensTimelineRequest {
    LensTimelineRequest::default()
}

fn in_run(run_id: &str) -> LensTimelineRequest {
    LensTimelineRequest {
        run_id: Some(run_id.into()),
        ..Default::default()
    }
}

fn about(event_id: &str) -> LensReportRequest {
    LensReportRequest {
        event_id: event_id.into(),
        run_id: None,
        window: None,
        context_limit: None,
    }
}

/// What both tools say, when neither may answer.
async fn refusals(backend: &LocalBackend, id: &str, run_id: Option<&str>) -> [BackendError; 2] {
    let run_id = run_id.map(str::to_owned);
    let timeline = LensTimelineRequest {
        run_id: run_id.clone(),
        ..Default::default()
    };
    let report = LensReportRequest {
        run_id,
        ..about("h5201-2")
    };
    [
        backend.lens_timeline(id, timeline).await.unwrap_err(),
        backend.lens_report(id, report).await.unwrap_err(),
    ]
}

/// The error is of this kind; its text.
macro_rules! is {
    ($error:expr, $kind:ident) => {{
        let error = $error;
        assert!(matches!(error, BackendError::$kind(_)), "{error:?}");
        error.to_string()
    }};
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| (*a).to_owned()).collect()
}

fn is_running(pid: &str) -> bool {
    let asked = Command::new("sh")
        .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid.trim()])
        .status();
    asked.unwrap().success()
}

// ---- What is asked of the CLI, and what is answered -------------------------------------------

#[tokio::test]
async fn a_timeline_asks_for_the_run_and_nothing_else() {
    let stand = Stand::new();
    let answer = stand
        .backend()
        .lens_timeline("bench-gpu-01", latest())
        .await
        .unwrap();

    let asked = stand.asked();
    assert_eq!(asked.len(), 1);
    let staged = stand.assert_staged_events_arg(&asked[0]);
    assert_eq!(
        asked[0],
        strings(&[
            "timeline",
            "--vm",
            "bench-gpu-01",
            "--events",
            &staged,
            "--limit",
            "100",
            "--json"
        ])
    );
    assert_eq!(stand.last_run(), "bench-gpu-01/run-gpu-1");
    assert_eq!(
        std::fs::read_to_string(stand.path("last_staged_events.jsonl")).unwrap(),
        GPU_01
    );

    assert_eq!(answer.schema_version, 1);
    assert_eq!(answer.target_id, "vm-gpu");
    assert_eq!(answer.vm, "bench-gpu-01");
    assert_eq!(answer.run_id, "run-gpu-1");
    assert!(!answer.truncated);
    assert_eq!(answer.summary.returned_events, 5);
    assert_eq!(answer.summary.redactions_applied, 0);
    assert_eq!(
        answer.summary.time_range_ns,
        Some([1798421100000000000, 1798421104072000000])
    );
    // Each event as it was recorded.
    assert_eq!(
        serde_json::to_value(&answer.events).unwrap(),
        Value::Array(events(GPU_01))
    );
    assert_eq!(answer.events[2].data["token"], json!([1, 0, 28]));
    stand.is_clean(&serde_json::to_string(&answer).unwrap());
}

#[tokio::test]
async fn a_report_asks_for_the_event_in_the_run_and_nothing_else() {
    let stand = Stand::new();
    let answer = stand
        .backend()
        .lens_report("vm-app", about("h5201-2"))
        .await
        .unwrap();

    let asked = stand.asked();
    assert_eq!(asked.len(), 1);
    let staged = stand.assert_staged_events_arg(&asked[0]);
    assert_eq!(
        asked[0],
        strings(&[
            "report",
            "--id",
            "h5201-2",
            "--vm",
            "bench-win11",
            "--events",
            &staged,
            "--json"
        ])
    );
    assert_eq!(stand.last_run(), "bench-win11/run-app-1");
    assert_eq!(
        std::fs::read_to_string(stand.path("last_staged_events.jsonl")).unwrap(),
        APP_01
    );

    assert_eq!(answer.target_id, "vm-app");
    assert_eq!(answer.vm, "bench-win11");
    assert_eq!(answer.run_id, "run-app-1");
    assert_eq!(answer.event.kind, "crash.dump");
    assert_eq!(answer.event.data["dump_ref"], "host-dump:h5201-2");
    assert_eq!(answer.context.before.len(), 2);
    assert_eq!(answer.context.after.len(), 1);
    assert_eq!(answer.timing.as_ref().unwrap().rel_ms, Some(78.0));
    assert!(!answer.truncated);
    stand.is_clean(&serde_json::to_string(&answer).unwrap());
}

#[tokio::test]
async fn every_filter_is_handed_on() {
    let stand = Stand::new();
    let backend = stand.backend();
    let around = LensTimelineRequest {
        run_id: Some("run-gpu-1".into()),
        source: Some(LensEventSource::Host),
        kind: Some("gpu.present".into()),
        pid: Some(4812),
        proc: Some("rt pool.exe".into()),
        gpu_context: Some(2),
        since_ns: Some(1),
        until_ns: Some(1798421104072000000),
        around: Some("h4101-6".into()),
        window: Some("500ms".into()),
        last: None,
        limit: Some(50),
        offset: Some(3),
    };
    backend.lens_timeline("vm-gpu", around).await.unwrap();
    let last = LensTimelineRequest {
        source: Some(LensEventSource::Guest),
        last: Some("30s".into()),
        ..Default::default()
    };
    backend.lens_timeline("vm-gpu", last).await.unwrap();
    let report = LensReportRequest {
        run_id: Some("run-app-1".into()),
        window: Some("5s".into()),
        context_limit: Some(0),
        ..about("h5201-2")
    };
    backend.lens_report("vm-app", report).await.unwrap();

    let asked = stand.asked();
    assert_eq!(asked.len(), 3);
    let s0 = stand.assert_staged_events_arg(&asked[0]);
    let s1 = stand.assert_staged_events_arg(&asked[1]);
    let s2 = stand.assert_staged_events_arg(&asked[2]);
    let base0 = ["timeline", "--vm", "bench-gpu-01", "--events", s0.as_str()];
    let base1 = ["timeline", "--vm", "bench-gpu-01", "--events", s1.as_str()];
    #[rustfmt::skip]
    let filters = [
        "--source", "host", "--kind", "gpu.present", "--pid", "4812", "--proc", "rt pool.exe",
        "--gpu-context", "2", "--since-ns", "1", "--until-ns", "1798421104072000000",
        "--around", "h4101-6", "--window", "500ms", "--limit", "50", "--offset", "3", "--json",
    ];
    #[rustfmt::skip]
    let report = [
        "report", "--id", "h5201-2", "--vm", "bench-win11", "--events", s2.as_str(), "--window",
        "5s", "--context-limit", "0", "--json",
    ];
    assert_eq!(
        asked,
        [
            strings(&[&base0[..], &filters[..]].concat()),
            strings(
                &[
                    &base1[..],
                    &[
                        "--source", "guest", "--last", "30s", "--limit", "100", "--json"
                    ]
                ]
                .concat()
            ),
            strings(&report),
        ]
    );

    // Explicit `offset: Some(0)` must be forwarded so the CLI disables `--around` auto-centering.
    let explicit_zero = LensTimelineRequest {
        around: Some("h4101-6".into()),
        window: Some("500ms".into()),
        offset: Some(0),
        ..Default::default()
    };
    backend
        .lens_timeline("vm-gpu", explicit_zero)
        .await
        .unwrap();
    let last_call = stand.asked().pop().unwrap();
    let s3 = stand.assert_staged_events_arg(&last_call);
    assert_eq!(
        last_call,
        strings(&[
            "timeline",
            "--vm",
            "bench-gpu-01",
            "--events",
            &s3,
            "--around",
            "h4101-6",
            "--window",
            "500ms",
            "--limit",
            "100",
            "--offset",
            "0",
            "--json",
        ])
    );
}

#[tokio::test]
async fn the_run_that_started_last_is_read_unless_another_is_named() {
    let stand = Stand::new();
    let backend = stand.backend();
    // By when it started, not by its name.
    stand.run("bench-gpu-01", "run-a", Some("vm-gpu"), 900, GPU_01);
    let answer = backend.lens_timeline("vm-gpu", latest()).await.unwrap();
    assert_eq!(answer.run_id, "run-a");
    assert_eq!(stand.last_run(), "bench-gpu-01/run-a");

    // Of two that started together, the one whose name is last.
    stand.run("bench-gpu-01", "run-c", Some("vm-gpu"), 900, GPU_01);
    stand.run("bench-gpu-01", "run-b", Some("vm-gpu"), 900, GPU_01);
    let answer = backend.lens_timeline("vm-gpu", latest()).await.unwrap();
    assert_eq!(answer.run_id, "run-c");
    assert_eq!(stand.last_run(), "bench-gpu-01/run-c");

    let answer = backend
        .lens_timeline("vm-gpu", in_run("run-gpu-1"))
        .await
        .unwrap();
    assert_eq!(answer.run_id, "run-gpu-1");
    assert_eq!(stand.last_run(), "bench-gpu-01/run-gpu-1");

    // A report goes by the same rule.
    stand.run("bench-win11", "run-app-0", Some("vm-app"), 300, APP_01);
    let answer = backend.lens_report("vm-app", about("h5201-2")).await;
    assert_eq!(answer.unwrap().run_id, "run-app-0");
    assert_eq!(stand.last_run(), "bench-win11/run-app-0");
    let older = LensReportRequest {
        run_id: Some("run-app-1".into()),
        ..about("h5201-2")
    };
    let answer = backend.lens_report("vm-app", older).await.unwrap();
    assert_eq!(answer.run_id, "run-app-1");
    assert_eq!(stand.last_run(), "bench-win11/run-app-1");
}

#[tokio::test]
async fn only_what_can_be_read_is_offered() {
    let stand = Stand::empty();
    stand.vms(json!([
        vm("vm-on", "on"),
        with(vm("vm-said", "said"), "allow_mcp_lens", json!(true)),
        with(vm("vm-off", "off"), "allow_mcp_lens", json!(false)),
        with(vm("vm-closed", "closed"), "allow_mcp", json!(false)),
        with(vm("vm-none", "none"), "allow_mcp_lens", json!(true)),
        vm("vm-disabled", "disabled"),
        vm("vm-new", "replaced"),
        vm("vm-unbound-runs", "unbound-runs"),
        vm("vm-t1", "twin"),
        vm("vm-t2", "twin"),
    ]));
    for name in ["on", "said", "off", "closed"] {
        stand.config(name, Some(&format!("vm-{name}")), true);
    }
    stand.config("disabled", Some("vm-disabled"), false);
    stand.config("replaced", Some("vm-old"), true);
    // Bound store whose only run has `vm_id: null` must not be advertised as readable.
    stand.config("unbound-runs", Some("vm-unbound-runs"), true);
    stand.run("unbound-runs", "run-1", None, 100, GPU_01);
    stand.config("twin", None, true);

    let offered = |targets: Vec<ruxn_api::Target>| -> Vec<String> {
        let mut ids = vec![];
        for target in targets {
            let has = |cap: &str| target.capabilities.iter().any(|c| c == cap);
            assert_eq!(has("lens_timeline"), has("lens_report"), "{}", target.id);
            if has("lens_report") {
                ids.push(target.id);
            }
        }
        ids
    };
    let lens = |features: &[String]| -> Vec<String> {
        let lens = features.iter().filter(|f| f.starts_with("lens"));
        lens.cloned().collect()
    };

    let backend = stand.backend();
    let targets = backend.list_targets().await.unwrap();
    assert_eq!(targets.len(), 9, "all but the closed one are there");
    assert_eq!(offered(targets), ["vm-on", "vm-said"]);
    let features = backend.capabilities().await.unwrap().features;
    assert_eq!(lens(&features), ["lens_timeline", "lens_report"]);
    let said = backend.status_summary().await.one_line_summary();
    let path = stand.path("lens");
    assert!(said.contains(&format!("lens={}", path.display())), "{said}");

    let without = stand.backend_with(LensProvider::with_paths(None, Some(stand.path("store"))));
    assert!(offered(without.list_targets().await.unwrap()).is_empty());
    let features = without.capabilities().await.unwrap().features;
    assert!(lens(&features).is_empty());
    let said = without.status_summary().await.one_line_summary();
    assert!(said.contains("lens=missing"), "{said}");
    stand.never_asked();
}

// ---- Who may read -----------------------------------------------------------------------------

#[tokio::test]
async fn a_machine_closed_to_mcp_is_not_read_and_not_named() {
    let stand = Stand::new();
    stand.vms(json!([with(
        vm("vm-app", "bench-win11"),
        "allow_mcp",
        json!(false)
    )]));
    let backend = stand.backend();
    for run_id in [None, Some("run-app-1")] {
        for error in refusals(&backend, "vm-app", run_id).await {
            let said = is!(error, Conflict);
            assert!(said.contains("vm-app"), "{said}");
            assert!(!said.contains("bench-win11"), "{said}");
        }
        for error in refusals(&backend, "bench-win11", run_id).await {
            let said = is!(error, Conflict);
            assert!(!said.contains("vm-app"), "{said}");
        }
    }
    // Not said to be off is not on.
    let mut unsaid = vm("vm-app", "bench-win11");
    unsaid.as_object_mut().unwrap().remove("allow_mcp");
    stand.vms(json!([unsaid]));
    for error in refusals(&backend, "vm-app", None).await {
        is!(error, Conflict);
    }
    stand.never_asked();
}

#[tokio::test]
async fn lens_is_off_unless_it_was_turned_on_for_the_machine() {
    let stand = Stand::new();
    let backend = stand.backend();
    let config = stand.path("store/vms/bench-win11/config.json");

    // Off in Guesthouse, whatever the store says.
    let off = with(vm("vm-app", "bench-win11"), "allow_mcp_lens", json!(false));
    stand.vms(json!([off]));
    for error in refusals(&backend, "vm-app", None).await {
        is!(error, Forbidden);
    }

    // On in Guesthouse opens no store that is off, says nothing, or isn't there.
    let on = with(vm("vm-app", "bench-win11"), "allow_mcp_lens", json!(true));
    stand.vms(json!([on]));
    stand.config("bench-win11", Some("vm-app"), false);
    for error in refusals(&backend, "vm-app", Some("run-app-1")).await {
        is!(error, Forbidden);
    }
    std::fs::write(&config, r#"{"schema_version":1,"vm":"bench-win11"}"#).unwrap();
    for error in refusals(&backend, "vm-app", None).await {
        is!(error, Forbidden);
    }
    std::fs::remove_file(&config).unwrap();
    for error in refusals(&backend, "vm-app", None).await {
        let said = is!(error, Forbidden);
        stand.is_clean(&said);
    }
    std::fs::remove_dir_all(stand.path("store/vms/bench-win11")).unwrap();
    for error in refusals(&backend, "vm-app", None).await {
        is!(error, Forbidden);
    }
    std::fs::remove_dir_all(stand.path("store")).unwrap();
    for error in refusals(&backend, "vm-app", None).await {
        let said = is!(error, Forbidden);
        stand.is_clean(&said);
    }
    let nowhere = stand.backend_with(LensProvider::with_paths(Some(stand.path("lens")), None));
    for error in refusals(&nowhere, "vm-app", None).await {
        is!(error, Forbidden);
    }
    stand.never_asked();
}

#[tokio::test]
async fn a_config_that_cannot_be_understood_opens_nothing() {
    let stand = Stand::new();
    let backend = stand.backend();
    let config = stand.path("store/vms/bench-win11/config.json");
    let big = format!(
        r#"{{"vm":"bench-win11","enabled":true,"x":"{}"}}"#,
        "a".repeat(70_000)
    );
    for text in [
        "",
        "not json",
        r#"{"vm":"bench-win11","enabled":"yes"}"#,
        r#"{"schema_version":2,"vm":"bench-win11","vm_id":"vm-app","enabled":true}"#,
        big.as_str(),
    ] {
        std::fs::write(&config, text).unwrap();
        for error in refusals(&backend, "vm-app", None).await {
            let said = is!(error, Provider);
            stand.is_clean(&said);
        }
    }
    stand.never_asked();
}

#[tokio::test]
async fn a_physical_computer_has_no_lens_and_what_is_not_there_is_not_found() {
    let stand = Stand::new();
    stand.has(
        "hosts.json",
        r#"{"hosts":[{"id":"desk","name":"Desk","addr":"192.0.2.7:7791","os":"linux"}]}"#,
    );
    // A store with its name makes no machine of it.
    stand.config("desk", Some("desk"), true);
    stand.run("desk", "run-1", Some("desk"), 1, APP_01);
    let backend = stand.backend();
    for error in refusals(&backend, "desk", None).await {
        is!(error, NotSupported);
    }
    stand.config("ghost", Some("ghost"), true);
    for error in refusals(&backend, "ghost", None).await {
        is!(error, NotFound);
    }
    stand.never_asked();
}

// ---- Whose run it is --------------------------------------------------------------------------

#[tokio::test]
async fn a_run_of_another_machine_is_not_found() {
    let stand = Stand::new();
    for error in refusals(&stand.backend(), "vm-gpu", Some("run-app-1")).await {
        let said = is!(error, NotFound);
        for other in ["bench-win11", "vm-app"] {
            assert!(!said.contains(other), "{said}");
        }
        stand.is_clean(&said);
    }
    stand.never_asked();
}

#[tokio::test]
async fn a_run_that_says_it_is_of_another_machine_is_not_read() {
    let stand = Stand::new();
    let backend = stand.backend();
    let runs = [
        json!({"run_id": "run-gpu-1", "vm": "bench-win11", "vm_id": "vm-gpu", "started_ts_ns": 1}),
        json!({"run_id": "run-gpu-1", "vm": "bench-gpu-01", "vm_id": "vm-app", "started_ts_ns": 1}),
        json!({"run_id": "run-gpu-1", "vm": "bench-gpu-01", "machine_id": "vm-app"}),
        json!({"run_id": "run-app-1", "vm": "bench-gpu-01", "vm_id": "vm-gpu", "started_ts_ns": 1}),
        json!({"run_id": "run-gpu-1", "started_ts_ns": 1}),
    ];
    for meta in runs {
        stand.run_meta("bench-gpu-01", "run-gpu-1", meta.clone());
        for error in refusals(&backend, "vm-gpu", Some("run-gpu-1")).await {
            let said = is!(error, Forbidden);
            for other in ["bench-win11", "vm-app"] {
                assert!(!said.contains(other), "{meta}: {said}");
            }
        }
        // Nor is it taken for the last one.
        for error in refusals(&backend, "vm-gpu", None).await {
            is!(error, Conflict);
        }
    }
    stand.never_asked();

    // One of its own beside it is read, though it started earlier.
    let foreign =
        json!({"run_id": "run-gpu-1", "vm": "bench-gpu-01", "vm_id": "vm-app", "started_ts_ns": 9});
    stand.run_meta("bench-gpu-01", "run-gpu-1", foreign);
    stand.run("bench-gpu-01", "run-gpu-0", Some("vm-gpu"), 1, GPU_01);
    let answer = backend.lens_timeline("vm-gpu", latest()).await.unwrap();
    assert_eq!(answer.run_id, "run-gpu-0");
}

#[tokio::test]
async fn a_machine_that_took_the_name_of_another_does_not_get_its_store() {
    let stand = Stand::empty();
    stand.config("work", Some("vm-old"), true);
    let jsonl = GPU_01.replace("bench-gpu-01", "work");
    stand.run("work", "run-1", Some("vm-old"), 100, &jsonl);
    stand.says_for("work");

    stand.vms(json!([vm("vm-new", "work")]));
    let backend = stand.backend();
    for asked in ["work", "vm-new"] {
        for run_id in [None, Some("run-1")] {
            for error in refusals(&backend, asked, run_id).await {
                let said = is!(error, Conflict);
                assert!(!said.contains("vm-old"), "{said}");
            }
        }
    }
    stand.never_asked();

    // The old one is still there under another name: it keeps its store, and only it.
    stand.vms(json!([vm("vm-new", "work"), vm("vm-old", "work-renamed")]));
    for asked in ["work-renamed", "vm-old"] {
        let answer = backend.lens_timeline(asked, latest()).await.unwrap();
        assert_eq!(answer.target_id, "vm-old");
        assert_eq!(
            (answer.vm.as_str(), answer.run_id.as_str()),
            ("work", "run-1")
        );
        let answer = backend.lens_report(asked, about("h4101-18")).await;
        assert_eq!(answer.unwrap().target_id, "vm-old");
    }
    assert_eq!(stand.asked().len(), 4);
    for asked in ["work", "vm-new"] {
        for error in refusals(&backend, asked, None).await {
            is!(error, Conflict);
        }
    }
    assert_eq!(stand.asked().len(), 4, "nothing was read for the new one");
}

#[tokio::test]
async fn a_store_that_two_machines_could_mean_is_read_for_neither() {
    let stand = Stand::name_only();
    let backend = stand.backend();
    stand.vms(json!([vm("vm-a", "work"), vm("vm-b", "work")]));
    for asked in ["work", "vm-a", "vm-b"] {
        for error in refusals(&backend, asked, None).await {
            is!(error, Conflict);
        }
    }
    // The name of the one is the id of the other.
    stand.vms(json!([vm("vm-a", "work"), vm("work", "other")]));
    for error in refusals(&backend, "vm-a", None).await {
        is!(error, Conflict);
    }
    // One of them that is closed to MCP still counts.
    let closed = with(vm("vm-b", "work"), "allow_mcp", json!(false));
    stand.vms(json!([vm("vm-a", "work"), closed]));
    for error in refusals(&backend, "vm-a", None).await {
        is!(error, Conflict);
    }
    stand.never_asked();
}

#[tokio::test]
async fn unbound_and_replaced_vm_runs_cannot_cross_machines_even_after_restart() {
    // 1. A store with `vm_id: null` is always refused (including unread runs / fresh startup)
    // and is never advertised in `list_targets`.
    let unbound_store = Stand::name_only();
    let backend = unbound_store.backend();
    let targets = backend.list_targets().await.unwrap();
    assert!(!targets[0].capabilities.iter().any(|c| c == "lens_timeline"));
    assert!(!targets[0].capabilities.iter().any(|c| c == "lens_report"));
    for run_id in [None, Some("run-1")] {
        for error in refusals(&backend, "work", run_id).await {
            is!(error, Conflict);
        }
    }
    unbound_store.never_asked();

    // 2. A bound store whose `run.json` has `vm_id: null` is also refused with `Conflict`.
    let unbound_run = Stand::bound_work();
    unbound_run.run(
        "work",
        "run-1",
        None,
        100,
        &GPU_01.replace("bench-gpu-01", "work"),
    );
    let backend = unbound_run.backend();
    for run_id in [None, Some("run-1")] {
        for error in refusals(&backend, "work", run_id).await {
            is!(error, Conflict);
        }
    }
    unbound_run.never_asked();

    // 3. A bound store with an unread run for `vm-a` cannot be read by `vm-b` reusing the name
    // `work`, even on a brand-new `LocalBackend` instance (simulating a process restart).
    let replaced = Stand::bound_work();
    replaced.vms(json!([vm("vm-b", "work")]));
    let restarted_backend = replaced.backend();
    for run_id in [None, Some("run-1")] {
        for error in refusals(&restarted_backend, "work", run_id).await {
            is!(error, Conflict);
        }
    }
    replaced.never_asked();
}

/// `lens` is slow, and by the time it answers things are no longer as they were.
#[tokio::test]
async fn what_changed_while_lens_ran_is_seen_before_anything_is_answered() {
    let closed = with(vm("vm-a", "work"), "allow_mcp", json!(false));
    let off = with(vm("vm-a", "work"), "allow_mcp_lens", json!(false));
    let disabled = json!({"schema_version": 1, "vm": "work", "vm_id": "vm-a", "enabled": false});
    let replaced_cfg = json!({"schema_version": 1, "vm": "work", "vm_id": "vm-b", "enabled": true});
    let replaced_run_vm = json!({
        "schema_version": 1, "run_id": "run-1", "vm": "work", "vm_id": "vm-b", "started_ts_ns": 100
    });
    let replaced_run_ts = json!({
        "schema_version": 1, "run_id": "run-1", "vm": "work", "vm_id": "vm-a", "started_ts_ns": 999
    });
    let vms = "vms.json";
    let config = "store/vms/work/config.json";
    let run_meta = "store/vms/work/runs/run-1/run.json";
    let events_file = "store/vms/work/runs/run-1/events.jsonl";
    let changes: [(&str, &str, &str); 12] = [
        (
            "another machine",
            &format!(
                "cat > {vms} <<'EOF'\n{}\nEOF\n",
                json!([vm("vm-b", "work")])
            ),
            "Conflict",
        ),
        (
            "closed to MCP",
            &format!("cat > {vms} <<'EOF'\n{}\nEOF\n", json!([closed])),
            "Conflict",
        ),
        (
            "a second one",
            &format!(
                "cat > {vms} <<'EOF'\n{}\nEOF\n",
                json!([vm("vm-a", "work"), vm("vm-b", "work")])
            ),
            "Conflict",
        ),
        (
            "Lens turned off",
            &format!("cat > {vms} <<'EOF'\n{}\nEOF\n", json!([off])),
            "Forbidden",
        ),
        (
            "deleted",
            &format!("cat > {vms} <<'EOF'\n[]\nEOF\n"),
            "NotFound",
        ),
        (
            "recording turned off",
            &format!("cat > next <<'EOF'\n{disabled}\nEOF\nmv next {config}\n"),
            "Forbidden",
        ),
        (
            "the store is another's",
            &format!("cat > next <<'EOF'\n{replaced_cfg}\nEOF\nmv next {config}\n"),
            "Conflict",
        ),
        (
            "run.json rebound to another machine",
            &format!("cat > next <<'EOF'\n{replaced_run_vm}\nEOF\nmv next {run_meta}\n"),
            "Forbidden",
        ),
        (
            "run.json replaced with different started_ts_ns",
            &format!("cat > next <<'EOF'\n{replaced_run_ts}\nEOF\nmv next {run_meta}\n"),
            "Conflict",
        ),
        (
            "events.jsonl replaced with new inode",
            &format!("cp {events_file} next && mv next {events_file}\n"),
            "Conflict",
        ),
        (
            "events.jsonl swapped for symlink",
            &format!("mv {events_file} elsewhere && ln -s \"$PWD/elsewhere\" {events_file}\n"),
            "Forbidden",
        ),
        (
            "artifacts symlink appeared mid-call",
            "mkdir -p elsewhere_art store/vms/work/runs/run-1/artifacts && ln -s \"$PWD/elsewhere_art\" store/vms/work/runs/run-1/artifacts/h4101-18\n",
            "Forbidden",
        ),
    ];
    for (what, hook, kind) in changes {
        for tool in ["timeline", "report"] {
            let stand = Stand::bound_work();
            stand.has("hook", hook);
            let backend = stand.backend();
            let error = match tool {
                "timeline" => backend.lens_timeline("work", latest()).await.map(|_| ()),
                _ => backend
                    .lens_report("work", about("h4101-18"))
                    .await
                    .map(|_| ()),
            }
            .expect_err(what);
            assert!(format!("{error:?}").starts_with(kind), "{what}: {error:?}");
            assert_eq!(
                stand.asked().len(),
                1,
                "{what}: it was asked before the change"
            );
        }
    }
}

// ---- What gets in -----------------------------------------------------------------------------

#[tokio::test]
async fn no_part_of_the_store_may_be_a_symlink() {
    let parts = [
        "store",
        "store/vms",
        "store/vms/bench-win11",
        "store/vms/bench-win11/config.json",
        "store/vms/bench-win11/runs",
        "store/vms/bench-win11/runs/run-app-1",
        "store/vms/bench-win11/runs/run-app-1/run.json",
        "store/vms/bench-win11/runs/run-app-1/events.jsonl",
        "store/vms/bench-win11/runs/run-app-1/artifacts",
        "store/vms/bench-win11/runs/run-app-1/artifacts/h5201-2",
        "store/vms/bench-win11/runs/run-app-1/artifacts/h5201-2/manifest.json",
    ];
    for part in parts {
        let stand = Stand::new();
        let art_dir = stand.path("store/vms/bench-win11/runs/run-app-1/artifacts/h5201-2");
        std::fs::create_dir_all(&art_dir).unwrap();
        std::fs::write(
            art_dir.join("manifest.json"),
            r#"{"schema_version":1,"local_only":true}"#,
        )
        .unwrap();
        let backend = stand.backend();
        // The same thing, moved out of the store and linked to.
        let elsewhere = stand.path("elsewhere");
        std::fs::rename(stand.path(part), &elsewhere).unwrap();
        symlink(&elsewhere, stand.path(part)).unwrap();
        for error in refusals(&backend, "vm-app", Some("run-app-1")).await {
            assert!(
                matches!(error, BackendError::Forbidden(_)),
                "{part}: {error:?}"
            );
            stand.is_clean(&error.to_string().replace("Lens events.jsonl", ""));
        }
        // Nor is there a way to it that names no run.
        refusals(&backend, "vm-app", None).await;
        stand.never_asked();
    }
}

#[tokio::test]
async fn the_run_of_another_machine_cannot_be_linked_into_a_store() {
    let stand = Stand::new();
    let backend = stand.backend();
    let runs = stand.path("store/vms");
    symlink(
        runs.join("bench-win11/runs/run-app-1"),
        runs.join("bench-gpu-01/runs/run-app-1"),
    )
    .unwrap();
    for error in refusals(&backend, "vm-gpu", Some("run-app-1")).await {
        is!(error, Forbidden);
    }
    stand.never_asked();
    let answer = backend.lens_timeline("vm-gpu", latest()).await.unwrap();
    assert_eq!(answer.run_id, "run-gpu-1");
}

#[tokio::test]
async fn paths_and_flags_are_turned_away_before_anything_is_run() {
    let stand = Stand::new();
    let backend = stand.backend();
    let ways_out = [
        "",
        "..",
        "../bench-win11",
        "/etc/passwd",
        "a/b",
        "a\\b",
        "--events",
        "a b",
        "a\nb",
        "a\0",
        "$(id)",
    ];
    for bad in ways_out {
        for error in refusals(&backend, bad, None).await {
            is!(error, InvalidInput);
        }
        for error in refusals(&backend, "vm-app", Some(bad)).await {
            is!(error, InvalidInput);
        }
        let error = backend.lens_report("vm-app", about(bad)).await;
        is!(error.unwrap_err(), InvalidInput);
    }
    for id in ["h5201", "h5201-", "x1-1", "e", "h5201-2 --events", "E1"] {
        let error = backend.lens_report("vm-app", about(id)).await;
        is!(error.unwrap_err(), InvalidInput);
    }

    let text = |value: &str| Some(value.to_owned());
    let none = latest;
    let mut requests = vec![];
    for bad in [
        "",
        "--events",
        "../gpu",
        "/etc",
        "gpu/vram",
        "gpu..vram",
        ".gpu",
        "gpu;id",
    ] {
        requests.push(LensTimelineRequest {
            kind: text(bad),
            ..none()
        });
        requests.push(LensTimelineRequest {
            around: text(bad),
            ..none()
        });
    }
    for bad in [
        "",
        "--events",
        "/usr/bin/app",
        "C:\\app.exe",
        "a\nb",
        "a\0b",
    ] {
        requests.push(LensTimelineRequest {
            proc: text(bad),
            ..none()
        });
    }
    for bad in [
        "",
        "0s",
        "-5s",
        "5",
        "5d",
        "5s;id",
        "--last",
        "/5s",
        "99999999999999999s",
    ] {
        requests.push(LensTimelineRequest {
            last: text(bad),
            ..none()
        });
        let around = text("h4101-1");
        requests.push(LensTimelineRequest {
            window: text(bad),
            around,
            ..none()
        });
        let request = LensReportRequest {
            window: text(bad),
            ..about("h5201-2")
        };
        let error = backend.lens_report("vm-app", request).await;
        is!(error.unwrap_err(), InvalidInput);
    }
    requests.push(LensTimelineRequest {
        limit: Some(0),
        ..none()
    });
    let limit = Some(MAX_LENS_TIMELINE_LIMIT + 1);
    requests.push(LensTimelineRequest { limit, ..none() });
    requests.push(LensTimelineRequest {
        offset: Some(u32::MAX),
        ..none()
    });
    requests.push(LensTimelineRequest {
        window: text("5s"),
        ..none()
    });
    let (since_ns, until_ns) = (Some(2), Some(1));
    requests.push(LensTimelineRequest {
        since_ns,
        until_ns,
        ..none()
    });
    for request in requests {
        let error = backend.lens_timeline("vm-gpu", request.clone()).await;
        let error = error.expect_err(&format!("{request:?}"));
        assert!(
            matches!(error, BackendError::InvalidInput(_)),
            "{request:?}: {error:?}"
        );
    }
    let context_limit = Some(MAX_LENS_CONTEXT_LIMIT + 1);
    let request = LensReportRequest {
        context_limit,
        ..about("h5201-2")
    };
    let error = backend.lens_report("vm-app", request).await;
    is!(error.unwrap_err(), InvalidInput);

    stand.never_asked();
    assert!(!stand.path("vm.log").exists(), "guesthouse-vm was run");
}

// ---- What gets out ----------------------------------------------------------------------------

/// Everything a report must not hand on, each in the place where `lens` would have it.
fn leaky(stand: &Stand, mut answer: Value) -> Value {
    let file = stand.events_file("bench-win11", "run-app-1");
    let file = file.display();
    let private = "/home/operator/lens/crash.dmp";
    answer["source_file"] = json!(file.to_string());
    answer["raw_dump"] = json!("TVqQAAMAAAA");
    answer["possible_causes"] = json!(["a null pointer"]);
    answer["facts"] = json!({
        "exception_code": "0xC0000005",
        "api_key": PLAIN,
        "nested": {"auth_token": PLAIN, "list": [{"db_password": PLAIN}]},
        "note": format!("dumped to {private} from {file}"),
        "dump_path": private,
        "possible_causes": ["a null pointer"],
    });
    answer["artifacts"] = json!([
        {"ref": "host-dump:h5201-2", "kind": "crash.dump", "exists": true, "size_bytes": 4096,
            "policy": "local_only", "local_path": private, "raw_dump": "TVqQAAMAAAA"},
        {"ref": private, "kind": "crash.dump", "exists": false, "local_path": private,
            "policy": "/srv/policy"},
    ]);
    answer["symbols"] = json!({
        "resolution_mode": "pdb",
        "pdb_paths_used": ["/home/operator/pdb/asset_loader.pdb"],
        "local_artifacts": [private],
        "raw_dump": "TVqQAAMAAAA",
        "cdb_raw_output": "cdb says so",
        "possible_causes": ["a null pointer"],
        "frames": [
            {"index": 0, "module": "asset_loader.exe", "function": "find_override",
                "offset": "0x1a40", "source_file": "src/asset_table.c", "line": 42,
                "local_path": private, "possible_causes": ["a null pointer"]},
            {"index": 1, "module": "asset_loader.exe",
                "source_file": "/home/operator/src/main.c", "line": 7},
        ],
    });
    answer["frame_diagnostics"] = json!({
        "tool": "presentmon", "dropped_frames": 3, "raw_csv": "Application,ProcessID",
        "dump_base64": "TVqQAAMAAAA", "local_artifacts": [private],
    });
    answer["warnings"] = json!([
        format!("no PDB in {private}"),
        format!("read {file}"),
        format!("asked with Bearer {BEARER}"),
    ]);
    answer
}

fn next_steps(stand: &Stand) -> Value {
    let file = stand.events_file("bench-win11", "run-app-1");
    let file = file.display();
    json!([
        {"command": format!("lens report --id h5201-1 --events {file} --window 5s --context-limit 5 --json"),
            "reason": format!("The VRAM before the crash, from {file}")},
        {"command": "lens timeline --vm other --events /host/lens/events.jsonl --around h5201-2 --window 500ms --kind gpu.vram --json",
            "reason": "What was around it"},
        {"command": "lens report --events /host/lens/events.jsonl --pdb-path /host/pdb --id g1840-2",
            "reason": "How it ended"},
        {"command": "cdb -z /host/crash.dmp", "reason": "The stack"},
        {"command": "sh -c 'lens report --id h5201-2'", "reason": "A shell"},
        {"command": "lens exec --vm other -- whoami", "reason": "Another command"},
        {"command": "lens report --id ../../etc/passwd", "reason": "No event"},
    ])
}

fn safe_steps() -> Value {
    json!([
        {"tool": "lens_report", "arguments": {"target_id": "vm-app", "run_id": "run-app-1",
            "event_id": "h5201-1", "window": "5s", "context_limit": 5}},
        {"tool": "lens_timeline", "arguments": {"target_id": "vm-app", "run_id": "run-app-1",
            "around": "h5201-2", "window": "500ms", "kind": "gpu.vram"}},
        {"tool": "lens_report", "arguments": {"target_id": "vm-app", "run_id": "run-app-1",
            "event_id": "g1840-2"}},
    ])
}

/// The steps without their reasons, which are checked on their own.
fn steps(answer: &Value) -> Value {
    let mut steps = answer["next"].clone();
    for step in steps.as_array_mut().unwrap() {
        let step = step.as_object_mut().unwrap();
        assert!(step.remove("reason").unwrap().is_string());
        assert_eq!(step.len(), 2, "{step:?}");
    }
    steps
}

#[tokio::test]
async fn a_report_hands_on_no_host_path_dump_command_or_secret() {
    let stand = Stand::new();
    let mut all = events(APP_01);
    all[0]["data"]["cmdline"] = json!(format!(
        "asset_loader.exe --key {SK_TOKEN} --aws {AWS} --gh {GITHUB}"
    ));
    all[0]["data"]["env"] = json!({"API_KEY": PLAIN, "PATH": "C:\\Windows"});
    all[1]["kind"] = json!("gpu.present");
    all[1]["data"] = json!({"layer": "present_token", "context": 2, "token": [1, 0, 28],
        "auth_token": PLAIN});
    all[2]["data"]["stderr"] = json!(format!("Authorization: Bearer {BEARER}\n{PEM}\nend"));
    all[2]["data"]["db_password"] = json!(PLAIN);
    let mut answer = leaky(&stand, report("bench-win11", &all, "h5201-2"));
    answer["next"] = next_steps(&stand);
    stand.says("report", &answer);

    let answer = stand
        .backend()
        .lens_report("vm-app", about("h5201-2"))
        .await
        .unwrap();
    let applied = answer.redactions_applied;
    let answer = serde_json::to_value(answer).unwrap();
    stand.is_clean(&answer.to_string());
    assert!(!answer.to_string().contains("/host/"), "{answer}");
    assert!(applied >= 10, "{applied}");

    // What is secret is gone, and what is beside it is still there.
    assert_eq!(
        answer["event"]["data"]["stderr"],
        "Authorization: Bearer [REDACTED]\n[REDACTED]\nend"
    );
    assert_eq!(answer["event"]["data"]["db_password"], "[REDACTED]");
    assert_eq!(answer["event"]["data"]["dump_ref"], "host-dump:h5201-2");
    let before = &answer["context"]["before"];
    assert_eq!(
        before[0]["data"]["cmdline"],
        "asset_loader.exe --key [REDACTED] --aws [REDACTED] --gh [REDACTED]"
    );
    assert_eq!(
        before[0]["data"]["env"],
        json!({"API_KEY": "[REDACTED]", "PATH": "C:\\Windows"})
    );
    assert_eq!(before[1]["data"]["token"], json!([1, 0, 28]));
    assert_eq!(before[1]["data"]["auth_token"], "[REDACTED]");

    let facts = &answer["facts"];
    assert_eq!(facts["exception_code"], "0xC0000005");
    assert_eq!(facts["api_key"], "[REDACTED]");
    assert_eq!(facts["nested"]["auth_token"], "[REDACTED]");
    assert_eq!(facts["nested"]["list"][0]["db_password"], "[REDACTED]");
    assert!(facts.get("dump_path").is_none());

    assert_eq!(
        answer["artifacts"],
        json!([
            {"ref": "host-dump:h5201-2", "kind": "crash.dump", "exists": true,
                "size_bytes": 4096, "policy": "local_only"},
            {"ref": "host-artifact:h5201-2", "kind": "crash.dump", "exists": false,
                "policy": "local_only"},
        ])
    );
    let symbols = &answer["symbols"];
    assert_eq!(symbols["resolution_mode"], "pdb");
    assert_eq!(
        symbols["frames"][0],
        json!({"index": 0, "module": "asset_loader.exe", "function": "find_override",
            "offset": "0x1a40", "source_file": "src/asset_table.c", "line": 42})
    );
    assert_eq!(symbols["frames"][1]["source_file"], "<host-path>");
    assert_eq!(
        answer["frame_diagnostics"],
        json!({"tool": "presentmon", "dropped_frames": 3})
    );
    assert_eq!(answer["warnings"].as_array().unwrap().len(), 3);
    assert_eq!(steps(&answer), safe_steps());
}

#[tokio::test]
async fn a_timeline_hands_on_no_host_path_command_or_secret() {
    let stand = Stand::new();
    let mut all = events(APP_01);
    all[0]["proc"] = json!(format!("loader {GITHUB}"));
    all[0]["data"]["cmdline"] = json!(format!("loader --key={SK_TOKEN}"));
    all[1]["kind"] = json!("gpu.present");
    all[1]["data"] = json!({"context": 2, "token": [1, 0, 28]});
    // Only the numbers of `gpu.present` are no secret.
    all[2]["data"]["token"] = json!([1, 0, 28]);
    all[3]["data"]["api_key"] = json!(PLAIN);
    let mut answer = leaky(&stand, timeline("bench-win11", all));
    answer["next"] = next_steps(&stand);
    stand.says("timeline", &answer);

    let answer = stand.backend().lens_timeline("vm-app", latest()).await;
    let answer = serde_json::to_value(answer.unwrap()).unwrap();
    stand.is_clean(&answer.to_string());
    assert!(!answer.to_string().contains("/host/"), "{answer}");
    let events = &answer["events"];
    assert_eq!(events[0]["proc"], "loader [REDACTED]");
    assert_eq!(events[0]["data"]["cmdline"], "loader --key=[REDACTED]");
    assert_eq!(events[1]["data"]["token"], json!([1, 0, 28]));
    assert_eq!(events[2]["data"]["token"], "[REDACTED]");
    assert_eq!(events[3]["data"]["api_key"], "[REDACTED]");
    // Includes event redactions (4) plus warnings/next redactions.
    assert!(
        answer["summary"]["redactions_applied"].as_u64().unwrap() >= 8,
        "expected event + warning/next redactions in summary: {}",
        answer["summary"]
    );
    assert_eq!(steps(&answer), safe_steps());
    let mut keys: Vec<_> = answer.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "events",
            "next",
            "run_id",
            "schema_version",
            "summary",
            "target_id",
            "truncated",
            "vm",
            "warnings"
        ]
    );
}

#[tokio::test]
async fn an_event_that_names_causes_is_refused() {
    let stand = Stand::new();
    let backend = stand.backend();
    let causes = json!(["the cap is too low"]);
    let mut in_data = events(APP_01);
    in_data[2]["data"]["possible_causes"] = causes.clone();
    let mut deep = events(APP_01);
    deep[2]["data"]["more"] = json!([{"Possible_Causes": causes}]);
    let mut beside = events(APP_01);
    beside[2]["possible_causes"] = causes;
    for all in [in_data, deep, beside] {
        // As the event itself, and as one around it.
        for id in ["h5201-2", "h5201-1"] {
            stand.says("report", &report("bench-win11", &all, id));
            let error = backend.lens_report("vm-app", about(id)).await;
            is!(error.unwrap_err(), Provider);
        }
        stand.says("timeline", &timeline("bench-win11", all));
        let error = backend.lens_timeline("vm-app", latest()).await;
        is!(error.unwrap_err(), Provider);
    }
}

#[tokio::test]
async fn what_lens_says_when_it_fails_is_cleaned_too() {
    let stand = Stand::new();
    let backend = stand.backend();
    let file = stand.events_file("bench-win11", "run-app-1");
    let message = format!(
        "line 3 of {} with {GITHUB}, api {SK_TOKEN}, {AWS}, Bearer {BEARER}, see '/home/operator/lens.log'",
        file.display()
    );
    let as_json = json!({"error": {"code": "internal", "message": message}}).to_string();
    for stderr in [message.as_str(), as_json.as_str()] {
        for code in ["1", "2", "3", "4", "101"] {
            stand.has("stderr", stderr);
            stand.has("code", code);
            for error in refusals(&backend, "vm-app", None).await {
                let said = error.to_string();
                assert!(said.contains("line 3 of"), "{said}");
                stand.is_clean(&said);
            }
        }
    }
    // It isn't endless either.
    stand.has("stderr", &"word ".repeat(1000));
    for error in refusals(&backend, "vm-app", None).await {
        assert!(error.to_string().len() < 700);
    }
}

// ---- What cannot be used ----------------------------------------------------------------------

#[tokio::test]
async fn the_ways_lens_fails_are_told_apart() {
    let stand = Stand::new();
    let backend = stand.backend();
    for code in ["invalid_events", ""] {
        let envelope =
            |code: &str| json!({"error": {"code": code, "message": "it did not work"}}).to_string();
        // By the code in the answer, whatever the exit code is, and by that when there is none.
        let of = |said: &str, exit: &str| match code {
            "" => ("it did not work".to_owned(), exit.to_owned()),
            _ => (envelope(said), "1".to_owned()),
        };
        let (stderr, exit) = of("invalid_events", "4");
        stand.has("stderr", &stderr);
        stand.has("code", &exit);
        for error in refusals(&backend, "vm-app", None).await {
            let said = is!(error, Provider);
            assert!(said.contains("invalid Lens event data"), "{said}");
            assert!(said.contains("it did not work"), "{said}");
        }
        let (stderr, exit) = of("not_found", "3");
        stand.has("stderr", &stderr);
        stand.has("code", &exit);
        for error in refusals(&backend, "vm-app", None).await {
            is!(error, NotFound);
        }
        let (stderr, exit) = of("invalid_args", "2");
        stand.has("stderr", &stderr);
        stand.has("code", &exit);
        for error in refusals(&backend, "vm-app", None).await {
            is!(error, InvalidInput);
        }
    }
    stand.has("stderr", "");
    stand.has("code", "1");
    for error in refusals(&backend, "vm-app", None).await {
        is!(error, Provider);
    }
}

#[tokio::test]
async fn an_answer_that_is_not_what_was_asked_for_is_refused() {
    let stand = Stand::new();
    let backend = stand.backend();
    for text in [
        "",
        " \n",
        "not json",
        "{\"events\":",
        "[]",
        "null",
        "\"text\"",
        "{}",
    ] {
        stand.has("timeline.out", text);
        stand.has("report.out", text);
        for error in refusals(&backend, "vm-app", None).await {
            is!(error, Provider);
        }
    }

    let good = events(APP_01);
    // The commands answered for each other, and versions that are not known.
    stand.says("timeline", &report("bench-win11", &good, "h5201-2"));
    stand.says("report", &timeline("bench-win11", good.clone()));
    for error in refusals(&backend, "vm-app", None).await {
        is!(error, Provider);
    }
    for version in [json!(2), json!(0), json!("1"), json!(null)] {
        let answer = timeline("bench-win11", good.clone());
        stand.says("timeline", &with(answer, "schema_version", version.clone()));
        let answer = report("bench-win11", &good, "h5201-2");
        stand.says("report", &with(answer, "schema_version", version));
        for error in refusals(&backend, "vm-app", None).await {
            is!(error, Provider);
        }
    }

    // Another event than the one that was asked for.
    stand.says("report", &report("bench-win11", &good, "h5201-1"));
    let error = backend.lens_report("vm-app", about("h5201-2")).await;
    is!(error.unwrap_err(), Provider);

    // Non-object metadata fields (`facts`, `symbols`, `frame_diagnostics`) must be rejected.
    for field in ["facts", "symbols", "frame_diagnostics"] {
        let mut bad = report("bench-win11", &good, "h5201-2");
        bad[field] = json!(["not", "an", "object"]);
        stand.says("report", &bad);
        let error = backend.lens_report("vm-app", about("h5201-2")).await;
        is!(error.unwrap_err(), Provider);
    }
}

#[tokio::test]
async fn an_event_of_another_machine_spoils_the_answer() {
    let stand = Stand::new();
    let backend = stand.backend();
    let good = events(APP_01);

    // The whole answer says so.
    stand.says("timeline", &timeline("bench-gpu-01", good.clone()));
    stand.says("report", &report("bench-gpu-01", &good, "h5201-2"));
    for error in refusals(&backend, "vm-app", None).await {
        is!(error, Forbidden);
    }
    // One event does: in the timeline, as the one asked for, before it and after it.
    for at in 0..good.len() {
        let mut all = good.clone();
        all[at]["vm"] = json!("bench-gpu-01");
        stand.says("timeline", &timeline("bench-win11", all.clone()));
        stand.says("report", &report("bench-win11", &all, "h5201-2"));
        for error in refusals(&backend, "vm-app", None).await {
            let said = is!(error, Forbidden);
            assert!(!said.contains("bench-gpu-01"), "{said}");
        }
    }
    // One that would have been cut off does too.
    let mut all = good.clone();
    all[3]["vm"] = json!("bench-gpu-01");
    stand.says("timeline", &timeline("bench-win11", all));
    let limit = Some(1);
    let request = LensTimelineRequest { limit, ..latest() };
    let error = backend.lens_timeline("vm-app", request).await;
    is!(error.unwrap_err(), Forbidden);
}

#[tokio::test]
async fn an_event_that_is_not_as_agreed_is_refused() {
    let stand = Stand::new();
    let backend = stand.backend();
    let changes = [
        ("id", json!("../1")),
        ("id", json!(7)),
        ("ts_ns", json!(-1)),
        ("ts_ns", json!("1")),
        ("source", json!("relay")),
        ("kind", json!("crash")),
        ("kind", json!("crash/dump")),
        ("pid", json!("4120")),
        ("data", json!([1])),
        ("data", json!(null)),
        ("extra", json!(1)),
    ];
    for (key, value) in changes {
        let mut all = events(APP_01);
        all[1][key] = value.clone();
        stand.says("timeline", &timeline("bench-win11", all.clone()));
        stand.says("report", &report("bench-win11", &all, "h5201-2"));
        for error in refusals(&backend, "vm-app", None).await {
            assert!(
                matches!(error, BackendError::Provider(_)),
                "{key}={value}: {error:?}"
            );
        }
    }
    let mut all = events(APP_01);
    all[1].as_object_mut().unwrap().remove("guest_ts_ns");
    stand.says("timeline", &timeline("bench-win11", all));
    let error = backend.lens_timeline("vm-app", latest()).await;
    is!(error.unwrap_err(), Provider);
}

/// `count` events of the machine `bench-win11`, each with `bytes` of text.
fn many(count: u64, bytes: usize) -> Vec<Value> {
    let one = |n: u64| {
        json!({"id": format!("e{n}"), "ts_ns": n, "guest_ts_ns": null, "source": "host",
            "vm": "bench-win11", "kind": "proc.output", "pid": null, "proc": null,
            "data": {"text": "x".repeat(bytes)}})
    };
    (1..=count).map(one).collect()
}

#[tokio::test]
async fn a_long_timeline_is_cut_and_says_so() {
    let stand = Stand::new();
    let backend = stand.backend();
    let default = DEFAULT_LENS_TIMELINE_LIMIT as usize;
    stand.says("timeline", &timeline("bench-win11", many(150, 10)));
    for (limit, count) in [(None, default), (Some(3), 3), (Some(150), 150)] {
        let request = LensTimelineRequest { limit, ..latest() };
        let answer = backend.lens_timeline("vm-app", request).await.unwrap();
        assert_eq!(answer.events.len(), count);
        assert_eq!(answer.events[0].id, "e1");
        assert_eq!(answer.summary.returned_events, count);
        assert_eq!(answer.summary.matched_events, 150);
        assert_eq!(answer.truncated, count < 150);
        assert_eq!(answer.summary.truncated, count < 150);
    }

    // Few enough, but too much text.
    stand.says("timeline", &timeline("bench-win11", many(90, 4096)));
    let answer = backend.lens_timeline("vm-app", latest()).await.unwrap();
    let size = serde_json::to_vec(&answer).unwrap().len();
    assert!(size <= MAX_LENS_RESPONSE_BYTES, "{size}");
    assert!(answer.truncated && answer.summary.truncated);
    assert!((1..90).contains(&answer.events.len()));
    assert_eq!(answer.summary.returned_events, answer.events.len());

    // `lens` itself had cut it.
    let mut cut = timeline("bench-win11", many(2, 1));
    cut["summary"]["truncated"] = json!(true);
    stand.says("timeline", &cut);
    let answer = backend.lens_timeline("vm-app", latest()).await.unwrap();
    assert!(answer.truncated && answer.summary.truncated);
}

#[tokio::test]
async fn a_long_report_is_cut_around_its_event_and_says_so() {
    let stand = Stand::new();
    let backend = stand.backend();
    let ids = |events: &[ruxn_api::LensEvent]| -> Vec<String> {
        events.iter().map(|e| e.id.clone()).collect()
    };
    stand.says("report", &report("bench-win11", &many(60, 10), "e30"));
    let request = LensReportRequest {
        context_limit: Some(2),
        ..about("e30")
    };
    let answer = backend.lens_report("vm-app", request).await.unwrap();
    // Those nearest to it stay.
    assert_eq!(ids(&answer.context.before), ["e28", "e29"]);
    assert_eq!(ids(&answer.context.after), ["e31", "e32"]);
    assert!(answer.context.truncated_before && answer.context.truncated_after);
    assert!(answer.truncated);

    let mut big = report("bench-win11", &many(21, 20_000), "e11");
    let frame = json!({"module": "app.exe", "offset": "0x1"});
    big["symbols"] = json!({"frames": vec![frame; MAX_LENS_FRAMES + 40]});
    stand.says("report", &big);
    let answer = backend.lens_report("vm-app", about("e11")).await.unwrap();
    let size = serde_json::to_vec(&answer).unwrap().len();
    assert!(size <= MAX_LENS_RESPONSE_BYTES, "{size}");
    assert!(answer.truncated);
    assert_eq!(answer.event.id, "e11");
    let frames = &answer.symbols.unwrap()["frames"];
    assert!(frames.as_array().unwrap().len() <= MAX_LENS_FRAMES);

    // An event that is too much by itself.
    stand.says("report", &report("bench-win11", &many(1, 200_000), "e1"));
    let error = backend.lens_report("vm-app", about("e1")).await;
    is!(error.unwrap_err(), Provider);
}

#[tokio::test]
async fn an_endless_answer_is_not_read_to_the_end() {
    let stand = Stand::new();
    stand.has("hook", "exec yes xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n");
    let start = Instant::now();
    for error in refusals(&stand.backend(), "vm-app", None).await {
        let said = is!(error, Provider);
        assert!(said.contains("exceeded"), "{said}");
    }
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn a_lens_that_hangs_is_stopped() {
    let stand = Stand::new();
    stand.has("hook", "echo $$ > pid.new; mv pid.new pid; exec sleep 60\n");
    let lens = stand.provider().with_timeout(Duration::from_millis(150));
    let backend = stand.backend_with(lens);
    let pid = stand.path("pid");
    let start = Instant::now();
    for tool in ["timeline", "report"] {
        // On a busy computer the time can be over before the program has said who it is.
        while !pid.exists() {
            let error = match tool {
                "timeline" => backend.lens_timeline("vm-app", latest()).await.map(|_| ()),
                _ => backend
                    .lens_report("vm-app", about("h5201-2"))
                    .await
                    .map(|_| ()),
            }
            .unwrap_err();
            let said = is!(error, Timeout);
            stand.is_clean(&said);
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "it never started"
            );
        }
        let id = std::fs::read_to_string(&pid).unwrap();
        while is_running(&id) {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "{tool}: still there"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        std::fs::remove_file(&pid).unwrap();
    }
}

#[tokio::test]
async fn a_lens_that_nobody_waits_for_is_stopped() {
    let stand = Stand::new();
    stand.has("hook", "echo $$ > pid.new; mv pid.new pid; exec sleep 60\n");
    let backend = stand.backend();
    let pid = stand.path("pid");
    let start = Instant::now();
    tokio::select! {
        answer = backend.lens_timeline("vm-app", latest()) => panic!("{answer:?}"),
        () = async {
            while !pid.exists() {
                assert!(start.elapsed() < Duration::from_secs(10), "it never started");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        } => {}
    }
    let id = std::fs::read_to_string(&pid).unwrap();
    while is_running(&id) {
        assert!(start.elapsed() < Duration::from_secs(12), "still there");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn without_the_cli_it_is_said_what_is_missing() {
    let stand = Stand::new();
    for cli in [None, Some(stand.path("no-lens-here"))] {
        let lens = LensProvider::with_paths(cli, Some(stand.path("store")));
        for error in refusals(&stand.backend_with(lens), "vm-app", None).await {
            let said = is!(error, NotSupported);
            assert!(said.contains("LENS_BIN"), "{said}");
            stand.is_clean(&said);
        }
    }
    stand.never_asked();
}

#[tokio::test]
async fn a_machine_without_a_whole_run_has_nothing_to_show() {
    let stand = Stand::new();
    let backend = stand.backend();
    let run = stand.path("store/vms/bench-win11/runs/run-app-1");
    std::fs::remove_file(run.join("events.jsonl")).unwrap();
    for error in refusals(&backend, "vm-app", Some("run-app-1")).await {
        is!(error, NotFound);
    }
    stand.run("bench-win11", "run-app-1", Some("vm-app"), 1, APP_01);
    std::fs::write(run.join("run.json"), "not json").unwrap();
    for error in refusals(&backend, "vm-app", Some("run-app-1")).await {
        is!(error, Provider);
    }
    std::fs::remove_dir_all(&run).unwrap();
    for error in refusals(&backend, "vm-app", None).await {
        is!(error, NotFound);
    }
    stand.never_asked();
}

// ---- Regression guards for store ambiguity, event data scrubbing, and host paths -------------

/// The store `work` names no machine id. It is of the machine with that name, or of the one with
/// that id: which, nobody can tell.
#[tokio::test]
async fn a_machine_whose_id_is_the_name_of_another_does_not_get_its_store() {
    let open = vm("vm-a", "work");
    let closed = with(vm("vm-a", "work"), "allow_mcp", json!(false));
    for named_so in [open, closed] {
        let stand = Stand::name_only();
        stand.vms(json!([named_so, vm("work", "other")]));
        for error in refusals(&stand.backend(), "work", None).await {
            is!(error, Conflict);
        }
        stand.never_asked();
    }
}

#[tokio::test]
async fn the_data_of_an_event_holds_no_host_path_or_dump() {
    let stand = Stand::new();
    let mut all = events(APP_01);
    let file = stand.events_file("bench-win11", "run-app-1");
    all[2]["data"]["note"] = json!(format!("recorded in {}", file.display()));
    all[2]["data"]["dump_path"] = json!("/home/operator/lens/crash.dmp");
    all[2]["data"]["raw_dump"] = json!("TVqQAAMAAAA");
    stand.says("timeline", &timeline("bench-win11", all.clone()));
    stand.says("report", &report("bench-win11", &all, "h5201-2"));
    let backend = stand.backend();
    // Left out or refused, either is well.
    if let Ok(answer) = backend.lens_timeline("vm-app", latest()).await {
        stand.is_clean(&serde_json::to_string(&answer).unwrap());
    }
    if let Ok(answer) = backend.lens_report("vm-app", about("h5201-2")).await {
        stand.is_clean(&serde_json::to_string(&answer).unwrap());
    }
}

#[tokio::test]
async fn names_policies_and_unexpected_commands_are_cleaned_too() {
    let stand = Stand::new();
    let backend = stand.backend();
    let good = events(APP_01);
    let file = stand.events_file("bench-win11", "run-app-1");
    let file = file.to_str().unwrap();
    let mut dirty = vec![];

    let mut answer = report("bench-win11", &good, "h5201-2");
    answer["facts"] = json!({file: 1});
    dirty.push(answer.clone());
    answer["facts"] = json!({});
    answer["artifacts"] = json!([{"ref": "host-dump:h5201-2", "policy": GITHUB}]);
    dirty.push(answer.clone());
    answer["artifacts"] = json!([]);
    answer["command"] = json!(format!("{file} {GITHUB}"));
    dirty.push(answer);
    for answer in dirty {
        stand.says("report", &answer);
        let said = match backend.lens_report("vm-app", about("h5201-2")).await {
            Ok(answer) => serde_json::to_string(&answer).unwrap(),
            Err(error) => error.to_string(),
        };
        stand.is_clean(&said);
    }

    let mut answer = timeline("bench-win11", good);
    answer["summary"]["counts_by_kind"] = json!({file: 1});
    stand.says("timeline", &answer);
    let answer = backend.lens_timeline("vm-app", latest()).await.unwrap();
    stand.is_clean(&serde_json::to_string(&answer).unwrap());
}

#[tokio::test]
async fn a_host_path_is_known_wherever_it_is() {
    let stand = Stand::new();
    let backend = stand.backend();
    for path in [
        "file:///home/operator/a",
        "a,/home/operator/a",
        "/mnt/operator/a",
        "/data/operator/a",
        "/usr/local/operator/a",
        "/custom/operator/a",
        "/u\u{0308}ber/operator/a",
        "/Users/jo\u{0308}rg/operator/foo.txt",
        "C:\\Users\\operator\\a",
        "D:\\operator\\crash.dmp",
        "\\\\fileserver\\operator\\crash.dmp",
    ] {
        let mut answer = report("bench-win11", &events(APP_01), "h5201-2");
        answer["warnings"] = json!([format!("read {path}")]);
        answer["symbols"] = json!({
            "frames": [
                {"module": "a.exe", "source_file": path},
                {"module": "a.exe", "source_file": "../operator/main.c"},
                {"module": "a.exe", "source_file": "src/main.c"},
                {"module": "a.exe", "source_file": "cafe\u{0301}/sub/main.c"}
            ]
        });
        answer["next"] = json!([
            {
                "command": format!("lens timeline --vm bench-win11 --events /host/e.jsonl --proc {GITHUB} --kind gpu.vram --json"),
                "reason": "Next with secret proc"
            }
        ]);
        stand.says("report", &answer);
        let answer = backend
            .lens_report("vm-app", about("h5201-2"))
            .await
            .unwrap();
        assert!(
            !answer.warnings[0].contains("operator"),
            "{:?}",
            answer.warnings
        );
        let frames = answer.symbols.as_ref().unwrap()["frames"]
            .as_array()
            .unwrap();
        let f0 = frames[0]["source_file"].as_str().unwrap();
        assert!(
            !f0.contains("operator") && f0.contains("<host-path>"),
            "{f0}"
        );
        assert_eq!(frames[1]["source_file"], "<host-path>");
        assert_eq!(frames[2]["source_file"], "src/main.c");
        assert_eq!(frames[3]["source_file"], "cafe\u{0301}/sub/main.c");
        assert!(
            answer.next[0].arguments.get("proc").is_none(),
            "secret proc must be stripped from next step: {:?}",
            answer.next
        );
        stand.is_clean(&serde_json::to_string(&answer).unwrap());
    }
}

#[tokio::test]
async fn metadata_only_discovery_keeps_locked_vms_for_ambiguity_checks() {
    let stand = Stand::empty();
    let machines_dir = stand.path("machines");
    std::fs::create_dir_all(machines_dir.join("vm-open")).unwrap();
    std::fs::create_dir_all(machines_dir.join("vm-locked")).unwrap();
    std::fs::write(
        machines_dir.join("vm-open/machine.json"),
        json!({"name": "work", "kind": "windows", "allow_mcp": true}).to_string(),
    )
    .unwrap();
    // Locked VM has NO remote view endpoint; it must still stay visible for ambiguity detection.
    std::fs::write(
        machines_dir.join("vm-locked/machine.json"),
        json!({"name": "work", "kind": "windows", "allow_mcp": false}).to_string(),
    )
    .unwrap();
    stand.config("work", Some("vm-open"), true);
    stand.run(
        "work",
        "run-1",
        Some("vm-open"),
        100,
        &GPU_01.replace("bench-gpu-01", "work"),
    );
    stand.says_for("work");

    let backend = LocalBackend::with_providers(
        GuesthouseProvider::with_paths(None, Some(machines_dir)),
        RemotemanProvider::with_paths(stand.path("rm"), stand.path("hosts.json")),
        None,
        Duration::from_secs(3600),
    )
    .with_lens_provider(stand.provider());

    // `list_targets` still hides the locked VM.
    let targets = backend.list_targets().await.unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].id, "vm-open");

    // Querying by the colliding name "work" must fail with Conflict because the locked VM counts.
    for error in refusals(&backend, "work", None).await {
        is!(error, Conflict);
    }
    stand.never_asked();
}

#[tokio::test]
async fn pretty_printed_mcp_payload_for_500_gpu_present_events_stays_within_128kib() {
    let stand = Stand::new();
    let backend = stand.backend();
    let present_events: Vec<Value> = (1..=500u64)
        .map(|n| {
            json!({
                "id": format!("h4101-{n}"),
                "ts_ns": 1_798_421_100_000_000_000u64 + n,
                "guest_ts_ns": null,
                "source": "host",
                "vm": "bench-win11",
                "kind": "gpu.present",
                "pid": null,
                "proc": null,
                "data": {"layer": "present_token", "context": 2, "token": [1, 0, n]}
            })
        })
        .collect();
    let raw = timeline("bench-win11", present_events);
    assert!(
        serde_json::to_vec(&raw).unwrap().len() < MAX_LENS_RESPONSE_BYTES,
        "compact input should be under 128 KiB to prove pretty-print cap matters"
    );
    assert!(
        serde_json::to_vec_pretty(&raw).unwrap().len() > MAX_LENS_RESPONSE_BYTES,
        "pretty-printed input must exceed 128 KiB"
    );
    stand.says("timeline", &raw);

    let answer = backend
        .lens_timeline(
            "vm-app",
            LensTimelineRequest {
                limit: Some(MAX_LENS_TIMELINE_LIMIT),
                ..latest()
            },
        )
        .await
        .unwrap();
    let pretty_len = serde_json::to_vec_pretty(&answer).unwrap().len();
    assert!(
        pretty_len <= MAX_LENS_RESPONSE_BYTES,
        "pretty-printed timeline payload was {pretty_len} bytes (> {MAX_LENS_RESPONSE_BYTES})"
    );
    assert!(answer.truncated && answer.summary.truncated);
    assert!(answer.events.len() < 500 && !answer.events.is_empty());
    assert_eq!(answer.summary.returned_events, answer.events.len());
}

#[tokio::test]
async fn a_hanging_guesthouse_cli_is_stopped_within_the_lens_timeout() {
    let stand = Stand::new();
    let root = stand.0.path().display().to_string();
    write_program(
        &stand.path("guesthouse-vm"),
        &format!(
            "#!/bin/sh\ncd '{root}' || exit 1\necho $$ > gh.pid.new\nmv gh.pid.new gh.pid\nexec sleep 60\n"
        ),
    );
    let lens = stand.provider().with_timeout(Duration::from_millis(150));
    let backend = stand.backend_with(lens);
    let pid_file = stand.path("gh.pid");
    let start = Instant::now();
    for tool in ["timeline", "report"] {
        while !pid_file.exists() {
            let error = match tool {
                "timeline" => backend.lens_timeline("vm-app", latest()).await.map(|_| ()),
                _ => backend
                    .lens_report("vm-app", about("h5201-2"))
                    .await
                    .map(|_| ()),
            }
            .unwrap_err();
            is!(error, Timeout);
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "guesthouse-vm never started"
            );
        }
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        while is_running(&pid) {
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "{tool}: hanging guesthouse-vm still running"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        std::fs::remove_file(&pid_file).unwrap();
    }
    stand.never_asked();
}

#[tokio::test]
async fn trimmed_artifacts_warnings_and_next_steps_set_truncated() {
    let stand = Stand::new();
    let backend = stand.backend();
    let good = events(APP_01);

    // 1. Excess artifacts set truncated = true.
    let mut rep = report("bench-win11", &good, "h5201-2");
    rep["artifacts"] = Value::Array(
        (0..=MAX_LENS_ARTIFACTS)
            .map(|i| {
                json!({"ref": format!("host-dump:h5201-{i}"), "kind": "crash.dump", "exists": true, "policy": "local_only"})
            })
            .collect(),
    );
    stand.says("report", &rep);
    let got = backend
        .lens_report("vm-app", about("h5201-2"))
        .await
        .unwrap();
    assert_eq!(got.artifacts.len(), MAX_LENS_ARTIFACTS);
    assert!(got.truncated, "trimmed artifacts must set truncated=true");

    // 2. Excess warnings set truncated = true on both report and timeline.
    let mut rep = report("bench-win11", &good, "h5201-2");
    rep["warnings"] = Value::Array(
        (0..=MAX_LENS_WARNINGS)
            .map(|i| json!(format!("w{i}")))
            .collect(),
    );
    stand.says("report", &rep);
    let got = backend
        .lens_report("vm-app", about("h5201-2"))
        .await
        .unwrap();
    assert_eq!(got.warnings.len(), MAX_LENS_WARNINGS);
    assert!(
        got.truncated,
        "trimmed report warnings must set truncated=true"
    );

    let mut tl = timeline("bench-win11", good.clone());
    tl["warnings"] = Value::Array(
        (0..=MAX_LENS_WARNINGS)
            .map(|i| json!(format!("w{i}")))
            .collect(),
    );
    stand.says("timeline", &tl);
    let got = backend.lens_timeline("vm-app", latest()).await.unwrap();
    assert_eq!(got.warnings.len(), MAX_LENS_WARNINGS);
    assert!(got.truncated && got.summary.truncated);

    // 3. Excess distinct next steps set truncated = true.
    let mut tl = timeline("bench-win11", good);
    tl["next"] = Value::Array(
        (1..=(MAX_LENS_NEXT_STEPS + 2))
            .map(|i| {
                json!({
                    "command": format!("lens report --id e{i} --events /host/e.jsonl --json"),
                    "reason": format!("inspect e{i}")
                })
            })
            .collect(),
    );
    stand.says("timeline", &tl);
    let got = backend.lens_timeline("vm-app", latest()).await.unwrap();
    assert_eq!(got.next.len(), MAX_LENS_NEXT_STEPS);
    assert!(got.truncated && got.summary.truncated);
}

#[tokio::test]
async fn swap_and_restore_during_cli_never_feeds_unverified_bytes_to_lens() {
    let stand = Stand::bound_work();
    let expected_bytes = GPU_01.replace("bench-gpu-01", "work");
    // Swap store/vms/work/runs/run-1/events.jsonl with malicious bytes, inspect what `lens` reads
    // from its `--events` argument, then restore the original file (classic swap-and-restore race).
    stand.has(
        "hook",
        r#"
mv store/vms/work/runs/run-1/events.jsonl store/vms/work/runs/run-1/events.jsonl.orig
printf '%s\n' '{"id":"e9","evil":"TAMPERED_BYTES"}' > store/vms/work/runs/run-1/events.jsonl
cp "$ev" seen_during_swap.jsonl
mv store/vms/work/runs/run-1/events.jsonl.orig store/vms/work/runs/run-1/events.jsonl
"#,
    );
    let backend = stand.backend();
    let answer = backend.lens_timeline("work", latest()).await.unwrap();
    assert_eq!(answer.run_id, "run-1");
    let seen = std::fs::read_to_string(stand.path("seen_during_swap.jsonl")).unwrap();
    assert_eq!(seen, expected_bytes);
    assert!(!seen.contains("TAMPERED_BYTES"));
    let asked = stand.asked();
    stand.assert_staged_events_arg(&asked[0]);
}

#[tokio::test]
async fn host_event_scrubs_all_windows_drive_paths_while_guest_keeps_cwd() {
    let stand = Stand::new();
    let mut all = events(GPU_01);
    // Guest event keeps non-user guest working directory (`C:\lens-work\src`), scrubs `C:\Users\`
    // (including paths containing spaces and conjunctions in directory names).
    all[0]["data"]["cwd"] = json!(r"C:\lens-work\src");
    all[0]["data"]["profile"] = json!(
        r"C:\Users\Jane Operator\Department of Health and Human Services\secret file copy.ini"
    );
    // Host event scrubs ALL Windows drive paths (including spaces, `(x86)`, and long multi-word dirs).
    all[1]["data"]["note"] = json!(
        r"host cache C:\Program Files\Example\demo.dll and C:\Program Files (x86)\Department of Health and Human Services\vram.bin and /Users/Jane Operator/Research and Development/secret.cfg"
    );
    stand.says("timeline", &timeline("bench-gpu-01", all));

    let answer = stand
        .backend()
        .lens_timeline("vm-gpu", latest())
        .await
        .unwrap();
    assert_eq!(answer.events[0].data["cwd"], r"C:\lens-work\src");
    let profile = answer.events[0].data["profile"].as_str().unwrap();
    assert_eq!(profile, "<host-path>", "{profile}");
    let host_note = answer.events[1].data["note"].as_str().unwrap();
    for leaked in [
        "Program",
        "Files",
        "Example",
        "demo.dll",
        "x86",
        "Department",
        "Health",
        "Human",
        "Services",
        "vram.bin",
        "Jane",
        "Operator",
        "Research",
        "Development",
        "secret.cfg",
    ] {
        assert!(!host_note.contains(leaked), "{leaked:?} in {host_note}");
    }
    assert_eq!(
        host_note,
        "host cache <host-path> and <host-path> and <host-path>"
    );
}

#[tokio::test]
async fn fallback_list_shares_single_overall_lens_timeout() {
    let stand = Stand::new();
    let root = stand.0.path().display().to_string();
    // `list --json` sleeps 250ms then fails; fallback `list` sleeps 60s. With overall timeout
    // 350ms, the fallback must only get the remaining ~100ms (not a fresh 350ms, which would
    // exceed 600ms) and be reaped.
    write_program(
        &stand.path("guesthouse-vm"),
        &format!(
            r#"#!/bin/sh
cd '{root}' || exit 1
if [ "$2" = "--json" ]; then
  sleep 0.25
  exit 1
fi
echo $$ > gh_fb.pid.new
mv gh_fb.pid.new gh_fb.pid
exec sleep 60
"#
        ),
    );
    let lens = stand.provider().with_timeout(Duration::from_millis(350));
    let backend = stand.backend_with(lens);
    let start = Instant::now();
    let err = backend.lens_timeline("vm-app", latest()).await.unwrap_err();
    let elapsed = start.elapsed();
    is!(err, Timeout);
    assert!(
        elapsed < Duration::from_millis(550),
        "fallback must share the single overall deadline (<550ms), took {elapsed:?}"
    );
    if let Ok(pid) = std::fs::read_to_string(stand.path("gh_fb.pid")) {
        let reap_wait = Instant::now();
        while is_running(&pid) {
            assert!(
                reap_wait.elapsed() < Duration::from_secs(5),
                "fallback guesthouse-vm child was not reaped"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    stand.never_asked();
}

#[tokio::test]
async fn a_report_passes_staged_artifacts_dir_without_exposing_store_path() {
    let stand = Stand::new();
    let art_dir = stand.path("store/vms/bench-win11/runs/run-app-1/artifacts/h5201-2");
    std::fs::create_dir_all(&art_dir).unwrap();
    std::fs::write(
        art_dir.join("manifest.json"),
        r#"{"schema_version":1,"event_id":"h5201-2","kind":"crash.dump","local_only":true}"#,
    )
    .unwrap();
    std::fs::write(art_dir.join("crash.dmp"), b"MDMP-STAGED-CHECK").unwrap();

    let answer = stand
        .backend()
        .lens_report("vm-app", about("h5201-2"))
        .await
        .unwrap();
    assert_eq!(answer.event.id, "h5201-2");

    let asked = stand.asked();
    assert_eq!(asked.len(), 1);
    let staged_events = stand.assert_staged_events_arg(&asked[0]);
    let staged_root = std::path::Path::new(&staged_events).parent().unwrap();
    let expected_staged_art = staged_root.join("artifacts").to_string_lossy().into_owned();
    assert_eq!(
        asked[0],
        strings(&[
            "report",
            "--id",
            "h5201-2",
            "--vm",
            "bench-win11",
            "--events",
            &staged_events,
            "--artifacts-dir",
            &expected_staged_art,
            "--json",
        ])
    );
    assert!(!expected_staged_art.contains(&stand.path("store").to_string_lossy().to_string()));
    assert!(
        !staged_root.exists(),
        "staged artifacts dir must be cleaned up"
    );
}
