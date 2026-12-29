//! `lens_timeline` and `lens_report` as an MCP client has them: from the list of tools over the first
//! question to the next one that the answer suggests, with a store and a `lens` CLI behind it.
#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ruxn_backend::LocalBackend;
use ruxn_backend::providers::guesthouse::GuesthouseProvider;
use ruxn_backend::providers::lens::LensProvider;
use ruxn_backend::providers::remoteman::RemotemanProvider;
use ruxn_mcp::mcp::{McpServer, run_stdio_io};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const EVENTS: &str = r#"{"id":"g4101-1","ts_ns":1798421100000000000,"guest_ts_ns":1798421100018200000,"source":"guest","vm":"work","kind":"proc.start","pid":4812,"proc":"rt_pool_bench.exe","data":{"cmdline":"rt_pool_bench.exe --key sk-ant-testfixture000000000000","api_key":"testfixture-plain-value"}}
{"id":"h4101-6","ts_ns":1798421100950000000,"guest_ts_ns":null,"source":"host","vm":"work","kind":"gpu.present","pid":null,"proc":null,"data":{"layer":"present_token","context":2,"token":[1,0,28]}}
{"id":"h4101-18","ts_ns":1798421104020000000,"guest_ts_ns":null,"source":"host","vm":"work","kind":"gpu.vram","pid":null,"proc":null,"data":{"cap_exceeded":true,"wanted_bytes":88510464,"used_bytes":4286578688,"cap_bytes":4294967296}}
"#;

/// `guesthouse-vm` as far as it is needed here: `list` answers with `vms.json`.
const GUESTHOUSE_VM: &str = r#"#!/bin/sh
cd '@ROOT@' || exit 1
case "$1" in
  list) cat vms.json ;;
  *) exit 1 ;;
esac
"#;

/// Writes its arguments down. Answers a timeline with `timeline.out`, and a report on the event ID
/// with `report-ID.out`, if there is one. With `hang` there, it says who it is and stays.
const LENS: &str = r#"#!/bin/sh
cd '@ROOT@' || exit 1
echo "$*" >> lens.log
if [ -f hang ]; then echo $$ > pid.new; mv pid.new pid; exec sleep 60; fi
if [ -f broken ]; then
  echo '{"error":{"code":"invalid_events","message":"line 2 of '"$5"' is no JSON"}}' >&2
  exit 4
fi
case "$1" in
  timeline) cat timeline.out ;;
  report)
    if [ -f "report-$3.out" ]; then cat "report-$3.out"; exit 0; fi
    echo '{"error":{"code":"not_found","message":"no such event"}}' >&2
    exit 3
    ;;
esac
"#;

struct Stand(tempfile::TempDir);

impl Stand {
    /// `work` (`vm-1`) and `other` (`vm-2`) have a run each. `closed` (`vm-3`) is closed to MCP, and
    /// for `quiet` (`vm-4`) nothing was turned on.
    fn new() -> Self {
        let stand = Self(tempfile::tempdir().unwrap());
        let root = stand.root();
        for (name, text) in [("guesthouse-vm", GUESTHOUSE_VM), ("lens", LENS)] {
            // Another program writes it, as in tests/another_run.rs.
            let made = Command::new("sh")
                .args(["-c", "printf %s \"$2\" > \"$1\" && chmod 755 \"$1\"", "sh"])
                .arg(stand.path(name))
                .arg(text.replace("@ROOT@", &root))
                .status();
            assert!(made.unwrap().success());
        }
        let vm = |id: &str, name: &str, allow: bool| json!({"id": id, "name": name, "os": "windows", "running": true, "allow_mcp": allow});
        let vms = json!([
            vm("vm-1", "work", true),
            vm("vm-2", "other", true),
            vm("vm-3", "closed", false),
            vm("vm-4", "quiet", true),
        ]);
        stand.has("vms.json", &vms.to_string());
        for (id, name) in [("vm-1", "work"), ("vm-2", "other"), ("vm-3", "closed")] {
            let run = format!("run-{name}");
            let dir = format!("store/vms/{name}/runs/{run}");
            std::fs::create_dir_all(stand.path(&dir)).unwrap();
            let config = json!({"schema_version": 1, "vm": name, "vm_id": id, "enabled": true});
            stand.has(
                &format!("store/vms/{name}/config.json"),
                &config.to_string(),
            );
            let meta = json!({"schema_version": 1, "run_id": run, "vm": name, "vm_id": id,
                "started_ts_ns": 1});
            stand.has(&format!("{dir}/run.json"), &meta.to_string());
            let events = EVENTS.replace(r#""vm":"work""#, &format!(r#""vm":"{name}""#));
            stand.has(&format!("{dir}/events.jsonl"), &events);
        }
        stand.answers();
        stand
    }

    /// What `lens` says about `work`, with everything in it that is not to get out.
    fn answers(&self) {
        let lines = EVENTS.lines();
        let all: Vec<Value> = lines.map(|l| serde_json::from_str(l).unwrap()).collect();
        let file = self.path("store/vms/work/runs/run-work/events.jsonl");
        let file = file.display();
        let timeline = json!({
            "schema_version": 1, "command": "timeline", "vm": "work", "source_file": file.to_string(),
            "summary": {"total_events_in_file": 3, "matched_events": 3, "returned_events": 3,
                "truncated": false},
            "events": all, "possible_causes": ["the cap is too low"],
            "warnings": [format!("read {file}")],
            "next": [
                {"command": "cdb -z /host/crash.dmp", "reason": "The stack"},
                {"command": format!("lens report --id h4101-18 --events {file} --window 5s --context-limit 5 --json"),
                    "reason": format!("The cap was exceeded, see {file}")},
            ],
        });
        self.has("timeline.out", &timeline.to_string());
        let report = json!({
            "schema_version": 1, "command": "report", "vm": "work", "source_file": file.to_string(),
            "event": all[2], "facts": {"cap_exceeded": true, "possible_causes": ["the cap"],
                "auth_token": "ghp_testfixture000000000000"},
            "artifacts": [{"ref": "host-dump:h4101-18", "kind": "crash.dump", "exists": true,
                "local_path": "/home/operator/crash.dmp", "raw_dump": "TVqQAAMAAAA"}],
            "symbols": {"pdb_paths_used": ["/home/operator/a.pdb"], "possible_causes": ["the cap"],
                "frames": [{"module": "a.exe", "source_file": "src/engine.c", "line": 7}]},
            "context": {"window_ns": 5_000_000_000_u64, "before": all[..2], "after": []},
            "warnings": [],
            "next": [{"command": format!("lens timeline --vm work --events {file} --around h4101-18 --window 5s --json"),
                "reason": "What was around it"}],
        });
        self.has("report-h4101-18.out", &report.to_string());
    }

    fn root(&self) -> String {
        self.0.path().display().to_string()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn has(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    fn asked(&self) -> Vec<String> {
        let log = std::fs::read_to_string(self.path("lens.log")).unwrap_or_default();
        log.lines().map(str::to_owned).collect()
    }

    fn server(&self) -> McpServer {
        self.server_with(Some(self.path("lens")))
    }

    fn server_with(&self, cli: Option<PathBuf>) -> McpServer {
        let backend = LocalBackend::with_providers(
            GuesthouseProvider::with_paths(Some(self.path("guesthouse-vm")), None),
            RemotemanProvider::with_paths(self.path("rm"), self.path("hosts.json")),
            None,
            Duration::from_secs(3600),
        );
        let lens = LensProvider::with_paths(cli, Some(self.path("store")));
        McpServer::new(Arc::new(backend.with_lens_provider(lens)))
    }

    #[track_caller]
    fn is_clean(&self, text: &str) {
        let root = self.root();
        for bad in [
            root.as_str(),
            "/tmp/",
            "/home/",
            "/host/",
            "events.jsonl",
            "possible_causes",
            "raw_dump",
            "TVqQAAMAAAA",
            "local_path",
            "pdb_paths",
            "cdb",
            "testfixture",
        ] {
            assert!(!text.contains(bad), "{bad:?} is in {text}");
        }
    }
}

fn request(id: u64, name: &str, arguments: &Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}})
    .to_string()
}

/// Whether the call failed, and the text it was answered with.
async fn call(server: &McpServer, name: &str, arguments: Value) -> (bool, String) {
    let answer = server.handle_line(&request(9, name, &arguments)).await;
    let answer = answer.unwrap();
    assert_eq!(answer["id"], 9, "{answer}");
    let content = answer["result"]["content"].as_array().unwrap();
    assert_eq!(content.len(), 1, "{answer}");
    (
        answer["result"]["isError"].as_bool().unwrap(),
        content[0]["text"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn both_tools_are_listed_and_take_no_path_or_command() {
    let stand = Stand::new();
    let ask = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
    let answer = stand.server().handle_line(&ask).await.unwrap();
    let tools = answer["result"]["tools"].as_array().unwrap();
    let timeline = [
        "around",
        "gpu_context",
        "kind",
        "last",
        "limit",
        "offset",
        "pid",
        "proc",
        "run_id",
        "since_ns",
        "source",
        "target_id",
        "until_ns",
        "window",
    ];
    let report = ["context_limit", "event_id", "run_id", "target_id", "window"];
    for (name, takes, needs) in [
        ("lens_timeline", &timeline[..], &["target_id"][..]),
        ("lens_report", &report[..], &["event_id", "target_id"][..]),
    ] {
        let mut found = tools.iter().filter(|t| t["name"] == name);
        let tool = found.next().expect(name);
        assert!(found.next().is_none(), "{name} is there twice");
        assert!(!tool["description"].as_str().unwrap().is_empty());
        let schema = &tool["inputSchema"];
        assert_eq!(schema["type"], "object");
        // These and no others: no events file, store, dump, symbols or command.
        let sorted = |mut names: Vec<String>| {
            names.sort();
            names
        };
        let properties = schema["properties"].as_object().unwrap();
        assert_eq!(
            sorted(properties.keys().cloned().collect()),
            takes,
            "{name}"
        );
        let required = schema["required"].as_array().unwrap().iter();
        let required = required.map(|r| r.as_str().unwrap().to_owned()).collect();
        assert_eq!(sorted(required), needs, "{name}");
    }
}

#[tokio::test]
async fn what_the_timeline_suggests_next_can_be_called_as_it_is() {
    let stand = Stand::new();
    let server = stand.server();
    let (failed, text) = call(&server, "lens_timeline", json!({"target_id": "work"})).await;
    assert!(!failed, "{text}");
    stand.is_clean(&text);
    assert!(!text.contains("source_file"), "{text}");
    let timeline: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(timeline["target_id"], "vm-1");
    assert_eq!(timeline["run_id"], "run-work");
    let events = timeline["events"].as_array().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(
        events[0]["data"]["cmdline"],
        "rt_pool_bench.exe --key [REDACTED]"
    );
    assert_eq!(events[0]["data"]["api_key"], "[REDACTED]");
    assert_eq!(events[1]["kind"], "gpu.present");
    assert_eq!(events[1]["data"]["token"], json!([1, 0, 28]));

    // The debugger is not among what can be done next.
    let next = timeline["next"].as_array().unwrap();
    assert_eq!(next.len(), 1, "{next:?}");
    assert_eq!(next[0]["tool"], "lens_report");
    let (failed, text) = call(
        &server,
        next[0]["tool"].as_str().unwrap(),
        next[0]["arguments"].clone(),
    )
    .await;
    assert!(!failed, "{text}");
    stand.is_clean(&text);
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["target_id"], "vm-1");
    assert_eq!(report["run_id"], timeline["run_id"]);
    assert_eq!(report["event"], events[2]);
    assert_eq!(
        report["context"]["before"][1]["data"]["token"],
        json!([1, 0, 28])
    );
    assert_eq!(
        report["facts"],
        json!({"cap_exceeded": true, "auth_token": "[REDACTED]"})
    );
    assert_eq!(report["artifacts"][0]["ref"], "host-dump:h4101-18");
    assert_eq!(
        report["symbols"]["frames"][0]["source_file"],
        "src/engine.c"
    );

    // And back again.
    let step = &report["next"][0];
    assert_eq!(step["tool"], "lens_timeline");
    let (failed, text) = call(&server, "lens_timeline", step["arguments"].clone()).await;
    assert!(!failed, "{text}");

    let asked = stand.asked();
    assert_eq!(asked.len(), 3, "{asked:?}");
    let prefixes = [
        ("timeline --vm work --events ", " --limit 100 --json"),
        (
            "report --id h4101-18 --vm work --events ",
            " --window 5s --context-limit 5 --json",
        ),
        (
            "timeline --vm work --events ",
            " --around h4101-18 --window 5s --limit 100 --json",
        ),
    ];
    for (line, (prefix, suffix)) in asked.iter().zip(prefixes) {
        let rest = line
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .unwrap_or_else(|| panic!("unexpected CLI args: {line}"));
        let staged_path = std::path::Path::new(rest);
        assert_eq!(
            staged_path.file_name().and_then(|n| n.to_str()),
            Some("events.jsonl"),
            "{rest}"
        );
        assert!(
            !staged_path.starts_with(stand.path("store")),
            "CLI must receive private staged events.jsonl, not live store path: {rest}"
        );
        assert!(
            !staged_path.exists(),
            "staged snapshot must be deleted after call: {rest}"
        );
    }
}

#[tokio::test]
async fn what_may_not_be_read_is_an_error_that_tells_why_and_not_where() {
    let stand = Stand::new();
    let server = stand.server();
    let refused = [
        (json!({"target_id": "vm-3"}), "MCP control is disabled"),
        (json!({"target_id": "quiet"}), "not enabled"),
        (json!({"target_id": "nobody"}), "not found"),
        (
            json!({"target_id": "work", "run_id": "run-other"}),
            "not found",
        ),
        (json!({"target_id": "work", "run_id": "../other"}), "run_id"),
        (json!({"target_id": "../other"}), "target"),
        (
            json!({"target_id": "work", "events": "/home/operator/x"}),
            "events",
        ),
        (
            json!({"target_id": "work", "pdb_path": "/home/operator/x"}),
            "pdb_path",
        ),
    ];
    for (arguments, why) in refused {
        let mut report = arguments.clone();
        report["event_id"] = json!("h4101-18");
        for (tool, arguments) in [("lens_timeline", arguments), ("lens_report", report)] {
            let (failed, text) = call(&server, tool, arguments.clone()).await;
            assert!(failed, "{tool} {arguments}: {text}");
            assert!(text.contains(why), "{tool} {arguments}: {text}");
            stand.is_clean(&text);
            // Asked for by its id, a machine is not named, and neither is the one that has the run.
            for name in ["closed", "vm-2"] {
                assert!(!text.contains(name), "{tool} {arguments}: {text}");
            }
        }
    }
    assert!(stand.asked().is_empty(), "{:?}", stand.asked());
}

#[tokio::test]
async fn broken_events_and_a_missing_cli_are_errors_that_help() {
    let stand = Stand::new();
    let timeline = json!({"target_id": "work"});
    let report = json!({"target_id": "work", "event_id": "h4101-18"});

    for cli in [None, Some(stand.path("no-lens-here"))] {
        let server = stand.server_with(cli);
        for (tool, arguments) in [("lens_timeline", &timeline), ("lens_report", &report)] {
            let (failed, text) = call(&server, tool, arguments.clone()).await;
            assert!(failed, "{text}");
            assert!(text.contains("LENS_BIN"), "{text}");
            stand.is_clean(&text);
        }
    }
    assert!(stand.asked().is_empty());

    let server = stand.server();
    let unknown = json!({"target_id": "work", "event_id": "e7"});
    let (failed, text) = call(&server, "lens_report", unknown).await;
    assert!(failed && text.contains("no such event"), "{text}");

    stand.has("broken", "");
    for (tool, arguments) in [("lens_timeline", &timeline), ("lens_report", &report)] {
        let (failed, text) = call(&server, tool, arguments.clone()).await;
        assert!(failed, "{text}");
        assert!(text.contains("invalid Lens event data: line 2"), "{text}");
        stand.is_clean(&text);
    }
}

#[tokio::test]
async fn a_cancelled_timeline_holds_nothing_up_and_leaves_nothing_behind() {
    let stand = Stand::new();
    stand.has("hang", "");
    let (mut input, server_input) = tokio::io::duplex(64 * 1024);
    let (server_output, output) = tokio::io::duplex(64 * 1024);
    let served = tokio::spawn(run_stdio_io(stand.server(), server_input, server_output));
    let mut answers = BufReader::new(output).lines();

    let slow = request(10, "lens_timeline", &json!({"target_id": "work"}));
    input
        .write_all(format!("{slow}\n").as_bytes())
        .await
        .unwrap();
    let start = Instant::now();
    while !stand.path("pid").exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "it never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // `lens` would take a minute, and may take 15 s.
    let start = Instant::now();
    let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": {"requestId": 10, "reason": "stopped"}});
    let ping = json!({"jsonrpc": "2.0", "id": 11, "method": "ping", "params": {}});
    let both = format!("{cancel}\n{ping}\n");
    input.write_all(both.as_bytes()).await.unwrap();
    let line = tokio::time::timeout(Duration::from_secs(2), answers.next_line()).await;
    let line = line.expect("the ping waits for lens").unwrap().unwrap();
    let answer: Value = serde_json::from_str(&line).unwrap();
    assert_eq!((&answer["id"], &answer["result"]), (&json!(11), &json!({})));

    let pid = std::fs::read_to_string(stand.path("pid")).unwrap();
    loop {
        let there = Command::new("sh")
            .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid.trim()])
            .status();
        if !there.unwrap().success() {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "lens still runs");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The next one is answered, and the cancelled one never is.
    std::fs::remove_file(stand.path("hang")).unwrap();
    let again = request(12, "lens_timeline", &json!({"target_id": "work"}));
    input
        .write_all(format!("{again}\n").as_bytes())
        .await
        .unwrap();
    let line = tokio::time::timeout(Duration::from_secs(10), answers.next_line()).await;
    let answer: Value = serde_json::from_str(&line.unwrap().unwrap().unwrap()).unwrap();
    assert_eq!(
        (&answer["id"], &answer["result"]["isError"]),
        (&json!(12), &json!(false))
    );
    drop(input);
    served.await.unwrap().unwrap();
    assert!(answers.next_line().await.unwrap().is_none());
}

#[tokio::test]
async fn formatted_mcp_text_for_500_gpu_present_events_never_exceeds_128kib() {
    let stand = Stand::new();
    let present_events: Vec<Value> = (1..=500u64)
        .map(|n| {
            json!({
                "id": format!("h4101-{n}"),
                "ts_ns": 1_798_421_100_000_000_000u64 + n,
                "guest_ts_ns": null,
                "source": "host",
                "vm": "work",
                "kind": "gpu.present",
                "pid": null,
                "proc": null,
                "data": {"layer": "present_token", "context": 2, "token": [1, 0, n]}
            })
        })
        .collect();
    let big_timeline = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "summary": {
            "total_events_in_file": 500,
            "matched_events": 500,
            "returned_events": 500,
            "truncated": false
        },
        "events": present_events,
        "warnings": [],
        "next": []
    });
    stand.has("timeline.out", &big_timeline.to_string());

    let server = stand.server();
    let (failed, text) = call(
        &server,
        "lens_timeline",
        json!({"target_id": "work", "limit": 500}),
    )
    .await;
    assert!(!failed, "{text}");
    assert!(
        text.len() <= ruxn_api::MAX_LENS_RESPONSE_BYTES,
        "actual MCP text payload was {} bytes (> {})",
        text.len(),
        ruxn_api::MAX_LENS_RESPONSE_BYTES
    );
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["truncated"], true);
    assert_eq!(body["summary"]["truncated"], true);
    let returned = body["events"].as_array().unwrap().len();
    assert!(returned > 0 && returned < 500, "returned={returned}");
    let next = body["next"].as_array().unwrap();
    let page = next
        .iter()
        .find(|s| s["tool"] == "lens_timeline" && s["arguments"].get("offset").is_some())
        .expect("byte-cap truncation must emit next pagination step");
    assert_eq!(page["arguments"]["offset"], json!(returned));
    assert_eq!(page["arguments"]["target_id"], json!("vm-1"));
    assert_eq!(page["arguments"]["run_id"], json!("run-work"));
}

fn mock_timeline_and_report_with_warnings(
    stand: &Stand,
    timeline_warnings: Vec<String>,
    report_warnings: Vec<String>,
) {
    let all: Vec<Value> = EVENTS
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let file = stand.path("store/vms/work/runs/run-work/events.jsonl");
    let timeline = json!({
        "schema_version": 1,
        "command": "timeline",
        "vm": "work",
        "source_file": file.display().to_string(),
        "summary": {
            "total_events_in_file": 3,
            "matched_events": 3,
            "returned_events": 3,
            "truncated": false
        },
        "events": all,
        "warnings": timeline_warnings,
        "next": []
    });
    stand.has("timeline.out", &timeline.to_string());
    let report = json!({
        "schema_version": 1,
        "command": "report",
        "vm": "work",
        "source_file": file.display().to_string(),
        "event": all[2],
        "facts": {"cap_exceeded": true},
        "artifacts": [],
        "context": {"window_ns": 5_000_000_000_u64, "before": all[..2], "after": []},
        "warnings": report_warnings,
        "next": []
    });
    stand.has("report-h4101-18.out", &report.to_string());
}

#[tokio::test]
async fn host_telemetry_cap_warnings_reach_mcp_agent_without_host_paths() {
    let stand = Stand::new();
    mock_timeline_and_report_with_warnings(
        &stand,
        vec![
            "host L0 telemetry stopped at ts_ns=1798421100950000000 (daemon_l0_max_file_bytes_reached) in /srv/vm/run-14/lens-events.jsonl; requested timeline extends 3070.0 ms past the last host event — missing host GPU events after that point do not imply GPU idle".into(),
            r"recorder run reached its byte cap (cap_reached=true) at C:\Users\operator\lens\run-work\events.jsonl; later events were dropped; timeline extends 3070.0 ms past the last host event (ts_ns=1798421100950000000)".into(),
        ],
        vec![
            "host L0 telemetry stopped at ts_ns=1798421100950000000 (daemon_l0_max_file_bytes_reached) in /srv/vm/run-14/lens-events.jsonl; event h4101-18 is 3070.0 ms after the last host event — absence of host GPU events here does not imply GPU idle".into(),
            r"recorder run reached its byte cap (cap_reached=true) at C:\Users\operator\lens\run-work\events.jsonl; later events were dropped; event h4101-18 is 3070.0 ms after the last host event (ts_ns=1798421100950000000)".into(),
        ],
    );

    let server = stand.server();
    for (tool, args, daemon_phrase) in [
        (
            "lens_timeline",
            json!({"target_id": "work"}),
            "do not imply GPU idle",
        ),
        (
            "lens_report",
            json!({"target_id": "work", "event_id": "h4101-18"}),
            "absence of host GPU events here does not imply GPU idle",
        ),
    ] {
        let (failed, text) = call(&server, tool, args).await;
        assert!(!failed, "{tool}: {text}");
        stand.is_clean(&text);
        assert!(
            !text.contains("/srv/vm/"),
            "{tool} leaked unix path: {text}"
        );
        assert!(
            !text.contains("C:\\Users\\operator"),
            "{tool} leaked windows path: {text}"
        );
        let body: Value = serde_json::from_str(&text).unwrap();
        let warnings: Vec<&str> = body["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(warnings.len(), 2, "{tool}: {warnings:?}");
        assert!(
            warnings[0].contains("daemon_l0_max_file_bytes_reached")
                && warnings[0].contains("in <host-path>;")
                && warnings[0].contains("3070.0 ms")
                && warnings[0].contains(daemon_phrase),
            "{tool} daemon-cap warning altered: {:?}",
            warnings[0]
        );
        assert!(
            warnings[1].contains("cap_reached=true")
                && warnings[1].contains("at <host-path>;")
                && warnings[1].contains("later events were dropped")
                && warnings[1].contains("3070.0 ms"),
            "{tool} run-cap warning altered: {:?}",
            warnings[1]
        );
    }
}

#[tokio::test]
async fn vm_pause_unresynced_warnings_reach_mcp_agent_without_host_paths() {
    let stand = Stand::new();
    mock_timeline_and_report_with_warnings(
        &stand,
        vec![
            "vm.pause resumed (id=h4101-2, paused_ms=4200) preceded 2 guest event(s) with no post-pause --clock-sync sample in /srv/vm/store/vms/work/runs/run-work/run.json; post-pause guest-to-host timestamps may have shifted".into(),
            "frame.presentmon capture spans vm.pause (id=h4101-2, paused_ms=4200); QPC-based PresentMon timestamps freeze while the VM is paused".into(),
        ],
        vec![
            "vm.pause resumed (id=h4101-2, paused_ms=4200) preceded guest event h4101-18 with no post-pause --clock-sync sample in /srv/vm/store/vms/work/runs/run-work/run.json; guest-to-host timestamps after the pause may have shifted".into(),
            "frame.presentmon capture for h4101-18 spans vm.pause (id=h4101-2, paused_ms=4200); QPC-based PresentMon timestamps freeze while the VM is paused".into(),
        ],
    );

    let server = stand.server();
    for (tool, args, shift_phrase) in [
        (
            "lens_timeline",
            json!({"target_id": "work"}),
            "post-pause guest-to-host timestamps may have shifted",
        ),
        (
            "lens_report",
            json!({"target_id": "work", "event_id": "h4101-18"}),
            "guest-to-host timestamps after the pause may have shifted",
        ),
    ] {
        let (failed, text) = call(&server, tool, args).await;
        assert!(!failed, "{tool}: {text}");
        stand.is_clean(&text);
        assert!(
            !text.contains("/srv/vm/"),
            "{tool} leaked unix path: {text}"
        );
        let body: Value = serde_json::from_str(&text).unwrap();
        let warnings: Vec<&str> = body["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(warnings.len(), 2, "{tool}: {warnings:?}");
        assert!(
            warnings[0].contains("vm.pause resumed (id=h4101-2, paused_ms=4200)")
                && warnings[0].contains("--clock-sync")
                && warnings[0].contains("in <host-path>;")
                && warnings[0].contains(shift_phrase),
            "{tool} pause warning altered: {:?}",
            warnings[0]
        );
        assert!(
            warnings[1].contains("vm.pause")
                && warnings[1].contains("QPC-based PresentMon timestamps freeze"),
            "{tool} presentmon pause warning altered: {:?}",
            warnings[1]
        );
    }
}

#[tokio::test]
async fn skipped_foreign_lines_warnings_reach_mcp_agent_without_host_paths() {
    let stand = Stand::new();
    let skipped = vec![
        "L0 file /srv/vm/run-14/lens-events.jsonl skipped 3 event(s) from other VM(s) (kept 2 for vm 'work')".into(),
        r"L0 file C:\Users\operator\slot14\lens-events.jsonl skipped 1 event(s) before --l0-since-ns 1798421100000000000 (kept 2 for vm 'work')".into(),
    ];
    mock_timeline_and_report_with_warnings(&stand, skipped.clone(), skipped);

    let server = stand.server();
    for (tool, args) in [
        ("lens_timeline", json!({"target_id": "work"})),
        (
            "lens_report",
            json!({"target_id": "work", "event_id": "h4101-18"}),
        ),
    ] {
        let (failed, text) = call(&server, tool, args).await;
        assert!(!failed, "{tool}: {text}");
        stand.is_clean(&text);
        assert!(
            !text.contains("/srv/vm/"),
            "{tool} leaked unix path: {text}"
        );
        assert!(
            !text.contains("C:\\Users\\operator"),
            "{tool} leaked windows path: {text}"
        );
        let body: Value = serde_json::from_str(&text).unwrap();
        let warnings: Vec<&str> = body["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(warnings.len(), 2, "{tool}: {warnings:?}");
        assert_eq!(
            warnings[0],
            "L0 file <host-path> skipped 3 event(s) from other VM(s) (kept 2 for vm 'work')"
        );
        assert_eq!(
            warnings[1],
            "L0 file <host-path> skipped 1 event(s) before --l0-since-ns 1798421100000000000 (kept 2 for vm 'work')"
        );
    }
}
