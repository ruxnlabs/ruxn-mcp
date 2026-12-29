//! `desktop` and `wait_ms` of `exec` and `cp`, against a guesthouse-vm that says what the test wants.

#![cfg(unix)]

mod common;

use std::path::Path;
use std::time::Duration;

use ruxn_api::{CpDirection, CpRequest, ExecRequest};
use ruxn_backend::providers::guesthouse::GuesthouseProvider;
use ruxn_backend::providers::remoteman::RemotemanProvider;
use ruxn_backend::{Backend, BackendError, LocalBackend};

use common::write_program;

fn wide_exec(desktop: bool, timeout_ms: u64, wait_ms: Option<u64>) -> ExecRequest {
    ExecRequest {
        command: "konsole".into(),
        args: Vec::new(),
        cwd: None,
        env: Default::default(),
        admin: false,
        desktop,
        stdin: None,
        stdin_base64: None,
        timeout_ms: Some(timeout_ms),
        wait_ms,
    }
}

fn an_upload(wait_ms: Option<u64>) -> CpRequest {
    CpRequest {
        direction: CpDirection::Upload,
        folder: "in".into(),
        host_path: "a.txt".into(),
        guest_path: "/tmp/a.txt".into(),
        recursive: false,
        timeout_ms: Some(5000),
        wait_ms,
    }
}

/// A backend whose guesthouse-vm answers each request with `answer`, a piece of shell that has it in `$req`.
fn backend_answering(root: &Path, answer: &str, outer_grace: Duration) -> LocalBackend {
    let bin = root.join("guesthouse-vm");
    write_program(
        &bin,
        &format!(
            r#"#!/bin/sh
case "$1" in
  list)
    printf '%s\n' '[{{"id":"work","name":"Work","os":"linux","running":false,"allow_mcp":true,"allow_mcp_exec":true,"allow_mcp_admin":true,"mcp_folders":[{{"name":"in","mode":"read"}}],"remote_view":null}}]'
    ;;
  mcp-agent)
    IFS= read -r req
    printf '%s\n' "$req" >> "{log}"
    {answer}
    ;;
esac
"#,
            log = root.join("asked").display(),
        ),
    );
    LocalBackend::with_providers(
        GuesthouseProvider::with_paths(Some(bin), None)
            .with_agent_timeouts(outer_grace, Duration::from_millis(100)),
        RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
        None,
        Duration::from_secs(60),
    )
}

fn asked(root: &Path) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(root.join("asked")).unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test]
async fn desktop_and_wait_reach_mcp_agent_only_where_they_are_asked_for() {
    let tmp = tempfile::tempdir().unwrap();
    let answer = r#"printf '%s\n' '{"ok":true,"result":{"exit_code":0,"error":null,"duration_ms":1,"stdout":"","stderr":"","truncated":false,"bytes":1}}'"#;
    let backend = backend_answering(tmp.path(), answer, Duration::from_secs(5));
    for req in [
        wide_exec(false, 5000, None),
        wide_exec(true, 5000, Some(90_000)),
    ] {
        assert_eq!(
            backend.exec_target("work", req).await.unwrap().exit_code,
            Some(0)
        );
    }
    for wait_ms in [None, Some(90_000)] {
        assert_eq!(
            backend
                .cp_target("work", an_upload(wait_ms))
                .await
                .unwrap()
                .bytes,
            1
        );
    }
    let asked = asked(tmp.path());
    for without in [&asked[0], &asked[2]] {
        assert!(
            without.get("desktop").is_none() && without.get("wait_ms").is_none(),
            "{without}"
        );
    }
    assert_eq!(
        (&asked[1]["desktop"], &asked[1]["wait_ms"]),
        (&true.into(), &90_000.into())
    );
    assert_eq!(asked[1]["timeout_ms"], 5000);
    assert_eq!(asked[3]["wait_ms"], 90_000);

    let both = ExecRequest {
        admin: true,
        ..wide_exec(true, 5000, None)
    };
    let refused = backend.exec_target("work", both).await.unwrap_err();
    assert!(
        matches!(refused, BackendError::InvalidInput(_)),
        "{refused}"
    );
}

/// What a guesthouse-vm says that doesn't know the fields, before it does anything.
#[tokio::test]
async fn an_older_guesthouse_vm_refuses_the_new_fields_and_the_caller_hears_what_to_do() {
    let tmp = tempfile::tempdir().unwrap();
    let answer = r#"case "$req" in
      *desktop*|*wait_ms*) printf '%s\n' '{"ok":false,"code":"invalid_argument","message":"The request has a field that its op doesn'"'"'t take."}' ;;
      *) printf '%s\n' '{"ok":false,"code":"invalid_argument","message":"cwd has to be text."}' ;;
    esac"#;
    let backend = backend_answering(tmp.path(), answer, Duration::from_secs(5));
    for req in [
        wide_exec(true, 5000, None),
        wide_exec(false, 5000, Some(1000)),
    ] {
        let error = backend.exec_target("work", req).await.unwrap_err();
        assert!(matches!(error, BackendError::NotSupported(_)), "{error}");
        assert!(
            error
                .to_string()
                .contains("nothing was run; upgrade Guesthouse"),
            "{error}"
        );
    }
    let error = backend
        .cp_target("work", an_upload(Some(1000)))
        .await
        .unwrap_err();
    assert!(matches!(error, BackendError::NotSupported(_)), "{error}");
    // One that is wrong for another reason is still that.
    let error = backend
        .exec_target("work", wide_exec(false, 5000, None))
        .await
        .unwrap_err();
    assert!(matches!(error, BackendError::InvalidInput(_)), "{error}");
}

#[tokio::test]
async fn the_wait_is_time_on_top_of_the_commands_own() {
    let tmp = tempfile::tempdir().unwrap();
    let answer = r#"sleep 1; printf '%s\n' '{"ok":true,"result":{"exit_code":0,"error":null,"duration_ms":1,"stdout":"","stderr":"","truncated":false}}'"#;
    let backend = backend_answering(tmp.path(), answer, Duration::from_millis(100));
    let waited = backend
        .exec_target("work", wide_exec(false, 50, Some(10_000)))
        .await;
    assert_eq!(waited.unwrap().exit_code, Some(0));
    let error = backend
        .exec_target("work", wide_exec(false, 50, None))
        .await
        .unwrap_err();
    assert!(matches!(error, BackendError::Timeout(_)), "{error}");
}
