//! `recursive` of `cp`: against a guesthouse-vm that says what the test wants, and over HTTP.

#[cfg(unix)]
mod common;

use ruxn_api::{CpDirection, CpRequest};

const BOTH_WAYS: [CpDirection; 2] = [CpDirection::Upload, CpDirection::Download];

/// Host paths that are refused whatever the direction, for a file and for a directory.
const BAD_HOST_PATHS: [&str; 18] = [
    "",
    "/",
    "/abs",
    "trailing/",
    "a//b",
    "./",
    "./sub",
    "sub/.",
    "a/./b",
    "..",
    "../x",
    "a/../b",
    "a/..",
    "a\\b",
    "..\\x",
    "C:foo",
    "c:/foo",
    "a\0b",
];

fn a_copy(direction: CpDirection, folder: &str, host_path: &str, recursive: bool) -> CpRequest {
    CpRequest {
        direction,
        folder: folder.into(),
        host_path: host_path.into(),
        guest_path: "/tmp/there".into(),
        recursive,
        timeout_ms: Some(5000),
        wait_ms: None,
    }
}

/// Requests that go wrong by what they ask for alone, so that nobody has to be asked. `folder` allows both ways.
fn refused_by_their_shape(folder: &str) -> Vec<CpRequest> {
    let mut all = Vec::new();
    for direction in BOTH_WAYS {
        for recursive in [false, true] {
            for host_path in BAD_HOST_PATHS {
                all.push(a_copy(direction, folder, host_path, recursive));
            }
        }
        all.push(a_copy(direction, folder, ".", false));
    }
    all.push(a_copy(CpDirection::Download, folder, ".", true));
    for guest_path in ["", "/", "/tmp/out/", "C:\\out\\", "C:/out/", "/tmp/a\0b"] {
        all.push(CpRequest {
            guest_path: guest_path.into(),
            ..a_copy(CpDirection::Upload, folder, ".", true)
        });
    }
    all
}

#[cfg(unix)]
mod local {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use ruxn_api::{CpDirection, CpRequest, CpResponse, ExecErrorKind};
    use ruxn_backend::providers::guesthouse::GuesthouseProvider;
    use ruxn_backend::providers::remoteman::RemotemanProvider;
    use ruxn_backend::{Backend, BackendError, BackendResult, LocalBackend};
    use serde_json::{Value, json};

    use super::common::write_program;
    use super::{BOTH_WAYS, a_copy, refused_by_their_shape};

    /// Long enough that no test runs into it.
    const NEVER: Duration = Duration::from_secs(60);

    /// What an older guesthouse-vm says to a field it doesn't know, before it copies anything.
    const UNKNOWN_FIELD: &str = r#"{"ok":false,"code":"invalid_argument","message":"The request has a field that its op doesn't take."}"#;

    /// A guesthouse-vm with one machine, `work`, that notes each mcp-agent that is started and what it is asked.
    struct Stand {
        dir: tempfile::TempDir,
        backend: LocalBackend,
    }

    impl Stand {
        /// `answer` is a piece of shell that has the request in `$req`.
        fn running(answer: &str, outer_grace: Duration, cancel_grace: Duration) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let folder = |name: &str, mode: &str| json!({"name": name, "mode": mode, "path": format!("/srv/private/{name}")});
            let mut dots = folder("dots", "read_write");
            dots["hidden"] = json!(true);
            let mut no_dots = folder("rw", "read_write");
            no_dots["hidden"] = json!(false);
            let machines = json!([{
                "id": "work", "name": "Work", "os": "linux", "running": true, "allow_mcp": true,
                "allow_mcp_exec": false, "allow_mcp_admin": false, "remote_view": null,
                "mcp_folders": [folder("in", "read"), folder("out", "write"), no_dots, dots],
            }]);
            std::fs::write(root.join("machines"), machines.to_string()).unwrap();
            let bin = root.join("guesthouse-vm");
            write_program(
                &bin,
                &format!(
                    r#"#!/bin/sh
cd '{root}' || exit 1
case "$1" in
  list) cat machines ;;
  mcp-agent)
    printf '%s\n' "$2" >> started
    echo $$ > pid
    IFS= read -r req
    printf '%s\n' "$req" >> asked
    {answer}
    ;;
esac
"#,
                    root = root.display(),
                ),
            );
            let backend = LocalBackend::with_providers(
                GuesthouseProvider::with_paths(Some(bin), None)
                    .with_agent_timeouts(outer_grace, cancel_grace),
                RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
                None,
                Duration::from_secs(60),
            );
            Self { dir, backend }
        }

        fn saying(answer: &str) -> Self {
            let stand = Self::running("cat answer", NEVER, NEVER);
            stand.now_says(answer);
            stand
        }

        fn copying(result: Value) -> Self {
            Self::saying(&json!({"ok": true, "result": result}).to_string())
        }

        fn now_says(&self, answer: &str) {
            std::fs::write(self.path("answer"), format!("{answer}\n")).unwrap();
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        async fn cp(&self, req: CpRequest) -> BackendResult<CpResponse> {
            self.backend.cp_target("work", req).await
        }

        /// How many mcp-agents were started so far.
        fn started(&self) -> usize {
            match std::fs::read_to_string(self.path("started")) {
                Ok(text) => text.lines().count(),
                Err(_) => 0,
            }
        }

        fn asked(&self) -> Vec<Value> {
            let text = std::fs::read_to_string(self.path("asked")).unwrap();
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        async fn until_there(&self, name: &str) -> String {
            let since = Instant::now();
            loop {
                match std::fs::read_to_string(self.path(name)) {
                    Ok(text) if text.ends_with('\n') => return text.trim().to_owned(),
                    _ => assert!(since.elapsed() < Duration::from_secs(10), "no {name}"),
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    /// Whether there is a process `pid`, be it one that has ended and that nobody has waited for.
    fn is_there(pid: &str) -> bool {
        std::process::Command::new("sh")
            .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid])
            .status()
            .unwrap()
            .success()
    }

    async fn until_gone(pid: &str) {
        let since = Instant::now();
        while is_there(pid) {
            assert!(
                since.elapsed() < Duration::from_secs(10),
                "mcp-agent {pid} is still there"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn recursive_is_on_the_wire_only_where_it_is_asked_for() {
        let stand = Stand::copying(json!({
            "bytes": 4096, "files": 3, "error": null, "skipped": ["sub/one", "two"],
        }));
        for (direction, op) in [
            (CpDirection::Upload, "cp_in"),
            (CpDirection::Download, "cp_out"),
        ] {
            for recursive in [false, true] {
                let copied = stand.cp(a_copy(direction, "rw", "sub/thing", recursive));
                assert_eq!(
                    copied.await.unwrap(),
                    CpResponse {
                        bytes: 4096,
                        error: None,
                        message: None,
                        files: Some(3),
                        skipped: vec!["sub/one".into(), "two".into()],
                        skipped_total: None,
                    }
                );
                let mut wanted = json!({
                    "op": op, "folder": "rw", "host_path": "sub/thing",
                    "guest_path": "/tmp/there", "timeout_ms": 5000,
                });
                if recursive {
                    wanted["recursive"] = json!(true);
                }
                assert_eq!(stand.asked().last(), Some(&wanted));
            }
        }
        assert_eq!(stand.started(), 4);
    }

    #[tokio::test]
    async fn an_empty_directory_is_no_files_and_an_older_peer_says_nothing_of_them() {
        let stand = Stand::copying(json!({"bytes": 0, "files": 0, "error": null}));
        for direction in BOTH_WAYS {
            let copied = stand.cp(a_copy(direction, "rw", "empty", true)).await;
            let copied = copied.unwrap();
            assert_eq!(
                (copied.files, copied.bytes, copied.error),
                (Some(0), 0, None)
            );
            assert!(copied.skipped.is_empty());
        }
        stand.now_says(r#"{"ok":true,"result":{"bytes":7,"error":null}}"#);
        let copied = stand.cp(a_copy(CpDirection::Upload, "rw", "a.txt", false));
        let copied = copied.await.unwrap();
        assert_eq!((copied.files, copied.bytes), (None, 7));
    }

    #[tokio::test]
    async fn a_whole_folder_goes_up_to_a_directory_that_is_named() {
        let stand = Stand::copying(json!({"bytes": 1, "files": 1, "error": null}));
        for guest_path in ["/tmp/out", "out", "C:\\out", "C:/out"] {
            let req = CpRequest {
                guest_path: guest_path.into(),
                ..a_copy(CpDirection::Upload, "in", ".", true)
            };
            assert_eq!(stand.cp(req).await.unwrap().files, Some(1));
            let asked = stand.asked().pop().unwrap();
            assert_eq!(asked["op"], "cp_in");
            assert_eq!(asked["host_path"], ".");
            assert_eq!(asked["guest_path"], guest_path);
            assert_eq!(asked["recursive"], true);
        }
        // Only for the whole folder does it have to be without one: a directory in it has a name of its own.
        let req = CpRequest {
            guest_path: "/tmp/out/".into(),
            ..a_copy(CpDirection::Upload, "in", "sub", true)
        };
        stand.cp(req).await.unwrap();
        assert_eq!(stand.asked().last().unwrap()["guest_path"], "/tmp/out/");
    }

    #[tokio::test]
    async fn paths_out_of_the_folder_are_refused_before_mcp_agent_is_started() {
        let stand = Stand::copying(json!({"bytes": 1, "files": 1, "error": null}));
        // In the folder that allows the most, so that nothing but the path is in the way.
        for req in refused_by_their_shape("dots") {
            let error = stand.cp(req.clone()).await.unwrap_err();
            assert!(
                matches!(error, BackendError::InvalidInput(_)),
                "{req:?}: {error}"
            );
        }
        assert_eq!(stand.started(), 0);
    }

    #[tokio::test]
    async fn a_folder_allows_a_direction_for_files_and_directories_alike() {
        let stand = Stand::copying(json!({"bytes": 1, "files": 1, "error": null}));
        for (folder, up, down) in [
            ("in", true, false),
            ("out", false, true),
            ("rw", true, true),
            ("dots", true, true),
            ("other", false, false),
        ] {
            for (direction, allowed) in [(CpDirection::Upload, up), (CpDirection::Download, down)] {
                for recursive in [false, true] {
                    let before = stand.started();
                    let copied = stand.cp(a_copy(direction, folder, "sub", recursive)).await;
                    let what = format!("{folder} {direction:?} {recursive}: {copied:?}");
                    if allowed {
                        assert!(copied.is_ok(), "{what}");
                        assert_eq!(stand.started(), before + 1, "{what}");
                    } else {
                        assert!(matches!(copied, Err(BackendError::Forbidden(_))), "{what}");
                        assert_eq!(stand.started(), before, "{what}");
                    }
                }
            }
        }
        // The whole of a folder is no way around it either.
        for folder in ["out", "other"] {
            let before = stand.started();
            let refused = stand.cp(a_copy(CpDirection::Upload, folder, ".", true));
            let refused = refused.await.unwrap_err();
            assert!(matches!(refused, BackendError::Forbidden(_)), "{refused}");
            assert_eq!(stand.started(), before);
        }
    }

    #[tokio::test]
    async fn hidden_names_are_refused_here_and_those_in_a_tree_by_mcp_agent() {
        let stand = Stand::copying(json!({"bytes": 1, "files": 1, "error": null}));
        // `in` and `out` say nothing of hidden files, `rw` says that there are none.
        for (folder, direction) in [
            ("in", CpDirection::Upload),
            ("out", CpDirection::Download),
            ("rw", CpDirection::Upload),
            ("rw", CpDirection::Download),
        ] {
            for host_path in [".env", "sub/.git", ".config/app", "..."] {
                for recursive in [false, true] {
                    let refused = stand.cp(a_copy(direction, folder, host_path, recursive));
                    let refused = refused.await.unwrap_err();
                    assert!(
                        matches!(refused, BackendError::Forbidden(_)),
                        "{folder} {host_path}: {refused}"
                    );
                    assert!(refused.to_string().contains("hidden"), "{refused}");
                }
            }
        }
        assert_eq!(stand.started(), 0);

        for host_path in [".config", "sub/.hidden", ".env"] {
            for direction in BOTH_WAYS {
                for recursive in [false, true] {
                    let copied = stand.cp(a_copy(direction, "dots", host_path, recursive));
                    copied.await.unwrap();
                    assert_eq!(stand.asked().last().unwrap()["host_path"], host_path);
                }
            }
        }
        // A dot that isn't the first of a name hides nothing.
        let shown = a_copy(CpDirection::Upload, "rw", "sub/a..b.txt", false);
        stand.cp(shown).await.unwrap();
        assert_eq!(stand.started(), 13);

        // What is in the folder only mcp-agent sees.
        stand.now_says(
            r#"{"ok":false,"code":"permission_denied","message":"\"sub/.git\" is hidden."}"#,
        );
        let whole = a_copy(CpDirection::Upload, "rw", ".", true);
        let refused = stand.cp(whole).await.unwrap_err();
        assert!(matches!(refused, BackendError::Forbidden(_)), "{refused}");
        assert!(refused.to_string().contains("sub/.git"), "{refused}");
        assert_eq!(stand.started(), 14);
    }

    #[tokio::test]
    async fn list_targets_says_what_a_folder_allows_and_not_where_it_is() {
        let stand = Stand::copying(json!({"bytes": 0}));
        let targets = stand.backend.list_targets().await.unwrap();
        let targets = serde_json::to_value(targets).unwrap();
        assert_eq!(
            targets[0]["mcp_folders"],
            json!([
                {"name": "in", "mode": "read"},
                {"name": "out", "mode": "write"},
                {"name": "rw", "mode": "read_write"},
                {"name": "dots", "mode": "read_write", "hidden": true},
            ])
        );
        let text = targets.to_string();
        assert!(!text.contains("/srv") && !text.contains("path"), "{text}");
        let capabilities = targets[0]["capabilities"].as_array().unwrap();
        for capability in ["cp_upload", "cp_download"] {
            assert!(capabilities.contains(&json!(capability)), "{text}");
        }
    }

    #[tokio::test]
    async fn an_older_guesthouse_vm_copies_files_and_says_to_upgrade_for_directories() {
        let answer = format!(
            r#"case "$req" in
      *'"recursive"'*|*'"wait_ms"'*) cat <<'END'
{UNKNOWN_FIELD}
END
      ;;
      *) echo '{{"ok":true,"result":{{"bytes":1,"error":null}}}}' ;;
    esac"#
        );
        let stand = Stand::running(&answer, NEVER, NEVER);
        for direction in BOTH_WAYS {
            let copied = stand.cp(a_copy(direction, "rw", "a.txt", false)).await;
            assert_eq!(copied.unwrap().bytes, 1);
            for wait_ms in [None, Some(1000)] {
                let before = stand.started();
                let req = CpRequest {
                    wait_ms,
                    ..a_copy(direction, "rw", "sub", true)
                };
                let error = stand.cp(req).await.unwrap_err();
                assert!(matches!(error, BackendError::NotSupported(_)), "{error}");
                let said = error.to_string();
                assert!(said.contains("'recursive'"), "{said}");
                assert_eq!(said.contains("'wait_ms'"), wait_ms.is_some(), "{said}");
                assert!(
                    said.contains("nothing was copied; upgrade Guesthouse"),
                    "{said}"
                );
                // Asked once, and not again for a single file.
                assert_eq!(stand.started(), before + 1);
                assert_eq!(stand.asked().last().unwrap()["recursive"], true);
            }
        }
        // Not blamed for what wasn't asked for.
        let req = CpRequest {
            wait_ms: Some(1000),
            ..a_copy(CpDirection::Upload, "rw", "a.txt", false)
        };
        let said = stand.cp(req).await.unwrap_err().to_string();
        assert!(
            said.contains("'wait_ms'") && !said.contains("recursive"),
            "{said}"
        );
    }

    #[tokio::test]
    async fn an_older_guest_starts_nothing_and_its_answer_is_passed_on() {
        let message = "The guest can't copy directories yet: update Guesthouse Tools in it.";
        let stand = Stand::copying(json!({
            "bytes": 0, "files": 0, "error": "start_failed", "message": message,
        }));
        for (at, direction) in BOTH_WAYS.into_iter().enumerate() {
            let answer = stand.cp(a_copy(direction, "rw", "sub", true)).await;
            assert_eq!(
                answer.unwrap(),
                CpResponse {
                    bytes: 0,
                    error: Some(ExecErrorKind::StartFailed),
                    message: Some(message.into()),
                    files: Some(0),
                    skipped: Vec::new(),
                    skipped_total: None,
                }
            );
            assert_eq!(stand.started(), at + 1);
        }
    }

    #[tokio::test]
    async fn a_refusal_is_the_error_it_stands_for_and_is_not_asked_again() {
        let stand = Stand::copying(json!({}));
        let cases = [
            (CpDirection::Upload, "size_limit_exceeded", "too many bytes"),
            (
                CpDirection::Upload,
                "size_limit_exceeded",
                "more than 10000 entries",
            ),
            (CpDirection::Upload, "permission_denied", "a symlink"),
            (CpDirection::Upload, "permission_denied", "a hidden entry"),
            (CpDirection::Download, "invalid_argument", "it exists"),
            (CpDirection::Download, "not_found", "no such directory"),
        ];
        for (at, (direction, code, message)) in cases.into_iter().enumerate() {
            stand.now_says(&json!({"ok": false, "code": code, "message": message}).to_string());
            let error = stand.cp(a_copy(direction, "rw", "sub", true)).await;
            let error = error.unwrap_err();
            let as_wanted = match code {
                "permission_denied" => matches!(error, BackendError::Forbidden(_)),
                "not_found" => matches!(error, BackendError::NotFound(_)),
                _ => matches!(error, BackendError::InvalidInput(_)),
            };
            assert!(as_wanted, "{code}: {error:?}");
            assert!(error.to_string().contains(message), "{error}");
            assert_eq!(stand.started(), at + 1, "{code}");
        }
    }

    #[tokio::test]
    async fn an_mcp_agent_that_fails_is_not_started_again() {
        for answer in [
            "exit 1",
            "echo 'guesthouse-vm: the drive is gone' >&2; exit 1",
            "echo 'no json'",
            r#"echo '{"ok":true}'"#,
            r#"echo '{"ok":true,"result":{"bytes":0,"files":0,"error":"connection_lost"}}'"#,
        ] {
            let stand = Stand::running(answer, NEVER, NEVER);
            let copied = stand.cp(a_copy(CpDirection::Upload, "rw", "sub", true));
            match copied.await {
                Ok(copied) => assert_eq!(copied.error, Some(ExecErrorKind::ConnectionLost)),
                Err(error) => assert!(
                    matches!(
                        error,
                        BackendError::Provider(_) | BackendError::Transport(_)
                    ),
                    "{answer}: {error:?}"
                ),
            }
            assert_eq!(stand.started(), 1, "{answer}");
        }
    }

    /// Answers once its stdin is closed, which is how it is told to stop.
    const CANCELLED_AT_EOF: &str = r#"cat > /dev/null
    echo '{"ok":true,"result":{"bytes":512,"files":2,"error":"cancelled","message":"stopped"}}'"#;

    #[tokio::test]
    async fn the_time_is_the_wait_and_the_copy_and_then_it_is_cancelled() {
        let stand = Stand::running(CANCELLED_AT_EOF, Duration::from_millis(100), NEVER);
        for (wait_ms, at_least) in [(None, 200), (Some(900), 1100)] {
            let since = Instant::now();
            let copied = stand.cp(CpRequest {
                timeout_ms: Some(100),
                wait_ms,
                ..a_copy(CpDirection::Download, "rw", "sub", true)
            });
            let copied = copied.await.unwrap();
            assert!(since.elapsed() >= Duration::from_millis(at_least));
            assert_eq!(copied.error, Some(ExecErrorKind::Cancelled));
            assert_eq!((copied.bytes, copied.files), (512, Some(2)));
            assert_eq!(copied.message.as_deref(), Some("stopped"));
            let asked = stand.asked().pop().unwrap();
            assert_eq!(asked["timeout_ms"], 100);
            assert_eq!(asked.get("wait_ms").and_then(Value::as_u64), wait_ms);
        }
        assert_eq!(stand.started(), 2);
    }

    #[tokio::test]
    async fn an_mcp_agent_that_does_not_stop_is_killed_and_the_copy_timed_out() {
        // Its time is up only once it surely runs.
        let short = Duration::from_millis(100);
        let stand = Stand::running("exec sleep 60", short, short);
        let since = Instant::now();
        let copied = stand.cp(CpRequest {
            timeout_ms: Some(1500),
            ..a_copy(CpDirection::Upload, "rw", "sub", true)
        });
        let error = copied.await.unwrap_err();
        assert!(matches!(error, BackendError::Timeout(_)), "{error}");
        assert!(since.elapsed() < Duration::from_secs(30));
        assert_eq!(stand.started(), 1);
        until_gone(&stand.until_there("pid").await).await;
    }

    #[tokio::test]
    async fn a_copy_that_is_given_up_leaves_no_mcp_agent_behind() {
        for (answer, stops) in [
            ("cat > /dev/null; echo eof > stopped", true),
            ("exec sleep 60", false),
        ] {
            let stand = Arc::new(Stand::running(answer, NEVER, Duration::from_secs(1)));
            let copying = tokio::spawn({
                let stand = stand.clone();
                async move { stand.cp(a_copy(CpDirection::Upload, "rw", ".", true)).await }
            });
            stand.until_there("asked").await;
            let pid = stand.until_there("pid").await;
            assert!(is_there(&pid));
            copying.abort();
            assert!(copying.await.unwrap_err().is_cancelled());
            if stops {
                assert_eq!(stand.until_there("stopped").await, "eof");
            }
            until_gone(&pid).await;
            assert_eq!(stand.started(), 1);
        }
    }

    #[tokio::test]
    async fn non_relative_skipped_entries_from_mcp_agent_are_rejected_without_leaking_paths() {
        for bad in ["/mock/root/f1", r"C:\\Users\\secret\\f2", "../other/f3"] {
            let stand = Stand::running(
                &format!(
                    r#"printf '%s\n' '{{"ok":true,"result":{{"bytes":10,"files":1,"error":null,"skipped":["{bad}"]}}}}'"#
                ),
                NEVER,
                NEVER,
            );
            let err = stand
                .cp(a_copy(CpDirection::Upload, "rw", ".", true))
                .await
                .unwrap_err();
            assert!(matches!(err, BackendError::Transport(_)), "{bad}: {err}");
            let text = err.to_string();
            assert!(text.contains("relative path"), "{bad}: {text}");
            assert!(!text.contains("/mock/root/f1"), "{text}");
            assert!(!text.contains("Users"), "{text}");
            assert!(!text.contains("../other/f3"), "{text}");
        }
    }

    #[tokio::test]
    async fn malformed_cp_responses_and_path_bearing_diagnostics_never_leak_host_paths() {
        let secret = "/srv/PrivateReviewHostA/rw/sub/lost";

        // 1. Malformed CpResponse JSON fields (`skipped` as string, `files` as string, invalid JSON).
        for script in [
            format!(
                r#"echo '{{"ok":true,"result":{{"bytes":0,"files":0,"error":null,"skipped":"{secret}"}}}}'"#
            ),
            format!(
                r#"echo '{{"ok":true,"result":{{"bytes":0,"files":"{secret}","error":null}}}}'"#
            ),
            format!(r#"echo 'not-json {secret}'"#),
        ] {
            let stand = Stand::running(&script, NEVER, NEVER);
            let err = stand
                .cp(a_copy(CpDirection::Upload, "rw", ".", true))
                .await
                .unwrap_err();
            assert!(matches!(err, BackendError::Transport(_)), "{err}");
            let text = err.to_string();
            assert!(!text.contains("PrivateReviewHostA"), "{text}");
            assert!(!text.contains(secret), "{text}");
            assert!(text.contains("<redacted>"), "{text}");
        }

        // 2. Structurally valid CpResponse.message with host path is redacted while preserving error/counts.
        let stand_msg = Stand::running(
            &format!(
                r#"echo '{{"ok":true,"result":{{"bytes":0,"files":0,"error":"start_failed","message":"could not read {secret}: Permission denied"}}}}'"#
            ),
            NEVER,
            NEVER,
        );
        let resp = stand_msg
            .cp(a_copy(CpDirection::Upload, "rw", ".", true))
            .await
            .unwrap();
        assert_eq!(resp.bytes, 0);
        assert_eq!(resp.files, Some(0));
        assert_eq!(resp.error, Some(ExecErrorKind::StartFailed));
        let msg = resp.message.as_deref().unwrap();
        assert!(!msg.contains("PrivateReviewHostA"), "{msg}");
        assert!(msg.contains("<redacted>"), "{msg}");

        // 3. Error envelope and stderr containing host paths (including attached-flag tar -C/srv/...)
        //    are redacted, while clean relative names like café/.git and trailing-newline upgrade
        //    messages stay intact.
        for script in [
            format!(
                r#"echo '{{"ok":false,"code":"permission_denied","message":"cannot open {secret}"}}'"#
            ),
            format!(
                r#"echo '{{"ok":false,"code":"permission_denied","message":"tar -C{secret} failed"}}'"#
            ),
            format!(r#"echo 'could not read {secret}' >&2; exit 1"#),
            format!(r#"echo 'tar -C{secret} failed' >&2; exit 1"#),
        ] {
            let stand = Stand::running(&script, NEVER, NEVER);
            let err = stand
                .cp(a_copy(CpDirection::Upload, "rw", ".", true))
                .await
                .unwrap_err()
                .to_string();
            assert!(!err.contains("PrivateReviewHostA"), "{err}");
            assert!(err.contains("<redacted>"), "{err}");
        }

        let stand_flag_msg = Stand::running(
            &format!(
                r#"echo '{{"ok":true,"result":{{"bytes":0,"files":0,"error":"start_failed","message":"tar -C{secret} failed"}}}}'"#
            ),
            NEVER,
            NEVER,
        );
        let flag_resp = stand_flag_msg
            .cp(a_copy(CpDirection::Upload, "rw", ".", true))
            .await
            .unwrap();
        assert!(
            !flag_resp
                .message
                .as_deref()
                .unwrap()
                .contains("PrivateReviewHostA")
        );
        assert!(flag_resp.message.as_deref().unwrap().contains("<redacted>"));

        let stand_unicode = Stand::running(
            r#"printf '%s\n' '{"ok":false,"code":"permission_denied","message":"\"café/.git\" is hidden."}'"#,
            NEVER,
            NEVER,
        );
        let unicode_err = stand_unicode
            .cp(a_copy(CpDirection::Upload, "rw", ".", true))
            .await
            .unwrap_err()
            .to_string();
        assert!(unicode_err.contains("café/.git"), "{unicode_err}");

        let stand_nl = Stand::running(
            r#"printf '%s\n' '{"ok":true,"result":{"bytes":0,"files":0,"error":"start_failed","message":"The guest can'\''t copy directories yet: update Guesthouse Tools in it.\n"}}'"#,
            NEVER,
            NEVER,
        );
        let nl_resp = stand_nl
            .cp(a_copy(CpDirection::Upload, "rw", ".", true))
            .await
            .unwrap();
        assert_eq!(
            nl_resp.message.as_deref(),
            Some("The guest can't copy directories yet: update Guesthouse Tools in it.")
        );

        // 4. Embedded absolute paths, ASCII/Unicode-quoted paths, and file: URIs inside `skipped`
        //    and structured notices are rejected.
        for bad_skipped in [
            r#"could not read /srv/PrivateReviewHostA/rw/sub/lost"#,
            "could not read \u{2018}/srv/PrivateReviewHostA/rw/sub/lost\u{2019}",
            "\u{201C}/srv/PrivateReviewHostA/rw/sub/lost\u{201D}",
            "\u{201E}/srv/PrivateReviewHostA/rw/sub/lost\u{201C}",
            "\u{00AB}/srv/PrivateReviewHostA/rw/sub/lost\u{00BB}",
            r#"\"/srv/PrivateReviewHostA/rw/sub/lost\""#,
            r#"file:/srv/PrivateReviewHostA/rw/sub/lost"#,
        ] {
            let stand = Stand::running(
                &format!(
                    r#"printf '%s\n' '{{"ok":true,"result":{{"bytes":0,"files":0,"error":null,"skipped":["{bad_skipped}"]}}}}'"#
                ),
                NEVER,
                NEVER,
            );
            let err = stand
                .cp(a_copy(CpDirection::Upload, "rw", ".", true))
                .await
                .unwrap_err()
                .to_string();
            assert!(!err.contains("PrivateReviewHostA"), "{err}");
            assert!(err.contains("relative path"), "{err}");
        }

        for unicode_notice in [
            "\\\"\u{2018}/srv/PrivateReviewHostA/rw/sub/lost\u{2019}\\\" is hidden.",
            "\\\"\u{201C}/srv/PrivateReviewHostA/rw/sub/lost\u{201D}\\\" is hidden.",
            "\\\"\u{201E}/srv/PrivateReviewHostA/rw/sub/lost\u{201C}\\\" is hidden.",
            "\\\"\u{00AB}/srv/PrivateReviewHostA/rw/sub/lost\u{00BB}\\\" is hidden.",
        ] {
            let stand = Stand::running(
                &format!(
                    r#"printf '%s\n' '{{"ok":false,"code":"permission_denied","message":"{unicode_notice}"}}'"#
                ),
                NEVER,
                NEVER,
            );
            let err = stand
                .cp(a_copy(CpDirection::Upload, "rw", ".", true))
                .await
                .unwrap_err()
                .to_string();
            assert!(!err.contains("PrivateReviewHostA"), "{err}");
            assert!(err.contains("<redacted>"), "{err}");
        }

        // Ordinary relative filenames in `skipped` (parens, apostrophes, spaced hyphens) survive.
        let stand_ok = Stand::running(
            r#"printf '%s\n' '{"ok":true,"result":{"bytes":42,"files":3,"error":null,"skipped":["docs/Report (1).pdf","O'\''Brien/report.pdf","my docs/report - final.pdf"]}}'"#,
            NEVER,
            NEVER,
        );
        let ok_resp = stand_ok
            .cp(a_copy(CpDirection::Upload, "rw", ".", true))
            .await
            .unwrap();
        assert_eq!(
            ok_resp.skipped,
            vec![
                "docs/Report (1).pdf",
                "O'Brien/report.pdf",
                "my docs/report - final.pdf",
            ]
        );
    }
}

mod http {
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use ruxn_api::{
        CAPABILITY_CP_RECURSIVE, CapabilitiesResponse, CpDirection, CpRequest, CpResponse,
        ExecErrorKind,
    };
    use ruxn_backend::{Backend, BackendError, HttpFleetBackend};
    use serde_json::{Value, json};

    use super::{BOTH_WAYS, a_copy, refused_by_their_shape};

    type Calls = Arc<Mutex<Vec<(String, HeaderMap, Value)>>>;

    /// A fleet that notes each `cp` and answers by the target's name.
    struct Fleet {
        backend: HttpFleetBackend,
        calls: Calls,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Fleet {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Fleet {
        async fn start() -> Self {
            Self::start_with_features(vec!["cp".into(), CAPABILITY_CP_RECURSIVE.into()]).await
        }

        async fn start_with_features(features: Vec<String>) -> Self {
            let calls = Calls::default();
            let app = Router::new()
                .route(
                    "/v1/capabilities",
                    get({
                        let features = features.clone();
                        move || {
                            let features = features.clone();
                            async move {
                                Json(CapabilitiesResponse {
                                    version: "v1".into(),
                                    features,
                                })
                            }
                        }
                    }),
                )
                .route("/v1/targets/{id}/cp", post(answer))
                .with_state(calls.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();
            Self {
                backend,
                calls,
                server,
            }
        }

        fn calls(&self) -> Vec<(String, HeaderMap, Value)> {
            self.calls.lock().unwrap().clone()
        }
    }

    async fn answer(
        State(calls): State<Calls>,
        Path(id): Path<String>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Response {
        calls.lock().unwrap().push((id.clone(), headers, body));
        let refusal = |status: StatusCode| {
            let body = json!({"code": "refused", "message": "said by the fleet"});
            (status, Json(body)).into_response()
        };
        match id.as_str() {
            "tree" => Json(json!({
                "bytes": 4096, "files": 3, "error": null, "skipped": ["sub/one"],
            }))
            .into_response(),
            "empty" => Json(json!({"bytes": 0, "files": 0, "error": null})).into_response(),
            "older" => Json(json!({"bytes": 5, "error": null})).into_response(),
            "older-guest" => Json(json!({
                "bytes": 0, "files": 0, "error": "start_failed", "message": "update it",
            }))
            .into_response(),
            "moved" => (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, "/v1/targets/tree/cp")],
            )
                .into_response(),
            "invalid" => refusal(StatusCode::BAD_REQUEST),
            "forbidden" => refusal(StatusCode::FORBIDDEN),
            "missing" => refusal(StatusCode::NOT_FOUND),
            "unsupported" => refusal(StatusCode::NOT_IMPLEMENTED),
            "bad-skipped-unix" => Json(json!({
                "bytes": 10, "files": 1, "error": null, "skipped": ["/mock/root/f1"],
            }))
            .into_response(),
            "bad-skipped-win" => Json(json!({
                "bytes": 10, "files": 1, "error": null, "skipped": ["C:\\Users\\secret\\f2"],
            }))
            .into_response(),
            "bad-skipped-parent" => Json(json!({
                "bytes": 10, "files": 1, "error": null, "skipped": ["../other/f3"],
            }))
            .into_response(),
            "malformed-skipped" => Json(json!({
                "bytes": 0, "files": 0, "error": null,
                "skipped": "/srv/PrivateReviewHostA/rw/sub/lost",
            }))
            .into_response(),
            "malformed-files" => Json(json!({
                "bytes": 0, "files": "/srv/PrivateReviewHostA/rw/sub/lost", "error": null,
            }))
            .into_response(),
            "path-msg" => Json(json!({
                "bytes": 0, "files": 0, "error": "start_failed",
                "message": "could not read /srv/PrivateReviewHostA/rw/sub/lost: Permission denied",
            }))
            .into_response(),
            "path-403" => (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": "permission_denied",
                    "message": "denied /srv/PrivateReviewHostA/rw/sub/lost",
                })),
            )
                .into_response(),
            "path-500" => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed reading /srv/PrivateReviewHostA/rw/sub/lost",
            )
                .into_response(),
            "tar-flag-403" => (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": "permission_denied",
                    "message": "tar -C/srv/PrivateReviewHostA/rw/sub/lost failed",
                })),
            )
                .into_response(),
            "tar-flag-msg" => Json(json!({
                "bytes": 0, "files": 0, "error": "start_failed",
                "message": "tar -C/srv/PrivateReviewHostA/rw/sub/lost failed",
            }))
            .into_response(),
            "embedded-skipped" => Json(json!({
                "bytes": 0, "files": 0, "error": null,
                "skipped": [
                    "could not read /srv/PrivateReviewHostA/rw/sub/lost",
                    "could not read \u{2018}/srv/PrivateReviewHostA/rw/sub/lost\u{2019}",
                    "\"/srv/PrivateReviewHostA/rw/sub/lost\"",
                    "file:/srv/PrivateReviewHostA/rw/sub/lost",
                ],
            }))
            .into_response(),
            "unicode-quote-500" => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "code": "error",
                    "message": "\"\u{2018}/srv/PrivateReviewHostA/rw/sub/lost\u{2019}\" is hidden.",
                })),
            )
                .into_response(),
            "safe-500-cafe" => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "code": "error",
                    "message": "\"café/.git\" is hidden.",
                })),
            )
                .into_response(),
            other => panic!("nobody asks for {other}"),
        }
    }

    #[tokio::test]
    async fn recursive_is_in_the_body_only_where_it_is_asked_for() {
        let fleet = Fleet::start().await;
        for direction in BOTH_WAYS {
            for recursive in [false, true] {
                let req = a_copy(direction, "rw", "sub", recursive);
                let copied = fleet.backend.cp_target("tree", req).await.unwrap();
                assert_eq!(
                    copied,
                    CpResponse {
                        bytes: 4096,
                        error: None,
                        message: None,
                        files: Some(3),
                        skipped: vec!["sub/one".into()],
                        skipped_total: None,
                    }
                );
                let (_, headers, mut body) = fleet.calls().pop().unwrap();
                let mut wanted = json!({
                    "direction": direction.as_str(), "folder": "rw", "host_path": "sub",
                    "guest_path": "/tmp/there", "timeout_ms": 5000,
                });
                if recursive {
                    wanted["recursive"] = json!(true);
                    let posted_ms = body["timeout_ms"].as_u64().unwrap();
                    assert!(
                        (1..=5000).contains(&posted_ms),
                        "expected remaining timeout_ms in 1..=5000, got {posted_ms}"
                    );
                    body["timeout_ms"] = json!(5000);
                }
                assert_eq!(body, wanted);
                assert!(!headers.contains_key("idempotency-key"), "{headers:?}");
            }
        }
        assert_eq!(fleet.calls().len(), 4);
    }

    #[tokio::test]
    async fn answers_keep_what_they_say_of_files() {
        let fleet = Fleet::start().await;
        let up = |host_path: &str| a_copy(CpDirection::Upload, "in", host_path, true);
        let empty = fleet.backend.cp_target("empty", up(".")).await.unwrap();
        assert_eq!((empty.bytes, empty.files, empty.error), (0, Some(0), None));
        assert_eq!(fleet.calls()[0].2["host_path"], ".");
        let older = fleet.backend.cp_target("older", up("sub")).await.unwrap();
        assert_eq!((older.bytes, older.files), (5, None));
        let guest = fleet.backend.cp_target("older-guest", up("sub")).await;
        let guest = guest.unwrap();
        assert_eq!(
            (guest.files, guest.error, guest.message.as_deref()),
            (Some(0), Some(ExecErrorKind::StartFailed), Some("update it"))
        );
    }

    #[tokio::test]
    async fn a_copy_is_sent_once_whatever_comes_back() {
        let fleet = Fleet::start().await;
        let up = || a_copy(CpDirection::Upload, "in", "sub", true);
        for (at, id) in ["moved", "invalid", "forbidden", "missing", "unsupported"]
            .into_iter()
            .enumerate()
        {
            let error = fleet.backend.cp_target(id, up()).await.unwrap_err();
            let as_wanted = match id {
                "moved" => matches!(error, BackendError::Transport(_)),
                "invalid" => matches!(error, BackendError::InvalidInput(_)),
                "forbidden" => matches!(error, BackendError::Forbidden(_)),
                "missing" => matches!(error, BackendError::NotFound(_)),
                _ => matches!(error, BackendError::NotSupported(_)),
            };
            assert!(as_wanted, "{id}: {error:?}");
            let calls = fleet.calls();
            assert_eq!(calls.len(), at + 1, "{id}");
            assert_eq!(calls[at].0, id);
            assert!(!calls[at].1.contains_key("idempotency-key"));
        }
    }

    #[tokio::test]
    async fn a_request_that_is_wrong_in_itself_is_never_sent() {
        let fleet = Fleet::start().await;
        for req in refused_by_their_shape("in") {
            let error = fleet.backend.cp_target("tree", req.clone()).await;
            let error = error.unwrap_err();
            assert!(
                matches!(error, BackendError::InvalidInput(_)),
                "{req:?}: {error}"
            );
        }
        assert!(fleet.calls().is_empty());
        let whole = CpRequest {
            guest_path: "C:\\out".into(),
            ..a_copy(CpDirection::Upload, "in", ".", true)
        };
        fleet.backend.cp_target("tree", whole).await.unwrap();
        assert_eq!(fleet.calls().len(), 1);
    }

    #[tokio::test]
    async fn older_fleet_without_cp_recursive_capability_refuses_recursive_without_post() {
        let legacy = Fleet::start_with_features(vec!["lifecycle".into(), "cp".into()]).await;

        // Single-file cp still works on an older fleet without cp_recursive.
        let single = legacy
            .backend
            .cp_target("older", a_copy(CpDirection::Upload, "in", "a.txt", false))
            .await
            .unwrap();
        assert_eq!(single.bytes, 5);
        assert_eq!(legacy.calls().len(), 1);

        // Recursive cp (both directions) is refused with NotSupported before any POST is sent.
        for direction in BOTH_WAYS {
            let err = legacy
                .backend
                .cp_target("tree", a_copy(direction, "rw", "sub", true))
                .await
                .unwrap_err();
            assert!(matches!(err, BackendError::NotSupported(_)), "{err:?}");
            assert!(err.to_string().contains(CAPABILITY_CP_RECURSIVE), "{err}");
        }
        assert_eq!(
            legacy.calls().len(),
            1,
            "older fleet must never receive POST /cp for recursive copy"
        );
    }

    #[tokio::test]
    async fn non_relative_skipped_entries_from_fleet_are_rejected_without_leaking_paths() {
        let fleet = Fleet::start().await;
        for id in ["bad-skipped-unix", "bad-skipped-win", "bad-skipped-parent"] {
            let err = fleet
                .backend
                .cp_target(id, a_copy(CpDirection::Upload, "rw", "sub", true))
                .await
                .unwrap_err();
            assert!(matches!(err, BackendError::Transport(_)), "{id}: {err}");
            let text = err.to_string();
            assert!(text.contains("relative path"), "{id}: {text}");
            assert!(!text.contains("/mock/root/f1"), "{text}");
            assert!(!text.contains("Users"), "{text}");
            assert!(!text.contains("../other/f3"), "{text}");
        }
    }

    #[tokio::test]
    async fn fleet_malformed_cp_responses_and_path_bearing_errors_never_leak_host_paths() {
        let fleet = Fleet::start().await;
        for id in [
            "malformed-skipped",
            "malformed-files",
            "path-403",
            "path-500",
            "tar-flag-403",
            "unicode-quote-500",
        ] {
            let err = fleet
                .backend
                .cp_target(id, a_copy(CpDirection::Upload, "rw", "sub", true))
                .await
                .unwrap_err()
                .to_string();
            assert!(!err.contains("PrivateReviewHostA"), "{id}: {err}");
            assert!(!err.contains("/srv/"), "{id}: {err}");
            assert!(err.contains("<redacted>"), "{id}: {err}");
        }

        let err_safe_500 = fleet
            .backend
            .cp_target(
                "safe-500-cafe",
                a_copy(CpDirection::Upload, "rw", "sub", true),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err_safe_500.contains("café/.git"), "{err_safe_500}");

        let err_emb = fleet
            .backend
            .cp_target(
                "embedded-skipped",
                a_copy(CpDirection::Upload, "rw", "sub", true),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(!err_emb.contains("PrivateReviewHostA"), "{err_emb}");
        assert!(err_emb.contains("relative path"), "{err_emb}");

        for id in ["path-msg", "tar-flag-msg"] {
            let resp = fleet
                .backend
                .cp_target(id, a_copy(CpDirection::Upload, "rw", "sub", true))
                .await
                .unwrap();
            assert_eq!(resp.bytes, 0);
            assert_eq!(resp.files, Some(0));
            assert_eq!(resp.error, Some(ExecErrorKind::StartFailed));
            let msg = resp.message.as_deref().unwrap();
            assert!(!msg.contains("PrivateReviewHostA"), "{id}: {msg}");
            assert!(msg.contains("<redacted>"), "{id}: {msg}");
        }
    }

    #[tokio::test]
    async fn recursive_cp_accounts_for_capability_delay_in_deadline() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        let cp_posts = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/v1/capabilities",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    Json(CapabilitiesResponse {
                        version: "v1".into(),
                        features: vec!["cp".into(), CAPABILITY_CP_RECURSIVE.into()],
                    })
                }),
            )
            .route(
                "/v1/targets/{id}/cp",
                post({
                    let cp_posts = cp_posts.clone();
                    move || {
                        let cp_posts = cp_posts.clone();
                        async move {
                            cp_posts.fetch_add(1, Ordering::SeqCst);
                            Json(json!({"bytes": 0, "files": 0, "error": null}))
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let backend = HttpFleetBackend::new(format!("http://{addr}"), None).unwrap();

        let started = Instant::now();
        let err = backend
            .cp_target(
                "tree",
                CpRequest {
                    timeout_ms: Some(50),
                    wait_ms: None,
                    ..a_copy(CpDirection::Upload, "rw", "sub", true)
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Timeout(_)), "{err:?}");
        assert!(err.to_string().contains("nothing was started"), "{err}");
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "cp capability timeout overshot budget: {:?}",
            started.elapsed()
        );
        assert_eq!(
            cp_posts.load(Ordering::SeqCst),
            0,
            "expired budget must never dispatch POST /cp"
        );

        server.abort();
    }
}
