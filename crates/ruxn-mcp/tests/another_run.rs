//! A screen helper that is kept, and the machine it was started for turned off, started again or
//! replaced meanwhile: what was meant for the one that was there reaches no other.
#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use ruxn_api::{CoordSpace, InputAction, InputRequest, ScreenshotParams};
use ruxn_backend::providers::guesthouse::GuesthouseProvider;
use ruxn_backend::providers::remoteman::RemotemanProvider;
use ruxn_backend::{Backend, BackendError, LocalBackend};
use ruxn_mcp::mcp::McpServer;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// `guesthouse-vm` as far as it is needed here. `names` has a machine's name and id on each line, and
/// `run-ID` the run it is in. A helper is for the run it finds, and writes down what it does there.
const PROGRAM: &str = r#"#!/bin/sh
cd '@ROOT@' || exit 1
case "$1" in
  list)
    printf '['; comma=
    while read -r name id; do
      printf '%s{"id":"%s","name":"%s","os":"linux","running":true,"allow_mcp":true}' "$comma" "$id" "$name"
      comma=,
    done < names
    echo ']'
    ;;
  mcp-screen)
    echo $$ > pid; id=$2; run=$(cat "run-$id"); echo "start $id $run" >> done
    while read -r line; do
      op=${line#*'"op":"'}; op=${op%%'"'*}
      if [ "$(cat "run-$id")" != "$run" ]; then
        echo '{"ok":false,"code":"vm_not_running","message":"It was turned off. Nothing was sent."}'
      elif [ -e off ]; then
        echo '{"ok":false,"code":"permission_denied","message":"MCP control is off."}'
      elif [ -e half ] && [ "$op" = input ]; then
        echo '{"ok":false,"code":"error","message":"It was turned off. 2 steps had been sent."}'
      else
        case "$op" in
          connect) echo "{\"ok\":true,\"run\":\"$id $run\"}"; continue ;;
          status) echo '{"ok":true}'; continue ;;
        esac
        echo "$op $id $run" >> done
        echo '{"ok":true,"dispatched":1,"format":"png","width":640,"height":480,"data":"cG5n"}'
      fi
    done
    ;;
  *) exit 1 ;;
esac
"#;

struct Stand(tempfile::TempDir);

impl Stand {
    fn new() -> Self {
        let stand = Self(tempfile::tempdir().unwrap());
        let root = stand.0.path().display().to_string();
        let program = stand.path("guesthouse-vm");
        // Another program writes it. Open for writing here, it couldn't be run while a test beside
        // this one starts a program, which has a copy of what is open for a moment.
        let made = Command::new("sh")
            .args(["-c", "printf %s \"$2\" > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(&program)
            .arg(PROGRAM.replace("@ROOT@", &root))
            .status();
        assert!(made.unwrap().success());
        stand.has("names", "work a\n");
        stand.has("run-a", "1");
        stand.has("run-b", "7");
        stand
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    /// Whole or not at all, as a helper may be reading it.
    fn has(&self, name: &str, text: &str) {
        std::fs::write(self.path("new"), text).unwrap();
        std::fs::rename(self.path("new"), self.path(name)).unwrap();
    }

    fn done(&self) -> Vec<String> {
        let all = std::fs::read_to_string(self.path("done")).unwrap_or_default();
        all.lines().map(str::to_owned).collect()
    }

    fn backend(&self) -> Arc<LocalBackend> {
        Arc::new(LocalBackend::with_providers(
            GuesthouseProvider::with_paths(Some(self.path("guesthouse-vm")), None),
            RemotemanProvider::with_paths(self.path("rm"), self.path("hosts.json")),
            None,
            Duration::from_secs(3600),
        ))
    }
}

fn enter() -> InputRequest {
    InputRequest {
        coord_space: CoordSpace::Pixels,
        actions: vec![InputAction::Key {
            key: "enter".into(),
        }],
    }
}

#[tokio::test]
async fn a_new_helper_serves_the_next_run_and_no_key_goes_there_that_was_meant_for_the_last() {
    let stand = Stand::new();
    let backend = stand.backend();
    let shot = || backend.screenshot("work", ScreenshotParams::default());
    shot().await.unwrap();
    backend.input("work", enter()).await.unwrap();
    assert_eq!(stand.done(), ["start a 1", "screenshot a 1", "input a 1"]);

    stand.has("run-a", "2");
    let refused = backend.input("work", enter()).await.unwrap_err();
    assert!(matches!(refused, BackendError::Conflict(_)), "{refused}");
    let said = refused.to_string();
    assert!(
        said.contains("Nothing was sent") && said.contains("Take a screenshot"),
        "{said}"
    );
    assert_eq!(stand.done().len(), 3, "nothing was sent anywhere");
    backend.input("work", enter()).await.unwrap();
    assert_eq!(stand.done()[3..], ["start a 2", "input a 2"]);

    // A picture can be taken of the next run at once.
    stand.has("run-a", "3");
    shot().await.unwrap();
    assert_eq!(stand.done()[5..], ["start a 3", "screenshot a 3"]);
}

/// The input never left for a helper that has gone, so a new one is sent it, if that has the same run.
#[tokio::test]
async fn an_input_for_a_helper_that_died_goes_to_the_same_run_or_nowhere() {
    for (run, sent) in [("1", true), ("2", false)] {
        let stand = Stand::new();
        let backend = stand.backend();
        backend.input("work", enter()).await.unwrap();
        let pid = std::fs::read_to_string(stand.path("pid")).unwrap();
        let killed = Command::new("sh")
            .args(["-c", "kill -9 $1", "sh", pid.trim()])
            .status();
        assert!(killed.unwrap().success());
        tokio::time::sleep(Duration::from_millis(100)).await;
        stand.has("run-a", run);
        let again = backend.input("work", enter()).await;
        assert_eq!(again.is_ok(), sent, "{again:?}");
        let inputs = stand
            .done()
            .iter()
            .filter(|d| d.starts_with("input"))
            .count();
        assert_eq!(inputs, 1 + usize::from(sent));
    }
}

#[tokio::test]
async fn an_input_that_ended_half_way_or_is_not_allowed_is_not_sent_again() {
    for (file, forbidden) in [("half", false), ("off", true)] {
        let stand = Stand::new();
        let backend = stand.backend();
        backend.input("work", enter()).await.unwrap();
        stand.has(file, "");
        let error = backend.input("work", enter()).await.unwrap_err();
        assert_eq!(matches!(error, BackendError::Forbidden(_)), forbidden);
        assert_eq!(stand.done(), ["start a 1", "input a 1"], "{error}");
    }
}

async fn call(server: &McpServer, arguments: Value) -> Value {
    let line = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "secure_input", "arguments": arguments}});
    let answer = server.handle_line(&line.to_string()).await.unwrap();
    assert_eq!(answer["result"]["isError"], false, "{answer}");
    serde_json::from_str(answer["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

async fn http(url: &str, body: Option<&str>) -> String {
    let (host, path) = url
        .strip_prefix("http://")
        .unwrap()
        .split_once('/')
        .unwrap();
    let head = format!("/{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    let request = match body {
        None => format!("GET {head}\r\n"),
        Some(body) => format!(
            "POST {head}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    };
    let mut stream = tokio::net::TcpStream::connect(host).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}

#[tokio::test]
async fn a_password_goes_only_to_the_screen_that_it_was_asked_for() {
    type Change = fn(&Stand);
    let changes: [(&str, Change, bool); 3] = [
        ("nothing", |_| {}, true),
        ("the next run", |stand| stand.has("run-a", "2"), false),
        (
            "the name is another machine's",
            |stand| stand.has("names", "work b\nold a\n"),
            false,
        ),
    ];
    for (what, change, typed) in changes {
        // As the person opens the page, and as they send what they have typed.
        for page_first in [false, true] {
            let stand = Stand::new();
            let server = McpServer::new(stand.backend());
            let asked = call(&server, json!({"target_id": "work", "label": "sudo"})).await;
            let url = asked["url"].as_str().unwrap();
            assert!(http(url, None).await.starts_with("HTTP/1.1 200"), "{what}");
            change(&stand);
            let ok = if typed {
                "HTTP/1.1 200"
            } else {
                "HTTP/1.1 410"
            };
            if page_first {
                let page = http(url, None).await;
                assert!(page.starts_with(ok), "{what}: {page}");
                assert_eq!(page.contains("type=\"password\""), typed, "{what}");
            }
            let sent = http(url, Some("value=s3cret")).await;
            assert!(sent.starts_with(ok), "{what}: {sent}");
            let inputs = stand
                .done()
                .iter()
                .filter(|d| d.starts_with("input"))
                .count();
            assert_eq!(inputs, usize::from(typed), "{what}: {:?}", stand.done());
            let id = asked["request_id"].as_str().unwrap();
            let end = call(&server, json!({"request_id": id, "wait_seconds": 0})).await;
            let wanted = if typed { "entered" } else { "target_changed" };
            assert_eq!(end["status"], wanted, "{what}");
        }
    }
}
