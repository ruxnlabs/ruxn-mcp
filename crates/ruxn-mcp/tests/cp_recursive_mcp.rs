//! `recursive` of the `cp` tool: what a client is told of it, what reaches guesthouse-vm, and that
//! `openapi/v1.yaml` says the same as the types.

use std::collections::BTreeSet;

use ruxn_api::{
    CpRequest, CpResponse, ExecRequest, MAX_EXEC_STDIN_BASE64_BYTES, MAX_EXEC_STDIN_BYTES,
    McpFolderSummary,
};
use schemars::{JsonSchema, schema_for};
use serde_json::Value;

fn names(of: &Value) -> BTreeSet<String> {
    match of {
        Value::Object(map) => map.keys().cloned().collect(),
        Value::Array(list) => list
            .iter()
            .map(|name| name.as_str().unwrap().to_owned())
            .collect(),
        _ => BTreeSet::new(),
    }
}

fn openapi() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../openapi/v1.yaml");
    std::fs::read_to_string(path).unwrap()
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// The lines below `key`, which stands `at` spaces in, down to the next one that is no deeper.
fn below<'a>(lines: &[&'a str], at: usize, key: &str) -> Vec<&'a str> {
    let head = format!("{}{key}:", " ".repeat(at));
    let start = lines
        .iter()
        .position(|line| line.strip_prefix(&head).is_some_and(|rest| rest.is_empty()))
        .unwrap_or_else(|| panic!("openapi/v1.yaml has no {key} {at} spaces in"));
    lines[start + 1..]
        .iter()
        .take_while(|line| line.trim().is_empty() || indent(line) > at)
        .copied()
        .collect()
}

/// One of `components.schemas`, as far as this file writes them: two spaces for each level, and
/// `required` on a line of its own.
struct Documented {
    name: &'static str,
    required: BTreeSet<String>,
    properties: Vec<String>,
}

impl Documented {
    fn read(yaml: &str, name: &'static str) -> Self {
        let lines: Vec<&str> = yaml.lines().collect();
        let schema = below(&below(&lines, 2, "schemas"), 4, name);
        let required = schema
            .iter()
            .find_map(|line| line.strip_prefix("      required: ["))
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or_default();
        Self {
            name,
            required: required.split(", ").map(str::to_owned).collect(),
            properties: below(&schema, 6, "properties").into_iter().fold(
                Vec::new(),
                |mut all, line| {
                    if indent(line) == 8 {
                        all.push(line.trim().to_owned());
                    } else if let Some(last) = all.last_mut() {
                        *last = format!("{last} {}", line.trim());
                    }
                    all
                },
            ),
        }
    }

    /// All that is said of a property, on one line.
    fn of(&self, property: &str) -> &str {
        self.properties
            .iter()
            .find_map(|text| text.strip_prefix(property)?.strip_prefix(':'))
            .unwrap_or_else(|| panic!("{} has no {property}", self.name))
    }

    fn says(&self, property: &str, words: &[&str]) {
        let text = self.of(property);
        for word in words {
            assert!(
                text.contains(word),
                "{}.{property} lacks {word:?}: {text}",
                self.name
            );
        }
    }

    fn is_that_of<T: JsonSchema>(&self) {
        let schema = serde_json::to_value(schema_for!(T)).unwrap();
        let properties: BTreeSet<String> = self
            .properties
            .iter()
            .map(|text| text.split(':').next().unwrap().to_owned())
            .collect();
        assert_eq!(properties, names(&schema["properties"]), "{}", self.name);
        assert_eq!(self.required, names(&schema["required"]), "{}", self.name);
    }
}

#[test]
fn openapi_documents_the_requests_and_answers_as_the_types_have_them() {
    let yaml = openapi();

    let exec = Documented::read(&yaml, "ExecRequest");
    exec.is_that_of::<ExecRequest>();
    let text_limit = format!("maxLength: {MAX_EXEC_STDIN_BYTES} ");
    exec.says(
        "stdin",
        &["type: [string, \"null\"]", &text_limit, "128 KiB"],
    );
    let base64_limit = format!("maxLength: {MAX_EXEC_STDIN_BASE64_BYTES} ");
    exec.says(
        "stdin_base64",
        &["type: [string, \"null\"]", &base64_limit, "base64"],
    );

    let request = Documented::read(&yaml, "CpRequest");
    request.is_that_of::<CpRequest>();
    request.says(
        "recursive",
        &[
            "type: boolean",
            "default: false",
            "hidden",
            "never overwrite",
        ],
    );
    request.says("host_path", &["'.' is allowed only for recursive uploads"]);

    let response = Documented::read(&yaml, "CpResponse");
    response.is_that_of::<CpResponse>();
    response.says("files", &["type: [integer, \"null\"]", "minimum: 0"]);
    response.says("skipped", &["type: array", "items: { type: string }"]);

    let folder = Documented::read(&yaml, "McpFolderSummary");
    folder.is_that_of::<McpFolderSummary>();
    folder.says("hidden", &["type: boolean", "default: false"]);

    let lines: Vec<&str> = yaml.lines().collect();
    let call = below(&lines, 2, "/v1/targets/{id}/cp").join("\n");
    for schema in ["CpRequest", "CpResponse"] {
        assert!(
            call.contains(&format!("\"#/components/schemas/{schema}\"")),
            "{call}"
        );
    }
}

#[cfg(unix)]
mod server {
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use ruxn_api::CpRequest;
    use ruxn_backend::LocalBackend;
    use ruxn_backend::providers::guesthouse::GuesthouseProvider;
    use ruxn_backend::providers::remoteman::RemotemanProvider;
    use ruxn_mcp::mcp::{McpServer, run_stdio_io};
    use schemars::schema_for;
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines};

    use super::names;

    /// A server on a guesthouse-vm with one machine, `work`, that notes what each mcp-agent is asked.
    struct Stand {
        dir: tempfile::TempDir,
        server: McpServer,
    }

    impl Stand {
        /// `answer` is a piece of shell that has the request in `$req`.
        fn running(answer: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let bin = root.join("guesthouse-vm");
            let program = format!(
                r#"#!/bin/sh
cd '{root}' || exit 1
case "$1" in
  list)
    echo '[{{"id":"work","name":"Work","os":"linux","running":true,"allow_mcp":true,"mcp_folders":[{{"name":"in","mode":"read"}},{{"name":"out","mode":"write"}}]}}]'
    ;;
  mcp-agent)
    IFS= read -r req
    printf '%s\n' "$req" >> asked
    {answer}
    ;;
esac
"#,
                root = root.display(),
            );
            // Not written by this process, which would hold it open for a moment in what another test starts.
            let made = Command::new("sh")
                .args(["-c", "printf %s \"$2\" > \"$1\" && chmod 755 \"$1\"", "sh"])
                .arg(&bin)
                .arg(program)
                .status();
            assert!(made.unwrap().success());
            let backend = LocalBackend::with_providers(
                GuesthouseProvider::with_paths(Some(bin), None),
                RemotemanProvider::with_paths(root.join("rm"), root.join("hosts.json")),
                None,
                Duration::from_secs(60),
            );
            let server =
                McpServer::new(Arc::new(backend)).with_progress_interval(Duration::from_millis(25));
            Self { dir, server }
        }

        fn copying(result: Value) -> Self {
            let answer = json!({"ok": true, "result": result});
            Self::running(&format!("cat <<'END'\n{answer}\nEND"))
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn asked(&self) -> Vec<Value> {
            let text = std::fs::read_to_string(self.path("asked")).unwrap_or_default();
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        async fn until_there(&self, name: &str) {
            let since = Instant::now();
            while !self.path(name).exists() {
                assert!(since.elapsed() < Duration::from_secs(10), "no {name}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        /// The result of a `tools/call` of `cp`.
        async fn cp(&self, arguments: Value) -> Value {
            let call = cp_call(1, arguments, None).to_string();
            let answer = self.server.handle_line(&call).await.unwrap();
            assert_eq!(answer["id"], 1, "{answer}");
            answer["result"].clone()
        }

        async fn copied(&self, arguments: Value) -> Value {
            let result = self.cp(arguments).await;
            assert_eq!(result["isError"], false, "{result}");
            serde_json::from_str(text_of(&result)).unwrap()
        }
    }

    fn text_of(result: &Value) -> &str {
        result["content"][0]["text"].as_str().unwrap()
    }

    fn cp_call(id: u64, arguments: Value, progress_token: Option<&str>) -> Value {
        let mut call = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "cp", "arguments": arguments},
        });
        if let Some(token) = progress_token {
            call["params"]["_meta"] = json!({"progressToken": token});
        }
        call
    }

    fn whole_folder() -> Value {
        json!({
            "target_id": "work", "direction": "upload", "folder": "in", "host_path": ".",
            "guest_path": "/tmp/project", "recursive": true, "timeout_ms": 30_000,
        })
    }

    #[tokio::test]
    async fn the_tool_says_what_recursive_does_and_does_not_ask_for_it() {
        let stand = Stand::copying(json!({"bytes": 0}));
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let answer = stand.server.handle_line(list).await.unwrap();
        let tools = answer["result"]["tools"].as_array().unwrap();
        let cp = tools.iter().find(|tool| tool["name"] == "cp").unwrap();

        let schema = &cp["inputSchema"];
        let recursive = &schema["properties"]["recursive"];
        assert_eq!(recursive["type"], "boolean", "{schema}");
        assert_eq!(recursive["default"], false, "{schema}");
        assert!(
            recursive["description"]
                .as_str()
                .unwrap()
                .contains("directory tree recursively"),
            "{schema}"
        );
        // The tool takes what the HTTP request does, and the target.
        let request = serde_json::to_value(schema_for!(CpRequest)).unwrap();
        for part in ["properties", "required"] {
            let mut wanted: BTreeSet<String> = names(&request[part]);
            wanted.insert("target_id".into());
            assert_eq!(names(&schema[part]), wanted, "{part}");
        }
        assert!(!names(&schema["required"]).contains("recursive"));

        let description = cp["description"].as_str().unwrap();
        for said in [
            "recursive=true a directory tree",
            "'.' is allowed only for recursive upload",
            "recursive download never overwrites an existing host_path",
            "hidden-file policy apply to the entire tree",
            "symlinks and special files are refused",
        ] {
            assert!(description.contains(said), "lacks {said:?}: {description}");
        }
    }

    #[tokio::test]
    async fn copies_reach_guesthouse_vm_as_asked_for_and_say_what_was_copied() {
        let stand = Stand::copying(json!({
            "bytes": 4096, "files": 3, "error": null, "skipped": ["sub/one"],
        }));
        for target in ["target_id", "vm"] {
            for (op, direction, folder, host_path, recursive) in [
                ("cp_in", "upload", "in", ".", Some(true)),
                ("cp_in", "upload", "in", "sub", Some(true)),
                ("cp_out", "download", "out", "sub/run-1", Some(true)),
                ("cp_in", "upload", "in", "a.txt", None),
                ("cp_out", "download", "out", "a.txt", Some(false)),
            ] {
                let mut arguments = json!({
                    "direction": direction, "folder": folder, "host_path": host_path,
                    "guest_path": "/tmp/there",
                });
                arguments[target] = json!("work");
                if let Some(recursive) = recursive {
                    arguments["recursive"] = json!(recursive);
                }
                assert_eq!(
                    stand.copied(arguments).await,
                    json!({"bytes": 4096, "files": 3, "error": null, "skipped": ["sub/one"]})
                );
                let mut wanted = json!({
                    "op": op, "folder": folder, "host_path": host_path,
                    "guest_path": "/tmp/there", "timeout_ms": 120_000,
                });
                if recursive == Some(true) {
                    wanted["recursive"] = json!(true);
                }
                assert_eq!(stand.asked().last(), Some(&wanted));
            }
        }
        assert_eq!(stand.asked().len(), 10);
    }

    #[tokio::test]
    async fn an_empty_directory_is_said_to_be_no_files() {
        let stand = Stand::copying(json!({"bytes": 0, "files": 0, "error": null}));
        assert_eq!(
            stand.copied(whole_folder()).await,
            json!({"bytes": 0, "files": 0, "error": null})
        );
    }

    #[tokio::test]
    async fn an_older_guest_or_guesthouse_vm_is_told_of_in_words() {
        let stand = Stand::copying(json!({
            "bytes": 0, "files": 0, "error": "start_failed", "message": "Update Guesthouse Tools.",
        }));
        let copied = stand.copied(whole_folder()).await;
        assert_eq!(copied["error"], "start_failed");
        assert_eq!(copied["message"], "Update Guesthouse Tools.");
        assert_eq!(stand.asked().len(), 1);

        let stand = Stand::running(
            r#"cat <<'END'
{"ok":false,"code":"invalid_argument","message":"The request has a field that its op doesn't take."}
END"#,
        );
        let result = stand.cp(whole_folder()).await;
        assert_eq!(result["isError"], true, "{result}");
        let said = text_of(&result);
        assert!(
            said.contains("'recursive'") && said.contains("upgrade Guesthouse"),
            "{said}"
        );
        assert_eq!(stand.asked().len(), 1);
    }

    #[tokio::test]
    async fn what_is_not_allowed_is_an_error_and_goes_no_further() {
        let stand = Stand::copying(json!({"bytes": 1, "files": 1, "error": null}));
        for (field, value) in [
            ("guest_path", json!("/tmp/project/")),
            ("recursive", json!(false)),
            ("recursive", json!("yes")),
            ("host_path", json!("../x")),
            ("host_path", json!(".git")),
            ("folder", json!("out")),
            ("direction", json!("download")),
        ] {
            let mut arguments = whole_folder();
            arguments[field] = value;
            let result = stand.cp(arguments.clone()).await;
            assert_eq!(result["isError"], true, "{arguments}: {result}");
        }
        // The whole of a folder that allows downloads isn't one's to write over either.
        let mut arguments = whole_folder();
        arguments["direction"] = json!("download");
        arguments["folder"] = json!("out");
        let result = stand.cp(arguments).await;
        assert_eq!(result["isError"], true, "{result}");
        assert!(text_of(&result).contains("subdirectory"), "{result}");
        assert!(stand.asked().is_empty());
    }

    /// A client on the stdio of a server.
    struct Client {
        to: DuplexStream,
        from: Lines<BufReader<DuplexStream>>,
        served: tokio::task::JoinHandle<anyhow::Result<()>>,
    }

    impl Client {
        fn of(stand: &Stand) -> Self {
            let (to, server_in) = tokio::io::duplex(64 * 1024);
            let (server_out, from) = tokio::io::duplex(64 * 1024);
            let served = tokio::spawn(run_stdio_io(stand.server.clone(), server_in, server_out));
            Self {
                to,
                from: BufReader::new(from).lines(),
                served,
            }
        }

        async fn send(&mut self, message: Value) {
            let line = format!("{message}\n");
            self.to.write_all(line.as_bytes()).await.unwrap();
        }

        async fn ping(&mut self, id: u64) {
            self.send(json!({"jsonrpc": "2.0", "id": id, "method": "ping"}))
                .await;
        }

        async fn next(&mut self) -> Value {
            let line = tokio::time::timeout(Duration::from_secs(10), self.from.next_line());
            let line = line.await.expect("nothing was said in time").unwrap();
            serde_json::from_str(&line.expect("the server is gone")).unwrap()
        }

        /// The next message that is no progress. What there is of it must be for `token` and count up from `step`.
        async fn next_but_progress(&mut self, token: &str, step: &mut u64) -> Value {
            loop {
                let message = self.next().await;
                if message["method"] != "notifications/progress" {
                    return message;
                }
                progress_of(&message, token, step);
            }
        }

        async fn end(self) {
            let Self {
                to,
                mut from,
                served,
            } = self;
            drop(to);
            served.await.unwrap().unwrap();
            assert_eq!(from.next_line().await.unwrap(), None);
        }
    }

    fn progress_of(message: &Value, token: &str, step: &mut u64) {
        assert_eq!(message["method"], "notifications/progress", "{message}");
        assert!(message.get("id").is_none(), "{message}");
        assert_eq!(message["params"]["progressToken"], token, "{message}");
        let now = message["params"]["progress"].as_u64().unwrap();
        assert!(now > *step, "{message} after {step}");
        *step = now;
    }

    #[tokio::test]
    async fn progress_is_told_until_the_tree_is_copied() {
        let stand = Stand::running(
            r#"while [ ! -e go ]; do sleep 0.05; done
    echo '{"ok":true,"result":{"bytes":9,"files":2,"error":null}}'"#,
        );
        let mut client = Client::of(&stand);
        client
            .send(cp_call(5, whole_folder(), Some("tree-1")))
            .await;
        let mut step = 0;
        for _ in 0..2 {
            let message = client.next().await;
            progress_of(&message, "tree-1", &mut step);
        }
        std::fs::write(stand.path("go"), "").unwrap();
        let answer = client.next_but_progress("tree-1", &mut step).await;
        assert_eq!(answer["id"], 5, "{answer}");
        assert_eq!(answer["result"]["isError"], false, "{answer}");
        let copied: Value = serde_json::from_str(text_of(&answer["result"])).unwrap();
        assert_eq!(copied, json!({"bytes": 9, "files": 2, "error": null}));

        tokio::time::sleep(Duration::from_millis(100)).await;
        client.ping(6).await;
        assert_eq!(client.next().await["id"], 6);
        client.end().await;
    }

    #[tokio::test]
    async fn a_cancelled_copy_closes_stdin_of_mcp_agent_and_says_no_more() {
        // It still answers once it is told to stop, which nobody is to hear of.
        let stand = Stand::running(
            r#"cat > /dev/null
    echo eof > stopped
    echo '{"ok":true,"result":{"bytes":9,"files":1,"error":"cancelled"}}'"#,
        );
        let mut client = Client::of(&stand);
        client
            .send(cp_call(5, whole_folder(), Some("tree-2")))
            .await;
        let mut step = 0;
        let message = client.next().await;
        progress_of(&message, "tree-2", &mut step);
        stand.until_there("asked").await;
        assert!(!stand.path("stopped").exists());

        client
            .send(json!({
                "jsonrpc": "2.0", "method": "notifications/cancelled",
                "params": {"requestId": 5, "reason": "stopped"},
            }))
            .await;
        client.ping(6).await;
        // Progress may have been on its way before the server read of the end, but no result.
        let answer = client.next_but_progress("tree-2", &mut step).await;
        assert_eq!(answer["id"], 6, "{answer}");
        stand.until_there("stopped").await;

        tokio::time::sleep(Duration::from_millis(100)).await;
        client.ping(7).await;
        let answer = client.next().await;
        assert_eq!(answer["id"], 7, "{answer}");
        client.end().await;
        assert_eq!(stand.asked().len(), 1);
        assert_eq!(stand.asked()[0]["recursive"], true);
    }

    #[tokio::test]
    async fn non_relative_skipped_entries_are_refused_without_exposing_paths() {
        for bad in ["/mock/root/f1", r"C:\\Users\\secret\\f2", "../other/f3"] {
            let stand = Stand::running(&format!(
                r#"printf '%s\n' '{{"ok":true,"result":{{"bytes":10,"files":1,"error":null,"skipped":["{bad}"]}}}}'"#
            ));
            let mut client = Client::of(&stand);
            client.send(cp_call(8, whole_folder(), None)).await;
            let answer = client.next().await;
            client.end().await;
            assert_eq!(answer["result"]["isError"], true, "{bad}: {answer}");
            let text = answer["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains("relative path"), "{bad}: {text}");
            assert!(!text.contains("/mock/root/f1"), "{text}");
            assert!(!text.contains("Users"), "{text}");
            assert!(!text.contains("../other/f3"), "{text}");
        }
    }

    #[tokio::test]
    async fn malformed_cp_fields_and_host_path_diagnostics_are_redacted_at_mcp() {
        let secret = "/srv/PrivateReviewHostA/rw/sub/lost";

        // Malformed CpResponse fields, error envelopes, attached-flag diagnostics, and stderr never echo the host path.
        for script in [
            format!(
                r#"echo '{{"ok":true,"result":{{"bytes":0,"files":0,"error":null,"skipped":"{secret}"}}}}'"#
            ),
            format!(
                r#"echo '{{"ok":true,"result":{{"bytes":0,"files":"{secret}","error":null}}}}'"#
            ),
            format!(
                r#"echo '{{"ok":false,"code":"permission_denied","message":"denied {secret}"}}'"#
            ),
            format!(
                r#"echo '{{"ok":false,"code":"permission_denied","message":"tar -C{secret} failed"}}'"#
            ),
            format!(r#"echo 'failed reading {secret}' >&2; exit 1"#),
            format!(r#"echo 'tar -C{secret} failed' >&2; exit 1"#),
        ] {
            let stand = Stand::running(&script);
            let mut client = Client::of(&stand);
            client.send(cp_call(9, whole_folder(), None)).await;
            let answer = client.next().await;
            client.end().await;
            assert_eq!(answer["result"]["isError"], true, "{answer}");
            let text = answer["result"]["content"][0]["text"].as_str().unwrap();
            assert!(!text.contains("PrivateReviewHostA"), "{text}");
            assert!(!text.contains(secret), "{text}");
            assert!(text.contains("<redacted>"), "{text}");
        }

        // Embedded absolute paths / Unicode quotes / file: URIs inside `skipped` are rejected without echoing paths.
        for bad_skipped in [
            r#"could not read /srv/PrivateReviewHostA/rw/sub/lost"#,
            "could not read \u{2018}/srv/PrivateReviewHostA/rw/sub/lost\u{2019}",
            "\u{201C}/srv/PrivateReviewHostA/rw/sub/lost\u{201D}",
            "\u{201E}/srv/PrivateReviewHostA/rw/sub/lost\u{201C}",
            "\u{00AB}/srv/PrivateReviewHostA/rw/sub/lost\u{00BB}",
            r#"\"/srv/PrivateReviewHostA/rw/sub/lost\""#,
            r#"file:/srv/PrivateReviewHostA/rw/sub/lost"#,
        ] {
            let stand = Stand::running(&format!(
                r#"printf '%s\n' '{{"ok":true,"result":{{"bytes":0,"files":0,"error":null,"skipped":["{bad_skipped}"]}}}}'"#
            ));
            let mut client = Client::of(&stand);
            client.send(cp_call(11, whole_folder(), None)).await;
            let answer = client.next().await;
            client.end().await;
            assert_eq!(answer["result"]["isError"], true, "{answer}");
            let text = answer["result"]["content"][0]["text"].as_str().unwrap();
            assert!(!text.contains("PrivateReviewHostA"), "{text}");
            assert!(text.contains("relative path"), "{text}");
        }

        // Structured Unicode-quoted host paths in envelopes and stderr are also redacted.
        for script in [
            format!(
                "printf '%s\\n' '{{\"ok\":false,\"code\":\"permission_denied\",\"message\":\"\\\"\u{2018}{secret}\u{2019}\\\" is hidden.\"}}'"
            ),
            format!("printf '%s\\n' '\"\u{2018}{secret}\u{2019}\" is hidden.' >&2; exit 1"),
        ] {
            let stand = Stand::running(&script);
            let mut client = Client::of(&stand);
            client.send(cp_call(12, whole_folder(), None)).await;
            let answer = client.next().await;
            client.end().await;
            assert_eq!(answer["result"]["isError"], true, "{answer}");
            let text = answer["result"]["content"][0]["text"].as_str().unwrap();
            assert!(!text.contains("PrivateReviewHostA"), "{text}");
            assert!(text.contains("<redacted>"), "{text}");
        }

        // Malformed cp tool arguments return static errors without echoing caller values.
        let stand_args = Stand::copying(json!({"bytes": 0, "files": 0, "error": null}));
        let mut bad_args = whole_folder();
        bad_args["recursive"] = json!("/srv/CallerPathSecret/file");
        let arg_err = stand_args.cp(bad_args).await;
        assert_eq!(arg_err["isError"], true, "{arg_err}");
        assert!(!text_of(&arg_err).contains("CallerPathSecret"), "{arg_err}");
        assert!(stand_args.asked().is_empty());

        // Structurally valid CpResponse.message redacts the host path while preserving error/counts.
        for msg_val in [
            format!("could not read {secret}: Permission denied"),
            format!("tar -C{secret} failed"),
        ] {
            let stand_msg = Stand::running(&format!(
                r#"echo '{{"ok":true,"result":{{"bytes":0,"files":0,"error":"start_failed","message":"{msg_val}"}}}}'"#
            ));
            let mut client = Client::of(&stand_msg);
            client.send(cp_call(10, whole_folder(), None)).await;
            let answer = client.next().await;
            client.end().await;
            assert_eq!(answer["result"]["isError"], false, "{answer}");
            let body: Value =
                serde_json::from_str(answer["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(body["error"], "start_failed");
            assert_eq!(body["bytes"], 0);
            assert_eq!(body["files"], 0);
            let msg = body["message"].as_str().unwrap();
            assert!(!msg.contains("PrivateReviewHostA"), "{msg}");
            assert!(msg.contains("<redacted>"), "{msg}");
        }
    }
}
