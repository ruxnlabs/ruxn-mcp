//! `ruxn-mcp` with the real `guesthouse-vm` and pretend machines, for what the two have to agree on:
//! which copies may go. No VM is started.
//!
//! Set `RUXN_TEST_GUESTHOUSE_VM` to a `guesthouse-vm` with `guesthouse-task` beside it, and have
//! `qemu-img` on `PATH`. Without it, these tests pass and say that they did nothing. With
//! `RUXN_TEST_OLD_GUESTHOUSE_VM`, one from before leases, such as 0.26.0, they also try what that does
//! to a copy.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Longer than the reaper sleeps between two looks, and what a removal takes.
const PATIENCE: Duration = Duration::from_secs(40);

/// A home of its own, with one machine, "base".
struct Home {
    dir: tempfile::TempDir,
    real: PathBuf,
}

impl Home {
    fn new() -> Option<Self> {
        let Some(real) = std::env::var_os("RUXN_TEST_GUESTHOUSE_VM") else {
            eprintln!("RUXN_TEST_GUESTHOUSE_VM is not set, so nothing was tested");
            return None;
        };
        let home = Self {
            dir: tempfile::tempdir().unwrap(),
            real: real.into(),
        };
        let base = home.machines().join("base");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(home.path("run")).unwrap();
        let disk = base.join("disk.qcow2");
        let made = Command::new("qemu-img")
            .args(["create", "-q", "-f", "qcow2"])
            .arg(&disk)
            .arg("1M")
            .status();
        assert!(made.unwrap().success());
        std::fs::write(base.join("vars.fd"), "").unwrap();
        let settings = json!({
            "name": "Base", "kind": "plain", "disk": disk, "vars": base.join("vars.fd"),
            "cores": 1, "ram_gib": 1, "allow_mcp": true,
        });
        std::fs::write(base.join("machine.json"), settings.to_string()).unwrap();
        Some(home)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn machines(&self) -> PathBuf {
        self.path("home/.local/share/guesthouse/machines")
    }

    fn there(&self, id: &str) -> bool {
        self.machines().join(id).join("machine.json").exists()
    }

    fn notes(&self) -> usize {
        std::fs::read_dir(self.path("home/.local/state/ruxn-mcp/copies"))
            .map_or(0, |entries| entries.count())
    }

    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path("home"))
            .env("XDG_RUNTIME_DIR", self.path("run"));
        command
    }

    /// What the machine's user does in a terminal.
    fn user(&self, words: &[&str]) {
        self.user_of(&self.real, words);
    }

    fn user_of(&self, guesthouse_vm: &Path, words: &[&str]) {
        let done = self.command(guesthouse_vm).args(words).output().unwrap();
        assert!(done.status.success(), "{words:?}: {done:?}");
    }

    /// As a start leaves it noted once its VM is up, by the text of whichever file has that.
    fn has_run(&self, id: &str) {
        for name in ["lease", "delete-when-stopped"] {
            let file = self.machines().join(id).join(name);
            if let Ok(text) = std::fs::read_to_string(&file) {
                std::fs::write(&file, text.replace("waiting", "started")).unwrap();
            }
        }
    }

    /// A program in the place of `guesthouse-vm` that has its user do something right before a verb.
    fn user_before(&self, verb: &str, words: &str) -> PathBuf {
        let program = self.path("guesthouse-vm");
        let real = self.real.display();
        let text = format!(
            "#!/bin/sh\n[ \"$1\" = {verb} ] && '{real}' {words} >&2\nexec '{real}' \"$@\"\n"
        );
        // By a child, as a file this process has open for writing can't be run.
        let mut child = Command::new("sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(&program)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(text.as_bytes()).unwrap();
        drop(stdin);
        assert!(child.wait().unwrap().success());
        program
    }

    fn client(&self) -> Client {
        self.client_with(&self.real)
    }

    fn client_with(&self, guesthouse_vm: &Path) -> Client {
        let mut process = self
            .command(Path::new(env!("CARGO_BIN_EXE_ruxn-mcp")))
            .args(["--backend", "local"])
            .env("GUESTHOUSE_VM_BIN", guesthouse_vm)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut client = Client {
            ask: process.stdin.take().unwrap(),
            answers: BufReader::new(process.stdout.take().unwrap()),
            process,
        };
        client.ask(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            }),
        );
        client
    }

    fn gone_in_time(&self, id: &str) -> bool {
        until(|| !self.there(id) && self.notes() == 0)
    }
}

fn until(done: impl Fn() -> bool) -> bool {
    let end = Instant::now() + PATIENCE;
    while Instant::now() < end {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// A client's own `ruxn-mcp`, which is killed when the client ends.
struct Client {
    process: Child,
    ask: ChildStdin,
    answers: BufReader<ChildStdout>,
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Client {
    fn ask(&mut self, method: &str, params: Value) -> Value {
        let ask = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        writeln!(self.ask, "{ask}").unwrap();
        loop {
            let mut line = String::new();
            assert_ne!(self.answers.read_line(&mut line).unwrap(), 0, "it ended");
            let answer: Value = serde_json::from_str(&line).unwrap();
            if answer["id"] == 1 {
                return answer;
            }
        }
    }

    /// Whether it failed, and all it said.
    fn copy(&mut self, arguments: Value) -> (bool, String) {
        let call = json!({"name": "create_throwaway", "arguments": arguments});
        let result = self.ask("tools/call", call)["result"].clone();
        let failed = result["isError"].as_bool().unwrap_or(false);
        (failed, result["content"][0]["text"].to_string())
    }

    fn copied(&mut self, name: &str, ttl: u64) {
        let (failed, said) = self.copy(json!({"from": "base", "name": name, "ttl_seconds": ttl}));
        assert!(!failed, "{said}");
    }
}

#[test]
fn a_copy_goes_after_the_ruxn_mcp_that_made_it_was_killed() {
    let Some(home) = Home::new() else { return };
    let mut first = home.client();
    first.copied("test", 1);
    first.copied("later", 3600);
    drop(first);
    assert!(home.there("test") && home.there("later"));
    // Two clients see that its time is up.
    let _clients = [home.client(), home.client()];
    assert!(until(|| !home.there("test") && home.notes() == 1));
    assert!(home.there("later") && home.there("base"));
}

#[test]
fn a_copy_its_user_keeps_stays_and_is_forgotten() {
    let Some(home) = Home::new() else { return };
    home.client().copied("test", 1);
    home.user(&["set", "test", "throwaway", "off"]);
    home.user(&["set", "test", "throwaway", "on"]);
    let _client = home.client();
    assert!(until(|| home.notes() == 0));
    assert!(home.there("test"));
}

#[test]
fn a_copy_its_user_keeps_right_before_the_removal_stays() {
    for (verb, words) in [
        ("off", "set test throwaway off"),
        ("remove", "set test throwaway off"),
        ("remove", "duplicate test --name Mine"),
    ] {
        let Some(home) = Home::new() else { return };
        let mut client = home.client_with(&home.user_before(verb, words));
        client.copied("test", 1);
        assert!(until(|| home.notes() == 0), "{verb} {words}");
        assert!(home.there("test"), "{verb} {words}");
    }
}

#[test]
fn a_copy_its_user_keeps_is_not_deleted_after_its_run_either() {
    let Some(home) = Home::new() else { return };
    let mut client = home.client();
    client.copied("test", 3600);
    client.copied("other", 3600);
    for id in ["test", "other"] {
        home.has_run(id);
    }
    home.user(&["duplicate", "test", "--name", "Mine"]);
    home.user(&["list"]);
    assert!(home.there("test") && home.there("mine"));
    assert!(!home.there("other"), "nobody keeps that one");
}

/// It knows nothing of leases, and leaves what it doesn't know as it is.
#[test]
fn a_copy_kept_with_an_older_guesthouse_stays() {
    let Some(home) = Home::new() else { return };
    let Some(old) = std::env::var_os("RUXN_TEST_OLD_GUESTHOUSE_VM").map(PathBuf::from) else {
        eprintln!("RUXN_TEST_OLD_GUESTHOUSE_VM is not set, so nothing was tested");
        return;
    };
    let mut client = home.client();
    for id in ["toggled", "changed"] {
        client.copied(id, 1);
    }
    drop(client);
    for id in ["toggled", "changed"] {
        home.has_run(id);
    }
    home.user_of(&old, &["set", "toggled", "throwaway", "off"]);
    home.user_of(&old, &["set", "toggled", "throwaway", "on"]);
    home.user_of(&old, &["set", "changed", "cores", "2"]);
    home.user_of(&old, &["list"]);
    home.user(&["list"]);
    let _client = home.client();
    assert!(until(|| home.notes() == 0));
    assert!(home.there("toggled") && home.there("changed"));
}

#[test]
fn a_copy_of_a_copy_leaves_the_deadline_of_the_first() {
    let Some(home) = Home::new() else { return };
    let mut client = home.client();
    client.copied("test", 2);
    let (failed, said) = client.copy(json!({"from": "test", "name": "next", "ttl_seconds": 3600}));
    assert!(!failed, "{said}");
    assert!(until(|| !home.there("test") && home.notes() == 1));
    assert!(home.there("next") && home.there("base"));
}

#[test]
fn a_setting_reaches_the_copy_and_no_machine_that_took_its_id() {
    let Some(home) = Home::new() else { return };
    let cores = |id: &str| {
        let text = std::fs::read_to_string(home.machines().join(id).join("machine.json"));
        serde_json::from_str::<Value>(&text.unwrap()).unwrap()["cores"].clone()
    };
    let (failed, said) = home
        .client()
        .copy(json!({"from": "base", "name": "set", "cores": 2}));
    assert!(!failed && cores("set") == 2, "{said}");

    let real = home.real.display().to_string();
    let words = format!("remove test --yes >&2 && '{real}' duplicate base --name test");
    let mut client = home.client_with(&home.user_before("set", &words));
    let (failed, said) =
        client.copy(json!({"from": "base", "name": "test", "ttl_seconds": 3600, "cores": 2}));
    assert!(failed, "{said}");
    assert_eq!(cores("test"), 1, "{said}");
}

#[test]
fn a_copy_of_a_machine_with_a_long_name_goes_too() {
    let Some(home) = Home::new() else { return };
    let long = "a".repeat(120);
    home.user(&["duplicate", "base", "--name", &long]);
    let (failed, said) = home.client().copy(json!({"from": long, "ttl_seconds": 1}));
    assert!(!failed, "{said}");
    let _client = home.client();
    assert!(until(|| home.notes() == 0));
    let left = std::fs::read_dir(home.machines()).unwrap().count();
    assert_eq!(left, 2, "the base and the one with the long name");
}

#[test]
fn another_machine_that_got_the_id_stays() {
    let Some(home) = Home::new() else { return };
    home.client().copied("test", 1);
    home.user(&["remove", "test", "--yes"]);
    home.user(&["duplicate", "base", "--name", "test", "--throwaway"]);
    let _client = home.client();
    assert!(until(|| home.notes() == 0));
    assert!(home.there("test"));
}

#[test]
fn a_copy_that_was_refused_a_setting_is_named_and_goes_in_time() {
    let Some(home) = Home::new() else { return };
    let mut client = home.client();
    let (failed, said) =
        client.copy(json!({"from": "base", "name": "test", "ttl_seconds": 1, "cores": 0}));
    assert!(failed, "{said}");
    assert!(
        said.contains("'test'") && said.contains("cores 0"),
        "{said}"
    );
    assert!(home.there("test"));
    assert!(home.gone_in_time("test"));
}
