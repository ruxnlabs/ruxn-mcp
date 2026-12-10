//! A pairing for a Guesthouse machine's remote view, with no Guesthouse window open.
//!
//! Guesthouse holds a pairing in the process that opened it, so this keeps one running:
//! `guesthouse-vm mcp-pair MACHINE SECONDS`. It says where the pairing stands, a line of JSON for
//! each change, and takes `accept`, `decline` or `close` on its input. Dropping the [`Pairing`]
//! closes its input, on which Guesthouse closes the pairing.
//!
//! Nothing here lets a device in. A device that asks waits until someone sends `accept`, and
//! whoever holds the `Pairing` must take that from a person, never from a model.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};

use crate::{BackendError, BackendResult};

const FIRST_WORD_WAIT: Duration = Duration::from_secs(20);
const VERB: &str = "mcp-pair";

/// A device that asked to pair and waits for an answer. Its `Debug` prints neither the name nor
/// the digits, which go to no log.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct Waiting {
    pub name: String,
    /// Six digits, which the device shows too, for the person to compare.
    pub code: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub seconds: u64,
}

impl std::fmt::Debug for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Waiting")
            .field("seconds", &self.seconds)
            .finish_non_exhaustive()
    }
}

/// Where a pairing stands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PairState {
    /// Pairing is open and no device has come yet.
    pub open: bool,
    pub waiting: Option<Waiting>,
    /// It is over, and why, in Guesthouse's word: `paired`, `declined`, `timeout`, `asked`.
    /// Anything else is what went wrong.
    pub ended: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Accept,
    Decline,
    Close,
}

impl Answer {
    fn word(self) -> &'static [u8] {
        match self {
            Self::Accept => b"accept\n",
            Self::Decline => b"decline\n",
            Self::Close => b"close\n",
        }
    }
}

#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    pairing: bool,
    #[serde(default)]
    pending: Option<Waiting>,
    #[serde(default)]
    closed_reason: Option<String>,
}

pub struct Pairing {
    state: watch::Receiver<PairState>,
    answers: mpsc::Sender<Answer>,
}

impl Pairing {
    /// Opens pairing for `machine` and returns once Guesthouse has said it is open.
    pub async fn open(vm_bin: Option<&Path>, machine: &str, seconds: u64) -> BackendResult<Self> {
        let vm_bin = vm_bin.ok_or_else(|| {
            BackendError::NotSupported(
                "pairing from here needs guesthouse-vm on this computer".into(),
            )
        })?;
        let mut child = Command::new(vm_bin)
            .arg(VERB)
            .arg(machine)
            .arg(seconds.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                BackendError::Transport(format!("spawn {} {VERB}: {e}", vm_bin.display()))
            })?;
        let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let (Some(mut stdin), Some(stdout), Some(mut stderr)) = pipes else {
            return Err(BackendError::Transport(format!(
                "{VERB} started without its pipes"
            )));
        };
        let (says, state) = watch::channel(PairState::default());
        let (answers, mut asked) = mpsc::channel::<Answer>(4);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            let mut stdin_open = true;
            let mut last_reason = None;
            loop {
                tokio::select! {
                    line = lines.next_line() => {
                        let Ok(Some(line)) = line else { break };
                        let Ok(read) = serde_json::from_str::<Line>(&line) else { continue };
                        last_reason = read.closed_reason;
                        let _ = says.send(PairState { open: read.pairing, waiting: read.pending, ended: None });
                    }
                    answer = asked.recv(), if stdin_open => match answer {
                        Some(answer) => {
                            let sent = stdin.write_all(answer.word()).await;
                            stdin_open = sent.is_ok() && stdin.flush().await.is_ok();
                        }
                        // Nobody holds the pairing any more: Guesthouse closes it when its input ends.
                        None => {
                            stdin_open = false;
                            let _ = stdin.shutdown().await;
                        }
                    },
                }
            }
            let mut said = String::new();
            let _ = stderr.read_to_string(&mut said).await;
            let _ = child.wait().await;
            let ended = last_reason.unwrap_or_else(|| why(&said));
            let _ = says.send(PairState {
                open: false,
                waiting: None,
                ended: Some(ended),
            });
        });
        let mut pairing = Self { state, answers };
        let first = tokio::time::timeout(FIRST_WORD_WAIT, pairing.state.changed()).await;
        match (first, pairing.now().ended) {
            (Ok(Ok(())), None) => Ok(pairing),
            (Ok(_), Some(said)) if said.contains(VERB) => Err(BackendError::NotSupported(
                "this Guesthouse cannot open pairing from here: a person opens it in the Guesthouse \
                 window (the machine's settings, Remote view)"
                    .into(),
            )),
            (Ok(_), Some(said)) => Err(BackendError::Provider(said)),
            _ => Err(BackendError::Timeout("Guesthouse did not say that pairing was open".into())),
        }
    }

    pub fn now(&self) -> PairState {
        self.state.borrow().clone()
    }

    /// Where the pairing stands, to wait on for a change. No change comes after it has ended.
    pub fn watch(&self) -> watch::Receiver<PairState> {
        self.state.clone()
    }

    pub async fn answer(&self, answer: Answer) {
        let _ = self.answers.send(answer).await;
    }
}

/// The first line Guesthouse wrote about what went wrong, which is the one written for a person.
fn why(said: &str) -> String {
    let line = said.lines().map(str::trim).find(|line| !line.is_empty());
    line.map_or_else(
        || "pairing ended without a word".to_owned(),
        |line| line.trim_start_matches("guesthouse-vm: ").to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_of_guesthouse_is_read_with_the_device_that_waits() {
        let line = r#"{"machine":"vm","state":"on","port":7795,"fingerprint":"ab","pairing":false,
            "pairing_until_ms":null,"viewer":null,"paired":null,"closed_reason":null,
            "pending":{"name":"phone","fingerprint":"cd","code":"123 456","seconds":58},"devices":[],"reason":null}"#;
        let read: Line = serde_json::from_str(line).unwrap();
        assert!(!read.pairing);
        let waiting = read.pending.unwrap();
        assert_eq!(
            (
                waiting.name.as_str(),
                waiting.code.as_str(),
                waiting.seconds
            ),
            ("phone", "123 456", 58)
        );
        assert_eq!(format!("{waiting:?}"), "Waiting { seconds: 58, .. }");
    }

    #[test]
    fn what_went_wrong_is_guesthouse_s_first_line() {
        assert_eq!(
            why("\nRemote view is off for 'vm'. A person turns it on.\nmore\n"),
            "Remote view is off for 'vm'. A person turns it on."
        );
        assert!(
            why("guesthouse-vm: there is no command called mcp-pair.\n\nusage: ...").contains(VERB)
        );
        assert_eq!(why(""), "pairing ended without a word");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_pairing_is_opened_answered_and_ended_through_the_program() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!("ruxn-pair-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let program = folder.join("guesthouse-vm");
        let script = "#!/bin/sh\n[ \"$1 $2 $3\" = 'mcp-pair vm 90' ] || { echo 'wrong words' >&2; exit 1; }\n\
            echo '{\"pairing\":true}'\n\
            echo '{\"pairing\":false,\"pending\":{\"name\":\"phone\",\"code\":\"123 456\"}}'\n\
            read word\n\
            echo \"{\\\"pairing\\\":false,\\\"closed_reason\\\":\\\"$word\\\"}\"\n";
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();

        let pairing = Pairing::open(Some(&program), "vm", 90).await.unwrap();
        let mut state = pairing.watch();
        while pairing.now().waiting.is_none() {
            state.changed().await.unwrap();
        }
        assert_eq!(pairing.now().waiting.unwrap().name, "phone");
        pairing.answer(Answer::Accept).await;
        while pairing.now().ended.is_none() {
            state.changed().await.unwrap();
        }
        assert_eq!(pairing.now().ended.as_deref(), Some("accept"));

        let refused = Pairing::open(Some(&program), "other", 90).await;
        assert!(matches!(refused, Err(BackendError::Provider(said)) if said == "wrong words"));
        let _ = std::fs::remove_dir_all(&folder);
    }
}
