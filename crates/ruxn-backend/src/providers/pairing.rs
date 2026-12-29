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

use crate::providers::guesthouse::IN_THE_LOG;
use crate::providers::guesthouse_windows::{WindowsGuesthouseProvider, WindowsShareInfo};
use crate::{BackendError, BackendResult};

const FIRST_WORD_WAIT: Duration = Duration::from_secs(20);
const WINDOWS_POLL_INTERVAL: Duration = Duration::from_millis(500);
const WINDOWS_MAX_POLL_ERRORS: u32 = 3;
const WINDOWS_DEADLINE_GRACE: Duration = Duration::from_secs(120);
const VERB: &str = "mcp-pair";
const NOT_FROM_HERE: &str = "this Guesthouse cannot open pairing from here: a person opens it in the \
Guesthouse window (the machine's settings, Remote view)";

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
            let ended = last_reason.unwrap_or_else(|| ended_without_a_reason(&said));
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
            (Ok(_), Some(said)) if said == NOT_FROM_HERE => Err(BackendError::NotSupported(said)),
            (Ok(_), Some(said)) => Err(BackendError::Provider(said)),
            _ => Err(BackendError::Timeout(
                "Guesthouse did not say that pairing was open".into(),
            )),
        }
    }

    /// Opens pairing for a Windows Guesthouse machine via its control pipe (`share` /
    /// `remote_view` / `pair_accept` / `pair_decline` / `pair_close`).
    pub async fn open_windows(
        provider: WindowsGuesthouseProvider,
        machine: String,
        seconds: u64,
    ) -> BackendResult<Self> {
        Self::open_windows_with_poll(provider, machine, seconds, WINDOWS_POLL_INTERVAL).await
    }

    async fn open_windows_with_poll(
        provider: WindowsGuesthouseProvider,
        machine: String,
        seconds: u64,
        poll_interval: Duration,
    ) -> BackendResult<Self> {
        let initial = provider.open_pairing(&machine, seconds).await?;
        if !initial.pairing && initial.pending.is_none() {
            let reason = initial
                .reason
                .or(initial.closed_reason)
                .unwrap_or_else(|| "pairing did not open".into());
            return Err(BackendError::Provider(reason));
        }
        let (says, state) = watch::channel(PairState {
            open: initial.pairing,
            waiting: initial.pending,
            ended: None,
        });
        let (answers, mut asked) = mpsc::channel::<Answer>(4);
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(seconds) + WINDOWS_DEADLINE_GRACE;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip the immediate first tick since we already have `initial`.
            ticker.tick().await;
            let mut consecutive_errors = 0u32;
            let ended = loop {
                tokio::select! {
                    answer = asked.recv() => match answer {
                        Some(Answer::Accept) => {
                            match provider.pair_accept(&machine).await {
                                Ok(info) => {
                                    consecutive_errors = 0;
                                    if let Some(done) = apply_windows_info(&says, info, "pairing ended without confirmation") {
                                        break done;
                                    }
                                }
                                Err(e) => break e.to_string(),
                            }
                        }
                        Some(Answer::Decline) => {
                            match provider.pair_decline(&machine).await {
                                Ok(info) => {
                                    consecutive_errors = 0;
                                    if let Some(done) = apply_windows_info(&says, info, "pairing ended without confirmation") {
                                        break done;
                                    }
                                }
                                Err(e) => break e.to_string(),
                            }
                        }
                        Some(Answer::Close) => {
                            match provider.pair_close(&machine).await {
                                Ok(info) => {
                                    let reason = info
                                        .closed_reason
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or_else(|| "asked".to_owned());
                                    break reason;
                                }
                                Err(e) => break e.to_string(),
                            }
                        }
                        None => {
                            let _ = provider.pair_close(&machine).await;
                            break "asked".to_owned();
                        }
                    },
                    _ = tokio::time::sleep_until(deadline) => {
                        let _ = provider.pair_close(&machine).await;
                        break "timeout".to_owned();
                    }
                    _ = ticker.tick() => {
                        match provider.remote_view(&machine).await {
                            Ok(info) => {
                                consecutive_errors = 0;
                                if let Some(done) = apply_windows_info(&says, info, "timeout") {
                                    break done;
                                }
                            }
                            Err(BackendError::Provider(msg)) => {
                                let _ = provider.pair_close(&machine).await;
                                break BackendError::Provider(msg).to_string();
                            }
                            Err(e) => {
                                consecutive_errors += 1;
                                if consecutive_errors >= WINDOWS_MAX_POLL_ERRORS {
                                    let _ = provider.pair_close(&machine).await;
                                    break e.to_string();
                                }
                            }
                        }
                    }
                }
            };
            let _ = says.send(PairState {
                open: false,
                waiting: None,
                ended: Some(ended),
            });
        });
        Ok(Self { state, answers })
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

fn apply_windows_info(
    says: &watch::Sender<PairState>,
    info: WindowsShareInfo,
    default_close: &str,
) -> Option<String> {
    if !info.pairing && info.pending.is_none() {
        return Some(
            info.closed_reason
                .filter(|s| !s.is_empty())
                .or_else(|| info.reason.filter(|s| !s.is_empty()))
                .unwrap_or_else(|| default_close.to_owned()),
        );
    }
    let next = PairState {
        open: info.pairing,
        waiting: info.pending,
        ended: None,
    };
    if *says.borrow() != next {
        let _ = says.send(next);
    }
    None
}

/// Why a pairing is over when Guesthouse gave no reason in its answers. What it wrote besides goes
/// to the log: it can name every machine, and this is told to the model.
fn ended_without_a_reason(wrote: &str) -> String {
    let line = wrote.lines().map(str::trim).find(|line| !line.is_empty());
    if line.is_some_and(|line| line.contains(&format!("no command called {VERB}"))) {
        return NOT_FROM_HERE.to_owned();
    }
    tracing::warn!("guesthouse-vm {VERB} ended: {wrote:?}");
    format!("Guesthouse ended the pairing. {IN_THE_LOG}")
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
    fn what_guesthouse_wrote_is_not_passed_on() {
        let said = "guesthouse-vm: There is no machine called x. The machines are lab (Lab).";
        assert!(!ended_without_a_reason(said).contains("lab"));
        let old = "guesthouse-vm: there is no command called mcp-pair.\n\nusage: ...";
        assert_eq!(ended_without_a_reason(old), NOT_FROM_HERE);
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
        assert!(
            matches!(refused, Err(BackendError::Provider(said)) if !said.contains("wrong words"))
        );
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn windows_pipe_pairing_opens_polls_pending_and_accepts() {
        use async_trait::async_trait;
        use serde_json::{Value, json};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Mutex;

        use crate::providers::guesthouse_windows::ControlPipeTransport;

        struct ScriptedPipe {
            polls: AtomicUsize,
            seen: Mutex<Vec<String>>,
        }

        #[async_trait]
        impl ControlPipeTransport for ScriptedPipe {
            fn pipe_label(&self) -> String {
                "scripted".into()
            }

            async fn ask(&self, request: Value) -> BackendResult<Value> {
                let ask = request["ask"].as_str().unwrap_or("").to_owned();
                self.seen.lock().await.push(ask.clone());
                Ok(match ask.as_str() {
                    "share" => json!({"answer": "share", "info": {"pairing": true}}),
                    "remote_view" => {
                        let n = self.polls.fetch_add(1, Ordering::Relaxed);
                        if n == 0 {
                            json!({"answer": "share", "info": {"pairing": true}})
                        } else {
                            json!({"answer": "share", "info": {
                                "pairing": false,
                                "pending": {"name": "Pixel", "fingerprint": "cd", "code": "654 321", "seconds": 59}
                            }})
                        }
                    }
                    "pair_accept" => {
                        json!({"answer": "share", "info": {"pairing": false, "closed_reason": "paired"}})
                    }
                    "pair_close" => {
                        json!({"answer": "share", "info": {"pairing": false, "closed_reason": "asked"}})
                    }
                    _ => json!({"answer": "refused", "reason": "unexpected"}),
                })
            }
        }

        let pipe = Arc::new(ScriptedPipe {
            polls: AtomicUsize::new(0),
            seen: Mutex::default(),
        });
        let provider = WindowsGuesthouseProvider::with_transport(pipe.clone());
        let pairing = Pairing::open_windows_with_poll(
            provider,
            "win11".into(),
            120,
            Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert!(pairing.now().open);
        let mut state = pairing.watch();
        while pairing.now().waiting.is_none() {
            state.changed().await.unwrap();
        }
        assert_eq!(pairing.now().waiting.unwrap().code, "654 321");
        pairing.answer(Answer::Accept).await;
        while pairing.now().ended.is_none() {
            state.changed().await.unwrap();
        }
        assert_eq!(pairing.now().ended.as_deref(), Some("paired"));
        let seen = pipe.seen.lock().await;
        assert!(seen.iter().any(|s| s == "share"));
        assert!(seen.iter().any(|s| s == "pair_accept"));
    }

    #[tokio::test]
    async fn windows_pipe_pairing_handles_async_accept_decline_close_drop_and_errors() {
        use async_trait::async_trait;
        use serde_json::{Value, json};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Mutex;

        use crate::providers::guesthouse_windows::ControlPipeTransport;

        type PipeHandler = Box<dyn Fn(&str, usize) -> BackendResult<Value> + Send + Sync>;

        struct QueuePipe {
            seen: Mutex<Vec<String>>,
            handler: PipeHandler,
            calls: AtomicUsize,
        }

        #[async_trait]
        impl ControlPipeTransport for QueuePipe {
            fn pipe_label(&self) -> String {
                "queue".into()
            }

            async fn ask(&self, request: Value) -> BackendResult<Value> {
                let ask = request["ask"].as_str().unwrap_or("").to_owned();
                self.seen.lock().await.push(ask.clone());
                let n = self.calls.fetch_add(1, Ordering::Relaxed);
                (self.handler)(&ask, n)
            }
        }

        // 1. Initial share that fails to open pairing returns Provider error.
        let closed_pipe = Arc::new(QueuePipe {
            seen: Mutex::default(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|_, _| {
                Ok(json!({
                    "answer": "share",
                    "info": {"pairing": false, "reason": "relay failed"}
                }))
            }),
        });
        let err = Pairing::open_windows_with_poll(
            WindowsGuesthouseProvider::with_transport(closed_pipe),
            "win11".into(),
            60,
            Duration::from_millis(10),
        )
        .await
        .err()
        .unwrap();
        assert!(err.to_string().contains("relay failed"), "{err}");

        // 2. Async accept (Phase::Accepted still shows pending, then next poll completes paired).
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_clone = polls.clone();
        let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accepted_clone = accepted.clone();
        let async_accept_pipe = Arc::new(QueuePipe {
            seen: Mutex::default(),
            calls: AtomicUsize::new(0),
            handler: Box::new(move |ask, _| match ask {
                "share" => Ok(json!({"answer": "share", "info": {"pairing": true}})),
                "pair_accept" => {
                    accepted_clone.store(true, Ordering::SeqCst);
                    Ok(json!({"answer": "share", "info": {
                        "pairing": false,
                        "pending": {"name": "Pixel", "fingerprint": "cd", "code": "654 321", "seconds": 58}
                    }}))
                }
                "remote_view" => {
                    if accepted_clone.load(Ordering::SeqCst) {
                        Ok(
                            json!({"answer": "share", "info": {"pairing": false, "closed_reason": "paired"}}),
                        )
                    } else if polls_clone.fetch_add(1, Ordering::Relaxed) == 0 {
                        // First poll hits a transient transport error; pairing must survive it.
                        Err(BackendError::Transport("busy".into()))
                    } else {
                        Ok(json!({"answer": "share", "info": {
                            "pairing": false,
                            "pending": {"name": "Pixel", "fingerprint": "cd", "code": "654 321", "seconds": 59}
                        }}))
                    }
                }
                _ => Ok(json!({"answer": "refused", "reason": "unexpected"})),
            }),
        });
        let pairing = Pairing::open_windows_with_poll(
            WindowsGuesthouseProvider::with_transport(async_accept_pipe),
            "win11".into(),
            60,
            Duration::from_millis(10),
        )
        .await
        .unwrap();
        let mut state = pairing.watch();
        while pairing.now().waiting.is_none() {
            state.changed().await.unwrap();
        }
        pairing.answer(Answer::Accept).await;
        while pairing.now().ended.is_none() {
            state.changed().await.unwrap();
        }
        assert_eq!(pairing.now().ended.as_deref(), Some("paired"));

        // 3. Missing closed_reason on pair_accept must not falsely report "paired".
        let ambiguous_accept_pipe = Arc::new(QueuePipe {
            seen: Mutex::default(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|ask, _| match ask {
                "share" => Ok(json!({"answer": "share", "info": {
                    "pairing": false,
                    "pending": {"name": "Pixel", "fingerprint": "cd", "code": "111 222", "seconds": 50}
                }})),
                "pair_accept" => Ok(json!({"answer": "share", "info": {"pairing": false}})),
                _ => Ok(json!({"answer": "share", "info": {"pairing": false}})),
            }),
        });
        let pairing = Pairing::open_windows_with_poll(
            WindowsGuesthouseProvider::with_transport(ambiguous_accept_pipe),
            "win11".into(),
            60,
            Duration::from_millis(50),
        )
        .await
        .unwrap();
        let mut state = pairing.watch();
        pairing.answer(Answer::Accept).await;
        while pairing.now().ended.is_none() {
            state.changed().await.unwrap();
        }
        assert_ne!(pairing.now().ended.as_deref(), Some("paired"));

        // 4. Decline and explicit Close.
        let decline_pipe = Arc::new(QueuePipe {
            seen: Mutex::default(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|ask, _| match ask {
                "share" => Ok(json!({"answer": "share", "info": {
                    "pairing": false,
                    "pending": {"name": "Pixel", "fingerprint": "cd", "code": "111 222", "seconds": 50}
                }})),
                "pair_decline" => Ok(
                    json!({"answer": "share", "info": {"pairing": false, "closed_reason": "declined"}}),
                ),
                _ => Ok(json!({"answer": "share", "info": {"pairing": false}})),
            }),
        });
        let pairing = Pairing::open_windows_with_poll(
            WindowsGuesthouseProvider::with_transport(decline_pipe.clone()),
            "win11".into(),
            60,
            Duration::from_millis(50),
        )
        .await
        .unwrap();
        let mut state = pairing.watch();
        pairing.answer(Answer::Decline).await;
        while pairing.now().ended.is_none() {
            state.changed().await.unwrap();
        }
        assert_eq!(pairing.now().ended.as_deref(), Some("declined"));
        assert!(
            decline_pipe
                .seen
                .lock()
                .await
                .iter()
                .any(|s| s == "pair_decline")
        );

        // 5. Persistent poll errors attempt pair_close before failing; Drop also calls pair_close.
        let failing_pipe = Arc::new(QueuePipe {
            seen: Mutex::default(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|ask, _| match ask {
                "share" => Ok(json!({"answer": "share", "info": {"pairing": true}})),
                "remote_view" => Err(BackendError::Transport("pipe disconnected".into())),
                "pair_close" => Ok(
                    json!({"answer": "share", "info": {"pairing": false, "closed_reason": "asked"}}),
                ),
                _ => Ok(json!({"answer": "refused", "reason": "unexpected"})),
            }),
        });
        let pairing = Pairing::open_windows_with_poll(
            WindowsGuesthouseProvider::with_transport(failing_pipe.clone()),
            "win11".into(),
            60,
            Duration::from_millis(10),
        )
        .await
        .unwrap();
        let mut state = pairing.watch();
        while pairing.now().ended.is_none() {
            state.changed().await.unwrap();
        }
        assert!(
            pairing
                .now()
                .ended
                .as_deref()
                .unwrap_or("")
                .contains("pipe disconnected")
        );
        assert!(
            failing_pipe
                .seen
                .lock()
                .await
                .iter()
                .any(|s| s == "pair_close")
        );

        let drop_pipe = Arc::new(QueuePipe {
            seen: Mutex::default(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|ask, _| match ask {
                "share" | "remote_view" => {
                    Ok(json!({"answer": "share", "info": {"pairing": true}}))
                }
                "pair_close" => Ok(
                    json!({"answer": "share", "info": {"pairing": false, "closed_reason": "asked"}}),
                ),
                _ => Ok(json!({"answer": "refused", "reason": "unexpected"})),
            }),
        });
        let pairing = Pairing::open_windows_with_poll(
            WindowsGuesthouseProvider::with_transport(drop_pipe.clone()),
            "win11".into(),
            60,
            Duration::from_millis(50),
        )
        .await
        .unwrap();
        let mut state = pairing.watch();
        drop(pairing);
        while state.borrow().ended.is_none() {
            state.changed().await.unwrap();
        }
        assert!(
            drop_pipe
                .seen
                .lock()
                .await
                .iter()
                .any(|s| s == "pair_close")
        );
    }
}
