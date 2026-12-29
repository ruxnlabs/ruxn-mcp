//! Short-lived `guesthouse-vm mcp-agent <machine_id>` subprocess runner for guest `exec` and `cp`.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use base64::Engine;
use ruxn_api::{
    CpDirection, CpRequest, CpResponse, DEFAULT_CP_TIMEOUT_MS, DEFAULT_EXEC_TIMEOUT_MS,
    ExecRedactor, ExecRequest, ExecResponse, MCP_STREAM_LIMIT, decode_exec_stdin,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, Command};
use tokio::time::Instant;

use crate::providers::guesthouse::IN_THE_LOG;
use crate::{BackendError, BackendResult};

/// How much longer than the request may take the whole call to `guesthouse-vm` may, from its start on: the program's
/// start, [`WRITE_TIMEOUT`] and [`ANSWER_AFTER_TIME`]. The wait for the guest's agent is part of the request's time.
/// On macOS, `exec` starts its guest timer only after `OPEN` (adding connect + cancel grace), so allow 20 s.
#[cfg(target_os = "macos")]
pub const DEFAULT_OUTER_GRACE: Duration = Duration::from_secs(20);
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_OUTER_GRACE: Duration = Duration::from_secs(15);
pub const DEFAULT_CANCEL_GRACE: Duration = Duration::from_secs(4);
pub const DEFAULT_UPLOAD_CANCEL_GRACE: Duration = Duration::from_secs(9);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Once the time is up, the longest that `guesthouse-vm` waits for the guest to say so, and then for it to confirm
/// a CANCEL.
#[cfg(test)]
const ANSWER_AFTER_TIME: Duration = Duration::from_secs(8);
const REAP_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(unix)]
const SIGTERM_GRACE: Duration = Duration::from_millis(500);
const POST_CLOSE_DROP_WAIT: Duration = Duration::from_millis(500);
const MAX_AGENT_STDIN_BYTES: usize = 256 * 1024;
const MAX_AGENT_STDOUT_BYTES: usize = 512 * 1024;
const MAX_STDERR_BYTES: usize = 16 * 1024;
/// What an mcp-agent says that doesn't know a field, before it does anything. It says so of any field.
const UNKNOWN_FIELD: &str = "The request has a field that its op doesn't take.";

pub async fn run_exec(
    vm_bin: &Path,
    vm_id: &str,
    req: &ExecRequest,
) -> BackendResult<ExecResponse> {
    run_exec_with_grace(
        vm_bin,
        vm_id,
        req,
        DEFAULT_OUTER_GRACE,
        DEFAULT_CANCEL_GRACE,
    )
    .await
}

pub async fn run_exec_with_grace(
    vm_bin: &Path,
    vm_id: &str,
    req: &ExecRequest,
    outer_grace: Duration,
    cancel_grace: Duration,
) -> BackendResult<ExecResponse> {
    let stdin_bytes = decode_exec_stdin(req)?;
    let stdin_b64 = stdin_bytes
        .as_deref()
        .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes));
    let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_EXEC_TIMEOUT_MS);
    let mut payload = json!({
        "op": "exec",
        "command": req.command,
        "args": req.args,
        "cwd": req.cwd,
        "env": req.env,
        "admin": req.admin,
        "timeout_ms": timeout_ms,
    });
    // Only where they are asked for, as an older mcp-agent refuses what it doesn't know.
    let mut asked_new: Vec<&str> = Vec::new();
    if req.desktop {
        payload["desktop"] = json!(true);
        asked_new.push("desktop");
    }
    if let Some(wait_ms) = req.wait_ms {
        payload["wait_ms"] = json!(wait_ms);
        asked_new.push("wait_ms");
    }
    if let Some(encoded) = stdin_b64.as_deref() {
        payload["stdin_base64"] = json!(encoded);
        asked_new.push("stdin");
    }
    let redactor = ExecRedactor::from_request(req);
    let resp: ExecResponse = run_agent_call(
        vm_bin,
        vm_id,
        &payload,
        timeout_ms.saturating_add(req.wait_ms.unwrap_or(0)),
        outer_grace,
        cancel_grace,
        &redactor,
    )
    .await
    .map_err(|e| too_old_for(e, &asked_new, "run"))?;
    Ok(normalize_exec_response_for(resp, &redactor))
}

pub async fn run_cp(vm_bin: &Path, vm_id: &str, req: &CpRequest) -> BackendResult<CpResponse> {
    let cancel_grace = match req.direction {
        CpDirection::Upload => DEFAULT_UPLOAD_CANCEL_GRACE,
        CpDirection::Download => DEFAULT_CANCEL_GRACE,
    };
    run_cp_with_grace(vm_bin, vm_id, req, DEFAULT_OUTER_GRACE, cancel_grace).await
}

pub async fn run_cp_with_grace(
    vm_bin: &Path,
    vm_id: &str,
    req: &CpRequest,
    outer_grace: Duration,
    cancel_grace: Duration,
) -> BackendResult<CpResponse> {
    let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_CP_TIMEOUT_MS);
    let op = match req.direction {
        CpDirection::Upload => "cp_in",
        CpDirection::Download => "cp_out",
    };
    let mut payload = json!({
        "op": op,
        "folder": req.folder,
        "host_path": req.host_path,
        "guest_path": req.guest_path,
        "timeout_ms": timeout_ms,
    });
    let mut asked_new: Vec<&str> = Vec::new();
    if req.recursive {
        payload["recursive"] = json!(true);
        asked_new.push("recursive");
    }
    if let Some(wait_ms) = req.wait_ms {
        payload["wait_ms"] = json!(wait_ms);
        asked_new.push("wait_ms");
    }
    let cp_redactor = ExecRedactor::for_cp();
    let mut resp: CpResponse = run_agent_call(
        vm_bin,
        vm_id,
        &payload,
        timeout_ms.saturating_add(req.wait_ms.unwrap_or(0)),
        outer_grace,
        cancel_grace,
        &cp_redactor,
    )
    .await
    .map_err(|e| too_old_for(e, &asked_new, "copied"))?;
    ruxn_api::validate_cp_response(&resp).map_err(|e| BackendError::Transport(e.to_string()))?;
    ruxn_api::sanitize_cp_response(&mut resp);
    Ok(resp)
}

/// An older mcp-agent refuses a request with fields it does not know before doing anything.
/// The caller is told which feature requires an upgrade rather than seeing a generic argument error.
fn too_old_for(error: BackendError, asked_new: &[&str], verb: &str) -> BackendError {
    match error {
        BackendError::InvalidInput(said) if !asked_new.is_empty() && said == UNKNOWN_FIELD => {
            let (fields, pronoun) = match asked_new {
                [only] => (format!("'{only}'"), "it"),
                [first, second] => (format!("'{first}' or '{second}'"), "them"),
                many => {
                    let head = many[..many.len() - 1]
                        .iter()
                        .map(|f| format!("'{f}'"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let last = many[many.len() - 1];
                    (format!("{head} or '{last}'"), "them")
                }
            };
            BackendError::NotSupported(format!(
                "this guesthouse-vm does not know {fields} yet, so nothing was {verb}; upgrade Guesthouse to use {pronoun}"
            ))
        }
        other => other,
    }
}

pub(crate) fn normalize_exec_response_for(
    mut resp: ExecResponse,
    redactor: &ExecRedactor,
) -> ExecResponse {
    if resp.error.is_some() {
        resp.exit_code = None;
    }
    redactor.redact_exec_response(&mut resp);
    if truncate_utf8_in_place(&mut resp.stdout, MCP_STREAM_LIMIT) {
        resp.truncated = true;
    }
    if truncate_utf8_in_place(&mut resp.stderr, MCP_STREAM_LIMIT) {
        resp.truncated = true;
    }
    resp
}

#[cfg(test)]
pub(crate) fn normalize_exec_response(resp: ExecResponse) -> ExecResponse {
    normalize_exec_response_for(resp, &ExecRedactor::empty())
}

fn truncate_utf8_in_place(s: &mut String, limit: usize) -> bool {
    if s.len() <= limit {
        return false;
    }
    let mut end = limit;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    true
}

enum BoundedReadError {
    Exceeded(usize),
    Io(std::io::Error),
}

async fn read_bounded_line_into<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    limit: usize,
) -> Result<bool, BoundedReadError> {
    loop {
        if buf.len() > limit {
            return Err(BoundedReadError::Exceeded(limit));
        }
        if buf.ends_with(b"\n") {
            return Ok(true);
        }
        let remaining = (limit + 1).saturating_sub(buf.len());
        let n = reader
            .take(remaining as u64)
            .read_until(b'\n', buf)
            .await
            .map_err(BoundedReadError::Io)?;
        if n == 0 {
            return Ok(!buf.is_empty());
        }
        if buf.len() > limit {
            return Err(BoundedReadError::Exceeded(limit));
        }
        if buf.ends_with(b"\n") {
            return Ok(true);
        }
    }
}

async fn collect_bounded_stderr(mut stderr: ChildStderr, limit: usize) -> (String, bool) {
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut scratch = [0u8; 4096];
    loop {
        match stderr.read(&mut scratch).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(captured.len());
                if remaining == 0 {
                    truncated = true;
                } else {
                    if n > remaining {
                        truncated = true;
                    }
                    let take = n.min(remaining);
                    captured.extend_from_slice(&scratch[..take]);
                }
            }
        }
    }
    (String::from_utf8_lossy(&captured).into_owned(), truncated)
}

struct StderrGuard(Option<tokio::task::JoinHandle<(String, bool)>>);

impl StderrGuard {
    async fn finish(mut self) -> (String, bool) {
        let Some(mut handle) = self.0.take() else {
            return (String::new(), false);
        };
        match tokio::time::timeout(Duration::from_millis(500), &mut handle).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => (String::new(), false),
            Err(_) => {
                handle.abort();
                (String::new(), false)
            }
        }
    }
}

impl Drop for StderrGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

async fn kill_and_reap(child: &mut Child) -> bool {
    let _ = child.start_kill();
    matches!(
        tokio::time::timeout(REAP_TIMEOUT, child.wait()).await,
        Ok(Ok(_))
    )
}

#[cfg(unix)]
fn send_sigterm(child: &Child) {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGTERM: i32 = 15;
    if let Some(pid) = child
        .id()
        .and_then(|p| i32::try_from(p).ok())
        .filter(|&p| p > 0)
    {
        // SAFETY: POSIX `kill(pid, SIGTERM)` targets our own live child process PID (> 0).
        unsafe {
            let _ = kill(pid, SIGTERM);
        }
    }
}

async fn terminate_and_reap(child: &mut Child) -> bool {
    #[cfg(unix)]
    {
        send_sigterm(child);
        if matches!(
            tokio::time::timeout(SIGTERM_GRACE, child.wait()).await,
            Ok(Ok(_))
        ) {
            return true;
        }
    }
    kill_and_reap(child).await
}

struct AgentChildGuard {
    stdin: Option<ChildStdin>,
    child: Option<Child>,
    drop_grace: Duration,
    cancel_deadline: Option<Instant>,
}

impl AgentChildGuard {
    fn new(stdin: ChildStdin, child: Child, drop_grace: Duration) -> Self {
        Self {
            stdin: Some(stdin),
            child: Some(child),
            drop_grace,
            cancel_deadline: None,
        }
    }

    fn stdin_mut(&mut self) -> Option<&mut ChildStdin> {
        self.stdin.as_mut()
    }

    fn close_stdin(&mut self) {
        drop(self.stdin.take());
    }

    async fn shutdown_stdin(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            self.cancel_deadline = Some(Instant::now() + self.drop_grace);
            let _ = stdin.shutdown().await;
            drop(stdin);
        }
    }

    async fn kill_and_reap(&mut self) {
        self.close_stdin();
        let reaped = match self.child.as_mut() {
            Some(child) => kill_and_reap(child).await,
            None => return,
        };
        if reaped {
            self.child = None;
        }
    }

    async fn terminate_and_reap(&mut self) {
        self.close_stdin();
        let reaped = match self.child.as_mut() {
            Some(child) => terminate_and_reap(child).await,
            None => return,
        };
        if reaped {
            self.child = None;
        }
    }

    async fn wait_or_kill_and_reap(&mut self, grace: Duration) {
        self.close_stdin();
        let reaped = match self.child.as_mut() {
            Some(child) => match tokio::time::timeout(grace, child.wait()).await {
                Ok(Ok(_)) => true,
                _ => terminate_and_reap(child).await,
            },
            None => return,
        };
        if reaped {
            self.child = None;
        }
    }
}

impl Drop for AgentChildGuard {
    fn drop(&mut self) {
        let stdin_was_open = self.stdin.take().is_some();
        let Some(mut child) = self.child.take() else {
            return;
        };
        let drop_deadline = if stdin_was_open {
            Instant::now() + self.drop_grace
        } else if let Some(deadline) = self.cancel_deadline {
            deadline
        } else {
            Instant::now() + POST_CLOSE_DROP_WAIT
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                match tokio::time::timeout_at(drop_deadline, child.wait()).await {
                    Ok(Ok(_)) => {}
                    _ => {
                        let _ = terminate_and_reap(&mut child).await;
                    }
                }
            });
        } else {
            let _ = child.start_kill();
        }
    }
}

pub(crate) fn agent_outer_deadline(timeout_ms: u64, outer_grace: Duration) -> Duration {
    Duration::from_millis(timeout_ms).saturating_add(outer_grace)
}

async fn run_agent_call<T: DeserializeOwned>(
    vm_bin: &Path,
    vm_id: &str,
    payload: &Value,
    timeout_ms: u64,
    outer_grace: Duration,
    cancel_grace: Duration,
    redactor: &ExecRedactor,
) -> BackendResult<T> {
    let outer_deadline = agent_outer_deadline(timeout_ms, outer_grace);
    let until = Instant::now() + outer_deadline;
    let mut line = serde_json::to_vec(payload)
        .map_err(|_| BackendError::InvalidInput("failed to serialize mcp-agent request".into()))?;
    line.push(b'\n');
    if line.len() > MAX_AGENT_STDIN_BYTES {
        return Err(BackendError::InvalidInput(format!(
            "mcp-agent request exceeds {MAX_AGENT_STDIN_BYTES} bytes"
        )));
    }

    let mut child = Command::new(vm_bin)
        .arg("mcp-agent")
        .arg(vm_id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            tracing::warn!("spawn {} mcp-agent: {e}", vm_bin.display());
            if redactor.is_restricted() {
                let msg = if redactor.is_path_redacted() {
                    "spawn guesthouse-vm mcp-agent failed during copy (<redacted>)"
                } else {
                    "spawn guesthouse-vm mcp-agent failed during exec (<redacted>)"
                };
                BackendError::Transport(msg.into())
            } else {
                BackendError::Transport(format!(
                    "failed to start guesthouse-vm mcp-agent. {IN_THE_LOG}"
                ))
            }
        })?;

    let Some(stdin) = child.stdin.take() else {
        let _ = kill_and_reap(&mut child).await;
        return Err(BackendError::Transport("missing mcp-agent stdin".into()));
    };
    let Some(stdout) = child.stdout.take() else {
        drop(stdin);
        let _ = kill_and_reap(&mut child).await;
        return Err(BackendError::Transport("missing mcp-agent stdout".into()));
    };
    let Some(stderr) = child.stderr.take() else {
        drop(stdin);
        drop(stdout);
        let _ = kill_and_reap(&mut child).await;
        return Err(BackendError::Transport("missing mcp-agent stderr".into()));
    };

    let mut child_guard = AgentChildGuard::new(stdin, child, cancel_grace);
    let stderr_guard = StderrGuard(Some(tokio::spawn(collect_bounded_stderr(
        stderr,
        MAX_STDERR_BYTES,
    ))));
    let mut stdout_reader = BufReader::new(stdout);
    let mut stdout_buf = Vec::new();

    let write_until = until.min(Instant::now() + WRITE_TIMEOUT);
    let write_res = tokio::time::timeout_at(write_until, async {
        let stdin_ref = child_guard.stdin_mut().expect("stdin just taken");
        stdin_ref.write_all(&line).await?;
        stdin_ref.flush().await
    })
    .await;

    let write_err = match write_res {
        Ok(Ok(())) => None,
        Ok(Err(e)) => {
            child_guard.close_stdin();
            Some(e)
        }
        Err(_) => {
            child_guard.terminate_and_reap().await;
            return Err(BackendError::Timeout(
                "mcp-agent request write timed out".into(),
            ));
        }
    };

    if let Some(err) = write_err {
        let read_after_write = tokio::time::timeout(
            Duration::from_secs(2),
            read_bounded_line_into(&mut stdout_reader, &mut stdout_buf, MAX_AGENT_STDOUT_BYTES),
        )
        .await;
        child_guard
            .wait_or_kill_and_reap(Duration::from_millis(500))
            .await;
        let (stderr_text, stderr_truncated) = stderr_guard.finish().await;
        if let Ok(Ok(true)) = read_after_write
            && let Ok(text) = std::str::from_utf8(&stdout_buf)
            && !text.trim().is_empty()
            && let Ok(val) = serde_json::from_str::<Value>(text.trim())
        {
            return parse_agent_envelope(val, redactor);
        }
        if is_unsupported_mcp_agent(&stderr_text) {
            return Err(unsupported_error());
        }
        if let Some(err) =
            provider_error_from_agent_stderr(&stderr_text, stderr_truncated, redactor)
        {
            return Err(err);
        }
        let write_fallback = if redactor.is_path_redacted() {
            "write to mcp-agent failed during copy (<redacted>)"
        } else {
            "write to mcp-agent failed during exec (<redacted>)"
        };
        return Err(BackendError::Transport(redactor.sanitize_peer_error(
            &format!("write to mcp-agent: {err}"),
            write_fallback,
        )));
    }

    let read_res = tokio::time::timeout_at(
        until,
        read_bounded_line_into(&mut stdout_reader, &mut stdout_buf, MAX_AGENT_STDOUT_BYTES),
    )
    .await;

    match read_res {
        Ok(Ok(true)) => {
            child_guard
                .wait_or_kill_and_reap(Duration::from_millis(200))
                .await;
        }
        Ok(Ok(false)) => {
            child_guard
                .wait_or_kill_and_reap(Duration::from_millis(500))
                .await;
            let (stderr_text, stderr_truncated) = stderr_guard.finish().await;
            return Err(classify_empty_stdout(
                &stderr_text,
                stderr_truncated,
                redactor,
            ));
        }
        Ok(Err(BoundedReadError::Exceeded(limit))) => {
            child_guard.kill_and_reap().await;
            return Err(BackendError::Transport(format!(
                "mcp-agent response exceeded {limit} bytes"
            )));
        }
        Ok(Err(BoundedReadError::Io(e))) => {
            child_guard.kill_and_reap().await;
            let read_fallback = if redactor.is_path_redacted() {
                "read from mcp-agent failed during copy (<redacted>)"
            } else {
                "read from mcp-agent failed during exec (<redacted>)"
            };
            return Err(BackendError::Transport(redactor.sanitize_peer_error(
                &format!("read from mcp-agent: {e}"),
                read_fallback,
            )));
        }
        Err(_) => {
            child_guard.shutdown_stdin().await;
            match tokio::time::timeout(
                cancel_grace,
                read_bounded_line_into(&mut stdout_reader, &mut stdout_buf, MAX_AGENT_STDOUT_BYTES),
            )
            .await
            {
                Ok(Ok(true)) => {
                    child_guard
                        .wait_or_kill_and_reap(Duration::from_millis(200))
                        .await;
                }
                Ok(Err(BoundedReadError::Exceeded(limit))) => {
                    child_guard.kill_and_reap().await;
                    return Err(BackendError::Transport(format!(
                        "mcp-agent response exceeded {limit} bytes"
                    )));
                }
                _ => {
                    child_guard.terminate_and_reap().await;
                    return Err(BackendError::Timeout(format!(
                        "mcp-agent timed out after {} ms",
                        outer_deadline.as_millis()
                    )));
                }
            }
        }
    }

    let raw_line = String::from_utf8(stdout_buf)
        .map_err(|_| BackendError::Transport("mcp-agent emitted invalid UTF-8".into()))?;
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        let (stderr_text, stderr_truncated) = stderr_guard.finish().await;
        return Err(classify_empty_stdout(
            &stderr_text,
            stderr_truncated,
            redactor,
        ));
    }

    let val: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            let (stderr_text, _) = stderr_guard.finish().await;
            if is_unsupported_mcp_agent(&stderr_text) || is_unsupported_mcp_agent(trimmed) {
                return Err(unsupported_error());
            }
            return Err(BackendError::Transport(redactor.sanitize_decode_error(
                &format!("invalid JSON from mcp-agent: {e}"),
                if redactor.is_path_redacted() {
                    "invalid JSON from mcp-agent during copy (<redacted>)"
                } else {
                    "invalid JSON from mcp-agent during exec (<redacted>)"
                },
            )));
        }
    };

    parse_agent_envelope(val, redactor)
}

fn parse_agent_envelope<T: DeserializeOwned>(
    val: Value,
    redactor: &ExecRedactor,
) -> BackendResult<T> {
    let Some(ok) = val.get("ok").and_then(Value::as_bool) else {
        return Err(BackendError::Transport(
            "mcp-agent response missing boolean 'ok' field".into(),
        ));
    };
    if ok {
        let result = val.get("result").cloned().ok_or_else(|| {
            BackendError::Transport("mcp-agent success response missing 'result' field".into())
        })?;
        return serde_json::from_value::<T>(result).map_err(|e| {
            BackendError::Transport(redactor.sanitize_decode_error(
                &format!("decode mcp-agent result: {e}"),
                if redactor.is_path_redacted() {
                    "failed to decode mcp-agent result during copy (<redacted>)"
                } else {
                    "failed to decode mcp-agent result during exec (<redacted>)"
                },
            ))
        });
    }

    let code = val.get("code").and_then(Value::as_str).unwrap_or("error");
    let raw_msg = val
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("mcp-agent request failed");
    // Static refusal text for unknown fields contains no user data; keep it intact for `too_old_for`
    // even if a secret or stdin value happens to share a short English word like "field".
    if code == "invalid_argument" && raw_msg == UNKNOWN_FIELD {
        return Err(BackendError::InvalidInput(UNKNOWN_FIELD.into()));
    }
    let msg = if redactor.is_path_redacted() {
        let base = match code {
            "permission_denied" => "mcp-agent denied copy (<redacted>).",
            "size_limit_exceeded" => "mcp-agent rejected copy size limit (<redacted>).",
            "invalid_argument" => "mcp-agent rejected copy arguments (<redacted>).",
            "not_found" => "mcp-agent copy target not found (<redacted>).",
            "unsupported" => "mcp-agent does not support copy (<redacted>).",
            _ => "mcp-agent failed during copy (<redacted>).",
        };
        let fallback = format!("{base} {IN_THE_LOG}");
        let sanitized = redactor.sanitize_peer_error(raw_msg, &fallback);
        if sanitized == fallback {
            tracing::warn!("guesthouse-vm mcp-agent error ({code}): {raw_msg:?}");
        }
        sanitized
    } else if redactor.is_restricted() {
        let redacted_fallback = match code {
            "permission_denied" => "mcp-agent denied exec (<redacted>)",
            "size_limit_exceeded" => "mcp-agent rejected exec size limit (<redacted>)",
            "invalid_argument" => "mcp-agent rejected exec arguments (<redacted>)",
            "not_found" => "mcp-agent target not found (<redacted>)",
            "unsupported" => "mcp-agent does not support exec (<redacted>)",
            _ => "mcp-agent failed during exec (<redacted>)",
        };
        redactor.sanitize_peer_error(raw_msg, redacted_fallback)
    } else if contains_host_path(raw_msg) {
        tracing::warn!("guesthouse-vm mcp-agent error ({code}): {raw_msg:?}");
        generic_agent_error_message(code)
    } else {
        raw_msg.to_owned()
    };
    Err(match code {
        "permission_denied" => BackendError::Forbidden(msg),
        "invalid_argument" | "size_limit_exceeded" => BackendError::InvalidInput(msg),
        "not_found" => BackendError::NotFound(msg),
        "unsupported" => BackendError::NotSupported(msg),
        _ => BackendError::Provider(msg),
    })
}

fn generic_agent_error_message(code: &str) -> String {
    let summary = match code {
        "permission_denied" => "permission denied by guesthouse-vm mcp-agent.",
        "invalid_argument" | "size_limit_exceeded" => {
            "request rejected by guesthouse-vm mcp-agent."
        }
        "not_found" => "requested resource was not found by guesthouse-vm mcp-agent.",
        "unsupported" => "operation is not supported by guesthouse-vm mcp-agent.",
        _ => "guesthouse-vm mcp-agent failed.",
    };
    format!("{summary} {IN_THE_LOG}")
}

fn contains_host_path(text: &str) -> bool {
    if text.contains("~/") || text.contains("../") || text.contains('\\') {
        return true;
    }
    let bytes = text.as_bytes();
    // Windows drive prefix: e.g. `C:/...` or `C:\...`
    if bytes
        .windows(3)
        .any(|w| w[0].is_ascii_alphabetic() && w[1] == b':' && (w[2] == b'\\' || w[2] == b'/'))
    {
        return true;
    }
    // Any Unix absolute path token (including quoted/Unicode-quoted, key=value, non-ASCII,
    // tilde-user, or attached short CLI flags such as `tar -C/srv/acme/run`), while allowing
    // English slash pairs like `exec/cp`, `read/write`, `-h/--help`, or relative NFD paths.
    let is_token_delim = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '=' | ':'
                    | ','
                    | ';'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '\''
                    | '"'
                    | '`'
                    | '\u{2018}'..='\u{201F}'
                    | '\u{00AB}'
                    | '\u{00BB}'
                    | '\u{2039}'
                    | '\u{203A}'
                    | '\u{300C}'..='\u{3011}'
                    | '\u{FF02}'
                    | '\u{FF07}'
            )
    };
    let mut prev: Option<char> = None;
    let mut token_start: usize = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if is_token_delim(ch) {
            token_start = idx + ch.len_utf8();
            prev = Some(ch);
            continue;
        }
        if ch == '/' {
            let prev_is_delim = prev.is_none_or(|p| !p.is_alphanumeric());
            let next_char = chars.peek().map(|&(_, n)| n);
            let next_is_path = next_char.is_some_and(|n| {
                !n.is_whitespace()
                    && !matches!(
                        n,
                        '\'' | '"'
                            | '`'
                            | ')'
                            | ']'
                            | '}'
                            | '>'
                            | ','
                            | ';'
                            | '\u{2019}'
                            | '\u{201D}'
                            | '\u{00BB}'
                            | '\u{203A}'
                    )
            });
            if next_is_path {
                if prev_is_delim {
                    return true;
                }
                let tok_prefix = &text[token_start..idx];
                if let Some(user) = tok_prefix.strip_prefix('~')
                    && user
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphabetic() || c == '_')
                    && user.chars().all(|c| {
                        c.is_alphanumeric()
                            || matches!(c, '_' | '-' | '.')
                            || ruxn_api::is_combining_mark(c)
                    })
                {
                    return true;
                }
                if let Some(flag_body) = tok_prefix.strip_prefix('-')
                    && flag_body
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphabetic)
                    && flag_body.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    // Only exempt clear CLI option pairs like `-h/--help` or `-q/-v`
                    // (single-letter short flag + pure option word with no `/`, `=`, `,`, `:`).
                    let rest = &text[idx + 1..];
                    let rest_word_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                    let opt = rest[..rest_word_end].trim_end_matches(|c: char| {
                        matches!(
                            c,
                            '\'' | '"'
                                | '`'
                                | ')'
                                | ']'
                                | '}'
                                | '>'
                                | ','
                                | ';'
                                | '.'
                                | ':'
                                | '\u{2019}'
                                | '\u{201D}'
                                | '\u{00BB}'
                                | '\u{203A}'
                        )
                    });
                    let is_short_opt = opt.len() == 2
                        && opt.starts_with('-')
                        && opt.as_bytes()[1].is_ascii_alphabetic();
                    let is_long_opt = opt.strip_prefix("--").is_some_and(|long| {
                        long.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                            && long.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    });
                    if !(flag_body.len() == 1 && (is_short_opt || is_long_opt)) {
                        return true;
                    }
                }
            }
        }
        if !ruxn_api::is_combining_mark(ch) {
            prev = Some(ch);
        }
    }
    false
}

fn classify_empty_stdout(
    stderr: &str,
    stderr_truncated: bool,
    redactor: &ExecRedactor,
) -> BackendError {
    if is_unsupported_mcp_agent(stderr) {
        return unsupported_error();
    }
    if let Some(err) = provider_error_from_agent_stderr(stderr, stderr_truncated, redactor) {
        return err;
    }
    BackendError::Transport("mcp-agent exited without output".into())
}

fn provider_error_from_agent_stderr(
    stderr: &str,
    stderr_truncated: bool,
    redactor: &ExecRedactor,
) -> Option<BackendError> {
    if stderr_truncated && redactor.is_restricted() {
        if redactor.has_secrets() {
            tracing::warn!("guesthouse-vm mcp-agent failed (stderr truncated; suppressed)");
            return Some(BackendError::Provider(
                "mcp-agent failed (stderr truncated) (<redacted>)".into(),
            ));
        }
        tracing::warn!(
            "guesthouse-vm mcp-agent failed (stderr truncated): {:?}",
            stderr.trim()
        );
        return Some(BackendError::Provider(if redactor.is_path_redacted() {
            format!("mcp-agent failed during copy (stderr truncated) (<redacted>). {IN_THE_LOG}")
        } else {
            format!("mcp-agent failed (stderr truncated) (<redacted>). {IN_THE_LOG}")
        }));
    }
    if redactor.is_path_redacted() {
        let detail = first_non_empty_line(stderr)?;
        tracing::warn!("guesthouse-vm mcp-agent failed: {:?}", stderr.trim());
        let lower = detail.to_ascii_lowercase();
        if let Some(safe) = allowlisted_agent_stderr(&lower) {
            return Some(BackendError::Provider(format!("mcp-agent: {safe}")));
        }
        if let Some(safe) = ruxn_api::known_safe_peer_diagnostic(detail) {
            return Some(BackendError::Provider(safe.to_owned()));
        }
        return Some(BackendError::Provider(format!(
            "mcp-agent failed during copy (<redacted>). {IN_THE_LOG}"
        )));
    }
    if redactor.is_restricted() {
        let detail = first_non_empty_line(stderr)?;
        if redactor.has_secrets() {
            tracing::warn!("guesthouse-vm mcp-agent failed (stderr suppressed)");
        } else {
            tracing::warn!("guesthouse-vm mcp-agent failed: {:?}", stderr.trim());
        }
        return Some(BackendError::Provider(redactor.sanitize_peer_error(
            detail,
            "mcp-agent failed during exec (<redacted>)",
        )));
    }
    provider_error_from_stderr(stderr, &[])
}

fn provider_error_from_stderr(stderr: &str, secrets: &[&str]) -> Option<BackendError> {
    let detail = first_non_empty_line(stderr)?;
    let redacted_full = ruxn_api::scrub_explicit_secrets(stderr.trim(), secrets);
    tracing::warn!("guesthouse-vm mcp-agent failed: {redacted_full:?}");
    let lower = detail.to_ascii_lowercase();
    if let Some(safe) = allowlisted_agent_stderr(&lower) {
        Some(BackendError::Provider(format!("mcp-agent: {safe}")))
    } else {
        Some(BackendError::Provider(format!(
            "guesthouse-vm mcp-agent failed. {IN_THE_LOG}"
        )))
    }
}

fn allowlisted_agent_stderr(lower_line: &str) -> Option<&'static str> {
    let trimmed = lower_line.trim();
    let rest = trimmed
        .strip_prefix("guesthouse-vm: mcp-agent:")
        .or_else(|| trimmed.strip_prefix("error: mcp-agent:"))
        .or_else(|| trimmed.strip_prefix("mcp-agent:"))?
        .trim();
    match rest {
        "invalid timeout" => Some("invalid timeout"),
        "invalid request" => Some("invalid request"),
        "request too large" => Some("request too large"),
        "failed to connect to guest socket" => Some("failed to connect to guest socket"),
        _ => None,
    }
}

fn unsupported_error() -> BackendError {
    BackendError::NotSupported(
        "this guesthouse-vm binary does not support 'mcp-agent'; upgrade Guesthouse to use exec/cp"
            .into(),
    )
}

fn first_non_empty_line(s: &str) -> Option<&str> {
    s.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.trim_start_matches("guesthouse-vm: "))
}

fn has_mcp_agent_runtime_prefix(lower: &str) -> bool {
    lower.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("mcp-agent:")
            || trimmed.starts_with("guesthouse-vm: mcp-agent:")
            || trimmed.starts_with("error: mcp-agent:")
    })
}

fn is_unsupported_mcp_agent(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if has_mcp_agent_runtime_prefix(&lower) {
        return false;
    }
    lower.contains("has no command mcp-agent")
        || lower.contains("no command called mcp-agent")
        || lower.contains("no such command")
        || lower.contains("unknown command")
        || lower.contains("unknown subcommand")
        || lower.contains("unrecognized subcommand")
        || lower.contains("unrecognized command")
        || lower.contains("invalid subcommand")
        || (lower.contains("usage:") && !lower.contains("usage: guesthouse-vm mcp-agent"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruxn_api::ExecErrorKind;

    #[test]
    fn normalizes_exec_response_error_invariant_and_stream_limit() {
        let mut big = "a".repeat(MCP_STREAM_LIMIT);
        big.push('\u{00e9}'); // 2-byte UTF-8 char crossing boundary
        let resp = normalize_exec_response(ExecResponse {
            exit_code: Some(137),
            error: Some(ExecErrorKind::Timeout),
            duration_ms: 1000,
            stdout: big,
            stderr: "b".repeat(MCP_STREAM_LIMIT + 100),
            truncated: false,
            message: Some("timed out".into()),
            killed_children: true,
        });
        assert_eq!(resp.exit_code, None);
        assert_eq!(resp.error, Some(ExecErrorKind::Timeout));
        assert!(resp.truncated);
        assert!(resp.stdout.len() <= MCP_STREAM_LIMIT);
        assert!(resp.stderr.len() <= MCP_STREAM_LIMIT);
    }

    #[test]
    fn maps_all_agent_error_codes_and_redacts_secrets() {
        let secret = "s3cr3t-token-val";
        let redactor = ExecRedactor::from_parts(
            &std::collections::BTreeMap::from([("TOK".into(), secret.into())]),
            None,
            None,
        );
        let cases = [
            ("permission_denied", "forbidden"),
            ("invalid_argument", "invalid input"),
            ("size_limit_exceeded", "invalid input"),
            ("not_found", "not found"),
            ("unsupported", "not supported"),
            ("error", "provider error"),
            ("other_code", "provider error"),
        ];
        for (code, expected_prefix) in cases {
            let env = json!({
                "ok": false,
                "code": code,
                "message": format!("boom {secret}"),
            });
            let err = parse_agent_envelope::<ExecResponse>(env, &redactor).unwrap_err();
            let text = err.to_string();
            assert!(
                text.starts_with(expected_prefix),
                "code={code} gave {text:?}"
            );
            assert!(!text.contains(secret), "leaked secret: {text}");
            assert!(text.contains("<redacted>"), "missing redaction: {text}");
        }

        // Structured agent errors containing host paths (including custom mounts outside OS defaults)
        // must be logged, never echoed to MCP.
        for (code, msg) in [
            (
                "permission_denied",
                "cannot open /Users/alice/Library/Application Support/Guesthouse/secret.txt",
            ),
            ("permission_denied", "cannot open /data/team/file.txt"),
            ("permission_denied", "cannot open `/data/team/file.txt`"),
            ("permission_denied", "cannot open /über/geheim.txt"),
            ("permission_denied", "refused '/custom/mount/secret.bin'"),
            ("invalid_argument", r"bad host path C:\Users\alice\file.txt"),
            ("not_found", "missing /private/var/folders/xx/file.txt"),
            ("not_found", "missing file:///data/team/file.txt"),
            ("permission_denied", "tar -C/srv/acme/run failed"),
            ("permission_denied", "tar -C/-backup=2026/acme/run failed"),
            ("permission_denied", "tar -C/-backup,2026/acme/run failed"),
            ("permission_denied", "tar -C/-backup:2026/acme/run failed"),
            ("permission_denied", "tar -C/--backup=2026/acme/run failed"),
            (
                "permission_denied",
                "tar \u{2018}-C/srv/acme/run\u{2019} failed",
            ),
            ("permission_denied", "argument=-C/srv/acme/run"),
            (
                "permission_denied",
                "gcc -I/usr/local/include/secret.h failed",
            ),
            ("permission_denied", "cannot open ~alice/secret.txt"),
            ("permission_denied", "path=~alice/report.txt"),
        ] {
            let env = json!({ "ok": false, "code": code, "message": msg });
            let err =
                parse_agent_envelope::<ExecResponse>(env, &ExecRedactor::empty()).unwrap_err();
            let text = err.to_string();
            assert!(text.contains(IN_THE_LOG), "code={code} gave {text:?}");
            assert!(!text.contains("alice"), "leaked username: {text}");
            assert!(!text.contains("/Users/"), "leaked path: {text}");
            assert!(!text.contains("/data/"), "leaked custom path: {text}");
            assert!(!text.contains("über"), "leaked non-ASCII path: {text}");
            assert!(!text.contains("/custom/"), "leaked custom path: {text}");
            assert!(!text.contains("/private/"), "leaked path: {text}");
            assert!(!text.contains("/srv/acme"), "leaked flag path: {text}");
            assert!(!text.contains("/usr/local"), "leaked flag path: {text}");
        }
        // Benign slash wording like "exec/cp", "read / write", or "-h/--help" (including relative
        // NFD paths) must not be misclassified as a host path, while NFD/flag/tilde paths are caught.
        assert!(!contains_host_path("upgrade Guesthouse to use exec/cp"));
        assert!(!contains_host_path("folder must be read/write"));
        assert!(!contains_host_path("read-only/read-write"));
        assert!(!contains_host_path("use --help/--version"));
        assert!(!contains_host_path("use -h/--help"));
        assert!(!contains_host_path("use (-h/--help), please"));
        assert!(!contains_host_path("use -q/-v."));
        assert!(!contains_host_path("ratio -1/2 is invalid"));
        assert!(!contains_host_path("approx ~5/10"));
        assert!(!contains_host_path("use read / write mode"));
        assert!(!contains_host_path("cafe\u{0301}/sub/file.txt"));
        assert!(contains_host_path("cannot open /u\u{0308}ber/geheim.txt"));
        assert!(contains_host_path("tar -C/srv/acme/run failed"));
        assert!(contains_host_path("tar -C/-backup=2026/acme/run failed"));
        assert!(contains_host_path("tar -C/-backup,2026/acme/run failed"));
        assert!(contains_host_path("tar -C/-backup:2026/acme/run failed"));
        assert!(contains_host_path("tar -C/--backup=2026/acme/run failed"));
        assert!(contains_host_path(
            "tar \u{2018}-C/srv/acme/run\u{2019} failed"
        ));
        assert!(contains_host_path("argument=-C/srv/acme/run"));
        assert!(contains_host_path("tar -C/-weird/secret failed"));
        assert!(contains_host_path("cannot open ~alice/secret.txt"));
        assert!(contains_host_path("path=~alice/report.txt"));
    }

    #[test]
    fn detects_older_guesthouse_vm_without_mcp_agent() {
        assert!(is_unsupported_mcp_agent(
            "guesthouse-vm: has no command mcp-agent\n"
        ));
        assert!(is_unsupported_mcp_agent(
            "guesthouse-vm: there is no command called mcp-agent.\n\nusage: guesthouse-vm ...\n"
        ));
        assert!(is_unsupported_mcp_agent(
            "error: unrecognized subcommand 'mcp-agent'\n"
        ));
        assert!(is_unsupported_mcp_agent(
            "guesthouse-vm: unknown command 'mcp-agent'\n"
        ));
        assert!(is_unsupported_mcp_agent("usage: guesthouse-vm <cmd>\n"));

        // Runtime errors from mcp-agent itself MUST NOT be misclassified as NotSupported.
        assert!(!is_unsupported_mcp_agent(
            "mcp-agent: failed to connect to guest socket"
        ));
        assert!(!is_unsupported_mcp_agent("mcp-agent: invalid timeout\n"));
        assert!(!is_unsupported_mcp_agent(
            "guesthouse-vm: mcp-agent: invalid timeout\nusage: guesthouse-vm mcp-agent <id>\n"
        ));
        let err = classify_empty_stdout(
            "mcp-agent: invalid timeout\n",
            false,
            &ExecRedactor::empty(),
        );
        assert!(matches!(err, BackendError::Provider(_)), "{err:?}");
        assert!(err.to_string().contains("invalid timeout"), "{err:?}");

        // OS loader / host-path stderr (e.g. macOS dyld errors) must not leak host paths.
        let dyld = classify_empty_stdout(
            "dyld[1234]: Library not loaded: /Users/alice/Applications/Guesthouse.app/Contents/Helpers/libx.dylib\n",
            false,
            &ExecRedactor::empty(),
        );
        assert!(matches!(dyld, BackendError::Provider(_)), "{dyld:?}");
        let dyld_text = dyld.to_string();
        assert!(dyld_text.contains(IN_THE_LOG), "{dyld_text}");
        assert!(!dyld_text.contains("/Users/alice"), "{dyld_text}");
        assert!(!dyld_text.contains("dyld"), "{dyld_text}");

        // Non-allowlisted mcp-agent stderr (e.g. forbidden VM names, usernames, or paths) stays in the log
        // for both exec and cp.
        for raw in [
            "mcp-agent: open /Users/alice/secret/file: permission denied\n",
            "mcp-agent: unknown machine 'SecretLab' owned by alice\n",
        ] {
            for redactor in [ExecRedactor::empty(), ExecRedactor::for_cp()] {
                let err = classify_empty_stdout(raw, false, &redactor);
                assert!(matches!(err, BackendError::Provider(_)), "{err:?}");
                let text = err.to_string();
                assert!(text.contains(IN_THE_LOG), "{text}");
                assert!(!text.contains("alice"), "{text}");
                assert!(!text.contains("SecretLab"), "{text}");
            }
        }
        // Allowlisted static stderr remains informative for cp as well.
        let cp_ok = classify_empty_stdout(
            "mcp-agent: failed to connect to guest socket\n",
            false,
            &ExecRedactor::for_cp(),
        );
        assert!(matches!(cp_ok, BackendError::Provider(_)), "{cp_ok:?}");
        assert!(
            cp_ok
                .to_string()
                .contains("failed to connect to guest socket"),
            "{cp_ok:?}"
        );

        // Truncated cp stderr logs the message and points to IN_THE_LOG, while secret-bearing
        // exec suppresses the log and keeps a static redacted error.
        let cp_trunc = classify_empty_stdout("huge stderr...", true, &ExecRedactor::for_cp());
        let cp_trunc_text = cp_trunc.to_string();
        assert!(cp_trunc_text.contains("<redacted>"), "{cp_trunc_text}");
        assert!(cp_trunc_text.contains(IN_THE_LOG), "{cp_trunc_text}");
        let secret_redactor =
            ExecRedactor::from_parts(&std::collections::BTreeMap::new(), Some("secret"), None);
        let secret_trunc = classify_empty_stdout("huge stderr...", true, &secret_redactor);
        let secret_trunc_text = secret_trunc.to_string();
        assert!(
            secret_trunc_text.contains("<redacted>"),
            "{secret_trunc_text}"
        );
        assert!(
            !secret_trunc_text.contains(IN_THE_LOG),
            "{secret_trunc_text}"
        );
    }

    #[tokio::test]
    async fn spawn_failure_does_not_leak_host_binary_path() {
        let missing = Path::new("/Users/secretuser/private/guesthouse-vm");
        let payload = json!({"op": "exec", "command": "/bin/true"});
        let err = run_agent_call::<ExecResponse>(
            missing,
            "vm1",
            &payload,
            5000,
            DEFAULT_OUTER_GRACE,
            DEFAULT_CANCEL_GRACE,
            &ExecRedactor::empty(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, BackendError::Transport(_)), "{err:?}");
        let text = err.to_string();
        assert!(text.contains(IN_THE_LOG), "{text}");
        assert!(!text.contains("secretuser"), "{text}");
        assert!(!text.contains("/private/"), "{text}");
    }

    #[tokio::test]
    async fn rejects_oversized_stdin_json_before_spawn() {
        let payload = json!({
            "op": "exec",
            "command": "x",
            "args": ["a".repeat(MAX_AGENT_STDIN_BYTES)],
        });
        let err = run_agent_call::<ExecResponse>(
            Path::new("/nonexistent/guesthouse-vm"),
            "vm1",
            &payload,
            5000,
            DEFAULT_OUTER_GRACE,
            DEFAULT_CANCEL_GRACE,
            &ExecRedactor::empty(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, BackendError::InvalidInput(_)), "{err:?}");
    }

    #[test]
    fn default_grace_constants_match_contract() {
        #[cfg(target_os = "macos")]
        let expected_outer = Duration::from_secs(20);
        #[cfg(not(target_os = "macos"))]
        let expected_outer = Duration::from_secs(15);
        assert_eq!(DEFAULT_OUTER_GRACE, expected_outer);
        assert_eq!(DEFAULT_CANCEL_GRACE, Duration::from_secs(4));
        assert_eq!(DEFAULT_UPLOAD_CANCEL_GRACE, Duration::from_secs(9));
        // The answer of a guest that says nothing is still heard, with time left for the program to start.
        assert!(DEFAULT_OUTER_GRACE >= WRITE_TIMEOUT + ANSWER_AFTER_TIME + Duration::from_secs(1));
        let default_exec_outer = agent_outer_deadline(DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_OUTER_GRACE);
        assert_eq!(
            default_exec_outer,
            Duration::from_millis(DEFAULT_EXEC_TIMEOUT_MS) + expected_outer
        );
        assert!(default_exec_outer > Duration::from_millis(DEFAULT_EXEC_TIMEOUT_MS));
        let default_cp_outer = agent_outer_deadline(DEFAULT_CP_TIMEOUT_MS, DEFAULT_OUTER_GRACE);
        assert_eq!(
            default_cp_outer,
            Duration::from_millis(DEFAULT_CP_TIMEOUT_MS) + expected_outer
        );
        assert!(default_cp_outer > Duration::from_millis(DEFAULT_CP_TIMEOUT_MS));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_child_guard_drop_honors_grace_and_sends_sigterm() {
        // 1. Open stdin gets drop_grace so the child can finish cleanup after EOF.
        let dir = tempfile::tempdir().unwrap();
        let clean_file = dir.path().join("clean");
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                r#"cat >/dev/null; sleep 0.7; printf 'ok\n' > "{clean}""#,
                clean = clean_file.display()
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        drop(AgentChildGuard::new(stdin, child, Duration::from_secs(2)));

        let start = std::time::Instant::now();
        while !clean_file.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "child was killed before drop_grace completed"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 2. Child ignoring stdin EOF receives SIGTERM before SIGKILL.
        let term_file = dir.path().join("sigterm");
        let ready_file = dir.path().join("ready");
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                r#"trap 'printf "term\n" > "{term}"; exit 0' TERM; printf 'ready\n' > "{ready}"; while :; do sleep 0.05; done"#,
                term = term_file.display(),
                ready = ready_file.display()
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let guard = AgentChildGuard::new(stdin, child, Duration::from_millis(100));
        let wait_ready = std::time::Instant::now();
        while !ready_file.exists() {
            assert!(wait_ready.elapsed() < Duration::from_secs(3));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(guard);

        let wait_term = std::time::Instant::now();
        while !term_file.exists() {
            assert!(
                wait_term.elapsed() < Duration::from_secs(3),
                "child never observed SIGTERM before SIGKILL"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn agent_child_guard_drop_after_shutdown_stdin_honors_remaining_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let term_file = dir.path().join("sigterm");
        let ready_file = dir.path().join("ready");
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                r#"trap 'printf "term\n" > "{term}"; exit 0' TERM; printf 'ready\n' > "{ready}"; while :; do sleep 0.02; done"#,
                term = term_file.display(),
                ready = ready_file.display()
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        // Set a 600ms cancel grace, drop after 100ms (leaving ~500ms), then stall the single-threaded
        // runtime for 600ms so the spawned cleanup task is delayed past the original absolute deadline.
        // With timeout_at(drop_deadline), SIGTERM must fire immediately on first poll instead of
        // waiting another ~500ms relative duration.
        let mut guard = AgentChildGuard::new(stdin, child, Duration::from_millis(600));
        let wait_ready = std::time::Instant::now();
        while !ready_file.exists() {
            assert!(wait_ready.elapsed() < Duration::from_secs(3));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        guard.shutdown_stdin().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(guard);
        // Block the single-threaded runtime so the spawned cleanup task cannot run until overdue.
        std::thread::sleep(Duration::from_millis(600));
        let resumed_at = std::time::Instant::now();

        while !term_file.exists() {
            assert!(
                resumed_at.elapsed() < Duration::from_millis(250),
                "delayed cleanup task extended deadline instead of firing immediately at timeout_at: {:?}",
                resumed_at.elapsed()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// One that is slow to take the request has no more time for that, and the caller waits no longer.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_outer_limit_counts_from_the_start_of_the_call() {
        use std::os::unix::fs::PermissionsExt;

        const SLOW_TO_READ: Duration = Duration::from_secs(2);
        let dir = tempfile::tempdir().unwrap();
        let slow = dir.path().join("guesthouse-vm");
        let script = "#!/bin/sh\nsleep 2\nIFS= read -r _\nexec sleep 30\n";
        std::fs::write(&slow, script).unwrap();
        std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();
        // More than a pipe holds, so the write is only over once it is read.
        let payload = json!({"op": "exec", "command": "x", "args": ["a".repeat(200 * 1024)]});
        let grace = SLOW_TO_READ + Duration::from_millis(500);
        let begun = std::time::Instant::now();
        let empty = ExecRedactor::empty();
        let ended = run_agent_call::<ExecResponse>(
            &slow,
            "vm1",
            &payload,
            1,
            grace,
            Duration::from_millis(50),
            &empty,
        );
        let err = ended.await.unwrap_err();
        assert!(matches!(err, BackendError::Timeout(_)), "{err:?}");
        let took = begun.elapsed();
        assert!(took >= grace && took < grace + SLOW_TO_READ, "{took:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_child_guard_cancellation_during_wait_reaps_child() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let eof_file = dir.path().join("eof");

        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                r#"printf '%s\n' "$$" > "{pid}"; cat >/dev/null; printf 'eof\n' > "{eof}"; exec sleep 30"#,
                pid = pid_file.display(),
                eof = eof_file.display(),
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut guard = AgentChildGuard::new(stdin, child, Duration::from_secs(5));

        let wait_task = tokio::spawn(async move {
            guard.wait_or_kill_and_reap(Duration::from_secs(5)).await;
        });

        let wait_start = std::time::Instant::now();
        while !eof_file.exists() {
            assert!(
                wait_start.elapsed() < Duration::from_secs(3),
                "child never observed stdin EOF"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            !wait_task.is_finished(),
            "wait_or_kill_and_reap should still be waiting"
        );

        // Cancel directly while suspended inside wait_or_kill_and_reap.
        wait_task.abort();
        let join_err = wait_task.await.unwrap_err();
        assert!(join_err.is_cancelled());

        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        #[cfg(target_os = "linux")]
        {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                    Err(_) => break,
                    Ok(stat) => {
                        let state = stat
                            .rsplit_once(") ")
                            .and_then(|(_, rest)| rest.chars().next());
                        let still_ours =
                            state == Some('Z') || stat.contains("(sleep)") || stat.contains("(sh)");
                        if !still_ours {
                            break;
                        }
                        if std::time::Instant::now() >= deadline {
                            panic!("child {pid} was not killed/reaped (stat: {stat})");
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                let out = std::process::Command::new("/bin/ps")
                    .args(["-o", "state=,comm=", "-p", &pid.to_string()])
                    .output()
                    .unwrap();
                let line = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !out.status.success() || line.is_empty() {
                    break;
                }
                let still_ours =
                    line.starts_with('Z') || line.contains("sleep") || line.contains("sh");
                if !still_ours {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    panic!("child {pid} was not killed/reaped (ps: {line})");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = pid;
    }
}
