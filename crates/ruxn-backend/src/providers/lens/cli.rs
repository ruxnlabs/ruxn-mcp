//! Bounded `lens` CLI subprocess execution, cancellation/reaping, and error mapping.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use ruxn_api::scrub_secret_text;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};

use crate::{BackendError, BackendResult};

use super::sanitize::sanitize_error_text;
use super::{MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES, REAP_TIMEOUT};

async fn collect_bounded_stream<R: AsyncRead + Unpin>(
    mut stream: R,
    limit: usize,
) -> Result<Vec<u8>, StreamReadError> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut scratch)
            .await
            .map_err(StreamReadError::Io)?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > limit {
            return Err(StreamReadError::Exceeded(limit));
        }
        out.extend_from_slice(&scratch[..n]);
    }
}

enum StreamReadError {
    Exceeded(usize),
    Io(std::io::Error),
}

async fn kill_and_reap(child: &mut Child) {
    let _ = child.start_kill();
    let _ = tokio::time::timeout(REAP_TIMEOUT, child.wait()).await;
}

struct LensChildGuard(Option<Child>);

impl LensChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    async fn wait_status(&mut self) -> std::io::Result<std::process::ExitStatus> {
        let child = self.0.as_mut().expect("child present");
        let status = child.wait().await?;
        self.0 = None;
        Ok(status)
    }

    async fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.0.take() {
            kill_and_reap(&mut child).await;
        }
    }
}

impl Drop for LensChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tokio::time::timeout(REAP_TIMEOUT, child.wait()).await;
                });
            }
        }
    }
}

pub(super) async fn run_lens_cli(
    cli_bin: &Path,
    args: &[String],
    timeout: Duration,
    sensitive_paths: &[String],
) -> BackendResult<Value> {
    let mut cmd = Command::new(cli_bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("RUXN_API_KEY")
        .env_remove("RUXN_MCP_HTTP_KEY")
        .env_remove("_NT_SYMBOL_PATH")
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| {
        tracing::warn!("spawn lens CLI failed: {e}");
        if e.kind() == std::io::ErrorKind::NotFound {
            BackendError::NotSupported(
                "lens CLI binary is not present on this host (set LENS_BIN or GUESTHOUSE_LENS_BIN, or install 'lens' on PATH)"
                    .into(),
            )
        } else {
            BackendError::Transport("failed to launch lens CLI subprocess".into())
        }
    })?;

    let Some(stdout) = child.stdout.take() else {
        kill_and_reap(&mut child).await;
        return Err(BackendError::Transport("missing lens CLI stdout".into()));
    };
    let Some(stderr) = child.stderr.take() else {
        kill_and_reap(&mut child).await;
        return Err(BackendError::Transport("missing lens CLI stderr".into()));
    };

    let mut guard = LensChildGuard::new(child);
    let stdout_task = tokio::spawn(collect_bounded_stream(stdout, MAX_CLI_STDOUT_BYTES));
    let stderr_task = tokio::spawn(collect_bounded_stream(stderr, MAX_CLI_STDERR_BYTES));

    let outcome = tokio::time::timeout(timeout, async {
        let status = guard.wait_status().await;
        let out = stdout_task.await;
        let err = stderr_task.await;
        (status, out, err)
    })
    .await;

    let (status_res, out_res, err_res) = match outcome {
        Ok(triple) => triple,
        Err(_) => {
            guard.kill_and_reap().await;
            return Err(BackendError::Timeout(format!(
                "lens CLI timed out after {} ms",
                timeout.as_millis()
            )));
        }
    };

    let status = status_res.map_err(|e| {
        tracing::warn!("waiting on lens CLI failed: {e}");
        BackendError::Transport("failed while waiting for lens CLI".into())
    })?;

    let stderr_bytes = match err_res {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(StreamReadError::Exceeded(_))) => b"lens CLI stderr exceeded limit".to_vec(),
        Ok(Err(StreamReadError::Io(_))) | Err(_) => Vec::new(),
    };
    let stderr_text = String::from_utf8_lossy(&stderr_bytes);

    let stdout_bytes = match out_res {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(StreamReadError::Exceeded(limit))) => {
            return Err(BackendError::Provider(format!(
                "lens CLI stdout exceeded {limit} byte limit"
            )));
        }
        Ok(Err(StreamReadError::Io(e))) => {
            tracing::warn!("reading lens CLI stdout failed: {e}");
            return Err(BackendError::Transport(
                "failed to read lens CLI stdout".into(),
            ));
        }
        Err(_) => {
            return Err(BackendError::Transport(
                "lens CLI stdout task failed".into(),
            ));
        }
    };

    if !status.success() {
        let mut ignored = 0usize;
        let scrubbed_log = scrub_secret_text(stderr_text.trim(), &mut ignored);
        tracing::warn!(
            "lens CLI exited with {:?}: {:?}",
            status.code(),
            scrubbed_log
        );
        return Err(map_cli_failure(
            status.code(),
            &stderr_text,
            sensitive_paths,
        ));
    }

    let stdout_str = String::from_utf8(stdout_bytes)
        .map_err(|_| BackendError::Provider("lens CLI emitted invalid UTF-8".into()))?;
    let trimmed = stdout_str.trim();
    if trimmed.is_empty() {
        return Err(BackendError::Provider(
            "lens CLI returned empty output".into(),
        ));
    }
    serde_json::from_str::<Value>(trimmed)
        .map_err(|_| BackendError::Provider("lens CLI returned invalid JSON output".into()))
}

pub(super) fn map_cli_failure(
    exit_code: Option<i32>,
    stderr_text: &str,
    sensitive_paths: &[String],
) -> BackendError {
    #[derive(Deserialize)]
    struct CliErrorEnvelope {
        error: CliErrorDetail,
    }
    #[derive(Deserialize)]
    struct CliErrorDetail {
        #[serde(default)]
        code: String,
        #[serde(default)]
        message: String,
    }

    let parsed = serde_json::from_str::<CliErrorEnvelope>(stderr_text.trim()).ok();
    let (code, raw_msg) = match parsed {
        Some(env) => (env.error.code, env.error.message),
        None => {
            let line = stderr_text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("lens CLI request failed")
                .to_owned();
            (String::new(), line)
        }
    };
    let clean_msg = sanitize_error_text(&raw_msg, sensitive_paths);
    let clean_msg = if clean_msg.is_empty() {
        "lens CLI request failed".to_owned()
    } else {
        clean_msg
    };

    match code.as_str() {
        "invalid_args" | "invalid_pdb_path" => BackendError::InvalidInput(clean_msg),
        "not_found" => BackendError::NotFound(clean_msg),
        "invalid_events" => BackendError::Provider(format!("invalid Lens event data: {clean_msg}")),
        _ => match exit_code {
            Some(2) => BackendError::InvalidInput(clean_msg),
            Some(3) => BackendError::NotFound(clean_msg),
            Some(4) => BackendError::Provider(format!("invalid Lens event data: {clean_msg}")),
            _ => BackendError::Provider(clean_msg),
        },
    }
}
