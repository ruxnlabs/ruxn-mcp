use std::collections::BTreeMap;
use std::io::Write;

use base64::Engine;
use serde::Serialize;

use crate::exec::{
    CpDirection, CpRequest, CpResponse, DEFAULT_EXEC_TIMEOUT_MS, ExecRequest, MAX_AGENT_WAIT_MS,
    MAX_EXEC_PAYLOAD_BYTES, MAX_EXEC_STDIN_BASE64_BYTES, MAX_EXEC_STDIN_BYTES, MAX_EXEC_TIMEOUT_MS,
    MAX_PATH_BYTES, is_false,
};
use crate::input::{
    ClipboardRequest, InputAction, InputRequest, ResizeRequest, ScreenshotParams, StepRequest,
};
use crate::lens::{
    LensReportRequest, LensTimelineRequest, MAX_LENS_CONTEXT_LIMIT, MAX_LENS_DURATION_LEN,
    MAX_LENS_EVENT_ID_LEN, MAX_LENS_KIND_LEN, MAX_LENS_OFFSET, MAX_LENS_PROC_LEN,
    MAX_LENS_RUN_ID_LEN, MAX_LENS_TIMELINE_LIMIT,
};
use crate::target::CreateSnapshotRequest;

pub const MAX_ACTIONS_PER_CALL: usize = 64;
pub const MAX_TEXT_BYTES: usize = 65_535;
pub const MAX_WAIT_MS: u64 = 10_000;
pub const MAX_SETTLE_MS: u64 = 10_000;
pub const MIN_DISPLAY_DIM: u32 = 64;
pub const MAX_DISPLAY_DIM: u32 = 8192;
pub const MAX_SCREENSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ID_LEN: usize = 128;
pub const MAX_FOLDER_NAME_LEN: usize = 64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("{0}")]
    Invalid(String),
}

/// Validates a target, machine, or snapshot identifier against path traversal and flag/shell hazards.
pub fn validate_identifier(kind: &str, value: &str) -> Result<(), ValidationError> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(ValidationError::Invalid(format!(
            "{kind} length must be 1..={MAX_ID_LEN}"
        )));
    }
    if value.starts_with('-') || value.contains("..") {
        return Err(ValidationError::Invalid(format!(
            "{kind} cannot start with '-' or contain '..'"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    {
        return Err(ValidationError::Invalid(format!(
            "{kind} contains disallowed characters"
        )));
    }
    Ok(())
}

pub fn validate_screenshot_params(params: &ScreenshotParams) -> Result<(), ValidationError> {
    if let Some(q) = params.quality
        && !(1..=100).contains(&q)
    {
        return Err(ValidationError::Invalid(
            "screenshot quality must be 1..=100".into(),
        ));
    }
    if let Some(w) = params.max_width
        && !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&w)
    {
        return Err(ValidationError::Invalid(format!(
            "screenshot max_width must be {MIN_DISPLAY_DIM}..={MAX_DISPLAY_DIM}"
        )));
    }
    Ok(())
}

pub fn validate_resize_request(req: &ResizeRequest) -> Result<(), ValidationError> {
    if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&req.width)
        || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&req.height)
    {
        return Err(ValidationError::Invalid(format!(
            "display dimensions must be {MIN_DISPLAY_DIM}..={MAX_DISPLAY_DIM}"
        )));
    }
    if let Some(s) = req.scale
        && (!s.is_finite() || !(0.5..=4.0).contains(&s))
    {
        return Err(ValidationError::Invalid(
            "display scale must be 0.5..=4.0".into(),
        ));
    }
    if let Some(r) = req.refresh
        && !(15..=360).contains(&r)
    {
        return Err(ValidationError::Invalid(
            "display refresh must be 15..=360".into(),
        ));
    }
    Ok(())
}

pub fn validate_input_request(req: &InputRequest) -> Result<(), ValidationError> {
    if req.actions.is_empty() || req.actions.len() > MAX_ACTIONS_PER_CALL {
        return Err(ValidationError::Invalid(format!(
            "actions count must be 1..={MAX_ACTIONS_PER_CALL}"
        )));
    }
    for action in &req.actions {
        validate_action(action)?;
    }
    Ok(())
}

pub fn validate_step_request(req: &StepRequest) -> Result<(), ValidationError> {
    validate_input_request(&InputRequest {
        coord_space: req.coord_space,
        actions: req.actions.clone(),
    })?;
    if let Some(ms) = req.settle_ms
        && ms > MAX_SETTLE_MS
    {
        return Err(ValidationError::Invalid(format!(
            "settle_ms cannot exceed {MAX_SETTLE_MS}"
        )));
    }
    validate_screenshot_params(&req.screenshot)?;
    Ok(())
}

pub fn validate_clipboard_request(req: &ClipboardRequest) -> Result<(), ValidationError> {
    if req.op != "set" {
        return Err(ValidationError::Invalid(format!(
            "unsupported clipboard op '{}'",
            req.op
        )));
    }
    if req.text.len() > MAX_TEXT_BYTES {
        return Err(ValidationError::Invalid(format!(
            "clipboard text exceeds {MAX_TEXT_BYTES} bytes"
        )));
    }
    Ok(())
}

pub fn validate_snapshot_request(req: &CreateSnapshotRequest) -> Result<(), ValidationError> {
    validate_identifier("snapshot name", &req.name)
}

pub fn validate_folder_name(name: &str) -> Result<(), ValidationError> {
    if name.is_empty() || name.len() > MAX_FOLDER_NAME_LEN {
        return Err(ValidationError::Invalid(format!(
            "folder name length must be 1..={MAX_FOLDER_NAME_LEN}"
        )));
    }
    if name.starts_with('-') {
        return Err(ValidationError::Invalid(
            "folder name cannot start with '-'".into(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ValidationError::Invalid(
            "folder name may contain only ASCII letters, digits, '_' and '-'".into(),
        ));
    }
    Ok(())
}

/// Validates and decodes optional `stdin` / `stdin_base64` on an [`ExecRequest`].
/// Error messages never include any stdin contents.
pub fn decode_exec_stdin(req: &ExecRequest) -> Result<Option<Vec<u8>>, ValidationError> {
    match (&req.stdin, &req.stdin_base64) {
        (Some(_), Some(_)) => Err(ValidationError::Invalid(
            "stdin and stdin_base64 cannot be combined".into(),
        )),
        (Some(text), None) => {
            if text.len() > MAX_EXEC_STDIN_BYTES {
                return Err(ValidationError::Invalid(format!(
                    "exec stdin exceeds {MAX_EXEC_STDIN_BYTES} bytes"
                )));
            }
            Ok(Some(text.as_bytes().to_vec()))
        }
        (None, Some(b64)) => {
            if b64.len() > MAX_EXEC_STDIN_BASE64_BYTES {
                let prefix_looks_b64 = b64.as_bytes()[..MAX_EXEC_STDIN_BASE64_BYTES]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
                if prefix_looks_b64 {
                    return Err(ValidationError::Invalid(format!(
                        "exec stdin exceeds {MAX_EXEC_STDIN_BYTES} bytes"
                    )));
                }
                return Err(ValidationError::Invalid(
                    "stdin_base64 must be valid standard base64".into(),
                ));
            }
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| {
                    ValidationError::Invalid("stdin_base64 must be valid standard base64".into())
                })?;
            if decoded.len() > MAX_EXEC_STDIN_BYTES {
                return Err(ValidationError::Invalid(format!(
                    "exec stdin exceeds {MAX_EXEC_STDIN_BYTES} bytes"
                )));
            }
            Ok(Some(decoded))
        }
        (None, None) => Ok(None),
    }
}

pub fn validate_exec_request(req: &ExecRequest) -> Result<(), ValidationError> {
    if req.command.is_empty() {
        return Err(ValidationError::Invalid("command cannot be empty".into()));
    }
    if req.command.contains('\0') {
        return Err(ValidationError::Invalid(
            "command cannot contain NUL byte".into(),
        ));
    }
    for arg in &req.args {
        if arg.contains('\0') {
            return Err(ValidationError::Invalid(
                "args cannot contain NUL byte".into(),
            ));
        }
    }
    if let Some(cwd) = &req.cwd {
        if cwd.is_empty() {
            return Err(ValidationError::Invalid("cwd cannot be empty".into()));
        }
        if cwd.contains('\0') {
            return Err(ValidationError::Invalid(
                "cwd cannot contain NUL byte".into(),
            ));
        }
    }
    for (k, v) in &req.env {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(ValidationError::Invalid(
                "env key must be non-empty and cannot contain '=' or NUL byte".into(),
            ));
        }
        if v.contains('\0') {
            return Err(ValidationError::Invalid(
                "env value cannot contain NUL byte".into(),
            ));
        }
    }
    if let Some(ms) = req.timeout_ms
        && !(1..=MAX_EXEC_TIMEOUT_MS).contains(&ms)
    {
        return Err(ValidationError::Invalid(format!(
            "timeout_ms must be 1..={MAX_EXEC_TIMEOUT_MS}"
        )));
    }

    validate_wait(req.wait_ms)?;
    if req.admin && req.desktop {
        return Err(ValidationError::Invalid(
            "desktop and admin cannot be combined: the desktop session is its user's, without administrator rights"
                .into(),
        ));
    }
    let has_stdin = decode_exec_stdin(req)?.is_some();

    let mut raw_bytes = req.command.len();
    for arg in &req.args {
        raw_bytes = raw_bytes.saturating_add(arg.len());
    }
    if let Some(cwd) = &req.cwd {
        raw_bytes = raw_bytes.saturating_add(cwd.len());
    }
    for (k, v) in &req.env {
        raw_bytes = raw_bytes.saturating_add(k.len()).saturating_add(v.len());
    }
    if raw_bytes > MAX_EXEC_PAYLOAD_BYTES {
        return Err(ValidationError::Invalid(format!(
            "exec request exceeds {MAX_EXEC_PAYLOAD_BYTES} bytes"
        )));
    }
    let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_EXEC_TIMEOUT_MS);
    // `stdin` is exclusively an agent.sock v2 feature and never serialized as a legacy v1 OPEN frame.
    if !has_stdin {
        let wire_v1 = WireExecV1 {
            kind: "exec",
            command: &req.command,
            args: &req.args,
            cwd: req.cwd.as_deref(),
            env: EnvPairs(&req.env),
            admin: req.admin,
            desktop: req.desktop,
            timeout_ms: Some(timeout_ms),
        };
        check_serialized_size(&wire_v1, MAX_EXEC_PAYLOAD_BYTES)?;
    }

    let wire_v2 = WireExecV2 {
        op: "exec",
        argv: Argv {
            command: &req.command,
            args: &req.args,
        },
        cwd: req.cwd.as_deref(),
        env: &req.env,
        admin: req.admin,
        desktop: req.desktop,
        stdin: has_stdin,
        timeout_ms: Some(timeout_ms),
    };
    check_serialized_size(&wire_v2, MAX_EXEC_PAYLOAD_BYTES)?;
    Ok(())
}

struct EnvPairs<'a>(&'a BTreeMap<String, String>);

impl Serialize for EnvPairs<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|(k, v)| (k.as_str(), v.as_str())))
    }
}

struct Argv<'a> {
    command: &'a str,
    args: &'a [String],
}

impl Serialize for Argv<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer
            .collect_seq(std::iter::once(self.command).chain(self.args.iter().map(String::as_str)))
    }
}

/// Wire shape of Guesthouse v1 `OpenKind::Exec(ExecOpen)` (`shared/guest-exec/src/messages.rs`).
#[derive(Serialize)]
struct WireExecV1<'a> {
    kind: &'static str,
    command: &'a str,
    args: &'a [String],
    cwd: Option<&'a str>,
    env: EnvPairs<'a>,
    admin: bool,
    #[serde(skip_serializing_if = "is_false")]
    desktop: bool,
    timeout_ms: Option<u64>,
}

/// Wire shape of Guesthouse v2 `OpenRequestV2::Exec` (`shared/guest-exec/src/v2.rs`).
/// `admin` is serialized unconditionally to match `OpenRequestV2::Exec` (`#[serde(default)]`).
/// `stdin` is only a boolean flag in `OPEN`; the input bytes flow over `DATA`/`CREDIT` frames.
#[derive(Serialize)]
struct WireExecV2<'a> {
    op: &'static str,
    argv: Argv<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    admin: bool,
    #[serde(skip_serializing_if = "is_false")]
    desktop: bool,
    #[serde(skip_serializing_if = "is_false")]
    stdin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
}

struct BoundedByteCounter {
    count: usize,
    limit: usize,
    exceeded: bool,
}

impl Write for BoundedByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.count = self.count.saturating_add(buf.len());
        if self.count > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("exec payload limit exceeded"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn check_serialized_size<T: Serialize>(value: &T, limit: usize) -> Result<(), ValidationError> {
    let mut counter = BoundedByteCounter {
        count: 0,
        limit,
        exceeded: false,
    };
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => Ok(()),
        Err(_) if counter.exceeded => Err(ValidationError::Invalid(format!(
            "exec request exceeds {limit} bytes"
        ))),
        Err(_) => Err(ValidationError::Invalid(
            "failed to serialize exec request".into(),
        )),
    }
}

/// Returns true if a validated relative `host_path` contains any hidden (dot-prefixed) component.
/// The special allowlisted folder root `"."` (used only for recursive uploads) is not hidden.
pub fn path_has_hidden_component(path: &str) -> bool {
    path != "." && path.split('/').any(|seg| seg.starts_with('.'))
}

pub fn validate_cp_request(req: &CpRequest) -> Result<(), ValidationError> {
    validate_folder_name(&req.folder)?;
    validate_relative_host_path(&req.host_path, req.recursive, req.direction)?;
    if req.guest_path.is_empty() {
        return Err(ValidationError::Invalid(
            "guest_path cannot be empty".into(),
        ));
    }
    if req.guest_path.len() > MAX_PATH_BYTES {
        return Err(ValidationError::Invalid(format!(
            "guest_path exceeds {MAX_PATH_BYTES} bytes"
        )));
    }
    if req.guest_path.contains('\0') {
        return Err(ValidationError::Invalid(
            "guest_path cannot contain NUL byte".into(),
        ));
    }
    if req.recursive
        && req.direction == CpDirection::Upload
        && req.host_path == "."
        && is_non_concrete_guest_dir(&req.guest_path)
    {
        return Err(ValidationError::Invalid(
            "guest_path must name a concrete target directory (without a trailing '/', '\\', '.' or '..') when host_path is '.'"
                .into(),
        ));
    }
    if let Some(ms) = req.timeout_ms
        && !(1..=MAX_EXEC_TIMEOUT_MS).contains(&ms)
    {
        return Err(ValidationError::Invalid(format!(
            "timeout_ms must be 1..={MAX_EXEC_TIMEOUT_MS}"
        )));
    }
    validate_wait(req.wait_ms)
}

fn is_non_concrete_guest_dir(path: &str) -> bool {
    let bytes = path.as_bytes();
    let drive_stripped = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &path[2..]
    } else {
        path
    };
    drive_stripped.is_empty()
        || path.ends_with('/')
        || path.ends_with('\\')
        || drive_stripped == "."
        || drive_stripped == ".."
        || path.ends_with("/.")
        || path.ends_with("/..")
        || path.ends_with(r"\.")
        || path.ends_with(r"\..")
}

/// Returns true if `path` obeys the relative-name contract for `CpResponse.skipped` entries.
pub fn is_valid_relative_cp_entry(path: &str) -> bool {
    validate_relative_cp_skipped_entry(path).is_ok()
}

/// Validates that every entry reported in `CpResponse.skipped` obeys the documented
/// relative-name contract (no absolute paths, embedded paths, URI schemes, drive prefixes,
/// ASCII/Unicode quotes, CLI flags before `/`, backslashes, control characters, empty segments,
/// or `.` / `..` traversal) while allowing ordinary relative filenames such as
/// `docs/Report (1).pdf`, `O'Brien/report.pdf`, `my docs/report - final.pdf`, and `café/.git`.
pub fn validate_cp_response(resp: &CpResponse) -> Result<(), ValidationError> {
    for entry in &resp.skipped {
        validate_relative_cp_skipped_entry(entry)?;
    }
    Ok(())
}

fn is_disallowed_quote_char(c: char) -> bool {
    matches!(
        c,
        '"' | '`'
            | '\u{2018}'..='\u{201F}'
            | '\u{00AB}'
            | '\u{00BB}'
            | '\u{2039}'
            | '\u{203A}'
            | '\u{300C}'..='\u{3011}'
            | '\u{FF02}'
            | '\u{FF07}'
    )
}

fn has_non_apostrophe_single_quote(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == '\'' {
            let prev_alnum = i > 0 && chars[i - 1].is_alphanumeric();
            let next_alnum = i + 1 < chars.len() && chars[i + 1].is_alphanumeric();
            if !(prev_alnum && next_alnum) {
                return true;
            }
        }
    }
    false
}

fn has_attached_cli_flag(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i].is_ascii_whitespace()
            && bytes[i + 1] == b'-'
            && !bytes[i + 2].is_ascii_whitespace()
        {
            return true;
        }
    }
    false
}

fn is_valid_segment_start(segment: &str, first: char) -> bool {
    if first.is_alphanumeric() || matches!(first, '.' | '_') {
        return true;
    }
    // Allow scoped package directories like `@scope` when followed by an alphanumeric character.
    first == '@' && segment.chars().nth(1).is_some_and(char::is_alphanumeric)
}

fn is_valid_segment_end(segment: &str, last: char, is_final: bool) -> bool {
    if last.is_alphanumeric()
        || matches!(last, '.' | '_' | '+')
        || crate::redact::is_combining_mark(last)
    {
        return true;
    }
    if last == ')' {
        return segment.contains('(');
    }
    if last == ']' {
        return segment.contains('[') || is_final;
    }
    false
}

fn validate_relative_cp_skipped_entry(path: &str) -> Result<(), ValidationError> {
    let err =
        || ValidationError::Invalid("cp response skipped entry must be a relative path".into());
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return Err(err());
    }
    if path.contains('\\')
        || path.chars().any(|c| {
            c.is_control()
                || is_disallowed_quote_char(c)
                || matches!(c, ':' | '<' | '>' | '|' | '?' | '*' | ';' | '=' | '~')
        })
        || has_non_apostrophe_single_quote(path)
    {
        return Err(err());
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") {
        return Err(err());
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(err());
    }
    let segments: Vec<&str> = path.split('/').collect();
    let last_idx = segments.len() - 1;
    for (idx, segment) in segments.iter().enumerate() {
        if segment.is_empty() || *segment == "." || *segment == ".." {
            return Err(err());
        }
        if segment.trim() != *segment {
            return Err(err());
        }
        let Some(first) = segment.chars().next() else {
            return Err(err());
        };
        let Some(last) = segment.chars().last() else {
            return Err(err());
        };
        if !is_valid_segment_start(segment, first) {
            return Err(err());
        }
        let is_final = idx == last_idx;
        if !is_valid_segment_end(segment, last, is_final) {
            return Err(err());
        }
        if !is_final && has_attached_cli_flag(segment) {
            return Err(err());
        }
    }
    Ok(())
}

fn validate_wait(wait_ms: Option<u64>) -> Result<(), ValidationError> {
    match wait_ms {
        Some(ms) if !(1..=MAX_AGENT_WAIT_MS).contains(&ms) => Err(ValidationError::Invalid(
            format!("wait_ms must be 1..={MAX_AGENT_WAIT_MS}"),
        )),
        _ => Ok(()),
    }
}

fn validate_relative_host_path(
    path: &str,
    recursive: bool,
    direction: CpDirection,
) -> Result<(), ValidationError> {
    if path.is_empty() {
        return Err(ValidationError::Invalid("host_path cannot be empty".into()));
    }
    if path == "." {
        return match (recursive, direction) {
            (true, CpDirection::Upload) => Ok(()),
            (true, CpDirection::Download) => Err(ValidationError::Invalid(
                "host_path cannot be '.' for recursive download: specify a new subdirectory inside the allowlisted folder"
                    .into(),
            )),
            (false, _) => Err(ValidationError::Invalid(
                "host_path cannot contain '.' or '..' components".into(),
            )),
        };
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(ValidationError::Invalid(format!(
            "host_path exceeds {MAX_PATH_BYTES} bytes"
        )));
    }
    if path.contains('\0') {
        return Err(ValidationError::Invalid(
            "host_path cannot contain NUL byte".into(),
        ));
    }
    if path.contains('\\') {
        return Err(ValidationError::Invalid(
            "host_path cannot contain '\\'".into(),
        ));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(ValidationError::Invalid(
            "host_path must be relative and cannot start or end with '/'".into(),
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ValidationError::Invalid(
            "host_path cannot have a Windows drive prefix".into(),
        ));
    }
    for segment in path.split('/') {
        if segment.is_empty() {
            return Err(ValidationError::Invalid(
                "host_path cannot contain empty path segments".into(),
            ));
        }
        if segment == "." || segment == ".." {
            return Err(ValidationError::Invalid(
                "host_path cannot contain '.' or '..' components".into(),
            ));
        }
    }
    Ok(())
}

/// Validates a V1 Lens event id matching `^(?:[hg]\d+-\d+|e\d+)$`.
pub fn validate_lens_event_id(id: &str) -> Result<(), ValidationError> {
    if id.is_empty() || id.len() > MAX_LENS_EVENT_ID_LEN {
        return Err(ValidationError::Invalid(format!(
            "event_id length must be 1..={MAX_LENS_EVENT_ID_LEN}"
        )));
    }
    let bytes = id.as_bytes();
    let valid = match bytes[0] {
        b'e' => bytes.len() >= 2 && bytes[1..].iter().all(u8::is_ascii_digit),
        b'h' | b'g' => match id[1..].split_once('-') {
            Some((left, right)) => {
                !left.is_empty()
                    && !right.is_empty()
                    && left.bytes().all(|b| b.is_ascii_digit())
                    && right.bytes().all(|b| b.is_ascii_digit())
            }
            None => false,
        },
        _ => false,
    };
    if !valid {
        return Err(ValidationError::Invalid(
            "event_id must match V1 Lens format (e.g. 'h4101-1', 'g4101-1', or 'e42')".into(),
        ));
    }
    Ok(())
}

/// Validates a Lens run identifier as a single safe path component.
pub fn validate_lens_run_id(run_id: &str) -> Result<(), ValidationError> {
    if run_id.is_empty() || run_id.len() > MAX_LENS_RUN_ID_LEN {
        return Err(ValidationError::Invalid(format!(
            "run_id length must be 1..={MAX_LENS_RUN_ID_LEN}"
        )));
    }
    if run_id.starts_with('-') || run_id.starts_with('.') || run_id.contains("..") {
        return Err(ValidationError::Invalid(
            "run_id cannot start with '-' or '.' or contain '..'".into(),
        ));
    }
    if !run_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ValidationError::Invalid(
            "run_id may contain only ASCII letters, digits, '.', '_' and '-'".into(),
        ));
    }
    Ok(())
}

/// Validates a Lens event kind or dotted kind prefix (e.g. `gpu`, `gpu.vram`, `frame.presentmon`).
pub fn validate_lens_kind(kind: &str) -> Result<(), ValidationError> {
    if kind.is_empty() || kind.len() > MAX_LENS_KIND_LEN {
        return Err(ValidationError::Invalid(format!(
            "kind length must be 1..={MAX_LENS_KIND_LEN}"
        )));
    }
    if kind.starts_with('-') || kind.starts_with('.') || kind.ends_with('.') {
        return Err(ValidationError::Invalid(
            "kind cannot start with '-' or start/end with '.'".into(),
        ));
    }
    for segment in kind.split('.') {
        if segment.is_empty()
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(ValidationError::Invalid(
                "kind segments must be non-empty ASCII alphanumeric, '_' or '-'".into(),
            ));
        }
    }
    Ok(())
}

/// Validates a positive duration token such as `500ms`, `5s`, `2m`, `1h`.
pub fn validate_lens_duration(field: &str, value: &str) -> Result<(), ValidationError> {
    if value.is_empty() || value.len() > MAX_LENS_DURATION_LEN {
        return Err(ValidationError::Invalid(format!(
            "{field} length must be 1..={MAX_LENS_DURATION_LEN}"
        )));
    }
    let split = value
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .ok_or_else(|| {
            ValidationError::Invalid(format!(
                "{field} must be a positive integer followed by ns, us, ms, s, m, or h"
            ))
        })?;
    let (digits, unit) = value.split_at(split);
    if digits.is_empty()
        || digits.starts_with('0')
        || !matches!(unit, "ns" | "us" | "ms" | "s" | "m" | "h")
    {
        return Err(ValidationError::Invalid(format!(
            "{field} must be a positive integer followed by ns, us, ms, s, m, or h"
        )));
    }
    Ok(())
}

/// Validates a process substring filter without flag or path hazards.
pub fn validate_lens_proc(proc_name: &str) -> Result<(), ValidationError> {
    if proc_name.is_empty() || proc_name.len() > MAX_LENS_PROC_LEN {
        return Err(ValidationError::Invalid(format!(
            "proc length must be 1..={MAX_LENS_PROC_LEN}"
        )));
    }
    if proc_name.starts_with('-') {
        return Err(ValidationError::Invalid(
            "proc cannot start with '-'".into(),
        ));
    }
    if proc_name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return Err(ValidationError::Invalid(
            "proc cannot contain control characters or path separators".into(),
        ));
    }
    Ok(())
}

pub fn validate_lens_timeline_request(req: &LensTimelineRequest) -> Result<(), ValidationError> {
    if let Some(run_id) = &req.run_id {
        validate_lens_run_id(run_id)?;
    }
    if let Some(kind) = &req.kind {
        validate_lens_kind(kind)?;
    }
    if let Some(proc_name) = &req.proc {
        validate_lens_proc(proc_name)?;
    }
    if let (Some(since), Some(until)) = (req.since_ns, req.until_ns)
        && since > until
    {
        return Err(ValidationError::Invalid(
            "since_ns cannot be greater than until_ns".into(),
        ));
    }
    if let Some(around) = &req.around {
        validate_lens_event_id(around)?;
    }
    if let Some(window) = &req.window {
        if req.around.is_none() {
            return Err(ValidationError::Invalid(
                "window requires 'around' event_id".into(),
            ));
        }
        validate_lens_duration("window", window)?;
    }
    if let Some(last) = &req.last {
        if req.around.is_some() || req.since_ns.is_some() || req.until_ns.is_some() {
            return Err(ValidationError::Invalid(
                "last cannot be combined with around, since_ns, or until_ns".into(),
            ));
        }
        validate_lens_duration("last", last)?;
    }
    if let Some(limit) = req.limit
        && !(1..=MAX_LENS_TIMELINE_LIMIT).contains(&limit)
    {
        return Err(ValidationError::Invalid(format!(
            "limit must be 1..={MAX_LENS_TIMELINE_LIMIT}"
        )));
    }
    if let Some(offset) = req.offset
        && offset > MAX_LENS_OFFSET
    {
        return Err(ValidationError::Invalid(format!(
            "offset cannot exceed {MAX_LENS_OFFSET}"
        )));
    }
    Ok(())
}

pub fn validate_lens_report_request(req: &LensReportRequest) -> Result<(), ValidationError> {
    validate_lens_event_id(&req.event_id)?;
    if let Some(run_id) = &req.run_id {
        validate_lens_run_id(run_id)?;
    }
    if let Some(window) = &req.window {
        validate_lens_duration("window", window)?;
    }
    if let Some(limit) = req.context_limit
        && limit > MAX_LENS_CONTEXT_LIMIT
    {
        return Err(ValidationError::Invalid(format!(
            "context_limit cannot exceed {MAX_LENS_CONTEXT_LIMIT}"
        )));
    }
    Ok(())
}

fn validate_action(action: &InputAction) -> Result<(), ValidationError> {
    match action {
        InputAction::Move { x, y } => check_pair(*x, *y),
        InputAction::Click { x, y, .. }
        | InputAction::DoubleClick { x, y, .. }
        | InputAction::MouseDown { x, y, .. }
        | InputAction::MouseUp { x, y, .. } => {
            if let (Some(px), Some(py)) = (x, y) {
                check_pair(*px, *py)?;
            }
            Ok(())
        }
        InputAction::Drag {
            from_x,
            from_y,
            to_x,
            to_y,
            ..
        } => {
            check_pair(*from_x, *from_y)?;
            check_pair(*to_x, *to_y)
        }
        InputAction::Scroll { dx, dy } => check_pair(*dx, *dy),
        InputAction::Key { key } => {
            if key.trim().is_empty() || key.len() > 32 {
                return Err(ValidationError::Invalid("invalid key length".into()));
            }
            Ok(())
        }
        InputAction::Hotkey { keys } => {
            if keys.is_empty() || keys.len() > 8 {
                return Err(ValidationError::Invalid(
                    "hotkey must contain 1..=8 keys".into(),
                ));
            }
            Ok(())
        }
        InputAction::Text { text } => {
            if text.len() > MAX_TEXT_BYTES {
                return Err(ValidationError::Invalid(format!(
                    "text exceeds {MAX_TEXT_BYTES} bytes"
                )));
            }
            Ok(())
        }
        InputAction::WaitMs { ms } => {
            if *ms > MAX_WAIT_MS {
                return Err(ValidationError::Invalid(format!(
                    "wait_ms cannot exceed {MAX_WAIT_MS}"
                )));
            }
            Ok(())
        }
    }
}

fn check_pair(a: f32, b: f32) -> Result<(), ValidationError> {
    if !a.is_finite() || !b.is_finite() {
        return Err(ValidationError::Invalid(
            "coordinates and deltas must be finite".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::exec::CpDirection;
    use crate::input::{CoordSpace, MouseButton};

    #[test]
    fn rejects_unsafe_identifiers() {
        assert!(validate_identifier("target", "win-11").is_ok());
        assert!(validate_identifier("target", "10.0.0.1:7791").is_ok());
        assert!(validate_identifier("target", "").is_err());
        assert!(validate_identifier("target", "-rf").is_err());
        assert!(validate_identifier("target", "../etc").is_err());
        assert!(validate_identifier("target", "vm;rm -rf /").is_err());
    }

    #[test]
    fn enforces_input_and_screenshot_bounds() {
        let too_many = InputRequest {
            coord_space: CoordSpace::Pixels,
            actions: vec![
                InputAction::Click {
                    x: Some(1.0),
                    y: Some(2.0),
                    button: MouseButton::Left
                };
                MAX_ACTIONS_PER_CALL + 1
            ],
        };
        assert!(validate_input_request(&too_many).is_err());

        let bad_shot = ScreenshotParams {
            max_width: Some(16384),
            ..Default::default()
        };
        assert!(validate_screenshot_params(&bad_shot).is_err());
    }

    #[test]
    fn validates_folder_names() {
        assert!(validate_folder_name("in").is_ok());
        assert!(validate_folder_name("build_out-01").is_ok());
        assert!(validate_folder_name(&"a".repeat(64)).is_ok());
        assert!(validate_folder_name("").is_err());
        assert!(validate_folder_name(&"a".repeat(65)).is_err());
        assert!(validate_folder_name("-in").is_err());
        assert!(validate_folder_name("a/b").is_err());
        assert!(validate_folder_name("a.b").is_err());
        assert!(validate_folder_name("a b").is_err());
    }

    #[test]
    fn validates_exec_request_and_never_echoes_env_values() {
        let base = ExecRequest {
            command: "/bin/echo".into(),
            args: vec!["hi".into()],
            cwd: Some("/tmp".into()),
            env: BTreeMap::from([("KEY".into(), "val".into())]),
            admin: false,
            desktop: false,
            stdin: None,
            stdin_base64: None,
            timeout_ms: Some(1000),
            wait_ms: None,
        };
        assert!(validate_exec_request(&base).is_ok());

        // Empty command and NUL bytes
        let mut bad = base.clone();
        bad.command = String::new();
        assert!(validate_exec_request(&bad).is_err());

        let mut bad = base.clone();
        bad.command = "/bin/e\0cho".into();
        assert!(validate_exec_request(&bad).is_err());

        let mut bad = base.clone();
        bad.args = vec!["a\0b".into()];
        assert!(validate_exec_request(&bad).is_err());

        let mut bad = base.clone();
        bad.cwd = Some(String::new());
        assert!(validate_exec_request(&bad).is_err());

        let mut bad = base.clone();
        bad.cwd = Some("/tmp/\0x".into());
        assert!(validate_exec_request(&bad).is_err());

        // Bad env keys & values: never echo env value in error message
        let secret = "top-secret-env-value-999";
        for bad_key in ["", "A=B", "A\0B"] {
            let mut req = base.clone();
            req.env = BTreeMap::from([(bad_key.into(), secret.into())]);
            let err = validate_exec_request(&req).unwrap_err().to_string();
            assert!(!err.contains(secret), "leaked secret in error: {err}");
        }
        let mut bad_val = base.clone();
        bad_val.env = BTreeMap::from([("TOKEN".into(), format!("{secret}\0tail"))]);
        let err = validate_exec_request(&bad_val).unwrap_err().to_string();
        assert!(!err.contains(secret), "leaked secret in error: {err}");

        // Timeout bounds
        let mut zero_timeout = base.clone();
        zero_timeout.timeout_ms = Some(0);
        assert!(validate_exec_request(&zero_timeout).is_err());

        let mut over_timeout = base.clone();
        over_timeout.timeout_ms = Some(MAX_EXEC_TIMEOUT_MS + 1);
        assert!(validate_exec_request(&over_timeout).is_err());

        for (wait_ms, is_ok) in [
            (Some(0), false),
            (Some(1), true),
            (Some(MAX_AGENT_WAIT_MS), true),
            (Some(MAX_AGENT_WAIT_MS + 1), false),
        ] {
            let waiting = ExecRequest {
                wait_ms,
                ..base.clone()
            };
            assert_eq!(
                validate_exec_request(&waiting).is_ok(),
                is_ok,
                "{wait_ms:?}"
            );
        }
        let desktop = ExecRequest {
            desktop: true,
            ..base.clone()
        };
        assert!(validate_exec_request(&desktop).is_ok());
        let both = ExecRequest {
            admin: true,
            ..desktop
        };
        let err = validate_exec_request(&both).unwrap_err().to_string();
        assert!(err.contains("desktop and admin"), "{err}");

        let mut max_timeout = base.clone();
        max_timeout.timeout_ms = Some(MAX_EXEC_TIMEOUT_MS);
        assert!(validate_exec_request(&max_timeout).is_ok());

        // Oversized payload
        let mut oversized = base.clone();
        oversized.args = vec!["x".repeat(MAX_EXEC_PAYLOAD_BYTES + 1)];
        assert!(validate_exec_request(&oversized).is_err());

        let mut oversized_env = base.clone();
        oversized_env.env = BTreeMap::from([("BIG".into(), "y".repeat(MAX_EXEC_PAYLOAD_BYTES))]);
        let err = validate_exec_request(&oversized_env)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("yyyy"), "leaked env in size error: {err}");

        // JSON escaping expands '"' to '\"', pushing v1/v2 OPEN wire JSON over 65,536 bytes
        // even when raw byte count and bare ExecRequest JSON are <= 65,536.
        let quote_heavy = ExecRequest {
            command: "x".into(),
            args: vec!["\"".repeat(32_745)],
            cwd: None,
            env: BTreeMap::new(),
            admin: false,
            desktop: false,
            stdin: None,
            stdin_base64: None,
            timeout_ms: None,
            wait_ms: None,
        };
        assert!(serde_json::to_vec(&quote_heavy).unwrap().len() <= MAX_EXEC_PAYLOAD_BYTES);
        assert!(validate_exec_request(&quote_heavy).is_err());

        // Escaped env values that push wire JSON over 65,536 must fail without leaking secrets.
        let quote_secret = format!("secret-prefix-{}", "\"".repeat(32_740));
        let quote_env = ExecRequest {
            command: "x".into(),
            args: vec![],
            cwd: None,
            env: BTreeMap::from([("SECRET".into(), quote_secret)]),
            admin: false,
            desktop: false,
            stdin: None,
            stdin_base64: None,
            timeout_ms: None,
            wait_ms: None,
        };
        let err = validate_exec_request(&quote_env).unwrap_err().to_string();
        assert!(
            !err.contains("secret-prefix"),
            "leaked env secret in wire-size error: {err}"
        );
    }

    #[test]
    fn exec_wire_shapes_and_exact_payload_boundaries() {
        let env_full = BTreeMap::from([("FOO".to_owned(), "bar".to_owned())]);
        let args_full = vec!["--fast".to_owned(), "a b".to_owned()];

        let v2_full = WireExecV2 {
            op: "exec",
            argv: Argv {
                command: "build.exe",
                args: &args_full,
            },
            cwd: Some(r"C:\work"),
            env: &env_full,
            admin: true,
            desktop: false,
            stdin: false,
            timeout_ms: Some(10_000),
        };
        assert_eq!(
            serde_json::to_string(&v2_full).unwrap(),
            r#"{"op":"exec","argv":["build.exe","--fast","a b"],"cwd":"C:\\work","env":{"FOO":"bar"},"admin":true,"timeout_ms":10000}"#
        );

        let empty_env = BTreeMap::new();
        let v2_bare = WireExecV2 {
            op: "exec",
            argv: Argv {
                command: "build.exe",
                args: &[],
            },
            cwd: None,
            env: &empty_env,
            admin: false,
            desktop: false,
            stdin: false,
            timeout_ms: None,
        };
        assert_eq!(
            serde_json::to_string(&v2_bare).unwrap(),
            r#"{"op":"exec","argv":["build.exe"],"admin":false}"#
        );

        let v2_stdin = WireExecV2 {
            op: "exec",
            argv: Argv {
                command: "cat",
                args: &[],
            },
            cwd: None,
            env: &empty_env,
            admin: false,
            desktop: false,
            stdin: true,
            timeout_ms: None,
        };
        assert_eq!(
            serde_json::to_string(&v2_stdin).unwrap(),
            r#"{"op":"exec","argv":["cat"],"admin":false,"stdin":true}"#
        );

        let v1_full = WireExecV1 {
            kind: "exec",
            command: "build.exe",
            args: &args_full,
            cwd: Some(r"C:\work"),
            env: EnvPairs(&env_full),
            admin: true,
            desktop: false,
            timeout_ms: Some(10_000),
        };
        assert_eq!(
            serde_json::to_string(&v1_full).unwrap(),
            r#"{"kind":"exec","command":"build.exe","args":["--fast","a b"],"cwd":"C:\\work","env":[["FOO","bar"]],"admin":true,"timeout_ms":10000}"#
        );

        let v1_bare = WireExecV1 {
            kind: "exec",
            command: "build.exe",
            args: &[],
            cwd: None,
            env: EnvPairs(&empty_env),
            admin: false,
            desktop: false,
            timeout_ms: None,
        };
        assert_eq!(
            serde_json::to_string(&v1_bare).unwrap(),
            r#"{"kind":"exec","command":"build.exe","args":[],"cwd":null,"env":[],"admin":false,"timeout_ms":null}"#
        );

        // Exact 65,536 / 65,537 byte boundary for v2 OpenRequestV2::Exec.
        let v2_base_len = serde_json::to_vec(&WireExecV2 {
            op: "exec",
            argv: Argv {
                command: "x",
                args: &[String::new()],
            },
            cwd: None,
            env: &empty_env,
            admin: false,
            desktop: false,
            stdin: false,
            timeout_ms: Some(DEFAULT_EXEC_TIMEOUT_MS),
        })
        .unwrap()
        .len();
        let v2_fits = MAX_EXEC_PAYLOAD_BYTES - v2_base_len;
        let v2_exact_arg = vec!["a".repeat(v2_fits)];
        let v2_exact = WireExecV2 {
            op: "exec",
            argv: Argv {
                command: "x",
                args: &v2_exact_arg,
            },
            cwd: None,
            env: &empty_env,
            admin: false,
            desktop: false,
            stdin: false,
            timeout_ms: Some(DEFAULT_EXEC_TIMEOUT_MS),
        };
        assert_eq!(
            serde_json::to_vec(&v2_exact).unwrap().len(),
            MAX_EXEC_PAYLOAD_BYTES
        );
        assert!(check_serialized_size(&v2_exact, MAX_EXEC_PAYLOAD_BYTES).is_ok());

        let v2_over_arg = vec!["a".repeat(v2_fits + 1)];
        let v2_over = WireExecV2 {
            op: "exec",
            argv: Argv {
                command: "x",
                args: &v2_over_arg,
            },
            cwd: None,
            env: &empty_env,
            admin: false,
            desktop: false,
            stdin: false,
            timeout_ms: Some(DEFAULT_EXEC_TIMEOUT_MS),
        };
        assert_eq!(
            serde_json::to_vec(&v2_over).unwrap().len(),
            MAX_EXEC_PAYLOAD_BYTES + 1
        );
        assert!(check_serialized_size(&v2_over, MAX_EXEC_PAYLOAD_BYTES).is_err());

        // Exact 65,536 / 65,537 byte boundary through validate_exec_request (enforcing both v1 & v2).
        let v1_base_len = serde_json::to_vec(&WireExecV1 {
            kind: "exec",
            command: "x",
            args: &[String::new()],
            cwd: None,
            env: EnvPairs(&empty_env),
            admin: false,
            desktop: false,
            timeout_ms: Some(DEFAULT_EXEC_TIMEOUT_MS),
        })
        .unwrap()
        .len();
        let v1_fits = MAX_EXEC_PAYLOAD_BYTES - v1_base_len;
        let req_at_limit = ExecRequest {
            command: "x".into(),
            args: vec!["a".repeat(v1_fits)],
            cwd: None,
            env: BTreeMap::new(),
            admin: false,
            desktop: false,
            stdin: None,
            stdin_base64: None,
            timeout_ms: None,
            wait_ms: None,
        };
        assert!(validate_exec_request(&req_at_limit).is_ok());

        let req_over_limit = ExecRequest {
            command: "x".into(),
            args: vec!["a".repeat(v1_fits + 1)],
            cwd: None,
            env: BTreeMap::new(),
            admin: false,
            desktop: false,
            stdin: None,
            stdin_base64: None,
            timeout_ms: None,
            wait_ms: None,
        };
        assert!(validate_exec_request(&req_over_limit).is_err());

        // Exact 65,536 / 65,537 byte v2 OPEN boundary WITH explicit stdin (128 KiB), where legacy v1
        // serialization would exceed 65,536 bytes but v2 OPEN fits exactly.
        let v2_stdin_base_len = serde_json::to_vec(&WireExecV2 {
            op: "exec",
            argv: Argv {
                command: "x",
                args: &[String::new()],
            },
            cwd: None,
            env: &empty_env,
            admin: false,
            desktop: false,
            stdin: true,
            timeout_ms: Some(DEFAULT_EXEC_TIMEOUT_MS),
        })
        .unwrap()
        .len();
        let v2_stdin_fits = MAX_EXEC_PAYLOAD_BYTES - v2_stdin_base_len;
        assert_eq!(v2_stdin_fits, 65_460);

        let v2_stdin_at_limit = ExecRequest {
            command: "x".into(),
            args: vec!["a".repeat(v2_stdin_fits)],
            cwd: None,
            env: BTreeMap::new(),
            admin: false,
            desktop: false,
            stdin: Some("\0".repeat(MAX_EXEC_STDIN_BYTES)),
            stdin_base64: None,
            timeout_ms: None,
            wait_ms: None,
        };
        assert!(validate_exec_request(&v2_stdin_at_limit).is_ok());

        let v2_stdin_over_limit = ExecRequest {
            args: vec!["a".repeat(v2_stdin_fits + 1)],
            ..v2_stdin_at_limit
        };
        assert!(validate_exec_request(&v2_stdin_over_limit).is_err());
    }

    #[test]
    fn validates_exec_stdin_text_binary_bounds_and_never_leaks_content() {
        let base = ExecRequest {
            command: "/bin/cat".into(),
            args: vec![],
            cwd: None,
            env: BTreeMap::new(),
            admin: false,
            desktop: false,
            stdin: None,
            stdin_base64: None,
            timeout_ms: Some(5000),
            wait_ms: None,
        };

        // Empty explicit stdin and NUL-containing UTF-8 text are valid.
        let empty_text = ExecRequest {
            stdin: Some(String::new()),
            ..base.clone()
        };
        assert_eq!(decode_exec_stdin(&empty_text).unwrap(), Some(Vec::new()));
        assert!(validate_exec_request(&empty_text).is_ok());

        let with_nul = ExecRequest {
            stdin: Some("a\0b\n".into()),
            ..base.clone()
        };
        assert_eq!(
            decode_exec_stdin(&with_nul).unwrap(),
            Some(b"a\0b\n".to_vec())
        );
        assert!(validate_exec_request(&with_nul).is_ok());

        // Binary base64 round-trip (including non-UTF-8 bytes and NUL).
        let raw_bin = vec![0x00, 0xff, 0xfe, 0x01, 0x80];
        let b64_req = ExecRequest {
            stdin_base64: Some(base64::engine::general_purpose::STANDARD.encode(&raw_bin)),
            ..base.clone()
        };
        assert_eq!(decode_exec_stdin(&b64_req).unwrap(), Some(raw_bin));
        assert!(validate_exec_request(&b64_req).is_ok());

        let empty_b64 = ExecRequest {
            stdin_base64: Some(String::new()),
            ..base.clone()
        };
        assert_eq!(decode_exec_stdin(&empty_b64).unwrap(), Some(Vec::new()));

        // Mutual exclusion.
        let both = ExecRequest {
            stdin: Some("secret-text".into()),
            stdin_base64: Some("c2VjcmV0".into()),
            ..base.clone()
        };
        let err = validate_exec_request(&both).unwrap_err().to_string();
        assert!(err.contains("cannot be combined"), "{err}");
        assert!(!err.contains("secret-text") && !err.contains("c2VjcmV0"));

        // Invalid base64 (bad alphabet, missing padding, whitespace, non-canonical trailing bits)
        // must fail with static error text that never leaks input.
        for bad in [
            "not-valid!base64-secret",
            "YQ",     // missing padding
            "YQ==\n", // trailing whitespace
            "AB==",   // non-canonical trailing bits
            "YQ == ", // embedded whitespace
        ] {
            let req = ExecRequest {
                stdin_base64: Some(bad.into()),
                ..base.clone()
            };
            let err = validate_exec_request(&req).unwrap_err().to_string();
            assert!(err.contains("valid standard base64"), "{bad:?}: {err}");
            assert!(!err.contains(bad), "leaked input in error: {err}");
        }

        // Exact 128 KiB stdin limit (separate from 64 KiB OPEN limit).
        let max_text = ExecRequest {
            command: "/bin/cat".into(),
            args: vec!["x".repeat(60_000)],
            stdin: Some("\0".repeat(MAX_EXEC_STDIN_BYTES)),
            ..base.clone()
        };
        assert!(validate_exec_request(&max_text).is_ok());

        let over_text = ExecRequest {
            stdin: Some("s".repeat(MAX_EXEC_STDIN_BYTES + 1)),
            ..base.clone()
        };
        let err = validate_exec_request(&over_text).unwrap_err().to_string();
        assert!(err.contains("exceeds"), "{err}");
        assert!(!err.contains("ssss"), "{err}");

        let max_bin = vec![0xab; MAX_EXEC_STDIN_BYTES];
        let max_b64 = ExecRequest {
            stdin_base64: Some(base64::engine::general_purpose::STANDARD.encode(&max_bin)),
            ..base.clone()
        };
        assert_eq!(
            decode_exec_stdin(&max_b64).unwrap().unwrap().len(),
            MAX_EXEC_STDIN_BYTES
        );
        assert!(validate_exec_request(&max_b64).is_ok());

        // 131,073 bytes still encodes to 174,764 base64 chars, so post-decode length check must catch it.
        let over_bin_1 = vec![0xcd; MAX_EXEC_STDIN_BYTES + 1];
        let over_b64_1 = base64::engine::general_purpose::STANDARD.encode(&over_bin_1);
        assert_eq!(over_b64_1.len(), MAX_EXEC_STDIN_BASE64_BYTES);
        let over_b64_req = ExecRequest {
            stdin_base64: Some(over_b64_1),
            ..base.clone()
        };
        assert!(validate_exec_request(&over_b64_req).is_err());

        // > MAX_EXEC_STDIN_BASE64_BYTES fails without decoding.
        let huge_b64 = ExecRequest {
            stdin_base64: Some("A".repeat(MAX_EXEC_STDIN_BASE64_BYTES + 4)),
            ..base.clone()
        };
        let err = validate_exec_request(&huge_b64).unwrap_err().to_string();
        assert!(err.contains("exceeds"), "{err}");
    }

    #[test]
    fn validates_cp_request_paths_and_bounds() {
        let base = CpRequest {
            direction: CpDirection::Upload,
            folder: "in".into(),
            host_path: "sub/file.txt".into(),
            guest_path: "/tmp/file.txt".into(),
            recursive: false,
            timeout_ms: Some(30_000),
            wait_ms: None,
        };
        assert!(validate_cp_request(&base).is_ok());

        let mut dotfile = base.clone();
        dotfile.host_path = "sub/.hidden/a..b.txt".into();
        assert!(validate_cp_request(&dotfile).is_ok());
        assert!(path_has_hidden_component(&dotfile.host_path));
        assert!(path_has_hidden_component(".env"));
        assert!(!path_has_hidden_component("sub/a..b.txt"));
        assert!(!path_has_hidden_component("."));

        // Recursive upload allows host_path "." ONLY with concrete guest_path (no trailing slash).
        let rec_root_up = CpRequest {
            recursive: true,
            host_path: ".".into(),
            guest_path: "/tmp/project".into(),
            ..base.clone()
        };
        assert!(validate_cp_request(&rec_root_up).is_ok());

        for trailing_guest in ["/tmp/project/", r"C:\work\project\"] {
            let bad = CpRequest {
                guest_path: trailing_guest.into(),
                ..rec_root_up.clone()
            };
            assert!(
                validate_cp_request(&bad).is_err(),
                "expected error for guest_path {trailing_guest:?}"
            );
        }

        // Recursive download rejects host_path ".".
        let rec_root_down = CpRequest {
            direction: CpDirection::Download,
            recursive: true,
            host_path: ".".into(),
            guest_path: "/tmp/out".into(),
            ..base.clone()
        };
        assert!(validate_cp_request(&rec_root_down).is_err());

        // Recursive download allows a named relative subdirectory.
        let rec_sub_down = CpRequest {
            host_path: "run-1/out".into(),
            ..rec_root_down
        };
        assert!(validate_cp_request(&rec_sub_down).is_ok());

        // Recursive upload still rejects ./sub, sub/., .., etc.
        for bad_rec in ["./sub", "sub/.", "../out", "a/../b", "/abs", "sub/", "a\\b"] {
            let bad = CpRequest {
                recursive: true,
                host_path: bad_rec.into(),
                ..base.clone()
            };
            assert!(
                validate_cp_request(&bad).is_err(),
                "expected error for recursive host_path {bad_rec:?}"
            );
        }

        for bad_host in [
            "",
            "/",
            "/abs/path",
            "trailing/",
            "a//b",
            ".",
            "..",
            "../escape",
            "a/../b",
            "a/./b",
            "a/..",
            "a\\b",
            "C:foo",
            "c:/foo",
            "a\0b",
        ] {
            let mut req = base.clone();
            req.host_path = bad_host.into();
            assert!(
                validate_cp_request(&req).is_err(),
                "expected error for host_path {bad_host:?}"
            );
        }

        let mut long_host = base.clone();
        long_host.host_path = "a".repeat(MAX_PATH_BYTES + 1);
        assert!(validate_cp_request(&long_host).is_err());

        let mut bad_folder = base.clone();
        bad_folder.folder = "-bad".into();
        assert!(validate_cp_request(&bad_folder).is_err());

        for bad_guest in ["", "a\0b"] {
            let mut req = base.clone();
            req.guest_path = bad_guest.into();
            assert!(validate_cp_request(&req).is_err());
        }
        let mut long_guest = base.clone();
        long_guest.guest_path = "g".repeat(MAX_PATH_BYTES + 1);
        assert!(validate_cp_request(&long_guest).is_err());

        let mut bad_timeout = base.clone();
        bad_timeout.timeout_ms = Some(0);
        assert!(validate_cp_request(&bad_timeout).is_err());
        bad_timeout.timeout_ms = Some(MAX_EXEC_TIMEOUT_MS + 1);
        assert!(validate_cp_request(&bad_timeout).is_err());

        // Whole-folder '.' uploads reject non-concrete guest_path values (trailing '/'/'\' or '.'/'..').
        for bad_guest in [
            "/tmp/dst/",
            r"C:\dst\",
            ".",
            "..",
            "/tmp/.",
            "/tmp/..",
            r"C:\.",
            r"C:\..",
            "C:",
            "C:.",
            "C:..",
        ] {
            let mut req = base.clone();
            req.recursive = true;
            req.host_path = ".".into();
            req.guest_path = bad_guest.into();
            assert!(
                validate_cp_request(&req).is_err(),
                "expected error for guest_path {bad_guest:?}"
            );
        }
    }

    #[test]
    fn validates_cp_response_skipped_entries_as_relative_paths() {
        let valid = CpResponse {
            bytes: 42,
            error: None,
            message: None,
            files: Some(2),
            skipped: vec![
                "a.txt".into(),
                "sub/dir/b.txt".into(),
                "dir/.hidden".into(),
                "café/.git".into(),
                "my docs/report.pdf".into(),
                "docs/Report (1).pdf".into(),
                "O'Brien/report.pdf".into(),
                "my docs/report - final.pdf".into(),
                "C++/main.cpp".into(),
                "docs (1)/file.txt".into(),
                "@scope/lib/.git".into(),
                "cafe\u{0301}/.git".into(),
            ],
            skipped_total: None,
        };
        assert!(validate_cp_response(&valid).is_ok());

        for bad in [
            "/mock/root/f1",
            "could not read /srv/ReviewFixtureMcp6/rw/sub/lost",
            "could not read \u{2018}/srv/ReviewFixtureMcp6/rw/sub/lost\u{2019}",
            "\u{2018}/srv/ReviewFixtureMcp6/rw/sub/lost\u{2019}",
            "\u{201C}/srv/ReviewFixtureMcp6/rw/sub/lost\u{201D}",
            "\u{201E}/srv/ReviewFixtureMcp6/rw/sub/lost\u{201C}",
            "\u{00AB}/srv/ReviewFixtureMcp6/rw/sub/lost\u{00BB}",
            "\"/srv/ReviewFixtureMcp6/rw/sub/lost\"",
            "'/srv/ReviewFixtureMcp6/rw/sub/lost'",
            "file:/srv/ReviewFixtureMcp6/rw/sub/lost",
            "file:///srv/ReviewFixtureMcp6/rw/sub/lost",
            "tar -C/srv/ReviewFixtureMcp6/rw/sub/lost",
            "-C/srv/ReviewFixtureMcp6/rw/sub/lost",
            "path=/srv/ReviewFixtureMcp6/rw/sub/lost",
            "could not read (/srv/ReviewFixtureMcp6/rw/sub/lost)",
            r"C:\Users\secret\f2",
            "C:/Users/secret/f2",
            "c:relative-drive",
            r"\\server\share\f2",
            r"\rooted\f2",
            "../other/f3",
            "a/../b",
            ".",
            "./a",
            "a/.",
            "",
            "a/",
            "a//b",
            "~/secret",
            "%2Fsrv%2Fsecret",
            "bad\0name",
            "bad\nname",
        ] {
            let resp = CpResponse {
                skipped: vec![bad.into()],
                ..CpResponse::default()
            };
            let err = validate_cp_response(&resp).unwrap_err().to_string();
            assert_eq!(
                err, "cp response skipped entry must be a relative path",
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn validates_lens_identifiers_and_requests() {
        for ok_id in ["e1", "e42", "h4101-1", "g1840-2", "h0-0"] {
            assert!(validate_lens_event_id(ok_id).is_ok(), "{ok_id}");
        }
        for bad_id in [
            "", "e", "h1", "h1-", "h-1", "x1-1", "../e1", "--id", "e1;rm", "e1\0",
        ] {
            assert!(validate_lens_event_id(bad_id).is_err(), "{bad_id}");
        }

        for ok_run in ["run-001", "20261229T100000Z_abc.1", "r1"] {
            assert!(validate_lens_run_id(ok_run).is_ok(), "{ok_run}");
        }
        for bad_run in [
            "", "-run", ".hidden", "../other", "a/b", "a\\b", "run:1", "run 1",
        ] {
            assert!(validate_lens_run_id(bad_run).is_err(), "{bad_run}");
        }

        for ok_kind in ["gpu", "gpu.vram", "frame.presentmon", "proc.start"] {
            assert!(validate_lens_kind(ok_kind).is_ok(), "{ok_kind}");
        }
        for bad_kind in [
            "",
            "-gpu",
            ".gpu",
            "gpu.",
            "gpu..vram",
            "gpu/vram",
            "gpu vram",
        ] {
            assert!(validate_lens_kind(bad_kind).is_err(), "{bad_kind}");
        }

        for ok_dur in ["1ns", "500ms", "5s", "2m", "1h"] {
            assert!(validate_lens_duration("window", ok_dur).is_ok(), "{ok_dur}");
        }
        for bad_dur in ["", "0s", "-5s", "5", "5d", "s", "01s", "5s;ls"] {
            assert!(
                validate_lens_duration("window", bad_dur).is_err(),
                "{bad_dur}"
            );
        }

        let valid_tl = LensTimelineRequest {
            run_id: Some("run-1".into()),
            source: Some(crate::LensEventSource::Host),
            kind: Some("gpu.vram".into()),
            pid: Some(4120),
            proc: Some("Game.exe".into()),
            gpu_context: Some(2),
            since_ns: Some(100),
            until_ns: Some(200),
            around: Some("h4101-1".into()),
            window: Some("5s".into()),
            last: None,
            limit: Some(50),
            offset: Some(10),
        };
        assert!(validate_lens_timeline_request(&valid_tl).is_ok());

        let mut inverted_range = valid_tl.clone();
        inverted_range.since_ns = Some(300);
        inverted_range.until_ns = Some(200);
        assert!(validate_lens_timeline_request(&inverted_range).is_err());

        let mut window_without_around = LensTimelineRequest {
            window: Some("5s".into()),
            ..Default::default()
        };
        assert!(validate_lens_timeline_request(&window_without_around).is_err());
        window_without_around.around = Some("e1".into());
        assert!(validate_lens_timeline_request(&window_without_around).is_ok());

        let last_with_since = LensTimelineRequest {
            last: Some("5s".into()),
            since_ns: Some(100),
            ..Default::default()
        };
        assert!(validate_lens_timeline_request(&last_with_since).is_err());

        for bad_limit in [Some(0), Some(MAX_LENS_TIMELINE_LIMIT + 1)] {
            let req = LensTimelineRequest {
                limit: bad_limit,
                ..Default::default()
            };
            assert!(validate_lens_timeline_request(&req).is_err());
        }

        let bad_proc = LensTimelineRequest {
            proc: Some("/usr/bin/app".into()),
            ..Default::default()
        };
        assert!(validate_lens_timeline_request(&bad_proc).is_err());

        let valid_rep = LensReportRequest {
            event_id: "h5201-2".into(),
            run_id: Some("run-1".into()),
            window: Some("5s".into()),
            context_limit: Some(10),
        };
        assert!(validate_lens_report_request(&valid_rep).is_ok());

        let mut over_ctx = valid_rep.clone();
        over_ctx.context_limit = Some(MAX_LENS_CONTEXT_LIMIT + 1);
        assert!(validate_lens_report_request(&over_ctx).is_err());
    }
}
