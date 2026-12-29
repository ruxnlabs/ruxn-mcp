use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const MCP_STREAM_LIMIT: usize = 32 * 1024;
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 600_000;
pub const DEFAULT_CP_TIMEOUT_MS: u64 = 120_000;
pub const MAX_EXEC_TIMEOUT_MS: u64 = 600_000;
pub const MAX_AGENT_WAIT_MS: u64 = 600_000;
pub const MAX_EXEC_PAYLOAD_BYTES: usize = 65_536;
/// Maximum decoded stdin payload accepted for a single `exec` call (128 KiB).
/// Encoded as standard base64 (`MAX_EXEC_STDIN_BASE64_BYTES` = 174,764 bytes), this fits
/// alongside a full 64 KiB `OPEN` frame inside `guesthouse-vm mcp-agent`'s 256 KiB JSON line
/// while streaming to the guest over multi-frame `DATA`/`CREDIT`.
pub const MAX_EXEC_STDIN_BYTES: usize = 128 * 1024;
pub const MAX_EXEC_STDIN_BASE64_BYTES: usize = MAX_EXEC_STDIN_BYTES.div_ceil(3) * 4;
pub const MAX_PATH_BYTES: usize = 4096;
/// Capability advertised by `/v1/capabilities` when `POST /v1/targets/{id}/exec` supports `stdin` / `stdin_base64`.
pub const CAPABILITY_EXEC_STDIN: &str = "exec_stdin";
/// Capability advertised by `/v1/capabilities` when `POST /v1/targets/{id}/cp` supports `recursive: true`.
pub const CAPABILITY_CP_RECURSIVE: &str = "cp_recursive";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpFolderMode {
    Read,
    Write,
    ReadWrite,
}

impl McpFolderMode {
    pub fn allows_upload(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    pub fn allows_download(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpFolderSummary {
    pub name: String,
    pub mode: McpFolderMode,
    /// Names that begin with a dot can be copied too. Without this they are refused.
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecErrorKind {
    Timeout,
    VmNotRunning,
    AgentUnreachable,
    StartFailed,
    NoDesktopSession,
    Busy,
    Cancelled,
    ConnectionLost,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExecRequest {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub admin: bool,
    /// Give it the environment of the desktop session that the guest's user is signed in to, or don't start it.
    /// On Windows every command has it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub desktop: bool,
    /// Optional UTF-8 text to pass to the command's stdin (mutually exclusive with `stdin_base64`).
    /// When omitted or null, stdin is closed immediately (EOF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
    /// Optional standard base64-encoded bytes to pass to the command's stdin (mutually exclusive with `stdin`).
    /// Use this for binary input or bytes that are not valid UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// How long to wait for the agent of a machine that is starting, before `timeout_ms` begins to count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

impl ExecRequest {
    pub fn has_stdin(&self) -> bool {
        self.stdin.is_some() || self.stdin_base64.is_some()
    }
}

struct RedactedEnv<'a>(&'a BTreeMap<String, String>);

impl fmt::Debug for RedactedEnv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for key in self.0.keys() {
            map.entry(key, &"<redacted>");
        }
        map.finish()
    }
}

impl fmt::Debug for ExecRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecRequest")
            .field("command", &self.command)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("env", &RedactedEnv(&self.env))
            .field("admin", &self.admin)
            .field("desktop", &self.desktop)
            .field("stdin", &self.stdin.as_ref().map(|_| "<redacted>"))
            .field(
                "stdin_base64",
                &self.stdin_base64.as_ref().map(|_| "<redacted>"),
            )
            .field("timeout_ms", &self.timeout_ms)
            .field("wait_ms", &self.wait_ms)
            .finish()
    }
}

pub(crate) fn is_false(b: &bool) -> bool {
    !*b
}

const REDACTED_DIAGNOSTIC: &str = "<redacted: diagnostic contained request input>";
const V1_AGENT_SOCK_STDIN_SUFFIX: &str = "isn't on agent.sock, which exec stdin requires, so update Guesthouse Tools in the guest and restart the machine.";
const V1_AGENT_SOCK_STDIN_STATIC: &str = "This guest isn't on agent.sock, which exec stdin requires, so update Guesthouse Tools in the guest and restart the machine.";

/// Compile-time constant diagnostic messages produced by `guesthouse-vm mcp-agent`, `ruxn-api`,
/// and `ruxn-backend` that never embed user input and remain safe to surface verbatim even when
/// `stdin`, `stdin_base64`, or `env` is supplied.
const KNOWN_SAFE_PEER_DIAGNOSTICS: &[&str] = &[
    "The request has a field that its op doesn't take.",
    "stdin_base64 has to be valid base64 text.",
    "stdin_base64 is too large: at most 131072 bytes are allowed.",
    "This guest can't take standard input for a command yet, so update Guesthouse Tools in the guest. If it has the newest, shut the machine down and start it again.",
    "The time was up before the command was sent, so nothing was started.",
    "The request isn't a JSON object.",
    "No machine has that id or name, or more than one has the name. Give its id.",
    "desktop and admin don't go together: the session has no such rights.",
    "The input ended before a request came.",
    "It was cancelled before a request came.",
    "Guesthouse isn't set up right on this PC.",
    "stdin and stdin_base64 cannot be combined",
    "stdin_base64 must be valid standard base64",
    "exec stdin exceeds 131072 bytes",
    "Windows host local MCP exec/cp is not supported yet",
    "guesthouse-vm CLI is not present on this host",
    "this guesthouse-vm binary does not support 'mcp-agent'; upgrade Guesthouse to use exec/cp",
    "this guesthouse-vm does not know 'stdin' yet, so nothing was run; upgrade Guesthouse to use it",
    "this guesthouse-vm does not know 'desktop' yet, so nothing was run; upgrade Guesthouse to use it",
    "this guesthouse-vm does not know 'wait_ms' yet, so nothing was run; upgrade Guesthouse to use it",
    "this guesthouse-vm does not know 'desktop' or 'stdin' yet, so nothing was run; upgrade Guesthouse to use them",
    "this guesthouse-vm does not know 'wait_ms' or 'stdin' yet, so nothing was run; upgrade Guesthouse to use them",
    "this guesthouse-vm does not know 'desktop' or 'wait_ms' yet, so nothing was run; upgrade Guesthouse to use them",
    "this guesthouse-vm does not know 'desktop', 'wait_ms' or 'stdin' yet, so nothing was run; upgrade Guesthouse to use them",
    "remote fleet backend does not advertise 'exec_stdin' support, so nothing was run; upgrade the fleet server",
    V1_AGENT_SOCK_STDIN_STATIC,
];

/// Compile-time constant `cp` diagnostic messages that contain `/` or `\` as part of fixed prose
/// (never runtime host paths) and remain safe to surface verbatim.
const KNOWN_SAFE_CP_DIAGNOSTICS: &[&str] = &[
    "this guesthouse-vm binary does not support 'mcp-agent'; upgrade Guesthouse to use exec/cp",
    "Windows host local MCP exec/cp is not supported yet",
    "guest_path must name a concrete target directory (without a trailing '/', '\\', '.' or '..') when host_path is '.'",
    "host_path must be relative and cannot start or end with '/'",
    "host_path cannot contain '\\'",
    "host_path cannot contain '.' or '..' components",
    "host_path cannot be '.' for recursive download: specify a new subdirectory inside the allowlisted folder",
    "host_path cannot have a Windows drive prefix",
    "target cannot start with '-' or contain '..'",
];

/// Returns a known-safe static diagnostic if `text` exactly matches an invariant `guesthouse-vm`
/// refusal/upgrade message (never echoing arbitrary peer bytes).
pub fn known_safe_peer_diagnostic(text: &str) -> Option<&'static str> {
    let trimmed = text.trim();
    if let Some(&exact) = KNOWN_SAFE_PEER_DIAGNOSTICS
        .iter()
        .find(|&&known| known == trimmed)
    {
        return Some(exact);
    }
    if trimmed.ends_with(V1_AGENT_SOCK_STDIN_SUFFIX) {
        return Some(V1_AGENT_SOCK_STDIN_STATIC);
    }
    None
}

/// Static replacement message for `CpResponse.message` when a peer diagnostic contains path-like
/// content that could expose a host path.
pub fn static_cp_result_message(error: Option<ExecErrorKind>) -> &'static str {
    match error {
        Some(ExecErrorKind::Timeout) => "copy timed out (<redacted>)",
        Some(ExecErrorKind::VmNotRunning) => "VM is not running (<redacted>)",
        Some(ExecErrorKind::AgentUnreachable) => {
            "guest agent is unreachable; nothing was copied (<redacted>)"
        }
        Some(ExecErrorKind::NoDesktopSession) => "no active desktop session (<redacted>)",
        Some(ExecErrorKind::Busy) => "guest agent is busy (<redacted>)",
        Some(ExecErrorKind::Cancelled) => "copy was cancelled (<redacted>)",
        Some(ExecErrorKind::ConnectionLost) => "connection to guest was lost (<redacted>)",
        Some(ExecErrorKind::StartFailed) => "copy could not be started (<redacted>)",
        None => "peer diagnostic omitted (<redacted>)",
    }
}

/// Matches structured `cp` refusals that quote a validated relative in-folder entry, such as
/// `"\"sub/.git\" is hidden."` or `"\"café/.git\" is a symlink."`, without permitting arbitrary
/// slash-bearing diagnostics such as `tar -C/srv/...`.
fn is_safe_structured_cp_entry_message(trimmed: &str) -> bool {
    const SAFE_SUFFIXES: &[&str] = &[
        "\" is hidden.",
        "\" is a symlink.",
        "\" is not a regular file.",
        "\" already exists.",
    ];
    let Some(rest) = trimmed.strip_prefix('"') else {
        return false;
    };
    for suffix in SAFE_SUFFIXES {
        if let Some(entry) = rest.strip_suffix(suffix)
            && crate::validate::is_valid_relative_cp_entry(entry)
        {
            return true;
        }
    }
    false
}

/// Returns true if `text` contains path-like indicators (any `/` or `\`, `..` traversal outside
/// `..=` and embedded filename dots, Windows drive prefixes, tilde paths, `file:` URIs,
/// percent-encoded separators, or control characters) that could expose host paths in `cp`
/// diagnostics.
pub fn contains_path_like_content(text: &str) -> bool {
    if text.contains('/') || text.contains('\\') || text.chars().any(char::is_control) {
        return true;
    }
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        // Tilde home path ('~', '~/...', '~user/...').
        if b == b'~' && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            return true;
        }
    }
    for i in 0..bytes.len().saturating_sub(1) {
        // Parent directory traversal component ('../', '/..', or standalone '..'), excluding '..='
        // and embedded dots inside filenames like 'a..b.txt'.
        if bytes[i] == b'.' && bytes[i + 1] == b'.' {
            let left_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let right_boundary = bytes
                .get(i + 2)
                .is_none_or(|&next| next != b'=' && !next.is_ascii_alphanumeric());
            if left_boundary && right_boundary {
                return true;
            }
        }
        // Windows drive prefix ('C:\...', 'C:/...', 'C:foo').
        if bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && bytes.get(i + 2).is_none_or(|b| !b.is_ascii_whitespace())
        {
            return true;
        }
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("file:") || lower.contains("%2f") || lower.contains("%5c")
}

/// Sanitizes an untrusted `cp` diagnostic so host paths can never be exposed while keeping clean
/// non-path messages, validated relative in-folder entry notices, and known-safe static
/// upgrade/validation messages intact.
pub fn sanitize_cp_peer_diagnostic(text: &str, fallback: &str) -> String {
    let trimmed = text.trim();
    if let Some(exact) = known_safe_peer_diagnostic(trimmed) {
        return exact.to_owned();
    }
    if let Some(&exact) = KNOWN_SAFE_CP_DIAGNOSTICS
        .iter()
        .find(|&&known| known == trimmed)
    {
        return exact.to_owned();
    }
    if is_safe_structured_cp_entry_message(trimmed) {
        return trimmed.to_owned();
    }
    if contains_path_like_content(trimmed) {
        return fallback.to_owned();
    }
    trimmed.to_owned()
}

/// Sanitizes `CpResponse.message` so host paths cannot leak while preserving `bytes`, `files`,
/// `error`, `skipped`, and clean non-path upgrade/refusal messages.
pub fn sanitize_cp_response(resp: &mut CpResponse) {
    let err_kind = resp.error;
    if let Some(msg) = resp.message.as_mut() {
        *msg = sanitize_cp_peer_diagnostic(msg, static_cp_result_message(err_kind));
    }
}

/// Static replacement message for `ExecResponse.message` when `stdin` was supplied and the peer
/// returned an unrecognized diagnostic string.
pub fn static_exec_result_message(error: Option<ExecErrorKind>) -> &'static str {
    match error {
        Some(ExecErrorKind::Timeout) => "command timed out (<redacted>)",
        Some(ExecErrorKind::VmNotRunning) => "VM is not running (<redacted>)",
        Some(ExecErrorKind::AgentUnreachable) => {
            "guest agent is unreachable; nothing was started (<redacted>)"
        }
        Some(ExecErrorKind::NoDesktopSession) => "no active desktop session (<redacted>)",
        Some(ExecErrorKind::Busy) => "guest agent is busy (<redacted>)",
        Some(ExecErrorKind::Cancelled) => "command was cancelled (<redacted>)",
        Some(ExecErrorKind::ConnectionLost) => "connection to guest was lost (<redacted>)",
        Some(ExecErrorKind::StartFailed) => "command could not be started (<redacted>)",
        None => "peer diagnostic omitted (<redacted>)",
    }
}

/// Sanitizes diagnostic strings and structured `ExecResponse.message` fields.
///
/// Whenever `stdin`, `stdin_base64`, or non-empty `env` is supplied, untrusted peer diagnostics
/// are NEVER echoed verbatim: only exact compile-time known-safe refusal/upgrade sentences pass
/// through, and everything else becomes a static diagnostic while preserving command
/// `stdout`/`stderr` and structured error kinds. For `cp` (`ExecRedactor::for_cp()`), decoding
/// errors become static and path-like peer diagnostics are replaced so host paths cannot leak.
#[derive(Clone, Default)]
pub struct ExecRedactor {
    has_stdin: bool,
    has_env: bool,
    redact_paths: bool,
    lens_strict: bool,
}

impl fmt::Debug for ExecRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecRedactor")
            .field("has_stdin", &self.has_stdin)
            .field("has_env", &self.has_env)
            .field("redact_paths", &self.redact_paths)
            .field("lens_strict", &self.lens_strict)
            .finish()
    }
}

impl ExecRedactor {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a redactor for `cp` calls that suppresses host-path-bearing peer diagnostics and
    /// replaces JSON decode errors with static messages.
    pub fn for_cp() -> Self {
        Self {
            has_stdin: false,
            has_env: false,
            redact_paths: true,
            lens_strict: false,
        }
    }

    /// Creates a redactor for Lens calls that requires strict `ApiErrorBody` JSON objects on HTTP
    /// errors, scrubs host paths and secrets from diagnostics, and returns static decode errors.
    pub fn for_lens() -> Self {
        Self {
            has_stdin: false,
            has_env: false,
            redact_paths: false,
            lens_strict: true,
        }
    }

    pub fn from_request(req: &ExecRequest) -> Self {
        Self::from_parts(&req.env, req.stdin.as_deref(), req.stdin_base64.as_deref())
    }

    pub fn from_parts(
        env: &BTreeMap<String, String>,
        stdin: Option<&str>,
        stdin_base64: Option<&str>,
    ) -> Self {
        Self {
            has_stdin: stdin.is_some() || stdin_base64.is_some(),
            has_env: !env.is_empty(),
            redact_paths: false,
            lens_strict: false,
        }
    }

    pub fn has_stdin(&self) -> bool {
        self.has_stdin
    }

    pub fn has_secrets(&self) -> bool {
        self.has_stdin || self.has_env
    }

    pub fn is_path_redacted(&self) -> bool {
        self.redact_paths
    }

    pub fn is_lens_strict(&self) -> bool {
        self.lens_strict
    }

    pub fn is_restricted(&self) -> bool {
        self.has_stdin || self.has_env || self.redact_paths || self.lens_strict
    }

    /// Sanitizes an untrusted peer diagnostic string.
    ///
    /// Whenever `stdin`, `stdin_base64`, or `env` is present on the request, only exact
    /// known-safe compile-time diagnostics pass through; any unrecognized text is replaced
    /// completely with `fallback` (zero peer bytes echoed). For `cp`, path-like diagnostics are
    /// replaced with `fallback` while preserving clean non-path messages. For `lens`, secrets,
    /// host paths, and control characters are scrubbed inline (falling back to `fallback` if empty).
    pub fn sanitize_peer_error(&self, text: &str, fallback: &str) -> String {
        if self.has_secrets() {
            return known_safe_peer_diagnostic(text)
                .unwrap_or(fallback)
                .to_owned();
        }
        if self.redact_paths {
            return sanitize_cp_peer_diagnostic(text, fallback);
        }
        if self.lens_strict {
            let cleaned = crate::redact::sanitize_diagnostic_text(text, &[], &[]);
            if cleaned.is_empty() {
                return fallback.to_owned();
            }
            return cleaned;
        }
        text.to_owned()
    }

    /// Returns a strictly static fallback for JSON decoding errors on sensitive `exec` or `cp`
    /// responses so malformed fields can never echo `stdin`, `env`, or host paths.
    pub fn sanitize_decode_error(&self, text: &str, fallback: &str) -> String {
        if self.is_restricted() {
            return fallback.to_owned();
        }
        text.to_owned()
    }

    /// Convenience alias for `sanitize_peer_error` with a generic redacted fallback.
    pub fn redact_diagnostic(&self, text: &str) -> String {
        self.sanitize_peer_error(text, REDACTED_DIAGNOSTIC)
    }

    /// Sanitizes `ExecResponse.message` while preserving command `stdout`/`stderr` and error kind.
    pub fn redact_exec_response(&self, resp: &mut ExecResponse) {
        let err_kind = resp.error;
        if let Some(msg) = resp.message.as_mut() {
            *msg = self.sanitize_peer_error(msg, static_exec_result_message(err_kind));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExecResponse {
    pub exit_code: Option<i64>,
    pub error: Option<ExecErrorKind>,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub killed_children: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CpDirection {
    Upload,
    Download,
}

impl CpDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CpRequest {
    pub direction: CpDirection,
    pub folder: String,
    pub host_path: String,
    pub guest_path: String,
    /// Copy a directory tree recursively instead of a single file (defaults to false).
    #[serde(default, skip_serializing_if = "is_false")]
    pub recursive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// How long to wait for the agent of a machine that is starting, before `timeout_ms` begins to count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CpResponse {
    pub bytes: u64,
    pub error: Option<ExecErrorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Number of regular files copied (0 for an empty directory; omitted by peers that only report `bytes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<u64>,
    /// Relative names of entries that were skipped, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use schemars::schema_for;
    use serde_json::Value;

    #[test]
    fn exec_request_debug_redacts_env_values_and_stdin_and_keeps_keys() {
        let mut env = BTreeMap::new();
        env.insert("API_TOKEN".into(), "super-secret-token-value".into());
        env.insert("EMPTY".into(), String::new());
        let req = ExecRequest {
            command: "/usr/bin/env".into(),
            args: vec!["-0".into()],
            cwd: Some("/tmp".into()),
            env,
            admin: false,
            desktop: false,
            stdin: Some("top-secret-stdin-text".into()),
            stdin_base64: Some("c2VjcmV0LWJpbmFyeQ==".into()),
            timeout_ms: Some(5000),
            wait_ms: None,
        };
        let dbg = format!("{req:?}");
        assert!(dbg.contains("API_TOKEN"), "{dbg}");
        assert!(dbg.contains("EMPTY"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("super-secret-token-value"), "{dbg}");
        assert!(!dbg.contains("top-secret-stdin-text"), "{dbg}");
        assert!(!dbg.contains("c2VjcmV0LWJpbmFyeQ=="), "{dbg}");
    }

    #[test]
    fn exec_response_serialization_and_schema_match_contract() {
        let ok = ExecResponse {
            exit_code: Some(0),
            error: None,
            duration_ms: 42,
            stdout: "ok\n".into(),
            stderr: String::new(),
            truncated: false,
            message: None,
            killed_children: false,
        };
        let ok_val = serde_json::to_value(&ok).unwrap();
        let obj = ok_val.as_object().unwrap();
        assert_eq!(obj["exit_code"], 0);
        assert_eq!(obj["error"], Value::Null);
        assert_eq!(obj["duration_ms"], 42);
        assert_eq!(obj["stdout"], "ok\n");
        assert_eq!(obj["stderr"], "");
        assert_eq!(obj["truncated"], false);
        assert!(!obj.contains_key("message"));
        assert!(!obj.contains_key("killed_children"));
        assert!(!obj.contains_key("timed_out"));

        let timed_out = ExecResponse {
            exit_code: None,
            error: Some(ExecErrorKind::Timeout),
            duration_ms: 600_000,
            stdout: "partial".into(),
            stderr: String::new(),
            truncated: false,
            message: Some("command timed out".into()),
            killed_children: true,
        };
        let to_val = serde_json::to_value(&timed_out).unwrap();
        assert_eq!(to_val["exit_code"], Value::Null);
        assert_eq!(to_val["error"], "timeout");
        assert_eq!(to_val["message"], "command timed out");
        assert_eq!(to_val["killed_children"], true);

        let schema = serde_json::to_value(schema_for!(ExecResponse)).unwrap();
        let props = schema["properties"].as_object().unwrap();
        for field in [
            "exit_code",
            "error",
            "duration_ms",
            "stdout",
            "stderr",
            "truncated",
            "message",
            "killed_children",
        ] {
            assert!(props.contains_key(field), "missing schema field {field}");
        }
        assert!(!props.contains_key("timed_out"));

        let kind_schema = serde_json::to_value(schema_for!(ExecErrorKind)).unwrap();
        let variants: Vec<&str> = kind_schema["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            variants,
            vec![
                "timeout",
                "vm_not_running",
                "agent_unreachable",
                "start_failed",
                "no_desktop_session",
                "busy",
                "cancelled",
                "connection_lost",
            ]
        );
    }

    #[test]
    fn exec_error_kind_round_trips_no_desktop_session() {
        let raw = r#"{"exit_code":null,"error":"no_desktop_session","duration_ms":15,"stdout":"","stderr":"","truncated":false,"message":"no active desktop session"}"#;
        let parsed: ExecResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.exit_code, None);
        assert_eq!(parsed.error, Some(ExecErrorKind::NoDesktopSession));
        assert_eq!(parsed.message.as_deref(), Some("no active desktop session"));

        let serialized = serde_json::to_value(&parsed).unwrap();
        assert_eq!(serialized["exit_code"], Value::Null);
        assert_eq!(serialized["error"], "no_desktop_session");

        let minimal_exec: ExecResponse =
            serde_json::from_str(r#"{"duration_ms":0,"stdout":"","stderr":"","truncated":false}"#)
                .unwrap();
        assert_eq!(minimal_exec.exit_code, None);
        assert_eq!(minimal_exec.error, None);

        let minimal_cp: CpResponse = serde_json::from_str(r#"{"bytes":0}"#).unwrap();
        assert_eq!(minimal_cp.bytes, 0);
        assert_eq!(minimal_cp.error, None);
    }

    #[test]
    fn cp_response_round_trips_files_skipped_and_ignores_unknown_fields() {
        let parsed: CpResponse =
            serde_json::from_str(r#"{"bytes":1024,"error":null,"files":1,"future":true}"#).unwrap();
        assert_eq!(parsed.bytes, 1024);
        assert_eq!(parsed.error, None);
        assert_eq!(parsed.message, None);
        assert_eq!(parsed.files, Some(1));
        assert!(parsed.skipped.is_empty());

        let empty_dir: CpResponse =
            serde_json::from_str(r#"{"bytes":0,"error":null,"files":0}"#).unwrap();
        assert_eq!(empty_dir.bytes, 0);
        assert_eq!(empty_dir.files, Some(0));
        let empty_dir_json = serde_json::to_value(&empty_dir).unwrap();
        assert_eq!(empty_dir_json["files"], 0);
        assert!(empty_dir_json.get("skipped").is_none());

        let with_skipped: CpResponse =
            serde_json::from_str(r#"{"bytes":10,"error":null,"files":1,"skipped":["bad.sock"]}"#)
                .unwrap();
        assert_eq!(with_skipped.skipped, vec!["bad.sock"]);

        let cp_req_default = CpRequest {
            direction: CpDirection::Upload,
            folder: "in".into(),
            host_path: "a.txt".into(),
            guest_path: "/tmp/a.txt".into(),
            recursive: false,
            timeout_ms: None,
            wait_ms: None,
        };
        let cp_req_val = serde_json::to_value(&cp_req_default).unwrap();
        assert!(cp_req_val.get("recursive").is_none(), "{cp_req_val}");

        let schema = serde_json::to_value(schema_for!(McpFolderSummary)).unwrap();
        let props = schema["properties"].as_object().unwrap();
        assert_eq!(props.len(), 3);
        assert!(props.contains_key("hidden"));
        assert!(props.contains_key("name"));
        assert!(props.contains_key("mode"));
        assert!(!props.contains_key("path"));

        let exec_req_schema = serde_json::to_value(schema_for!(ExecRequest)).unwrap();
        let exec_props = exec_req_schema["properties"].as_object().unwrap();
        assert!(exec_props.contains_key("stdin"));
        assert!(exec_props.contains_key("stdin_base64"));

        let cp_req_schema = serde_json::to_value(schema_for!(CpRequest)).unwrap();
        let cp_props = cp_req_schema["properties"].as_object().unwrap();
        assert!(cp_props.contains_key("recursive"));

        let cp_resp_schema = serde_json::to_value(schema_for!(CpResponse)).unwrap();
        let cp_resp_props = cp_resp_schema["properties"].as_object().unwrap();
        assert!(cp_resp_props.contains_key("files"));
        assert!(cp_resp_props.contains_key("skipped"));
    }

    #[test]
    fn timeout_and_stdin_limits_match_contract() {
        assert_eq!(DEFAULT_EXEC_TIMEOUT_MS, 600_000);
        assert_eq!(MAX_EXEC_TIMEOUT_MS, 600_000);
        assert_eq!(DEFAULT_CP_TIMEOUT_MS, 120_000);
        assert_eq!(MAX_EXEC_STDIN_BYTES, 128 * 1024);
        assert_eq!(MAX_EXEC_STDIN_BASE64_BYTES, 174_764);
    }

    #[test]
    fn exec_redactor_returns_static_diagnostics_when_stdin_present_and_keeps_known_safe_ones() {
        // Any arbitrary untrusted peer text when stdin is present becomes a static diagnostic
        // (zero bytes echoed: short 1/2-byte, multiline, 12-byte prefix, Unicode \u00e9, etc.).
        for (stdin, peer_msg, forbidden) in [
            ("A42Z\nother", "mock: A42Z", "A42Z"),
            ("Z", "fooZbar", "Z"),
            ("xy", "failed with xy and eHk=", "xy"),
            ("é", r#"escaped: \u00e9"#, r"\u00e9"),
            ("line1\nline2\nline3", "preview: line1\nline2", "line2"),
            (
                "TWELVEBYTES_plus_more_data",
                "short prefix: TWELVEBYTES_",
                "TWELVEBYTES_",
            ),
        ] {
            let r = ExecRedactor::from_parts(&BTreeMap::new(), Some(stdin), None);
            let out = r.sanitize_peer_error(peer_msg, "peer failed (<redacted>)");
            assert_eq!(out, "peer failed (<redacted>)");
            assert!(!out.contains(forbidden), "{out}");
        }

        // Known-safe static upgrade/refusal messages pass through verbatim.
        let r = ExecRedactor::from_parts(&BTreeMap::new(), Some("secret"), None);
        let older_guest = "This guest can't take standard input for a command yet, so update Guesthouse Tools in the guest. If it has the newest, shut the machine down and start it again.";
        assert_eq!(r.sanitize_peer_error(older_guest, "fallback"), older_guest);
        assert_eq!(
            r.sanitize_peer_error("Work isn't on agent.sock, which exec stdin requires, so update Guesthouse Tools in the guest and restart the machine.", "fallback"),
            V1_AGENT_SOCK_STDIN_STATIC
        );

        // ExecResponse.message uses static diagnostic while stdout/stderr/error stay intact.
        let mut resp = ExecResponse {
            exit_code: None,
            error: Some(ExecErrorKind::StartFailed),
            duration_ms: 5,
            stdout: "echoed xy".into(),
            stderr: "err xy".into(),
            truncated: false,
            message: Some("peer failed on xy and eHk=".into()),
            killed_children: false,
        };
        let r_xy = ExecRedactor::from_parts(&BTreeMap::new(), Some("xy"), None);
        r_xy.redact_exec_response(&mut resp);
        assert_eq!(resp.stdout, "echoed xy");
        assert_eq!(resp.stderr, "err xy");
        assert_eq!(resp.error, Some(ExecErrorKind::StartFailed));
        assert_eq!(
            resp.message.as_deref(),
            Some("command could not be started (<redacted>)")
        );

        // Without stdin, env values (including 1-2 byte, multiline, or partial prefixes) also
        // suppress arbitrary untrusted peer diagnostics while keeping known-safe sentences intact.
        for (env_val, peer_msg, forbidden) in [
            ("qZ", "value [qZ] was refused", "qZ"),
            ("Z", "fooZbar", "Z"),
            ("L1_SECRET\nL2_SECRET", "mock: L1_SECRET", "L1_SECRET"),
            ("FAKE_TOK_123456789", "truncated: FAKE_TOK_123", "FAKE_TOK"),
        ] {
            let r_env = ExecRedactor::from_parts(
                &BTreeMap::from([("TOK".into(), env_val.into())]),
                None,
                None,
            );
            let out = r_env.redact_diagnostic(peer_msg);
            assert_eq!(out, REDACTED_DIAGNOSTIC);
            assert!(!out.contains(forbidden), "{out}");
            assert_eq!(
                r_env.sanitize_peer_error(older_guest, "fallback"),
                older_guest
            );

            let mut env_resp = ExecResponse {
                exit_code: None,
                error: Some(ExecErrorKind::StartFailed),
                duration_ms: 5,
                stdout: "cmd stdout".into(),
                stderr: "cmd stderr".into(),
                truncated: false,
                message: Some(peer_msg.into()),
                killed_children: false,
            };
            r_env.redact_exec_response(&mut env_resp);
            assert_eq!(env_resp.stdout, "cmd stdout");
            assert_eq!(env_resp.stderr, "cmd stderr");
            assert_eq!(
                env_resp.message.as_deref(),
                Some("command could not be started (<redacted>)")
            );
        }

        // With neither stdin nor env, peer diagnostics pass through unchanged.
        let r_plain = ExecRedactor::empty();
        assert_eq!(r_plain.redact_diagnostic("plain error"), "plain error");
    }

    #[test]
    fn cp_redactor_sanitizes_host_paths_and_decode_errors_while_keeping_clean_messages() {
        let r = ExecRedactor::for_cp();
        for leaked in [
            "could not read /srv/PrivateReviewHostA/rw/sub/lost: Permission denied",
            "tar -C/srv/ReviewFixtureMcp6/rw/sub/lost failed",
            "\"/srv/ReviewFixtureMcp6/rw/sub/lost\" is hidden.",
            "\"tar -C/srv/ReviewFixtureMcp6/rw/sub/lost\" is hidden.",
            "\"\u{2018}/srv/ReviewFixtureMcp6/rw/sub/lost\u{2019}\" is hidden.",
            "\"\u{201C}/srv/ReviewFixtureMcp6/rw/sub/lost\u{201D}\" is hidden.",
            "\"\u{201E}/srv/ReviewFixtureMcp6/rw/sub/lost\u{201C}\" is hidden.",
            "\"\u{00AB}/srv/ReviewFixtureMcp6/rw/sub/lost\u{00BB}\" is hidden.",
            r"cannot open C:\PrivateHost\rw\sub\lost",
            "cannot open C:/PrivateHost/rw/sub/lost",
            r"cannot open \\server\share\secret",
            "open ../other/f3 failed",
            "open ~/secret failed",
            "open file:///srv/secret failed",
            "open %2Fsrv%2Fsecret failed",
            "line1\n/srv/secret",
        ] {
            let out = r.sanitize_peer_error(leaked, "copy failed (<redacted>)");
            assert_eq!(out, "copy failed (<redacted>)", "leaked: {leaked:?}");
        }

        // Decode errors on cp are always static even without slashes.
        assert_eq!(
            r.sanitize_decode_error(
                r#"invalid type: string "/srv/PrivateReviewHostA/rw/sub/lost", expected a sequence"#,
                "failed to decode json response during copy (<redacted>)"
            ),
            "failed to decode json response during copy (<redacted>)"
        );

        // Clean non-path messages, validated relative in-folder names (including non-ASCII),
        // trailing newlines on clean upgrade messages, and known-safe prose remain intact.
        for (input, expected) in [
            (
                "The guest can't copy directories yet: update Guesthouse Tools in it.",
                "The guest can't copy directories yet: update Guesthouse Tools in it.",
            ),
            (
                "The guest can't copy directories yet: update Guesthouse Tools in it.\n",
                "The guest can't copy directories yet: update Guesthouse Tools in it.",
            ),
            (
                "This guest can't copy directories yet, so update Guesthouse Tools in the guest. If it has the newest, shut the machine down and start it again.",
                "This guest can't copy directories yet, so update Guesthouse Tools in the guest. If it has the newest, shut the machine down and start it again.",
            ),
            ("\"sub/.git\" is hidden.", "\"sub/.git\" is hidden."),
            ("\"café/.git\" is hidden.", "\"café/.git\" is hidden."),
            ("too many bytes", "too many bytes"),
            (
                "timeout_ms must be 1..=600000",
                "timeout_ms must be 1..=600000",
            ),
            (
                "this guesthouse-vm binary does not support 'mcp-agent'; upgrade Guesthouse to use exec/cp",
                "this guesthouse-vm binary does not support 'mcp-agent'; upgrade Guesthouse to use exec/cp",
            ),
        ] {
            assert_eq!(r.sanitize_peer_error(input, "fallback"), expected);
        }

        // CpResponse.message with host path is replaced while bytes/files/error stay intact.
        let mut resp = CpResponse {
            bytes: 0,
            error: Some(ExecErrorKind::StartFailed),
            message: Some(
                "could not read /srv/PrivateReviewHostA/rw/sub/lost: Permission denied".into(),
            ),
            files: Some(0),
            skipped: Vec::new(),
        };
        sanitize_cp_response(&mut resp);
        assert_eq!(resp.bytes, 0);
        assert_eq!(resp.files, Some(0));
        assert_eq!(resp.error, Some(ExecErrorKind::StartFailed));
        assert_eq!(
            resp.message.as_deref(),
            Some("copy could not be started (<redacted>)")
        );
    }
}
