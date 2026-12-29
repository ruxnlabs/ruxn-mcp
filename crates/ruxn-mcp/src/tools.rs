//! Core MCP tool definitions and dispatch.

use std::collections::BTreeMap;

use base64::Engine;
use ruxn_api::{
    ClipboardRequest, CoordSpace, CpDirection, CpRequest, CreateSnapshotRequest,
    CreateTargetRequest, ExecRedactor, ExecRequest, ImageFormat, InputAction, InputRequest,
    PowerAction, ResizeRequest, ScreenshotData, ScreenshotParams, StepRequest, StreamMode,
    StreamTokenRequest, scrub_env_api_key,
};
use ruxn_backend::{Backend, BackendError};
use schemars::{JsonSchema, schema_for};
use serde::Deserialize;
use serde_json::{Value, json};

pub struct ToolResult {
    pub content: Vec<Value>,
    pub is_error: bool,
}

impl ToolResult {
    pub(crate) fn text(v: Value) -> Self {
        Self {
            content: vec![json!({
                "type": "text",
                "text": serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string()),
            })],
            is_error: false,
        }
    }

    fn image_with_meta(shot: &ScreenshotData, extra: Option<Value>) -> Self {
        let b64 = base64::engine::general_purpose::STANDARD.encode(&shot.bytes);
        let mut meta = json!({
            "width": shot.width,
            "height": shot.height,
            "format": shot.format.as_str(),
            "frame_number": shot.frame_number,
            "capture_us": shot.capture_us,
            "bytes": shot.bytes.len(),
        });
        if let (Some(obj), Some(Value::Object(ex))) = (meta.as_object_mut(), extra) {
            for (k, v) in ex {
                obj.insert(k, v);
            }
        }
        Self {
            content: vec![
                json!({
                    "type": "image",
                    "data": b64,
                    "mimeType": shot.format.mime_type(),
                }),
                json!({
                    "type": "text",
                    "text": serde_json::to_string(&meta).unwrap_or_default(),
                }),
            ],
            is_error: false,
        }
    }

    pub(crate) fn err(msg: impl Into<String>) -> Self {
        Self {
            content: vec![json!({
                "type": "text",
                "text": msg.into(),
            })],
            is_error: true,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct EmptyArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
struct CreateThrowawayArgs {
    from: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    cores: Option<u32>,
    #[serde(default)]
    ram_gib: Option<u32>,
    #[serde(default)]
    vram_gib: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PowerTargetArgs {
    target_id: String,
    action: PowerAction,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum SnapshotOp {
    List,
    Create,
    Restore,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SnapshotTargetArgs {
    target_id: String,
    op: SnapshotOp,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ScreenshotArgs {
    target_id: String,
    #[serde(default)]
    format: ImageFormat,
    #[serde(default)]
    quality: Option<u8>,
    #[serde(default)]
    max_width: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ActArgs {
    target_id: String,
    #[serde(default)]
    coord_space: CoordSpace,
    actions: Vec<InputAction>,
    #[serde(default)]
    return_screenshot: bool,
    #[serde(default)]
    settle_ms: Option<u64>,
    #[serde(default)]
    screenshot_format: ImageFormat,
    #[serde(default)]
    screenshot_quality: Option<u8>,
    #[serde(default)]
    screenshot_max_width: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ResizeDisplayArgs {
    target_id: String,
    width: u32,
    height: u32,
    #[serde(default)]
    scale: Option<f32>,
    #[serde(default)]
    refresh: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ClipboardArgs {
    target_id: String,
    text: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct HumanTakeoverArgs {
    target_id: String,
    #[serde(default)]
    mode: StreamMode,
}

#[derive(Deserialize, JsonSchema)]
struct ExecArgs {
    #[serde(alias = "vm")]
    target_id: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    desktop: bool,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    wait_ms: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CpArgs {
    #[serde(alias = "vm")]
    target_id: String,
    direction: CpDirection,
    folder: String,
    host_path: String,
    guest_path: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    wait_ms: Option<u64>,
}

pub(crate) fn schema_json<T: JsonSchema>() -> Value {
    let mut s = serde_json::to_value(schema_for!(T)).unwrap_or_else(|_| json!({"type": "object"}));
    if let Some(obj) = s.as_object_mut() {
        obj.remove("$schema");
    }
    s
}

pub fn list_tool_definitions() -> Vec<Value> {
    vec![
        tool_def(
            "list_targets",
            "List available VMs and paired physical remoteman hosts.",
            schema_json::<EmptyArgs>(),
        ),
        tool_def(
            "create_throwaway",
            "Copy a VM that is shut down as a throwaway, which is deleted once it has run and stopped, or when ttl_seconds are over. A name, if given, must not be one a machine has. Use the returned id for everything after.",
            schema_json::<CreateThrowawayArgs>(),
        ),
        tool_def(
            "power_target",
            "Control VM power state (start, stop, off, reset).",
            schema_json::<PowerTargetArgs>(),
        ),
        tool_def(
            "snapshot_target",
            "List, create, or restore VM snapshots. For restore, pass the snapshot's tag (when present) or name.",
            schema_json::<SnapshotTargetArgs>(),
        ),
        tool_def(
            "screenshot",
            "Capture the target's screen as it is now. The picture is at most 1280 wide unless max_width says otherwise; its width and height are returned with it.",
            schema_json::<ScreenshotArgs>(),
        ),
        tool_def(
            "act",
            "Execute 1..=64 mouse/keyboard/wait actions, optionally returning a screenshot taken after them. Pixel positions are positions in the last screenshot returned for the target, whatever size it was. Never type a password or other secret here: use secure_input.",
            schema_json::<ActArgs>(),
        ),
        tool_def(
            "resize_display",
            "Set the size of the target's screen (e.g. 1280x800 for VLM loops). The next screenshot shows the new size.",
            schema_json::<ResizeDisplayArgs>(),
        ),
        tool_def(
            "clipboard",
            "Set the target's clipboard text. For text the keyboard cannot type (letters outside ASCII), set it here and paste it with the hotkey ctrl+v. Never put a password or other secret here: use secure_input.",
            schema_json::<ClipboardArgs>(),
        ),
        tool_def(
            "human_takeover",
            "Get a remoteman:// link for a person to watch or take over the target from their own device. Give them the link and what `next` says: a device the machine has not paired with must be accepted by a person on the host first.",
            schema_json::<HumanTakeoverArgs>(),
        ),
        tool_def(
            "gpu_share",
            "Read GPU utilization and VRAM share per running VM.",
            schema_json::<EmptyArgs>(),
        ),
        tool_def(
            "exec",
            "Run a command directly in a running VM via the guest agent (no shell; pass command and args separately). Requires allow-mcp-exec on the VM (and allow-mcp-admin when admin is true). Stdout and stderr are each capped at 32 KiB (truncated=true when cut). Default timeout is 600000 ms (max 600000 ms). A command can be given a shorter timeout_ms. Without wait_ms the time includes the wait for the guest's agent, and the message of a timeout says so when nothing was started. Set desktop to true for a program that opens a window or talks to the desktop. Set wait_ms (max 600000) after starting a VM to wait until it answers.",
            schema_json::<ExecArgs>(),
        ),
        tool_def(
            "cp",
            "Copy a single file between an allowlisted host folder and a running VM (direction: upload copies host->guest and requires read/read_write mode; download copies guest->host and requires write/read_write mode). host_path is relative to the allowlisted folder. Default timeout is 120000 ms (max 600000 ms). Set wait_ms (max 600000) after starting a VM to wait until it answers.",
            schema_json::<CpArgs>(),
        ),
    ]
}

pub(crate) fn tool_def(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
    })
}

pub async fn call_tool(backend: &dyn Backend, name: &str, args: Value) -> ToolResult {
    let res = match name {
        "list_targets" => backend
            .list_targets()
            .await
            .map(|t| ToolResult::text(json!({ "targets": t }))),
        "create_throwaway" => {
            let a: CreateThrowawayArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            backend
                .create_target(CreateTargetRequest {
                    from: a.from,
                    name: a.name,
                    throwaway: true,
                    delete_on_stop: true,
                    ttl_seconds: a.ttl_seconds,
                    cores: a.cores,
                    ram_gib: a.ram_gib,
                    vram_gib: a.vram_gib,
                    display: None,
                    network_policy: None,
                    warm_pool: None,
                    relay_token: None,
                })
                .await
                .map(|t| ToolResult::text(json!(t)))
        }
        "power_target" => {
            let a: PowerTargetArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            backend
                .power_target(&a.target_id, a.action)
                .await
                .map(|p| ToolResult::text(json!(p)))
        }
        "snapshot_target" => {
            let a: SnapshotTargetArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            match a.op {
                SnapshotOp::List => backend
                    .list_snapshots(&a.target_id)
                    .await
                    .map(|snaps| ToolResult::text(json!({ "snapshots": snaps }))),
                SnapshotOp::Create => {
                    let Some(snap_name) = a.name else {
                        return ToolResult::err("snapshot_target create requires 'name'");
                    };
                    backend
                        .create_snapshot(&a.target_id, CreateSnapshotRequest { name: snap_name })
                        .await
                        .map(|s| ToolResult::text(json!(s)))
                }
                SnapshotOp::Restore => {
                    let Some(snap_name) = a.name else {
                        return ToolResult::err("snapshot_target restore requires 'name'");
                    };
                    backend
                        .restore_snapshot(&a.target_id, &snap_name)
                        .await
                        .map(|()| ToolResult::text(json!({ "restored": snap_name })))
                }
            }
        }
        "screenshot" => {
            let a: ScreenshotArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            backend
                .screenshot(
                    &a.target_id,
                    ScreenshotParams {
                        format: a.format,
                        quality: a.quality.or(Some(80)),
                        max_width: a.max_width.or(Some(1280)),
                    },
                )
                .await
                .map(|shot| ToolResult::image_with_meta(&shot, None))
        }
        "act" => {
            let a: ActArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let count = a.actions.len();
            if a.return_screenshot {
                backend
                    .step(
                        &a.target_id,
                        StepRequest {
                            coord_space: a.coord_space,
                            actions: a.actions,
                            settle_ms: a.settle_ms,
                            screenshot: ScreenshotParams {
                                format: a.screenshot_format,
                                quality: a.screenshot_quality.or(Some(80)),
                                max_width: a.screenshot_max_width.or(Some(1280)),
                            },
                        },
                    )
                    .await
                    .map(|shot| {
                        ToolResult::image_with_meta(&shot, Some(json!({ "dispatched": count })))
                    })
            } else {
                backend
                    .input(
                        &a.target_id,
                        InputRequest {
                            coord_space: a.coord_space,
                            actions: a.actions,
                        },
                    )
                    .await
                    .map(|r| ToolResult::text(json!(r)))
            }
        }
        "resize_display" => {
            let a: ResizeDisplayArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            backend
                .resize(
                    &a.target_id,
                    ResizeRequest {
                        width: a.width,
                        height: a.height,
                        scale: a.scale,
                        refresh: a.refresh,
                    },
                )
                .await
                .map(|r| ToolResult::text(json!(r)))
        }
        "clipboard" => {
            let a: ClipboardArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let bytes = a.text.len();
            backend
                .clipboard(
                    &a.target_id,
                    ClipboardRequest {
                        op: "set".into(),
                        text: a.text,
                    },
                )
                .await
                .map(|()| ToolResult::text(json!({ "set_bytes": bytes })))
        }
        "human_takeover" => {
            let a: HumanTakeoverArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            backend
                .stream_token(&a.target_id, StreamTokenRequest { mode: a.mode })
                .await
                .map(|r| ToolResult::text(json!(r)))
        }
        "gpu_share" => backend
            .gpu_share()
            .await
            .map(|g| ToolResult::text(json!(g))),
        "exec" => {
            let a: ExecArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let req = ExecRequest {
                command: a.command,
                args: a.args,
                cwd: a.cwd,
                env: a.env,
                admin: a.admin,
                desktop: a.desktop,
                timeout_ms: a.timeout_ms,
                wait_ms: a.wait_ms,
            };
            let redactor = ExecRedactor::from_request(&req);
            return match backend.exec_target(&a.target_id, req).await {
                Ok(r) => ToolResult::text(json!(r)),
                Err(e) => ToolResult::err(sanitize_exec_error(&e, &redactor)),
            };
        }
        "cp" => {
            let a: CpArgs = match parse_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            return match backend
                .cp_target(
                    &a.target_id,
                    CpRequest {
                        direction: a.direction,
                        folder: a.folder,
                        host_path: a.host_path,
                        guest_path: a.guest_path,
                        timeout_ms: a.timeout_ms,
                        wait_ms: a.wait_ms,
                    },
                )
                .await
            {
                Ok(r) => ToolResult::text(json!(r)),
                Err(e) => ToolResult::err(sanitize_cp_error(&e)),
            };
        }
        other => return ToolResult::err(format!("unknown tool '{other}'")),
    };
    res.unwrap_or_else(|e| ToolResult::err(sanitize_error(&e)))
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, ToolResult> {
    let val = if args.is_null() { json!({}) } else { args };
    serde_json::from_value(val).map_err(|e| ToolResult::err(format!("invalid arguments: {e}")))
}

pub(crate) fn sanitize_error(err: &BackendError) -> String {
    sanitize_exec_error(err, &ExecRedactor::empty())
}

fn sanitize_cp_error(err: &BackendError) -> String {
    let (variant_prefix, inner, fallback) = match err {
        BackendError::NotSupported(m) => (
            "not supported",
            m.as_str(),
            "copy is not supported (<redacted>)",
        ),
        BackendError::NotFound(m) => (
            "not found",
            m.as_str(),
            "copy target not found (<redacted>)",
        ),
        BackendError::Forbidden(m) => ("forbidden", m.as_str(), "copy denied (<redacted>)"),
        BackendError::InvalidInput(m) => {
            ("invalid input", m.as_str(), "copy rejected (<redacted>)")
        }
        BackendError::Conflict(m) => ("conflict", m.as_str(), "copy failed (<redacted>)"),
        BackendError::Timeout(m) => ("timeout", m.as_str(), "copy timed out (<redacted>)"),
        BackendError::Transport(m) => ("transport error", m.as_str(), "copy failed (<redacted>)"),
        BackendError::Provider(m) => ("provider error", m.as_str(), "copy failed (<redacted>)"),
    };
    if inner.starts_with("target '")
        && inner.ends_with("' is a physical/remote host without Guesthouse guest agent support")
    {
        return format!(
            "{variant_prefix}: target is a physical/remote host without Guesthouse guest agent support"
        );
    }
    let scrubbed = scrub_env_api_key(inner);
    if let Some((status, rest)) = scrubbed
        .strip_prefix("HTTP ")
        .and_then(|s| s.split_once(": "))
        && !status.is_empty()
        && status
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b' ')
    {
        let safe_rest = ruxn_api::sanitize_cp_peer_diagnostic(rest, fallback);
        return format!("{variant_prefix}: HTTP {status}: {safe_rest}");
    }
    let safe = ruxn_api::sanitize_cp_peer_diagnostic(&scrubbed, fallback);
    format!("{variant_prefix}: {safe}")
}

fn sanitize_exec_error(err: &BackendError, redactor: &ExecRedactor) -> String {
    if redactor.has_secrets() {
        return sanitize_exec_sensitive_error(err);
    }
    scrub_env_api_key(&err.to_string())
}

fn sanitize_exec_sensitive_error(err: &BackendError) -> String {
    let (variant_prefix, inner) = match err {
        BackendError::NotSupported(m) => ("not supported", m.as_str()),
        BackendError::NotFound(m) => ("not found", m.as_str()),
        BackendError::Forbidden(m) => ("forbidden", m.as_str()),
        BackendError::InvalidInput(m) => ("invalid input", m.as_str()),
        BackendError::Conflict(m) => ("conflict", m.as_str()),
        BackendError::Timeout(m) => ("timeout", m.as_str()),
        BackendError::Transport(m) => ("transport error", m.as_str()),
        BackendError::Provider(m) => ("provider error", m.as_str()),
    };
    let canonical = canonical_static_exec_error(inner).unwrap_or(match err {
        BackendError::NotSupported(_) => "exec is not supported (<redacted>)",
        BackendError::NotFound(_) => "exec target not found (<redacted>)",
        BackendError::Forbidden(_) => "exec denied (<redacted>)",
        BackendError::InvalidInput(_) => "exec rejected (<redacted>)",
        BackendError::Conflict(_) => "exec failed (<redacted>)",
        BackendError::Timeout(_) => "exec timed out (<redacted>)",
        BackendError::Transport(_) => "exec failed (<redacted>)",
        BackendError::Provider(_) => "exec failed (<redacted>)",
    });
    format!("{variant_prefix}: {canonical}")
}

fn canonical_static_exec_error(inner: &str) -> Option<&'static str> {
    if let Some(exact) = ruxn_api::known_safe_peer_diagnostic(inner) {
        return Some(exact);
    }
    if let Some((_, rest)) = inner.strip_prefix("HTTP ").and_then(|s| s.split_once(": "))
        && let Some(exact) = ruxn_api::known_safe_peer_diagnostic(rest)
    {
        return Some(exact);
    }
    const SAFE_EXACT: &[&str] = &[
        "command cannot be empty",
        "command cannot contain NUL byte",
        "args cannot contain NUL byte",
        "cwd cannot be empty",
        "cwd cannot contain NUL byte",
        "env key must be non-empty and cannot contain '=' or NUL byte",
        "env value cannot contain NUL byte",
        "desktop and admin cannot be combined: the desktop session is its user's, without administrator rights",
        "failed to serialize exec request",
        "failed to serialize mcp-agent request",
        "mcp-agent request write timed out",
        "mcp-agent exited without output",
        "mcp-agent emitted invalid UTF-8",
        "mcp-agent response missing boolean 'ok' field",
        "mcp-agent success response missing 'result' field",
        "missing mcp-agent stdin",
        "missing mcp-agent stdout",
        "missing mcp-agent stderr",
        "mcp-agent denied exec (<redacted>)",
        "mcp-agent rejected exec size limit (<redacted>)",
        "mcp-agent rejected exec arguments (<redacted>)",
        "mcp-agent target not found (<redacted>)",
        "mcp-agent does not support exec (<redacted>)",
        "mcp-agent failed during exec (<redacted>)",
        "mcp-agent failed (stderr truncated) (<redacted>)",
        "write to mcp-agent failed during exec (<redacted>)",
        "read from mcp-agent failed during exec (<redacted>)",
        "invalid JSON from mcp-agent during exec (<redacted>)",
        "failed to decode mcp-agent result during exec (<redacted>)",
        "spawn guesthouse-vm mcp-agent failed during exec (<redacted>)",
        "http request failed during exec (<redacted>)",
        "http request timed out during exec (<redacted>)",
        "failed to decode json response during exec (<redacted>)",
        "remote backend does not support exec (<redacted>)",
        "remote backend denied exec (<redacted>)",
        "remote target not found (<redacted>)",
        "remote backend rejected exec (<redacted>)",
        "remote backend reported conflict for exec (<redacted>)",
        "remote exec timed out (<redacted>)",
        "remote exec failed (<redacted>)",
    ];
    if let Some(&exact) = SAFE_EXACT.iter().find(|&&s| s == inner) {
        return Some(exact);
    }
    if inner.starts_with("target length must be ") {
        return Some("target length must be 1..=128");
    }
    if inner.starts_with("target cannot start with ") {
        return Some("target cannot start with '-' or contain '..'");
    }
    if inner == "target contains disallowed characters" {
        return Some("target contains disallowed characters");
    }
    if inner.starts_with("timeout_ms must be ") {
        return Some("timeout_ms must be 1..=600000");
    }
    if inner.starts_with("wait_ms must be ") {
        return Some("wait_ms must be 1..=600000");
    }
    if inner.starts_with("exec request exceeds ") {
        return Some("exec request exceeds 65536 bytes");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_and_cp_say_when_to_ask_for_the_desktop_and_for_a_wait() {
        let tools = list_tool_definitions();
        let tool = |name: &str| tools.iter().find(|tool| tool["name"] == name).unwrap();
        for (name, fields) in [("exec", &["desktop", "wait_ms"][..]), ("cp", &["wait_ms"])] {
            for field in fields {
                let description = tool(name)["description"].as_str().unwrap();
                assert!(
                    description.contains(&format!("Set {field}")),
                    "{description}"
                );
                let schema = &tool(name)["inputSchema"];
                assert!(schema["properties"].get(field).is_some(), "{schema}");
                assert!(!schema["required"].to_string().contains(field), "{schema}");
            }
        }
    }
}
