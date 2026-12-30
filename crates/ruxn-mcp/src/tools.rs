//! Core MCP tool definitions and dispatch.

use std::collections::BTreeMap;

use base64::Engine;
use ruxn_api::{
    ClipboardRequest, CoordSpace, CpDirection, CpRequest, CreateSnapshotRequest,
    CreateTargetRequest, ExecRedactor, ExecRequest, ImageFormat, InputAction, InputRequest,
    LensEventSource, LensReportRequest, LensTimelineRequest, MAX_MCP_TOOL_RESPONSE_BYTES,
    PowerAction, ResizeRequest, ScreenshotData, ScreenshotParams, StepRequest, StreamMode,
    StreamTokenRequest, cap_cp_response_for_mcp, cap_exec_response_for_mcp,
    sanitize_diagnostic_text, scrub_env_api_key,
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

    pub(crate) fn compact_json(v: Value) -> Self {
        Self {
            content: vec![json!({
                "type": "text",
                "text": serde_json::to_string(&v).unwrap_or_else(|_| v.to_string()),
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
    /// Optional UTF-8 text to pass to the command's stdin (mutually exclusive with stdin_base64, max 128 KiB).
    #[serde(default)]
    stdin: Option<String>,
    /// Optional strict standard base64-encoded bytes to pass to the command's stdin (mutually exclusive with stdin, max 128 KiB decoded).
    #[serde(default)]
    stdin_base64: Option<String>,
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
    /// Copy a directory tree recursively instead of a single file (defaults to false).
    #[serde(default)]
    recursive: bool,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    wait_ms: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LensTimelineArgs {
    /// Authorized VM target id or unique name (alias: `vm`).
    #[serde(alias = "vm")]
    target_id: String,
    /// Specific Lens run id belonging to this target. Omit to inspect the latest run.
    #[serde(default)]
    run_id: Option<String>,
    /// Filter by event source (`host` or `guest`).
    #[serde(default)]
    source: Option<LensEventSource>,
    /// Filter by dotted event kind or prefix (e.g. `gpu.vram`, `gpu`, `crash.dump`).
    #[serde(default)]
    kind: Option<String>,
    /// Filter by guest process ID.
    #[serde(default)]
    pid: Option<u64>,
    /// Case-insensitive substring filter on process name.
    #[serde(default)]
    proc: Option<String>,
    /// Filter `gpu.present` events by GPU context id.
    #[serde(default)]
    gpu_context: Option<u64>,
    /// Inclusive start timestamp in host nanoseconds.
    #[serde(default)]
    since_ns: Option<u64>,
    /// Inclusive end timestamp in host nanoseconds.
    #[serde(default)]
    until_ns: Option<u64>,
    /// Center the timeline window around a specific event id (e.g. `h4101-18`).
    #[serde(default)]
    around: Option<String>,
    /// Time window duration around `around` (e.g. `500ms`, `5s`, `2m`).
    #[serde(default)]
    window: Option<String>,
    /// Trailing window duration ending at the last event (e.g. `5s`, `30s`).
    #[serde(default)]
    last: Option<String>,
    /// Maximum number of events to return (1..=500, default 100).
    #[serde(default)]
    limit: Option<u32>,
    /// Number of matching events to skip (0..=100000, default 0).
    #[serde(default)]
    offset: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LensReportArgs {
    /// Authorized VM target id or unique name (alias: `vm`).
    #[serde(alias = "vm")]
    target_id: String,
    /// Event id within the run (e.g. `h5201-2`, `g4101-1`, `e42`; alias: `id`).
    #[serde(alias = "id")]
    event_id: String,
    /// Specific Lens run id belonging to this target. Omit to inspect the latest run.
    #[serde(default)]
    run_id: Option<String>,
    /// Context time window around the event (e.g. `500ms`, `5s`).
    #[serde(default)]
    window: Option<String>,
    /// Maximum context events before and after the event (0..=50, default 10).
    #[serde(default)]
    context_limit: Option<u32>,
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
            "Run a command directly in a running VM via the guest agent (no shell; pass command and args separately). Requires allow-mcp-exec on the VM (and allow-mcp-admin when admin is true). Stdout and stderr are each capped at 32 KiB, and the compact MCP response is bounded at 40000 bytes (keeping head and tail with truncated=true when cut). Pass optional stdin (UTF-8 text) or stdin_base64 (standard base64 for binary data), mutually exclusive, up to 128 KiB decoded; when omitted, stdin is closed immediately (EOF). Never pass host file paths as stdin. Default timeout is 600000 ms (max 600000 ms). A command can be given a shorter timeout_ms. Without wait_ms the time includes the wait for the guest's agent, and the message of a timeout says so when nothing was started. Set desktop to true for a program that opens a window or talks to the desktop. Set wait_ms (max 600000) after starting a VM to wait until it answers.",
            schema_json::<ExecArgs>(),
        ),
        tool_def(
            "cp",
            "Copy a single file, or with recursive=true a directory tree, between an allowlisted host folder and a running VM (direction: upload copies host->guest and requires read/read_write mode; download copies guest->host and requires write/read_write mode). host_path is relative to the allowlisted folder ('.' is allowed only for recursive upload with a concrete guest_path without a trailing '/' or '\\'; recursive download never overwrites an existing host_path). Folder mode and hidden-file policy apply to the entire tree; symlinks and special files are refused. Default timeout is 120000 ms (max 600000 ms). Set wait_ms (max 600000) after starting a VM to wait until it answers.",
            schema_json::<CpArgs>(),
        ),
        tool_def(
            "lens_timeline",
            "Read-only timeline query over a VM's recorded Lens events. Off by default; requires explicit per-VM opt-in (MCP control enabled and Lens recording enabled for the target) and is strictly scoped to the authorized target and its own runs. Returns bounded V1 event facts (no possible_causes, no raw dumps, no host paths; response capped at 128 KiB). Limit defaults to 100 (max 500, offset max 100000). Follow up interesting events by calling lens_report with the returned target_id, run_id, and event_id.",
            schema_json::<LensTimelineArgs>(),
        ),
        tool_def(
            "lens_report",
            "Read-only detailed V1 fact report for a single Lens event within an authorized VM run. Off by default; requires explicit per-VM opt-in and is strictly scoped to the authorized target and its own runs. Returns bounded V1 facts, timing, sanitized artifact metadata (no raw dumps or host paths), optional symbol/frame diagnostics, and surrounding context without possible_causes (response capped at 128 KiB). context_limit defaults to 10 events before and after (max 50). Pass target_id, run_id, and event_id returned by lens_timeline.",
            schema_json::<LensReportArgs>(),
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
            .map(|t| ToolResult::compact_json(json!({ "targets": t }))),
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
                    .map(|snaps| ToolResult::compact_json(json!({ "snapshots": snaps }))),
                SnapshotOp::Create => {
                    let Some(snap_name) = a.name else {
                        return ToolResult::err("snapshot_target create requires 'name'");
                    };
                    backend
                        .create_snapshot(&a.target_id, CreateSnapshotRequest { name: snap_name })
                        .await
                        .map(|s| ToolResult::compact_json(json!(s)))
                }
                SnapshotOp::Restore => {
                    let Some(snap_name) = a.name else {
                        return ToolResult::err("snapshot_target restore requires 'name'");
                    };
                    backend
                        .restore_snapshot(&a.target_id, &snap_name)
                        .await
                        .map(|()| ToolResult::compact_json(json!({ "restored": snap_name })))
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
            .map(|g| ToolResult::compact_json(json!(g))),
        "exec" => {
            let a: ExecArgs = match parse_exec_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let exec_req = ExecRequest {
                command: a.command,
                args: a.args,
                cwd: a.cwd,
                env: a.env,
                admin: a.admin,
                desktop: a.desktop,
                stdin: a.stdin,
                stdin_base64: a.stdin_base64,
                timeout_ms: a.timeout_ms,
                wait_ms: a.wait_ms,
            };
            let redactor = ExecRedactor::from_request(&exec_req);
            return match backend.exec_target(&a.target_id, exec_req).await {
                Ok(mut r) => {
                    redactor.redact_exec_response(&mut r);
                    cap_exec_response_for_mcp(&mut r, MAX_MCP_TOOL_RESPONSE_BYTES);
                    ToolResult::compact_json(json!(r))
                }
                Err(e) => ToolResult::err(sanitize_exec_error(&e, &redactor)),
            };
        }
        "cp" => {
            let a: CpArgs = match parse_cp_args(args) {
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
                        recursive: a.recursive,
                        timeout_ms: a.timeout_ms,
                        wait_ms: a.wait_ms,
                    },
                )
                .await
            {
                Ok(mut r) => {
                    if let Err(e) = ruxn_api::validate_cp_response(&r) {
                        return ToolResult::err(format!("transport error: {e}"));
                    }
                    ruxn_api::sanitize_cp_response(&mut r);
                    cap_cp_response_for_mcp(&mut r, MAX_MCP_TOOL_RESPONSE_BYTES);
                    ToolResult::compact_json(json!(r))
                }
                Err(e) => ToolResult::err(sanitize_cp_error(&e)),
            };
        }
        "lens_timeline" => {
            let a: LensTimelineArgs = match parse_lens_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            return match backend
                .lens_timeline(
                    &a.target_id,
                    LensTimelineRequest {
                        run_id: a.run_id,
                        source: a.source,
                        kind: a.kind,
                        pid: a.pid,
                        proc: a.proc,
                        gpu_context: a.gpu_context,
                        since_ns: a.since_ns,
                        until_ns: a.until_ns,
                        around: a.around,
                        window: a.window,
                        last: a.last,
                        limit: a.limit,
                        offset: a.offset,
                    },
                )
                .await
            {
                Ok(r) => ToolResult::text(json!(r)),
                Err(e) => ToolResult::err(sanitize_lens_error(&e)),
            };
        }
        "lens_report" => {
            let a: LensReportArgs = match parse_lens_args(args) {
                Ok(v) => v,
                Err(r) => return r,
            };
            return match backend
                .lens_report(
                    &a.target_id,
                    LensReportRequest {
                        event_id: a.event_id,
                        run_id: a.run_id,
                        window: a.window,
                        context_limit: a.context_limit,
                    },
                )
                .await
            {
                Ok(r) => ToolResult::text(json!(r)),
                Err(e) => ToolResult::err(sanitize_lens_error(&e)),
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

fn parse_lens_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, ToolResult> {
    let val = if args.is_null() { json!({}) } else { args };
    serde_json::from_value(val).map_err(|e| {
        let safe = sanitize_diagnostic_text(&e.to_string(), &[], &[]);
        ToolResult::err(format!("invalid arguments: {safe}"))
    })
}

/// Parses `ExecArgs` field-by-field with strictly static error messages so no argument value
/// (including `stdin`, `stdin_base64`, `env`, or any malformed sibling field) can ever be echoed.
fn parse_exec_args(args: Value) -> Result<ExecArgs, ToolResult> {
    let val = if args.is_null() { json!({}) } else { args };
    let Value::Object(mut obj) = val else {
        return Err(ToolResult::err("invalid arguments: expected a JSON object"));
    };

    let target_id = match (obj.remove("target_id"), obj.remove("vm")) {
        (Some(_), Some(_)) => {
            return Err(ToolResult::err(
                "invalid arguments: specify either target_id or vm, not both",
            ));
        }
        (Some(Value::String(s)), None) | (None, Some(Value::String(s))) => s,
        (Some(_), None) | (None, Some(_)) => {
            return Err(ToolResult::err(
                "invalid arguments: target_id must be a string",
            ));
        }
        (None, None) => {
            return Err(ToolResult::err("invalid arguments: missing target_id"));
        }
    };

    let command = match obj.remove("command") {
        Some(Value::String(s)) => s,
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: command must be a string",
            ));
        }
        None => {
            return Err(ToolResult::err("invalid arguments: missing command"));
        }
    };

    let args_vec = match obj.remove("args") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(s) => out.push(s),
                    _ => {
                        return Err(ToolResult::err(
                            "invalid arguments: args must be an array of strings",
                        ));
                    }
                }
            }
            out
        }
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: args must be an array of strings",
            ));
        }
    };

    let cwd = match obj.remove("cwd") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => {
            return Err(ToolResult::err("invalid arguments: cwd must be a string"));
        }
    };

    let env = match obj.remove("env") {
        None => BTreeMap::new(),
        Some(Value::Object(map)) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                match v {
                    Value::String(s) => {
                        out.insert(k, s);
                    }
                    _ => {
                        return Err(ToolResult::err(
                            "invalid arguments: env must be an object of strings",
                        ));
                    }
                }
            }
            out
        }
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: env must be an object of strings",
            ));
        }
    };

    let admin = match obj.remove("admin") {
        None => false,
        Some(Value::Bool(b)) => b,
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: admin must be a boolean",
            ));
        }
    };

    let desktop = match obj.remove("desktop") {
        None => false,
        Some(Value::Bool(b)) => b,
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: desktop must be a boolean",
            ));
        }
    };

    let stdin = match obj.remove("stdin") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => {
            return Err(ToolResult::err("invalid arguments: stdin must be a string"));
        }
    };

    let stdin_base64 = match obj.remove("stdin_base64") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: stdin_base64 must be a string",
            ));
        }
    };

    let timeout_ms = match obj.remove("timeout_ms") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n),
            None => {
                return Err(ToolResult::err(
                    "invalid arguments: timeout_ms must be a non-negative integer",
                ));
            }
        },
    };

    let wait_ms = match obj.remove("wait_ms") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n),
            None => {
                return Err(ToolResult::err(
                    "invalid arguments: wait_ms must be a non-negative integer",
                ));
            }
        },
    };

    Ok(ExecArgs {
        target_id,
        command,
        args: args_vec,
        cwd,
        env,
        admin,
        desktop,
        stdin,
        stdin_base64,
        timeout_ms,
        wait_ms,
    })
}

/// Parses `CpArgs` field-by-field with strictly static error messages so malformed argument
/// values are never echoed back in MCP errors.
fn parse_cp_args(args: Value) -> Result<CpArgs, ToolResult> {
    let val = if args.is_null() { json!({}) } else { args };
    let Value::Object(mut obj) = val else {
        return Err(ToolResult::err("invalid arguments: expected a JSON object"));
    };

    let target_id = match (obj.remove("target_id"), obj.remove("vm")) {
        (Some(_), Some(_)) => {
            return Err(ToolResult::err(
                "invalid arguments: specify either target_id or vm, not both",
            ));
        }
        (Some(Value::String(s)), None) | (None, Some(Value::String(s))) => s,
        (Some(_), None) | (None, Some(_)) => {
            return Err(ToolResult::err(
                "invalid arguments: target_id must be a string",
            ));
        }
        (None, None) => {
            return Err(ToolResult::err("invalid arguments: missing target_id"));
        }
    };

    let direction = match obj.remove("direction") {
        Some(Value::String(s)) if s == "upload" => CpDirection::Upload,
        Some(Value::String(s)) if s == "download" => CpDirection::Download,
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: direction must be 'upload' or 'download'",
            ));
        }
        None => {
            return Err(ToolResult::err("invalid arguments: missing direction"));
        }
    };

    let folder = match obj.remove("folder") {
        Some(Value::String(s)) => s,
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: folder must be a string",
            ));
        }
        None => {
            return Err(ToolResult::err("invalid arguments: missing folder"));
        }
    };

    let host_path = match obj.remove("host_path") {
        Some(Value::String(s)) => s,
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: host_path must be a string",
            ));
        }
        None => {
            return Err(ToolResult::err("invalid arguments: missing host_path"));
        }
    };

    let guest_path = match obj.remove("guest_path") {
        Some(Value::String(s)) => s,
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: guest_path must be a string",
            ));
        }
        None => {
            return Err(ToolResult::err("invalid arguments: missing guest_path"));
        }
    };

    let recursive = match obj.remove("recursive") {
        None => false,
        Some(Value::Bool(b)) => b,
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: recursive must be a boolean",
            ));
        }
    };

    let timeout_ms = match obj.remove("timeout_ms") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) => Some(v),
            None => {
                return Err(ToolResult::err(
                    "invalid arguments: timeout_ms must be a non-negative integer",
                ));
            }
        },
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: timeout_ms must be a non-negative integer",
            ));
        }
    };

    let wait_ms = match obj.remove("wait_ms") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) => Some(v),
            None => {
                return Err(ToolResult::err(
                    "invalid arguments: wait_ms must be a non-negative integer",
                ));
            }
        },
        Some(_) => {
            return Err(ToolResult::err(
                "invalid arguments: wait_ms must be a non-negative integer",
            ));
        }
    };

    Ok(CpArgs {
        target_id,
        direction,
        folder,
        host_path,
        guest_path,
        recursive,
        timeout_ms,
        wait_ms,
    })
}

fn error_variant_parts(err: &BackendError) -> (&'static str, &str) {
    match err {
        BackendError::NotSupported(m) => ("not supported", m.as_str()),
        BackendError::NotFound(m) => ("not found", m.as_str()),
        BackendError::Forbidden(m) => ("forbidden", m.as_str()),
        BackendError::InvalidInput(m) => ("invalid input", m.as_str()),
        BackendError::Conflict(m) => ("conflict", m.as_str()),
        BackendError::Timeout(m) => ("timeout", m.as_str()),
        BackendError::Transport(m) => ("transport error", m.as_str()),
        BackendError::Provider(m) => ("provider error", m.as_str()),
    }
}

pub(crate) fn sanitize_error(err: &BackendError) -> String {
    sanitize_exec_error(err, &ExecRedactor::empty())
}

/// Sanitizes Lens backend errors at the MCP boundary so host paths, secrets, and control
/// characters cannot reach MCP clients even from custom or remote backends.
fn sanitize_lens_error(err: &BackendError) -> String {
    let (variant_prefix, inner) = error_variant_parts(err);
    let safe = sanitize_diagnostic_text(inner, &[], &[]);
    if safe.is_empty() {
        format!("{variant_prefix}: lens request failed")
    } else {
        format!("{variant_prefix}: {safe}")
    }
}

/// Sanitizes `cp` backend errors so absolute/relative host paths from untrusted peers or custom
/// backends cannot reach MCP clients while preserving clean non-path diagnostics and known static
/// upgrade/validation messages.
fn sanitize_cp_error(err: &BackendError) -> String {
    let (variant_prefix, inner) = error_variant_parts(err);
    let fallback = match err {
        BackendError::NotSupported(_) => "copy is not supported (<redacted>)",
        BackendError::NotFound(_) => "copy target not found (<redacted>)",
        BackendError::Forbidden(_) => "copy denied (<redacted>)",
        BackendError::InvalidInput(_) => "copy rejected (<redacted>)",
        BackendError::Conflict(_) => "copy failed (<redacted>)",
        BackendError::Timeout(_) => "copy timed out (<redacted>)",
        BackendError::Transport(_) => "copy failed (<redacted>)",
        BackendError::Provider(_) => "copy failed (<redacted>)",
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

/// Returns strictly canonical compile-time static messages whenever `stdin`, `stdin_base64`,
/// or `env` was supplied on `exec`, so zero runtime bytes from backend errors, VM names, `env`,
/// `RUXN_API_KEY`, or `stdin` can ever be echoed.
fn sanitize_exec_sensitive_error(err: &BackendError) -> String {
    let (variant_prefix, inner) = error_variant_parts(err);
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
    if inner.starts_with("exec stdin exceeds ") {
        return Some("exec stdin exceeds 131072 bytes");
    }
    if inner.starts_with("mcp-agent request exceeds ") {
        return Some("mcp-agent request exceeds 262144 bytes");
    }
    if inner.starts_with("mcp-agent response exceeded ") {
        return Some("mcp-agent response exceeded size limit");
    }
    if inner.starts_with("mcp-agent timed out after ") {
        return Some("mcp-agent timed out");
    }
    if inner.starts_with("unexpected HTTP redirect ") {
        return Some("unexpected HTTP redirect; refusing to replay non-idempotent request");
    }
    if inner.starts_with("http response ") {
        return Some("http response exceeded size limit");
    }
    if inner.starts_with("MCP exec is disabled for VM '") {
        return Some("MCP exec is disabled for this VM; enable allow-mcp-exec on the VM");
    }
    if inner.starts_with("MCP admin exec is disabled for VM '") {
        return Some("MCP admin exec is disabled for this VM; enable allow-mcp-admin on the VM");
    }
    if inner.starts_with("MCP control is disabled for VM '") {
        return Some(
            "MCP control is disabled for this VM; enable \"Allow MCP control\" in Guesthouse",
        );
    }
    if inner.starts_with("target name '") && inner.ends_with("' is ambiguous; use its machine id") {
        return Some("target name is ambiguous; use its machine id");
    }
    if inner.starts_with("target '") && inner.ends_with("' not found") {
        return Some("target not found");
    }
    if inner.starts_with("target '")
        && inner.ends_with("' is a physical/remote host without Guesthouse guest agent support")
    {
        return Some("target is a physical/remote host without Guesthouse guest agent support");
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
        for (name, fields) in [
            ("exec", &["stdin", "stdin_base64"][..]),
            ("cp", &["recursive"]),
        ] {
            let description = tool(name)["description"].as_str().unwrap();
            let schema = &tool(name)["inputSchema"];
            for field in fields {
                assert!(description.contains(field), "{name}: {description}");
                assert!(schema["properties"].get(field).is_some(), "{schema}");
                assert!(!schema["required"].to_string().contains(field), "{schema}");
            }
        }
    }

    #[test]
    fn lens_tool_definitions_and_schemas_stay_strict_and_hide_host_paths() {
        let tools = list_tool_definitions();
        let tool = |name: &str| tools.iter().find(|t| t["name"] == name).unwrap();

        let timeline = tool("lens_timeline");
        let timeline_desc = timeline["description"].as_str().unwrap();
        assert!(timeline_desc.contains("Read-only"), "{timeline_desc}");
        assert!(timeline_desc.contains("Off by default"), "{timeline_desc}");
        assert!(timeline_desc.contains("possible_causes"), "{timeline_desc}");
        assert!(timeline_desc.contains("100"), "{timeline_desc}");
        assert!(timeline_desc.contains("500"), "{timeline_desc}");
        assert!(timeline_desc.contains("lens_report"), "{timeline_desc}");
        assert!(timeline_desc.contains("target_id"), "{timeline_desc}");
        assert!(timeline_desc.contains("run_id"), "{timeline_desc}");
        assert!(timeline_desc.contains("event_id"), "{timeline_desc}");

        let report = tool("lens_report");
        let report_desc = report["description"].as_str().unwrap();
        assert!(report_desc.contains("Read-only"), "{report_desc}");
        assert!(report_desc.contains("Off by default"), "{report_desc}");
        assert!(report_desc.contains("possible_causes"), "{report_desc}");
        assert!(report_desc.contains("10"), "{report_desc}");
        assert!(report_desc.contains("50"), "{report_desc}");
        assert!(report_desc.contains("lens_timeline"), "{report_desc}");

        let timeline_schema = &timeline["inputSchema"];
        let timeline_props = timeline_schema["properties"].as_object().unwrap();
        for expected in [
            "target_id",
            "run_id",
            "source",
            "kind",
            "pid",
            "proc",
            "gpu_context",
            "since_ns",
            "until_ns",
            "around",
            "window",
            "last",
            "limit",
            "offset",
        ] {
            assert!(
                timeline_props.contains_key(expected),
                "lens_timeline schema missing '{expected}'"
            );
        }
        assert_eq!(timeline_props.len(), 14);
        assert_eq!(timeline_schema["required"], json!(["target_id"]));
        assert_eq!(timeline_schema["additionalProperties"], json!(false));

        let report_schema = &report["inputSchema"];
        let report_props = report_schema["properties"].as_object().unwrap();
        for expected in ["target_id", "event_id", "run_id", "window", "context_limit"] {
            assert!(
                report_props.contains_key(expected),
                "lens_report schema missing '{expected}'"
            );
        }
        assert_eq!(report_props.len(), 5);
        let mut report_required: Vec<&str> = report_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        report_required.sort_unstable();
        assert_eq!(report_required, vec!["event_id", "target_id"]);
        assert_eq!(report_schema["additionalProperties"], json!(false));

        for (name, props) in [
            ("lens_timeline", timeline_props),
            ("lens_report", report_props),
        ] {
            for forbidden in [
                "events",
                "events_path",
                "store",
                "store_dir",
                "artifacts_dir",
                "pdb_path",
                "pdb_paths",
                "command",
                "lenient",
                "host_path",
                "local_path",
                "data_dir",
            ] {
                assert!(
                    !props.contains_key(forbidden),
                    "{name} schema must never expose '{forbidden}'"
                );
            }
        }
    }

    #[test]
    fn lens_args_support_aliases_and_reject_forbidden_fields() {
        let tl: LensTimelineArgs = serde_json::from_value(json!({
            "vm": "win-11",
            "run_id": "run-1",
            "source": "host",
            "kind": "gpu.vram",
            "pid": 1234,
            "proc": "game.exe",
            "gpu_context": 2,
            "since_ns": 10,
            "until_ns": 20,
            "around": "h4101-1",
            "window": "5s",
            "limit": 50,
            "offset": 5
        }))
        .unwrap();
        assert_eq!(tl.target_id, "win-11");
        assert_eq!(tl.source, Some(LensEventSource::Host));
        assert_eq!(tl.limit, Some(50));

        let rep: LensReportArgs = serde_json::from_value(json!({
            "vm": "win-11",
            "id": "h5201-2",
            "run_id": "run-1",
            "window": "500ms",
            "context_limit": 8
        }))
        .unwrap();
        assert_eq!(rep.target_id, "win-11");
        assert_eq!(rep.event_id, "h5201-2");
        assert_eq!(rep.context_limit, Some(8));

        for forbidden_key in [
            "events",
            "store",
            "artifacts_dir",
            "pdb_path",
            "command",
            "lenient",
            "host_path",
        ] {
            let mut tl_obj = json!({"target_id": "win-11"});
            tl_obj[forbidden_key] = json!("/tmp/evil");
            assert!(
                serde_json::from_value::<LensTimelineArgs>(tl_obj).is_err(),
                "lens_timeline must reject unknown field '{forbidden_key}'"
            );

            let mut rep_obj = json!({"target_id": "win-11", "event_id": "h5201-2"});
            rep_obj[forbidden_key] = json!("/tmp/evil");
            assert!(
                serde_json::from_value::<LensReportArgs>(rep_obj).is_err(),
                "lens_report must reject unknown field '{forbidden_key}'"
            );
        }
    }

    #[test]
    fn sanitize_lens_error_and_parse_lens_args_scrub_host_paths_and_secrets() {
        let err = BackendError::Provider(
            "failed reading /srv/vm/secret/events.jsonl and ~/priv/key with sk-ant-secret123456"
                .into(),
        );
        let msg = sanitize_lens_error(&err);
        assert!(msg.starts_with("provider error: "), "{msg}");
        assert!(!msg.contains("/srv/vm"), "{msg}");
        assert!(!msg.contains("~/priv"), "{msg}");
        assert!(!msg.contains("sk-ant-secret"), "{msg}");

        let bad = parse_lens_args::<LensTimelineArgs>(json!({
            "target_id": "vm-1",
            "source": "/srv/vm/secret/events.jsonl"
        }))
        .unwrap_err();
        let text = bad.content[0]["text"].as_str().unwrap();
        assert!(bad.is_error);
        assert!(!text.contains("/srv/vm"), "{text}");
    }
}
