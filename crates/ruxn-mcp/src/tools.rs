//! 10 VLM-friendly MCP tool definitions and dispatch.

use base64::Engine;
use ruxn_api::{
    ClipboardRequest, CoordSpace, CreateSnapshotRequest, CreateTargetRequest, ImageFormat,
    InputAction, InputRequest, PowerAction, ResizeRequest, ScreenshotData, ScreenshotParams,
    StepRequest, StreamMode, StreamTokenRequest,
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
            "Clone a base VM as a throwaway with optional ttl_seconds.",
            schema_json::<CreateThrowawayArgs>(),
        ),
        tool_def(
            "power_target",
            "Control VM power state (start, stop, off, reset).",
            schema_json::<PowerTargetArgs>(),
        ),
        tool_def(
            "snapshot_target",
            "List, create, or restore VM snapshots.",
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
        other => return ToolResult::err(format!("unknown tool '{other}'")),
    };
    res.unwrap_or_else(|e| ToolResult::err(sanitize_error(&e)))
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, ToolResult> {
    let val = if args.is_null() { json!({}) } else { args };
    serde_json::from_value(val).map_err(|e| ToolResult::err(format!("invalid arguments: {e}")))
}

pub(crate) fn sanitize_error(err: &BackendError) -> String {
    let raw = err.to_string();
    if let Ok(key) = std::env::var("RUXN_API_KEY")
        && !key.is_empty()
    {
        return raw.replace(&key, "<redacted>");
    }
    raw
}
