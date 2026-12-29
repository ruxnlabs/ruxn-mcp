//! Metadata and CLI output parsers for `GuesthouseProvider`.

use std::collections::BTreeMap;
use std::path::Path;

use ruxn_api::{
    GpuCardShare, GpuShareResponse, MachineGpuShare, McpFolderMode, McpFolderSummary, SnapshotInfo,
    Target, TargetKind, TargetState,
};
use serde::Deserialize;

use crate::providers::remoteman::cert_der_fingerprint;
use crate::transport::DisplayEndpoint;
use crate::{BackendError, BackendResult};

#[derive(Debug, Clone)]
pub struct GuesthouseMachineMeta {
    pub id: String,
    pub name: String,
    pub kind: TargetKind,
    pub allow_mcp: bool,
    pub allow_mcp_exec: bool,
    pub allow_mcp_admin: bool,
    pub allow_mcp_lens: Option<bool>,
    pub mcp_folders: Vec<McpFolderSummary>,
    pub remote_view_port: Option<u16>,
    pub remote_view_fingerprint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GuesthouseTargetEntry {
    pub target: Target,
    pub endpoint: Option<DisplayEndpoint>,
    pub allow_mcp: bool,
    pub allow_mcp_exec: bool,
    pub allow_mcp_admin: bool,
    pub allow_mcp_lens: Option<bool>,
    /// Stable Guesthouse machine id used to bind Lens runs across VM renames/switches.
    /// `None` when the host provider only identifies VMs by mutable name (e.g. legacy Windows pipe).
    pub lens_machine_id: Option<String>,
    pub mcp_folders: Vec<McpFolderSummary>,
    pub supports_local_screen: bool,
}

pub fn read_machine_meta(id: &str, dir: &Path) -> Option<GuesthouseMachineMeta> {
    // Host filesystem `path` is intentionally omitted here and never exposed in `Target`.
    #[derive(Deserialize)]
    struct MachineFolderDoc {
        name: String,
        mode: McpFolderMode,
        #[serde(default)]
        hidden: bool,
    }
    #[derive(Deserialize)]
    struct MachineDoc {
        #[serde(default)]
        name: String,
        #[serde(default)]
        kind: String,
        #[serde(default)]
        allow_mcp: bool,
        #[serde(default)]
        allow_mcp_exec: bool,
        #[serde(default)]
        allow_mcp_admin: bool,
        #[serde(default)]
        allow_mcp_lens: Option<bool>,
        #[serde(default)]
        mcp_folders: Option<Vec<MachineFolderDoc>>,
        #[serde(default)]
        allow_remote_view: bool,
        #[serde(default)]
        remote_port: Option<u16>,
    }
    #[derive(Deserialize)]
    struct SwitchDoc {
        #[serde(default)]
        allow_remote_view: bool,
        #[serde(default)]
        remote_port: Option<u16>,
    }

    let raw = std::fs::read_to_string(dir.join("machine.json")).ok()?;
    let m: MachineDoc = serde_json::from_str(&raw).ok()?;
    let switch = std::fs::read_to_string(dir.join("remote-view.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<SwitchDoc>(&s).ok());
    let rv_on = switch
        .as_ref()
        .map_or(m.allow_remote_view, |s| s.allow_remote_view);
    let rv_port = if rv_on {
        switch.and_then(|s| s.remote_port).or(m.remote_port)
    } else {
        None
    };
    let cert_path = dir.join("remote-view/host/cert.der");
    let fp = cert_der_fingerprint(&cert_path);
    let kind = match m.kind.to_ascii_lowercase().as_str() {
        "windows" => TargetKind::Windows,
        "linux" | "ubuntu" | "plain" => TargetKind::Linux,
        "android" => TargetKind::Android,
        _ => TargetKind::Windows,
    };
    let mcp_folders = m
        .mcp_folders
        .unwrap_or_default()
        .into_iter()
        .map(|f| McpFolderSummary {
            name: f.name,
            mode: f.mode,
            hidden: f.hidden,
        })
        .collect();
    Some(GuesthouseMachineMeta {
        id: id.to_owned(),
        name: if m.name.is_empty() {
            id.to_owned()
        } else {
            m.name
        },
        kind,
        allow_mcp: m.allow_mcp,
        allow_mcp_exec: m.allow_mcp_exec,
        allow_mcp_admin: m.allow_mcp_admin,
        allow_mcp_lens: m.allow_mcp_lens,
        mcp_folders,
        remote_view_port: rv_port,
        remote_view_fingerprint: fp,
    })
}

pub fn parse_list_json_output(
    out: &str,
    meta_map: &BTreeMap<String, GuesthouseMachineMeta>,
) -> Option<Vec<GuesthouseTargetEntry>> {
    #[derive(Deserialize)]
    struct RemoteViewJson {
        port: Option<u16>,
        /// This PC's address on its network, and the guest host's fingerprint: what a link for a
        /// person's device is made of. A Guesthouse older than these says neither.
        #[serde(default)]
        address: Option<String>,
        #[serde(default)]
        fingerprint: Option<String>,
    }
    #[derive(Deserialize)]
    struct Row {
        id: String,
        name: String,
        #[serde(default)]
        os: String,
        #[serde(default)]
        running: bool,
        #[serde(default)]
        paused: bool,
        #[serde(default)]
        state: Option<String>,
        #[serde(default)]
        allow_mcp: Option<bool>,
        #[serde(default)]
        allow_mcp_exec: Option<bool>,
        #[serde(default)]
        allow_mcp_admin: Option<bool>,
        #[serde(default)]
        allow_mcp_lens: Option<bool>,
        #[serde(default)]
        mcp_folders: Option<Vec<McpFolderSummary>>,
        #[serde(default)]
        remote_view: Option<RemoteViewJson>,
    }

    let trimmed = out.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let rows: Vec<Row> = serde_json::from_str(trimmed).ok()?;
    let entries = rows
        .into_iter()
        .map(|row| {
            let meta = meta_map.get(&row.id);
            let kind = match row.os.to_ascii_lowercase().as_str() {
                "windows" => TargetKind::Windows,
                "android" => TargetKind::Android,
                "host" => TargetKind::Host,
                _ => TargetKind::Linux,
            };
            let (said_port, address, fingerprint) = row
                .remote_view
                .map(|rv| (rv.port, rv.address, rv.fingerprint))
                .unwrap_or_default();
            let port = said_port.or_else(|| meta.and_then(|m| m.remote_view_port));
            let endpoint = port.map(|p| DisplayEndpoint {
                addr: format!("127.0.0.1:{p}"),
                lan_addr: address.map(|a| match a.contains(':') {
                    true => format!("[{a}]:{p}"),
                    false => format!("{a}:{p}"),
                }),
                fingerprint: fingerprint
                    .or_else(|| meta.and_then(|m| m.remote_view_fingerprint.clone())),
                state_dir: None,
                placement: Some("mirror".into()),
                relay: None,
                relay_token: None,
                relay_tls: None,
                relay_tls_fp: None,
            });
            let state = match row
                .state
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => parse_state(raw),
                None if row.paused => TargetState::Paused,
                None if row.running => TargetState::Running,
                None => TargetState::Off,
            };
            let allow_mcp = row
                .allow_mcp
                .unwrap_or_else(|| meta.is_some_and(|m| m.allow_mcp));
            let allow_mcp_exec = row
                .allow_mcp_exec
                .unwrap_or_else(|| meta.is_some_and(|m| m.allow_mcp_exec));
            let allow_mcp_admin = row
                .allow_mcp_admin
                .unwrap_or_else(|| meta.is_some_and(|m| m.allow_mcp_admin));
            let allow_mcp_lens = row
                .allow_mcp_lens
                .or_else(|| meta.and_then(|m| m.allow_mcp_lens));
            let mcp_folders = row
                .mcp_folders
                .unwrap_or_else(|| meta.map(|m| m.mcp_folders.clone()).unwrap_or_default());
            let target = Target {
                id: row.id,
                name: row.name,
                kind,
                state,
                os: Some(kind_os(kind).into()),
                display: None,
                capabilities: default_target_capabilities(),
                mcp_folders: mcp_folders.clone(),
                gpu_share: None,
            };
            let lens_machine_id = (!target.id.is_empty()).then(|| target.id.clone());
            GuesthouseTargetEntry {
                target,
                endpoint,
                allow_mcp,
                allow_mcp_exec,
                allow_mcp_admin,
                allow_mcp_lens,
                lens_machine_id,
                mcp_folders,
                supports_local_screen: true,
            }
        })
        .collect();
    Some(entries)
}

pub fn parse_list_output(
    out: &str,
    meta_map: &BTreeMap<String, GuesthouseMachineMeta>,
) -> Vec<(Target, Option<DisplayEndpoint>)> {
    let mut results = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("There are no machines")
            || trimmed.contains("had run and stopped")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .split("  ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if cols.len() < 4 {
            continue;
        }
        let (name, id, kind_str, state_str) = (cols[0], cols[1], cols[2], cols[3]);
        let kind = match kind_str.to_ascii_lowercase().as_str() {
            "windows" => TargetKind::Windows,
            "android" => TargetKind::Android,
            _ => TargetKind::Linux,
        };
        let state = parse_state(state_str);
        let endpoint = meta_map.get(id).and_then(|m| {
            m.remote_view_port.map(|port| DisplayEndpoint {
                addr: format!("127.0.0.1:{port}"),
                lan_addr: None,
                fingerprint: m.remote_view_fingerprint.clone(),
                state_dir: None,
                placement: Some("mirror".into()),
                relay: None,
                relay_token: None,
                relay_tls: None,
                relay_tls_fp: None,
            })
        });
        results.push((
            Target {
                id: id.to_owned(),
                name: name.to_owned(),
                kind,
                state,
                os: Some(kind_os(kind).into()),
                display: None,
                capabilities: default_target_capabilities(),
                mcp_folders: meta_map
                    .get(id)
                    .map(|m| m.mcp_folders.clone())
                    .unwrap_or_default(),
                gpu_share: None,
            },
            endpoint,
        ));
    }
    results
}

fn parse_state(raw: &str) -> TargetState {
    let head = raw
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match head.as_str() {
        "running" => TargetState::Running,
        "paused" => TargetState::Paused,
        "off" => TargetState::Off,
        "starting" => TargetState::Starting,
        "stopping" => TargetState::Stopping,
        _ => TargetState::Unknown,
    }
}

pub fn parse_snapshots_json_output(out: &str) -> Option<Vec<SnapshotInfo>> {
    #[derive(Deserialize)]
    struct SnapRow {
        name: String,
        #[serde(default)]
        tag: Option<String>,
        #[serde(default)]
        id: Option<u64>,
        #[serde(default)]
        taken: Option<serde_json::Value>,
        #[serde(default)]
        automatic: bool,
    }
    #[derive(Deserialize)]
    struct Doc {
        snapshots: Vec<SnapRow>,
    }

    let trimmed = out.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let doc: Doc = serde_json::from_str(trimmed).ok()?;
    Some(
        doc.snapshots
            .into_iter()
            .map(|row| {
                let tag = row
                    .tag
                    .map(|t| t.trim().to_owned())
                    .filter(|t| !t.is_empty())
                    .or_else(|| row.id.map(|id| id.to_string()));
                let created_at = row.taken.and_then(|v| match v {
                    serde_json::Value::String(s) if !s.trim().is_empty() => Some(s),
                    serde_json::Value::Number(n) => n
                        .as_i64()
                        .map(|i| i.to_string())
                        .or_else(|| n.as_u64().map(|u| u.to_string())),
                    _ => None,
                });
                SnapshotInfo {
                    name: row.name,
                    tag,
                    created_at,
                    automatic: row.automatic,
                }
            })
            .collect(),
    )
}

pub fn parse_snapshots_output(out: &str) -> Vec<SnapshotInfo> {
    let mut snaps = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.ends_with("has no snapshots.")
            || trimmed.starts_with("not kept:")
        {
            continue;
        }
        let automatic = trimmed.contains("(taken by Guesthouse before a start)");
        if !automatic && let Some(macos_snap) = parse_macos_snapshot_text_line(trimmed) {
            snaps.push(macos_snap);
            continue;
        }
        let main_part = trimmed
            .split("(taken by Guesthouse before a start)")
            .next()
            .unwrap_or(trimmed)
            .trim();
        let (created_at, rest) = main_part
            .rsplit_once(": ")
            .map(|(ts, r)| (Some(ts.trim().to_owned()), r.trim()))
            .unwrap_or((None, main_part));
        let (name, tag) = if let Some(idx) = rest.rfind('[')
            && rest.ends_with(']')
        {
            (
                rest[..idx].trim().to_owned(),
                Some(rest[idx + 1..rest.len() - 1].trim().to_owned()),
            )
        } else {
            (rest.to_owned(), None)
        };
        snaps.push(SnapshotInfo {
            name,
            tag,
            created_at,
            automatic,
        });
    }
    snaps
}

/// Parses a macOS `guesthouse-vm snapshots <id>` text line:
/// `1      before  (taken 1766900000, 1.2 GiB[, taken while running...])`
fn parse_macos_snapshot_text_line(trimmed: &str) -> Option<SnapshotInfo> {
    if trimmed.contains("(taken by Guesthouse before a start)") {
        return None;
    }
    let (head, tail) = trimmed.rsplit_once("  (taken ")?;
    let inner = tail.strip_suffix(')')?;
    let (taken_raw, _size_and_rest) = inner.split_once(", ")?;
    let taken_raw = taken_raw.trim();
    if !is_macos_snapshot_timestamp(taken_raw) {
        return None;
    }
    let first_ws = head.find(char::is_whitespace)?;
    let id = &head[..first_ws];
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let name = head[first_ws..].trim();
    if name.is_empty() {
        return None;
    }
    let automatic = name.starts_with("Automatic:");
    Some(SnapshotInfo {
        name: name.to_owned(),
        tag: Some(id.to_owned()),
        created_at: Some(taken_raw.to_owned()),
        automatic,
    })
}

fn is_macos_snapshot_timestamp(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // ISO-8601 date prefix: YYYY-MM-DD...
    let b = s.as_bytes();
    b.len() >= 10
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
}

/// What `share` says of each card, with the machines the model may know of. The program names them
/// by name alone, so a line is left out unless every machine of that name in `machines` allows MCP
/// control. The program's own text is not kept, as it has all of them.
pub fn parse_share_output(out: &str, machines: &[GuesthouseTargetEntry]) -> GpuShareResponse {
    let trimmed = out.trim();
    if trimmed.is_empty() || trimmed.starts_with("No machine with a GPU is running") {
        return GpuShareResponse {
            cards: Vec::new(),
            raw_text: Some(trimmed.lines().next().unwrap_or("").to_owned()),
        };
    }
    let mut cards: Vec<GpuCardShare> = Vec::new();
    for line in out.lines() {
        if !line.starts_with(' ') {
            cards.push(GpuCardShare {
                name: line.trim().to_owned(),
                note: None,
                whole_card: String::new(),
                machines: Vec::new(),
            });
        } else if let Some(card) = cards.last_mut() {
            let t = line.trim();
            // The card's own line comes first, so one after it is a machine that is called so.
            if let Some(rest) = t.strip_prefix("Whole card:")
                && card.whole_card.is_empty()
            {
                card.whole_card = rest.trim().to_owned();
            } else if let Some((name, summary)) = machine_of_line(t, machines) {
                card.machines.push(MachineGpuShare {
                    name: name.to_owned(),
                    summary: summary.trim().to_owned(),
                });
            } else if !t.is_empty() && !t.contains(':') {
                card.note = Some(match &card.note {
                    Some(prev) => format!("{prev}; {t}"),
                    None => t.to_owned(),
                });
            }
        }
    }
    GpuShareResponse {
        cards,
        raw_text: None,
    }
}

/// The name and the share in a line `NAME: SHARE`, if the model may know of that machine. A name can
/// have a colon in it, so the longest one that fits is the machine's.
fn machine_of_line<'a>(
    line: &'a str,
    machines: &'a [GuesthouseTargetEntry],
) -> Option<(&'a str, &'a str)> {
    let after = |name: &str| line.strip_prefix(name)?.strip_prefix(':');
    let name = machines
        .iter()
        .map(|m| m.target.name.as_str())
        .filter(|name| after(name).is_some())
        .max_by_key(|name| name.len())?;
    let hidden = machines
        .iter()
        .any(|m| m.target.name == name && !m.allow_mcp);
    if hidden {
        return None;
    }
    Some((name, after(name)?))
}

/// The machine a caller means by `id`: the one with that id, or else the only one with that name.
pub(crate) fn select_guesthouse_entry(
    entries: Vec<GuesthouseTargetEntry>,
    id: &str,
) -> BackendResult<Option<GuesthouseTargetEntry>> {
    let mut name_matches: Vec<GuesthouseTargetEntry> = Vec::new();
    for entry in entries {
        if entry.target.id == id {
            return Ok(Some(entry));
        }
        if entry.target.name == id {
            name_matches.push(entry);
        }
    }
    match name_matches.len() {
        0 => Ok(None),
        1 => Ok(name_matches.into_iter().next()),
        _ => Err(BackendError::Conflict(format!(
            "target name '{id}' is ambiguous; use its machine id"
        ))),
    }
}

/// `asked` is the word the caller used, so an id is not answered with the machine's name.
pub(crate) fn mcp_disabled_error(asked: &str) -> BackendError {
    BackendError::Conflict(format!(
        "MCP control is disabled for VM '{asked}'. Enable \"Allow MCP control\" in Guesthouse."
    ))
}

pub fn kind_os(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Windows => "windows",
        TargetKind::Linux => "linux",
        TargetKind::Android => "android",
        TargetKind::Host => "host",
    }
}

fn default_target_capabilities() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        vec!["lifecycle".into(), "throwaway".into(), "snapshots".into()]
    }
    #[cfg(not(target_os = "macos"))]
    {
        vec![
            "lifecycle".into(),
            "throwaway".into(),
            "snapshots".into(),
            "gpu_share".into(),
        ]
    }
}
