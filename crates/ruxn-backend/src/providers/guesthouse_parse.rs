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

#[derive(Debug, Clone)]
pub struct GuesthouseMachineMeta {
    pub id: String,
    pub name: String,
    pub kind: TargetKind,
    pub allow_mcp: bool,
    pub allow_mcp_exec: bool,
    pub allow_mcp_admin: bool,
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
        allow_mcp: Option<bool>,
        #[serde(default)]
        allow_mcp_exec: Option<bool>,
        #[serde(default)]
        allow_mcp_admin: Option<bool>,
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
            let state = if row.running {
                TargetState::Running
            } else {
                TargetState::Off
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
                capabilities: vec![
                    "lifecycle".into(),
                    "throwaway".into(),
                    "snapshots".into(),
                    "gpu_share".into(),
                ],
                mcp_folders: mcp_folders.clone(),
                gpu_share: None,
            };
            GuesthouseTargetEntry {
                target,
                endpoint,
                allow_mcp,
                allow_mcp_exec,
                allow_mcp_admin,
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
                capabilities: vec![
                    "lifecycle".into(),
                    "throwaway".into(),
                    "snapshots".into(),
                    "gpu_share".into(),
                ],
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
        "off" => TargetState::Off,
        "starting" => TargetState::Starting,
        "stopping" => TargetState::Stopping,
        _ => TargetState::Unknown,
    }
}

pub fn parse_snapshots_output(out: &str) -> Vec<SnapshotInfo> {
    let mut snaps = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.ends_with("has no snapshots.") {
            continue;
        }
        let automatic = trimmed.contains("(taken by Guesthouse before a start)");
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

pub fn parse_share_output(out: &str) -> GpuShareResponse {
    let trimmed = out.trim();
    if trimmed.is_empty() || trimmed.starts_with("No machine with a GPU is running") {
        return GpuShareResponse {
            cards: Vec::new(),
            raw_text: Some(trimmed.to_owned()),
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
            if let Some(rest) = t.strip_prefix("Whole card:") {
                card.whole_card = rest.trim().to_owned();
            } else if let Some((m_name, m_summary)) = t.split_once(':') {
                card.machines.push(MachineGpuShare {
                    name: m_name.trim().to_owned(),
                    summary: m_summary.trim().to_owned(),
                });
            } else if !t.is_empty() {
                card.note = Some(match &card.note {
                    Some(prev) => format!("{prev}; {t}"),
                    None => t.to_owned(),
                });
            }
        }
    }
    GpuShareResponse {
        cards,
        raw_text: Some(trimmed.to_owned()),
    }
}

pub fn kind_os(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Windows => "windows",
        TargetKind::Linux => "linux",
        TargetKind::Android => "android",
        TargetKind::Host => "host",
    }
}
