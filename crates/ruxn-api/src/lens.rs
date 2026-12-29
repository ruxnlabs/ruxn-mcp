use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const LENS_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_LENS_TIMELINE_LIMIT: u32 = 100;
pub const MAX_LENS_TIMELINE_LIMIT: u32 = 500;
pub const MAX_LENS_OFFSET: u32 = 100_000;
pub const DEFAULT_LENS_CONTEXT_LIMIT: u32 = 10;
pub const MAX_LENS_CONTEXT_LIMIT: u32 = 50;
pub const DEFAULT_LENS_TIMEOUT_MS: u64 = 15_000;
pub const MAX_LENS_TIMEOUT_MS: u64 = 60_000;
pub const MAX_LENS_RESPONSE_BYTES: usize = 128 * 1024;
pub const MAX_LENS_EVENT_ID_LEN: usize = 64;
pub const MAX_LENS_RUN_ID_LEN: usize = 128;
pub const MAX_LENS_KIND_LEN: usize = 64;
pub const MAX_LENS_PROC_LEN: usize = 128;
pub const MAX_LENS_DURATION_LEN: usize = 16;
pub const MAX_LENS_FRAMES: usize = 64;
pub const MAX_LENS_ARTIFACTS: usize = 16;
pub const MAX_LENS_WARNINGS: usize = 16;
pub const MAX_LENS_NEXT_STEPS: usize = 8;

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

fn deserialize_json_object<'de, D>(deserializer: D) -> Result<Value, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    if val.is_object() {
        Ok(val)
    } else {
        Err(serde::de::Error::custom("expected JSON object"))
    }
}

fn deserialize_optional_json_object<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(val) if val.is_object() => Ok(Some(val)),
        Some(_) => Err(serde::de::Error::custom("expected JSON object or null")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LensEventSource {
    Host,
    Guest,
}

impl LensEventSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Guest => "guest",
        }
    }
}

/// Locked V1 Lens JSONL event object (exact 9 fields).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LensEvent {
    pub id: String,
    pub ts_ns: u64,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub guest_ts_ns: Option<u64>,
    pub source: LensEventSource,
    pub vm: String,
    pub kind: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub pid: Option<u64>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub proc: Option<String>,
    #[serde(deserialize_with = "deserialize_json_object")]
    pub data: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LensTimelineRequest {
    /// Specific Lens run id belonging to this target. Omit to inspect the latest run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Filter by event source (`host` or `guest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<LensEventSource>,
    /// Filter by dotted event kind or prefix (e.g. `gpu.vram`, `gpu`, `crash.dump`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Filter by guest process ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u64>,
    /// Case-insensitive substring filter on process name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc: Option<String>,
    /// Filter `gpu.present` events by GPU context id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_context: Option<u64>,
    /// Inclusive start timestamp in host nanoseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ns: Option<u64>,
    /// Inclusive end timestamp in host nanoseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ns: Option<u64>,
    /// Center the timeline window around a specific event id (e.g. `h4101-18`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub around: Option<String>,
    /// Time window duration around `around` (e.g. `500ms`, `5s`, `2m`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// Trailing window duration ending at the last event (e.g. `5s`, `30s`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<String>,
    /// Maximum number of events to return (1..=500, default 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Number of matching events to skip (0..=100000, default 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LensReportRequest {
    /// Event id within the run (e.g. `h5201-2`, `g4101-1`, `e42`).
    pub event_id: String,
    /// Specific Lens run id belonging to this target. Omit to inspect the latest run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Context time window around the event (e.g. `500ms`, `5s`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// Maximum context events before and after the event (0..=50, default 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_limit: Option<u32>,
}

/// Safe MCP follow-up suggestion derived from Lens CLI `next` entries (never host paths or shell commands).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LensNextStep {
    pub tool: String,
    #[serde(deserialize_with = "deserialize_json_object")]
    pub arguments: Value,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LensTimelineSummary {
    pub total_events_in_file: usize,
    pub matched_events: usize,
    pub returned_events: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_range_ns: Option<[u64; 2]>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub counts_by_kind: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub counts_by_source: BTreeMap<String, usize>,
    #[serde(default)]
    pub redactions_applied: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LensTimelineResponse {
    pub schema_version: u32,
    pub target_id: String,
    pub vm: String,
    pub run_id: String,
    pub summary: LensTimelineSummary,
    pub events: Vec<LensEvent>,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next: Vec<LensNextStep>,
}

/// Host-local artifact metadata without host filesystem paths or raw dump payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LensArtifactRef {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default)]
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub policy: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LensReportTiming {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_start_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_delta_ns: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LensReportContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_ns: Option<u64>,
    #[serde(default)]
    pub before: Vec<LensEvent>,
    #[serde(default)]
    pub after: Vec<LensEvent>,
    #[serde(default)]
    pub truncated_before: bool,
    #[serde(default)]
    pub truncated_after: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LensReportResponse {
    pub schema_version: u32,
    pub target_id: String,
    pub vm: String,
    pub run_id: String,
    pub event: LensEvent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<LensReportTiming>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_json_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub facts: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<LensArtifactRef>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_json_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub symbols: Option<Value>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_json_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub frame_diagnostics: Option<Value>,
    #[serde(default)]
    pub context: LensReportContext,
    #[serde(default)]
    pub redactions_applied: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next: Vec<LensNextStep>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use schemars::schema_for;
    use serde_json::json;

    #[test]
    fn lens_request_schemas_expose_no_host_paths_or_commands() {
        for (name, schema) in [
            (
                "LensTimelineRequest",
                serde_json::to_value(schema_for!(LensTimelineRequest)).unwrap(),
            ),
            (
                "LensReportRequest",
                serde_json::to_value(schema_for!(LensReportRequest)).unwrap(),
            ),
        ] {
            let props = schema["properties"].as_object().unwrap();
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
            ] {
                assert!(
                    !props.contains_key(forbidden),
                    "{name} must not expose {forbidden}"
                );
            }
        }
    }

    #[test]
    fn lens_artifact_ref_schema_excludes_local_path_and_raw_dump() {
        let schema = serde_json::to_value(schema_for!(LensArtifactRef)).unwrap();
        let props = schema["properties"].as_object().unwrap();
        assert!(props.contains_key("ref"));
        assert!(props.contains_key("policy"));
        assert!(!props.contains_key("local_path"));
        assert!(!props.contains_key("path"));
        assert!(!props.contains_key("raw_dump"));
        assert!(!props.contains_key("bytes"));
    }

    #[test]
    fn lens_responses_never_include_possible_causes_or_source_file() {
        let timeline = LensTimelineResponse {
            schema_version: LENS_SCHEMA_VERSION,
            target_id: "vm-1".into(),
            vm: "game-test".into(),
            run_id: "run-1".into(),
            summary: LensTimelineSummary::default(),
            events: vec![],
            truncated: false,
            warnings: vec![],
            next: vec![],
        };
        let tval = serde_json::to_value(&timeline).unwrap();
        assert!(tval.get("source_file").is_none());
        assert!(tval.get("possible_causes").is_none());

        let report = LensReportResponse {
            schema_version: LENS_SCHEMA_VERSION,
            target_id: "vm-1".into(),
            vm: "game-test".into(),
            run_id: "run-1".into(),
            event: LensEvent {
                id: "h4101-1".into(),
                ts_ns: 100,
                guest_ts_ns: None,
                source: LensEventSource::Host,
                vm: "game-test".into(),
                kind: "gpu.vram".into(),
                pid: None,
                proc: None,
                data: json!({"used_bytes": 1, "spilled_bytes": 0, "cap_bytes": 2}),
            },
            timing: None,
            facts: None,
            artifacts: vec![LensArtifactRef {
                reference: "host-dump:h4101-1".into(),
                kind: Some("crash.dump".into()),
                exists: true,
                size_bytes: Some(128),
                policy: "local_only".into(),
            }],
            symbols: None,
            frame_diagnostics: None,
            context: LensReportContext::default(),
            redactions_applied: 0,
            truncated: false,
            warnings: vec![],
            next: vec![],
        };
        let rval = serde_json::to_value(&report).unwrap();
        assert!(rval.get("source_file").is_none());
        assert!(rval.get("possible_causes").is_none());
        assert_eq!(rval["artifacts"][0]["ref"], "host-dump:h4101-1");
        assert!(rval["artifacts"][0].get("local_path").is_none());
    }

    #[test]
    fn lens_requests_and_events_enforce_strict_fields_matching_openapi() {
        assert!(
            serde_json::from_value::<LensTimelineRequest>(json!({"events": "/etc/passwd"}))
                .is_err()
        );
        assert!(
            serde_json::from_value::<LensReportRequest>(
                json!({"event_id": "e1", "pdb_path": "/host/a.pdb"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<LensArtifactRef>(json!({
                "ref": "host-dump:e1",
                "policy": "local_only",
                "local_path": "/home/op/crash.dmp"
            }))
            .is_err()
        );
        // Non-object JSON values for object-typed OpenAPI fields must fail deserialization.
        let base_event = json!({
            "id": "e1",
            "ts_ns": 1,
            "guest_ts_ns": null,
            "source": "host",
            "vm": "win",
            "kind": "gpu.vram",
            "pid": null,
            "proc": null,
            "data": {}
        });
        assert!(serde_json::from_value::<LensEvent>(base_event.clone()).is_ok());
        let mut bad_ev = base_event.clone();
        bad_ev["data"] = json!([1, 2, 3]);
        assert!(serde_json::from_value::<LensEvent>(bad_ev).is_err());

        assert!(
            serde_json::from_value::<LensNextStep>(json!({
                "tool": "lens_report",
                "arguments": "not-an-object",
                "reason": "x"
            }))
            .is_err()
        );

        for field in ["facts", "symbols", "frame_diagnostics"] {
            for bad in [json!("text"), json!(42), json!([1, 2]), json!(true)] {
                let mut rep = json!({
                    "schema_version": 1,
                    "target_id": "vm-1",
                    "vm": "win",
                    "run_id": "run-1",
                    "event": base_event,
                    "truncated": false
                });
                rep[field] = bad;
                assert!(
                    serde_json::from_value::<LensReportResponse>(rep).is_err(),
                    "non-object {field} must fail deserialization"
                );
            }
        }
        // Missing nullable field in LensEvent MUST fail.
        assert!(
            serde_json::from_value::<LensEvent>(json!({
                "id": "e1",
                "ts_ns": 1,
                "source": "host",
                "vm": "w",
                "kind": "gpu.vram",
                "pid": null,
                "proc": null,
                "data": {}
            }))
            .is_err()
        );
        // Extra field in LensEvent MUST fail.
        assert!(
            serde_json::from_value::<LensEvent>(json!({
                "id": "e1",
                "ts_ns": 1,
                "guest_ts_ns": null,
                "source": "host",
                "vm": "w",
                "kind": "gpu.vram",
                "pid": null,
                "proc": null,
                "data": {},
                "possible_causes": []
            }))
            .is_err()
        );
        // Exact 9 fields with nulls MUST succeed.
        assert!(
            serde_json::from_value::<LensEvent>(json!({
                "id": "e1",
                "ts_ns": 1,
                "guest_ts_ns": null,
                "source": "host",
                "vm": "w",
                "kind": "gpu.vram",
                "pid": null,
                "proc": null,
                "data": {}
            }))
            .is_ok()
        );
    }
}
