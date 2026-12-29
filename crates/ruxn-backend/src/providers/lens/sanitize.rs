//! Validation, host-path/secret scrubbing, and `next`-step rewriting for local and HTTP Lens outputs.

use std::collections::BTreeMap;

use ruxn_api::{
    DEFAULT_LENS_CONTEXT_LIMIT, DEFAULT_LENS_TIMELINE_LIMIT, LENS_SCHEMA_VERSION, LensArtifactRef,
    LensEvent, LensEventSource, LensNextStep, LensReportContext, LensReportRequest,
    LensReportResponse, LensReportTiming, LensTimelineRequest, LensTimelineResponse,
    LensTimelineSummary, MAX_LENS_ARTIFACTS, MAX_LENS_CONTEXT_LIMIT, MAX_LENS_FRAMES,
    MAX_LENS_NEXT_STEPS, MAX_LENS_OFFSET, MAX_LENS_TIMELINE_LIMIT, MAX_LENS_WARNINGS, REDACTED,
    sanitize_diagnostic_text, sanitize_event_text, sanitize_text_strict, validate_identifier,
    validate_lens_duration, validate_lens_event_id, validate_lens_kind, validate_lens_proc,
    validate_lens_report_request, validate_lens_run_id, validate_lens_timeline_request,
};
use serde_json::{Map, Value, json};

use crate::{BackendError, BackendResult};

use super::pagination::{
    derive_fleet_timeline_scope, enforce_report_byte_cap, enforce_timeline_byte_cap,
    extract_cli_timeline_scope, resolve_effective_timeline_offset,
};
use super::store::is_safe_path_segment;
use super::{ResolvedRun, ResolvedVmStore};

const SENSITIVE_KEY_PARTS: &[&str] = &["KEY", "SECRET", "TOKEN", "PASSWORD", "AUTH", "CREDENTIAL"];

const STRIPPED_METADATA_KEYS: &[&str] = &[
    "possible_causes",
    "source_file",
    "events_path",
    "events_file",
    "store_dir",
    "store_path",
    "local_path",
    "local_artifacts",
    "artifacts_dir",
    "artifact_path",
    "manifest_path",
    "dump_path",
    "host_path",
    "l0_source_path",
    "pdb_paths",
    "pdb_paths_used",
    "symbol_path",
    "symbol_paths",
    "file_path",
    "raw_dump",
    "minidump",
    "minidump_base64",
    "dump_bytes",
    "dump_base64",
    "raw_csv",
    "raw_output",
    "cdb_raw_output",
    "stack_raw",
    "core_dump",
    "next",
];

pub(super) fn parse_and_sanitize_timeline(
    raw: Value,
    store: &ResolvedVmStore,
    run: &ResolvedRun,
    req: &LensTimelineRequest,
    sensitive_paths: &[String],
) -> BackendResult<LensTimelineResponse> {
    let effective_limit = req
        .limit
        .unwrap_or(DEFAULT_LENS_TIMELINE_LIMIT)
        .min(MAX_LENS_TIMELINE_LIMIT) as usize;
    let obj = raw.as_object().ok_or_else(|| {
        BackendError::Provider("lens timeline output must be a JSON object".into())
    })?;
    check_schema_and_command(obj, "timeline")?;

    if let Some(vm) = obj.get("vm").and_then(Value::as_str)
        && !vm.is_empty()
        && vm != store.store_vm
    {
        return Err(BackendError::Forbidden(
            "Lens timeline output belongs to a different VM".into(),
        ));
    }

    let raw_events = obj.get("events").and_then(Value::as_array).ok_or_else(|| {
        BackendError::Provider("lens timeline output missing 'events' array".into())
    })?;

    let mut redactions = 0usize;
    let mut events = Vec::with_capacity(raw_events.len().min(effective_limit));
    let mut truncated = obj
        .get("summary")
        .and_then(|s| s.get("truncated"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut events_dropped_by_limit = false;

    for ev_val in raw_events {
        let ev = parse_and_verify_event(ev_val, &store.store_vm, sensitive_paths, &mut redactions)?;
        if events.len() < effective_limit {
            events.push(ev);
        } else {
            truncated = true;
            events_dropped_by_limit = true;
        }
    }

    let warnings = sanitize_warnings(
        obj.get("warnings"),
        sensitive_paths,
        &mut redactions,
        &mut truncated,
    );
    let next = rewrite_next_steps(
        obj.get("next"),
        &store.target_id,
        &run.run_id,
        sensitive_paths,
        &mut redactions,
        &mut truncated,
    );

    let raw_event_count = raw_events.len();
    let mut summary = parse_timeline_summary(
        obj.get("summary"),
        events.len(),
        truncated,
        sensitive_paths,
        &mut redactions,
    );
    let cli_scope =
        extract_cli_timeline_scope(obj, req, raw_events, summary.time_range_ns, effective_limit);
    summary.redactions_applied = summary.redactions_applied.saturating_add(redactions);
    if truncated {
        summary.truncated = true;
    }
    summary.returned_events = events.len();

    let effective_offset = resolve_effective_timeline_offset(
        req,
        Some(&cli_scope),
        &next,
        raw_event_count,
        effective_limit,
        summary.matched_events,
    );

    let mut resp = LensTimelineResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: store.target_id.clone(),
        vm: store.store_vm.clone(),
        run_id: run.run_id.clone(),
        summary,
        events,
        truncated,
        warnings,
        next,
    };
    enforce_timeline_byte_cap(
        &mut resp,
        req,
        Some(&cli_scope),
        effective_offset,
        events_dropped_by_limit,
    )?;
    Ok(resp)
}

pub(super) fn parse_and_sanitize_report(
    raw: Value,
    store: &ResolvedVmStore,
    run: &ResolvedRun,
    expected_event_id: &str,
    effective_ctx: usize,
    sensitive_paths: &[String],
) -> BackendResult<LensReportResponse> {
    let obj = raw
        .as_object()
        .ok_or_else(|| BackendError::Provider("lens report output must be a JSON object".into()))?;
    check_schema_and_command(obj, "report")?;

    if let Some(vm) = obj.get("vm").and_then(Value::as_str)
        && !vm.is_empty()
        && vm != store.store_vm
    {
        return Err(BackendError::Forbidden(
            "Lens report output belongs to a different VM".into(),
        ));
    }

    let raw_event = obj.get("event").ok_or_else(|| {
        BackendError::Provider("lens report output missing 'event' object".into())
    })?;

    let mut redactions = 0usize;
    let event =
        parse_and_verify_event(raw_event, &store.store_vm, sensitive_paths, &mut redactions)?;
    if event.id != expected_event_id {
        return Err(BackendError::Provider(
            "lens report returned a different event_id than requested".into(),
        ));
    }

    let timing = obj
        .get("timing")
        .filter(|v| !v.is_null())
        .map(|v| serde_json::from_value::<LensReportTiming>(v.clone()))
        .transpose()
        .map_err(|_| BackendError::Provider("lens report has invalid 'timing' field".into()))?;

    let mut truncated = false;
    let facts = match obj.get("facts") {
        None | Some(Value::Null) => None,
        Some(v) if v.is_object() => Some(sanitize_metadata_value(
            v,
            sensitive_paths,
            &mut redactions,
            &mut truncated,
        )),
        Some(_) => {
            return Err(BackendError::Provider(
                "lens report 'facts' must be a JSON object or null".into(),
            ));
        }
    };

    let artifacts = parse_sanitized_artifacts(
        obj.get("artifacts"),
        &event.id,
        sensitive_paths,
        &mut redactions,
        &mut truncated,
    );

    let symbols = match obj.get("symbols") {
        None | Some(Value::Null) => None,
        Some(v) if v.is_object() => Some(sanitize_metadata_value(
            v,
            sensitive_paths,
            &mut redactions,
            &mut truncated,
        )),
        Some(_) => {
            return Err(BackendError::Provider(
                "lens report 'symbols' must be a JSON object or null".into(),
            ));
        }
    };

    let frame_diagnostics = match obj.get("frame_diagnostics") {
        None | Some(Value::Null) => None,
        Some(v) if v.is_object() => Some(sanitize_metadata_value(
            v,
            sensitive_paths,
            &mut redactions,
            &mut truncated,
        )),
        Some(_) => {
            return Err(BackendError::Provider(
                "lens report 'frame_diagnostics' must be a JSON object or null".into(),
            ));
        }
    };

    let context = parse_and_verify_context(
        obj.get("context"),
        &store.store_vm,
        effective_ctx,
        sensitive_paths,
        &mut redactions,
    )?;
    if context.truncated_before || context.truncated_after {
        truncated = true;
    }

    let cli_redactions = obj
        .get("redactions_applied")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let warnings = sanitize_warnings(
        obj.get("warnings"),
        sensitive_paths,
        &mut redactions,
        &mut truncated,
    );
    let next = rewrite_next_steps(
        obj.get("next"),
        &store.target_id,
        &run.run_id,
        sensitive_paths,
        &mut redactions,
        &mut truncated,
    );

    let mut resp = LensReportResponse {
        schema_version: LENS_SCHEMA_VERSION,
        target_id: store.target_id.clone(),
        vm: store.store_vm.clone(),
        run_id: run.run_id.clone(),
        event,
        timing,
        facts,
        artifacts,
        symbols,
        frame_diagnostics,
        context,
        redactions_applied: cli_redactions.saturating_add(redactions),
        truncated,
        warnings,
        next,
    };
    enforce_report_byte_cap(&mut resp)?;
    Ok(resp)
}

/// Validates and sanitizes a `LensTimelineResponse` received from a remote HTTP fleet server,
/// enforcing target/run/VM ownership, V1 event constraints, redaction, safe `next` steps, and
/// the pretty-printed MCP response size cap.
pub(crate) fn sanitize_and_validate_http_timeline(
    mut resp: LensTimelineResponse,
    asked_target_id: &str,
    req: &LensTimelineRequest,
) -> BackendResult<LensTimelineResponse> {
    if resp.schema_version != LENS_SCHEMA_VERSION {
        return Err(BackendError::Provider(format!(
            "unsupported Lens timeline schema_version {}",
            resp.schema_version
        )));
    }
    validate_remote_target_and_run(
        &resp.target_id,
        &resp.vm,
        &resp.run_id,
        asked_target_id,
        req.run_id.as_deref(),
    )?;

    let effective_limit = req
        .limit
        .unwrap_or(DEFAULT_LENS_TIMELINE_LIMIT)
        .min(MAX_LENS_TIMELINE_LIMIT) as usize;

    let mut redactions = 0usize;
    let mut truncated = resp.truncated || resp.summary.truncated;
    let mut events_dropped_by_limit = false;
    let raw_event_count = resp.events.len();
    let fleet_scope = derive_fleet_timeline_scope(&resp, req, effective_limit);
    let mut clean_events = Vec::with_capacity(resp.events.len().min(effective_limit));
    for ev in resp.events {
        let verified = verify_and_scrub_event_struct(ev, &resp.vm, &[], &mut redactions)?;
        if clean_events.len() < effective_limit {
            clean_events.push(verified);
        } else {
            truncated = true;
            events_dropped_by_limit = true;
        }
    }
    resp.events = clean_events;

    resp.summary.counts_by_kind =
        sanitize_usize_map(resp.summary.counts_by_kind, &[], &mut redactions);
    resp.summary.counts_by_source =
        sanitize_usize_map(resp.summary.counts_by_source, &[], &mut redactions);
    resp.warnings = sanitize_warning_vec(resp.warnings, &[], &mut redactions, &mut truncated);
    resp.next = sanitize_http_next_steps(
        resp.next,
        &resp.target_id,
        &resp.run_id,
        &mut redactions,
        &mut truncated,
    );

    resp.truncated = truncated;
    resp.summary.truncated = truncated;
    resp.summary.returned_events = resp.events.len();
    resp.summary.redactions_applied = resp.summary.redactions_applied.saturating_add(redactions);
    let effective_offset = resolve_effective_timeline_offset(
        req,
        Some(&fleet_scope),
        &resp.next,
        raw_event_count,
        effective_limit,
        resp.summary.matched_events,
    );
    enforce_timeline_byte_cap(
        &mut resp,
        req,
        Some(&fleet_scope),
        effective_offset,
        events_dropped_by_limit,
    )?;
    Ok(resp)
}

/// Validates and sanitizes a `LensReportResponse` received from a remote HTTP fleet server,
/// enforcing target/run/VM/event ownership, V1 event constraints, redaction, safe `next` steps,
/// and the pretty-printed MCP response size cap.
pub(crate) fn sanitize_and_validate_http_report(
    mut resp: LensReportResponse,
    asked_target_id: &str,
    req: &LensReportRequest,
) -> BackendResult<LensReportResponse> {
    if resp.schema_version != LENS_SCHEMA_VERSION {
        return Err(BackendError::Provider(format!(
            "unsupported Lens report schema_version {}",
            resp.schema_version
        )));
    }
    validate_remote_target_and_run(
        &resp.target_id,
        &resp.vm,
        &resp.run_id,
        asked_target_id,
        req.run_id.as_deref(),
    )?;

    let mut redactions = 0usize;
    let mut truncated = resp.truncated;

    resp.event = verify_and_scrub_event_struct(resp.event, &resp.vm, &[], &mut redactions)?;
    if resp.event.id != req.event_id {
        return Err(BackendError::Provider(
            "lens report returned a different event_id than requested".into(),
        ));
    }

    let effective_ctx = req
        .context_limit
        .unwrap_or(DEFAULT_LENS_CONTEXT_LIMIT)
        .min(MAX_LENS_CONTEXT_LIMIT) as usize;
    let mut clean_before = Vec::with_capacity(resp.context.before.len());
    for ev in resp.context.before {
        clean_before.push(verify_and_scrub_event_struct(
            ev,
            &resp.vm,
            &[],
            &mut redactions,
        )?);
    }
    if clean_before.len() > effective_ctx {
        let drop_n = clean_before.len() - effective_ctx;
        clean_before = clean_before.into_iter().skip(drop_n).collect();
        resp.context.truncated_before = true;
    }
    let mut clean_after = Vec::with_capacity(resp.context.after.len().min(effective_ctx));
    for ev in resp.context.after {
        let verified = verify_and_scrub_event_struct(ev, &resp.vm, &[], &mut redactions)?;
        if clean_after.len() < effective_ctx {
            clean_after.push(verified);
        } else {
            resp.context.truncated_after = true;
        }
    }
    resp.context.before = clean_before;
    resp.context.after = clean_after;
    if resp.context.truncated_before || resp.context.truncated_after {
        truncated = true;
    }

    resp.facts = resp
        .facts
        .map(|v| sanitize_metadata_value(&v, &[], &mut redactions, &mut truncated));
    resp.symbols = resp
        .symbols
        .map(|v| sanitize_metadata_value(&v, &[], &mut redactions, &mut truncated));
    resp.frame_diagnostics = resp
        .frame_diagnostics
        .map(|v| sanitize_metadata_value(&v, &[], &mut redactions, &mut truncated));

    if resp.artifacts.len() > MAX_LENS_ARTIFACTS {
        truncated = true;
    }
    resp.artifacts = resp
        .artifacts
        .into_iter()
        .take(MAX_LENS_ARTIFACTS)
        .map(|a| {
            let reference = if is_safe_opaque_artifact_ref(a.reference.trim()) {
                sanitize_text_strict(a.reference.trim(), &[], &mut redactions)
            } else {
                format!("host-artifact:{}", resp.event.id)
            };
            let kind = a
                .kind
                .map(|k| sanitize_text_strict(&k, &[], &mut redactions));
            let policy = match a.policy.trim() {
                "local_only" => "local_only".to_owned(),
                "host_only" => "host_only".to_owned(),
                _ => "local_only".to_owned(),
            };
            LensArtifactRef {
                reference,
                kind,
                exists: a.exists,
                size_bytes: a.size_bytes,
                policy,
            }
        })
        .collect();

    resp.warnings = sanitize_warning_vec(resp.warnings, &[], &mut redactions, &mut truncated);
    resp.next = sanitize_http_next_steps(
        resp.next,
        &resp.target_id,
        &resp.run_id,
        &mut redactions,
        &mut truncated,
    );
    resp.redactions_applied = resp.redactions_applied.saturating_add(redactions);
    resp.truncated = truncated;
    enforce_report_byte_cap(&mut resp)?;
    Ok(resp)
}

/// Sanitizes any error returned from remote HTTP Lens endpoints so server messages or decode
/// errors never leak secrets, host paths, or raw response fragments.
pub(crate) fn sanitize_lens_http_error(err: BackendError, secrets: &[&str]) -> BackendError {
    let clean = |msg: String| sanitize_diagnostic_text(&msg, &[], secrets);
    match err {
        BackendError::NotSupported(m) => BackendError::NotSupported(clean(m)),
        BackendError::NotFound(m) => BackendError::NotFound(clean(m)),
        BackendError::Forbidden(m) => BackendError::Forbidden(clean(m)),
        BackendError::InvalidInput(m) => BackendError::InvalidInput(clean(m)),
        BackendError::Conflict(m) => BackendError::Conflict(clean(m)),
        BackendError::Timeout(m) => BackendError::Timeout(clean(m)),
        BackendError::Transport(m) => BackendError::Transport(clean(m)),
        BackendError::Provider(m) => {
            if m.starts_with("decode json response:") {
                BackendError::Provider("invalid JSON response from remote Lens endpoint".into())
            } else {
                BackendError::Provider(clean(m))
            }
        }
    }
}

fn validate_remote_target_and_run(
    resp_target_id: &str,
    resp_vm: &str,
    resp_run_id: &str,
    expected_target_id: &str,
    requested_run_id: Option<&str>,
) -> BackendResult<()> {
    validate_identifier("target", resp_target_id)
        .map_err(|_| BackendError::Provider("remote Lens response has invalid target_id".into()))?;
    if !is_safe_path_segment(resp_vm) || !is_clean_filter_token(resp_vm) {
        return Err(BackendError::Provider(
            "remote Lens response has invalid vm name".into(),
        ));
    }
    validate_lens_run_id(resp_run_id)
        .map_err(|_| BackendError::Provider("remote Lens response has invalid run_id".into()))?;
    if resp_target_id != expected_target_id {
        return Err(BackendError::Forbidden(
            "remote Lens response belongs to a different target".into(),
        ));
    }
    if let Some(expected_run) = requested_run_id
        && resp_run_id != expected_run
    {
        return Err(BackendError::Forbidden(
            "remote Lens response returned a different run_id than requested".into(),
        ));
    }
    Ok(())
}

fn sanitize_http_next_steps(
    steps: Vec<LensNextStep>,
    expected_target_id: &str,
    expected_run_id: &str,
    redactions: &mut usize,
    truncated: &mut bool,
) -> Vec<LensNextStep> {
    let mut out = Vec::new();
    for step in steps {
        let Some(obj) = step.arguments.as_object() else {
            continue;
        };
        let target_ok = obj
            .get("target_id")
            .and_then(Value::as_str)
            .is_some_and(|t| t == expected_target_id);
        if !target_ok {
            continue;
        }
        let run_ok = obj
            .get("run_id")
            .and_then(Value::as_str)
            .is_none_or(|r| r == expected_run_id);
        if !run_ok {
            continue;
        }
        let mut req_obj = obj.clone();
        req_obj.remove("target_id");
        let valid_args = match step.tool.as_str() {
            "lens_timeline" => {
                serde_json::from_value::<LensTimelineRequest>(Value::Object(req_obj))
                    .ok()
                    .filter(|r| validate_lens_timeline_request(r).is_ok())
                    .filter(|r| {
                        r.proc.as_deref().is_none_or(is_clean_filter_token)
                            && r.kind.as_deref().is_none_or(is_clean_filter_token)
                    })
                    .and_then(|r| {
                        let mut v = serde_json::to_value(r).ok()?;
                        v.as_object_mut()?
                            .insert("target_id".into(), json!(expected_target_id));
                        Some(v)
                    })
            }
            "lens_report" => serde_json::from_value::<LensReportRequest>(Value::Object(req_obj))
                .ok()
                .filter(|r| validate_lens_report_request(r).is_ok())
                .and_then(|r| {
                    let mut v = serde_json::to_value(r).ok()?;
                    v.as_object_mut()?
                        .insert("target_id".into(), json!(expected_target_id));
                    Some(v)
                }),
            _ => None,
        };
        let Some(clean_args) = valid_args else {
            continue;
        };
        let reason = sanitize_text_strict(&step.reason, &[], redactions);
        let candidate = LensNextStep {
            tool: step.tool,
            arguments: clean_args,
            reason,
        };
        if !out.contains(&candidate) {
            if out.len() >= MAX_LENS_NEXT_STEPS {
                *truncated = true;
                break;
            }
            out.push(candidate);
        }
    }
    out
}

fn check_schema_and_command(obj: &Map<String, Value>, expected_cmd: &str) -> BackendResult<()> {
    if let Some(ver) = obj.get("schema_version") {
        let Some(n) = ver.as_u64() else {
            return Err(BackendError::Provider(
                "lens CLI output has non-integer schema_version".into(),
            ));
        };
        if n != u64::from(LENS_SCHEMA_VERSION) {
            return Err(BackendError::Provider(format!(
                "unsupported lens CLI schema_version {n}"
            )));
        }
    }
    if let Some(cmd) = obj.get("command").and_then(Value::as_str)
        && cmd != expected_cmd
    {
        return Err(BackendError::Provider(format!(
            "unexpected lens CLI response command; expected '{expected_cmd}'"
        )));
    }
    Ok(())
}

fn parse_and_verify_event(
    val: &Value,
    expected_vm: &str,
    sensitive_paths: &[String],
    redactions: &mut usize,
) -> BackendResult<LensEvent> {
    let obj = val
        .as_object()
        .ok_or_else(|| BackendError::Provider("Lens event must be a JSON object".into()))?;
    const REQUIRED_KEYS: &[&str] = &[
        "id",
        "ts_ns",
        "guest_ts_ns",
        "source",
        "vm",
        "kind",
        "pid",
        "proc",
        "data",
    ];
    if obj.len() != REQUIRED_KEYS.len() || !REQUIRED_KEYS.iter().all(|k| obj.contains_key(*k)) {
        return Err(BackendError::Provider(
            "Lens event violates locked V1 9-field schema".into(),
        ));
    }
    let ev: LensEvent = serde_json::from_value(val.clone())
        .map_err(|_| BackendError::Provider("Lens event has invalid field types".into()))?;
    verify_and_scrub_event_struct(ev, expected_vm, sensitive_paths, redactions)
}

fn verify_and_scrub_event_struct(
    mut ev: LensEvent,
    expected_vm: &str,
    sensitive_paths: &[String],
    redactions: &mut usize,
) -> BackendResult<LensEvent> {
    validate_lens_event_id(&ev.id)
        .map_err(|_| BackendError::Provider("Lens event has invalid V1 event id".into()))?;
    if !ev.kind.contains('.') || validate_lens_kind(&ev.kind).is_err() {
        return Err(BackendError::Provider(
            "Lens event has invalid dotted kind".into(),
        ));
    }
    if ev.vm != expected_vm {
        return Err(BackendError::Forbidden(
            "Lens output contained an event belonging to a different VM".into(),
        ));
    }
    if !ev.data.is_object() {
        return Err(BackendError::Provider(
            "Lens event 'data' must be a JSON object".into(),
        ));
    }
    if contains_key_recursive(&ev.data, "possible_causes") {
        return Err(BackendError::Provider(
            "Lens event violates V1 contract by including 'possible_causes'".into(),
        ));
    }

    let strict_host_drives = ev.source == LensEventSource::Host;
    scrub_event_data(
        &ev.kind,
        &mut ev.data,
        sensitive_paths,
        strict_host_drives,
        redactions,
    );
    if let Some(proc_name) = &mut ev.proc {
        *proc_name = if strict_host_drives {
            sanitize_text_strict(proc_name, sensitive_paths, redactions)
        } else {
            sanitize_event_text(proc_name, sensitive_paths, redactions)
        };
    }
    Ok(ev)
}

fn contains_key_recursive(val: &Value, target: &str) -> bool {
    match val {
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(target) || contains_key_recursive(v, target)),
        Value::Array(items) => items.iter().any(|v| contains_key_recursive(v, target)),
        _ => false,
    }
}

fn is_present_token_triplet(val: &Value) -> bool {
    let Some(arr) = val.as_array() else {
        return false;
    };
    arr.len() == 3 && arr.iter().all(|v| v.as_u64().is_some())
}

fn is_stripped_event_data_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower != "next" && STRIPPED_METADATA_KEYS.contains(&lower.as_str())
}

pub(super) fn scrub_event_data(
    kind: &str,
    data: &mut Value,
    sensitive_paths: &[String],
    strict_host_drives: bool,
    redactions: &mut usize,
) {
    let Some(map) = data.as_object_mut() else {
        return;
    };
    let taken = std::mem::take(map);
    for (key, mut val) in taken {
        if is_stripped_event_data_key(&key) {
            *redactions += 1;
            continue;
        }
        let clean_key = sanitize_text_strict(&key, sensitive_paths, redactions);
        if kind == "gpu.present" && key == "token" && is_present_token_triplet(&val) {
            map.insert(clean_key, val);
            continue;
        }
        if is_sensitive_key(&key) {
            if !is_already_redacted(&val) {
                val = Value::String(REDACTED.into());
                *redactions += 1;
            }
        } else {
            scrub_event_value_recursive(&mut val, sensitive_paths, strict_host_drives, redactions);
        }
        map.insert(clean_key, val);
    }
}

fn scrub_event_value_recursive(
    val: &mut Value,
    sensitive_paths: &[String],
    strict_host_drives: bool,
    redactions: &mut usize,
) {
    match val {
        Value::String(text) => {
            let scrubbed = if strict_host_drives {
                sanitize_text_strict(text, sensitive_paths, redactions)
            } else {
                sanitize_event_text(text, sensitive_paths, redactions)
            };
            if scrubbed != *text {
                *text = scrubbed;
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_event_value_recursive(item, sensitive_paths, strict_host_drives, redactions);
            }
        }
        Value::Object(map) => {
            let taken = std::mem::take(map);
            for (key, mut v) in taken {
                if is_stripped_event_data_key(&key) {
                    *redactions += 1;
                    continue;
                }
                let clean_key = sanitize_text_strict(&key, sensitive_paths, redactions);
                if is_sensitive_key(&key) {
                    if !is_already_redacted(&v) {
                        v = Value::String(REDACTED.into());
                        *redactions += 1;
                    }
                } else {
                    scrub_event_value_recursive(
                        &mut v,
                        sensitive_paths,
                        strict_host_drives,
                        redactions,
                    );
                }
                map.insert(clean_key, v);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

pub(super) fn sanitize_metadata_value(
    val: &Value,
    sensitive_paths: &[String],
    redactions: &mut usize,
    truncated: &mut bool,
) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, v) in map {
                if is_stripped_metadata_key(key) {
                    continue;
                }
                let clean_key = sanitize_text_strict(key, sensitive_paths, redactions);
                if is_sensitive_key(key) {
                    if !is_already_redacted(v) {
                        *redactions += 1;
                    }
                    out.insert(clean_key, Value::String(REDACTED.into()));
                    continue;
                }
                if key == "frames"
                    && let Some(arr) = v.as_array()
                {
                    let mut frames = Vec::with_capacity(arr.len().min(MAX_LENS_FRAMES));
                    if arr.len() > MAX_LENS_FRAMES {
                        *truncated = true;
                    }
                    for item in arr.iter().take(MAX_LENS_FRAMES) {
                        frames.push(sanitize_frame_item(
                            item,
                            sensitive_paths,
                            redactions,
                            truncated,
                        ));
                    }
                    out.insert(clean_key, Value::Array(frames));
                    continue;
                }
                out.insert(
                    clean_key,
                    sanitize_metadata_value(v, sensitive_paths, redactions, truncated),
                );
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| sanitize_metadata_value(item, sensitive_paths, redactions, truncated))
                .collect(),
        ),
        Value::String(s) => Value::String(sanitize_text_strict(s, sensitive_paths, redactions)),
        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
    }
}

/// Preserves strictly relative PDB `source_file` paths (e.g. `src/main.c`) inside `symbols.frames[]`
/// while replacing absolute paths, traversals, host paths, and secrets.
fn sanitize_frame_item(
    val: &Value,
    sensitive_paths: &[String],
    redactions: &mut usize,
    truncated: &mut bool,
) -> Value {
    let Some(map) = val.as_object() else {
        return sanitize_metadata_value(val, sensitive_paths, redactions, truncated);
    };
    let mut out = Map::new();
    for (key, v) in map {
        if key == "source_file" {
            if let Some(src) = v.as_str() {
                let clean = sanitize_frame_source_file(src, sensitive_paths, redactions);
                out.insert(key.clone(), Value::String(clean));
            } else if v.is_null() {
                out.insert(key.clone(), Value::Null);
            }
            continue;
        }
        if is_stripped_metadata_key(key) {
            continue;
        }
        let clean_key = sanitize_text_strict(key, sensitive_paths, redactions);
        if is_sensitive_key(key) {
            if !is_already_redacted(v) {
                *redactions += 1;
            }
            out.insert(clean_key, Value::String(REDACTED.into()));
            continue;
        }
        out.insert(
            clean_key,
            sanitize_metadata_value(v, sensitive_paths, redactions, truncated),
        );
    }
    Value::Object(out)
}

fn sanitize_frame_source_file(
    src: &str,
    sensitive_paths: &[String],
    redactions: &mut usize,
) -> String {
    let trimmed = src.trim();
    let lower = trimmed.to_ascii_lowercase();
    let has_drive = trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':';
    let is_unsafe = trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || has_drive
        || lower.starts_with("file://")
        || trimmed.split(['/', '\\']).any(|seg| seg == "..");
    if is_unsafe {
        *redactions += 1;
        return "<host-path>".to_owned();
    }
    sanitize_text_strict(trimmed, sensitive_paths, redactions)
}

fn is_stripped_metadata_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    STRIPPED_METADATA_KEYS.contains(&lower.as_str())
}

fn is_sensitive_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    SENSITIVE_KEY_PARTS.iter().any(|part| upper.contains(part))
}

fn is_already_redacted(val: &Value) -> bool {
    let Some(s) = val.as_str() else {
        return false;
    };
    let t = s.trim();
    t.eq_ignore_ascii_case("[redacted]")
        || t.eq_ignore_ascii_case("<redacted>")
        || (t.len() >= 3 && t.bytes().all(|b| b == b'*'))
}

pub(super) fn sanitize_error_text(input: &str, sensitive_paths: &[String]) -> String {
    sanitize_diagnostic_text(input, sensitive_paths, &[])
}

pub(super) fn is_clean_filter_token(value: &str) -> bool {
    let mut r = 0usize;
    let scrubbed = sanitize_text_strict(value, &[], &mut r);
    r == 0 && scrubbed == value
}

pub(super) fn parse_timeline_summary(
    raw: Option<&Value>,
    returned_events: usize,
    truncated: bool,
    sensitive_paths: &[String],
    redactions: &mut usize,
) -> LensTimelineSummary {
    let Some(obj) = raw.and_then(Value::as_object) else {
        return LensTimelineSummary {
            total_events_in_file: returned_events,
            matched_events: returned_events,
            returned_events,
            truncated,
            ..Default::default()
        };
    };
    let time_range_ns = obj.get("time_range_ns").and_then(|val| {
        if let Some(arr) = val.as_array()
            && arr.len() == 2
        {
            Some([arr[0].as_u64()?, arr[1].as_u64()?])
        } else if let Some(map) = val.as_object() {
            Some([map.get("start_ns")?.as_u64()?, map.get("end_ns")?.as_u64()?])
        } else {
            None
        }
    });
    let counts_by_kind = parse_usize_map(obj.get("counts_by_kind"), sensitive_paths, redactions);
    let counts_by_source =
        parse_usize_map(obj.get("counts_by_source"), sensitive_paths, redactions);
    LensTimelineSummary {
        total_events_in_file: obj
            .get("total_events_in_file")
            .and_then(Value::as_u64)
            .unwrap_or(returned_events as u64) as usize,
        matched_events: obj
            .get("matched_events")
            .and_then(Value::as_u64)
            .unwrap_or(returned_events as u64) as usize,
        returned_events,
        truncated: truncated
            || obj
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        time_range_ns,
        counts_by_kind,
        counts_by_source,
        redactions_applied: obj
            .get("redactions_applied")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize,
    }
}

fn parse_usize_map(
    raw: Option<&Value>,
    sensitive_paths: &[String],
    redactions: &mut usize,
) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    let Some(map) = raw.and_then(Value::as_object) else {
        return out;
    };
    for (k, v) in map {
        if let Some(n) = v.as_u64() {
            let clean_key = sanitize_text_strict(k, sensitive_paths, redactions);
            *out.entry(clean_key).or_insert(0) += n as usize;
        }
    }
    out
}

fn sanitize_usize_map(
    map: BTreeMap<String, usize>,
    sensitive_paths: &[String],
    redactions: &mut usize,
) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let clean_key = sanitize_text_strict(&k, sensitive_paths, redactions);
        *out.entry(clean_key).or_insert(0) += v;
    }
    out
}

fn parse_sanitized_artifacts(
    raw: Option<&Value>,
    event_id: &str,
    sensitive_paths: &[String],
    redactions: &mut usize,
    truncated: &mut bool,
) -> Vec<LensArtifactRef> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    if arr.len() > MAX_LENS_ARTIFACTS {
        *truncated = true;
    }
    let mut out = Vec::new();
    for item in arr.iter().take(MAX_LENS_ARTIFACTS) {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let raw_ref = obj.get("ref").and_then(Value::as_str).unwrap_or("").trim();
        let reference = if is_safe_opaque_artifact_ref(raw_ref) {
            sanitize_text_strict(raw_ref, sensitive_paths, redactions)
        } else {
            format!("host-artifact:{event_id}")
        };
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .map(|s| sanitize_text_strict(s, sensitive_paths, redactions));
        let exists = obj.get("exists").and_then(Value::as_bool).unwrap_or(false);
        let size_bytes = obj.get("size_bytes").and_then(Value::as_u64);
        let policy = match obj.get("policy").and_then(Value::as_str).map(str::trim) {
            Some("local_only") => "local_only".to_owned(),
            Some("host_only") => "host_only".to_owned(),
            _ => "local_only".to_owned(),
        };
        out.push(LensArtifactRef {
            reference,
            kind,
            exists,
            size_bytes,
            policy,
        });
    }
    out
}

fn is_safe_opaque_artifact_ref(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    if s.starts_with('/') || s.contains('\\') || s.contains("..") {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.' | b'/'))
}

fn parse_and_verify_context(
    raw: Option<&Value>,
    expected_vm: &str,
    effective_ctx: usize,
    sensitive_paths: &[String],
    redactions: &mut usize,
) -> BackendResult<LensReportContext> {
    let Some(obj) = raw.and_then(Value::as_object) else {
        return Ok(LensReportContext::default());
    };
    let window_ns = obj.get("window_ns").and_then(Value::as_u64);
    let mut truncated_before = obj
        .get("truncated_before")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut truncated_after = obj
        .get("truncated_after")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut before = Vec::new();
    if let Some(arr) = obj.get("before").and_then(Value::as_array) {
        let mut parsed = Vec::with_capacity(arr.len());
        for ev_val in arr {
            parsed.push(parse_and_verify_event(
                ev_val,
                expected_vm,
                sensitive_paths,
                redactions,
            )?);
        }
        if parsed.len() > effective_ctx {
            truncated_before = true;
            let drop_count = parsed.len() - effective_ctx;
            before = parsed.into_iter().skip(drop_count).collect();
        } else {
            before = parsed;
        }
    }

    let mut after = Vec::new();
    if let Some(arr) = obj.get("after").and_then(Value::as_array) {
        for ev_val in arr {
            let ev = parse_and_verify_event(ev_val, expected_vm, sensitive_paths, redactions)?;
            if after.len() < effective_ctx {
                after.push(ev);
            } else {
                truncated_after = true;
            }
        }
    }

    Ok(LensReportContext {
        window_ns,
        before,
        after,
        truncated_before,
        truncated_after,
    })
}

fn sanitize_warnings(
    raw: Option<&Value>,
    sensitive_paths: &[String],
    redactions: &mut usize,
    truncated: &mut bool,
) -> Vec<String> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let strings: Vec<String> = arr
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    sanitize_warning_vec(strings, sensitive_paths, redactions, truncated)
}

fn sanitize_warning_vec(
    warnings: Vec<String>,
    sensitive_paths: &[String],
    redactions: &mut usize,
    truncated: &mut bool,
) -> Vec<String> {
    if warnings.len() > MAX_LENS_WARNINGS {
        *truncated = true;
    }
    warnings
        .into_iter()
        .take(MAX_LENS_WARNINGS)
        .map(|w| sanitize_text_strict(&w, sensitive_paths, redactions))
        .collect()
}

pub(super) fn rewrite_next_steps(
    raw: Option<&Value>,
    target_id: &str,
    run_id: &str,
    sensitive_paths: &[String],
    redactions: &mut usize,
    truncated: &mut bool,
) -> Vec<LensNextStep> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let (cmd, raw_reason) = match item {
            Value::Object(map) => (
                map.get("command").and_then(Value::as_str).unwrap_or(""),
                map.get("reason").and_then(Value::as_str).unwrap_or(""),
            ),
            Value::String(s) => (s.as_str(), ""),
            _ => continue,
        };
        let reason = sanitize_text_strict(raw_reason, sensitive_paths, redactions);
        if let Some(step) = rewrite_single_cli_command(cmd, target_id, run_id, reason, redactions)
            && !out.contains(&step)
        {
            if out.len() >= MAX_LENS_NEXT_STEPS {
                *truncated = true;
                break;
            }
            out.push(step);
        }
    }
    out
}

fn rewrite_single_cli_command(
    cmd: &str,
    target_id: &str,
    run_id: &str,
    reason: String,
    redactions: &mut usize,
) -> Option<LensNextStep> {
    let tokens = expand_inline_flags(split_simple_tokens(cmd));
    let mut idx = 0usize;
    if tokens.first().map(String::as_str) == Some("lens") {
        idx = 1;
    }
    let sub = tokens.get(idx)?.as_str();
    let rest = &tokens[idx + 1..];

    match sub {
        "report" => {
            let mut event_id: Option<String> = None;
            let mut window: Option<String> = None;
            let mut context_limit: Option<u32> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--id" => {
                        let candidate = rest.get(i + 1)?;
                        if validate_lens_event_id(candidate).is_err() {
                            return None;
                        }
                        event_id = Some(candidate.clone());
                        i += 2;
                    }
                    "--window" | "--context-window" => {
                        let candidate = rest.get(i + 1)?;
                        if validate_lens_duration("window", candidate).is_err() {
                            return None;
                        }
                        window = Some(candidate.clone());
                        i += 2;
                    }
                    "--context-limit" => {
                        let candidate = rest.get(i + 1)?;
                        let Ok(n) = candidate.parse::<u32>() else {
                            return None;
                        };
                        if n > MAX_LENS_CONTEXT_LIMIT {
                            return None;
                        }
                        context_limit = Some(n);
                        i += 2;
                    }
                    "--pdb-path" => {
                        let candidate = rest.get(i + 1)?;
                        if candidate.contains('<') && candidate.contains('>') {
                            return None;
                        }
                        i += 2;
                    }
                    "--events" | "--store" | "--data-dir" | "--artifacts-dir" | "--vm"
                    | "--run" => {
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let event_id = event_id?;
            let mut args = json!({
                "target_id": target_id,
                "run_id": run_id,
                "event_id": event_id,
            });
            if let Some(w) = window {
                args["window"] = json!(w);
            }
            if let Some(c) = context_limit {
                args["context_limit"] = json!(c);
            }
            Some(LensNextStep {
                tool: "lens_report".into(),
                arguments: args,
                reason: if reason.is_empty() {
                    format!("Inspect event {event_id}")
                } else {
                    reason
                },
            })
        }
        "timeline" => {
            let mut args = json!({
                "target_id": target_id,
                "run_id": run_id,
            });
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--around" => {
                        let val = rest.get(i + 1)?;
                        if validate_lens_event_id(val).is_err() {
                            return None;
                        }
                        args["around"] = json!(val);
                        i += 2;
                    }
                    "--window" => {
                        let val = rest.get(i + 1)?;
                        if validate_lens_duration("window", val).is_err() {
                            return None;
                        }
                        args["window"] = json!(val);
                        i += 2;
                    }
                    "--last" => {
                        let val = rest.get(i + 1)?;
                        if validate_lens_duration("last", val).is_err() {
                            return None;
                        }
                        args["last"] = json!(val);
                        i += 2;
                    }
                    "--kind" if i + 1 < rest.len() => {
                        let candidate = &rest[i + 1];
                        if validate_lens_kind(candidate).is_ok() {
                            if is_clean_filter_token(candidate) {
                                args["kind"] = json!(candidate);
                            } else {
                                *redactions += 1;
                            }
                        }
                        i += 2;
                    }
                    "--source" if i + 1 < rest.len() => {
                        if matches!(rest[i + 1].as_str(), "host" | "guest") {
                            args["source"] = json!(rest[i + 1]);
                        }
                        i += 2;
                    }
                    "--pid" if i + 1 < rest.len() => {
                        if let Ok(pid) = rest[i + 1].parse::<u64>() {
                            args["pid"] = json!(pid);
                        }
                        i += 2;
                    }
                    "--proc" if i + 1 < rest.len() => {
                        let candidate = &rest[i + 1];
                        if validate_lens_proc(candidate).is_ok() {
                            if is_clean_filter_token(candidate) {
                                args["proc"] = json!(candidate);
                            } else {
                                *redactions += 1;
                            }
                        }
                        i += 2;
                    }
                    "--gpu-context" if i + 1 < rest.len() => {
                        if let Ok(ctx) = rest[i + 1].parse::<u64>() {
                            args["gpu_context"] = json!(ctx);
                        }
                        i += 2;
                    }
                    "--since-ns" | "--since" | "--from" => {
                        let val = rest.get(i + 1)?;
                        let Ok(ns) = val.parse::<u64>() else {
                            return None;
                        };
                        args["since_ns"] = json!(ns);
                        i += 2;
                    }
                    "--until-ns" | "--until" | "--to" => {
                        let val = rest.get(i + 1)?;
                        let Ok(ns) = val.parse::<u64>() else {
                            return None;
                        };
                        args["until_ns"] = json!(ns);
                        i += 2;
                    }
                    "--limit" if i + 1 < rest.len() => {
                        if let Ok(limit) = rest[i + 1].parse::<u32>()
                            && (1..=MAX_LENS_TIMELINE_LIMIT).contains(&limit)
                        {
                            args["limit"] = json!(limit);
                        }
                        i += 2;
                    }
                    "--offset" => {
                        let val = rest.get(i + 1)?;
                        match val.parse::<u32>() {
                            Ok(offset) if offset <= MAX_LENS_OFFSET => {
                                args["offset"] = json!(offset);
                            }
                            _ => return None,
                        }
                        i += 2;
                    }
                    "--events" | "--store" | "--data-dir" | "--vm" | "--run" => {
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if args.get("around").is_none()
                && let Some(obj) = args.as_object_mut()
            {
                obj.remove("window");
            }
            let mut check_obj = args.as_object()?.clone();
            check_obj.remove("target_id");
            let parsed =
                serde_json::from_value::<LensTimelineRequest>(Value::Object(check_obj)).ok()?;
            if validate_lens_timeline_request(&parsed).is_err() {
                return None;
            }
            Some(LensNextStep {
                tool: "lens_timeline".into(),
                arguments: args,
                reason: if reason.is_empty() {
                    "Inspect timeline slice".into()
                } else {
                    reason
                },
            })
        }
        _ => None,
    }
}

fn expand_inline_flags(tokens: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if tok.starts_with("--")
            && tok.len() > 2
            && let Some((flag, val)) = tok.split_once('=')
        {
            out.push(flag.to_owned());
            out.push(val.to_owned());
        } else {
            out.push(tok);
        }
    }
    out
}

fn split_simple_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}
