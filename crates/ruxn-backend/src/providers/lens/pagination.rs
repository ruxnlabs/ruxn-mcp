//! Timeline scope/offset inference, `next` pagination synchronization, and 128 KiB byte-cap enforcement.

use ruxn_api::{
    LensEventSource, LensNextStep, LensReportResponse, LensTimelineRequest, LensTimelineResponse,
    MAX_LENS_NEXT_STEPS, MAX_LENS_OFFSET, MAX_LENS_RESPONSE_BYTES, validate_lens_timeline_request,
};
use serde_json::{Map, Value, json};

use crate::{BackendError, BackendResult};

use super::sanitize::is_clean_filter_token;

/// Measures the exact pretty-printed JSON byte length emitted by `ToolResult::text`, guaranteeing
/// the MCP text payload stays strictly within `MAX_LENS_RESPONSE_BYTES`.
pub(super) fn serialized_pretty_len<T: serde::Serialize>(val: &T) -> BackendResult<usize> {
    serde_json::to_vec_pretty(val)
        .map(|v| v.len())
        .map_err(|_| BackendError::Provider("failed to serialize Lens response".into()))
}

const DEFAULT_AROUND_WINDOW_NS: u64 = 5_000_000_000;

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct TimelineCliScope {
    effective_offset: Option<usize>,
    since_ns: Option<u64>,
    until_ns: Option<u64>,
    window_ns: Option<u64>,
    /// Inclusive `[min_since, max_since]` bounds for a CLI-resolved `--last` `since_ns` when exact
    /// CLI `filters` metadata is unavailable (e.g. fleet HTTP responses).
    last_since_bounds: Option<(u64, u64)>,
    /// Observed `[first_ts, last_ts]` range for validating narrowed `--around` time bounds when
    /// the anchor event itself is not present in a fleet response page.
    observed_time_range: Option<(u64, u64)>,
    /// Index of the requested `--around` anchor event in the raw (pre-trim) page, if present.
    anchor_index: Option<usize>,
    /// Whether the raw (pre-trim) page starts at the matched time range start.
    raw_reaches_start: bool,
    /// Whether the raw (pre-trim) page has validated terminal-slice evidence against the matched
    /// time range end.
    raw_reaches_end: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TimelineStepKind {
    ForwardPagination,
    EarlierPagination,
    Other,
}

fn parse_lens_duration_ns(value: &str) -> Option<u64> {
    let split = value.bytes().position(|b| !b.is_ascii_digit())?;
    let (digits, unit) = value.split_at(split);
    if digits.is_empty() || digits.starts_with('0') {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    let mult: u64 = match unit {
        "ns" => 1,
        "us" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        "m" => 60 * 1_000_000_000,
        "h" => 3_600 * 1_000_000_000,
        _ => return None,
    };
    n.checked_mul(mult)
}

fn compute_page_boundary_evidence(
    raw_first_ts: Option<u64>,
    raw_last_ts: Option<u64>,
    summary_range: Option<[u64; 2]>,
    anchor_index: Option<usize>,
    effective_limit: usize,
) -> (bool, bool) {
    let Some([start_ns, end_ns]) = summary_range else {
        return (false, false);
    };
    let half_before = effective_limit / 2;
    let raw_reaches_start = raw_first_ts == Some(start_ns)
        && (start_ns < end_ns || anchor_index.is_some_and(|idx| idx < half_before));
    let raw_reaches_end = raw_last_ts == Some(end_ns)
        && (start_ns < end_ns || anchor_index.is_some_and(|idx| idx > half_before));
    (raw_reaches_start, raw_reaches_end)
}

pub(super) fn extract_cli_timeline_scope(
    obj: &Map<String, Value>,
    req: &LensTimelineRequest,
    raw_events: &[Value],
    summary_time_range: Option<[u64; 2]>,
    effective_limit: usize,
) -> TimelineCliScope {
    let raw_event_count = raw_events.len();
    let anchor_index = req.around.as_deref().and_then(|aid| {
        raw_events
            .iter()
            .position(|v| v.get("id").and_then(Value::as_str) == Some(aid))
    });
    let raw_first_ts = raw_events
        .first()
        .and_then(|v| v.get("ts_ns"))
        .and_then(Value::as_u64);
    let raw_last_ts = raw_events
        .last()
        .and_then(|v| v.get("ts_ns"))
        .and_then(Value::as_u64);
    let (raw_reaches_start, raw_reaches_end) = compute_page_boundary_evidence(
        raw_first_ts,
        raw_last_ts,
        summary_time_range,
        anchor_index,
        effective_limit,
    );

    let Some(filters) = obj.get("filters").and_then(Value::as_object) else {
        return TimelineCliScope {
            anchor_index,
            raw_reaches_start,
            raw_reaches_end,
            ..TimelineCliScope::default()
        };
    };
    let summary_matched = obj
        .get("summary")
        .and_then(|s| s.get("matched_events"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok());
    let around_matches = filters
        .get("around_id")
        .and_then(Value::as_str)
        .is_none_or(|aid| req.around.as_deref() == Some(aid));
    let effective_offset = if around_matches {
        filters
            .get("offset")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&o| match summary_matched {
                Some(m) => o.checked_add(raw_event_count).is_some_and(|end| end <= m),
                None => o <= MAX_LENS_OFFSET as usize,
            })
    } else {
        None
    };
    TimelineCliScope {
        effective_offset,
        since_ns: filters.get("since_ns").and_then(Value::as_u64),
        until_ns: filters.get("until_ns").and_then(Value::as_u64),
        window_ns: filters.get("window_ns").and_then(Value::as_u64),
        last_since_bounds: None,
        observed_time_range: summary_time_range.map(|[a, b]| (a, b)),
        anchor_index,
        raw_reaches_start,
        raw_reaches_end,
    }
}

/// Derives effective time bounds and boundary evidence for a fleet HTTP timeline response before
/// any event trimming. When `--around` is combined with explicit `since_ns`/`until_ns`, computes
/// the exact anchor intersection if the anchor event is present in the raw page; when `--last` is
/// used, derives valid `[last_ts - last_ns, first_ts]` bounds from the matched time range.
pub(super) fn derive_fleet_timeline_scope(
    resp: &LensTimelineResponse,
    req: &LensTimelineRequest,
    effective_limit: usize,
) -> TimelineCliScope {
    let mut scope = TimelineCliScope::default();
    let observed = resp.summary.time_range_ns.map(|[a, b]| (a, b)).or_else(|| {
        let mut iter = resp.events.iter().map(|e| e.ts_ns);
        let first = iter.next()?;
        let (min_ts, max_ts) = iter.fold((first, first), |(lo, hi), ts| (lo.min(ts), hi.max(ts)));
        Some((min_ts, max_ts))
    });
    scope.observed_time_range = observed;

    if let Some(anchor_id) = req.around.as_deref() {
        let window_ns = req
            .window
            .as_deref()
            .and_then(parse_lens_duration_ns)
            .unwrap_or(DEFAULT_AROUND_WINDOW_NS);
        scope.window_ns = Some(window_ns);
        if let Some((idx, anchor)) = resp
            .events
            .iter()
            .enumerate()
            .find(|(_, e)| e.id == anchor_id)
        {
            scope.anchor_index = Some(idx);
            let around_start = anchor.ts_ns.saturating_sub(window_ns);
            let around_end = anchor.ts_ns.saturating_add(window_ns);
            scope.since_ns = req.since_ns.map(|s| s.max(around_start));
            scope.until_ns = req.until_ns.map(|u| u.min(around_end));
        }
    } else if let Some(req_last) = req.last.as_deref()
        && let Some(last_ns) = parse_lens_duration_ns(req_last)
        && let Some((first_ts, last_ts)) = observed
    {
        let min_since = last_ts.saturating_sub(last_ns);
        if min_since <= first_ts {
            scope.last_since_bounds = Some((min_since, first_ts));
        }
    }

    let (raw_reaches_start, raw_reaches_end) = compute_page_boundary_evidence(
        resp.events.first().map(|e| e.ts_ns),
        resp.events.last().map(|e| e.ts_ns),
        resp.summary.time_range_ns,
        scope.anchor_index,
        effective_limit,
    );
    scope.raw_reaches_start = raw_reaches_start;
    scope.raw_reaches_end = raw_reaches_end;

    scope
}

fn is_earlier_page_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("earlier page") || lower.contains("previous page")
}

fn step_matches_timeline_scope(
    obj: &Map<String, Value>,
    req: &LensTimelineRequest,
    cli_scope: Option<&TimelineCliScope>,
) -> bool {
    let step_source = obj.get("source").and_then(Value::as_str);
    if step_source != req.source.map(LensEventSource::as_str) {
        return false;
    }
    if obj.get("kind").and_then(Value::as_str) != req.kind.as_deref() {
        return false;
    }
    if obj.get("pid").and_then(Value::as_u64) != req.pid {
        return false;
    }
    if obj.get("proc").and_then(Value::as_str) != req.proc.as_deref() {
        return false;
    }
    if obj.get("gpu_context").and_then(Value::as_u64) != req.gpu_context {
        return false;
    }
    if obj.get("around").and_then(Value::as_str) != req.around.as_deref() {
        return false;
    }

    let step_window = obj.get("window").and_then(Value::as_str);
    let expected_window_ns = cli_scope
        .and_then(|s| s.window_ns)
        .or_else(|| req.window.as_deref().and_then(parse_lens_duration_ns))
        .unwrap_or(DEFAULT_AROUND_WINDOW_NS);
    if req.around.is_none() {
        if step_window.is_some() {
            return false;
        }
    } else {
        let window_matches = match (step_window, req.window.as_deref()) {
            (None, None) => true,
            (Some(sw), Some(rw)) if sw == rw => true,
            (Some(sw), _) => parse_lens_duration_ns(sw) == Some(expected_window_ns),
            (None, Some(_)) => false,
        };
        if !window_matches {
            return false;
        }
    }

    let step_since = obj.get("since_ns").and_then(Value::as_u64);
    let step_until = obj.get("until_ns").and_then(Value::as_u64);
    let step_last = obj.get("last").and_then(Value::as_str);

    if let Some(req_last) = req.last.as_deref() {
        let req_last_ns = parse_lens_duration_ns(req_last);
        let matches_raw_last = step_last.is_some_and(|sl| {
            sl == req_last || (req_last_ns.is_some() && parse_lens_duration_ns(sl) == req_last_ns)
        }) && step_since == req.since_ns
            && step_until == req.until_ns;
        let matches_resolved_last = step_last.is_none()
            && step_until == cli_scope.and_then(|s| s.until_ns).or(req.until_ns)
            && match (
                cli_scope.and_then(|s| s.since_ns),
                cli_scope.and_then(|s| s.last_since_bounds),
            ) {
                (Some(expected), _) => step_since == Some(expected),
                (None, Some((min_since, max_since))) => {
                    step_since.is_some_and(|s| (min_since..=max_since).contains(&s))
                }
                (None, None) => false,
            };
        if !matches_raw_last && !matches_resolved_last {
            return false;
        }
    } else {
        if step_last.is_some() {
            return false;
        }
        let observed = cli_scope.and_then(|s| s.observed_time_range);
        let since_matches = step_since == req.since_ns
            || (req.since_ns.is_some()
                && match cli_scope.and_then(|s| s.since_ns) {
                    Some(expected) => step_since == Some(expected),
                    None if req.around.is_some() => {
                        if let (Some(req_s), Some(s), Some((first_ts, _))) =
                            (req.since_ns, step_since, observed)
                        {
                            s >= req_s && s <= first_ts
                        } else {
                            false
                        }
                    }
                    None => false,
                });
        let until_matches = step_until == req.until_ns
            || (req.until_ns.is_some()
                && match cli_scope.and_then(|s| s.until_ns) {
                    Some(expected) => step_until == Some(expected),
                    None if req.around.is_some() => {
                        if let (Some(req_u), Some(u), Some((_, last_ts))) =
                            (req.until_ns, step_until, observed)
                        {
                            u <= req_u && u >= last_ts
                        } else {
                            false
                        }
                    }
                    None => false,
                });
        if !since_matches || !until_matches {
            return false;
        }
        if req.around.is_some()
            && cli_scope.and_then(|s| s.since_ns).is_none()
            && cli_scope.and_then(|s| s.until_ns).is_none()
            && (step_since != req.since_ns || step_until != req.until_ns)
            && let (Some(s), Some(u)) = (step_since, step_until)
            && u.saturating_sub(s) > expected_window_ns.saturating_mul(2)
        {
            return false;
        }
    }

    true
}

fn infer_centered_offset(
    next: &[LensNextStep],
    raw_event_count: usize,
    effective_limit: usize,
    matched_events: usize,
    req: &LensTimelineRequest,
    cli_scope: Option<&TimelineCliScope>,
) -> Option<usize> {
    if raw_event_count == 0 || matched_events < raw_event_count {
        return None;
    }

    let raw_reaches_end = cli_scope.is_some_and(|s| s.raw_reaches_end);
    let anchor_index = cli_scope.and_then(|s| s.anchor_index);
    let anchor_strictly_trailing = anchor_index.is_some_and(|idx| idx > effective_limit / 2);
    let anchor_not_leading = anchor_index.is_none_or(|idx| idx >= effective_limit / 2);

    // Count distinct earlier-page offsets that independently corroborate the terminal slice
    // `terminal_offset = matched_events - raw_event_count` (requiring `page_limit > 0`,
    // `step_offset < terminal_offset`, and no same-scope hint past `terminal_offset`).
    let terminal_offset = matched_events - raw_event_count;
    let mut terminal_earlier_offsets: Vec<usize> = Vec::new();
    let mut has_hint_past_terminal = false;
    if raw_reaches_end && anchor_not_leading && matched_events > raw_event_count {
        for step in next {
            if step.tool != "lens_timeline" {
                continue;
            }
            let Some(obj) = step.arguments.as_object() else {
                continue;
            };
            if !step_matches_timeline_scope(obj, req, cli_scope) {
                continue;
            }
            let Some(step_offset) = obj
                .get("offset")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
            else {
                continue;
            };
            if step_offset > terminal_offset {
                has_hint_past_terminal = true;
            }
            let page_limit = obj
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(effective_limit);
            if page_limit > 0
                && step_offset < terminal_offset
                && step_offset == terminal_offset.saturating_sub(page_limit)
                && !terminal_earlier_offsets.contains(&step_offset)
            {
                terminal_earlier_offsets.push(step_offset);
            }
        }
    }
    let corroborated_terminal_earlier =
        terminal_earlier_offsets.len() >= 2 && !has_hint_past_terminal;

    // 1. Forward hint (`step_offset = effective_offset + raw_event_count <= matched_events`),
    //    choosing the largest valid offset if multiple matching hints are present. Skip hints that
    //    match a terminal slice's earlier offset (when anchored strictly trailing, or corroborated
    //    by two or more distinct earlier-page hints).
    let mut best_forward: Option<usize> = None;
    for step in next {
        if step.tool != "lens_timeline" || is_earlier_page_reason(&step.reason) {
            continue;
        }
        let Some(obj) = step.arguments.as_object() else {
            continue;
        };
        if !step_matches_timeline_scope(obj, req, cli_scope) {
            continue;
        }
        let Some(step_offset) = obj
            .get("offset")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
        else {
            continue;
        };
        let page_limit = obj
            .get("limit")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(effective_limit);
        if raw_reaches_end
            && (anchor_strictly_trailing || corroborated_terminal_earlier)
            && matched_events > raw_event_count
            && page_limit > 0
            && step_offset < terminal_offset
            && step_offset == terminal_offset.saturating_sub(page_limit)
        {
            continue;
        }
        if step_offset >= raw_event_count && step_offset <= matched_events {
            let candidate = step_offset - raw_event_count;
            best_forward = Some(best_forward.map_or(candidate, |prev| prev.max(candidate)));
        }
    }
    if let Some(candidate) = best_forward {
        return Some(candidate);
    }

    // 2. Terminal centered slice with validated end-of-range evidence (independent of reason text):
    //    when no forward hint is present and the raw slice reaches `summary.time_range_ns[1]`,
    //    a matching earlier hint at `(matched_events - raw_event_count).saturating_sub(page_limit)`
    //    confirms `effective_offset = matched_events - raw_event_count`.
    if raw_reaches_end && anchor_not_leading && matched_events > raw_event_count {
        let candidate = matched_events - raw_event_count;
        for step in next {
            if step.tool != "lens_timeline" {
                continue;
            }
            let Some(obj) = step.arguments.as_object() else {
                continue;
            };
            if !step_matches_timeline_scope(obj, req, cli_scope) {
                continue;
            }
            let Some(step_offset) = obj
                .get("offset")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
            else {
                continue;
            };
            let page_limit = obj
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(effective_limit);
            if candidate > 0 && step_offset == candidate.saturating_sub(page_limit) {
                return Some(candidate);
            }
        }
    }

    // 3. Non-zero earlier-page hint on a non-terminal slice (`step_offset + page_limit`).
    for step in next {
        if step.tool != "lens_timeline" || !is_earlier_page_reason(&step.reason) {
            continue;
        }
        let Some(obj) = step.arguments.as_object() else {
            continue;
        };
        if !step_matches_timeline_scope(obj, req, cli_scope) {
            continue;
        }
        let Some(step_offset) = obj
            .get("offset")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
        else {
            continue;
        };
        if step_offset > 0 {
            let page_limit = obj
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(effective_limit);
            let candidate = step_offset.saturating_add(page_limit);
            if candidate
                .checked_add(raw_event_count)
                .is_some_and(|end| end <= matched_events)
            {
                return Some(candidate);
            }
        }
    }
    None
}

pub(super) fn resolve_effective_timeline_offset(
    req: &LensTimelineRequest,
    cli_scope: Option<&TimelineCliScope>,
    next: &[LensNextStep],
    raw_event_count: usize,
    effective_limit: usize,
    matched_events: usize,
) -> Option<usize> {
    if let Some(explicit) = req.offset {
        return Some(explicit as usize);
    }
    if req.around.is_none() {
        return Some(0);
    }
    if let Some(off) = cli_scope.and_then(|s| s.effective_offset) {
        return Some(off);
    }
    if raw_event_count == 0 {
        return Some(0);
    }
    if matched_events > 0 && raw_event_count == matched_events {
        return Some(0);
    }
    if matched_events >= raw_event_count
        && let Some(scope) = cli_scope
        && scope.raw_reaches_start
        && scope
            .anchor_index
            .is_some_and(|idx| idx < effective_limit / 2)
    {
        return Some(0);
    }
    infer_centered_offset(
        next,
        raw_event_count,
        effective_limit,
        matched_events,
        req,
        cli_scope,
    )
}

pub(super) fn classify_timeline_step(
    step: &LensNextStep,
    req: &LensTimelineRequest,
    cli_scope: Option<&TimelineCliScope>,
    effective_offset: Option<usize>,
) -> TimelineStepKind {
    if step.tool != "lens_timeline" {
        return TimelineStepKind::Other;
    }
    let Some(obj) = step.arguments.as_object() else {
        return TimelineStepKind::Other;
    };
    let Some(step_offset) = obj
        .get("offset")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
    else {
        return TimelineStepKind::Other;
    };
    if !step_matches_timeline_scope(obj, req, cli_scope) {
        return TimelineStepKind::Other;
    }
    match effective_offset {
        Some(eff) => {
            if step_offset < eff {
                TimelineStepKind::EarlierPagination
            } else {
                TimelineStepKind::ForwardPagination
            }
        }
        None => {
            // Starting offset for a centered slice could not be established: preserve zero-offset
            // or explicitly earlier-page hints, and treat forward/ambiguous offsets as forward so
            // stale/speculative forward continuations are suppressed rather than guessed.
            if step_offset == 0 || is_earlier_page_reason(&step.reason) {
                TimelineStepKind::EarlierPagination
            } else {
                TimelineStepKind::ForwardPagination
            }
        }
    }
}

fn drop_forward_pagination_steps(
    resp: &mut LensTimelineResponse,
    req: &LensTimelineRequest,
    cli_scope: Option<&TimelineCliScope>,
    effective_offset: Option<usize>,
) -> bool {
    let before = resp.next.len();
    resp.next.retain(|step| {
        classify_timeline_step(step, req, cli_scope, effective_offset)
            != TimelineStepKind::ForwardPagination
    });
    resp.next.len() != before
}

fn build_timeline_next_page_step(
    target_id: &str,
    run_id: &str,
    req: &LensTimelineRequest,
    cli_scope: Option<&TimelineCliScope>,
    next_offset: u32,
) -> Option<LensNextStep> {
    let mut next_req = req.clone();
    next_req.run_id = Some(run_id.to_owned());
    next_req.offset = Some(next_offset);
    if next_req.last.is_some()
        && let Some(pinned_since) = cli_scope.and_then(|s| s.since_ns)
    {
        let mut pinned = next_req.clone();
        pinned.last = None;
        pinned.since_ns = Some(pinned_since);
        if validate_lens_timeline_request(&pinned).is_ok() {
            next_req = pinned;
        }
    }
    if validate_lens_timeline_request(&next_req).is_err() {
        return None;
    }
    if !next_req.proc.as_deref().is_none_or(is_clean_filter_token)
        || !next_req.kind.as_deref().is_none_or(is_clean_filter_token)
    {
        return None;
    }
    let mut args = serde_json::to_value(&next_req).ok()?;
    args.as_object_mut()?
        .insert("target_id".into(), json!(target_id));
    Some(LensNextStep {
        tool: "lens_timeline".into(),
        arguments: args,
        reason: "Fetch next page of timeline events".into(),
    })
}

fn sync_timeline_pagination_after_event_drop(
    resp: &mut LensTimelineResponse,
    req: &LensTimelineRequest,
    cli_scope: Option<&TimelineCliScope>,
    effective_offset: Option<usize>,
) {
    let valid_next_offset = effective_offset.and_then(|eff| {
        let next_offset = eff.saturating_add(resp.events.len());
        (!resp.events.is_empty())
            .then(|| u32::try_from(next_offset).ok())
            .flatten()
            .filter(|&off| off <= MAX_LENS_OFFSET)
    });

    let mut had_forward_pagination = false;
    let mut kept = Vec::with_capacity(resp.next.len() + 1);
    for mut step in std::mem::take(&mut resp.next) {
        if classify_timeline_step(&step, req, cli_scope, effective_offset)
            == TimelineStepKind::ForwardPagination
        {
            had_forward_pagination = true;
            if let Some(off) = valid_next_offset
                && let Some(obj) = step.arguments.as_object_mut()
            {
                let old_offset = obj.get("offset").and_then(Value::as_u64);
                obj.insert("offset".into(), json!(off));
                if old_offset != Some(u64::from(off))
                    && (step.reason.contains("remaining") || step.reason.is_empty())
                {
                    let off_usize = off as usize;
                    if resp.summary.matched_events > off_usize {
                        let remaining = resp.summary.matched_events - off_usize;
                        step.reason =
                            format!("Fetch next page of timeline events ({remaining} remaining)");
                    } else {
                        step.reason = "Fetch next page of timeline events".into();
                    }
                }
                if !kept.contains(&step) {
                    kept.push(step);
                }
            }
        } else if !kept.contains(&step) {
            kept.push(step);
        }
    }

    if !had_forward_pagination
        && let Some(off) = valid_next_offset
        && kept.len() < MAX_LENS_NEXT_STEPS
        && let Some(step) =
            build_timeline_next_page_step(&resp.target_id, &resp.run_id, req, cli_scope, off)
        && !kept.contains(&step)
    {
        kept.push(step);
    }
    resp.next = kept;
}

pub(super) fn enforce_timeline_byte_cap(
    resp: &mut LensTimelineResponse,
    req: &LensTimelineRequest,
    cli_scope: Option<&TimelineCliScope>,
    effective_offset: Option<usize>,
    events_dropped_before_cap: bool,
) -> BackendResult<()> {
    if resp.events.is_empty() {
        drop_forward_pagination_steps(resp, req, cli_scope, effective_offset);
    } else if events_dropped_before_cap {
        sync_timeline_pagination_after_event_drop(resp, req, cli_scope, effective_offset);
        if resp.events.len() == 1 && serialized_pretty_len(resp)? > MAX_LENS_RESPONSE_BYTES {
            drop_forward_pagination_steps(resp, req, cli_scope, effective_offset);
        }
    }

    while serialized_pretty_len(resp)? > MAX_LENS_RESPONSE_BYTES {
        if resp.events.len() == 1
            && drop_forward_pagination_steps(resp, req, cli_scope, effective_offset)
        {
            continue;
        }
        if !resp.events.is_empty() {
            let drop_n = (resp.events.len() / 2).max(1);
            let new_len = resp.events.len().saturating_sub(drop_n);
            resp.events.truncate(new_len);
            resp.truncated = true;
            resp.summary.truncated = true;
            resp.summary.returned_events = resp.events.len();
            sync_timeline_pagination_after_event_drop(resp, req, cli_scope, effective_offset);
            if resp.events.len() == 1 && serialized_pretty_len(resp)? > MAX_LENS_RESPONSE_BYTES {
                drop_forward_pagination_steps(resp, req, cli_scope, effective_offset);
            }
            continue;
        }
        if !resp.warnings.is_empty() {
            resp.warnings.clear();
            resp.truncated = true;
            resp.summary.truncated = true;
            continue;
        }
        if !resp.next.is_empty() {
            resp.next.clear();
            resp.truncated = true;
            resp.summary.truncated = true;
            continue;
        }
        if !resp.summary.counts_by_kind.is_empty() {
            resp.summary.counts_by_kind.clear();
            resp.truncated = true;
            resp.summary.truncated = true;
            continue;
        }
        return Err(BackendError::Provider(format!(
            "Lens timeline response exceeded {MAX_LENS_RESPONSE_BYTES} byte limit"
        )));
    }
    Ok(())
}

pub(super) fn enforce_report_byte_cap(resp: &mut LensReportResponse) -> BackendResult<()> {
    while serialized_pretty_len(resp)? > MAX_LENS_RESPONSE_BYTES {
        if !resp.context.after.is_empty() {
            resp.context.after.pop();
            resp.context.truncated_after = true;
            resp.truncated = true;
            continue;
        }
        if !resp.context.before.is_empty() {
            resp.context.before.remove(0);
            resp.context.truncated_before = true;
            resp.truncated = true;
            continue;
        }
        if let Some(frames) = resp
            .symbols
            .as_mut()
            .and_then(|s| s.get_mut("frames"))
            .and_then(Value::as_array_mut)
            && !frames.is_empty()
        {
            let new_len = frames.len() / 2;
            frames.truncate(new_len);
            resp.truncated = true;
            continue;
        }
        if !resp.warnings.is_empty() {
            resp.warnings.clear();
            resp.truncated = true;
            continue;
        }
        if !resp.next.is_empty() {
            resp.next.clear();
            resp.truncated = true;
            continue;
        }
        if resp.frame_diagnostics.is_some() {
            resp.frame_diagnostics = None;
            resp.truncated = true;
            continue;
        }
        if resp.symbols.is_some() {
            resp.symbols = None;
            resp.truncated = true;
            continue;
        }
        if resp.facts.is_some() {
            resp.facts = None;
            resp.truncated = true;
            continue;
        }
        return Err(BackendError::Provider(format!(
            "Lens report response exceeded {MAX_LENS_RESPONSE_BYTES} byte limit"
        )));
    }
    Ok(())
}
