//! Shared secret and host-path redaction helpers used across `ruxn-api`, `ruxn-backend`, and
//! `ruxn-mcp` so HTTP clients, local providers, and MCP tool boundaries enforce one unified
//! policy.

pub const REDACTED: &str = "[REDACTED]";
const REDACTED_ANGLE: &str = "<redacted>";
const HOST_PATH_PLACEHOLDER: &str = "<host-path>";
const MAX_DIAGNOSTIC_BYTES: usize = 512;

const TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "github_pat_",
    "plane_api_",
    "sk-ant-",
    "sk-proj-",
    "sk-",
];

/// Internal mutable text buffer that optionally tracks exact original character indices and
/// dropped control-character boundaries across every `replace_range`, enabling zero-heuristic
/// union masking across multiple views without runtime overhead on ordinary untracked calls.
struct ScrubBuf {
    text: String,
    origins: Option<Vec<Option<usize>>>,
    ctrl_before: Option<Vec<bool>>,
}

impl ScrubBuf {
    fn untracked(input: &str) -> Self {
        Self {
            text: input.to_owned(),
            origins: None,
            ctrl_before: None,
        }
    }

    fn tracked(text: String, origins: Vec<Option<usize>>, ctrl_before: Option<Vec<bool>>) -> Self {
        debug_assert_eq!(text.len(), origins.len());
        if let Some(cb) = &ctrl_before {
            debug_assert_eq!(text.len(), cb.len());
        }
        Self {
            text,
            origins: Some(origins),
            ctrl_before,
        }
    }

    fn has_ctrl_before(&self, byte_pos: usize) -> bool {
        self.ctrl_before
            .as_ref()
            .and_then(|cb| cb.get(byte_pos))
            .copied()
            .unwrap_or(false)
    }

    fn replace_range(
        &mut self,
        start: usize,
        end: usize,
        placeholder: &'static str,
        masked: Option<&mut [Option<&'static str>]>,
    ) {
        if let Some(origins) = &mut self.origins {
            if let Some(masked) = masked {
                let mut min_idx: Option<usize> = None;
                let mut max_idx: Option<usize> = None;
                for &slot in &origins[start..end] {
                    if let Some(idx) = slot {
                        min_idx = Some(min_idx.map_or(idx, |m| m.min(idx)));
                        max_idx = Some(max_idx.map_or(idx, |m| m.max(idx)));
                    }
                }
                if let (Some(lo), Some(hi)) = (min_idx, max_idx) {
                    for slot in &mut masked[lo..=hi] {
                        if slot.is_none() {
                            *slot = Some(placeholder);
                        }
                    }
                }
            }
            origins.splice(start..end, std::iter::repeat_n(None, placeholder.len()));
        }
        if let Some(ctrl_before) = &mut self.ctrl_before {
            if placeholder.is_empty() {
                ctrl_before.drain(start..end);
            } else {
                let first_cb = ctrl_before.get(start).copied().unwrap_or(false);
                ctrl_before.splice(
                    start..end,
                    std::iter::once(first_cb)
                        .chain(std::iter::repeat_n(false, placeholder.len() - 1)),
                );
            }
        }
        self.text.replace_range(start..end, placeholder);
    }

    fn replace_all(
        &mut self,
        needle: &str,
        placeholder: &'static str,
        mut masked: Option<&mut [Option<&'static str>]>,
    ) -> usize {
        if needle.is_empty() {
            return 0;
        }
        let mut count = 0;
        let mut search_from = 0;
        while let Some(rel) = self.text[search_from..].find(needle) {
            let start = search_from + rel;
            let end = start + needle.len();
            self.replace_range(start, end, placeholder, masked.as_deref_mut());
            count += 1;
            search_from = start + placeholder.len();
        }
        count
    }
}

fn is_raw_ctrl(c: char) -> bool {
    c.is_control() && !matches!(c, '\n' | '\r' | '\t')
}

fn push_tracked_char(
    view: &mut String,
    map: &mut Vec<Option<usize>>,
    cb: Option<&mut Vec<bool>>,
    ch: char,
    idx: Option<usize>,
    had_ctrl: bool,
) {
    view.push(ch);
    let len = ch.len_utf8();
    for _ in 0..len {
        map.push(idx);
    }
    if let Some(cb) = cb {
        cb.push(had_ctrl);
        for _ in 1..len {
            cb.push(false);
        }
    }
}

/// Runs a scrubbing closure directly on ordinary strings, or across tracked `drop_view` (with
/// recorded control-character boundary flags), `space_view` (when non-whitespace control chars
/// exist), and `raw_view` whenever control characters are present, unioning the exact redacted
/// character spans.
fn scrub_with_ctrl_views<F>(
    input: &str,
    strip_controls: bool,
    sensitive_paths: &[String],
    run_traversal_union: bool,
    mut redactions: Option<&mut usize>,
    mut run: F,
) -> String
where
    F: FnMut(&mut ScrubBuf, Option<&mut [Option<&'static str>]>, &mut usize),
{
    let has_raw_ctrl = input.chars().any(is_raw_ctrl);
    let has_any_ctrl = has_raw_ctrl || (strip_controls && input.chars().any(char::is_control));
    let has_sensitive = sensitive_paths.iter().any(|p| !p.is_empty());
    let maybe_traversal = run_traversal_union && (has_raw_ctrl || input.contains(".."));
    if !has_any_ctrl && !has_sensitive && !maybe_traversal {
        let mut buf = ScrubBuf::untracked(input);
        let mut local_r = 0usize;
        run(&mut buf, None, &mut local_r);
        if let Some(count) = redactions.as_deref_mut() {
            *count += local_r;
        }
        return buf.text;
    }

    let mut out_chars: Vec<char> = Vec::with_capacity(input.len());
    let mut drop_view = String::with_capacity(input.len());
    let mut drop_map: Vec<Option<usize>> = Vec::with_capacity(input.len());
    let mut drop_cb: Vec<bool> = Vec::with_capacity(input.len());
    let mut space_view = if has_raw_ctrl {
        String::with_capacity(input.len())
    } else {
        String::new()
    };
    let mut space_map: Vec<Option<usize>> = if has_raw_ctrl {
        Vec::with_capacity(input.len())
    } else {
        Vec::new()
    };
    let mut raw_view = String::with_capacity(input.len());
    let mut raw_map: Vec<Option<usize>> = Vec::with_capacity(input.len());
    let mut pending_ctrl = false;
    let mut last_drop_space = false;

    for ch in input.chars() {
        if strip_controls && matches!(ch, '\n' | '\r' | '\t') {
            pending_ctrl = false;
            if !last_drop_space {
                let idx = out_chars.len();
                out_chars.push(' ');
                push_tracked_char(
                    &mut drop_view,
                    &mut drop_map,
                    Some(&mut drop_cb),
                    ' ',
                    Some(idx),
                    false,
                );
                if has_raw_ctrl {
                    push_tracked_char(&mut space_view, &mut space_map, None, ' ', Some(idx), false);
                }
                push_tracked_char(&mut raw_view, &mut raw_map, None, ch, Some(idx), false);
                last_drop_space = true;
            } else {
                push_tracked_char(&mut raw_view, &mut raw_map, None, ch, None, false);
            }
        } else if is_raw_ctrl(ch) {
            let raw_idx = if !strip_controls {
                let idx = out_chars.len();
                out_chars.push(ch);
                Some(idx)
            } else {
                None
            };
            pending_ctrl = true;
            push_tracked_char(&mut space_view, &mut space_map, None, ' ', None, false);
            push_tracked_char(&mut raw_view, &mut raw_map, None, ch, raw_idx, false);
        } else {
            let idx = out_chars.len();
            out_chars.push(ch);
            push_tracked_char(
                &mut drop_view,
                &mut drop_map,
                Some(&mut drop_cb),
                ch,
                Some(idx),
                pending_ctrl,
            );
            if has_raw_ctrl {
                push_tracked_char(&mut space_view, &mut space_map, None, ch, Some(idx), false);
            }
            push_tracked_char(&mut raw_view, &mut raw_map, None, ch, Some(idx), false);
            pending_ctrl = false;
            last_drop_space = ch == ' ';
        }
    }

    let mut masked: Vec<Option<&'static str>> = vec![None; out_chars.len()];
    let mut ignored = 0usize;
    let sens_raw_init = has_sensitive.then(|| (raw_view.clone(), raw_map.clone()));
    let sens_drop_init =
        (has_sensitive && has_any_ctrl).then(|| (drop_view.clone(), drop_map.clone()));
    let trav_drop_init = (run_traversal_union && drop_view.contains(".."))
        .then(|| (drop_view.clone(), drop_map.clone(), drop_cb.clone()));

    let mut drop_buf = ScrubBuf::tracked(drop_view, drop_map, Some(drop_cb));
    run(&mut drop_buf, Some(&mut masked), &mut ignored);
    if has_raw_ctrl {
        let mut space_buf = ScrubBuf::tracked(space_view, space_map, None);
        run(&mut space_buf, Some(&mut masked), &mut ignored);
    }
    if has_any_ctrl {
        let mut raw_buf = ScrubBuf::tracked(raw_view, raw_map, None);
        run(&mut raw_buf, Some(&mut masked), &mut ignored);
    }
    if let Some((text, map)) = sens_raw_init {
        let mut sens_raw = ScrubBuf::tracked(text, map, None);
        scrub_sensitive_path_prefixes_buf(
            &mut sens_raw,
            sensitive_paths,
            &mut ignored,
            Some(&mut masked),
        );
    }
    if let Some((text, map)) = sens_drop_init {
        let mut sens_drop = ScrubBuf::tracked(text, map, None);
        scrub_sensitive_path_prefixes_buf(
            &mut sens_drop,
            sensitive_paths,
            &mut ignored,
            Some(&mut masked),
        );
    }
    if let Some((text, map, cb)) = trav_drop_init {
        let mut trav_buf = ScrubBuf::tracked(text, map, Some(cb));
        scrub_parent_traversals_buf(&mut trav_buf, &mut ignored, Some(&mut masked));
    }

    let mut out = String::with_capacity(out_chars.len());
    let mut active_ph: Option<&'static str> = None;
    for (ch, mask) in out_chars.into_iter().zip(masked) {
        match mask {
            Some(ph) => {
                if active_ph != Some(ph) {
                    out.push_str(ph);
                    active_ph = Some(ph);
                    if let Some(count) = redactions.as_deref_mut() {
                        *count += 1;
                    }
                }
            }
            None => {
                active_ph = None;
                out.push(ch);
            }
        }
    }
    out
}

/// Replaces any explicit secret strings (at least 3 bytes long, longest-first) with `<redacted>`.
pub fn scrub_explicit_secrets(input: &str, secrets: &[&str]) -> String {
    scrub_with_ctrl_views(input, false, &[], false, None, |buf, masked, _| {
        scrub_explicit_secrets_buf(buf, secrets, masked);
    })
}

fn scrub_explicit_secrets_buf(
    buf: &mut ScrubBuf,
    secrets: &[&str],
    mut masked: Option<&mut [Option<&'static str>]>,
) {
    if secrets.is_empty() || buf.text.is_empty() {
        return;
    }
    let mut active: Vec<&str> = secrets.iter().copied().filter(|s| s.len() >= 3).collect();
    if active.is_empty() {
        return;
    }
    active.sort_unstable_by_key(|s| std::cmp::Reverse(s.len()));
    active.dedup();
    for secret in active {
        buf.replace_all(secret, REDACTED_ANGLE, masked.as_deref_mut());
    }
}

fn scrub_env_secrets_buf(
    buf: &mut ScrubBuf,
    replacement: &'static str,
    min_len: usize,
    mut redactions: Option<&mut usize>,
    mut masked: Option<&mut [Option<&'static str>]>,
) {
    for env_key in ["RUXN_API_KEY", "RUXN_MCP_HTTP_KEY"] {
        if let Ok(key) = std::env::var(env_key)
            && key.len() >= min_len
        {
            let replaced = buf.replace_all(&key, replacement, masked.as_deref_mut());
            if replaced > 0
                && let Some(count) = redactions.as_deref_mut()
            {
                *count += 1;
            }
        }
    }
}

/// Replaces process environment API keys (`RUXN_API_KEY`, `RUXN_MCP_HTTP_KEY`) if present in text.
pub fn scrub_env_api_key(input: &str) -> String {
    scrub_with_ctrl_views(input, false, &[], false, None, |buf, masked, _| {
        scrub_env_secrets_buf(buf, REDACTED_ANGLE, 1, None, masked);
    })
}

/// Scrubs PEM private key blocks, known API token prefixes, AWS access keys, `Bearer` credentials,
/// and configured process environment API keys, incrementing `redactions` per replacement.
pub fn scrub_secret_text(input: &str, redactions: &mut usize) -> String {
    scrub_with_ctrl_views(
        input,
        false,
        &[],
        false,
        Some(redactions),
        |buf, masked, r| {
            scrub_secret_text_buf(buf, r, masked);
        },
    )
}

fn scrub_secret_text_buf(
    buf: &mut ScrubBuf,
    redactions: &mut usize,
    mut masked: Option<&mut [Option<&'static str>]>,
) {
    // PEM private key blocks.
    while let Some(start) = find_private_key_header(&buf.text) {
        let end = buf.text[start..]
            .find("-----END ")
            .and_then(|end_rel| {
                let tail = &buf.text[start + end_rel..];
                tail.find("PRIVATE KEY-----")
                    .map(|k| start + end_rel + k + "PRIVATE KEY-----".len())
            })
            .unwrap_or(buf.text.len());
        buf.replace_range(start, end, REDACTED, masked.as_deref_mut());
        *redactions += 1;
    }

    // Known API key / token prefixes.
    for prefix in TOKEN_PREFIXES {
        let mut search_from = 0;
        while let Some(rel) = buf.text[search_from..].find(prefix) {
            let start = search_from + rel;
            let boundary_ok = start == 0
                || buf.has_ctrl_before(start)
                || !is_ident_char(buf.text.as_bytes()[start - 1]);
            let token_start = start + prefix.len();
            if !boundary_ok {
                search_from = token_start;
                continue;
            }
            let token_end = buf.text[token_start..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
                .map_or(buf.text.len(), |off| token_start + off);
            if token_end > token_start {
                buf.replace_range(start, token_end, REDACTED, masked.as_deref_mut());
                *redactions += 1;
                search_from = start + REDACTED.len();
            } else {
                search_from = token_start;
            }
        }
    }

    // AWS access key IDs: AKIA[0-9A-Z]{16}
    {
        let mut search_from = 0;
        while let Some(rel) = buf.text[search_from..].find("AKIA") {
            let start = search_from + rel;
            let end = start + 20;
            let left_ok = start == 0
                || buf.has_ctrl_before(start)
                || !buf.text.as_bytes()[start - 1].is_ascii_alphanumeric();
            let right_ok = end <= buf.text.len()
                && (end == buf.text.len()
                    || buf.has_ctrl_before(end)
                    || !buf.text.as_bytes()[end].is_ascii_alphanumeric());
            if left_ok
                && right_ok
                && end <= buf.text.len()
                && buf.text.as_bytes()[start + 4..end]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                buf.replace_range(start, end, REDACTED, masked.as_deref_mut());
                *redactions += 1;
                search_from = start + REDACTED.len();
            } else {
                search_from = start + 1;
            }
        }
    }

    // Case-insensitive `Bearer <token>` (skip already redacted tokens).
    {
        let mut search_from = 0;
        while search_from < buf.text.len() {
            let lower = buf.text[search_from..].to_ascii_lowercase();
            let Some(rel) = lower.find("bearer") else {
                break;
            };
            let start = search_from + rel;
            let after = start + "bearer".len();
            let left_ok = start == 0
                || buf.has_ctrl_before(start)
                || !is_ident_char(buf.text.as_bytes()[start - 1]);
            let has_sep = after < buf.text.len()
                && (matches!(buf.text.as_bytes()[after], b' ' | b'\t')
                    || buf.has_ctrl_before(after));
            if !left_ok || !has_sep {
                search_from = after;
                continue;
            }
            let mut tok_start = after;
            while tok_start < buf.text.len() && buf.text.as_bytes()[tok_start].is_ascii_whitespace()
            {
                tok_start += 1;
            }
            if tok_start >= buf.text.len() {
                search_from = tok_start;
                continue;
            }
            let tok_end = buf.text[tok_start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')'))
                .map_or(buf.text.len(), |off| tok_start + off);
            let token = &buf.text[tok_start..tok_end];
            if token.eq_ignore_ascii_case("bearer") && has_following_bearer_token(buf, tok_end) {
                search_from = tok_start;
                continue;
            }
            if !token.is_empty()
                && !token.eq_ignore_ascii_case("[redacted]")
                && !token.eq_ignore_ascii_case("<redacted>")
            {
                buf.replace_range(tok_start, tok_end, REDACTED, masked.as_deref_mut());
                *redactions += 1;
                search_from = tok_start + REDACTED.len();
            } else {
                search_from = tok_end.max(after);
            }
        }
    }

    // Process env secrets (`RUXN_API_KEY`, `RUXN_MCP_HTTP_KEY`).
    scrub_env_secrets_buf(buf, REDACTED, 3, Some(redactions), masked);
}

fn has_following_bearer_token(buf: &ScrubBuf, tok_end: usize) -> bool {
    if tok_end >= buf.text.len()
        || !(matches!(buf.text.as_bytes()[tok_end], b' ' | b'\t') || buf.has_ctrl_before(tok_end))
    {
        return false;
    }
    let mut next_start = tok_end;
    while next_start < buf.text.len() && buf.text.as_bytes()[next_start].is_ascii_whitespace() {
        next_start += 1;
    }
    if next_start >= buf.text.len() {
        return false;
    }
    let next_end = buf.text[next_start..]
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')'))
        .map_or(buf.text.len(), |off| next_start + off);
    next_end > next_start
}

/// Strict host-context sanitizer (warnings, errors, facts, symbols, artifacts, summary keys, next):
/// scrubs secrets, full host paths (`file:`, UNC, absolute Unix, all Windows drive paths, tilde
/// home paths, parent traversals, percent-encoded path separators), and configured host path
/// prefixes.
pub fn sanitize_text_strict(
    input: &str,
    sensitive_paths: &[String],
    redactions: &mut usize,
) -> String {
    scrub_with_ctrl_views(
        input,
        false,
        sensitive_paths,
        true,
        Some(redactions),
        |buf, mut masked, r| {
            scrub_secret_text_buf(buf, r, masked.as_deref_mut());
            scrub_host_paths_buf(buf, true, r, masked.as_deref_mut());
            scrub_sensitive_path_prefixes_buf(buf, sensitive_paths, r, masked);
        },
    )
}

/// Event-data sanitizer: scrubs secrets, full host paths (`file:`, UNC, absolute Unix, Windows
/// `Users` profile paths), and configured host path prefixes, while preserving non-user Windows
/// guest working directories such as `C:\lens-work\src`.
pub fn sanitize_event_text(
    input: &str,
    sensitive_paths: &[String],
    redactions: &mut usize,
) -> String {
    scrub_with_ctrl_views(
        input,
        false,
        sensitive_paths,
        false,
        Some(redactions),
        |buf, mut masked, r| {
            scrub_secret_text_buf(buf, r, masked.as_deref_mut());
            scrub_host_paths_buf(buf, false, r, masked.as_deref_mut());
            scrub_sensitive_path_prefixes_buf(buf, sensitive_paths, r, masked);
        },
    )
}

/// Sanitizes an error/diagnostic string by scrubbing explicit secrets, environment API keys,
/// inline secrets, and host paths, collapsing whitespace, stripping non-whitespace control
/// characters, and bounding output to `MAX_DIAGNOSTIC_BYTES`.
pub fn sanitize_diagnostic_text(
    input: &str,
    sensitive_paths: &[String],
    explicit_secrets: &[&str],
) -> String {
    let combined = scrub_with_ctrl_views(
        input,
        true,
        sensitive_paths,
        true,
        None,
        |buf, mut masked, r| {
            scrub_explicit_secrets_buf(buf, explicit_secrets, masked.as_deref_mut());
            scrub_env_secrets_buf(buf, REDACTED_ANGLE, 1, None, masked.as_deref_mut());
            scrub_secret_text_buf(buf, r, masked.as_deref_mut());
            scrub_host_paths_buf(buf, true, r, masked.as_deref_mut());
            scrub_sensitive_path_prefixes_buf(buf, sensitive_paths, r, masked);
        },
    );

    let trimmed = combined.trim();
    if trimmed.len() > MAX_DIAGNOSTIC_BYTES {
        let mut end = MAX_DIAGNOSTIC_BYTES;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    } else {
        trimmed.to_owned()
    }
}

fn find_private_key_header(s: &str) -> Option<usize> {
    let mut search_from = 0;
    while let Some(rel) = s[search_from..].find("-----BEGIN ") {
        let start = search_from + rel;
        let tail = &s[start..];
        if let Some(end_dash) = tail.find("-----") {
            let after_first = &tail[end_dash + 5..];
            if let Some(close_rel) = after_first.find("-----") {
                let label = &after_first[..close_rel];
                if label.ends_with("PRIVATE KEY")
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
                {
                    return Some(start);
                }
            }
        }
        search_from = start + "-----BEGIN ".len();
    }
    None
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Replaces any remaining configured `sensitive_paths` entry, also consuming any immediately
/// following subpath segments (`/...` or `\...`) so prefix matches like `USERPROFILE` or `HOME`
/// never leave trailing path components exposed.
fn scrub_sensitive_path_prefixes_buf(
    buf: &mut ScrubBuf,
    sensitive_paths: &[String],
    redactions: &mut usize,
    mut masked: Option<&mut [Option<&'static str>]>,
) {
    for path in sensitive_paths {
        if path.is_empty() {
            continue;
        }
        let mut search_from = 0;
        while let Some(rel) = buf.text[search_from..].find(path.as_str()) {
            let start = search_from + rel;
            let mut end = start + path.len();
            if let Some(sep) = buf.text[end..]
                .chars()
                .next()
                .filter(|c| matches!(c, '/' | '\\'))
            {
                end += find_path_end(&buf.text[end..], sep);
            }
            buf.replace_range(start, end, HOST_PATH_PLACEHOLDER, masked.as_deref_mut());
            *redactions += 1;
            search_from = start + HOST_PATH_PLACEHOLDER.len();
        }
    }
}

fn is_path_end_delim(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\'' | '"' | ',' | ';' | ')' | ']' | '}')
}

fn is_path_stop_word(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "and"
            | "or"
            | "from"
            | "to"
            | "with"
            | "in"
            | "for"
            | "at"
            | "of"
            | "by"
            | "on"
            | "see"
            | "as"
            | "is"
            | "was"
            | "into"
            | "via"
            | "are"
            | "not"
            | "no"
    )
}

fn starts_new_path_or_flag(word: &str) -> bool {
    word.starts_with('-')
        || word.starts_with('/')
        || word.starts_with('\\')
        || word.starts_with('<')
        || word.starts_with('[')
        || word.contains("://")
        || (word.len() >= 2
            && word.as_bytes()[0].is_ascii_alphabetic()
            && word.as_bytes()[1] == b':')
}

/// Recognizes a filename token with an extension from the right end (e.g. `copy.ini`,
/// `copy.2026-12-29.zip`, `copy.7z.001`, `(v2.1).pdf`) while rejecting bare numbers (`31.12`)
/// and abbreviations (`No`).
fn is_filename_ext_token(trimmed_punct: &str) -> bool {
    if trimmed_punct.starts_with('.') {
        return false;
    }
    let mut rest = trimmed_punct;
    for _ in 0..2 {
        let Some((left, right)) = rest.rsplit_once('.') else {
            return false;
        };
        if left.is_empty() || right.is_empty() {
            return false;
        }
        if right.len() <= 4 && right.bytes().all(|b| b.is_ascii_digit()) {
            rest = left;
            continue;
        }
        return right.len() <= 6
            && right.bytes().all(|b| b.is_ascii_alphanumeric())
            && right.bytes().any(|b| b.is_ascii_alphabetic());
    }
    let Some((left, right)) = rest.rsplit_once('.') else {
        return false;
    };
    !left.is_empty()
        && !right.is_empty()
        && right.len() <= 6
        && right.bytes().all(|b| b.is_ascii_alphanumeric())
        && right.bytes().any(|b| b.is_ascii_alphabetic())
}

fn is_path_sep_token(word: &str, sep: char) -> bool {
    if !word.contains(sep) {
        return false;
    }
    if sep == '/' {
        let clean = word.trim_matches(|c| matches!(c, '(' | ')' | ':' | '.' | '!' | '?'));
        let all_numeric = !clean.is_empty()
            && clean
                .split('/')
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()));
        if all_numeric {
            return false;
        }
    }
    true
}

/// Finds the end offset of a filesystem path starting at `tail[0]` in a single linear `O(n)` pass,
/// continuing across single spaces inside multi-word directory or file names without swallowing
/// surrounding prose or subsequent separate paths.
fn find_path_end(tail: &str, sep: char) -> usize {
    let hard_end = tail
        .find(['\n', '\r', '\t', '\'', '"', ',', ';', ']', '}'])
        .unwrap_or(tail.len());
    let span = &tail[..hard_end];

    let trim_unbalanced_close_paren = |tok: &str| -> usize {
        if !tok.contains('(')
            && let Some(pos) = tok.find(')')
        {
            pos
        } else {
            tok.len()
        }
    };

    let first_ws = span.find(char::is_whitespace).unwrap_or(span.len());
    let first_end = trim_unbalanced_close_paren(&span[..first_ws]);
    if first_end < first_ws {
        return first_end;
    }

    let mut last_confirmed_end = first_end;
    let mut cursor = first_ws;
    let mut saw_stop_since_sep = false;

    while cursor < span.len() {
        let rest = &span[cursor..];
        let Some(after_space) = rest.strip_prefix(' ') else {
            break;
        };
        if after_space.is_empty() || after_space.starts_with(' ') {
            break;
        }
        let next_ws = after_space
            .find(char::is_whitespace)
            .unwrap_or(after_space.len());
        let raw_word = &after_space[..next_ws];
        let word_len = trim_unbalanced_close_paren(raw_word);
        let word = &raw_word[..word_len];
        if word.is_empty() || starts_new_path_or_flag(word) {
            break;
        }

        let tok_end = cursor + 1 + word_len;
        if is_path_sep_token(word, sep) {
            last_confirmed_end = tok_end;
            saw_stop_since_sep = false;
        } else if is_path_stop_word(word) {
            saw_stop_since_sep = true;
        } else {
            let trimmed_punct = word.trim_end_matches([':', '.', '!', '?']);
            let had_trailing_punct = trimmed_punct.len() < word.len();
            if !saw_stop_since_sep && is_filename_ext_token(trimmed_punct) {
                last_confirmed_end = cursor + 1 + trimmed_punct.len();
                if had_trailing_punct {
                    break;
                }
            } else if word.ends_with(':') {
                saw_stop_since_sep = true;
            }
        }

        if word_len < next_ws {
            break;
        }
        cursor += 1 + next_ws;
    }

    last_confirmed_end
}

/// Complete Unicode 17.0.0 General Category `Mark` (`Mn | Mc | Me`) inclusive code-point ranges.
const UNICODE_MARK_RANGES: &[(u32, u32)] = &[
    (0x0300, 0x036F),
    (0x0483, 0x0489),
    (0x0591, 0x05BD),
    (0x05BF, 0x05BF),
    (0x05C1, 0x05C2),
    (0x05C4, 0x05C5),
    (0x05C7, 0x05C7),
    (0x0610, 0x061A),
    (0x064B, 0x065F),
    (0x0670, 0x0670),
    (0x06D6, 0x06DC),
    (0x06DF, 0x06E4),
    (0x06E7, 0x06E8),
    (0x06EA, 0x06ED),
    (0x0711, 0x0711),
    (0x0730, 0x074A),
    (0x07A6, 0x07B0),
    (0x07EB, 0x07F3),
    (0x07FD, 0x07FD),
    (0x0816, 0x0819),
    (0x081B, 0x0823),
    (0x0825, 0x0827),
    (0x0829, 0x082D),
    (0x0859, 0x085B),
    (0x0897, 0x089F),
    (0x08CA, 0x08E1),
    (0x08E3, 0x0903),
    (0x093A, 0x093C),
    (0x093E, 0x094F),
    (0x0951, 0x0957),
    (0x0962, 0x0963),
    (0x0981, 0x0983),
    (0x09BC, 0x09BC),
    (0x09BE, 0x09C4),
    (0x09C7, 0x09C8),
    (0x09CB, 0x09CD),
    (0x09D7, 0x09D7),
    (0x09E2, 0x09E3),
    (0x09FE, 0x09FE),
    (0x0A01, 0x0A03),
    (0x0A3C, 0x0A3C),
    (0x0A3E, 0x0A42),
    (0x0A47, 0x0A48),
    (0x0A4B, 0x0A4D),
    (0x0A51, 0x0A51),
    (0x0A70, 0x0A71),
    (0x0A75, 0x0A75),
    (0x0A81, 0x0A83),
    (0x0ABC, 0x0ABC),
    (0x0ABE, 0x0AC5),
    (0x0AC7, 0x0AC9),
    (0x0ACB, 0x0ACD),
    (0x0AE2, 0x0AE3),
    (0x0AFA, 0x0AFF),
    (0x0B01, 0x0B03),
    (0x0B3C, 0x0B3C),
    (0x0B3E, 0x0B44),
    (0x0B47, 0x0B48),
    (0x0B4B, 0x0B4D),
    (0x0B55, 0x0B57),
    (0x0B62, 0x0B63),
    (0x0B82, 0x0B82),
    (0x0BBE, 0x0BC2),
    (0x0BC6, 0x0BC8),
    (0x0BCA, 0x0BCD),
    (0x0BD7, 0x0BD7),
    (0x0C00, 0x0C04),
    (0x0C3C, 0x0C3C),
    (0x0C3E, 0x0C44),
    (0x0C46, 0x0C48),
    (0x0C4A, 0x0C4D),
    (0x0C55, 0x0C56),
    (0x0C62, 0x0C63),
    (0x0C81, 0x0C83),
    (0x0CBC, 0x0CBC),
    (0x0CBE, 0x0CC4),
    (0x0CC6, 0x0CC8),
    (0x0CCA, 0x0CCD),
    (0x0CD5, 0x0CD6),
    (0x0CE2, 0x0CE3),
    (0x0CF3, 0x0CF3),
    (0x0D00, 0x0D03),
    (0x0D3B, 0x0D3C),
    (0x0D3E, 0x0D44),
    (0x0D46, 0x0D48),
    (0x0D4A, 0x0D4D),
    (0x0D57, 0x0D57),
    (0x0D62, 0x0D63),
    (0x0D81, 0x0D83),
    (0x0DCA, 0x0DCA),
    (0x0DCF, 0x0DD4),
    (0x0DD6, 0x0DD6),
    (0x0DD8, 0x0DDF),
    (0x0DF2, 0x0DF3),
    (0x0E31, 0x0E31),
    (0x0E34, 0x0E3A),
    (0x0E47, 0x0E4E),
    (0x0EB1, 0x0EB1),
    (0x0EB4, 0x0EBC),
    (0x0EC8, 0x0ECE),
    (0x0F18, 0x0F19),
    (0x0F35, 0x0F35),
    (0x0F37, 0x0F37),
    (0x0F39, 0x0F39),
    (0x0F3E, 0x0F3F),
    (0x0F71, 0x0F84),
    (0x0F86, 0x0F87),
    (0x0F8D, 0x0F97),
    (0x0F99, 0x0FBC),
    (0x0FC6, 0x0FC6),
    (0x102B, 0x103E),
    (0x1056, 0x1059),
    (0x105E, 0x1060),
    (0x1062, 0x1064),
    (0x1067, 0x106D),
    (0x1071, 0x1074),
    (0x1082, 0x108D),
    (0x108F, 0x108F),
    (0x109A, 0x109D),
    (0x135D, 0x135F),
    (0x1712, 0x1715),
    (0x1732, 0x1734),
    (0x1752, 0x1753),
    (0x1772, 0x1773),
    (0x17B4, 0x17D3),
    (0x17DD, 0x17DD),
    (0x180B, 0x180D),
    (0x180F, 0x180F),
    (0x1885, 0x1886),
    (0x18A9, 0x18A9),
    (0x1920, 0x192B),
    (0x1930, 0x193B),
    (0x1A17, 0x1A1B),
    (0x1A55, 0x1A5E),
    (0x1A60, 0x1A7C),
    (0x1A7F, 0x1A7F),
    (0x1AB0, 0x1ADD),
    (0x1AE0, 0x1AEB),
    (0x1B00, 0x1B04),
    (0x1B34, 0x1B44),
    (0x1B6B, 0x1B73),
    (0x1B80, 0x1B82),
    (0x1BA1, 0x1BAD),
    (0x1BE6, 0x1BF3),
    (0x1C24, 0x1C37),
    (0x1CD0, 0x1CD2),
    (0x1CD4, 0x1CE8),
    (0x1CED, 0x1CED),
    (0x1CF4, 0x1CF4),
    (0x1CF7, 0x1CF9),
    (0x1DC0, 0x1DFF),
    (0x20D0, 0x20F0),
    (0x2CEF, 0x2CF1),
    (0x2D7F, 0x2D7F),
    (0x2DE0, 0x2DFF),
    (0x302A, 0x302F),
    (0x3099, 0x309A),
    (0xA66F, 0xA672),
    (0xA674, 0xA67D),
    (0xA69E, 0xA69F),
    (0xA6F0, 0xA6F1),
    (0xA802, 0xA802),
    (0xA806, 0xA806),
    (0xA80B, 0xA80B),
    (0xA823, 0xA827),
    (0xA82C, 0xA82C),
    (0xA880, 0xA881),
    (0xA8B4, 0xA8C5),
    (0xA8E0, 0xA8F1),
    (0xA8FF, 0xA8FF),
    (0xA926, 0xA92D),
    (0xA947, 0xA953),
    (0xA980, 0xA983),
    (0xA9B3, 0xA9C0),
    (0xA9E5, 0xA9E5),
    (0xAA29, 0xAA36),
    (0xAA43, 0xAA43),
    (0xAA4C, 0xAA4D),
    (0xAA7B, 0xAA7D),
    (0xAAB0, 0xAAB0),
    (0xAAB2, 0xAAB4),
    (0xAAB7, 0xAAB8),
    (0xAABE, 0xAABF),
    (0xAAC1, 0xAAC1),
    (0xAAEB, 0xAAEF),
    (0xAAF5, 0xAAF6),
    (0xABE3, 0xABEA),
    (0xABEC, 0xABED),
    (0xFB1E, 0xFB1E),
    (0xFE00, 0xFE0F),
    (0xFE20, 0xFE2F),
    (0x101FD, 0x101FD),
    (0x102E0, 0x102E0),
    (0x10376, 0x1037A),
    (0x10A01, 0x10A03),
    (0x10A05, 0x10A06),
    (0x10A0C, 0x10A0F),
    (0x10A38, 0x10A3A),
    (0x10A3F, 0x10A3F),
    (0x10AE5, 0x10AE6),
    (0x10D24, 0x10D27),
    (0x10D69, 0x10D6D),
    (0x10EAB, 0x10EAC),
    (0x10EFA, 0x10EFF),
    (0x10F46, 0x10F50),
    (0x10F82, 0x10F85),
    (0x11000, 0x11002),
    (0x11038, 0x11046),
    (0x11070, 0x11070),
    (0x11073, 0x11074),
    (0x1107F, 0x11082),
    (0x110B0, 0x110BA),
    (0x110C2, 0x110C2),
    (0x11100, 0x11102),
    (0x11127, 0x11134),
    (0x11145, 0x11146),
    (0x11173, 0x11173),
    (0x11180, 0x11182),
    (0x111B3, 0x111C0),
    (0x111C9, 0x111CC),
    (0x111CE, 0x111CF),
    (0x1122C, 0x11237),
    (0x1123E, 0x1123E),
    (0x11241, 0x11241),
    (0x112DF, 0x112EA),
    (0x11300, 0x11303),
    (0x1133B, 0x1133C),
    (0x1133E, 0x11344),
    (0x11347, 0x11348),
    (0x1134B, 0x1134D),
    (0x11357, 0x11357),
    (0x11362, 0x11363),
    (0x11366, 0x1136C),
    (0x11370, 0x11374),
    (0x113B8, 0x113C0),
    (0x113C2, 0x113C2),
    (0x113C5, 0x113C5),
    (0x113C7, 0x113CA),
    (0x113CC, 0x113D0),
    (0x113D2, 0x113D2),
    (0x113E1, 0x113E2),
    (0x11435, 0x11446),
    (0x1145E, 0x1145E),
    (0x114B0, 0x114C3),
    (0x115AF, 0x115B5),
    (0x115B8, 0x115C0),
    (0x115DC, 0x115DD),
    (0x11630, 0x11640),
    (0x116AB, 0x116B7),
    (0x1171D, 0x1172B),
    (0x1182C, 0x1183A),
    (0x11930, 0x11935),
    (0x11937, 0x11938),
    (0x1193B, 0x1193E),
    (0x11940, 0x11940),
    (0x11942, 0x11943),
    (0x119D1, 0x119D7),
    (0x119DA, 0x119E0),
    (0x119E4, 0x119E4),
    (0x11A01, 0x11A0A),
    (0x11A33, 0x11A39),
    (0x11A3B, 0x11A3E),
    (0x11A47, 0x11A47),
    (0x11A51, 0x11A5B),
    (0x11A8A, 0x11A99),
    (0x11B60, 0x11B67),
    (0x11C2F, 0x11C36),
    (0x11C38, 0x11C3F),
    (0x11C92, 0x11CA7),
    (0x11CA9, 0x11CB6),
    (0x11D31, 0x11D36),
    (0x11D3A, 0x11D3A),
    (0x11D3C, 0x11D3D),
    (0x11D3F, 0x11D45),
    (0x11D47, 0x11D47),
    (0x11D8A, 0x11D8E),
    (0x11D90, 0x11D91),
    (0x11D93, 0x11D97),
    (0x11EF3, 0x11EF6),
    (0x11F00, 0x11F01),
    (0x11F03, 0x11F03),
    (0x11F34, 0x11F3A),
    (0x11F3E, 0x11F42),
    (0x11F5A, 0x11F5A),
    (0x13440, 0x13440),
    (0x13447, 0x13455),
    (0x1611E, 0x1612F),
    (0x16AF0, 0x16AF4),
    (0x16B30, 0x16B36),
    (0x16F4F, 0x16F4F),
    (0x16F51, 0x16F87),
    (0x16F8F, 0x16F92),
    (0x16FE4, 0x16FE4),
    (0x16FF0, 0x16FF1),
    (0x1BC9D, 0x1BC9E),
    (0x1CF00, 0x1CF2D),
    (0x1CF30, 0x1CF46),
    (0x1D165, 0x1D169),
    (0x1D16D, 0x1D172),
    (0x1D17B, 0x1D182),
    (0x1D185, 0x1D18B),
    (0x1D1AA, 0x1D1AD),
    (0x1D242, 0x1D244),
    (0x1DA00, 0x1DA36),
    (0x1DA3B, 0x1DA6C),
    (0x1DA75, 0x1DA75),
    (0x1DA84, 0x1DA84),
    (0x1DA9B, 0x1DA9F),
    (0x1DAA1, 0x1DAAF),
    (0x1E000, 0x1E006),
    (0x1E008, 0x1E018),
    (0x1E01B, 0x1E021),
    (0x1E023, 0x1E024),
    (0x1E026, 0x1E02A),
    (0x1E08F, 0x1E08F),
    (0x1E130, 0x1E136),
    (0x1E2AE, 0x1E2AE),
    (0x1E2EC, 0x1E2EF),
    (0x1E4EC, 0x1E4EF),
    (0x1E5EE, 0x1E5EF),
    (0x1E6E3, 0x1E6E3),
    (0x1E6E6, 0x1E6E6),
    (0x1E6EE, 0x1E6EF),
    (0x1E6F5, 0x1E6F5),
    (0x1E8D0, 0x1E8D6),
    (0x1E944, 0x1E94A),
    (0xE0100, 0xE01EF),
];

/// Returns `true` when `c` has Unicode General Category `Mark` (`Mn | Mc | Me`).
pub fn is_combining_mark(c: char) -> bool {
    let cp = c as u32;
    if cp < 0x0300 {
        return false;
    }
    UNICODE_MARK_RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn is_natural_path_left_boundary(s: &str, start: usize) -> bool {
    // Skip trailing Unicode combining marks (e.g. NFD `cafe\u{0301}`, `か\u{3099}`) to inspect
    // the base character.
    let Some(prev) = s[..start].chars().rev().find(|&c| !is_combining_mark(c)) else {
        return true;
    };
    !(prev.is_alphanumeric() || matches!(prev, '_' | '-' | '.' | '/' | '\\'))
}

fn is_path_left_boundary(buf: &ScrubBuf, start: usize) -> bool {
    buf.has_ctrl_before(start) || is_natural_path_left_boundary(&buf.text, start)
}

fn is_unix_path_seg_char(c: char) -> bool {
    c.is_alphanumeric() || is_combining_mark(c) || matches!(c, '_' | '-' | '.')
}

/// Scrubs `file:` URIs, UNC `\\host\share` paths, absolute Unix paths (`/<seg>/<seg>...`),
/// Windows drive paths (all drive paths when `all_windows_drives == true`, or `Users` profile
/// paths when `false`), and (when `all_windows_drives == true`) tilde home paths, relative parent
/// traversals, and percent-encoded path separator tokens.
pub fn scrub_host_paths(input: &str, all_windows_drives: bool, redactions: &mut usize) -> String {
    scrub_with_ctrl_views(
        input,
        false,
        &[],
        all_windows_drives,
        Some(redactions),
        |buf, masked, r| {
            scrub_host_paths_buf(buf, all_windows_drives, r, masked);
        },
    )
}

fn scrub_parent_traversals_buf(
    buf: &mut ScrubBuf,
    redactions: &mut usize,
    mut masked: Option<&mut [Option<&'static str>]>,
) {
    let mut search_from = 0;
    while let Some(rel) = buf.text[search_from..].find("..") {
        let dot_pos = search_from + rel;
        let left_ok = is_path_left_boundary(buf, dot_pos)
            || (dot_pos > 0 && matches!(buf.text.as_bytes()[dot_pos - 1], b'/' | b'\\'));
        let next_byte = buf.text.as_bytes().get(dot_pos + 2).copied();
        if left_ok && matches!(next_byte, Some(b'/' | b'\\')) {
            let sep = next_byte.unwrap() as char;
            let start = if dot_pos > 0 && matches!(buf.text.as_bytes()[dot_pos - 1], b'/' | b'\\') {
                buf.text[..dot_pos]
                    .char_indices()
                    .rfind(|&(_, c)| is_path_end_delim(c))
                    .map_or(0, |(pos, c)| pos + c.len_utf8())
            } else {
                dot_pos
            };
            let end = dot_pos + find_path_end(&buf.text[dot_pos..], sep);
            buf.replace_range(start, end, HOST_PATH_PLACEHOLDER, masked.as_deref_mut());
            *redactions += 1;
            search_from = start + HOST_PATH_PLACEHOLDER.len();
        } else {
            search_from = dot_pos + 1;
        }
    }
}

fn scrub_host_paths_buf(
    buf: &mut ScrubBuf,
    all_windows_drives: bool,
    redactions: &mut usize,
    mut masked: Option<&mut [Option<&'static str>]>,
) {
    // 1. `file://...` (unconditional, even after identifiers/punctuation) and `file:/...` / `file:\...`
    // (requiring a left boundary so prose like `"file: foo"` is untouched).
    {
        let mut search_from = 0;
        while search_from < buf.text.len() {
            let lower = buf.text[search_from..].to_ascii_lowercase();
            let Some(rel) = lower.find("file:") else {
                break;
            };
            let start = search_from + rel;
            let after = start + "file:".len();
            let is_double_slash = buf.text[after..].starts_with("//");
            let next_byte = buf.text.as_bytes().get(after).copied();
            let is_single_slash_or_backslash =
                is_path_left_boundary(buf, start) && matches!(next_byte, Some(b'/' | b'\\'));
            if is_double_slash || is_single_slash_or_backslash {
                let sep = if next_byte == Some(b'\\') { '\\' } else { '/' };
                let end = start + find_path_end(&buf.text[start..], sep);
                buf.replace_range(start, end, HOST_PATH_PLACEHOLDER, masked.as_deref_mut());
                *redactions += 1;
                search_from = start + HOST_PATH_PLACEHOLDER.len();
            } else {
                search_from = after;
            }
        }
    }

    // 2. UNC paths (`\\server\share...`).
    {
        let mut search_from = 0;
        while let Some(rel) = buf.text[search_from..].find("\\\\") {
            let start = search_from + rel;
            let tail = &buf.text[start + 2..];
            let has_share = tail
                .find(is_path_end_delim)
                .map_or(tail, |off| &tail[..off])
                .contains('\\');
            if is_path_left_boundary(buf, start) && has_share {
                let end = start + find_path_end(&buf.text[start..], '\\');
                buf.replace_range(start, end, HOST_PATH_PLACEHOLDER, masked.as_deref_mut());
                *redactions += 1;
                search_from = start + HOST_PATH_PLACEHOLDER.len();
            } else {
                search_from = start + 1;
            }
        }
    }

    if all_windows_drives {
        // 2a. Tilde home paths (`~/...`, `~\...`, `~user/...`) before Unix `/` matching so `~`
        // is consumed with the path rather than left behind.
        {
            let mut search_from = 0;
            while let Some(rel) = buf.text[search_from..].find('~') {
                let start = search_from + rel;
                if !is_path_left_boundary(buf, start) {
                    search_from = start + 1;
                    continue;
                }
                let mut p = start + 1;
                for ch in buf.text[p..].chars() {
                    if is_unix_path_seg_char(ch) {
                        p += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if p < buf.text.len() && matches!(buf.text.as_bytes()[p], b'/' | b'\\') {
                    let sep = buf.text.as_bytes()[p] as char;
                    let end = start + find_path_end(&buf.text[start..], sep);
                    buf.replace_range(start, end, HOST_PATH_PLACEHOLDER, masked.as_deref_mut());
                    *redactions += 1;
                    search_from = start + HOST_PATH_PLACEHOLDER.len();
                } else {
                    search_from = start + 1;
                }
            }
        }
    }

    // 3. Any absolute Unix path with at least two segments (`/<seg>/<seg>...`).
    {
        let mut search_from = 0;
        while search_from < buf.text.len() {
            let Some(rel) = buf.text[search_from..].find('/') else {
                break;
            };
            let start = search_from + rel;
            if !is_path_left_boundary(buf, start) {
                search_from = start + 1;
                continue;
            }
            let mut p = start + 1;
            for ch in buf.text[p..].chars() {
                if is_unix_path_seg_char(ch) {
                    p += ch.len_utf8();
                } else {
                    break;
                }
            }
            if p > start + 1
                && p + 1 < buf.text.len()
                && buf.text.as_bytes()[p] == b'/'
                && buf.text[p + 1..]
                    .chars()
                    .next()
                    .is_some_and(is_unix_path_seg_char)
            {
                let end = start + find_path_end(&buf.text[start..], '/');
                buf.replace_range(start, end, HOST_PATH_PLACEHOLDER, masked.as_deref_mut());
                *redactions += 1;
                search_from = start + HOST_PATH_PLACEHOLDER.len();
            } else {
                search_from = start + 1;
            }
        }
    }

    // 4. Windows drive paths (`C:\...` or `C:/...`).
    {
        let mut search_from = 0;
        while search_from + 3 <= buf.text.len() {
            let Some(rel_colon) = buf.text[search_from..].find(':') else {
                break;
            };
            let colon_pos = search_from + rel_colon;
            let bytes = buf.text.as_bytes();
            let valid_drive = colon_pos > 0
                && bytes[colon_pos - 1].is_ascii_alphabetic()
                && colon_pos + 2 < bytes.len()
                && matches!(bytes[colon_pos + 1], b'\\' | b'/')
                && buf.text[colon_pos + 2..]
                    .chars()
                    .next()
                    .is_some_and(|c| !is_path_end_delim(c));
            if !valid_drive {
                search_from = colon_pos + 1;
                continue;
            }
            let start = colon_pos - 1;
            if !is_path_left_boundary(buf, start) {
                search_from = colon_pos + 1;
                continue;
            }
            let sep = bytes[colon_pos + 1] as char;
            let should_scrub = if all_windows_drives {
                true
            } else {
                let after = buf.text[colon_pos + 2..].to_ascii_lowercase();
                after.starts_with("users\\") || after.starts_with("users/")
            };
            if should_scrub {
                let end = start + find_path_end(&buf.text[start..], sep);
                buf.replace_range(start, end, HOST_PATH_PLACEHOLDER, masked.as_deref_mut());
                *redactions += 1;
                search_from = start + HOST_PATH_PLACEHOLDER.len();
            } else {
                search_from = colon_pos + 2;
            }
        }
    }

    if all_windows_drives {
        // 5. Relative and embedded parent traversal paths (`../...`, `..\...`,
        // `store/../../...`).
        scrub_parent_traversals_buf(buf, redactions, masked.as_deref_mut());

        // 6. Percent-encoded path separator tokens (`%2f` / `%5c`).
        {
            let mut search_from = 0;
            while search_from < buf.text.len() {
                let lower = buf.text[search_from..].to_ascii_lowercase();
                let next_hit = match (lower.find("%2f"), lower.find("%5c")) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) | (None, Some(a)) => Some(a),
                    (None, None) => None,
                };
                let Some(rel) = next_hit else {
                    break;
                };
                let hit = search_from + rel;
                let start = buf.text[..hit]
                    .char_indices()
                    .rfind(|&(_, c)| is_path_end_delim(c))
                    .map_or(0, |(pos, c)| pos + c.len_utf8());
                let end = buf.text[hit..]
                    .find(is_path_end_delim)
                    .map_or(buf.text.len(), |off| hit + off);
                buf.replace_range(start, end, HOST_PATH_PLACEHOLDER, masked.as_deref_mut());
                *redactions += 1;
                search_from = start + HOST_PATH_PLACEHOLDER.len();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_path_scrubbing_catches_tilde_traversal_and_percent_encoded_paths() {
        let mut r = 0;
        assert_eq!(
            sanitize_text_strict("cannot read ~/secret/file.key", &[], &mut r),
            "cannot read <host-path>"
        );
        assert_eq!(
            sanitize_text_strict("approx ~50ms latency", &[], &mut r),
            "approx ~50ms latency"
        );
        assert_eq!(
            sanitize_text_strict("path ../private/dump.dmp failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("range 1..=128 is ok", &[], &mut r),
            "range 1..=128 is ok"
        );
        assert_eq!(
            sanitize_text_strict("encoded %2fetc%2fpasswd refused", &[], &mut r),
            "encoded <host-path> refused"
        );
        assert_eq!(
            sanitize_text_strict("uri file:/etc/shadow blocked", &[], &mut r),
            "uri <host-path> blocked"
        );
        // Embedded traversal (including NFC and NFD Unicode directory names) is scrubbed in full,
        // and multi-word absolute Unix/Windows paths containing `..` stay scrubbed in full.
        assert_eq!(
            sanitize_text_strict("path store/../../home/op/x failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("path store/café/../report.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("path store/cafe\u{0301}/../report.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("path store/か\u{3099}/../report.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("path /か\u{3099}/report.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_event_text("path /か\u{3099}/report.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict(
                "path store/क\u{094D}ष\u{093E}/../report.txt failed",
                &[],
                &mut r
            ),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("path /क\u{094D}ष\u{093E}/report.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("path store/a\u{20DD}/../report.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("path /a\u{20DD}/report.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("path C:\\か\u{3099}\\report.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("「/か\u{3099}/report.txt」", &[], &mut r),
            "「<host-path>"
        );
        assert_eq!(
            sanitize_text_strict("path /home/über/secret.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("path /home/cafe\u{0301}/secret.txt failed", &[], &mut r),
            "path <host-path> failed"
        );
        // NFD absolute Unix/macOS paths are fully scrubbed while relative NFD paths stay intact.
        assert_eq!(
            sanitize_text_strict("/u\u{0308}ber/geheim.txt", &[], &mut r),
            "<host-path>"
        );
        assert_eq!(
            sanitize_event_text("/u\u{0308}ber/geheim.txt", &[], &mut r),
            "<host-path>"
        );
        assert_eq!(
            sanitize_text_strict("/Users/jo\u{0308}rg/Library/foo.txt", &[], &mut r),
            "<host-path>"
        );
        assert_eq!(
            sanitize_text_strict(
                "/Users/jo\u{0308}rg/Library/Application Support/Guesthouse/Lens",
                &[],
                &mut r
            ),
            "<host-path>"
        );
        assert_eq!(
            sanitize_text_strict("cafe\u{0301}/sub/file.txt", &[], &mut r),
            "cafe\u{0301}/sub/file.txt"
        );
        assert_eq!(
            sanitize_event_text("cafe\u{0301}/sub/file.txt", &[], &mut r),
            "cafe\u{0301}/sub/file.txt"
        );
        assert_eq!(
            sanitize_text_strict("path /home/John Quincy Public/../x failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict(r"path C:\Users\John Quincy Public\..\x failed", &[], &mut r),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_text_strict("file a..b.txt is fine", &[], &mut r),
            "file a..b.txt is fine"
        );
        // Backticks inside path names must not terminate path scrubbing early.
        assert_eq!(
            sanitize_text_strict("/srv/build`demo/report.txt", &[], &mut r),
            "<host-path>"
        );
        assert_eq!(
            sanitize_event_text("/srv/build`demo/report.txt", &[], &mut r),
            "<host-path>"
        );
        // Control-interrupted tokens (both inside the prefix and inside the payload) must be
        // redacted in all direct secret/strict/event scrubbers, including Lens logging.
        for sample in [
            "tok sk-ant-\x07secret123456!",
            "tok s\x07k-ant-secret123456!",
            "tok g\x07hp_secret123456!",
            "tok github_\x07pat_secret123456!",
            "tok plane_\x07api_secret123456!",
            "tok sk-pr\x07oj-secret123456!",
            "tok s\x00k-ant-secret123456!",
            "tok AK\x07IAIOSFODNN7EXAMPLE!",
        ] {
            assert_eq!(
                scrub_secret_text(sample, &mut r),
                "tok [REDACTED]!",
                "secret: {sample:?}"
            );
            assert_eq!(
                sanitize_text_strict(sample, &[], &mut r),
                "tok [REDACTED]!",
                "strict: {sample:?}"
            );
            assert_eq!(
                sanitize_event_text(sample, &[], &mut r),
                "tok [REDACTED]!",
                "event: {sample:?}"
            );
        }
        assert_eq!(
            scrub_secret_text("tag\x07s\x07k-ant-\x07secret123456!", &mut r),
            "tag\x07[REDACTED]!"
        );
        assert_eq!(
            scrub_secret_text("tok B\x07earer s\x07ecret123", &mut r),
            "tok B\x07earer [REDACTED]"
        );
        assert_eq!(
            scrub_secret_text("Bearer \r\n DEMO", &mut r),
            "Bearer \r\n [REDACTED]"
        );
        assert_eq!(
            scrub_secret_text("Bearer\r\nBearer DEMO", &mut r),
            "Bearer\r\nBearer [REDACTED]"
        );
        assert_eq!(
            scrub_secret_text("Bearer \r\nBearer DEMO", &mut r),
            "Bearer \r\nBearer [REDACTED]"
        );
        let mut r_bearer_trail = 0;
        assert_eq!(
            scrub_secret_text("Bearer BeArEr ", &mut r_bearer_trail),
            "Bearer [REDACTED] "
        );
        assert_eq!(r_bearer_trail, 1);
        let mut r_bearer_chain = 0;
        assert_eq!(
            scrub_secret_text("Bearer Bearer Bearer ", &mut r_bearer_chain),
            "Bearer Bearer [REDACTED] "
        );
        assert_eq!(r_bearer_chain, 1);
        // Repeated Bearer redaction must be idempotent.
        for sample in [
            "Bearer Bearer DEMO",
            "Bearer BeArEr ",
            "Bearer Bearer Bearer ",
            "Bearer \r\nBearer DEMO",
        ] {
            let mut r1 = 0;
            let once = scrub_secret_text(sample, &mut r1);
            assert_eq!(r1, 1, "first pass redaction count for {sample:?}");
            let mut r2 = 0;
            let twice = scrub_secret_text(&once, &mut r2);
            assert_eq!(twice, once, "idempotency failed for {sample:?}");
            assert_eq!(r2, 0, "second pass redaction count for {sample:?}");
        }
        assert_eq!(
            scrub_secret_text("AKI\x07AKIAIOSFODNN7EXAMPLE", &mut r),
            "AKI\x07[REDACTED]"
        );
        assert_eq!(
            sanitize_text_strict("Bearer \r\n DEMO", &[], &mut r),
            "Bearer \r\n [REDACTED]"
        );
        assert_eq!(
            sanitize_event_text("Bearer \r\n DEMO", &[], &mut r),
            "Bearer \r\n [REDACTED]"
        );
        assert_eq!(
            scrub_explicit_secrets("demo\x07text", &["demo\x07text"]),
            "<redacted>"
        );
        assert_eq!(
            scrub_explicit_secrets("prefix demo\x07text suffix", &["demo\x07text"]),
            "prefix <redacted> suffix"
        );
        assert_eq!(
            scrub_explicit_secrets("prefix demo\x07text suffix", &["demotext"]),
            "prefix <redacted> suffix"
        );
        assert_eq!(
            scrub_secret_text("log:info\x07Bearer\x07s\x0cecret123", &mut r),
            "log:info\x07Bearer\x07[REDACTED]"
        );
        assert_eq!(
            sanitize_text_strict("log:info\x07/home/user\x0c/report.txt", &[], &mut r),
            "log:info\x07<host-path>"
        );
        assert_eq!(
            sanitize_event_text("log:info\x07/home/user\x0c/report.txt", &[], &mut r),
            "log:info\x07<host-path>"
        );
        // `file://` must always scrub even immediately after identifiers or punctuation.
        for (input, expected) in [
            ("pdb_file:///home/operator/a.pdb", "pdb_<host-path>"),
            ("url-file:///home/operator/a", "url-<host-path>"),
            ("x.file:///srv/vm/run", "x.<host-path>"),
        ] {
            let strict = sanitize_text_strict(input, &[], &mut r);
            assert_eq!(strict, expected, "strict: {input}");
            let event = sanitize_event_text(input, &[], &mut r);
            assert_eq!(event, expected, "event: {input}");
        }
        // Multibyte Unicode whitespace before `%2f` / `%5c` must never panic on UTF-8 boundary.
        for ws in ['\u{00A0}', '\u{202F}', '\u{2028}', '\u{3000}'] {
            let s1 = format!("x{ws}%2fetc%2fpasswd");
            assert_eq!(
                sanitize_text_strict(&s1, &[], &mut r),
                format!("x{ws}<host-path>")
            );
            let s2 = format!("x{ws}C%3A%5CUsers%5Cop");
            assert_eq!(
                sanitize_text_strict(&s2, &[], &mut r),
                format!("x{ws}<host-path>")
            );
        }
    }

    #[test]
    fn sanitize_diagnostic_strips_explicit_secrets_and_control_chars() {
        let out = sanitize_diagnostic_text(
            "failed key=my-super-secret\npath /srv/vm/run/events.jsonl\x07",
            &[],
            &["my-super-secret"],
        );
        assert!(!out.contains("my-super-secret"), "{out}");
        assert!(!out.contains("/srv/vm"), "{out}");
        assert!(!out.chars().any(char::is_control), "{out}");
        assert!(out.contains("<redacted>"), "{out}");
        assert!(out.contains("<host-path>"), "{out}");

        // Control chars embedded inside paths or token prefixes, separating words from secrets or
        // paths, or mixed in the same path must all be scrubbed accurately without eating prose.
        assert_eq!(
            sanitize_diagnostic_text("open /etc\x07/passwd failed", &[], &[]),
            "open <host-path> failed"
        );
        assert_eq!(
            sanitize_diagnostic_text("open /etc\x07/passwd/backup failed", &[], &[]),
            "open <host-path> failed"
        );
        assert_eq!(
            sanitize_diagnostic_text("path /home/user\x0c/secret.txt failed", &[], &[]),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07/home/user\x0c/secret.txt", &[], &[]),
            "info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("log:info\x07/home/user\x0c/report.txt", &[], &[]),
            "log:info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("log:info\x07C:\\Users\\op\x0c\\report.txt", &[], &[]),
            "log:info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("log:info\x07file:/etc\x0c/shadow", &[], &[]),
            "log:info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("log:info\x07~/secret\x0c/key", &[], &[]),
            "log:info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("path store\x0c/../report.txt failed", &[], &[]),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_diagnostic_text("path store/sub\x0c/../report.txt failed", &[], &[]),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_diagnostic_text("store/..\x07/one/two", &[], &[]),
            "<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("prefix ..\x07/one/two suffix", &[], &[]),
            "prefix <host-path> suffix"
        );
        assert_eq!(
            sanitize_diagnostic_text("store/..\x07\\\\srv\\share\\a", &[], &[]),
            "<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("foo../bar\x07/etc/passwd", &[], &[]),
            "foo../bar<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07/one\x07/two\x07../three", &[], &[]),
            "info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07/one\x07/two\x07../../three", &[], &[]),
            "info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07/one\x07/two\x07C:\\..\\three", &[], &[]),
            "<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07\\\\srv\\share\x07../three", &[], &[]),
            "info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07\\\\srv\\share\x07../../three", &[], &[]),
            "info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07\\\\srv\\share\x07C:\\..\\three", &[], &[]),
            "<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("path store/a:C:\\..\\x failed", &[], &[]),
            "path <host-path> failed"
        );
        assert_eq!(
            sanitize_diagnostic_text("info.\x07..\x07/file.txt", &[], &[]),
            "info.<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("a\\\x07\\\\srv\\share\\a", &[], &[]),
            "a\\<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07../one\x07/two/three", &[], &[]),
            "info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("demo\ntext", &[], &["demo\ntext"]),
            "<redacted>"
        );
        assert_eq!(
            sanitize_diagnostic_text("err /tmp/a\nb/sub.txt", &["/tmp/a\nb".into()], &[]),
            "err <host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("err /tmp/a\nb", &["/tmp/a\nb".into()], &[]),
            "err <host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("err /tmp/a b", &["/tmp/a b".into()], &[]),
            "err <host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("err demo\x07text ok", &[], &["demo\x07text"]),
            "err <redacted> ok"
        );
        assert_eq!(
            sanitize_diagnostic_text("err demo\x07\ntext ok", &[], &["demo\x07\ntext"]),
            "err <redacted> ok"
        );
        assert_eq!(
            sanitize_diagnostic_text("Bearer \r\n DEMO", &[], &[]),
            "Bearer  [REDACTED]"
        );
        assert_eq!(
            sanitize_diagnostic_text("log:info\x07Bearer\x07s\x0cecret123", &[], &[]),
            "log:infoBearer[REDACTED]"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07/etc\x07/passwd", &[], &[]),
            "info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text("open /home/user\0/secret.txt failed", &[], &[]),
            "open <host-path> failed"
        );
        assert_eq!(
            sanitize_diagnostic_text("tok sk-ant-\x07secret123456!", &[], &[]),
            "tok [REDACTED]!"
        );
        assert_eq!(
            sanitize_diagnostic_text("tok s\x07k-ant-secret123456!", &[], &[]),
            "tok [REDACTED]!"
        );
        assert_eq!(
            sanitize_diagnostic_text("tag\x07sk-ant-\x07secret123456!", &[], &[]),
            "tag[REDACTED]!"
        );
        assert_eq!(
            sanitize_diagnostic_text("tag\x07Bearer DEMO", &[], &[]),
            "tagBearer [REDACTED]"
        );
        assert_eq!(
            sanitize_diagnostic_text("info\x07/srv/vm/run", &[], &[]),
            "info<host-path>"
        );
        assert_eq!(
            sanitize_diagnostic_text(
                "open /one/dir and /home/John\x07and\x07Doe/x failed",
                &[],
                &[]
            ),
            "open <host-path> and <host-path> failed"
        );
        assert_eq!(
            sanitize_diagnostic_text(
                "tag\x07Bearer DEMO, info\x07/srv/vm/run, open /etc\x07/passwd/backup, path /home/user\x0c/secret.txt, tok sk-ant-\x07secret123456!",
                &[],
                &[],
            ),
            "tagBearer [REDACTED], info<host-path>, open <host-path>, path <host-path>, tok [REDACTED]!"
        );
    }
}
