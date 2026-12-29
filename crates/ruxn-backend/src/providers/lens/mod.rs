//! Read-only local Lens provider: strict target/run ownership enforcement, symlink-free store
//! verification, bounded `lens` CLI subprocess runner, and shared output/error sanitization
//! (no duplicate diagnosis engine).

mod cli;
mod pagination;
mod sanitize;
mod store;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ruxn_api::{
    DEFAULT_LENS_CONTEXT_LIMIT, DEFAULT_LENS_TIMELINE_LIMIT, DEFAULT_LENS_TIMEOUT_MS,
    LensReportRequest, LensReportResponse, LensTimelineRequest, LensTimelineResponse,
    MAX_LENS_CONTEXT_LIMIT, MAX_LENS_TIMELINE_LIMIT,
};
use tokio::sync::Mutex;

use crate::providers::guesthouse_parse::GuesthouseTargetEntry;
use crate::transport::{
    discover_app_helper, discover_bundled_binary, is_executable_file, which_in_path,
};
use crate::{BackendError, BackendResult};

use self::cli::run_lens_cli;
use self::sanitize::{parse_and_sanitize_report, parse_and_sanitize_timeline};
use self::store::{
    load_and_verify_run, map_run_error, resolve_authorized_vm_store_in, resolve_run_sync,
    stage_verified_run, store_has_bound_or_empty_runs, verify_runs_dir,
};

pub(crate) use self::sanitize::{
    sanitize_and_validate_http_report, sanitize_and_validate_http_timeline,
    sanitize_lens_http_error,
};

pub(super) const MAX_STORE_META_BYTES: usize = 64 * 1024;
pub(super) const MAX_EVENTS_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const MAX_STAGED_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const MAX_STAGED_ARTIFACT_FILES: usize = 32;
pub(super) const MAX_CLI_STDOUT_BYTES: usize = 2 * 1024 * 1024;
pub(super) const MAX_CLI_STDERR_BYTES: usize = 16 * 1024;
pub(super) const MAX_RUN_SCAN_ENTRIES: usize = 1024;
pub(super) const MAX_VM_STORE_SCAN_DIRS: usize = 256;
pub(super) const MAX_ARTIFACT_SCAN_ENTRIES: usize = 1024;
pub(super) const MAX_ARTIFACT_SCAN_DEPTH: usize = 3;
pub(super) const REAP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    len: u64,
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
}

impl FileIdentity {
    pub(super) fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct LensProvider {
    pub cli_bin: Option<PathBuf>,
    pub store_dir: Option<PathBuf>,
    pub timeout: Duration,
    /// Defense-in-depth map of canonical run directories to the machine id that accessed them.
    run_bindings: Arc<Mutex<HashMap<PathBuf, String>>>,
}

impl LensProvider {
    pub fn discover() -> Self {
        Self {
            cli_bin: discover_lens_cli(),
            store_dir: default_lens_store_dir(),
            timeout: Duration::from_millis(DEFAULT_LENS_TIMEOUT_MS),
            run_bindings: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_paths(cli_bin: Option<PathBuf>, store_dir: Option<PathBuf>) -> Self {
        Self {
            cli_bin,
            store_dir,
            timeout: Duration::from_millis(DEFAULT_LENS_TIMEOUT_MS),
            run_bindings: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(10));
        self
    }

    pub fn has_cli(&self) -> bool {
        self.cli_bin.is_some()
    }

    /// Returns true if `lens` CLI is installed, this target is explicitly opted in with
    /// unambiguous `vm_id`-bound store ownership, and (if any runs exist) at least one run is
    /// validly bound to this machine id.
    pub fn is_enabled_for_target(
        &self,
        entry: &GuesthouseTargetEntry,
        all_entries: &[GuesthouseTargetEntry],
    ) -> bool {
        if !self.has_cli() {
            return false;
        }
        let Ok(store) = self.resolve_authorized_vm_store(&entry.target.id, entry, all_entries)
        else {
            return false;
        };
        store_has_bound_or_empty_runs(&store)
    }

    pub(crate) fn require_cli(&self) -> BackendResult<&Path> {
        self.cli_bin.as_deref().ok_or_else(|| {
            BackendError::NotSupported(
                "lens CLI binary is not present on this host (set LENS_BIN or GUESTHOUSE_LENS_BIN, or install 'lens' on PATH)"
                    .into(),
            )
        })
    }

    pub(crate) fn resolve_authorized_vm_store(
        &self,
        asked_id: &str,
        entry: &GuesthouseTargetEntry,
        all_entries: &[GuesthouseTargetEntry],
    ) -> BackendResult<ResolvedVmStore> {
        resolve_authorized_vm_store_in(
            self.store_dir.as_deref(),
            asked_id,
            entry,
            all_entries,
            None,
        )
    }

    pub(crate) async fn prepare_query(
        &self,
        asked_id: &str,
        entry: &GuesthouseTargetEntry,
        all_entries: &[GuesthouseTargetEntry],
        requested_run_id: Option<&str>,
        for_report_event_id: Option<&str>,
        deadline: Instant,
    ) -> BackendResult<PreparedLensQuery> {
        let store_dir = self.store_dir.clone();
        let asked_owned = asked_id.to_owned();
        let entry_owned = entry.clone();
        let all_owned = all_entries.to_vec();
        let cli_bin = self.cli_bin.clone();
        let req_run = requested_run_id.map(str::to_owned);
        let report_event_id = for_report_event_id.map(str::to_owned);
        let existing_bindings = self.run_bindings.lock().await.clone();

        let remaining = remaining_until(deadline)?;
        let (store, run, staged) = tokio::time::timeout(
            remaining,
            tokio::task::spawn_blocking(
                move || -> BackendResult<(ResolvedVmStore, ResolvedRun, StagedRunDir)> {
                    let store = resolve_authorized_vm_store_in(
                        store_dir.as_deref(),
                        &asked_owned,
                        &entry_owned,
                        &all_owned,
                        Some(deadline),
                    )?;
                    if cli_bin.is_none() {
                        return Err(BackendError::NotSupported(
                            "lens CLI binary is not present on this host (set LENS_BIN or GUESTHOUSE_LENS_BIN, or install 'lens' on PATH)"
                                .into(),
                        ));
                    }
                    let mut run = resolve_run_sync(
                        &store,
                        req_run.as_deref(),
                        &asked_owned,
                        &existing_bindings,
                        MAX_RUN_SCAN_ENTRIES,
                        deadline,
                    )?;
                    // Stage immutable read-only copies directly from the verified open file
                    // descriptors into a private `0700` directory so `lens` never opens mutable
                    // store paths directly (eliminating path swap-and-restore TOCTOU).
                    let staged = stage_verified_run(
                        &mut run,
                        report_event_id.as_deref(),
                        deadline,
                    )?;
                    Ok((store, run, staged))
                },
            ),
        )
        .await
        .map_err(|_| {
            BackendError::Timeout(format!(
                "lens store lookup timed out after {} ms",
                self.timeout.as_millis()
            ))
        })?
        .map_err(|_| BackendError::Provider("lens store lookup task failed".into()))??;

        self.bind_run_to_target(&run.canonical_run_dir, &store.machine_id, asked_id)
            .await?;

        Ok(PreparedLensQuery { store, run, staged })
    }

    pub(crate) async fn verify_prepared_unchanged(
        &self,
        asked_id: &str,
        entry: &GuesthouseTargetEntry,
        all_entries: &[GuesthouseTargetEntry],
        prepared: &PreparedLensQuery,
        deadline: Instant,
    ) -> BackendResult<()> {
        let store_dir = self.store_dir.clone();
        let asked_owned = asked_id.to_owned();
        let entry_owned = entry.clone();
        let all_owned = all_entries.to_vec();
        let expected_machine_id = prepared.store.machine_id.clone();
        let expected_vm_dir = prepared.store.canonical_vm_dir.clone();
        let expected_store_vm = prepared.store.store_vm.clone();
        let expected_cfg_id = prepared.store.config_identity.clone();
        let expected_run_id = prepared.run.run_id.clone();
        let expected_started_ts_ns = prepared.run.started_ts_ns;
        let expected_run_dir = prepared.run.canonical_run_dir.clone();
        let expected_events_path = prepared.run.canonical_events_path.clone();
        let expected_events_id = prepared.run.events_identity.clone();

        let remaining = remaining_until(deadline)?;
        tokio::time::timeout(
            remaining,
            tokio::task::spawn_blocking(move || -> BackendResult<()> {
                let post_store = resolve_authorized_vm_store_in(
                    store_dir.as_deref(),
                    &asked_owned,
                    &entry_owned,
                    &all_owned,
                    Some(deadline),
                )?;
                if post_store.machine_id != expected_machine_id
                    || post_store.canonical_vm_dir != expected_vm_dir
                    || post_store.store_vm != expected_store_vm
                    || post_store.config_identity != expected_cfg_id
                {
                    return Err(BackendError::Conflict(format!(
                        "Lens store for target '{asked_owned}' changed during the query"
                    )));
                }
                let runs_dir = post_store.vm_dir.join("runs");
                let canonical_runs = verify_runs_dir(&runs_dir, &post_store.canonical_vm_dir)?;
                let run_dir = runs_dir.join(&expected_run_id);
                let post_run = map_run_error(
                    load_and_verify_run(
                        &run_dir,
                        &canonical_runs,
                        &expected_run_id,
                        &post_store,
                        &asked_owned,
                    ),
                    &expected_run_id,
                    &asked_owned,
                )?;
                if post_run.canonical_run_dir != expected_run_dir
                    || post_run.canonical_events_path != expected_events_path
                    || post_run.started_ts_ns != expected_started_ts_ns
                    || post_run.events_identity != expected_events_id
                {
                    return Err(BackendError::Conflict(format!(
                        "Lens run '{expected_run_id}' changed during the query"
                    )));
                }
                Ok(())
            }),
        )
        .await
        .map_err(|_| {
            BackendError::Timeout(format!(
                "lens post-check timed out after {} ms",
                self.timeout.as_millis()
            ))
        })?
        .map_err(|_| BackendError::Provider("lens post-check task failed".into()))?
    }

    pub(crate) async fn execute_timeline(
        &self,
        prepared: &PreparedLensQuery,
        req: &LensTimelineRequest,
        deadline: Instant,
    ) -> BackendResult<LensTimelineResponse> {
        let cli_bin = self.require_cli()?;
        let store = &prepared.store;
        let run = &prepared.run;

        let mut args: Vec<String> = vec![
            "timeline".into(),
            "--vm".into(),
            store.store_vm.clone(),
            "--events".into(),
            prepared.staged.events_path.to_string_lossy().into_owned(),
        ];
        if let Some(source) = req.source {
            args.push("--source".into());
            args.push(source.as_str().into());
        }
        if let Some(kind) = &req.kind {
            args.push("--kind".into());
            args.push(kind.clone());
        }
        if let Some(pid) = req.pid {
            args.push("--pid".into());
            args.push(pid.to_string());
        }
        if let Some(proc_name) = &req.proc {
            args.push("--proc".into());
            args.push(proc_name.clone());
        }
        if let Some(ctx) = req.gpu_context {
            args.push("--gpu-context".into());
            args.push(ctx.to_string());
        }
        if let Some(since_ns) = req.since_ns {
            args.push("--since-ns".into());
            args.push(since_ns.to_string());
        }
        if let Some(until_ns) = req.until_ns {
            args.push("--until-ns".into());
            args.push(until_ns.to_string());
        }
        if let Some(around) = &req.around {
            args.push("--around".into());
            args.push(around.clone());
        }
        if let Some(window) = &req.window {
            args.push("--window".into());
            args.push(window.clone());
        }
        if let Some(last) = &req.last {
            args.push("--last".into());
            args.push(last.clone());
        }
        let effective_limit = req
            .limit
            .unwrap_or(DEFAULT_LENS_TIMELINE_LIMIT)
            .min(MAX_LENS_TIMELINE_LIMIT);
        args.push("--limit".into());
        args.push(effective_limit.to_string());
        if let Some(offset) = req.offset {
            args.push("--offset".into());
            args.push(offset.to_string());
        }
        args.push("--json".into());

        let sensitive_paths = self.host_paths_to_scrub(store, run, &prepared.staged);
        let remaining = remaining_until(deadline)?;
        let raw_val = run_lens_cli(cli_bin, &args, remaining, &sensitive_paths).await?;

        parse_and_sanitize_timeline(raw_val, store, run, req, &sensitive_paths)
    }

    pub(crate) async fn execute_report(
        &self,
        prepared: &PreparedLensQuery,
        req: &LensReportRequest,
        deadline: Instant,
    ) -> BackendResult<LensReportResponse> {
        let cli_bin = self.require_cli()?;
        let store = &prepared.store;
        let run = &prepared.run;

        let mut args: Vec<String> = vec![
            "report".into(),
            "--id".into(),
            req.event_id.clone(),
            "--vm".into(),
            store.store_vm.clone(),
            "--events".into(),
            prepared.staged.events_path.to_string_lossy().into_owned(),
        ];
        if let Some(art_dir) = &prepared.staged.artifacts_dir {
            args.push("--artifacts-dir".into());
            args.push(art_dir.to_string_lossy().into_owned());
        }
        if let Some(window) = &req.window {
            args.push("--window".into());
            args.push(window.clone());
        }
        if let Some(limit) = req.context_limit {
            args.push("--context-limit".into());
            args.push(limit.to_string());
        }
        args.push("--json".into());

        let sensitive_paths = self.host_paths_to_scrub(store, run, &prepared.staged);
        let remaining = remaining_until(deadline)?;
        let raw_val = run_lens_cli(cli_bin, &args, remaining, &sensitive_paths).await?;

        let effective_ctx = req
            .context_limit
            .unwrap_or(DEFAULT_LENS_CONTEXT_LIMIT)
            .min(MAX_LENS_CONTEXT_LIMIT) as usize;
        parse_and_sanitize_report(
            raw_val,
            store,
            run,
            &req.event_id,
            effective_ctx,
            &sensitive_paths,
        )
    }

    async fn bind_run_to_target(
        &self,
        canonical_run_dir: &Path,
        machine_id: &str,
        asked_id: &str,
    ) -> BackendResult<()> {
        let mut bindings = self.run_bindings.lock().await;
        if let Some(existing) = bindings.get(canonical_run_dir) {
            if existing != machine_id {
                return Err(BackendError::Conflict(format!(
                    "Lens run belongs to a different VM instance; target '{asked_id}' has changed"
                )));
            }
        } else {
            bindings.insert(canonical_run_dir.to_path_buf(), machine_id.to_owned());
        }
        Ok(())
    }

    fn host_paths_to_scrub(
        &self,
        store: &ResolvedVmStore,
        run: &ResolvedRun,
        staged: &StagedRunDir,
    ) -> Vec<String> {
        let mut paths = Vec::new();
        for p in [
            Some(staged.events_path.as_path()),
            Some(staged.root.as_path()),
            staged.artifacts_dir.as_deref(),
            Some(run.events_path.as_path()),
            Some(run.canonical_events_path.as_path()),
            Some(run.canonical_run_dir.as_path()),
            Some(store.vm_dir.as_path()),
            Some(store.canonical_vm_dir.as_path()),
            self.store_dir.as_deref(),
            self.cli_bin.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            push_sensitive_path_variants(&mut paths, p);
        }
        for env_key in [
            "HOME",
            "USERPROFILE",
            "LENS_STORE_DIR",
            "GUESTHOUSE_LENS_DIR",
            "LENS_BIN",
            "GUESTHOUSE_LENS_BIN",
        ] {
            if let Ok(val) = std::env::var(env_key) {
                let trimmed = val.trim().trim_end_matches(['/', '\\']);
                if trimmed.len() >= 3 {
                    push_sensitive_path_variants(&mut paths, Path::new(trimmed));
                }
            }
        }
        paths.sort_unstable_by_key(|s| std::cmp::Reverse(s.len()));
        paths.dedup();
        paths
    }
}

pub(super) fn strip_macos_data_volume_prefix(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/System/Volumes/Data")?;
    if rest.starts_with('/') && rest.len() > 1 {
        Some(rest)
    } else {
        None
    }
}

pub(super) fn push_sensitive_path_variants(out: &mut Vec<String>, path: &Path) {
    let mut push_one = |candidate: &str| {
        let trimmed = candidate.trim().trim_end_matches(['/', '\\']);
        if trimmed.len() >= 3 {
            out.push(trimmed.to_owned());
        }
        if let Some(stripped) = strip_macos_data_volume_prefix(trimmed)
            && stripped.len() >= 3
        {
            out.push(stripped.to_owned());
        }
        #[cfg(target_os = "macos")]
        if trimmed.starts_with('/')
            && !trimmed.starts_with("/System/Volumes/Data/")
            && trimmed != "/System/Volumes/Data"
        {
            out.push(format!("/System/Volumes/Data{trimmed}"));
        }
    };
    let raw = path.to_string_lossy();
    push_one(&raw);
    if let Ok(canon) = std::fs::canonicalize(path) {
        let canon_str = canon.to_string_lossy();
        push_one(&canon_str);
    }
}

pub(crate) fn remaining_until(deadline: Instant) -> BackendResult<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(BackendError::Timeout("lens request timed out".into()));
    }
    Ok(deadline - now)
}

#[derive(Debug)]
pub(crate) struct StagedRunDir {
    root: PathBuf,
    events_path: PathBuf,
    artifacts_dir: Option<PathBuf>,
}

impl Drop for StagedRunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[derive(Debug)]
pub(crate) struct PreparedLensQuery {
    pub store: ResolvedVmStore,
    pub run: ResolvedRun,
    pub staged: StagedRunDir,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedVmStore {
    pub vm_dir: PathBuf,
    pub canonical_vm_dir: PathBuf,
    pub store_vm: String,
    pub target_id: String,
    pub machine_id: String,
    pub config_identity: FileIdentity,
}

#[derive(Debug)]
pub(crate) struct ResolvedRun {
    pub run_id: String,
    pub started_ts_ns: u64,
    pub run_dir: PathBuf,
    pub canonical_run_dir: PathBuf,
    pub events_path: PathBuf,
    pub canonical_events_path: PathBuf,
    pub events_identity: FileIdentity,
    pub run_json_bytes: Vec<u8>,
    /// Keeps the verified `events.jsonl` inode open for staging and pins it until post-check
    /// completes so the kernel cannot recycle its inode.
    pinned_events_file: File,
}

pub fn discover_lens_cli() -> Option<PathBuf> {
    discover_lens_cli_with(
        std::env::var_os("LENS_BIN"),
        std::env::var_os("GUESTHOUSE_LENS_BIN"),
        || discover_bundled_binary("lens"),
        || which_in_path("lens"),
        || discover_app_helper("lens"),
        std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")),
    )
}

pub(crate) fn discover_lens_cli_with(
    lens_bin: Option<OsString>,
    guesthouse_lens_bin: Option<OsString>,
    bundled: impl FnOnce() -> Option<PathBuf>,
    in_path: impl FnOnce() -> Option<PathBuf>,
    app_helper: impl FnOnce() -> Option<PathBuf>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    for (env_var, raw) in [
        ("LENS_BIN", lens_bin),
        ("GUESTHOUSE_LENS_BIN", guesthouse_lens_bin),
    ] {
        if let Some(p) = raw.filter(|v| !v.is_empty()) {
            let path = PathBuf::from(p);
            if is_executable_file(&path) {
                return Some(path);
            }
            tracing::warn!(
                "{env_var}={} does not point to an executable regular file; falling back to default discovery",
                path.display()
            );
        }
    }
    if let Some(found) = bundled() {
        return Some(found);
    }
    if let Some(found) = in_path() {
        return Some(found);
    }
    if let Some(found) = app_helper() {
        return Some(found);
    }
    let home = home.filter(|v| !v.is_empty()).map(PathBuf::from)?;
    for rel in [".local/bin/lens", ".local/lib/guesthouse/current/lens"] {
        let candidate = home.join(rel);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub fn default_lens_store_dir() -> Option<PathBuf> {
    lens_store_dir_from_env(
        std::env::var_os("LENS_STORE_DIR"),
        std::env::var_os("GUESTHOUSE_LENS_DIR"),
        std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")),
        std::env::var_os("XDG_STATE_HOME"),
    )
}

pub(crate) fn lens_store_dir_from_env(
    lens_store_dir: Option<OsString>,
    guesthouse_lens_dir: Option<OsString>,
    home: Option<OsString>,
    xdg_state_home: Option<OsString>,
) -> Option<PathBuf> {
    if let Some(d) = lens_store_dir.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(d));
    }
    if let Some(d) = guesthouse_lens_dir.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(d));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = xdg_state_home;
        let home = home.filter(|v| !v.is_empty()).map(PathBuf::from)?;
        Some(home.join("Library/Application Support/Guesthouse/Lens"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(xdg) = xdg_state_home.filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("guesthouse/lens"));
        }
        let home = home.filter(|v| !v.is_empty()).map(PathBuf::from)?;
        Some(home.join(".local/state/guesthouse/lens"))
    }
}
