//! Symlink-free Lens store/run resolution, VM identity verification, and private FD staging.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use ruxn_api::{LENS_SCHEMA_VERSION, validate_lens_run_id};
use serde::Deserialize;

use crate::providers::guesthouse_parse::{GuesthouseTargetEntry, mcp_disabled_error};
use crate::{BackendError, BackendResult};

use super::{
    FileIdentity, MAX_ARTIFACT_SCAN_DEPTH, MAX_ARTIFACT_SCAN_ENTRIES, MAX_EVENTS_FILE_BYTES,
    MAX_RUN_SCAN_ENTRIES, MAX_STAGED_ARTIFACT_BYTES, MAX_STAGED_ARTIFACT_FILES,
    MAX_STORE_META_BYTES, MAX_VM_STORE_SCAN_DIRS, ResolvedRun, ResolvedVmStore, StagedRunDir,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RunSortKey {
    started_ts_ns: u64,
    run_id: String,
}

#[derive(Debug, Deserialize)]
struct StoreVmConfig {
    #[serde(default)]
    schema_version: Option<u32>,
    #[serde(default)]
    vm: String,
    #[serde(default)]
    vm_id: Option<String>,
    #[serde(default)]
    machine_id: Option<String>,
    #[serde(default)]
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct StoreRunMeta {
    #[serde(default)]
    schema_version: Option<u32>,
    #[serde(default)]
    run_id: String,
    #[serde(default)]
    vm: String,
    #[serde(default)]
    vm_id: Option<String>,
    #[serde(default)]
    machine_id: Option<String>,
    #[serde(default)]
    started_ts_ns: u64,
}

enum StoreIoError {
    NotFound,
    Symlink,
    NotDir,
    Io,
}

pub(super) enum RunError {
    Foreign(String),
    Unbound(String),
    Invalid(String),
    MissingEvents,
    Symlink(String),
}

#[derive(Debug)]
pub(super) enum FileReadError {
    NotFound,
    Symlink,
    NotFile,
    EscapesRoot,
    TooLarge,
    Io,
}

pub(super) fn resolve_authorized_vm_store_in(
    store_root_opt: Option<&Path>,
    asked_id: &str,
    entry: &GuesthouseTargetEntry,
    all_entries: &[GuesthouseTargetEntry],
    deadline: Option<Instant>,
) -> BackendResult<ResolvedVmStore> {
    if !entry.allow_mcp {
        return Err(mcp_disabled_error(asked_id));
    }
    if entry.allow_mcp_lens == Some(false) {
        return Err(BackendError::Forbidden(format!(
            "Lens access is disabled for target '{asked_id}'"
        )));
    }
    let Some(machine_id) = entry.lens_machine_id.as_deref() else {
        return Err(BackendError::NotSupported(format!(
            "target '{asked_id}' does not expose a stable machine id required for safe Lens scoping"
        )));
    };
    if all_entries
        .iter()
        .filter(|other| other.lens_machine_id.as_deref() == Some(machine_id))
        .count()
        > 1
    {
        return Err(BackendError::Conflict(format!(
            "Lens store for target '{asked_id}' is ambiguous across multiple VMs with the same machine id"
        )));
    }

    let Some(store_root) = store_root_opt else {
        return Err(BackendError::Forbidden(format!(
            "Lens recording is not enabled for target '{asked_id}' (off by default)"
        )));
    };

    let store_root = match ensure_real_dir(store_root) {
        Ok(dir) => dir,
        Err(StoreIoError::NotFound) => {
            return Err(BackendError::Forbidden(format!(
                "Lens recording is not enabled for target '{asked_id}' (off by default)"
            )));
        }
        Err(StoreIoError::Symlink) => {
            return Err(BackendError::Forbidden(
                "Lens store directory must not be a symlink".into(),
            ));
        }
        Err(StoreIoError::NotDir | StoreIoError::Io) => {
            return Err(BackendError::Provider(
                "Lens store directory is not accessible".into(),
            ));
        }
    };
    let canonical_store = std::fs::canonicalize(&store_root)
        .map_err(|_| BackendError::Provider("Lens store directory is not accessible".into()))?;

    let vms_dir = store_root.join("vms");
    match ensure_real_dir(&vms_dir) {
        Ok(_) => {}
        Err(StoreIoError::NotFound) => {
            return Err(BackendError::Forbidden(format!(
                "Lens recording is not enabled for target '{asked_id}' (off by default)"
            )));
        }
        Err(StoreIoError::Symlink) => {
            return Err(BackendError::Forbidden(
                "Lens vms directory must not be a symlink".into(),
            ));
        }
        Err(StoreIoError::NotDir | StoreIoError::Io) => {
            return Err(BackendError::Provider(
                "Lens vms directory is not accessible".into(),
            ));
        }
    }
    let canonical_vms = std::fs::canonicalize(&vms_dir)
        .map_err(|_| BackendError::Provider("Lens vms directory is not accessible".into()))?;
    if !canonical_vms.starts_with(&canonical_store) {
        return Err(BackendError::Forbidden(
            "Lens vms directory escapes configured store root".into(),
        ));
    }

    let id_key = machine_id;
    if is_safe_path_segment(id_key) {
        let candidate = vms_dir.join(id_key);
        if let Some(store) = inspect_vm_store_dir(
            &candidate,
            &canonical_vms,
            asked_id,
            entry,
            machine_id,
            all_entries,
            true,
        )? {
            return Ok(store);
        }
    }

    let name_key = entry.target.name.as_str();
    if name_key != id_key && is_safe_path_segment(name_key) {
        let candidate = vms_dir.join(name_key);
        if let Some(store) = inspect_vm_store_dir(
            &candidate,
            &canonical_vms,
            asked_id,
            entry,
            machine_id,
            all_entries,
            false,
        )? {
            return Ok(store);
        }
    }

    // Fallback for a renamed VM whose Lens store directory still uses its previous name
    // while explicitly binding this exact Guesthouse machine id via `vm_id` / `machine_id`.
    if let Some(store) = find_store_by_bound_vm_id(
        &vms_dir,
        &canonical_vms,
        asked_id,
        entry,
        machine_id,
        deadline,
    )? {
        return Ok(store);
    }

    Err(BackendError::Forbidden(format!(
        "Lens recording is not enabled for target '{asked_id}' (off by default)"
    )))
}

pub(super) fn verify_runs_dir(runs_dir: &Path, canonical_vm_dir: &Path) -> BackendResult<PathBuf> {
    match ensure_real_dir(runs_dir) {
        Ok(_) => {}
        Err(StoreIoError::NotFound) => {
            return Err(BackendError::NotFound("no Lens runs found".into()));
        }
        Err(StoreIoError::Symlink) => {
            return Err(BackendError::Forbidden(
                "Lens runs directory must not be a symlink".into(),
            ));
        }
        Err(StoreIoError::NotDir | StoreIoError::Io) => {
            return Err(BackendError::Provider(
                "Lens runs directory is not accessible".into(),
            ));
        }
    }
    let canonical_runs = std::fs::canonicalize(runs_dir)
        .map_err(|_| BackendError::Provider("Lens runs directory is not accessible".into()))?;
    if !canonical_runs.starts_with(canonical_vm_dir) {
        return Err(BackendError::Forbidden(
            "Lens runs directory escapes VM store directory".into(),
        ));
    }
    Ok(canonical_runs)
}

pub(super) fn map_run_error(
    res: Result<ResolvedRun, RunError>,
    run_id: &str,
    asked_id: &str,
) -> BackendResult<ResolvedRun> {
    match res {
        Ok(r) => Ok(r),
        Err(RunError::Foreign(msg)) => Err(BackendError::Forbidden(msg)),
        Err(RunError::Unbound(msg)) => Err(BackendError::Conflict(msg)),
        Err(RunError::Invalid(msg)) => Err(BackendError::Provider(msg)),
        Err(RunError::MissingEvents) => Err(BackendError::NotFound(format!(
            "Lens run '{run_id}' has no events.jsonl for target '{asked_id}'"
        ))),
        Err(RunError::Symlink(msg)) => Err(BackendError::Forbidden(msg)),
    }
}

pub(super) fn store_has_bound_or_empty_runs(store: &ResolvedVmStore) -> bool {
    let runs_dir = store.vm_dir.join("runs");
    let canonical_runs = match verify_runs_dir(&runs_dir, &store.canonical_vm_dir) {
        Ok(c) => c,
        Err(BackendError::NotFound(_)) => return true,
        Err(_) => return false,
    };
    let Ok(entries) = std::fs::read_dir(&runs_dir) else {
        return false;
    };
    let mut saw_any_entry = false;
    for (idx, item) in entries.flatten().enumerate() {
        if idx >= MAX_RUN_SCAN_ENTRIES {
            return false;
        }
        saw_any_entry = true;
        let Some(name) = item.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if validate_lens_run_id(&name).is_err() {
            continue;
        }
        let path = item.path();
        if load_and_verify_run(&path, &canonical_runs, &name, store, &store.target_id).is_ok() {
            return true;
        }
    }
    !saw_any_entry
}

pub(super) fn resolve_run_sync(
    store: &ResolvedVmStore,
    requested_run_id: Option<&str>,
    asked_id: &str,
    existing_bindings: &HashMap<PathBuf, String>,
    max_scan_entries: usize,
    deadline: Instant,
) -> BackendResult<ResolvedRun> {
    let runs_dir = store.vm_dir.join("runs");
    let canonical_runs = match verify_runs_dir(&runs_dir, &store.canonical_vm_dir) {
        Ok(c) => c,
        Err(BackendError::NotFound(_)) => {
            return Err(BackendError::NotFound(format!(
                "no Lens runs found for target '{asked_id}'"
            )));
        }
        Err(other) => return Err(other),
    };

    if let Some(run_id) = requested_run_id {
        validate_lens_run_id(run_id)?;
        let run_dir = runs_dir.join(run_id);
        match std::fs::symlink_metadata(&run_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(BackendError::Forbidden(
                    "Lens run directory must not be a symlink".into(),
                ));
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(BackendError::NotFound(format!(
                    "Lens run '{run_id}' not found for target '{asked_id}'"
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(BackendError::NotFound(format!(
                    "Lens run '{run_id}' not found for target '{asked_id}'"
                )));
            }
            Err(_) => {
                return Err(BackendError::Provider(
                    "Lens run directory is not accessible".into(),
                ));
            }
            Ok(_) => {}
        }
        let resolved = map_run_error(
            load_and_verify_run(&run_dir, &canonical_runs, run_id, store, asked_id),
            run_id,
            asked_id,
        )?;
        if let Some(bound_vm) = existing_bindings.get(&resolved.canonical_run_dir)
            && bound_vm != &store.machine_id
        {
            return Err(BackendError::Conflict(format!(
                "Lens run belongs to a different VM instance; target '{asked_id}' has changed"
            )));
        }
        return Ok(resolved);
    }

    // Latest valid bound run for this VM. Fails closed rather than silently truncating if the
    // unsorted directory exceeds `max_scan_entries`.
    let entries = std::fs::read_dir(&runs_dir)
        .map_err(|_| BackendError::Provider("failed to list Lens runs directory".into()))?;
    let mut best: Option<(RunSortKey, ResolvedRun)> = None;
    let mut saw_foreign_or_unbound = false;
    let mut saw_symlink = false;
    let mut saw_invalid = false;
    let mut scanned = 0usize;

    for item in entries.flatten() {
        if Instant::now() >= deadline {
            return Err(BackendError::Timeout("lens run scan timed out".into()));
        }
        scanned += 1;
        if scanned > max_scan_entries {
            return Err(BackendError::Conflict(format!(
                "Lens runs directory for target '{asked_id}' exceeds the {max_scan_entries}-run scan limit; specify an explicit run_id"
            )));
        }
        let Some(name) = item.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if validate_lens_run_id(&name).is_err() {
            continue;
        }
        let path = item.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            saw_symlink = true;
            continue;
        }
        if !meta.file_type().is_dir() {
            continue;
        }
        let resolved = match load_and_verify_run(&path, &canonical_runs, &name, store, asked_id) {
            Ok(r) => r,
            Err(RunError::Foreign(_) | RunError::Unbound(_)) => {
                saw_foreign_or_unbound = true;
                continue;
            }
            Err(RunError::Symlink(_)) => {
                saw_symlink = true;
                continue;
            }
            Err(RunError::Invalid(_) | RunError::MissingEvents) => {
                saw_invalid = true;
                continue;
            }
        };
        if let Some(bound_vm) = existing_bindings.get(&resolved.canonical_run_dir)
            && bound_vm != &store.machine_id
        {
            saw_foreign_or_unbound = true;
            continue;
        }
        let key = RunSortKey {
            started_ts_ns: resolved.started_ts_ns,
            run_id: resolved.run_id.clone(),
        };
        if best.as_ref().is_none_or(|(best_key, _)| key > *best_key) {
            best = Some((key, resolved));
        }
    }

    if let Some((_, run)) = best {
        return Ok(run);
    }
    if saw_symlink {
        return Err(BackendError::Forbidden(
            "Lens run entries must not contain symlinks".into(),
        ));
    }
    if saw_foreign_or_unbound {
        return Err(BackendError::Conflict(format!(
            "Lens runs in store are unbound or belong to a different VM instance than target '{asked_id}'"
        )));
    }
    if saw_invalid {
        return Err(BackendError::Provider(format!(
            "no valid Lens runs found for target '{asked_id}'"
        )));
    }
    Err(BackendError::NotFound(format!(
        "no Lens runs found for target '{asked_id}'"
    )))
}

pub(super) fn is_safe_path_segment(seg: &str) -> bool {
    if seg.is_empty() || seg.len() > 128 || seg == "." || seg == ".." {
        return false;
    }
    if seg.contains('/') || seg.contains('\\') || seg.contains('\0') {
        return false;
    }
    let bytes = seg.as_bytes();
    !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

fn ensure_real_dir(path: &Path) -> Result<PathBuf, StoreIoError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            StoreIoError::NotFound
        } else {
            StoreIoError::Io
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(StoreIoError::Symlink);
    }
    if !meta.file_type().is_dir() {
        return Err(StoreIoError::NotDir);
    }
    Ok(path.to_path_buf())
}

pub(super) fn read_bounded_regular_file(
    path: &Path,
    canonical_parent: &Path,
    limit: usize,
) -> Result<(Vec<u8>, FileIdentity), FileReadError> {
    let lmeta = std::fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            FileReadError::NotFound
        } else {
            FileReadError::Io
        }
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(FileReadError::Symlink);
    }
    if !lmeta.file_type().is_file() {
        return Err(FileReadError::NotFile);
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| FileReadError::Io)?;
    if !canonical.starts_with(canonical_parent) {
        return Err(FileReadError::EscapesRoot);
    }
    let file = File::open(path).map_err(|_| FileReadError::Io)?;
    let fmeta = file.metadata().map_err(|_| FileReadError::Io)?;
    if !fmeta.file_type().is_file() {
        return Err(FileReadError::NotFile);
    }
    let f_id = FileIdentity::from_metadata(&fmeta);
    #[cfg(unix)]
    {
        let l_id = FileIdentity::from_metadata(&lmeta);
        if l_id != f_id {
            return Err(FileReadError::Symlink);
        }
    }
    if fmeta.len() > limit as u64 {
        return Err(FileReadError::TooLarge);
    }
    let mut buf = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| FileReadError::Io)?;
    if buf.len() > limit {
        return Err(FileReadError::TooLarge);
    }
    Ok((buf, f_id))
}

fn open_and_pin_regular_file(
    path: &Path,
    canonical_parent: &Path,
    max_bytes: u64,
) -> Result<(File, PathBuf, FileIdentity), FileReadError> {
    let lmeta = std::fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            FileReadError::NotFound
        } else {
            FileReadError::Io
        }
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(FileReadError::Symlink);
    }
    if !lmeta.file_type().is_file() {
        return Err(FileReadError::NotFile);
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| FileReadError::Io)?;
    if !canonical.starts_with(canonical_parent) {
        return Err(FileReadError::EscapesRoot);
    }
    let file = File::open(path).map_err(|_| FileReadError::Io)?;
    let fmeta = file.metadata().map_err(|_| FileReadError::Io)?;
    if !fmeta.file_type().is_file() {
        return Err(FileReadError::NotFile);
    }
    let f_id = FileIdentity::from_metadata(&fmeta);
    #[cfg(unix)]
    {
        let l_id = FileIdentity::from_metadata(&lmeta);
        if l_id != f_id {
            return Err(FileReadError::Symlink);
        }
    }
    if fmeta.len() > max_bytes {
        return Err(FileReadError::TooLarge);
    }
    Ok((file, canonical, f_id))
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(path)
    }
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
}

fn set_readonly_owner(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))
    }
    #[cfg(not(unix))]
    {
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(path, perms)
    }
}

fn copy_fd_bounded_with_deadline(
    src: &mut File,
    dst: &mut File,
    max_bytes: u64,
    deadline: Instant,
) -> BackendResult<u64> {
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        if Instant::now() >= deadline {
            return Err(BackendError::Timeout("lens staging timed out".into()));
        }
        let n = src
            .read(&mut buf)
            .map_err(|_| BackendError::Provider("failed to read verified Lens file".into()))?;
        if n == 0 {
            break;
        }
        copied = copied.saturating_add(n as u64);
        if copied > max_bytes {
            return Err(BackendError::Provider(
                "Lens file exceeds maximum supported size".into(),
            ));
        }
        dst.write_all(&buf[..n])
            .map_err(|_| BackendError::Provider("failed to stage Lens file".into()))?;
    }
    dst.flush()
        .map_err(|_| BackendError::Provider("failed to flush staged Lens file".into()))?;
    Ok(copied)
}

/// Streams the already-opened, verified `events.jsonl` FD, verified `run.json` bytes, and (for
/// `report`) verified regular artifact files for the requested `event_id` into a process-private
/// `0700` directory so the `lens` CLI never reads from mutable store paths directly.
pub(super) fn stage_verified_run(
    run: &mut ResolvedRun,
    for_report_event_id: Option<&str>,
    deadline: Instant,
) -> BackendResult<StagedRunDir> {
    let base = std::env::temp_dir();
    let root = base.join(format!("ruxn-lens-{}", uuid::Uuid::new_v4()));
    create_private_dir(&root)
        .map_err(|_| BackendError::Provider("failed to create private Lens staging dir".into()))?;
    let mut staged = StagedRunDir {
        events_path: root.join("events.jsonl"),
        artifacts_dir: None,
        root,
    };

    // 1. Stage `run.json` from already-verified bytes.
    {
        let run_json_dst = staged.root.join("run.json");
        let mut f = create_private_file(&run_json_dst)
            .map_err(|_| BackendError::Provider("failed to create staged run.json".into()))?;
        f.write_all(&run.run_json_bytes)
            .and_then(|_| f.flush())
            .map_err(|_| BackendError::Provider("failed to write staged run.json".into()))?;
        let _ = set_readonly_owner(&run_json_dst);
    }

    // 2. Stage `events.jsonl` directly from the already-opened verified FD.
    {
        let mut dst = create_private_file(&staged.events_path)
            .map_err(|_| BackendError::Provider("failed to create staged events.jsonl".into()))?;
        copy_fd_bounded_with_deadline(
            &mut run.pinned_events_file,
            &mut dst,
            MAX_EVENTS_FILE_BYTES,
            deadline,
        )?;
        let _ = set_readonly_owner(&staged.events_path);
    }

    // 3. For `report`, stage verified regular files under `artifacts/<event_id>/` (if present).
    if let Some(event_id) = for_report_event_id
        && is_safe_path_segment(event_id)
    {
        let artifacts_root = run.run_dir.join("artifacts");
        let artifacts_present = match ensure_real_dir(&artifacts_root) {
            Ok(_) => true,
            Err(StoreIoError::NotFound) => false,
            Err(StoreIoError::Symlink | StoreIoError::NotDir) => {
                return Err(BackendError::Forbidden(
                    "Lens artifacts directory must be a regular directory".into(),
                ));
            }
            Err(StoreIoError::Io) => {
                return Err(BackendError::Provider(
                    "Lens artifacts directory is inaccessible".into(),
                ));
            }
        };
        let src_ev_art = artifacts_root.join(event_id);
        if artifacts_present && let Ok(meta) = std::fs::symlink_metadata(&src_ev_art) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(BackendError::Forbidden(
                    "Lens event artifacts entry must be a regular directory".into(),
                ));
            }
            let canonical_ev_art = std::fs::canonicalize(&src_ev_art).map_err(|_| {
                BackendError::Provider("Lens event artifacts directory is inaccessible".into())
            })?;
            if !canonical_ev_art.starts_with(&run.canonical_run_dir) {
                return Err(BackendError::Forbidden(
                    "Lens event artifacts directory escapes run directory".into(),
                ));
            }
            let dst_art_root = staged.root.join("artifacts");
            let dst_ev_art = dst_art_root.join(event_id);
            create_private_dir(&dst_art_root).map_err(|_| {
                BackendError::Provider("failed to create staged artifacts dir".into())
            })?;
            create_private_dir(&dst_ev_art).map_err(|_| {
                BackendError::Provider("failed to create staged event artifacts dir".into())
            })?;
            staged.artifacts_dir = Some(dst_art_root);
            let entries = std::fs::read_dir(&src_ev_art).map_err(|_| {
                BackendError::Provider("failed to read Lens event artifacts dir".into())
            })?;
            let mut total_staged = 0u64;
            let mut count = 0usize;
            for item in entries.flatten() {
                if Instant::now() >= deadline {
                    return Err(BackendError::Timeout(
                        "lens artifact staging timed out".into(),
                    ));
                }
                count += 1;
                if count > MAX_STAGED_ARTIFACT_FILES {
                    break;
                }
                let Some(fname) = item.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if !is_safe_path_segment(&fname) {
                    continue;
                }
                let src_path = item.path();
                let remaining_cap = MAX_STAGED_ARTIFACT_BYTES.saturating_sub(total_staged);
                let (mut src_file, _, _) =
                    match open_and_pin_regular_file(&src_path, &canonical_ev_art, remaining_cap) {
                        Ok(res) => res,
                        Err(FileReadError::Symlink | FileReadError::EscapesRoot) => {
                            return Err(BackendError::Forbidden(
                                "Lens artifacts must not contain symlinks".into(),
                            ));
                        }
                        Err(FileReadError::TooLarge) => {
                            // Skip oversized raw dump blobs while preserving manifest metadata.
                            continue;
                        }
                        Err(
                            FileReadError::NotFile | FileReadError::NotFound | FileReadError::Io,
                        ) => {
                            continue;
                        }
                    };
                let dst_path = dst_ev_art.join(&fname);
                let mut dst_file = create_private_file(&dst_path).map_err(|_| {
                    BackendError::Provider("failed to create staged artifact file".into())
                })?;
                let written = copy_fd_bounded_with_deadline(
                    &mut src_file,
                    &mut dst_file,
                    remaining_cap,
                    deadline,
                )?;
                let _ = set_readonly_owner(&dst_path);
                total_staged = total_staged.saturating_add(written);
            }
        }
    }

    Ok(staged)
}

pub(super) fn verify_artifacts_tree_no_symlinks(
    run_dir: &Path,
    canonical_run_dir: &Path,
) -> Result<(), RunError> {
    let artifacts_dir = run_dir.join("artifacts");
    match std::fs::symlink_metadata(&artifacts_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(RunError::Symlink(
                "Lens artifacts directory must not be a symlink".into(),
            ));
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(RunError::Symlink(
                "Lens artifacts path must be a regular directory".into(),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            return Err(RunError::Invalid(
                "Lens artifacts directory is not accessible".into(),
            ));
        }
        Ok(_) => {}
    }
    let canonical_artifacts = std::fs::canonicalize(&artifacts_dir)
        .map_err(|_| RunError::Invalid("Lens artifacts directory is not accessible".into()))?;
    if !canonical_artifacts.starts_with(canonical_run_dir) {
        return Err(RunError::Symlink(
            "Lens artifacts directory escapes run directory".into(),
        ));
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(artifacts_dir, 0)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|_| RunError::Invalid("Lens artifacts directory is unreadable".into()))?;
        for item in entries {
            visited += 1;
            if visited > MAX_ARTIFACT_SCAN_ENTRIES {
                return Err(RunError::Invalid(
                    "Lens artifacts directory exceeds maximum entry limit".into(),
                ));
            }
            let entry =
                item.map_err(|_| RunError::Invalid("Lens artifacts entry is unreadable".into()))?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|_| RunError::Invalid("Lens artifacts entry is inaccessible".into()))?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(RunError::Symlink(
                    "Lens artifacts must not contain symlinks".into(),
                ));
            }
            let canonical = std::fs::canonicalize(&path)
                .map_err(|_| RunError::Invalid("Lens artifacts entry cannot be resolved".into()))?;
            if !canonical.starts_with(&canonical_artifacts) {
                return Err(RunError::Symlink(
                    "Lens artifacts entry escapes artifacts directory".into(),
                ));
            }
            if ft.is_dir() {
                if depth >= MAX_ARTIFACT_SCAN_DEPTH {
                    return Err(RunError::Invalid(
                        "Lens artifacts directory nesting exceeds limit".into(),
                    ));
                }
                stack.push((path, depth + 1));
            } else if !ft.is_file() {
                return Err(RunError::Symlink(
                    "Lens artifacts must contain only regular files and directories".into(),
                ));
            }
        }
    }
    Ok(())
}

fn inspect_vm_store_dir(
    candidate: &Path,
    canonical_vms: &Path,
    asked_id: &str,
    entry: &GuesthouseTargetEntry,
    machine_id: &str,
    all_entries: &[GuesthouseTargetEntry],
    keyed_by_id: bool,
) -> BackendResult<Option<ResolvedVmStore>> {
    match ensure_real_dir(candidate) {
        Ok(_) => {}
        Err(StoreIoError::NotFound) => return Ok(None),
        Err(StoreIoError::Symlink) => {
            return Err(BackendError::Forbidden(
                "Lens VM store directory must not be a symlink".into(),
            ));
        }
        Err(StoreIoError::NotDir | StoreIoError::Io) => {
            return Err(BackendError::Provider(
                "Lens VM store directory is not accessible".into(),
            ));
        }
    }
    let canonical_vm_dir = std::fs::canonicalize(candidate)
        .map_err(|_| BackendError::Provider("Lens VM store directory is not accessible".into()))?;
    if !canonical_vm_dir.starts_with(canonical_vms) {
        return Err(BackendError::Forbidden(
            "Lens VM store directory escapes store root".into(),
        ));
    }

    let config_path = candidate.join("config.json");
    let (raw, config_identity) =
        match read_bounded_regular_file(&config_path, &canonical_vm_dir, MAX_STORE_META_BYTES) {
            Ok(res) => res,
            Err(FileReadError::NotFound) => {
                return Err(BackendError::Forbidden(format!(
                    "Lens recording is not enabled for target '{asked_id}' (missing config.json)"
                )));
            }
            Err(FileReadError::Symlink | FileReadError::EscapesRoot) => {
                return Err(BackendError::Forbidden(
                    "Lens config.json must be a regular file inside the VM store".into(),
                ));
            }
            Err(FileReadError::NotFile | FileReadError::TooLarge | FileReadError::Io) => {
                return Err(BackendError::Provider(
                    "Lens config.json is unreadable or exceeds size limit".into(),
                ));
            }
        };
    let cfg: StoreVmConfig = serde_json::from_slice(&raw)
        .map_err(|_| BackendError::Provider("Lens config.json contains invalid JSON".into()))?;
    if let Some(ver) = cfg.schema_version
        && ver != LENS_SCHEMA_VERSION
    {
        return Err(BackendError::Provider(format!(
            "unsupported Lens config schema_version {ver}"
        )));
    }
    if !cfg.enabled {
        return Err(BackendError::Forbidden(format!(
            "Lens recording is disabled for target '{asked_id}' (off by default)"
        )));
    }
    let bound_id = cfg
        .vm_id
        .as_deref()
        .or(cfg.machine_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(cid) = bound_id else {
        return Err(BackendError::Conflict(format!(
            "Lens store for target '{asked_id}' has no vm_id binding; enable Lens with --vm-id so runs stay bound across VM switches"
        )));
    };
    if cid != machine_id {
        return Err(BackendError::Conflict(format!(
            "Lens store for target '{asked_id}' belongs to a different VM instance"
        )));
    }

    if keyed_by_id {
        if cfg.vm.is_empty() || (cfg.vm != machine_id && cfg.vm != entry.target.name) {
            return Err(BackendError::Conflict(format!(
                "Lens config vm name does not match target '{asked_id}'"
            )));
        }
    } else if cfg.vm != entry.target.name {
        return Err(BackendError::Conflict(format!(
            "Lens config vm name does not match target '{asked_id}'"
        )));
    }
    let _ = all_entries;

    Ok(Some(ResolvedVmStore {
        vm_dir: candidate.to_path_buf(),
        canonical_vm_dir,
        store_vm: cfg.vm,
        target_id: entry.target.id.clone(),
        machine_id: machine_id.to_owned(),
        config_identity,
    }))
}

fn find_store_by_bound_vm_id(
    vms_dir: &Path,
    canonical_vms: &Path,
    asked_id: &str,
    entry: &GuesthouseTargetEntry,
    machine_id: &str,
    deadline: Option<Instant>,
) -> BackendResult<Option<ResolvedVmStore>> {
    let Ok(entries) = std::fs::read_dir(vms_dir) else {
        return Ok(None);
    };
    let mut matched: Option<(ResolvedVmStore, bool)> = None;
    let mut scanned = 0usize;
    for item in entries.flatten() {
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(BackendError::Timeout("lens store lookup timed out".into()));
        }
        scanned += 1;
        if scanned > MAX_VM_STORE_SCAN_DIRS {
            return Err(BackendError::Conflict(format!(
                "Lens vms store directory exceeds the {MAX_VM_STORE_SCAN_DIRS}-VM scan limit"
            )));
        }
        let Some(dir_name) = item.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !is_safe_path_segment(&dir_name) {
            continue;
        }
        let path = item.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let Ok(canonical_vm_dir) = std::fs::canonicalize(&path) else {
            continue;
        };
        if !canonical_vm_dir.starts_with(canonical_vms) {
            continue;
        }
        let Ok((raw, config_identity)) = read_bounded_regular_file(
            &path.join("config.json"),
            &canonical_vm_dir,
            MAX_STORE_META_BYTES,
        ) else {
            continue;
        };
        let Ok(cfg) = serde_json::from_slice::<StoreVmConfig>(&raw) else {
            continue;
        };
        if let Some(ver) = cfg.schema_version
            && ver != LENS_SCHEMA_VERSION
        {
            continue;
        }
        let bound_id = cfg
            .vm_id
            .as_deref()
            .or(cfg.machine_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if bound_id != Some(machine_id) {
            continue;
        }
        if cfg.vm != dir_name {
            continue;
        }
        let store = ResolvedVmStore {
            vm_dir: path,
            canonical_vm_dir,
            store_vm: cfg.vm,
            target_id: entry.target.id.clone(),
            machine_id: machine_id.to_owned(),
            config_identity,
        };
        if matched.is_some() {
            return Err(BackendError::Conflict(format!(
                "multiple Lens store entries are bound to target '{asked_id}'"
            )));
        }
        matched = Some((store, cfg.enabled));
    }
    match matched {
        Some((store, true)) => Ok(Some(store)),
        Some((_, false)) => Err(BackendError::Forbidden(format!(
            "Lens recording is disabled for target '{asked_id}' (off by default)"
        ))),
        None => Ok(None),
    }
}

pub(super) fn load_and_verify_run(
    run_dir: &Path,
    canonical_runs: &Path,
    expected_run_id: &str,
    store: &ResolvedVmStore,
    asked_id: &str,
) -> Result<ResolvedRun, RunError> {
    let lmeta_dir = std::fs::symlink_metadata(run_dir).map_err(|_| {
        RunError::Invalid(format!(
            "Lens run '{expected_run_id}' directory is inaccessible"
        ))
    })?;
    if lmeta_dir.file_type().is_symlink() || !lmeta_dir.file_type().is_dir() {
        return Err(RunError::Symlink(
            "Lens run directory must be a regular directory".into(),
        ));
    }
    let canonical_run_dir = std::fs::canonicalize(run_dir)
        .map_err(|_| RunError::Invalid("Lens run directory is not accessible".into()))?;
    if !canonical_run_dir.starts_with(canonical_runs) {
        return Err(RunError::Symlink(
            "Lens run directory escapes VM runs root".into(),
        ));
    }

    let run_json_path = run_dir.join("run.json");
    let (raw, _run_json_identity) =
        match read_bounded_regular_file(&run_json_path, &canonical_run_dir, MAX_STORE_META_BYTES) {
            Ok(res) => res,
            Err(FileReadError::NotFound) => {
                return Err(RunError::Invalid(format!(
                    "Lens run '{expected_run_id}' is missing run.json metadata"
                )));
            }
            Err(FileReadError::Symlink | FileReadError::EscapesRoot) => {
                return Err(RunError::Symlink(
                    "Lens run.json must be a regular file inside the run directory".into(),
                ));
            }
            Err(FileReadError::NotFile | FileReadError::TooLarge | FileReadError::Io) => {
                return Err(RunError::Invalid(format!(
                    "Lens run '{expected_run_id}' metadata is unreadable"
                )));
            }
        };
    let meta: StoreRunMeta = serde_json::from_slice(&raw).map_err(|_| {
        RunError::Invalid(format!("Lens run '{expected_run_id}' has invalid run.json"))
    })?;
    if let Some(ver) = meta.schema_version
        && ver != LENS_SCHEMA_VERSION
    {
        return Err(RunError::Invalid(format!(
            "unsupported Lens run schema_version {ver}"
        )));
    }
    if meta.run_id != expected_run_id {
        return Err(RunError::Foreign(format!(
            "Lens run '{expected_run_id}' metadata run_id mismatch"
        )));
    }
    if meta.vm != store.store_vm {
        return Err(RunError::Foreign(format!(
            "Lens run '{expected_run_id}' does not belong to target '{asked_id}'"
        )));
    }
    let run_bound_id = meta
        .vm_id
        .as_deref()
        .or(meta.machine_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(rid_vm) = run_bound_id else {
        return Err(RunError::Unbound(format!(
            "Lens run '{expected_run_id}' has no vm_id binding; refusing unbound run"
        )));
    };
    if rid_vm != store.machine_id {
        return Err(RunError::Foreign(format!(
            "Lens run '{expected_run_id}' belongs to a different VM instance than target '{asked_id}'"
        )));
    }

    let events_path = run_dir.join("events.jsonl");
    let (pinned_events_file, canonical_events_path, events_identity) =
        match open_and_pin_regular_file(&events_path, &canonical_run_dir, MAX_EVENTS_FILE_BYTES) {
            Ok(res) => res,
            Err(FileReadError::NotFound) => return Err(RunError::MissingEvents),
            Err(FileReadError::Symlink | FileReadError::EscapesRoot) => {
                return Err(RunError::Symlink(
                    "Lens events.jsonl must be a regular file inside its run directory".into(),
                ));
            }
            Err(FileReadError::TooLarge) => {
                return Err(RunError::Invalid(
                    "Lens events.jsonl exceeds maximum supported file size".into(),
                ));
            }
            Err(FileReadError::NotFile | FileReadError::Io) => {
                return Err(RunError::Invalid(
                    "Lens events.jsonl must be a readable regular file".into(),
                ));
            }
        };

    // Ensure `artifacts/` (which `lens report` reads relative to `events.jsonl`) has no symlinks.
    verify_artifacts_tree_no_symlinks(run_dir, &canonical_run_dir)?;

    Ok(ResolvedRun {
        run_id: meta.run_id,
        started_ts_ns: meta.started_ts_ns,
        run_dir: run_dir.to_path_buf(),
        canonical_run_dir,
        events_path,
        canonical_events_path,
        events_identity,
        run_json_bytes: raw,
        pinned_events_file,
    })
}
