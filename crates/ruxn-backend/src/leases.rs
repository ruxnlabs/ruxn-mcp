//! The copies whose time runs, each in a file of its own, so that they go when their time is up
//! whether or not the process that made them is still there.
//!
//! A copy is known by its lease: a random word that Guesthouse keeps with it for as long as nobody
//! has made it a machine to keep, and that it asks for before it turns the copy off or removes it.
//! The file is written before the copy is made, and goes only once the copy is gone or its lease is.
//!
//! One `ruxn-mcp` runs for each client, all with the same files. Whichever sees first that a time is
//! up has the file locked while it removes the copy, and the others leave it alone.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{BackendError, BackendResult};

/// How long a copy that could not be removed is left before it is tried again, which is twice as long
/// each time, up to the longest.
const TRY_AGAIN: Duration = Duration::from_secs(60);
const LONGEST_WAIT: Duration = Duration::from_secs(60 * 60);
/// How long making a copy may take, on top of its own time: nobody removes it sooner unless whoever
/// had it made has seen it finished.
const MAKING: Duration = Duration::from_secs(60 * 60);
/// How long after that a copy that nobody has seen is still looked for.
const GIVE_UP: Duration = Duration::from_secs(24 * 60 * 60);
const ENDING: &str = "json";

/// One copy whose time runs, as its file has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Lease {
    pub token: String,
    /// The copy's id, or none until `guesthouse-vm` has said it.
    pub id: Option<String>,
    /// What the copy was to be called, to find it by if its id was never heard.
    pub name: String,
    /// When its time is up, in seconds since 1970.
    until: u64,
    /// The folder of the machines it is one of. Another process can have a `guesthouse-vm` with other
    /// machines, which knows nothing of this one.
    pub machines: PathBuf,
    /// Which folder that was. A drive that is not mounted leaves an empty one of the same name.
    #[serde(default)]
    storage: Option<FolderMark>,
}

impl Lease {
    /// Whether it can be taken that the copy was never made, once it isn't there.
    pub fn is_given_up(&self) -> bool {
        self.id.is_none() && self.is_long_over()
    }

    /// Whether this is from before `storage` was noted, so that no look can ever tell that the copy
    /// is gone.
    pub fn never_tells(&self) -> bool {
        self.storage.is_none() && self.is_long_over()
    }

    fn is_long_over(&self) -> bool {
        now() >= self.until.saturating_add(GIVE_UP.as_secs())
    }

    /// Whether the folder of the machines is the one there was when the copy was made. Only then is
    /// a copy that isn't in it gone.
    pub fn storage_is_here(&self) -> bool {
        self.storage.is_some() && FolderMark::of(&self.machines) == self.storage
    }
}

/// A folder, whatever has its name: its number on its drive, and when it was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FolderMark {
    inode: u64,
    /// In nanoseconds since 1970, where the drive knows that.
    born: Option<u64>,
    /// The drive's number where it doesn't. Some drives have another after each boot.
    device: Option<u64>,
}

impl FolderMark {
    #[cfg(unix)]
    fn of(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let found = fs::metadata(path).ok().filter(fs::Metadata::is_dir)?;
        let born = found
            .created()
            .ok()
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok());
        let born = born.and_then(|since| u64::try_from(since.as_nanos()).ok());
        Some(Self {
            inode: found.ino(),
            born,
            device: born.is_none().then_some(found.dev()),
        })
    }

    #[cfg(not(unix))]
    fn of(_: &Path) -> Option<Self> {
        None
    }
}

/// A copy whose time is up, that no other process removes while this is kept.
pub(crate) struct Claim {
    pub lease: Lease,
    path: PathBuf,
    lock: File,
}

impl Drop for Claim {
    /// A program that is just being started has a copy of every open file until it runs.
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

#[derive(Debug, Clone, Copy)]
struct PutOff {
    until: Instant,
    wait: Duration,
}

#[derive(Debug, Default)]
pub(crate) struct Leases {
    /// None keeps nothing.
    folder: Option<PathBuf>,
    /// By file, when one that could not be removed, or makes no sense, is looked at again.
    again: Mutex<HashMap<PathBuf, PutOff>>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A lease for a copy, which no other has.
pub(crate) fn new_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn too_long() -> BackendError {
    BackendError::InvalidInput("ttl_seconds is too long".into())
}

impl Leases {
    pub fn new(folder: Option<PathBuf>) -> Self {
        Self {
            folder,
            again: Mutex::default(),
        }
    }

    /// Notes a copy that is about to be made in the folder `machines`. Nothing may be made if this
    /// fails.
    pub fn begin(&self, name: &str, machines: &Path, ttl: u64) -> BackendResult<Lease> {
        let until = now()
            .checked_add(ttl)
            .and_then(|until| until.checked_add(MAKING.as_secs()))
            .ok_or_else(too_long)?;
        let lease = Lease {
            token: new_token(),
            id: None,
            name: name.to_owned(),
            until,
            machines: machines.to_owned(),
            storage: FolderMark::of(machines),
        };
        if lease.storage.is_none() {
            tracing::warn!("{} could not be looked at", machines.display());
            return Err(BackendError::Provider(
                "ttl_seconds can't be kept: the folder of the machines could not be looked at, so \
                 nothing was copied"
                    .into(),
            ));
        }
        self.write(&lease).map_err(|why| {
            tracing::warn!("a copy's time could not be noted: {why}");
            BackendError::Provider(
                "ttl_seconds can't be kept: ruxn-mcp could not write to its state folder, so \
                 nothing was copied"
                    .into(),
            )
        })?;
        Ok(lease)
    }

    /// Notes the id of the copy, whose time runs from now on.
    pub fn made(&self, lease: Lease, id: &str, ttl: u64) {
        let lease = Lease {
            id: Some(id.to_owned()),
            until: now().saturating_add(ttl),
            ..lease
        };
        if let Err(why) = self.write(&lease) {
            // Its first note is there still, by which it is found and removed later.
            tracing::warn!("the time of the copy '{id}' could not be noted: {why}");
        }
    }

    pub fn forget(&self, token: &str) {
        let Some(path) = self.path(token) else {
            return;
        };
        if let Err(why) = fs::remove_file(&path)
            && why.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!("{} could not be deleted: {why}", path.display());
        }
        self.again().remove(&path);
    }

    /// All the files there are, whatever is in them.
    pub fn paths(&self) -> Vec<PathBuf> {
        let Some(folder) = &self.folder else {
            return Vec::new();
        };
        let entries = match fs::read_dir(folder) {
            Ok(entries) => entries,
            Err(why) => {
                if why.kind() != io::ErrorKind::NotFound {
                    tracing::warn!("{} could not be read: {why}", folder.display());
                }
                return Vec::new();
            }
        };
        let paths = entries.flatten().map(|entry| entry.path());
        paths
            .filter(|path| path.extension().is_some_and(|ending| ending == ENDING))
            .collect()
    }

    /// The copy of this file, if its time is up and nobody else is at it.
    pub fn claim(&self, path: &Path) -> Option<Claim> {
        if self.is_put_off(path) {
            return None;
        }
        // Another process can have deleted it by now.
        let text = fs::read_to_string(path).ok()?;
        let lease: Lease = match serde_json::from_str(&text) {
            Ok(lease) => lease,
            Err(why) => {
                tracing::warn!("{} makes no sense: {why}", path.display());
                self.wait_with(path);
                return None;
            }
        };
        if lease.until > now() {
            return None;
        }
        let lock = OpenOptions::new().read(true).write(true).open(path).ok()?;
        match lock.try_lock() {
            Err(TryLockError::WouldBlock) => return None,
            // A folder on a drive without locks. Guesthouse has one of its own on the machine.
            Ok(()) | Err(TryLockError::Error(_)) => {}
        }
        // Whoever had it until now can have removed the copy.
        (fs::read_to_string(path).ok()? == text).then(|| Claim {
            lease,
            path: path.to_owned(),
            lock,
        })
    }

    /// Forgets a copy that is gone, or that somebody keeps.
    pub fn done(&self, claim: Claim) {
        if let Err(why) = fs::remove_file(&claim.path) {
            tracing::warn!("{} could not be deleted: {why}", claim.path.display());
        }
        self.again().remove(&claim.path);
    }

    pub fn put_off(&self, claim: &Claim) {
        self.wait_with(&claim.path);
    }

    fn wait_with(&self, path: &Path) {
        let mut again = self.again();
        let wait = again
            .get(path)
            .map_or(TRY_AGAIN, |before| (before.wait * 2).min(LONGEST_WAIT));
        let until = Instant::now() + wait;
        again.insert(path.to_owned(), PutOff { until, wait });
    }

    fn is_put_off(&self, path: &Path) -> bool {
        self.again()
            .get(path)
            .is_some_and(|put_off| put_off.until > Instant::now())
    }

    fn again(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, PutOff>> {
        self.again.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, token: &str) -> Option<PathBuf> {
        Some(self.folder.as_ref()?.join(format!("{token}.{ENDING}")))
    }

    /// In one step, and on the drive before it returns.
    fn write(&self, lease: &Lease) -> io::Result<()> {
        let path = self
            .path(&lease.token)
            .ok_or_else(|| io::Error::other("there is no state folder"))?;
        let folder = path.parent().unwrap_or(Path::new("."));
        make_private_folder(folder)?;
        let new = path.with_extension("new");
        let written = private_file(&new).and_then(|mut file| {
            file.write_all(serde_json::to_string(lease)?.as_bytes())?;
            file.sync_all()?;
            fs::rename(&new, &path)
        });
        if written.is_err() {
            let _ = fs::remove_file(&new);
        }
        written?;
        // Only a file can be synced everywhere.
        #[cfg(unix)]
        File::open(folder)?.sync_all()?;
        Ok(())
    }
}

fn make_private_folder(folder: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(folder)
}

fn private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Where the notes of copies are, in the state folder of `ruxn-mcp`.
pub(crate) fn default_folder() -> Option<PathBuf> {
    let set = |name: &str| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let home = || set("HOME").or_else(|| set("USERPROFILE"));
    let state = if cfg!(target_os = "macos") {
        home()?.join("Library/Application Support")
    } else if cfg!(windows) {
        set("LOCALAPPDATA").or_else(home)?
    } else {
        set("XDG_STATE_HOME").or_else(|| Some(home()?.join(".local/state")))?
    };
    Some(state.join("ruxn-mcp/copies"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn leases(dir: &tempfile::TempDir) -> Leases {
        Leases::new(Some(dir.path().join("state/copies")))
    }

    fn due(leases: &Leases) -> Vec<Claim> {
        let paths = leases.paths();
        paths.iter().filter_map(|path| leases.claim(path)).collect()
    }

    #[test]
    fn a_note_is_for_its_user_alone_and_outlives_whoever_wrote_it() {
        let dir = tempfile::tempdir().unwrap();
        let first = leases(&dir);
        let lease = first.begin("Test", dir.path(), 5).unwrap();
        assert_eq!(lease.token.len(), 32);
        assert!(due(&first).is_empty(), "nobody has seen the copy yet");
        first.made(lease.clone(), "test", 0);
        drop(first);
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let next = leases(&dir);
        let paths = next.paths();
        assert_eq!((paths.len(), mode(&paths[0])), (1, 0o600));
        assert_eq!(mode(paths[0].parent().unwrap()), 0o700);
        let claim = due(&next).pop().unwrap();
        assert_eq!(claim.lease.id.as_deref(), Some("test"));
        assert_eq!(claim.lease.token, lease.token);
        next.done(claim);
        assert!(next.paths().is_empty());
    }

    #[test]
    fn one_process_at_a_time_has_a_copy_and_none_after_it_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (leases(&dir), leases(&dir));
        let lease = first.begin("Test", dir.path(), 0).unwrap();
        first.made(lease, "test", 0);
        let claim = due(&first).pop().unwrap();
        assert!(due(&second).is_empty());
        drop(claim);
        let claim = due(&second).pop().unwrap();
        second.put_off(&claim);
        drop(claim);
        assert!(due(&second).is_empty(), "it waits a little");
        first.done(due(&first).pop().unwrap());
        assert!(due(&second).is_empty() && second.paths().is_empty());
    }

    #[test]
    fn a_note_that_makes_no_sense_stands_in_nobodys_way_and_stays() {
        let dir = tempfile::tempdir().unwrap();
        let first = leases(&dir);
        first.made(first.begin("Test", dir.path(), 0).unwrap(), "test", 0);
        fs::write(dir.path().join("state/copies/broken.json"), "{").unwrap();
        assert_eq!(due(&first).len(), 1);
        assert_eq!(first.paths().len(), 2);
    }

    #[test]
    fn what_fails_again_and_again_is_tried_less_and_less_often() {
        let dir = tempfile::tempdir().unwrap();
        let leases = leases(&dir);
        let path = Path::new("one");
        let waits: Vec<u64> = (0..8)
            .map(|_| {
                leases.wait_with(path);
                leases.again()[path].wait.as_secs() / 60
            })
            .collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert!(leases.is_put_off(path) && !leases.is_put_off(Path::new("other")));
    }

    /// Where the drive with the machines was, there is an empty folder now.
    #[test]
    fn a_folder_that_took_the_place_of_the_machines_is_not_theirs() {
        let dir = tempfile::tempdir().unwrap();
        let machines = dir.path().join("machines");
        fs::create_dir(&machines).unwrap();
        let mut lease = leases(&dir).begin("Test", &machines, 0).unwrap();
        fs::write(machines.join("another"), "").unwrap();
        assert!(lease.storage_is_here());
        fs::rename(&machines, dir.path().join("drive")).unwrap();
        assert!(!lease.storage_is_here());
        fs::create_dir(&machines).unwrap();
        assert!(!lease.storage_is_here());
        fs::remove_dir(&machines).unwrap();
        fs::rename(dir.path().join("drive"), &machines).unwrap();
        assert!(lease.storage_is_here());
        // A note from before that was noted, which nothing can be concluded from.
        (lease.storage, lease.id) = (None, Some("test".into()));
        assert!(!lease.storage_is_here() && !lease.never_tells());
        lease.until = 0;
        assert!(lease.never_tells() && !lease.is_given_up());
        leases(&dir)
            .begin("Test", &dir.path().join("nowhere"), 0)
            .unwrap_err();
    }

    #[test]
    fn without_a_place_for_the_note_nothing_is_begun() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("state"), "a file").unwrap();
        for leases in [leases(&dir), Leases::default()] {
            let refused = leases.begin("Test", dir.path(), 5).unwrap_err().to_string();
            assert!(refused.contains("nothing was copied"), "{refused}");
        }
        let far = leases(&dir)
            .begin("Test", dir.path(), u64::MAX)
            .unwrap_err();
        assert!(matches!(far, BackendError::InvalidInput(_)), "{far}");
    }
}
