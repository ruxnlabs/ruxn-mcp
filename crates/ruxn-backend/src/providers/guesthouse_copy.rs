//! Making a copy of a machine for the model, and taking it away again when its time is up.
//!
//! Two machines can have one name, and an id is given again once its machine is gone. So a copy is
//! known by the id `duplicate --json` gives for it, and nothing is ever done to a machine that was
//! only found by the name the copy was to have.
//!
//! A person can make a copy one to keep at any moment, so every throwaway has a lease, and is only
//! ever set, turned off and removed by that. Guesthouse looks whether the copy still has it and does
//! the work in one go, and ends the lease once somebody keeps the copy. It is also how Guesthouse
//! tells that a copy of a copy is this program's, which says nothing of who keeps the first one.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ruxn_api::{CreateTargetRequest, Target, validate_identifier};
use serde::Deserialize;

use crate::leases::{Lease, Leases, new_token};
use crate::providers::guesthouse::{
    CliFailure, GuesthouseProvider, IN_THE_LOG, ask_cli, ask_cli_within,
};
use crate::providers::guesthouse_parse::{
    GuesthouseTargetEntry, mcp_disabled_error, select_guesthouse_entry,
};
use crate::{BackendError, BackendResult};

const TOO_OLD: &str = "this guesthouse-vm is too old to make copies from here: it needs \
`guesthouse-vm duplicate --json --lease`, which says what the copy's id is and tells a copy that \
somebody keeps from one that may go. Nothing was copied. Update Guesthouse";

/// How long turning a copy off or removing it may take. A `guesthouse-vm` that hangs is ended then,
/// and what it was at is gone on with the next time.
const REMOVAL_LIMIT: Duration = Duration::from_secs(10 * 60);
/// How long the name of a copy is at most. Guesthouse adds a number to its id if another has that.
const MOST_OF_A_NAME: usize = 120;
/// How much of its original's name is in one that is made up here.
const MOST_OF_ITS_ORIGIN: usize = 80;
/// The longest name a folder can have, which a machine's id is.
const LONGEST_ID: usize = 255;

/// A copy `duplicate` has made.
pub struct Copy {
    pub id: String,
    /// What it is told by from another machine that has its id. An ordinary copy has none.
    lease: Option<String>,
}

/// What became of a copy that was to be removed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Gone {
    /// It is gone, or somebody keeps it.
    Yes,
    /// It was never heard that it was made, and it isn't there.
    NeverSeen,
    /// It is none of the machines that this `guesthouse-vm` has.
    Elsewhere,
}

/// What `show --json` says of a machine, as far as it matters here.
#[derive(Deserialize)]
struct Shown {
    folder: PathBuf,
    #[serde(default)]
    lease: Option<String>,
}

#[derive(Deserialize)]
struct Duplicated {
    copy_id: String,
}

/// Whether Guesthouse can have given this id to a machine. It can be longer than what the model may
/// say, as it comes from the machine's name.
fn is_id(id: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    (1..=LONGEST_ID).contains(&id.len()) && !id.starts_with('-') && id.bytes().all(plain)
}

/// A name nobody has, for a copy that was given none.
fn made_up_name(from: &str) -> String {
    let origin: String = from.chars().take(MOST_OF_ITS_ORIGIN).collect();
    format!("{origin}-{}", &uuid::Uuid::new_v4().to_string()[..8])
}

fn same_word(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

impl GuesthouseProvider {
    /// Makes the copy and says which machine it is. A machine that is off limits is not copied, and
    /// a name that already means a machine is refused, whether the model may know of that one or not.
    pub(crate) async fn duplicate(
        &self,
        req: &CreateTargetRequest,
        leases: &Leases,
    ) -> BackendResult<Copy> {
        self.require_cli()?;
        validate_identifier("from", &req.from)?;
        if let Some(name) = &req.name {
            validate_identifier("name", name)?;
            if name.len() > MOST_OF_A_NAME {
                return Err(BackendError::InvalidInput(format!(
                    "a copy's name can have {MOST_OF_A_NAME} characters at most"
                )));
            }
        }
        let sizes = [req.cores, req.ram_gib, req.vram_gib];
        if !req.throwaway && sizes.iter().any(Option::is_some) {
            return Err(BackendError::InvalidInput(
                "cores, ram_gib and vram_gib are only for a throwaway".into(),
            ));
        }
        if req.ttl_seconds.is_some() && !req.throwaway {
            return Err(BackendError::InvalidInput(
                "ttl_seconds is only for a throwaway".into(),
            ));
        }

        let before = self.list_all_targets().await?;
        let name = match &req.name {
            Some(name) => name.clone(),
            None => made_up_name(&req.from),
        };
        if before.iter().any(|m| means(m, &name)) {
            return Err(BackendError::Conflict(format!(
                "the name '{name}' is taken. Choose another, or leave it out"
            )));
        }
        let known: Vec<String> = before.iter().map(|m| m.target.id.clone()).collect();
        let source = select_guesthouse_entry(before, &req.from)?
            .ok_or_else(|| BackendError::NotFound(format!("target '{}' not found", req.from)))?;
        if !source.allow_mcp {
            return Err(mcp_disabled_error(&req.from));
        }

        // Before the copy, which would stay for ever if this process ended while it is made.
        let lease = match req.ttl_seconds {
            Some(ttl) => {
                let folder = self.show(&source.target.id).await?.folder;
                let machines = folder.parent().unwrap_or(&folder);
                Some((leases.begin(&name, machines, ttl)?, ttl))
            }
            None => None,
        };
        let token = match &lease {
            Some((lease, _)) => Some(lease.token.clone()),
            None => req.throwaway.then(new_token),
        };
        let made = self
            .make(&source.target.id, &name, req, token.as_deref())
            .await;
        let made = made.map(|id| id.filter(|id| !known.contains(id)));
        match (made, lease) {
            (Ok(Some(id)), lease) => {
                if let Some((lease, ttl)) = lease {
                    leases.made(lease, &id, ttl);
                }
                Ok(Copy { id, lease: token })
            }
            // If it is there, its note finds it later by its lease.
            (Ok(None), _) => Err(BackendError::Provider(
                "guesthouse-vm did not say which machine the copy is, so nothing more was done"
                    .into(),
            )),
            (Err(failure), lease) => {
                if let Some((lease, _)) = lease {
                    self.settle(&failure, &lease, leases).await;
                }
                Err(not_copied(&failure, req))
            }
        }
    }

    /// The copy's id, or none if the program didn't say it.
    async fn make(
        &self,
        source: &str,
        name: &str,
        req: &CreateTargetRequest,
        lease: Option<&str>,
    ) -> Result<Option<String>, CliFailure> {
        let bin = self.vm_bin.as_deref().unwrap_or("guesthouse-vm".as_ref());
        let mut args = vec!["duplicate", source, "--name", name];
        if req.throwaway {
            args.push("--throwaway");
        }
        if req.delete_on_stop {
            args.push("--delete-when-stopped");
        }
        if let Some(lease) = lease {
            args.extend(["--lease", lease]);
        }
        args.push("--json");
        let said = ask_cli(bin, &args).await?;
        let id = serde_json::from_str::<Duplicated>(said.trim()).map(|said| said.copy_id);
        Ok(id.ok().filter(|id| is_id(id)))
    }

    /// Forgets a copy that failed, if it is certain that there is none. A program that was ended may
    /// have left its task at work on one.
    async fn settle(&self, failure: &CliFailure, lease: &Lease, leases: &Leases) {
        let none = failure.is_usage()
            || failure.ended_by_itself()
                && lease.storage_is_here()
                && matches!(self.find_copy(lease).await, Ok(None))
                && lease.storage_is_here();
        if none {
            leases.forget(&lease.token);
        }
    }

    /// Gives the copy what was asked for it, and returns it as it is listed. What it doesn't get is
    /// a failure, which says that the copy is there all the same.
    pub(crate) async fn set_up_copy(
        &self,
        copy: &Copy,
        req: &CreateTargetRequest,
    ) -> BackendResult<Target> {
        let bin = self.require_cli()?;
        let made = self
            .list_all_targets()
            .await
            .map_err(|why| {
                tracing::warn!("the copy '{}' could not be looked at: {why}", copy.id);
                unfinished(copy, req, "it could not be looked at")
            })?
            .into_iter()
            .find(|m| m.target.id == copy.id)
            .ok_or_else(|| BackendError::Provider(format!("the copy '{}' is gone", copy.id)))?;
        if !made.allow_mcp {
            return Err(mcp_disabled_error(&copy.id));
        }
        let mut refused = Vec::new();
        for (setting, field, value) in [
            ("cores", "cores", req.cores),
            ("ram", "ram_gib", req.ram_gib),
            ("vram", "vram_gib", req.vram_gib),
        ] {
            let Some(value) = value else { continue };
            let Some(lease) = &copy.lease else { continue };
            let word = value.to_string();
            let words = ["set", &copy.id, setting, &word, "--lease", lease, "--json"];
            if let Err(failure) = ask_cli(bin, &words).await {
                failure.log("set");
                if failure.lease_ended_in().is_some() {
                    return Err(not_ours(copy));
                }
                refused.push(format!("{field} {value}"));
            }
        }
        // It was the copy when it was listed too: an id is given again, and a lease is not.
        if let Some(lease) = &copy.lease {
            let now = self.lease_of(&copy.id).await;
            let now = now.map_err(|_| unfinished(copy, req, "it could not be looked at"))?;
            if now.as_ref() != Some(lease) {
                return Err(not_ours(copy));
            }
        }
        if refused.is_empty() {
            return Ok(made.target);
        }
        let refused = refused.join(" and ");
        let lacks = format!(
            "guesthouse-vm refused {refused}, so it has what '{}' has",
            req.from
        );
        Err(unfinished(copy, req, &lacks))
    }

    /// Turns the copy off and removes it, both by its lease. Guesthouse does neither once somebody
    /// has made it one to keep, or once another machine has its id.
    pub(crate) async fn remove_copy(&self, lease: &Lease) -> BackendResult<Gone> {
        let bin = self.require_cli()?;
        // Asked before and after, as the drive with the machines can come or go in between.
        let was_here = lease.storage_is_here();
        let known = match lease.id.as_ref().filter(|id| is_id(id)) {
            Some(id) => Some(id.clone()),
            None => self.find_copy(lease).await?,
        };
        // No machine is called as a token is, so this only asks which machines it looks among.
        let id = known.as_deref().unwrap_or(&lease.token);
        if !is_id(id) {
            return Err(BackendError::Provider("its note makes no sense".into()));
        }
        let is_here = |machines: &Path| {
            same_folder(machines, &lease.machines) && was_here && lease.storage_is_here()
        };
        let ended_in = |machines: &Path| match known {
            _ if !is_here(machines) => Gone::Elsewhere,
            Some(_) => Gone::Yes,
            None => Gone::NeverSeen,
        };
        let by_lease = ["--lease", &lease.token, "--json"];
        let off = [&["off", id], &by_lease[..]].concat();
        if let Err(failure) = ask_cli_within(REMOVAL_LIMIT, bin, &off).await {
            if let Some(machines) = failure.lease_ended_in() {
                return Ok(ended_in(machines));
            }
            // Whether it is off decides the removal.
            failure.log("off");
        }
        let remove = [&["remove", id, "--yes"], &by_lease[..]].concat();
        let Err(failure) = ask_cli_within(REMOVAL_LIMIT, bin, &remove).await else {
            return Ok(Gone::Yes);
        };
        // Also where the lease ended: a copy that stays for good says why, and nobody asks again.
        failure.log("remove");
        if let Some(machines) = failure.lease_ended_in() {
            return Ok(ended_in(machines));
        }
        Err(BackendError::Provider(format!(
            "guesthouse-vm remove failed. {IN_THE_LOG}"
        )))
    }

    /// The machine that has the lease, among those with the copy's name. A copy that was renamed has
    /// no lease any more.
    async fn find_copy(&self, lease: &Lease) -> BackendResult<Option<String>> {
        for machine in self.list_all_targets().await? {
            let id = machine.target.id;
            if !same_word(&machine.target.name, &lease.name) || !is_id(&id) {
                continue;
            }
            if self.lease_of(&id).await?.as_deref() == Some(&lease.token) {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    async fn lease_of(&self, id: &str) -> BackendResult<Option<String>> {
        Ok(self.show(id).await?.lease)
    }

    /// Whether the machine of this id is the copy with this lease, as far as can be told now.
    pub(crate) async fn has_lease(&self, id: &str, lease: &str) -> bool {
        is_id(id) && matches!(self.lease_of(id).await, Ok(Some(its)) if its == lease)
    }

    async fn show(&self, id: &str) -> BackendResult<Shown> {
        let too_old = || BackendError::NotSupported(TOO_OLD.into());
        let said = ask_cli_within(REMOVAL_LIMIT, self.require_cli()?, &["show", id, "--json"])
            .await
            .map_err(|failure| {
                failure.log("show");
                if failure.is_usage() {
                    return too_old();
                }
                BackendError::Provider(format!("guesthouse-vm show failed. {IN_THE_LOG}"))
            })?;
        serde_json::from_str(said.trim()).map_err(|_| too_old())
    }
}

fn same_folder(a: &Path, b: &Path) -> bool {
    let real = |path: &Path| std::fs::canonicalize(path).ok();
    a == b || real(a).is_some_and(|a| Some(a) == real(b))
}

/// Whether `word` leads to this machine, as `guesthouse-vm` reads it: by id, or by name in any case.
fn means(machine: &GuesthouseTargetEntry, word: &str) -> bool {
    same_word(&machine.target.id, word) || same_word(&machine.target.name, word)
}

/// Somebody keeps the copy already, or it is gone and another machine can have its id.
fn not_ours(copy: &Copy) -> BackendError {
    BackendError::Conflict(format!(
        "the copy was made and had the id '{}', but it is gone or somebody has it to keep by now, so \
         nothing more was done with it. Leave the machine of that id alone",
        copy.id
    ))
}

/// The copy is there, and isn't what was asked for.
fn unfinished(copy: &Copy, req: &CreateTargetRequest, lacks: &str) -> BackendError {
    let goes = match (req.ttl_seconds, req.delete_on_stop) {
        (Some(ttl), _) => format!("It is removed {ttl} seconds after it was made"),
        (None, true) => "It is deleted once it has run and stopped".to_owned(),
        (None, false) => "It stays until it is deleted".to_owned(),
    };
    BackendError::Provider(format!(
        "the copy was made and has the id '{}', but {lacks}. {goes}. {IN_THE_LOG}",
        copy.id
    ))
}

fn not_copied(failure: &CliFailure, req: &CreateTargetRequest) -> BackendError {
    failure.log("duplicate");
    if failure.is_usage() {
        return BackendError::NotSupported(TOO_OLD.into());
    }
    if failure.is_disk_elsewhere() {
        return BackendError::NotSupported(format!(
            "'{}' was not copied: its disk is outside of its machine folder, and Guesthouse makes no \
             copy of such a machine that goes by itself. The person can copy it in Guesthouse",
            req.from
        ));
    }
    BackendError::Provider(format!(
        "'{}' was not copied. It has to be shut down and fully installed, and its drive needs \
         room for the copy. {IN_THE_LOG}",
        req.from
    ))
}
