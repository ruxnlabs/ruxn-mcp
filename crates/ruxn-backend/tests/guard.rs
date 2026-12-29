//! What a model may not reach: machines whose "Allow MCP control" is off, by any word that leads to
//! them, and what `guesthouse-vm` says of them.
#![cfg(unix)]

mod common;

use std::path::PathBuf;
use std::time::Duration;

use ruxn_api::{
    CoordSpace, CreateSnapshotRequest, CreateTargetRequest, InputAction, InputRequest, PowerAction,
    StreamMode, StreamTokenRequest,
};
use ruxn_backend::providers::guesthouse::GuesthouseProvider;
use ruxn_backend::providers::remoteman::RemotemanProvider;
use ruxn_backend::{Backend, BackendError, LocalBackend};

use common::write_program;

const NAMES_ALL: &str = "guesthouse-vm: There is no machine called x. The machines are work (Work), hidden (Secret Lab).";

/// A stand-in for `guesthouse-vm` with its machines in a folder. Like the real one, it takes a word
/// as an id first and as a name after that, and a copy it makes gets an id of its own.
struct Stand {
    dir: tempfile::TempDir,
}

const PROGRAM: &str = r#"#!/bin/sh
root='@ROOT@'
printf '%s\n' "$*" >> "$root/calls"
verb=$1
[ $# -gt 0 ] && shift
of() { cat "$root/machines/$1/$2"; }
# Like the real one, it does nothing for a machine that doesn't have the lease it is given, if any.
# With "kept-at-VERB" somebody makes the machine one to keep just before that.
by_lease() {
  id=$1; shift
  while [ $# -gt 0 ]; do
    if [ "$1" = --lease ]; then
      [ -e "$root/kept-at-$verb" ] && rm "$root/machines/$id/lease"
      if [ "$(of "$id" lease 2>/dev/null)" != "$2" ]; then
        printf '{"error":"lease_ended","machines":"%s","message":"it is left alone"}\n' "$root/machines"
        exit 3
      fi
    fi
    shift
  done
}
refuse() { echo "@NAMES_ALL@" >&2; exit 1; }
find() {
  [ -d "$root/machines/$1" ] && { echo "$1"; return; }
  for each in "$root"/machines/*; do
    [ "$(cat "$each/name")" = "$1" ] && { basename "$each"; return; }
  done
}
[ -e "$root/fail-$verb" ] && refuse
[ -e "$root/hangs-$verb-$1" ] && exec sleep 60
case "$verb" in
  list)
    [ "$1" = --json ] || exit 1
    [ -e "$root/kept-at-list" ] && rm -f "$root"/machines/*/lease
    comma=
    printf '['
    for each in "$root"/machines/*; do
      id=$(basename "$each")
      printf '%s{"id":"%s","name":"%s","os":"linux","running":true,"allow_mcp":%s,"remote_view":%s}' \
        "$comma" "$id" "$(of "$id" name)" "$(of "$id" allow)" "$(of "$id" view)"
      comma=,
    done
    echo ']'
    ;;
  show)
    id=$(find "$1"); [ -n "$id" ] || refuse
    printf '{"id":"%s","name":"%s","folder":"%s","lease":"%s"}\n' \
      "$id" "$(of "$id" name)" "$root/machines/$id" "$(of "$id" lease 2>/dev/null)"
    ;;
  duplicate)
    if [ -e "$root/disk-elsewhere" ]; then
      echo "@NAMES_ALL@" >&2
      echo '{"error":"failed","reason":"disk_elsewhere","message":"no copy that goes by itself"}'
      exit 1
    fi
    json=; throwaway=false; name=copy; lease=
    from=$(find "$1"); [ -n "$from" ] || refuse
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        --json) json=1 ;;
        --throwaway) throwaway=true ;;
        --lease)
          [ -e "$root/no-leases" ] && { echo "duplicate has no option --lease." >&2; exit 2; }
          shift; lease=$1
          ;;
        --name) shift; name=$1 ;;
      esac
      shift
    done
    if [ -e "$root/old" ] && [ -n "$json" ]; then
      echo "guesthouse-vm: duplicate has no option --json." >&2
      exit 2
    fi
    base=$(echo "$name" | tr 'A-Z.' 'a-z-'); id=$base; number=1
    while [ -d "$root/machines/$id" ]; do number=$((number + 1)); id="$base-$number"; done
    [ -e "$root/says" ] && { cat "$root/says"; exit 0; }
    cp -r "$root/machines/$from" "$root/machines/$id"
    echo "$name" > "$root/machines/$id/name"
    rm -f "$root/machines/$id/lease"
    [ -n "$lease" ] && echo "$lease" > "$root/machines/$id/lease"
    # The program is ended with its copy made, and nobody hears of it.
    [ -e "$root/killed" ] && kill -9 $$
    if [ -n "$json" ]; then
      printf '{"copy_id":"%s","copy_name":"%s","throwaway":%s,"waited":true}\n' "$id" "$name" "$throwaway"
    else
      echo "$name is made, as $id."
    fi
    ;;
  set)
    id=$(find "$1"); by_lease "$id" "$@"; [ -n "$id" ] || refuse
    [ "$3" = 0 ] && refuse
    echo "$3" > "$root/machines/$id/$2"
    ;;
  off)
    id=$(find "$1"); by_lease "$id" "$@"; [ -n "$id" ] || refuse
    # What a copy that goes when it stops leaves free, somebody else can take at once.
    if [ -e "$root/taken-over" ]; then
      rm -r "$root/machines/$id"
      cp -r "$root/taken-over" "$root/machines/$id"
    fi
    ;;
  remove)
    id=$(find "$1"); by_lease "$id" "$@"; [ -n "$id" ] || refuse
    [ -e "$root/slow" ] && sleep 1
    rm -r "$root/machines/$id"
    ;;
  mcp-screen) read -r ask; echo '{"ok":false,"code":"unsupported","message":"no screen here"}' ;;
  share) cat "$root/share" ;;
  mcp-pair) id=$(find "$1"); [ -n "$id" ] || refuse; echo '{"pairing":true}'; read -r word ;;
  *) exit 1 ;;
esac
"#;

impl Stand {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display().to_string();
        let program = PROGRAM
            .replace("@ROOT@", &root)
            .replace("@NAMES_ALL@", NAMES_ALL);
        write_program(&dir.path().join("guesthouse-vm"), &program);
        std::fs::create_dir(dir.path().join("machines")).unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn machine(&self, id: &str, name: &str, allow: bool) -> PathBuf {
        let folder = self.path("machines").join(id);
        std::fs::create_dir(&folder).unwrap();
        for (file, value) in [
            ("name", name),
            ("allow", if allow { "true" } else { "false" }),
            ("view", "null"),
        ] {
            std::fs::write(folder.join(file), format!("{value}\n")).unwrap();
        }
        folder
    }

    fn fails(&self, verb: &str) {
        std::fs::write(self.path(&format!("fail-{verb}")), "").unwrap();
    }

    fn there(&self, id: &str) -> bool {
        self.path("machines").join(id).is_dir()
    }

    /// The calls so far that begin with one of `verbs`.
    fn calls(&self, verbs: &[&str]) -> Vec<String> {
        let all = std::fs::read_to_string(self.path("calls")).unwrap_or_default();
        all.lines()
            .filter(|call| verbs.contains(&call.split(' ').next().unwrap_or("")))
            .map(|call| self.without_lease(call))
            .collect()
    }

    /// The call with LEASE for a lease, which is another one each time.
    fn without_lease(&self, call: &str) -> String {
        let mut words: Vec<&str> = call.split(' ').collect();
        if let Some(at) = words.iter().position(|word| *word == "--lease") {
            assert_eq!(words[at + 1].len(), 32, "{call}");
            words[at + 1] = "LEASE";
        }
        words.join(" ")
    }

    /// What is noted of copies whose time runs, by all processes.
    fn notes(&self) -> Vec<serde_json::Value> {
        let Ok(folder) = std::fs::read_dir(self.path("copies")) else {
            return Vec::new();
        };
        folder
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .map(|text| serde_json::from_str(&text).unwrap())
            .collect()
    }

    /// Has the time of every copy be up, whether or not it was heard that it is made.
    fn time_passes(&self) {
        for entry in std::fs::read_dir(self.path("copies")).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            let mut note: serde_json::Value = serde_json::from_str(&text).unwrap();
            note["until"] = 1.into();
            std::fs::write(&path, note.to_string()).unwrap();
        }
    }

    /// Its reaper sleeps for an hour, so only `reap_expired_now` runs it.
    fn backend(&self) -> LocalBackend {
        self.backend_with(None)
    }

    /// With a stand-in for `remoteman-ctl` that writes down where it is told to connect.
    fn backend_with_ctl(&self) -> LocalBackend {
        let program = r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in *'"op":"connect"'*) echo "$line" >> '@LOG@' ;; esac
  echo '{"ok":true,"dispatched":1}'
done
"#;
        let log = self.path("connects").display().to_string();
        let ctl = self.path("remoteman-ctl");
        write_program(&ctl, &program.replace("@LOG@", &log));
        self.backend_with(Some(ctl))
    }

    /// The addresses the stand-in was told to connect to.
    fn connected(&self) -> Vec<String> {
        let all = std::fs::read_to_string(self.path("connects")).unwrap_or_default();
        let address = |line: &str| {
            let read: serde_json::Value = serde_json::from_str(line).unwrap();
            read["addr"].as_str().unwrap().to_owned()
        };
        all.lines().map(address).collect()
    }

    fn backend_with(&self, ctl: Option<PathBuf>) -> LocalBackend {
        LocalBackend::with_providers(
            GuesthouseProvider::with_paths(Some(self.path("guesthouse-vm")), None)
                .with_copies_dir(self.path("copies")),
            RemotemanProvider::with_paths(self.path("rm"), self.path("hosts.json")),
            ctl,
            Duration::from_secs(3600),
        )
    }
}

fn says_nothing_of_others(error: &BackendError) {
    let said = error.to_string();
    for word in ["Secret Lab", "hidden", "The machines are"] {
        assert!(!said.contains(word), "{said}");
    }
}

#[tokio::test]
async fn what_guesthouse_says_when_it_fails_does_not_reach_the_model() {
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    stand.machine("hidden", "Secret Lab", false);
    for verb in [
        "start",
        "stop",
        "off",
        "snapshots",
        "take-snapshot",
        "go-back",
    ] {
        stand.fails(verb);
    }
    let backend = stand.backend();
    let snapshot = CreateSnapshotRequest {
        name: "clean".into(),
    };
    for error in [
        backend.power_target("work", PowerAction::Start).await.err(),
        backend.power_target("work", PowerAction::Stop).await.err(),
        backend.power_target("work", PowerAction::Off).await.err(),
        backend.power_target("work", PowerAction::Reset).await.err(),
        backend.list_snapshots("work").await.err(),
        backend.create_snapshot("work", snapshot).await.err(),
        backend.restore_snapshot("work", "clean").await.err(),
    ] {
        let error = error.expect("the stand-in refuses it");
        says_nothing_of_others(&error);
        assert!(error.to_string().contains("ruxn-mcp's log"), "{error}");
    }

    // Asked for by its id, a machine that is off limits is not answered with its name.
    let error = backend
        .power_target("hidden", PowerAction::Start)
        .await
        .unwrap_err();
    assert!(matches!(error, BackendError::Conflict(_)), "{error}");
    assert!(!error.to_string().contains("Secret Lab"), "{error}");
}

fn copy_of(from: &str, name: Option<&str>) -> CreateTargetRequest {
    CreateTargetRequest {
        from: from.into(),
        name: name.map(str::to_owned),
        throwaway: true,
        delete_on_stop: true,
        ttl_seconds: None,
        cores: None,
        ram_gib: None,
        vram_gib: None,
        display: None,
        network_policy: None,
        warm_pool: None,
        relay_token: None,
    }
}

const CHANGES: &[&str] = &["duplicate", "set", "off", "remove"];

#[tokio::test]
async fn a_copy_can_not_be_called_like_a_machine_that_is_there() {
    let stand = Stand::new();
    stand.machine("work", "Office", true);
    stand.machine("hidden", "Secret.Lab", false);
    let backend = stand.backend();
    for name in ["work", "Work", "office", "hidden", "secret.lab"] {
        let asked = CreateTargetRequest {
            ttl_seconds: Some(0),
            cores: Some(2),
            ram_gib: Some(4),
            vram_gib: Some(1),
            ..copy_of("work", Some(name))
        };
        let error = backend.create_target(asked).await.unwrap_err();
        assert!(
            matches!(error, BackendError::Conflict(_)),
            "{name}: {error}"
        );
        backend.reap_expired_now().await;
    }
    assert!(stand.there("work") && stand.there("hidden"));
    assert_eq!(stand.calls(CHANGES), Vec::<String>::new());
}

#[tokio::test]
async fn a_machine_off_limits_is_not_copied() {
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    stand.machine("hidden", "Secret.Lab", false);
    let backend = stand.backend();
    for from in ["hidden", "Secret.Lab"] {
        let error = backend
            .create_target(copy_of(from, None))
            .await
            .unwrap_err();
        assert!(
            matches!(error, BackendError::Conflict(_)),
            "{from}: {error}"
        );
    }
    let error = backend.create_target(copy_of("gone", None)).await;
    let error = error.unwrap_err();
    assert!(matches!(error, BackendError::NotFound(_)), "{error}");
    says_nothing_of_others(&error);
    assert_eq!(stand.calls(CHANGES), Vec::<String>::new());
}

#[tokio::test]
async fn everything_after_the_copy_goes_by_the_id_it_got() {
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    // Its id is what the copy's would be, by a name nobody would take for it.
    stand.machine("work-2", "Secret Lab", false);
    let backend = stand.backend();
    let asked = CreateTargetRequest {
        ttl_seconds: Some(0),
        cores: Some(2),
        ram_gib: Some(4),
        ..copy_of("Work", Some("Work.2"))
    };
    let made = backend.create_target(asked).await.unwrap();
    assert_eq!(
        (made.id.as_str(), made.name.as_str()),
        ("work-2-2", "Work.2")
    );
    backend.reap_expired_now().await;
    assert_eq!(
        stand.calls(CHANGES),
        [
            "duplicate work --name Work.2 --throwaway --delete-when-stopped --lease LEASE --json",
            "set work-2-2 cores 2 --lease LEASE --json",
            "set work-2-2 ram 4 --lease LEASE --json",
            "off work-2-2 --lease LEASE --json",
            "remove work-2-2 --yes --lease LEASE --json",
        ]
    );
    assert!(stand.there("work") && stand.there("work-2") && !stand.there("work-2-2"));
    assert!(stand.notes().is_empty());
    // Its time is up once.
    backend.reap_expired_now().await;
    assert_eq!(stand.calls(&["off"]).len(), 1);
}

fn timed() -> CreateTargetRequest {
    CreateTargetRequest {
        ttl_seconds: Some(0),
        ..copy_of("work", Some("test"))
    }
}

/// A stand with a copy "test" whose time is up, and what made it.
async fn with_expired_copy() -> (Stand, LocalBackend) {
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    let backend = stand.backend();
    assert_eq!(backend.create_target(timed()).await.unwrap().id, "test");
    (stand, backend)
}

#[tokio::test]
async fn the_timer_leaves_every_machine_but_its_own_copy_alone() {
    // The copy went, and another one has its id.
    let (stand, backend) = with_expired_copy().await;
    std::fs::rename(stand.path("machines/test"), stand.path("gone")).unwrap();
    let other = stand.machine("test", "test", true);
    std::fs::write(other.join("lease"), "another\n").unwrap();
    backend.reap_expired_now().await;
    assert!(stand.there("test") && stand.notes().is_empty());

    // The copy went, and a machine of another id has its id for a name.
    let (stand, backend) = with_expired_copy().await;
    std::fs::rename(stand.path("machines/test"), stand.path("gone")).unwrap();
    stand.machine("precious", "test", false);
    backend.reap_expired_now().await;
    assert!(stand.there("precious") && stand.notes().is_empty());

    // The copy goes as it stops, and its id is another machine's before the timer gets to removing.
    let (stand, backend) = with_expired_copy().await;
    let other = stand.machine("other", "test", true);
    std::fs::rename(other, stand.path("taken-over")).unwrap();
    backend.reap_expired_now().await;
    assert!(stand.there("test") && stand.notes().is_empty());
}

#[tokio::test]
async fn a_copy_that_somebody_keeps_at_the_last_moment_stays() {
    for verb in ["off", "remove"] {
        let (stand, backend) = with_expired_copy().await;
        std::fs::write(stand.path(&format!("kept-at-{verb}")), "").unwrap();
        backend.reap_expired_now().await;
        assert!(stand.there("test"), "{verb}");
        assert!(stand.notes().is_empty(), "{verb}: it is nobody's to remove");
        // Every step names the lease, so that only Guesthouse decides.
        let calls = stand.calls(&["off", "remove"]);
        assert!(calls.iter().all(|call| call.contains("--lease LEASE")));
        assert_eq!(calls.len(), if verb == "off" { 1 } else { 2 });
    }
}

#[tokio::test]
async fn a_copy_goes_when_its_time_is_up_after_the_process_that_made_it_has_ended() {
    let (stand, backend) = with_expired_copy().await;
    drop(backend);
    assert_eq!(stand.notes().len(), 1);
    stand.backend().reap_expired_now().await;
    assert!(!stand.there("test") && stand.notes().is_empty());
    assert!(stand.there("work"));

    // The process ends while the copy is made, and nobody hears of its id.
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    std::fs::write(stand.path("killed"), "").unwrap();
    stand.backend().create_target(timed()).await.unwrap_err();
    assert!(stand.there("test"));
    let next = stand.backend();
    next.reap_expired_now().await;
    assert!(stand.there("test"), "it may still be being made");
    stand.time_passes();
    next.reap_expired_now().await;
    assert!(!stand.there("test") && stand.there("work") && stand.notes().is_empty());
}

#[tokio::test]
async fn a_copy_that_could_not_be_removed_is_tried_again() {
    for verb in ["off", "remove"] {
        let (stand, backend) = with_expired_copy().await;
        stand.fails(verb);
        stand.fails("remove");
        backend.reap_expired_now().await;
        assert!(stand.there("test") && stand.notes().len() == 1, "{verb}");
        for verb in ["off", "remove"] {
            let _ = std::fs::remove_file(stand.path(&format!("fail-{verb}")));
        }
        let calls = stand.calls(&["remove"]).len();
        backend.reap_expired_now().await;
        assert_eq!(stand.calls(&["remove"]).len(), calls, "not at once");
        stand.backend().reap_expired_now().await;
        assert!(!stand.there("test") && stand.notes().is_empty(), "{verb}");
    }

    // Nor is it forgotten when the person's own removal fails.
    let (stand, backend) = with_expired_copy().await;
    stand.fails("remove");
    backend.delete_target("test").await.unwrap_err();
    assert_eq!(stand.notes().len(), 1);
    std::fs::remove_file(stand.path("fail-remove")).unwrap();
    backend.delete_target("test").await.unwrap();
    backend.reap_expired_now().await;
    assert!(stand.notes().is_empty() && !stand.there("test"));
}

/// Two clients can be set up with a Guesthouse of their own each, and share the state folder.
#[tokio::test]
async fn a_copy_of_other_machines_is_left_to_the_process_that_has_them() {
    let (stand, first) = with_expired_copy().await;
    let elsewhere = Stand::new();
    let guesthouse = GuesthouseProvider::with_paths(Some(elsewhere.path("guesthouse-vm")), None);
    let second = LocalBackend::with_providers(
        guesthouse.with_copies_dir(stand.path("copies")),
        RemotemanProvider::with_paths(stand.path("rm"), stand.path("hosts.json")),
        None,
        Duration::from_secs(3600),
    );
    second.reap_expired_now().await;
    assert_eq!(stand.notes().len(), 1);
    first.reap_expired_now().await;
    assert!(stand.notes().is_empty() && !stand.there("test"));
}

#[tokio::test]
async fn several_processes_remove_a_copy_once_and_each_leaves_the_others_running() {
    let (stand, first) = with_expired_copy().await;
    std::fs::write(stand.path("slow"), "").unwrap();
    let second = stand.backend();
    let later = CreateTargetRequest {
        ttl_seconds: Some(3600),
        ..copy_of("work", Some("later"))
    };
    second.create_target(later).await.unwrap();
    let third = stand.backend();
    tokio::join!(
        first.reap_expired_now(),
        second.reap_expired_now(),
        third.reap_expired_now()
    );
    assert_eq!(stand.calls(&["off", "remove"]).len(), 2);
    assert!(!stand.there("test") && stand.there("later"));
    let notes = stand.notes();
    assert_eq!((notes.len(), &notes[0]["id"]), (1, &"later".into()));
}

#[tokio::test]
async fn what_the_copy_was_not_given_is_said_with_the_copy() {
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    let backend = stand.backend();
    let asked = CreateTargetRequest {
        cores: Some(0),
        ram_gib: Some(4),
        vram_gib: Some(0),
        ttl_seconds: Some(60),
        ..copy_of("work", Some("test"))
    };
    let error = backend.create_target(asked.clone()).await.unwrap_err();
    says_nothing_of_others(&error);
    let said = error.to_string();
    for part in [
        "'test'",
        "cores 0 and vram_gib 0",
        "60 seconds",
        "ruxn-mcp's log",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!said.contains("ram_gib 4"), "{said}");
    // The rest it has, and its time runs.
    assert_eq!(stand.calls(&["set"]).len(), 3);
    assert!(stand.there("test") && stand.notes().len() == 1);

    let kept = CreateTargetRequest {
        ttl_seconds: None,
        ..copy_of("work", Some("other"))
    };
    let error = backend
        .create_target(CreateTargetRequest {
            cores: Some(0),
            ..kept
        })
        .await;
    let said = error.unwrap_err().to_string();
    assert!(
        said.contains("'other'") && said.contains("run and stopped"),
        "{said}"
    );
}

#[tokio::test]
async fn without_leases_there_is_no_copy() {
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    std::fs::write(stand.path("no-leases"), "").unwrap();
    let backend = stand.backend();
    // Without a deadline too, as it would be deleted once it has run, whoever has it by then.
    for asked in [timed(), copy_of("work", Some("test"))] {
        let error = backend.create_target(asked).await.unwrap_err();
        assert!(matches!(error, BackendError::NotSupported(_)), "{error}");
        assert!(error.to_string().contains("Update Guesthouse"), "{error}");
        assert!(!stand.there("test") && stand.notes().is_empty());
    }
}

/// The id is another machine's, or the copy its user's, before the settings get there.
#[tokio::test]
async fn a_machine_that_is_not_the_copy_any_more_is_not_set_and_not_given_out() {
    let sizes = CreateTargetRequest {
        cores: Some(2),
        ram_gib: Some(4),
        ..copy_of("work", Some("test"))
    };
    for (verb, asked) in [
        ("set", sizes.clone()),
        (
            "set",
            CreateTargetRequest {
                ttl_seconds: Some(60),
                ..sizes
            },
        ),
        ("list", copy_of("work", Some("test"))),
    ] {
        let stand = Stand::new();
        stand.machine("work", "Work", true);
        std::fs::write(stand.path(&format!("kept-at-{verb}")), "").unwrap();
        let error = stand.backend().create_target(asked).await.unwrap_err();
        assert!(
            matches!(error, BackendError::Conflict(_)),
            "{verb}: {error}"
        );
        assert!(error.to_string().contains("'test'"), "{verb}: {error}");
        assert!(stand.there("test") && !stand.path("machines/test/cores").exists());
        assert!(stand.calls(&["set"]).len() < 2, "it stops at the first");
    }
}

#[tokio::test]
async fn a_copy_of_a_copy_is_told_from_one_that_a_person_makes() {
    let (stand, backend) = with_expired_copy().await;
    let next = backend.create_target(copy_of("test", Some("next"))).await;
    assert_eq!(next.unwrap().id, "next");
    let calls = stand.calls(&["duplicate"]);
    assert!(calls.iter().all(|call| call.contains("--lease LEASE")));
    backend.reap_expired_now().await;
    assert!(!stand.there("test") && stand.there("next"));
}

#[tokio::test]
async fn a_name_made_here_is_never_too_long_for_what_comes_after() {
    let long = "a".repeat(120);
    let stand = Stand::new();
    stand.machine(&long, &long, true);
    let backend = stand.backend();
    let asked = CreateTargetRequest {
        ttl_seconds: Some(0),
        ..copy_of(&long, None)
    };
    let made = backend.create_target(asked).await.unwrap();
    assert!(made.id.len() < 100, "{}", made.id);
    backend
        .power_target(&made.id, PowerAction::Off)
        .await
        .unwrap();
    backend.reap_expired_now().await;
    assert!(!stand.there(&made.id) && stand.notes().is_empty());

    let named = copy_of(&long, Some(&"b".repeat(121)));
    let error = backend.create_target(named).await.unwrap_err();
    assert!(matches!(error, BackendError::InvalidInput(_)), "{error}");
}

/// Such as an earlier version left them.
#[tokio::test]
async fn a_copy_with_a_long_id_goes_and_a_note_that_makes_no_sense_ends() {
    let (stand, backend) = with_expired_copy().await;
    let long = "a".repeat(129);
    std::fs::rename(
        stand.path("machines/test"),
        stand.path("machines").join(&long),
    )
    .unwrap();
    for id in [serde_json::Value::Null, "--yes".into(), "../work".into()] {
        let path = std::fs::read_dir(stand.path("copies")).unwrap();
        let path = path.map(|entry| entry.unwrap().path()).next().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut note: serde_json::Value = serde_json::from_str(&text).unwrap();
        note["id"] = id;
        std::fs::write(&path, note.to_string()).unwrap();
        stand.fails("remove");
        stand.backend().reap_expired_now().await;
        std::fs::remove_file(stand.path("fail-remove")).unwrap();
        let tried = stand.calls(&["remove"]).pop().unwrap();
        assert_eq!(tried, format!("remove {long} --yes --lease LEASE --json"));
    }
    drop(backend);
    stand.backend().reap_expired_now().await;
    assert!(!stand.there(&long) && stand.notes().is_empty() && stand.there("work"));
}

#[tokio::test]
async fn a_copy_that_can_not_be_removed_is_in_the_way_of_no_other() {
    let (stand, backend) = with_expired_copy().await;
    for name in ["next", "last"] {
        let asked = CreateTargetRequest {
            ttl_seconds: Some(0),
            ..copy_of("work", Some(name))
        };
        backend.create_target(asked).await.unwrap();
    }
    std::fs::write(stand.path("copies/broken.json"), "{").unwrap();
    std::fs::write(stand.path("hangs-off-next"), "").unwrap();
    let pass = tokio::spawn(async move { backend.reap_expired_now().await });
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while (stand.there("test") || stand.there("last")) && std::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!stand.there("test") && !stand.there("last") && stand.there("next"));
    pass.abort();
}

/// Its mount point is there all the while, and empty.
#[tokio::test]
async fn a_deadline_outlasts_the_drive_with_the_machines_being_away() {
    let (stand, _backend) = with_expired_copy().await;
    let (machines, drive) = (stand.path("machines"), stand.path("drive"));
    for id_is_known in [true, false] {
        if !id_is_known {
            let path = std::fs::read_dir(stand.path("copies")).unwrap();
            let path = path.map(|entry| entry.unwrap().path()).next().unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            let mut note: serde_json::Value = serde_json::from_str(&text).unwrap();
            (note["id"], note["until"]) = (serde_json::Value::Null, 1.into());
            std::fs::write(&path, note.to_string()).unwrap();
        }
        std::fs::rename(&machines, &drive).unwrap();
        std::fs::create_dir(&machines).unwrap();
        stand.backend().reap_expired_now().await;
        assert_eq!(stand.notes().len(), 1, "{id_is_known}");
        std::fs::remove_dir(&machines).unwrap();
        std::fs::rename(&drive, &machines).unwrap();
    }
    stand.backend().reap_expired_now().await;
    assert!(!stand.there("test") && stand.notes().is_empty());
}

#[tokio::test]
async fn a_copy_that_can_not_be_told_apart_is_refused() {
    // A guesthouse-vm from before `duplicate --json` refuses the option and makes nothing.
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    std::fs::write(stand.path("old"), "").unwrap();
    let asked = CreateTargetRequest {
        cores: Some(2),
        ..copy_of("work", Some("test"))
    };
    let error = stand.backend().create_target(asked.clone()).await;
    let error = error.unwrap_err();
    assert!(matches!(error, BackendError::NotSupported(_)), "{error}");
    assert!(error.to_string().contains("Update Guesthouse"), "{error}");
    assert_eq!(stand.calls(&["set", "off", "remove"]), Vec::<String>::new());

    // One that answers with no id, or with that of a machine that was there before, is not believed.
    for said in ["test is made, as test.", r#"{"copy_id":"work"}"#] {
        let stand = Stand::new();
        stand.machine("work", "Work", true);
        std::fs::write(stand.path("says"), said).unwrap();
        let refused = stand.backend().create_target(asked.clone()).await;
        assert!(refused.is_err(), "{said}");
        assert_eq!(stand.calls(&["set", "off", "remove"]), Vec::<String>::new());
    }
}

#[tokio::test]
async fn a_machine_with_its_disk_elsewhere_is_said_to_be_the_reason() {
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    std::fs::write(stand.path("disk-elsewhere"), "").unwrap();
    let backend = stand.backend();
    let refused = backend
        .create_target(copy_of("work", None))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, BackendError::NotSupported(_)),
        "{refused:?}"
    );
    assert!(
        refused
            .to_string()
            .contains("outside of its machine folder"),
        "{refused}"
    );
    says_nothing_of_others(&refused);
    assert!(
        stand.notes().is_empty(),
        "there is no copy whose time could be up"
    );
}

#[tokio::test]
async fn a_copy_that_fails_or_is_asked_for_wrongly_says_nothing_of_other_machines() {
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    stand.machine("hidden", "Secret Lab", false);
    stand.fails("duplicate");
    let backend = stand.backend();
    let error = backend.create_target(copy_of("work", None)).await;
    let error = error.unwrap_err();
    says_nothing_of_others(&error);
    assert!(error.to_string().contains("ruxn-mcp's log"), "{error}");

    let calls = stand.calls(&["duplicate"]).len();
    for wrong in [
        CreateTargetRequest {
            ttl_seconds: Some(u64::MAX),
            ..copy_of("work", None)
        },
        CreateTargetRequest {
            cores: Some(2),
            throwaway: false,
            delete_on_stop: false,
            ..copy_of("work", None)
        },
        CreateTargetRequest {
            ttl_seconds: Some(60),
            throwaway: false,
            delete_on_stop: false,
            ..copy_of("work", None)
        },
    ] {
        let error = backend.create_target(wrong).await.unwrap_err();
        assert!(matches!(error, BackendError::InvalidInput(_)), "{error}");
    }
    assert_eq!(stand.calls(&["duplicate"]).len(), calls);
}

#[tokio::test]
async fn pairing_is_opened_for_the_machine_that_was_meant() {
    let stand = Stand::new();
    let view = r#"{"port":7001}"#;
    // Its name is the id of a machine that is off limits.
    std::fs::write(stand.machine("a", "work", true).join("view"), view).unwrap();
    std::fs::write(
        stand.machine("work", "Secret Lab", false).join("view"),
        view,
    )
    .unwrap();
    // A computer that is no machine of Guesthouse, though a machine has its name.
    std::fs::write(
        stand.path("hosts.json"),
        r#"[{"id":"studio","name":"Secret Lab","addr":"10.0.0.2:7791"}]"#,
    )
    .unwrap();
    let backend = stand.backend();
    let open = backend.open_pairing("a", 30).await;
    assert!(open.is_ok_and(|pairing| pairing.now().open));
    let refused = backend.open_pairing("studio", 30).await.err().unwrap();
    assert!(
        matches!(refused, BackendError::NotSupported(_)),
        "{refused}"
    );
    assert_eq!(stand.calls(&["mcp-pair"]), ["mcp-pair a 30"]);

    stand.fails("mcp-pair");
    let error = backend.open_pairing("a", 30).await.err().unwrap();
    says_nothing_of_others(&error);
}

#[tokio::test]
async fn gpu_share_names_only_machines_the_model_may_use() {
    let stand = Stand::new();
    stand.machine("work", "Work", true);
    stand.machine("hidden", "Secret Lab", false);
    stand.machine("longer", "Work: secret", false);
    stand.machine("twin-1", "Twin", true);
    stand.machine("twin-2", "Twin", false);
    let said = "RTX 5090\n  The card's note.\n  Whole card: 25% GPU, 4 GiB / 32 GiB\n  \
        Work: 5% GPU, 1 GiB\n  Secret Lab: 20% GPU, 3 GiB\n  Work: secret: 9% GPU\n  \
        Twin: 1% GPU\n  Unread: 2% GPU\n";
    std::fs::write(stand.path("share"), said).unwrap();
    #[cfg(target_os = "macos")]
    {
        let err = stand.backend().gpu_share().await.unwrap_err();
        assert!(matches!(err, BackendError::NotSupported(_)), "{err}");
        assert!(
            stand.calls(&["share"]).is_empty(),
            "macOS must reject gpu_share before invoking guesthouse-vm share"
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        let share = stand.backend().gpu_share().await.unwrap();
        let card = &share.cards[0];
        assert_eq!(card.name, "RTX 5090");
        assert_eq!(card.note.as_deref(), Some("The card's note."));
        assert_eq!(card.whole_card, "25% GPU, 4 GiB / 32 GiB");
        let named: Vec<_> = card
            .machines
            .iter()
            .map(|m| (m.name.as_str(), m.summary.as_str()))
            .collect();
        assert_eq!(named, [("Work", "5% GPU, 1 GiB")]);
        assert_eq!(share.raw_text, None, "it would name them all");
    }
}

fn a_wait() -> InputRequest {
    InputRequest {
        coord_space: CoordSpace::Normalized,
        actions: vec![InputAction::WaitMs { ms: 1 }],
    }
}

#[tokio::test]
async fn a_name_that_moves_to_another_machine_takes_no_connection_along() {
    let stand = Stand::new();
    let first = stand.machine("a", "work", true);
    std::fs::write(first.join("view"), r#"{"port":7001}"#).unwrap();
    let backend = stand.backend_with_ctl();
    backend.input("work", a_wait()).await.unwrap();
    backend.input("work", a_wait()).await.unwrap();
    assert_eq!(stand.connected(), ["127.0.0.1:7001"], "it is kept");

    std::fs::write(first.join("name"), "private\n").unwrap();
    std::fs::write(first.join("allow"), "false\n").unwrap();
    let second = stand.machine("b", "work", true);
    std::fs::write(second.join("view"), r#"{"port":7002}"#).unwrap();
    backend.input("work", a_wait()).await.unwrap();
    assert_eq!(stand.connected(), ["127.0.0.1:7001", "127.0.0.1:7002"]);

    // The machine's remote view is on another port after a while, and 7002 is somebody else's.
    std::fs::write(second.join("view"), r#"{"port":7003}"#).unwrap();
    backend.input("b", a_wait()).await.unwrap();
    assert_eq!(stand.connected().last().unwrap(), "127.0.0.1:7003");
}

#[tokio::test]
async fn a_machine_off_limits_is_so_as_a_paired_host_too() {
    let stand = Stand::new();
    let hidden = stand.machine("hidden", "Secret Lab", false);
    let view = r#"{"port":7001,"address":"192.168.1.5","fingerprint":"ab12"}"#;
    std::fs::write(hidden.join("view"), view).unwrap();
    std::fs::write(
        stand.path("hosts.json"),
        r#"[{"id":"by-key","addr":"desk.lan:7001","fingerprint":"AB:12"},
            {"id":"by-port","addr":"localhost:7001"},
            {"id":"by-address","addr":"192.168.1.5:7001"},
            {"id":"other","addr":"192.168.1.6:7001","fingerprint":"cd34"}]"#,
    )
    .unwrap();
    let backend = stand.backend_with_ctl();
    let listed = backend.list_targets().await.unwrap();
    let ids: Vec<&str> = listed.iter().map(|target| target.id.as_str()).collect();
    assert_eq!(ids, ["other"]);
    for id in ["by-key", "by-port", "by-address"] {
        let error = backend.input(id, a_wait()).await.unwrap_err();
        assert!(matches!(error, BackendError::Conflict(_)), "{id}: {error}");
        says_nothing_of_others(&error);
        let ask = StreamTokenRequest {
            mode: StreamMode::Control,
        };
        assert!(backend.stream_token(id, ask).await.is_err(), "{id}");
    }
    backend.input("other", a_wait()).await.unwrap();
    assert_eq!(stand.connected(), ["192.168.1.6:7001"]);

    // Once its user allows it, a host it is paired as works as before.
    std::fs::write(hidden.join("allow"), "true\n").unwrap();
    backend.input("by-key", a_wait()).await.unwrap();
}
