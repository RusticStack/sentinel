//! Builds a Windows image: installs Windows in a virtual machine, adds the agent, a display and what the operator asks for,
//! and closes it. The scripts in `image/` do that in a file system of their own with a network that does not lead to this
//! machine; here is what they may use, what is kept between builds and what becomes of the result.

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::fs::PermissionsExt,
    panic::resume_unwind,
    path::{Path, PathBuf},
    process::Stdio,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, UnixMillis};

use super::{DISK, Image, Licence, META, Windows, dir, is_name, paid};
use crate::{
    Error, Result, memory,
    microvm::{
        net, remove_named_with, scope_name, snapshot::clone_file, stop_unit, unit_name, vm_dir,
    },
    podman, room, sync_dir,
};

/// Below the images, which have names without a dot in front.
const WORK: &str = ".build";
const KEPT: &str = ".kept";
const LOCK: &str = ".build.lock";
const UNIT: &str = room::IMAGE_BUILD;
/// In the directory of a build or a change that a worker has ended.
const ENDED: &str = "ended-for-jobs";
/// In the directory of a copy: the machine that runs over it.
const MACHINE: &str = "machine";
/// In the directory of a change: the bytes its machines may take. Locked as long as the command lives, and nobody but a
/// worker that asks for that locks it, so asking does not get in the way of whoever wants [`LOCK`].
const TAKES: &str = "memory";
/// How long a job waits for a change that was ended for it. The command looks between two machines.
const END_PATIENCE: Duration = Duration::from_secs(30);
/// A test has no scopes, and may run where nobody can be asked for them.
const SYSTEMCTL: &str = if cfg!(test) {
    "no-systemctl-in-tests"
} else {
    "systemctl"
};
/// The rules of the network, for `build.sh`.
const RULES: &str = "network.nft";
/// The machine has 6 GiB; the rest is for preparing the medium.
const MEMORY: u64 = 9 << 30;
const CPUS: &str = "CPUQuota=500%";
const TASKS: &str = "TasksMax=2048";
const TIME: &str = "RuntimeMaxSec=8h";
/// What a build takes at its largest, with what it keeps.
const ROOM: u64 = 70 << 30;
const MAX_SAID: u64 = 16 << 20;

const EVALUATION: &str = "windows-server-2025-evaluation.iso";
/// Microsoft's own address, and the file as it was when these scripts were written for it.
const EVALUATION_URL: &str = "https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/26100.1742.240906-0331.ge_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso";
const EVALUATION_SHA256: &str = "d0ef4502e350e3c6c53c15b1b3020d38a5ded011bf04998e950720ac8579b23d";

const FILES: [(&str, &str); 23] = [
    ("Containerfile", include_str!("image/Containerfile")),
    ("bcd.py", include_str!("image/bcd.py")),
    ("box-in.sh", include_str!("image/box-in.sh")),
    ("box.sh", include_str!("image/box.sh")),
    ("build.sh", include_str!("image/build.sh")),
    ("close.ps1", include_str!("image/close.ps1")),
    ("disk.txt", include_str!("image/disk.txt")),
    ("display.ps1", include_str!("image/display.ps1")),
    ("finish.ps1", include_str!("image/finish.ps1")),
    ("flush.ps1", include_str!("image/flush.ps1")),
    ("hive.py", include_str!("image/hive.py")),
    ("pe.cmd", include_str!("image/pe.cmd")),
    ("pwsh.ps1", include_str!("image/pwsh.ps1")),
    ("rest.ps1", include_str!("image/rest.ps1")),
    ("rust.ps1", include_str!("image/rust.ps1")),
    ("rust.py", include_str!("image/rust.py")),
    ("screen.ps1", include_str!("image/screen.ps1")),
    ("setup.ps1", include_str!("image/setup.ps1")),
    ("SetupComplete.cmd", include_str!("image/SetupComplete.cmd")),
    ("tools.ps1", include_str!("image/tools.ps1")),
    ("unattend.xml", include_str!("image/unattend.xml")),
    ("updates.ps1", include_str!("image/updates.ps1")),
    ("winpeshl.ini", include_str!("image/winpeshl.ini")),
];

/// What the operator wants in the image.
#[derive(Clone, Debug, Default)]
pub struct Order {
    pub name: String,
    /// An installation medium of Windows Server 2025 instead of Microsoft's evaluation.
    pub medium: Option<PathBuf>,
    /// The updates Microsoft offers for it.
    pub updates: bool,
    pub build_tools: bool,
    /// The version of Rust.
    pub rust: Option<String>,
    /// A script that runs as administrator, or in a change as the system, when everything else is there.
    pub more: Option<PathBuf>,
}

impl Order {
    pub(super) fn check(&self) -> std::result::Result<(), String> {
        if !is_name(&self.name) {
            return Err(format!("{:?} is no name for an image", self.name));
        }
        let version = |text: &str| {
            text.split('.').count() == 3
                && text
                    .split('.')
                    .all(|n| (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
        };
        if self.rust.as_deref().is_some_and(|rust| !version(rust)) {
            return Err("a version of Rust is like 1.101.0".into());
        }
        Ok(())
    }
}

pub(super) fn unprepared(why: impl Into<String>) -> Error {
    Error::Preparation(why.into())
}

/// How long the licence lasts, from the last line of a build that worked.
fn minutes(last: &str) -> Option<u64> {
    last.strip_prefix("built ")?.parse().ok()
}

/// Why a new evaluation may not take the place of the image `name`: an activation is paid for.
fn replaces_activated(root: &Path, name: &str) -> Option<String> {
    let image = Image::open(root, name).ok()?;
    (matches!(image.licence, Licence::Activated { .. }) || image.licence.is_kept()).then(|| {
        format!(
            "Windows image {name} is activated or about to be, and a new image in its place would lose that. --change changes it in place, and another --name builds one beside it"
        )
    })
}

impl Windows {
    /// Builds an image and puts it in the place of one of its name; `say` gets every line on the way. It takes half an hour
    /// or more. Its network is refused what those of jobs are, with what `guard` says.
    pub fn build(
        &self,
        root: &Path,
        order: &Order,
        guard: &net::Guard,
        say: &mut dyn FnMut(&str),
    ) -> Result<Image> {
        order.check().map_err(unprepared)?;
        self.setup().check().map_err(unprepared)?;
        room::beside_worker(MEMORY).map_err(|short| unprepared(format!("not now: {short}")))?;
        let work = claim(root, ROOM)?;
        if let Some(why) = replaces_activated(root, &order.name) {
            return Err(unprepared(why));
        }
        fs::create_dir(work.join("s"))?;
        for (name, text) in FILES {
            fs::write(work.join("s").join(name), text)?;
        }
        let rules = net::build_rules(&net::host_addresses()?, guard);
        fs::write(work.join(RULES), rules)?;
        for (from, name) in [
            (&self.cloud_hypervisor, "cloud-hypervisor"),
            (&self.firmware, "CLOUDHV.fd"),
            (&self.agent, "sentinel-agent.exe"),
        ] {
            fs::copy(from, work.join(name))?;
        }
        fs::set_permissions(
            work.join("cloud-hypervisor"),
            fs::Permissions::from_mode(0o755),
        )?;
        if let Some(more) = &order.more {
            fs::copy(more, work.join("more.ps1"))?;
        }
        let mut words = vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".to_owned()];
        match &order.medium {
            Some(medium) => {
                clone_file(medium, &work.join("windows.iso"))?;
                words.push("WINDOWS=/w/windows.iso".into());
            }
            None => words.extend([
                format!("WINDOWS=/kept/{EVALUATION}"),
                format!("WINDOWS_URL={EVALUATION_URL}"),
                format!("WINDOWS_SHA256={EVALUATION_SHA256}"),
            ]),
        }
        words.extend([
            format!("UPDATES={}", u8::from(order.updates)),
            format!("BUILD_TOOLS={}", u8::from(order.build_tools)),
            format!("RUST={}", order.rust.as_deref().unwrap_or_default()),
            format!("MORE={}", u8::from(order.more.is_some())),
        ]);
        let last = self.run(&work, &dir(root).join(KEPT), &words, say)?;
        let minutes =
            minutes(&last).ok_or_else(|| unprepared(format!("the image was not built: {last}")))?;

        let left = i64::try_from(Duration::from_secs(minutes * 60).as_millis()).unwrap_or(i64::MAX);
        let image = Image {
            name: order.name.clone(),
            disk: PathBuf::new(),
            id: String::new(),
            bytes: 0,
            licence: Licence::Trial {
                ends_ms: UnixMillis::now().0.saturating_add(left),
            },
        };
        put(root, &work, image)
    }

    /// Runs the scripts within their limits. The last line they said.
    fn run(
        &self,
        work: &Path,
        kept: &Path,
        words: &[String],
        say: &mut dyn FnMut(&str),
    ) -> Result<String> {
        let mut child = crate::microvm::systemd_user("systemd-run")
            .args(["--scope", "--quiet", "--collect", "--unit", UNIT])
            .args([
                "-p",
                &format!("MemoryMax={MEMORY}"),
                "-p",
                CPUS,
                "-p",
                TASKS,
                "-p",
                TIME,
                "--",
                "bash",
            ])
            .arg(work.join("s/box.sh"))
            .args([work, kept])
            .args(words)
            .args(["bash", "/w/s/build.sh"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut last = String::new();
        let said = child.stdout.take();
        let pid = child.id();
        let (going, ended) = mpsc::channel();
        let held = thread::scope(|scope| {
            // It writes many gigabytes, beside jobs. Whoever cannot be held back does not.
            let holding = scope.spawn(move || {
                let held = memory::keep_writing_in_pieces(pid, &format!("{UNIT}.scope"), &ended);
                if held.is_err() {
                    let _ = stop_unit(SYSTEMCTL.as_ref(), UNIT);
                }
                held
            });
            let read = (|| {
                for line in said
                    .into_iter()
                    .flat_map(|said| BufReader::new(said.take(MAX_SAID)).split(b'\n'))
                {
                    let line = String::from_utf8_lossy_owned(line?);
                    let line = line.trim();
                    if !line.is_empty() {
                        say(line);
                        line.clone_into(&mut last);
                    }
                }
                Ok(())
            })();
            drop(going);
            let held = holding.join().unwrap_or_else(|panic| resume_unwind(panic));
            read.and(held)
        });
        let status = child.wait()?;
        held?;
        if !status.success() && is_ended(work) {
            return Err(unprepared(
                "the worker has ended this, because its jobs need the memory: build the image when fewer of them run",
            ));
        }
        if !status.success() {
            return Err(unprepared(format!("the image was not built: {last}")));
        }
        Ok(last)
    }
}

/// What is worked on, for one at a time, and removed when this goes.
pub(super) struct Work {
    root: PathBuf,
    path: PathBuf,
    _lock: fs::File,
}

impl std::ops::Deref for Work {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = clear(&self.root, &self.path);
    }
}

/// Held by whoever makes or changes an image.
pub(super) fn lock(root: &Path) -> Result<fs::File> {
    let images = dir(root);
    fs::create_dir_all(&images)?;
    let lock = fs::File::create(images.join(LOCK))?;
    if lock.try_lock().is_err() {
        return Err(unprepared("another image is being made"));
    }
    Ok(lock)
}

/// Finishes the image that was being put in its place, and removes everything else that was cut off, with its machine.
fn tidy(root: &Path) -> Result<()> {
    paid::tidy(root)?;
    let work = dir(root).join(WORK);
    settle(root, &work)?;
    clear(root, &work)
}

/// Before the machine `attempt` starts over the copy in `work`: it outlives a command that is killed, and whoever clears the
/// directory ends it.
pub(super) fn note_machine(work: &Path, attempt: AttemptId) -> io::Result<()> {
    fs::write(work.join(MACHINE), attempt.to_string())
}

/// Whether there are `room` bytes, or will be within `patience`.
fn has_room(mut free: impl FnMut() -> Option<u64>, room: u64, patience: Duration) -> bool {
    let started = Instant::now();
    while free().is_some_and(|free| free < room) {
        if started.elapsed() >= patience {
            return false;
        }
        thread::sleep(Duration::from_millis(100));
    }
    true
}

/// The empty directory for a new disk, if nobody else makes one and there are `room` bytes.
pub(super) fn claim(root: &Path, room: u64) -> Result<Work> {
    let lock = lock(root)?;
    fs::create_dir_all(dir(root).join(KEPT))?;
    let path = dir(root).join(WORK);
    // The kernel gives back the disk of a machine that was ended some time after its last process is gone.
    let patience = match path.exists() {
        true => Duration::from_secs(60),
        false => Duration::ZERO,
    };
    tidy(root)?;
    if !has_room(|| crate::spool::free_bytes(root), room, patience) {
        return Err(unprepared(format!(
            "this needs {} GiB of free space while it runs",
            room.div_ceil(1 << 30)
        )));
    }
    fs::create_dir(&path)?;
    Ok(Work {
        root: root.to_owned(),
        path,
        _lock: lock,
    })
}

/// What the machines of a change may take, one after the other: its worker leaves that out of what it offers until this goes,
/// also while none of them runs.
pub(super) fn hold_memory(work: &Path, bytes: u64) -> Result<fs::File> {
    let mut held = fs::File::create_new(work.join(TAKES))?;
    held.lock()?;
    held.write_all(bytes.to_string().as_bytes())?;
    Ok(held)
}

/// A change of an image, as its worker sees it.
struct Change {
    bytes: u64,
    /// Its command lives.
    goes_on: bool,
    machine: Option<AttemptId>,
}

fn change(root: &Path) -> Option<Change> {
    let work = dir(root).join(WORK);
    let mut takes = fs::File::open(work.join(TAKES)).ok()?;
    let mut bytes = String::new();
    takes.read_to_string(&mut bytes).ok()?;
    Some(Change {
        bytes: bytes.parse().ok()?,
        goes_on: matches!(takes.try_lock_shared(), Err(fs::TryLockError::WouldBlock)),
        machine: fs::read_to_string(work.join(MACHINE))
            .ok()
            .and_then(|attempt| attempt.parse().ok()),
    })
}

/// The memory that a change of an image beside this worker may take now. Of one that was killed a machine may be left, which
/// `runs` tells by its scope.
pub(crate) fn change_takes(root: &Path, runs: impl FnOnce(&str) -> bool) -> u64 {
    change(root)
        .filter(|change| {
            change.goes_on
                || change
                    .machine
                    .is_some_and(|attempt| runs(&scope_name(root, attempt)))
        })
        .map_or(0, |change| change.bytes)
}

/// Whether a worker has ended what is made in `work`.
pub(super) fn is_ended(work: &Path) -> bool {
    work.join(ENDED).exists()
}

/// Ends a build or a change that began before its worker could leave its memory out of what it offers.
pub(crate) fn end_for_jobs(root: &Path) {
    let _ = fs::write(dir(root).join(WORK).join(ENDED), "");
    let _ = stop_unit(SYSTEMCTL.as_ref(), UNIT);
    let until = Instant::now() + END_PATIENCE;
    // A machine may be on its way into its scope, and the next one may follow before the command has looked.
    while let Some(Change {
        goes_on,
        machine: Some(attempt),
        ..
    }) = change(root)
    {
        let stopped = stop_unit(SYSTEMCTL.as_ref(), &unit_name(root, attempt));
        if Instant::now() >= until || !goes_on && stopped.is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Finishes or removes what a worker or a command that was killed left of an image it made.
pub(super) fn sweep(root: &Path) {
    if dir(root).exists()
        && let Ok(_lock) = lock(root)
    {
        let _ = tidy(root);
    }
}

/// Puts the new disk in `work` in the place of the image's own, with an id of its own.
pub(super) fn put(root: &Path, work: &Path, mut image: Image) -> Result<Image> {
    let there = dir(root).join(&image.name);
    fs::create_dir_all(&there)?;
    let made = work.join(DISK);
    fs::set_permissions(&made, fs::Permissions::from_mode(0o444))?;
    let mut id = [0; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut id)?;
    image.id = format!("sha256:{}", blake3::Hash::from_bytes(id).to_hex());
    image.bytes = fs::metadata(&made)?.len();
    image.disk = there.join(DISK);
    // From here on whoever is cut off is followed by one that goes on.
    image.write(work)?;
    settle(root, work)?;
    Ok(image)
}

/// Puts the disk in `work` where the record beside it says, if there is one, which is written last. A power cut or the end of
/// the worker at any step leaves something this goes on from, and no moment has a record with the licence of another disk.
pub(super) fn settle(root: &Path, work: &Path) -> Result<()> {
    let record = work.join(META);
    let text = match fs::read(&record) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        text => text?,
    };
    let Some(image) = Image::recorded(root, &text) else {
        return Ok(());
    };
    let there = dir(root).join(&image.name);
    fs::create_dir_all(&there)?;
    if work.join(DISK).exists() {
        let now = Image::open(root, &image.name);
        if now.is_ok_and(|now| now.licence == image.licence && now.bytes == image.bytes) {
            // Changed in place: what the old record says holds for the new disk, and jobs go on.
        } else if let Err(error) = fs::remove_file(there.join(META))
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error.into());
        }
        sync_dir(&there)?;
        fs::rename(work.join(DISK), &image.disk)?;
        sync_dir(&there)?;
    }
    fs::rename(record, there.join(META))?;
    sync_dir(&there)?;
    sync_dir(work)?;
    Ok(())
}

/// Ends a build or a machine that may still run and removes the directory, part of which belongs to the account's other users.
fn clear(root: &Path, work: &Path) -> Result<()> {
    stop_unit(SYSTEMCTL.as_ref(), UNIT)?;
    if let Ok(attempt) = fs::read_to_string(work.join(MACHINE))
        && let Ok(attempt) = attempt.parse()
        && vm_dir(root, attempt).exists()
    {
        remove_named_with(SYSTEMCTL.as_ref(), root, attempt)?;
    }
    if fs::remove_dir_all(work).is_ok() || !work.exists() {
        return Ok(());
    }
    let removed = podman::command()
        .args(["--transient-store", "unshare", "rm", "-rf", "--"])
        .arg(work)
        .status()?;
    if !removed.success() || work.exists() {
        return Err(Error::Io(io::Error::other(format!(
            "cannot remove {}",
            work.display()
        ))));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_that_comes_back_late_is_waited_for_and_no_other() {
        let long = Duration::from_secs(60);
        let mut seen = [1, 1, 5].into_iter();
        assert!(has_room(|| seen.next(), 5, long));
        assert_eq!(seen.next(), None);
        assert!(!has_room(|| Some(4), 5, Duration::ZERO));
        assert!(has_room(|| None, 5, Duration::ZERO));
    }

    #[test]
    fn an_order_names_an_image_and_a_version_and_nothing_a_shell_would_read() {
        let order = |name: &str, rust: Option<&str>| {
            let rust = rust.map(str::to_owned);
            Order {
                name: name.into(),
                rust,
                ..Order::default()
            }
            .check()
        };
        assert!(order("server", None).is_ok());
        assert!(order("server", Some("1.101.0")).is_ok());
        for rust in ["", "stable", "1.101", "1.101.0 x", "1.1.$(id)", "1..0"] {
            assert!(order("server", Some(rust)).is_err(), "{rust}");
        }
        for name in ["", ".build", ".kept", "a b", "../a"] {
            assert!(order(name, None).is_err(), "{name}");
        }
    }

    #[test]
    fn a_new_evaluation_does_not_take_the_place_of_an_activation() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let licences = [
            (Licence::Trial { ends_ms: 7 }, false),
            (Licence::kept(), true),
            (
                Licence::Activated {
                    edition: "ServerDatacenter".into(),
                    channel: "Retail".into(),
                },
                true,
            ),
        ];
        assert_eq!(replaces_activated(root, "server"), None);
        for (licence, refused) in licences {
            let disk = dir(root).join("server").join(DISK);
            fs::create_dir_all(disk.parent().unwrap()).unwrap();
            fs::write(&disk, [1; 4096]).unwrap();
            let image = Image {
                name: "server".into(),
                disk,
                id: format!("sha256:{}", "a".repeat(64)),
                bytes: 4096,
                licence,
            };
            image.publish(root).unwrap();
            assert_eq!(replaces_activated(root, "server").is_some(), refused);
        }
    }

    #[test]
    fn only_a_build_that_says_so_worked() {
        assert_eq!(minutes("built 259200"), Some(259_200));
        for last in ["", "built", "built -1", "windows-image: FAILED: built 3"] {
            assert_eq!(minutes(last), None, "{last}");
        }
    }

    /// The rules themselves are tested where they are made.
    #[test]
    fn a_build_has_the_refusals_of_jobs_before_it_fetches_anything_and_none_of_its_own() {
        let script = FILES.iter().find(|(n, _)| *n == "build.sh").unwrap().1;
        assert!(!script.contains("chain forward"), "a second list");
        let (before, load) = script.split_once("rules=$(cat ").unwrap();
        assert!(!before.contains("\nfetch ") && !before.contains("then fetch "));
        assert!(load.starts_with(&format!("{RULES})\n")), "{load}");
        let (load, _) = load.split_once("\n\n").unwrap();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(RULES), "table ip6 x {}\n").unwrap();
        // Real nft exits with 0 for `-f - </dev/null` too, and with 1 for `list` of a table that is not there.
        for (loaded, listed, goes_on) in [(0, 0, true), (0, 1, false), (1, 0, false)] {
            let script = format!(
                "set -euo pipefail\nfail() {{ exit 1; }}\nnft() {{ if [ \"$1\" = list ]; then return {listed}; fi; cat >/dev/null; return {loaded}; }}\nrules=$(cat {load}\n"
            );
            let run = std::process::Command::new("bash")
                .args(["-c", &script])
                .current_dir(dir.path())
                .output()
                .unwrap();
            assert_eq!(run.status.success(), goes_on, "{loaded} {listed}");
        }
    }

    /// Runs `run` with a function of the script that makes the image and `stubs` for the machine. Its exit code and output.
    fn ran(function: &str, stubs: &str, run: &str) -> (Option<i32>, String) {
        let script = FILES.iter().find(|(n, _)| *n == "build.sh").unwrap().1;
        let (_, body) = script.split_once(&format!("\n{function}() {{")).unwrap();
        let (body, _) = body.split_once("\n}\n").unwrap();
        let script = format!(
            "set -euo pipefail\nfail() {{ echo \"failed after $starts\"; exit 1; }}\nsleep() {{ :; }}\nstarts=0\n{stubs}\n{function}() {{{body}\n}}\n{run}\necho \"$starts\"\n"
        );
        let out = std::process::Command::new("bash")
            .args(["-c", &script])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        (out.status.code(), said)
    }

    /// Windows Server 2025 without its Defender says so itself: its installer is done, and waits for another start.
    #[test]
    fn a_windows_that_waits_for_another_start_gets_it_and_not_for_ever() {
        for (ends, code, said) in [
            ("0", 0, "0"),
            ("3 0", 0, "1"),
            // It starts once more by itself, which ends the connection.
            ("3 255 0", 0, "1"),
            ("3 3 3 3 3 3", 1, "failed after 6"),
            ("255 255 255 255 255 255", 1, "failed after 0"),
            ("1", 1, "failed after 0"),
        ] {
            let stubs = format!(
                "ends=({ends}) asked=0\nanswers() {{ :; }}\nagain() {{ starts=$((starts + 1)); }}\n\
                 there() {{ asked=$((asked + 1)); return \"${{ends[asked - 1]}}\"; }}"
            );
            let ran = ran("settled", &stubs, "settled");
            assert_eq!(ran, (Some(code), said.to_owned()), "{ends}");
        }
    }

    /// It answers twice more before it goes down, then not at all, and then it is another start.
    #[test]
    fn a_windows_that_still_goes_down_has_not_started_again() {
        let stubs = "machine=$$ started=when asked=$(mktemp)\n\
            there() { case $1 in Restart*) return 255;; esac; echo >>\"$asked\"; case $(wc -l <\"$asked\") in 1|2|3) printf 1000;; 4|5) return 255;; *) printf 1300;; esac; }";
        let ran = ran(
            "again",
            stubs,
            "again 60; starts=$(wc -l <\"$asked\"); rm \"$asked\"",
        );
        assert_eq!(ran, (Some(0), "6".to_owned()));
    }

    /// In a Windows that takes its disk for safe, `Write-VolumeCache` of activate.ps1 asks the disk for nothing.
    #[test]
    fn a_finished_image_has_its_disk_confirm_what_was_written() {
        let file = |name: &str| FILES.iter().find(|(n, _)| *n == name).unwrap().1;
        assert!(file("setup.ps1").contains(r"C:\sentinel\flush.ps1 off"));
        let finish = file("finish.ps1");
        let on = finish.find("\n& C:\\sentinel\\flush.ps1 on\n").unwrap();
        assert!(on < finish.find(r"Remove-Item -Recurse C:\sentinel").unwrap());
        assert!(finish.starts_with("# The last step") && !finish.contains("flush.ps1 off"));
    }

    /// Podman's own words, and the longest directory of an account that systemd makes.
    #[test]
    fn podman_takes_the_way_to_its_files_wherever_the_worker_has_its_data() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir
            .path()
            .join("a-data-directory-with-a-long-name/microvm/windows/.build");
        fs::create_dir_all(work.join("s")).unwrap();
        for (name, text) in FILES {
            fs::write(work.join("s").join(name), text).unwrap();
        }
        let podman = dir.path().join("podman");
        fs::write(
            &podman,
            "#!/bin/bash\nwhile [ \"$1\" != --runroot ]; do shift; done\n[ ${#2} -le 50 ] || { echo 'Error: the specified runroot is longer than 50 characters' >&2; exit 125; }\necho \"podman was asked\" >&2; exit 3\n",
        )
        .unwrap();
        fs::set_permissions(&podman, fs::Permissions::from_mode(0o755)).unwrap();
        let ran = std::process::Command::new("bash")
            .arg(work.join("s/box.sh"))
            .args([&work, dir.path()])
            .arg("true")
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .env("XDG_RUNTIME_DIR", "/run/user/4294967294")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&ran.stderr);
        assert_eq!(ran.status.code(), Some(3), "{said}");
    }

    /// Whatever runs of Microsoft's installer runs as administrator in the image of every job.
    #[test]
    fn the_build_tools_are_run_by_nothing_that_does_not_look_at_their_signature() {
        let script = FILES.iter().find(|(n, _)| *n == "tools.ps1").unwrap().1;
        assert_eq!(script.matches("Start-Process").count(), 1);
        let (_, run) = script.split_once("function Run(").unwrap();
        let (_, first) = run.split_once("{\n").unwrap();
        assert!(
            first
                .trim_start()
                .starts_with("Assert-Microsoft $program\n")
        );
        for line in script.lines().filter(|l| l.contains("vs_BuildTools.exe")) {
            assert!(
                line.contains("Run ")
                    || line.trim_start().starts_with("Remove-Item ")
                    || line.contains(".DownloadFile("),
                "{line}"
            );
        }
    }

    /// The builder takes a script without this line for one that broke off.
    #[test]
    fn every_script_says_that_it_got_to_its_end() {
        let file = |name: &str| FILES.iter().find(|(n, _)| *n == name).unwrap().1;
        let ran: Vec<_> = file("build.sh")
            .lines()
            .filter_map(|line| line.trim().strip_prefix("script "))
            .map(|line| line.split(' ').next().unwrap())
            .collect();
        assert_eq!(
            ran,
            [
                "display", "screen", "pwsh", "updates", "tools", "rust", "finish"
            ]
        );
        for name in ran {
            let said = format!("'{name} done'");
            let said = if name == "tools" {
                "'build tools done'"
            } else {
                &said
            };
            assert!(
                file(&format!("{name}.ps1"))
                    .lines()
                    .any(|line| line == said),
                "{name}"
            );
        }
    }
}
