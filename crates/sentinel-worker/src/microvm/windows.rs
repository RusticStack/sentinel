//! Windows machines: the images an operator had built, whether one may take jobs, and how a job's machine starts from one.
//!
//! An image is a directory below `microvm/windows` with the installed disk, which is never written again, and `image.json`,
//! which is written last. A machine is a Cloud Hypervisor one like a Linux guest's, with a disk that holds only what differs
//! from the image; its snapshots are those of [`snapshot`], one for each shape.

mod build;
mod change;
mod licence;
mod paid;

pub use build::Order;
pub(crate) use build::{change_takes, end_for_jobs};
pub use change::{Changed, Seen};
pub use licence::Key;
pub(crate) use licence::taken as activation_takes;
pub use sentinel_protocol::windows::Licence;

use std::{
    ffi::OsStr,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
};

use sentinel_core::{AttemptId, UnixMillis};
use sentinel_protocol::summary::GuestImageRecord;

use super::{
    DIR, Disk, GuestImage, ImageLease, Monitor, Mount, Network, SYSTEMCTL, Setup, System, Vm,
    canceled_start, memory, qcow2, snapshot, undo_start, vm_dir,
};
use crate::{Error, Result, podman::Limits};

/// Starts once what the first step of a job needs, so that it is in the memory that is saved.
const WARM_UP: [&str; 5] = [
    "powershell",
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    "powershell -NoProfile -Command 1; if (Get-Command pwsh -ErrorAction Ignore) { pwsh -NoProfile -Command 1 }; cmd /c exit; Get-CimInstance Win32_OperatingSystem; \
     if (Get-Command git -ErrorAction Ignore) { git --version }",
];

/// The name of an image's disk and of what is known about it.
const DISK: &str = "disk.raw";
const META: &str = "image.json";
const META_FORMAT: u64 = 1;
const MAX_META_BYTES: u64 = 64 << 10;
/// An evaluation shuts machines down once it has ended, so an image stops taking jobs some time before.
const TRIAL_MARGIN: Duration = Duration::from_secs(24 * 3600);

/// The operator's `[microvm.windows]`.
#[derive(Clone, Debug)]
pub struct Windows {
    pub cloud_hypervisor: PathBuf,
    /// The UEFI firmware (`CLOUDHV.fd`).
    pub firmware: PathBuf,
    /// The agent that machines run (`sentinel-agent.exe`), whichever their image was made with.
    pub agent: PathBuf,
    /// The image jobs get.
    pub image: String,
    /// Whether an evaluation may take jobs: only the operator can say that they are a trial.
    pub trial: bool,
}

/// An image that is complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub name: String,
    pub disk: PathBuf,
    /// A new one for every build, in the form of a digest.
    pub id: String,
    /// The size of the disk as a machine sees it.
    pub bytes: u64,
    pub licence: Licence,
}

fn dir(root: &Path) -> PathBuf {
    root.join(DIR).join("windows")
}

fn is_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_digest(id: &str) -> bool {
    id.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

impl Image {
    pub fn open(root: &Path, name: &str) -> std::result::Result<Image, String> {
        let missing = |why: &str| format!("Windows image {name}: {why}");
        if !is_name(name) {
            return Err(missing("not a name of an image"));
        }
        let dir = dir(root).join(name);
        let meta = dir.join(META);
        if !fs::metadata(&meta).is_ok_and(|m| m.is_file() && m.len() <= MAX_META_BYTES) {
            return Err(missing("this worker has built none of that name"));
        }
        let image = fs::read(meta)
            .ok()
            .and_then(|text| Image::parse(name, dir.join(DISK), &text))
            .ok_or_else(|| missing("its record cannot be read"))?;
        match fs::metadata(&image.disk) {
            Ok(disk) if disk.is_file() && disk.len() == image.bytes => Ok(image),
            _ => Err(missing("its disk is gone or was changed")),
        }
    }

    fn parse(name: &str, disk: PathBuf, text: &[u8]) -> Option<Image> {
        let value: serde_json::Value = serde_json::from_slice(text).ok()?;
        if value.get("format")?.as_u64()? != META_FORMAT {
            return None;
        }
        Some(Image {
            name: name.to_owned(),
            disk,
            id: value
                .get("id")?
                .as_str()
                .filter(|id| is_digest(id))?
                .to_owned(),
            bytes: value.get("bytes")?.as_u64().filter(|bytes| *bytes > 0)?,
            licence: serde_json::from_value(value.get("licence")?.clone()).ok()?,
        })
    }

    /// Completes an image whose disk is in place.
    pub fn publish(&self, root: &Path) -> io::Result<()> {
        if !is_name(&self.name) || self.disk != dir(root).join(&self.name).join(DISK) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.write(&dir(root).join(&self.name))
    }

    /// Writes the record into `at` and returns once it is on the disk: an activation is paid for, and neither its beginning
    /// nor its end may be forgotten with the power.
    fn write(&self, at: &Path) -> io::Result<()> {
        let staged = at.join(".image.json");
        let mut file = fs::File::create(&staged)?;
        file.write_all(self.record().as_bytes())?;
        file.sync_all()?;
        fs::rename(staged, at.join(META))?;
        crate::sync_dir(at)
    }

    fn record(&self) -> String {
        serde_json::json!({
            "format": META_FORMAT,
            "name": self.name,
            "id": self.id,
            "bytes": self.bytes,
            "licence": self.licence,
        })
        .to_string()
    }

    /// The image that a record outside its directory is of.
    fn recorded(root: &Path, text: &[u8]) -> Option<Image> {
        let value: serde_json::Value = serde_json::from_slice(text).ok()?;
        let name = value.get("name")?.as_str().filter(|name| is_name(name))?;
        Image::parse(name, dir(root).join(name).join(DISK), text)
    }

    /// Why the image takes no jobs at `now`, if it does not. Neither a passed nor a failed job may come from a Windows that
    /// was about to stop working.
    pub fn refusal(&self, trial: bool, now: UnixMillis) -> Option<String> {
        let name = &self.name;
        match &self.licence {
            Licence::Activated { .. } => None,
            Licence::Trial { .. } if !trial => Some(format!(
                "Windows image {name} is an evaluation, which takes jobs only where [microvm.windows] says trial = true"
            )),
            Licence::Trial { ends_ms } => {
                let margin = i64::try_from(TRIAL_MARGIN.as_millis()).unwrap_or(i64::MAX);
                (now.0.saturating_add(margin) >= *ends_ms).then(|| {
                    format!("the evaluation in Windows image {name} has ended or ends within a day")
                })
            }
            Licence::Refused { reason } => {
                Some(format!("Windows image {name} is not activated: {reason}"))
            }
        }
    }

    /// The part of its snapshots' names that says whose they are.
    fn key(&self) -> String {
        blake3::hash(format!("windows\0{}\0{}", self.name, self.id).as_bytes()).to_hex()[..32]
            .to_owned()
    }
}

/// The keys of all complete images, whose snapshots are kept.
pub(super) fn keys(root: &Path) -> Vec<String> {
    let entries = fs::read_dir(dir(root)).into_iter().flatten().flatten();
    entries
        .filter_map(|entry| Image::open(root, entry.file_name().to_str()?).ok())
        .map(|image| image.key())
        .collect()
}

/// Gives a copy up that Microsoft may have activated, and with it that activation. Whether there was one.
pub fn discard_activation(root: &Path) -> Result<bool> {
    paid::discard(root)
}

impl Windows {
    fn setup(&self) -> Setup {
        Setup {
            monitor: Monitor::CloudHypervisor(self.cloud_hypervisor.clone()),
            kernel: self.firmware.clone(),
            // Its Linux build is the way to the one in the machine.
            agent: crate::step_agent::program().to_owned(),
            guest_agent: Some(self.agent.clone()),
            snapshots: true,
            warm_up: Some(WARM_UP.map(str::to_owned).to_vec()),
        }
    }

    /// Removes the snapshots of a former Cloud Hypervisor or firmware. The count removed.
    pub fn remove_former(&self, root: &Path) -> io::Result<usize> {
        build::sweep(root);
        self.setup().remove_former_snapshots(root, None)
    }

    /// What the controller is told of the image, if there is one.
    pub fn said(&self, root: &Path, now: UnixMillis) -> Option<sentinel_protocol::windows::Image> {
        let image = Image::open(root, &self.image).ok()?;
        Some(sentinel_protocol::windows::Image {
            refusal: self.check(root, now).err(),
            name: image.name,
            id: image.id,
            licence: image.licence,
            activating: false,
            failed: None,
        })
    }

    /// Whether this worker can take a Windows job now, or why not.
    pub fn check(&self, root: &Path, now: UnixMillis) -> std::result::Result<Image, String> {
        self.setup().check()?;
        let image = Image::open(root, &self.image)?;
        match image.refusal(self.trial, now) {
            Some(why) => Err(why),
            None => Ok(image),
        }
    }
}

/// Starts the machine of a Windows job. `cancel` ends it as it ends a Linux guest's start.
#[allow(clippy::too_many_arguments)]
pub fn start(
    root: &Path,
    windows: &Windows,
    attempt: AttemptId,
    limits: Limits,
    workspace: &Path,
    mounts: &[Mount],
    network: Network,
    cancel: &AtomicBool,
) -> Result<Vm> {
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return Err(canceled_start());
    }
    let image = windows
        .check(root, UnixMillis::now())
        .map_err(Error::Preparation)?;
    boot(
        root,
        &windows.setup(),
        &image,
        attempt,
        limits,
        workspace,
        mounts,
        network,
        Disk::Disposable,
        cancel,
    )
}

/// Starts a machine from an image, whatever its licence.
#[allow(clippy::too_many_arguments)]
fn boot(
    root: &Path,
    setup: &Setup,
    image: &Image,
    attempt: AttemptId,
    limits: Limits,
    workspace: &Path,
    mounts: &[Mount],
    network: Network,
    disk: Disk,
    cancel: &AtomicBool,
) -> Result<Vm> {
    let shape = snapshot::Shape {
        system: System::Windows,
        vcpus: u64::from(limits.cpu_millis.div_ceil(1000).max(1)),
        mib: memory::guest_bytes(System::Windows.counted(limits.memory_bytes)) >> 20,
        scratch_bytes: image.bytes.min(qcow2::MAX_BYTES),
        // Its agent is on it.
        net: true,
        engine: false,
    };
    let guest = GuestImage {
        record: GuestImageRecord {
            digest: image.id.clone(),
            rootfs_bytes: image.bytes,
            built: false,
            build_ns: None,
        },
        lease: ImageLease::take(&image.disk),
        rootfs: image.disk.clone(),
        env: Vec::new(),
        user: String::new(),
    };
    let dir = vm_dir(root, attempt);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let started = Vm::boot(
        root,
        setup,
        attempt,
        &image.key(),
        guest,
        None,
        None,
        shape,
        limits,
        workspace,
        mounts,
        network,
        disk,
        cancel,
        &dir,
    );
    started.map_err(|error| undo_start(OsStr::new(SYSTEMCTL), root, attempt, error))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 3600 * 1000;

    fn image(root: &Path, licence: Licence) -> Image {
        let disk = dir(root).join("server").join(DISK);
        fs::create_dir_all(disk.parent().unwrap()).unwrap();
        fs::write(&disk, [1; 4096]).unwrap();
        Image {
            name: "server".into(),
            disk,
            id: format!("sha256:{}", "a".repeat(64)),
            bytes: 4096,
            licence,
        }
    }

    #[test]
    fn only_a_complete_image_opens_and_it_is_the_one_that_was_built() {
        let root = tempfile::tempdir().unwrap();
        for licence in [
            Licence::Trial { ends_ms: 7 * DAY },
            Licence::Activated {
                edition: "ServerDatacenter".into(),
                channel: "Retail".into(),
            },
            Licence::Refused {
                reason: "0xC004F050".into(),
            },
        ] {
            let built = image(root.path(), licence);
            let _ = fs::remove_file(built.disk.with_file_name(META));
            assert!(Image::open(root.path(), "server").is_err());
            assert!(keys(root.path()).is_empty());
            built.publish(root.path()).unwrap();
            assert_eq!(Image::open(root.path(), "server").unwrap(), built);
            assert_eq!(keys(root.path()), [built.key()]);
        }
        fs::write(dir(root.path()).join("server").join(DISK), [1; 10]).unwrap();
        let why = Image::open(root.path(), "server").unwrap_err();
        assert!(why.contains("changed"), "{why}");
        for name in ["", "..", "../server", "a/b", ".hidden"] {
            assert!(Image::open(root.path(), name).is_err(), "{name}");
        }
    }

    #[test]
    fn an_image_that_would_stop_working_takes_no_jobs() {
        let root = tempfile::tempdir().unwrap();
        let trial = image(root.path(), Licence::Trial { ends_ms: 10 * DAY });
        let refusal = |image: &Image, trial, day: i64| image.refusal(trial, UnixMillis(day * DAY));
        assert_eq!(refusal(&trial, true, 1), None);
        assert!(refusal(&trial, false, 1).unwrap().contains("trial = true"));
        assert!(
            refusal(&trial, true, 9)
                .unwrap()
                .contains("ends within a day")
        );
        assert!(refusal(&trial, true, 20).unwrap().contains("ended"));
        let bought = image(
            root.path(),
            Licence::Activated {
                edition: "ServerDatacenter".into(),
                channel: "Retail".into(),
            },
        );
        assert_eq!(refusal(&bought, false, 2000), None);
        let refused = image(
            root.path(),
            Licence::Refused {
                reason: "no more activations".into(),
            },
        );
        assert!(
            refusal(&refused, true, 1)
                .unwrap()
                .contains("no more activations")
        );
    }
}
