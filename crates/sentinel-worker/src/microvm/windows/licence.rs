//! Turns an evaluation into a licensed Windows: once for an image, because every activation may be one of a few.
//!
//! It happens on a copy of the image's disk, in machines like those of jobs, so that Windows finds the same hardware later.
//! What they wrote is put into the copy after each. The edition is changed in machines without a network, and only when
//! Windows names the new one after a restart and the key is found nowhere is there a machine with a way to Microsoft: what
//! goes wrong before costs no activation. The evaluation is replaced only by a Windows that says it is activated.
//!
//! Windows keeps the key for itself in its licence store and does not need the other copies to activate. The disks the
//! machines wrote into are overwritten before they are deleted, whoever deletes them (`SCRUB`).

use std::{
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

use sentinel_core::AttemptId;
use sentinel_pipeline::run::StepCommand;
use sentinel_protocol::{agent::SYSTEM, secrets::SecretBytes};

use super::{DISK, Image, Licence, Windows, build};
use crate::{
    Error, Result,
    microvm::{Network, SCRUB, Vm, qcow2::Overlay, templates},
    podman::{Exit, Limits},
};

const MEMORY: u64 = 4 << 30;
const CPU_MILLIS: u32 = 4000;
/// Turning one edition into another installs packages.
const CONVERT: Duration = Duration::from_secs(1800);
const ACTIVATE: Duration = Duration::from_secs(600);
const STOP: Duration = Duration::from_secs(600);
const MAX_REASON: usize = 400;
/// What the machines write beside the copy, and what the copy grows by.
const WRITTEN: u64 = 20 << 30;

/// The key is in the environment of this one process. DISM takes it only as an argument, and writes that to its log.
const CONVERT_SCRIPT: &str = include_str!("image/convert.ps1");
const CLEAR_SCRIPT: &str = concat!(
    include_str!("image/key.ps1"),
    include_str!("image/clear.ps1"),
    include_str!("image/state.ps1")
);
const ACTIVATE_SCRIPT: &str = concat!(
    include_str!("image/key.ps1"),
    include_str!("image/activate.ps1")
);
const STATE_SCRIPT: &str = concat!(
    include_str!("image/key.ps1"),
    include_str!("image/state.ps1")
);

/// What the administrator entered. The key is wiped when this goes.
pub struct Key {
    pub edition: String,
    pub key: SecretBytes,
}

/// What Windows says of itself: `state STATUS MINUTES EDITION CHANNEL`, where a one means licensed.
#[derive(Debug, PartialEq, Eq)]
struct State {
    licensed: bool,
    /// Zero for a licence that does not end.
    minutes: u64,
    edition: String,
    channel: String,
}

fn state(said: &str) -> Option<State> {
    let mut words = said
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("state "))?
        .splitn(4, ' ');
    Some(State {
        licensed: words.next()? == "1",
        minutes: words.next()?.parse().ok()?,
        edition: words.next()?.to_owned(),
        channel: words
            .next()
            .filter(|channel| (1..=64).contains(&channel.len()))?
            .to_owned(),
    })
}

/// Why a Windows that was to become `edition` may not be activated, from what it said after its restart.
fn not_converted(said: &str, edition: &str) -> Option<String> {
    match state(said) {
        Some(now) if now.edition.eq_ignore_ascii_case(edition) => None,
        Some(now) => Some(format!(
            "after its restart it is {} and not {edition}",
            now.edition
        )),
        None => Some("after its restart it does not say what it is".into()),
    }
}

/// Microsoft's words in what DISM or slmgr said, without the key.
fn reason(said: &str, key: &[u8]) -> String {
    let lines: Vec<&str> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("state "))
        .collect();
    let from = lines
        .iter()
        .position(|line| line.to_ascii_lowercase().starts_with("error"))
        .unwrap_or(0);
    let mut text = lines[from.min(lines.len())..].join(" ");
    text.retain(|c| !c.is_control());
    if let Ok(key) = str::from_utf8(key) {
        text = text.replace(key, "(key)");
    }
    text.truncate(text.floor_char_boundary(MAX_REASON));
    if text.is_empty() {
        text = "Windows gave no reason".into();
    }
    text
}

/// How a product key is written with 24 letters and digits, whose places are its digits.
const LETTERS: &[u8; 24] = b"BCDFGHJKMPQRTVWXY2346789";

/// The 15 bytes in which Windows codes `key` in `DigitalProductId`: a number of 25 digits. An N is no digit: its place
/// becomes the first one, and a bit says so.
fn coded(key: &[u8]) -> Option<[u8; 15]> {
    let mut letters: Vec<u8> = key.iter().copied().filter(|byte| *byte != b'-').collect();
    let n = letters.iter().position(|byte| *byte == b'N');
    if let Some(place) = n {
        letters.remove(place);
        letters.insert(0, *LETTERS.get(place)?);
    }
    if letters.len() != 25 {
        return None;
    }
    let number = letters.iter().try_fold(0_u128, |number, letter| {
        let digit = LETTERS.iter().position(|known| known == letter)?;
        Some(number * 24 + digit as u128)
    })?;
    let mut bytes = *number.to_le_bytes().first_chunk()?;
    if n.is_some() {
        bytes[14] |= 8;
    }
    Some(bytes)
}

/// The ways in which Windows writes `key` down: as text in its two encodings, with and without the dashes, and coded.
fn forms(key: &[u8]) -> Vec<Vec<u8>> {
    let bare: Vec<u8> = key.iter().copied().filter(|byte| *byte != b'-').collect();
    let mut forms = Vec::new();
    for text in [key, &bare] {
        forms.push(text.iter().flat_map(|byte| [*byte, 0]).collect());
        forms.push(text.to_vec());
    }
    forms.extend(coded(key).map(|coded| coded.to_vec()));
    forms.retain(|form| !form.is_empty());
    forms
}

/// Overwrites every copy of `key` in what a machine wrote: in files that are gone, a log, the registry or the swap file.
/// How many there were.
fn wipe(disk: &Overlay, key: &[u8]) -> io::Result<usize> {
    const PIECE: u64 = 4 << 20;
    let forms = forms(key);
    let longest = forms.iter().map(Vec::len).max().unwrap_or(0) as u64;
    let mut buffer = vec![0; (PIECE + 2 * longest) as usize];
    let mut found = 0;
    for range in disk.written() {
        let mut at = range.start;
        while at < range.end {
            // A copy can lie across two pieces.
            let from = at.saturating_sub(longest);
            let to = range.end.min(at + PIECE) + longest;
            let piece = &mut buffer[..(to - from) as usize];
            disk.read(piece, from)?;
            for form in &forms {
                let mut start = 0;
                while let Some(index) = memchr::memmem::find(&piece[start..], form) {
                    let place = start + index;
                    piece[place..place + form.len()].fill(0);
                    let place = from + place as u64;
                    disk.blank(place..place + form.len() as u64)?;
                    found += 1;
                    start = (place - from) as usize + form.len();
                }
            }
            at += PIECE;
        }
    }
    Ok(found)
}

/// The free space an activation needs. The disk is sparse, and so is its copy.
fn room(disk: &Path) -> io::Result<u64> {
    Ok(fs::metadata(disk)?.blocks() * 512 + WRITTEN)
}

impl Windows {
    /// Turns the evaluation in the image into the edition of `key` and activates it, over the `network` jobs have. The image
    /// says afterwards how that ended, and one whose activation failed takes no jobs. Nothing here tries again.
    pub fn activate(&self, root: &Path, id: &str, key: &Key, network: Network) -> Result<Image> {
        self.setup().check().map_err(Error::Preparation)?;
        if !network.is_egress() {
            return Err(Error::Preparation(
                "the machines of this worker have no way to Microsoft: job_network is none".into(),
            ));
        }
        let mut image = Image::open(root, &self.image).map_err(Error::Preparation)?;
        if image.id != id {
            return Err(Error::Preparation(
                "the image was replaced after its activation was asked for".into(),
            ));
        }
        if matches!(image.licence, Licence::Activated { .. }) {
            return Err(Error::Preparation(format!(
                "Windows image {} is activated already",
                image.name
            )));
        }
        if let Some(why) = templates::short_of_memory(MEMORY >> 20, templates::available_memory()) {
            return Err(Error::Preparation(why));
        }
        let work = build::claim(root, room(&image.disk)?)?;
        let copied = Command::new("cp")
            .args(["--sparse=always", "--reflink=auto", "--"])
            .arg(&image.disk)
            .arg(work.join(DISK))
            .status()?;
        if !copied.success() {
            return Err(Error::Preparation("the image could not be copied".into()));
        }
        fs::set_permissions(work.join(DISK), fs::Permissions::from_mode(0o600))?;
        // What it stays if this worker ends meanwhile.
        image.licence = Licence::Refused {
            reason: "the change of its edition was cut off, and nothing was activated".into(),
        };
        image.publish(root)?;
        let plain = key.key.as_slice();
        let licence = match self.converted(root, &work, &image, key) {
            Ok(None) => {
                image.licence = Licence::Refused {
                    reason: "its activation was cut off, and may have been used".into(),
                };
                image.publish(root)?;
                self.licensed(root, &work, &image, key, &network)
                    .unwrap_or_else(|error| Licence::Refused {
                        reason: reason(&error.to_string(), plain),
                    })
            }
            why => {
                let why = why.map_or_else(|error| error.to_string(), Option::unwrap_or_default);
                Licence::Refused {
                    reason: format!("Nothing was activated. {}", reason(&why, plain)),
                }
            }
        };
        let activated = matches!(licence, Licence::Activated { .. });
        image.licence = licence;
        if activated {
            return build::put(root, &work, image);
        }
        image.publish(root)?;
        Ok(image)
    }

    /// Turns the copy into the edition of `key`, without a network, and starts it once more to see what it is and to remove
    /// the key. `Some` says why it may not be activated.
    fn converted(
        &self,
        root: &Path,
        work: &Path,
        image: &Image,
        key: &Key,
    ) -> Result<Option<String>> {
        let plain = key.key.as_slice();
        let text =
            str::from_utf8(plain).map_err(|_| Error::Preparation("the key is no text".into()))?;
        let given = [
            ("SENTINEL_EDITION".to_owned(), key.edition.clone()),
            ("SENTINEL_KEY".to_owned(), text.to_owned()),
        ];
        let machine = |script: &str, env: &[(String, String)], limit: Duration| {
            self.machine(root, work, image, &Network::None, script, env, limit, plain)
        };
        let changed = machine(CONVERT_SCRIPT, &given, CONVERT)?;
        if changed.code != Some(0) {
            return Ok(Some(String::from_utf8_lossy(&changed.stdout).into_owned()));
        }
        let now = machine(CLEAR_SCRIPT, &given[1..], ACTIVATE)?;
        let said = String::from_utf8_lossy(&now.stdout);
        Ok(match now.code {
            Some(0) => not_converted(&said, &key.edition),
            _ => Some(said.into_owned()),
        })
    }

    /// Activates the converted copy, once.
    fn licensed(
        &self,
        root: &Path,
        work: &Path,
        image: &Image,
        key: &Key,
        network: &Network,
    ) -> Result<Licence> {
        let plain = key.key.as_slice();
        let machine =
            |script: &str| self.machine(root, work, image, network, script, &[], ACTIVATE, plain);
        let activated = machine(ACTIVATE_SCRIPT)?;
        let said = String::from_utf8_lossy(&activated.stdout).into_owned();
        if activated.code != Some(0) {
            return Ok(Licence::Refused {
                reason: reason(&said, plain),
            });
        }
        // From what is on the disk now, as jobs will find it.
        let found = machine(STATE_SCRIPT)?;
        let now = String::from_utf8_lossy(&found.stdout);
        if found.code != Some(0) {
            return Ok(Licence::Refused {
                reason: reason(&now, plain),
            });
        }
        Ok(match state(&now) {
            Some(State {
                licensed: true,
                minutes: 0,
                edition,
                channel,
            }) if edition.eq_ignore_ascii_case(&key.edition) => {
                Licence::Activated { edition, channel }
            }
            _ => Licence::Refused {
                reason: reason(&said, plain),
            },
        })
    }

    /// Runs `script` as the system in a machine over the copy, and puts what the machine wrote into it.
    #[allow(clippy::too_many_arguments)]
    fn machine(
        &self,
        root: &Path,
        work: &Path,
        image: &Image,
        network: &Network,
        script: &str,
        env: &[(String, String)],
        limit: Duration,
        key: &[u8],
    ) -> Result<Exit> {
        let empty = work.join("workspace");
        fs::create_dir_all(&empty)?;
        let copy = Image {
            disk: work.join(DISK),
            ..image.clone()
        };
        let limits = Limits {
            cpu_millis: CPU_MILLIS,
            memory_bytes: MEMORY,
            pids: 0,
            disk_bytes: image.bytes,
            lifetime_secs: limit.as_secs(),
        };
        let mut setup = self.setup();
        // Nobody else starts from this disk.
        setup.snapshots = false;
        let mut vm = super::boot(
            root,
            &setup,
            &copy,
            AttemptId::new(),
            limits,
            &empty,
            &[],
            network.clone(),
            &false.into(),
        )?;
        vm.user = SYSTEM.to_owned();
        // Before the key can be on its disk.
        fs::File::create_new(vm.dir.join(SCRUB))?.sync_all()?;
        let command = |argv: &[&str], limit: Duration| StepCommand {
            script: None,
            argv: argv.iter().map(|&word| word.to_owned()).collect(),
            env: env.to_vec(),
            values: Vec::new(),
            secrets: Vec::new(),
            secret_files: Vec::new(),
            workdir: None,
            timeout_secs: limit.as_secs(),
        };
        let exit = vm.exec(
            &command(
                &[
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    script,
                ],
                limit,
            ),
            &[],
        )?;
        if exit.timed_out {
            return Err(Error::Preparation("Windows did not finish in time".into()));
        }
        vm.exec(
            &command(
                &["shutdown", "/s", "/f", "/t", "0"],
                Duration::from_secs(60),
            ),
            &[],
        )?;
        vm.ended(STOP)?;
        let disk = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&copy.disk)?;
        let wrote = Overlay::open(&vm.disk())?;
        wipe(&wrote, key)?;
        wrote.merge(&disk)?;
        disk.sync_data()?;
        vm.destroy()?;
        Ok(exit)
    }
}

impl Vm {
    /// Waits for a machine that shuts itself down.
    fn ended(&self, limit: Duration) -> Result<()> {
        let deadline = Instant::now() + limit;
        loop {
            let mut child = self
                .child
                .lock()
                .map_err(|_| Error::Runtime("vm child".into()))?;
            if child.try_wait()?.is_some() {
                return Ok(());
            }
            drop(child);
            if Instant::now() >= deadline {
                return Err(Error::Preparation("Windows did not shut down".into()));
            }
            thread::sleep(Duration::from_millis(200));
        }
    }

    fn disk(&self) -> std::path::PathBuf {
        self.dir.join(crate::microvm::snapshot::SCRATCH)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt;

    use super::*;
    use crate::microvm::qcow2;

    const KEY: &[u8] = b"AAAAA-BBBBB-CCCCC-DDDDD-EEE12";

    #[test]
    fn an_activation_asks_for_room_for_what_the_disk_holds_and_not_for_its_size() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join(DISK);
        fs::write(&disk, vec![1; 1 << 20]).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&disk).unwrap();
        file.set_len(60 << 30).unwrap();
        file.sync_all().unwrap();
        let more = room(&disk).unwrap() - WRITTEN;
        assert!((1 << 20..2 << 20).contains(&more), "{more}");
    }

    #[test]
    fn windows_is_activated_only_when_it_says_so() {
        assert_eq!(
            state("\r\nstate 1 0 ServerDatacenter Volume:MAK\r\n"),
            Some(State {
                licensed: true,
                minutes: 0,
                edition: "ServerDatacenter".into(),
                channel: "Volume:MAK".into()
            })
        );
        assert!(!state("state 5 0 ServerDatacenter Retail").unwrap().licensed);
        for said in [
            "",
            "state",
            "state 1",
            "state 1 0 ",
            "state 1 0 ServerDatacenter",
            "state 1 0 ServerDatacenter ",
            "state 1 x ServerDatacenter Retail",
            "1 0 ServerDatacenter Retail",
        ] {
            assert_eq!(state(said), None, "{said}");
        }
    }

    #[test]
    fn only_a_windows_that_became_the_edition_is_let_to_microsoft() {
        let said = |edition| format!("state 5 0 {edition} Volume:MAK\r\n");
        assert_eq!(
            not_converted(&said("ServerDatacenter"), "ServerDatacenter"),
            None
        );
        assert_eq!(
            not_converted(&said("ServerDatacenterEval"), "ServerDatacenter").unwrap(),
            "after its restart it is ServerDatacenterEval and not ServerDatacenter"
        );
        assert!(not_converted("there are 0 licences", "ServerDatacenter").is_some());
    }

    /// The words are those of `slmgr.ini` in Windows; how they are put together is `slmgr.vbs`.
    #[test]
    fn a_refusal_has_microsoft_s_reason_and_not_the_key() {
        let said = "Activating Windows(R), ServerDatacenter edition (0-0) ...\r\nError: 0xC004C020 The activation server reported that the Multiple Activation Key has exceeded its limit\r\nstate 5 0 Volume:MAK\r\n";
        assert_eq!(
            reason(said, KEY),
            "Error: 0xC004C020 The activation server reported that the Multiple Activation Key has exceeded its limit"
        );
        let said = format!(
            "Error: 87\n\nThe key {} is wrong\n",
            str::from_utf8(KEY).unwrap()
        );
        assert_eq!(reason(&said, KEY), "Error: 87 The key (key) is wrong");
        assert_eq!(reason(" \n", KEY), "Windows gave no reason");
        assert!(reason(&"é".repeat(1000), KEY).len() <= MAX_REASON);
    }

    /// As the scripts that show a Windows key read the registry.
    fn decoded(mut coded: [u8; 15]) -> String {
        let n = coded[14] & 8 != 0;
        coded[14] &= !8;
        let mut text = Vec::new();
        let mut last = 0;
        for _ in 0..25 {
            last = 0;
            for byte in coded.iter_mut().rev() {
                let value = last * 256 + usize::from(*byte);
                *byte = (value / 24) as u8;
                last = value % 24;
            }
            text.insert(0, LETTERS[last]);
        }
        if n {
            text.remove(0);
            text.insert(last, b'N');
        }
        let groups: Vec<_> = text
            .chunks(5)
            .map(|group| str::from_utf8(group).unwrap())
            .collect();
        groups.join("-")
    }

    #[test]
    fn a_key_is_known_in_the_way_windows_codes_it() {
        for key in [
            "BCDFG-HJKMP-QRTVW-XY234-67899",
            "99999-99999-99999-99999-99999",
            "N2222-33333-44444-66666-77777",
            "22222-3N333-44444-66666-77777",
            "99999-99999-99999-99999-999N9",
        ] {
            assert_eq!(decoded(coded(key.as_bytes()).unwrap()), key);
        }
        for none in ["", "BCDFG", "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"] {
            assert_eq!(coded(none.as_bytes()), None);
        }
    }

    #[test]
    fn no_copy_of_the_key_is_left_in_what_a_machine_wrote() {
        const KEY: &[u8] = b"BCDFG-HJKMP-QRTVW-XY234-67N89";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("overlay");
        let size = 16 << 20;
        // The first cluster of the disk is not in it, the others are, in reverse.
        const CLUSTER: u64 = 1 << 16;
        let clusters = size / CLUSTER;
        qcow2::create(&path, size, "/x", qcow2::Below::Raw).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len((5 + clusters) * CLUSTER).unwrap();
        file.write_all_at(&(4 * CLUSTER).to_be_bytes(), 3 * CLUSTER)
            .unwrap();
        let lies = |cluster: u64| (5 + clusters - cluster) * CLUSTER;
        for cluster in 1..clusters {
            file.write_all_at(&lies(cluster).to_be_bytes(), 4 * CLUSTER + cluster * 8)
                .unwrap();
        }
        let put = |data: &[u8], at: u64| {
            for (at, byte) in (at..).zip(data) {
                file.write_all_at(&[*byte], lies(at / CLUSTER) + at % CLUSTER)
                    .unwrap();
            }
        };
        let all = forms(KEY);
        assert_eq!(all.len(), 5);
        // Across two clusters, across two pieces, at both ends of what was written, and in between.
        put(&all[0], 9 * CLUSTER - 7);
        put(&all[1], CLUSTER + (4 << 20) - 5);
        put(&all[2], CLUSTER);
        put(&all[3], size - all[3].len() as u64);
        put(&all[4], 20 * CLUSTER - 9);
        put(b"stays", 9 * CLUSTER + 100);
        let overlay = Overlay::open(&path).unwrap();
        assert_eq!(wipe(&overlay, KEY).unwrap(), 5);
        assert_eq!(wipe(&overlay, KEY).unwrap(), 0);
        let mut disk = vec![0; size as usize];
        overlay.read(&mut disk, 0).unwrap();
        for form in all {
            assert_eq!(memchr::memmem::find(&disk, &form), None);
        }
        assert_eq!(&disk[(9 * CLUSTER + 100) as usize..][..5], b"stays");
    }
}
