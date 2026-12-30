//! Turns an evaluation into a licensed Windows: once for an image, because every activation may be one of a few.
//!
//! It happens on a copy of the image's disk, in machines like those of jobs, so that Windows finds the same hardware later.
//! What they wrote is put into the copy after each. The edition is changed in machines without a network, and only when
//! Windows names the new one after a restart and the key is found nowhere is there a machine with a way to Microsoft, the
//! only one: what goes wrong before costs no activation. The evaluation is replaced only by a Windows that says it is activated.
//!
//! Windows keeps the key for itself in its licence store and does not need the other copies to activate. The disks the
//! machines wrote into are overwritten before they are deleted, whoever deletes them (`SCRUB`).

use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use sentinel_core::AttemptId;
use sentinel_pipeline::run::StepCommand;
use sentinel_protocol::{agent::SYSTEM, secrets::SecretBytes};

use super::{DISK, Image, Licence, Windows, build};
use crate::{
    Error, Result,
    microvm::{Network, SCRUB, Vm, qcow2::Overlay, snapshot::clone_file, templates},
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
    text = without(&text, key);
    text.truncate(text.floor_char_boundary(MAX_REASON));
    if text.is_empty() {
        text = "Windows gave no reason".into();
    }
    text
}

/// `text` without `key`, in either case, with or without its dashes and also where a line ended within it.
fn without(text: &str, key: &[u8]) -> String {
    let loose = |byte: &u8| matches!(byte, b'-' | b' ');
    let ends = |from: usize| {
        let mut rest = text.as_bytes()[from..].iter().enumerate();
        let mut end = None;
        for letter in key.iter().filter(|byte| !loose(byte)) {
            let (at, byte) = rest.by_ref().find(|(at, byte)| *at == 0 || !loose(byte))?;
            if !byte.eq_ignore_ascii_case(letter) {
                return None;
            }
            end = Some(from + at + 1);
        }
        end
    };
    let mut kept = String::with_capacity(text.len());
    let mut after = 0;
    for (at, letter) in text.char_indices() {
        if at < after {
            continue;
        }
        if let Some(end) = ends(at) {
            kept.push_str("(key)");
            after = end;
        } else {
            kept.push(letter);
        }
    }
    kept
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

/// The image after both parts of its activation. Until the second begins nobody has asked Microsoft for anything and all
/// changes are in the copy, so an end before that, of this worker too, leaves the image what it was.
fn stages(
    root: &Path,
    mut image: Image,
    key: &Key,
    converted: impl FnOnce(&Image) -> Result<Option<String>>,
    licensed: impl FnOnce(&Image) -> Result<Licence>,
) -> Result<Image> {
    let plain = key.key.as_slice();
    if let Some(why) = converted(&image).unwrap_or_else(|error| Some(error.to_string())) {
        return Err(Error::Preparation(format!(
            "Nothing was activated. {}",
            reason(&why, plain)
        )));
    }
    // What it stays if this worker ends meanwhile.
    image.licence = Licence::Refused {
        reason: "its activation was cut off, and may have been used".into(),
    };
    image.publish(root)?;
    image.licence = licensed(&image).unwrap_or_else(|error| Licence::Refused {
        reason: reason(&error.to_string(), plain),
    });
    Ok(image)
}

type Env = [(String, String)];

fn given(key: &Key) -> Result<[(String, String); 2]> {
    let text = str::from_utf8(key.key.as_slice())
        .map_err(|_| Error::Preparation("the key is no text".into()))?;
    Ok([
        ("SENTINEL_KEY".to_owned(), text.to_owned()),
        ("SENTINEL_EDITION".to_owned(), key.edition.clone()),
    ])
}

/// Turns the copy into the edition of `key`, in machines without a network, removes the key and looks after another start at
/// what it is and that the key did not come back. `Some` says why it may not be activated.
fn converted(
    key: &Key,
    mut machine: impl FnMut(&str, &Env, Duration) -> Result<Exit>,
) -> Result<Option<String>> {
    let given = given(key)?;
    let mut said = String::new();
    // The last is what the activated copy has to pass too: whatever fails there without Microsoft fails here first.
    for (script, env, limit) in [
        (CONVERT_SCRIPT, &given[..], CONVERT),
        (CLEAR_SCRIPT, &given[..1], ACTIVATE),
        (STATE_SCRIPT, &[], ACTIVATE),
    ] {
        let ended = machine(script, env, limit)?;
        said = String::from_utf8_lossy(&ended.stdout).into_owned();
        if ended.code != Some(0) {
            return Ok(Some(said));
        }
    }
    Ok(not_converted(&said, &key.edition))
}

/// Activates the converted copy, once: `machine` is told whether it gets to Microsoft. How that ended is what Windows says
/// after another start. Looking again costs nothing, giving up an activated copy costs the activation.
fn licensed(
    key: &Key,
    mut machine: impl FnMut(&str, &Env, bool) -> Result<Exit>,
) -> Result<Licence> {
    let plain = key.key.as_slice();
    let activated = machine(ACTIVATE_SCRIPT, &[], true)?;
    let mut found = machine(STATE_SCRIPT, &[], false);
    if !matches!(&found, Ok(exit) if exit.code == Some(0)) {
        let _ = machine(CLEAR_SCRIPT, &given(key)?[..1], false);
        found = machine(STATE_SCRIPT, &[], false);
    }
    let found = found?;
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
        }) if edition.eq_ignore_ascii_case(&key.edition) => Licence::Activated { edition, channel },
        _ => Licence::Refused {
            reason: reason(&String::from_utf8_lossy(&activated.stdout), plain),
        },
    })
}

impl Windows {
    /// Turns the evaluation in the image into the edition of `key` and activates it, over the `network` jobs have. The image
    /// says afterwards how that ended, and one that Microsoft did not activate takes no jobs. An error means that the image
    /// is what it was. Nothing here tries again.
    pub fn activate(&self, root: &Path, id: &str, key: &Key, network: Network) -> Result<Image> {
        self.setup().check().map_err(Error::Preparation)?;
        if !network.is_egress() {
            return Err(Error::Preparation(
                "the machines of this worker have no way to Microsoft: job_network is none".into(),
            ));
        }
        let image = Image::open(root, &self.image).map_err(Error::Preparation)?;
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
        let plain = key.key.as_slice();
        let work = build::claim(root, room(&image.disk)?)?;
        clone_file(&image.disk, &work.join(DISK))?;
        let ended = stages(
            root,
            image,
            key,
            |image| {
                converted(key, |script, env, limit| {
                    let none = &Network::None;
                    self.machine(root, &work, image, none, script, env, limit, plain)
                })
            },
            |image| {
                licensed(key, |script, env, at_microsoft| {
                    let way = if at_microsoft {
                        &network
                    } else {
                        &Network::None
                    };
                    self.machine(root, &work, image, way, script, env, ACTIVATE, plain)
                })
            },
        )?;
        if matches!(ended.licence, Licence::Activated { .. }) {
            return build::put(root, &work, ended);
        }
        ended.publish(root)?;
        Ok(ended)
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

    /// An image that is an evaluation, as it is on the disk.
    fn trial(root: &Path) -> Image {
        let disk = super::super::dir(root).join("server").join(DISK);
        fs::create_dir_all(disk.parent().unwrap()).unwrap();
        fs::write(&disk, [1; 4096]).unwrap();
        let image = Image {
            name: "server".into(),
            disk,
            id: format!("sha256:{}", "a".repeat(64)),
            bytes: 4096,
            licence: Licence::Trial { ends_ms: 7 },
        };
        image.publish(root).unwrap();
        image
    }

    fn key() -> Key {
        Key {
            edition: "ServerDatacenter".into(),
            key: SecretBytes::new(KEY.to_vec()),
        }
    }

    #[test]
    fn an_activation_that_ended_before_microsoft_was_asked_leaves_the_evaluation() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let image = trial(root);
        // What is on the disk is what a worker finds that was killed at that moment.
        let now = || Image::open(root, "server").unwrap().licence;
        let failures: [fn() -> Result<Option<String>>; 2] = [
            || {
                Ok(Some(
                    "Error: 1605\n\nThe specified product key is not valid for the target edition."
                        .into(),
                ))
            },
            || Err(Error::Preparation("Windows did not finish in time".into())),
        ];
        for failure in failures {
            let ended = stages(
                root,
                image.clone(),
                &key(),
                |_| {
                    assert_eq!(now(), image.licence, "while the edition is changed");
                    failure()
                },
                |_| panic!("Microsoft was asked"),
            );
            assert_eq!(now(), image.licence);
            let why = ended.unwrap_err().to_string();
            assert!(why.contains("Nothing was activated. "), "{why}");
            assert!(why.contains("1605") || why.contains("in time"), "{why}");
            assert!(!why.contains(char::is_control), "{why}");
        }
    }

    #[test]
    fn an_image_is_no_evaluation_any_more_once_microsoft_may_have_been_asked() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let refused = |licence: &Licence| matches!(licence, Licence::Refused { .. });
        let ended = stages(
            root,
            trial(root),
            &key(),
            |_| Ok(None),
            |_| {
                let now = Image::open(root, "server").unwrap().licence;
                assert!(refused(&now), "{now:?}");
                Err(Error::Preparation("Windows did not shut down".into()))
            },
        );
        assert!(refused(&ended.unwrap().licence));
    }

    fn exit(code: i32, said: &str) -> Exit {
        Exit {
            code: Some(code),
            signal: None,
            timed_out: false,
            stdout: said.into(),
            stderr: Vec::new(),
        }
    }

    const LICENSED: &str = "state 1 0 ServerDatacenter Volume:MAK";

    #[test]
    fn a_reason_names_the_key_in_none_of_the_ways_it_is_written() {
        let whole = str::from_utf8(KEY).unwrap();
        let bare = whole.replace('-', "");
        let spaced: String = whole.chars().flat_map(|c| [c, '\0']).collect();
        let (one, two) = whole.split_at(8);
        for written in [
            whole.to_owned(),
            whole.to_ascii_lowercase(),
            bare,
            spaced,
            format!("{one}\r\n  {two}"),
        ] {
            let said = reason(&format!("Error: é {written}. Refused {written}"), KEY);
            assert_eq!(said, "Error: é (key). Refused (key)");
        }
        let part = &whole[..whole.len() - 1];
        assert_eq!(
            reason(&format!("Error: {part}"), KEY),
            format!("Error: {part}")
        );
    }

    #[test]
    fn a_key_that_comes_back_with_a_start_is_found_before_microsoft_is_asked() {
        let mut scripts = Vec::new();
        let why = converted(&key(), |script, _, _| {
            scripts.push(script.to_owned());
            Ok(match scripts.len() {
                1 => exit(0, ""),
                2 => exit(0, "state 5 0 ServerDatacenter Volume:MAK"),
                _ => exit(1, "Error: a product key is still in HKLM"),
            })
        });
        assert!(why.unwrap().unwrap().contains("still in HKLM"));
        assert_eq!(scripts, [CONVERT_SCRIPT, CLEAR_SCRIPT, STATE_SCRIPT]);
    }

    /// Neither a script that ended badly nor a machine that did not start may throw an activated copy away.
    #[test]
    fn an_activation_that_worked_is_kept_and_only_one_machine_gets_to_microsoft() {
        let failures: [fn() -> Result<Exit>; 2] = [
            || Ok(exit(1, "Error: a product key is still in HKLM")),
            || Err(Error::Preparation("Windows did not shut down".into())),
        ];
        for failure in failures {
            let (mut looks, mut ways) = (0, Vec::new());
            let ended = licensed(&key(), |script, _, at_microsoft| {
                ways.push(at_microsoft);
                if script == STATE_SCRIPT {
                    looks += 1;
                    if looks == 1 {
                        return failure();
                    }
                }
                Ok(exit(i32::from(script == ACTIVATE_SCRIPT), LICENSED))
            });
            assert!(matches!(ended.unwrap(), Licence::Activated { .. }));
            assert_eq!(ways, [true, false, false, false]);
        }
        let lost = licensed(&key(), |script, _, _| {
            let code = i32::from(script == STATE_SCRIPT);
            Ok(exit(code, "Error: a product key is still in HKLM"))
        });
        assert!(matches!(lost.unwrap(), Licence::Refused { reason } if reason.contains("HKLM")));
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
