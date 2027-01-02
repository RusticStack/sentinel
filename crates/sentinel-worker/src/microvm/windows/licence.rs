//! Turns an evaluation into a licensed Windows: once for an image, because every activation may be one of a few.
//!
//! It happens on a copy of the image's disk, in machines like those of jobs, so that Windows finds the same hardware later.
//! What they wrote is put into the copy after each. The edition is changed in machines without a network, and only when
//! Windows names the new one after a restart and the key is found nowhere is there a machine with a way to Microsoft, the
//! only one: what goes wrong before costs no activation. The evaluation is replaced only by a Windows that says it is activated.
//!
//! What a machine wrote is put into the copy only after `wipe`, so the copy has the key nowhere but in Windows' licence
//! store. An activation may need it where Windows leaves it, too. So the machine that asks is given the key, has Windows put
//! it there again, and removes it once Microsoft has answered. It runs nothing but that script: no job and no program of a user.
//!
//! The disks the machines without a network wrote into are overwritten before they are deleted, whoever deletes them
//! (`SCRUB`). That of the machine that asks may hold an activation and stays until it is in the copy, without the key
//! ([`Paid::finish`]), or is overwritten with the copy's end. The copy and the evaluation it was made from are not
//! overwritten: neither ever had the key outside the licence store.

use std::{
    cell::Cell,
    fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_core::AttemptId;
use sentinel_pipeline::run::{SCRIPT_DIR, StepCommand};
use sentinel_protocol::{agent::SYSTEM, secrets::SecretBytes};

use super::{DISK, Image, Licence, Windows, build, paid::Paid};
use crate::{
    Error, Result,
    microvm::{
        Disk, END_PATIENCE, Network, SCRUB, Vm, ended, most, qcow2::Overlay, snapshot::clone_file,
    },
    podman::{Exit, Limits},
    room::{self, Bound, Ends, ROOM},
    sync_dir,
};

const MEMORY: u64 = 4 << 30;
const CPU_MILLIS: u32 = 4000;
/// Turning one edition into another installs packages.
const CONVERT: Duration = Duration::from_secs(1800);
const ACTIVATE: Duration = Duration::from_secs(600);
/// The checks, and questions to Microsoft until 30 minutes after the first, with time for the last. `activate.ps1` counts them.
const ASK: Duration = Duration::from_secs(3600);
const STOP: Duration = Duration::from_secs(600);
/// The same after updates, which Windows installs in part while it shuts down.
const STOP_CHANGED: Duration = Duration::from_secs(2700);
/// With the words around it, it has to fit the 1024 bytes of a text that a controller takes of an image
/// (`sentinel_protocol::windows::Image::is_sound`), or the worker loses its connection over it.
const MAX_REASON: usize = 800;
/// What one message of Windows' logs may take of that.
const MAX_LOGGED: usize = 150;
/// What the machines write beside the copy, and what the copy grows by.
const WRITTEN: u64 = 20 << 30;

/// The key is in the environment of this one process. DISM takes it only as an argument, and writes that to its log.
/// Whatever the image says, Windows waits for its disk from the first machine on.
const CONVERT_SCRIPT: &str = concat!(
    "try { & {\n",
    include_str!("image/flush.ps1"),
    "} on } catch { \"Error: $_\"; exit 1 }\n",
    include_str!("image/manual.ps1"),
    include_str!("image/convert.ps1")
);
const CLEAR_SCRIPT: &str = concat!(
    include_str!("image/key.ps1"),
    include_str!("image/clear.ps1"),
    "Assert-NoKey\n",
    include_str!("image/state.ps1")
);
const ACTIVATE_SCRIPT: &str = concat!(
    include_str!("image/key.ps1"),
    include_str!("image/activate.ps1")
);
const STATE_SCRIPT: &str = concat!(
    include_str!("image/key.ps1"),
    "Assert-NoKey\n",
    include_str!("image/state.ps1")
);

/// What the administrator entered. The key is wiped when this goes.
pub struct Key {
    pub edition: String,
    pub key: SecretBytes,
}

/// What Windows says of itself: `state STATUS MINUTES EDITION CHANNEL`, where a one means licensed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct State {
    pub(super) licensed: bool,
    /// Zero for a licence that does not end.
    pub(super) minutes: u64,
    pub(super) edition: String,
    pub(super) channel: String,
}

pub(super) fn state(said: &str) -> Option<State> {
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

/// What the machine that was to ask says became of the question.
const REFUSED: &str = "refused";
/// Only before it asked anything.
const NOT_ASKED: &str = "not asked";
/// Begins a message of Windows' logs.
const LOG: &str = "log: ";

/// Microsoft's words in what DISM or slmgr said, and what Windows wrote down about it, without the key and its last group.
fn reason(said: &str, key: &[u8]) -> String {
    let lines: Vec<&str> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && ![REFUSED, NOT_ASKED].contains(line))
        .filter(|line| !line.starts_with("state "))
        .collect();
    let from = lines
        .iter()
        .position(|line| line.to_ascii_lowercase().starts_with("error"))
        .unwrap_or(0);
    let last = key.rsplit(|byte| *byte == b'-').next().unwrap_or(key);
    let clean = |mut text: String| {
        text.retain(|c| !c.is_control());
        without(&without(&text, key), last)
    };
    let (logged, said): (Vec<&str>, Vec<&str>) = lines[from.min(lines.len())..]
        .iter()
        .partition(|line| line.starts_with(LOG));
    let mut text = clean(said.join(" "));
    for line in logged {
        // Cut before the key is taken out, half of it could stay.
        let line = clean(line[LOG.len()..].to_owned());
        text.push(' ');
        text.push_str(&line[..line.floor_char_boundary(MAX_LOGGED)]);
    }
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
pub(super) fn wipe(disk: &Overlay, key: &[u8]) -> io::Result<usize> {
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

/// The free space for a copy of `disk` and `more` beside it. The disk is sparse, and so is its copy.
fn room(disk: &Path, more: u64) -> io::Result<u64> {
    Ok(fs::metadata(disk)?.blocks() * 512 + more)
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

/// Turns `why` into an error for an image that is what it was.
fn nothing(why: &str, key: &Key) -> Error {
    Error::Preparation(format!(
        "Nothing was activated. {}",
        reason(why, key.key.as_slice())
    ))
}

/// Notes what the machine that was to ask `said` of the question, and has it shut down. That Microsoft was not asked counts
/// only when it did shut down: of one that was ended by force the disk may lack its last minute. Whether it shut down.
fn heard(
    paid: &Paid,
    said: Option<&str>,
    key: &[u8],
    stop: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let says = |word| said.filter(|said| said.lines().any(|line| line.trim() == word));
    let refused = says(REFUSED);
    if let Some(said) = refused {
        paid.refused(&reason(said, key))?;
    }
    let down = stop().is_ok();
    if down
        && refused.is_none()
        && let Some(said) = says(NOT_ASKED)
    {
        paid.not_asked(&reason(said, key))?;
    }
    Ok(down)
}

/// Asks Microsoft, unless somebody did, and looks after another start, without a network, at what Windows says. Looking again
/// costs nothing and giving an activated copy up costs the activation, so without a clear answer the copy is kept: that is an
/// error, and the next activation of the image goes on here. Also a machine that says it asked nothing is believed only
/// when Windows says that it is not activated. Then the image is what it was.
fn licensed(
    root: &Path,
    paid: Paid,
    key: &Key,
    ask: impl FnOnce(&Paid) -> Result<Exit>,
    mut look: impl FnMut(&Paid, &str, &Env) -> Result<Exit>,
) -> Result<Image> {
    if !paid.asked() {
        let ended = ask(&paid);
        if !paid.asked() {
            paid.undo(root)?;
            let why = ended.err().map_or_default(|error| error.to_string());
            return Err(nothing(&why, key));
        }
    }
    let mut found = look(&paid, STATE_SCRIPT, &[]);
    if !matches!(&found, Ok(exit) if exit.code == Some(0)) {
        let _ = look(&paid, CLEAR_SCRIPT, &given(key)?[..1]);
        found = look(&paid, STATE_SCRIPT, &[]);
    }
    let (clear, now) = match &found {
        Ok(exit) => (
            exit.code == Some(0),
            String::from_utf8_lossy(&exit.stdout).into_owned(),
        ),
        Err(error) => (false, error.to_string()),
    };
    match state(&now).filter(|_| clear) {
        Some(State {
            licensed: true,
            minutes: 0,
            edition,
            channel,
        }) => paid.activated(root, Licence::Activated { edition, channel }),
        Some(State {
            licensed: false, ..
        }) if let Some(why) = paid.spared() => {
            paid.undo(root)?;
            Err(nothing(&why, key))
        }
        Some(_) if let Some(why) = paid.refusal() => paid.reject(root, why),
        seen => {
            let why = if seen.is_some() {
                "Windows does not say that it is activated, and Microsoft did not refuse".into()
            } else {
                reason(&now, key.key.as_slice())
            };
            Err(Error::Preparation(format!(
                "The copy that Microsoft may have activated is kept. {why}. If that stays, `sentinel-worker windows-image --discard-activation` gives the copy up"
            )))
        }
    }
}

/// The memory that an activation may take while it runs.
pub(crate) fn taken() -> u64 {
    most(MEMORY, true)
}

/// What a machine runs over, and whether it gets to Microsoft.
#[derive(Clone, Copy)]
pub(super) enum Over<'a> {
    /// The copy in this directory, which nobody needs if something goes wrong.
    Copy(&'a Path, &'a Network),
    /// The same, which stays as it is.
    Look(&'a Path),
    Kept(&'a Paid),
    Asking(&'a Paid, &'a Network),
}

/// One thing that runs in a machine.
pub(super) struct Step<'a> {
    pub(super) script: &'a str,
    /// It is the operator's, and may need to be a file.
    pub(super) own: bool,
    /// Windows may start again by itself during it: that counts as [`RESTART`].
    pub(super) restarts: bool,
    pub(super) env: &'a Env,
    pub(super) limit: Duration,
}

/// The code with which `rest.ps1` asks for another start.
pub(super) const RESTART: i32 = 3;

impl Windows {
    /// Turns the evaluation in the image into the edition of `key` and activates it, over the `network` jobs have. The image
    /// says afterwards how that ended, and one that Microsoft did not activate takes no jobs. An error means that the image
    /// is what it was, or that a copy is kept with which the next call goes on. Nothing here tries again but `activate.ps1`,
    /// a few times, when Microsoft's service has an error or no answer came.
    pub fn activate(&self, root: &Path, id: &str, key: &Key, network: Network) -> Result<Image> {
        self.setup().check().map_err(Error::Preparation)?;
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
        // Jobs that come while it runs have to fit beside it: what was asked for from Microsoft cannot be cut off.
        let _memory = ROOM
            .spare(
                taken(),
                Ends::ByItself,
                &Bound::beside(root),
                room::available(),
            )
            .map_err(|short| Error::Preparation(format!("not now: {short}")))?;
        let room = if image.licence.is_kept() {
            WRITTEN
        } else {
            room(&image.disk, WRITTEN)?
        };
        let work = build::claim(root, room)?;
        // One that was just finished there is another.
        let now = Image::open(root, &self.image).map_err(Error::Preparation)?;
        if now.id != image.id {
            return Err(Error::Preparation(
                "the activation that was cut off is finished now".into(),
            ));
        }
        let kept = Paid::of(root, &image)?;
        if !kept.as_ref().is_some_and(Paid::asked) && !network.is_egress() {
            return Err(Error::Preparation(
                "the machines of this worker have no way to Microsoft: job_network is none".into(),
            ));
        }
        let run = |over: Over, image: &Image, script: &str, env: &Env, limit| {
            let step = Step {
                script,
                own: false,
                restarts: false,
                env,
                limit,
            };
            let ended = self.machine(
                root,
                &work.join("workspace"),
                over,
                image,
                &[step],
                Some(key),
                &false.into(),
            )?;
            ended
                .into_iter()
                .next()
                .ok_or_else(|| Error::Preparation("nothing ran".into()))
        };
        let paid = if let Some(paid) = kept {
            paid
        } else {
            clone_file(&image.disk, &work.join(DISK))?;
            let why = converted(key, |script, env, limit| {
                run(
                    Over::Copy(&work, &Network::None),
                    &image,
                    script,
                    env,
                    limit,
                )
            });
            if let Some(why) = why.unwrap_or_else(|error| Some(error.to_string())) {
                return Err(nothing(&why, key));
            }
            if image.licence.is_kept() {
                // Nobody was asked, or there were a copy.
                image.licence = Licence::Refused {
                    reason: "its activation was cut off before Microsoft was asked".into(),
                };
            }
            Paid::keep(root, &work, &image)?
        };
        licensed(
            root,
            paid,
            key,
            |paid| {
                let over = Over::Asking(paid, &network);
                run(over, &paid.image, ACTIVATE_SCRIPT, &given(key)?[..1], ASK)
            },
            |paid, script, env| run(Over::Kept(paid), &paid.image, script, env, ACTIVATE),
        )
    }

    /// Runs `steps` as the system in a machine until one does not end with 0, and puts what the machine wrote into the disk it
    /// ran over. How each that ran ended. Without a `key` the machine writes into the copy itself, which is of no use any more
    /// once a step has failed: that takes half the time of the disk, and no more room than the copy can grow to.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn machine(
        &self,
        root: &Path,
        empty: &Path,
        over: Over,
        image: &Image,
        steps: &[Step],
        key: Option<&Key>,
        cancel: &AtomicBool,
    ) -> Result<Vec<Exit>> {
        let changes = key.is_none();
        let key = key.map_or_default(|key| key.key.as_slice());
        fs::create_dir_all(empty)?;
        let (disk, network) = match over {
            Over::Copy(at, network) => (at.join(DISK), network.clone()),
            Over::Look(at) => (at.join(DISK), Network::None),
            Over::Kept(paid) => {
                paid.finish(root, key)?;
                (paid.disk(), Network::None)
            }
            Over::Asking(paid, network) => (paid.disk(), network.clone()),
        };
        let copy = Image {
            disk,
            ..image.clone()
        };
        let disk = match over {
            Over::Copy(..) if changes => Disk::Image,
            // What Microsoft answers has to be on it.
            _ => Disk::AsItIs,
        };
        let limits = Limits {
            cpu_millis: CPU_MILLIS,
            memory_bytes: MEMORY,
            pids: 0,
            disk_bytes: image.bytes,
            lifetime_secs: steps.iter().map(|step| step.limit.as_secs()).sum(),
        };
        let mut setup = self.setup();
        // Nobody else starts from this disk.
        setup.snapshots = false;
        let attempt = AttemptId::new();
        if let Over::Copy(at, _) | Over::Look(at) = over {
            build::note_machine(at, attempt)?;
        }
        let mut vm = super::boot(
            root,
            &setup,
            &copy,
            attempt,
            limits,
            empty,
            &[],
            network,
            disk,
            cancel,
        )?;
        vm.user = SYSTEM.to_owned();
        let scrub = vm.dir.join(SCRUB);
        if let Over::Asking(paid, _) = over {
            // Before the key can be on its disk, which is wanted whatever becomes of it.
            paid.ask(attempt, &vm.disk(), key)?;
        } else if !changes {
            // Before the key can be on its disk.
            fs::File::create_new(&scrub)?.sync_all()?;
        }
        let command = |argv: &[&str], env: &Env, limit: Duration| StepCommand {
            script: None,
            argv: argv.iter().map(|&word| word.to_owned()).collect(),
            env: env.to_vec(),
            values: Vec::new(),
            secrets: Vec::new(),
            secret_files: Vec::new(),
            workdir: None,
            timeout_secs: limit.as_secs(),
        };
        // Windows went down for another start before it was told to.
        let restarted = Cell::new(false);
        let run = |step: &Step| {
            let mut words = vec!["powershell", "-NoProfile", "-NonInteractive"];
            let file = format!("C:{SCRIPT_DIR}/step.ps1");
            if step.own {
                words.extend(["-ExecutionPolicy", "Bypass", "-File", &file]);
            } else {
                words.extend(["-Command", step.script]);
            }
            let mut command = command(&words, step.env, step.limit);
            // Windows PowerShell takes a file for the system's old code page unless a mark says otherwise.
            command.script = step
                .own
                .then(|| ("step.ps1", format!("\u{feff}{}", step.script)));
            match vm.exec(&command, &[]) {
                Ok(exit) if exit.timed_out => {
                    Err(Error::Preparation("Windows did not finish in time".into()))
                }
                Err(_)
                    if step.restarts
                        && vm.ended(Duration::from_secs(5)).is_ok()
                        && vm.went_down()
                        && !cancel.load(Ordering::Acquire) =>
                {
                    restarted.set(true);
                    Ok(Exit {
                        code: Some(RESTART),
                        signal: None,
                        timed_out: false,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    })
                }
                ended => ended,
            }
        };
        let (over_now, ended) = mpsc::channel::<()>();
        let ran = thread::scope(|scope| -> Result<Vec<Exit>> {
            scope.spawn(|| {
                let ended = ended;
                while ended.recv_timeout(Duration::from_millis(500))
                    == Err(mpsc::RecvTimeoutError::Timeout)
                {
                    if cancel.load(Ordering::Acquire) {
                        let _ = vm.halt();
                        break;
                    }
                }
            });
            let mut ran = Vec::with_capacity(steps.len());
            for step in steps {
                let exit = run(step)?;
                let went = exit.code == Some(0);
                ran.push(exit);
                if !went {
                    break;
                }
            }
            drop(over_now);
            Ok(ran)
        });
        let last = |ran: &[Exit]| ran.last().and_then(|exit| exit.code);
        let stop = || {
            if restarted.get() {
                return Ok(());
            }
            let words = ["shutdown", "/s", "/f", "/t", "0"];
            vm.exec(&command(&words, &[], Duration::from_secs(60)), &[])?;
            vm.ended(if changes { STOP_CHANGED } else { STOP })
        };
        if let Over::Asking(paid, _) = over {
            let said = ran.as_ref().ok().and_then(|ran: &Vec<Exit>| ran.last());
            let said = said.map(|exit| String::from_utf8_lossy(&exit.stdout));
            if !heard(paid, said.as_deref(), key, stop)? {
                vm.halt()?;
            }
            vm.destroy()?;
            paid.finish(root, key)?;
            return ran;
        }
        let ran = ran?;
        if matches!(over, Over::Look(_)) || (changes && !matches!(last(&ran), Some(0 | RESTART))) {
            vm.destroy()?;
            return Ok(ran);
        }
        stop()?;
        if changes {
            if !vm.went_down() {
                // Its disk may lack what Windows had written last.
                return Err(Error::Preparation(
                    "the machine was ended from outside before Windows had shut down".into(),
                ));
            }
            vm.destroy()?;
            fs::File::open(&copy.disk)?.sync_all()?;
            return Ok(ran);
        }
        let wrote = Overlay::open(&vm.disk())?;
        wipe(&wrote, key)?;
        if let Over::Kept(paid) = over {
            // The key is out of it, and whoever deletes the machine now must leave the other name what it holds.
            fs::remove_file(&scrub)?;
            sync_dir(&vm.dir)?;
            paid.take(&vm.disk())?;
            vm.destroy()?;
            paid.finish(root, key)?;
        } else {
            let disk = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&copy.disk)?;
            wrote.merge(&disk)?;
            vm.destroy()?;
        }
        Ok(ran)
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

    /// Whether a machine that has ended was ended by its Windows and not by somebody else.
    fn went_down(&self) -> bool {
        ended(&self.dir, END_PATIENCE).is_some_and(|ended| ended.starts_with("0 "))
    }

    fn disk(&self) -> std::path::PathBuf {
        self.dir.join(crate::microvm::snapshot::SCRATCH)
    }
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::FileExt, path::PathBuf};

    use super::{super::dir, *};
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
        let more = room(&disk, WRITTEN).unwrap() - WRITTEN;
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
        let disk = dir(root).join("server").join(DISK);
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
        // An activation that is not on the disk is lost with the power.
        let waits = CONVERT_SCRIPT.find("\n} on } catch").unwrap();
        assert!(waits < CONVERT_SCRIPT.find("dism.exe").unwrap());
    }

    const UNLICENSED: &str = "state 5 0 ServerDatacenter Volume:MAK";

    fn now(root: &Path) -> Licence {
        Image::open(root, "server").unwrap().licence
    }

    /// As it is when Microsoft is asked next.
    fn kept(root: &Path) -> Paid {
        let work = dir(root).join(".build");
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join(DISK), [2; 4096]).unwrap();
        let paid = Paid::keep(root, &work, &trial(root)).unwrap();
        assert!(now(root).is_kept());
        paid
    }

    /// The disk of a machine that was killed and has written `3` over everything.
    fn overlay(root: &Path) -> PathBuf {
        let disk = root.join("overlay");
        qcow2::tests::cut_off(&disk, 4096, 3);
        disk
    }

    fn look(licence: &str) -> Result<Exit> {
        Ok(exit(0, licence))
    }

    /// What the next press of the button finds.
    fn again(root: &Path) -> Paid {
        build::sweep(root);
        let image = Image::open(root, "server").unwrap();
        Paid::of(root, &image).unwrap().expect("a kept copy")
    }

    #[test]
    fn who_is_not_let_to_microsoft_leaves_the_evaluation() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let before = trial(root);
        let failed = |_: &Paid| Err(Error::Preparation("no memory for it".into()));
        let ended = licensed(root, kept(root), &key(), failed, |_, _, _| {
            panic!("there is nothing to look at")
        });
        let why = ended.unwrap_err().to_string();
        assert!(
            why.contains("Nothing was activated.") && why.contains("no memory"),
            "{why}"
        );
        assert_eq!(Image::open(root, "server").unwrap(), before);
        assert!(Paid::of(root, &before).unwrap().is_none());
    }

    /// Every step after the question fails once. Whoever comes next goes on without Microsoft and has the activated Windows.
    #[test]
    fn nothing_that_goes_wrong_after_microsoft_was_asked_costs_the_activation() {
        type Ask = fn(&Path, &Paid) -> Result<Exit>;
        let failed = || Error::Preparation("Windows did not shut down".into());
        let asks: [Ask; 3] = [
            |root, paid| {
                paid.ask(AttemptId::new(), &overlay(root), KEY)?;
                Err(Error::Preparation("Windows did not finish in time".into()))
            },
            |root, paid| {
                paid.ask(AttemptId::new(), &overlay(root), KEY)?;
                Ok(exit(0, "Product activated successfully."))
            },
            // Its disk cannot be put into the copy at first.
            |root, paid| {
                paid.ask(AttemptId::new(), &overlay(root), KEY)?;
                fs::rename(paid.disk(), root.join("away")).unwrap();
                paid.finish(root, KEY)?;
                panic!("it was put into nothing")
            },
        ];
        for ask in asks {
            let root = tempfile::tempdir().unwrap();
            let root = root.path();
            let ended = licensed(
                root,
                kept(root),
                &key(),
                |paid| {
                    let ended = ask(root, paid);
                    // Whoever deletes the machine takes its own name of the disk away.
                    fs::remove_file(root.join("overlay")).unwrap();
                    let _ = fs::rename(root.join("away"), paid.disk());
                    ended
                },
                |_, _, _| Err(failed()),
            );
            let why = ended.unwrap_err().to_string();
            assert!(
                why.contains("is kept") && why.contains("did not shut down"),
                "{why}"
            );
            assert!(now(root).is_kept());

            let ended = licensed(
                root,
                again(root),
                &key(),
                |_| panic!("Microsoft was asked a second time"),
                |paid, _, _| {
                    paid.finish(root, KEY)?;
                    look(LICENSED)
                },
            );
            assert!(matches!(ended.unwrap().licence, Licence::Activated { .. }));
            let image = Image::open(root, "server").unwrap();
            assert!(matches!(image.licence, Licence::Activated { .. }));
            assert_eq!(fs::read(image.disk).unwrap(), [3; 4096]);
            assert!(!dir(root).join(".paid").exists());
        }
    }

    #[test]
    fn only_a_refusal_of_microsoft_or_a_person_gives_the_copy_up() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let ended = licensed(
            root,
            kept(root),
            &key(),
            |paid| {
                paid.ask(AttemptId::new(), &overlay(root), KEY)?;
                Ok(exit(0, ""))
            },
            |_, _, _| look(UNLICENSED),
        );
        assert!(ended.unwrap_err().to_string().contains("is kept"));
        let paid = again(root);
        paid.refused("Error: 0xC004C020").unwrap();
        let ended = licensed(
            root,
            paid,
            &key(),
            |_| panic!("asked"),
            |_, _, _| look(UNLICENSED),
        );
        let refused = Licence::Refused {
            reason: "Error: 0xC004C020".into(),
        };
        assert_eq!(ended.unwrap().licence, refused);
        assert_eq!(now(root), refused);

        drop(kept(root));
        assert!(super::super::discard_activation(root).unwrap());
        assert!(!now(root).is_kept() && matches!(now(root), Licence::Refused { .. }));
        assert!(!super::super::discard_activation(root).unwrap());
    }

    /// Retail keys are in the registry of a Windows that activates itself, and `slmgr /cpky` is for afterwards
    /// (learn.microsoft.com/windows-server/get-started/activation-slmgr-vbs-options, `/cpky`).
    #[test]
    fn windows_has_its_key_while_microsoft_is_asked_and_not_afterwards() {
        let places = |what: &str| -> Vec<usize> {
            let script = include_str!("image/activate.ps1");
            script.match_indices(what).map(|(at, _)| at).collect()
        };
        let [ready] = places("\n  Assert-Ready\n")[..] else {
            panic!("the checks")
        };
        let [put] = places("\n  Set-Key\n")[..] else {
            panic!("the key")
        };
        let [asks] = places("slmgr.vbs /ato")[..] else {
            panic!("the question")
        };
        // One for a machine that does not ask, one for the other.
        let [spared, clears] = places("Clear-Key | Out-Null")[..] else {
            panic!("the end of the key")
        };
        assert!(ready < put && put < spared && spared < asks && asks < clears);
        let refused = places("'refused'")[0];
        assert!(places("'not asked'\n")[0] < asks && asks < refused && refused < clears);
    }

    #[test]
    fn what_is_asked_again_is_what_the_controller_takes_for_an_error_of_microsoft_s_service() {
        let script = include_str!("image/activate.ps1");
        let (_, list) = script.split_once("\n$ours = ").unwrap();
        let (list, _) = list.split_once('\n').unwrap();
        let list: Vec<_> = list
            .split(", ")
            .map(|code| code.trim_matches('\''))
            .collect();
        assert_eq!(list, sentinel_protocol::windows::SERVICE_ERRORS);
    }

    /// 0x80072EE2 is ERROR_WINHTTP_TIMEOUT, 12002 (learn.microsoft.com/windows/win32/winhttp/error-messages).
    #[test]
    fn an_answer_that_never_came_is_asked_for_again_and_counts_as_unknown() {
        let script = include_str!("image/activate.ps1");
        let (_, list) = script.split_once("\n$unheard = ").unwrap();
        let (list, _) = list.split_once('\n').unwrap();
        let codes: Vec<_> = list.split(", ").map(|c| c.trim_matches('\'')).collect();
        assert!(codes.contains(&"0x80072EE2"));
        for code in codes {
            let reason = format!("Error: {code} Security-SPP 8208: failed (hr=0x87E10BC6)");
            assert!(!Licence::Refused { reason }.is_service_error(), "{code}");
        }
        assert!(script.contains("while ($code -in ($ours + $unheard) -and"));
    }

    const SPARED: &str = "not asked\r\nError: the service ClipSVC is disabled\r\n";

    /// A machine that says `said` and then goes down or not, and the Windows that is looked at afterwards.
    fn told(
        root: &Path,
        said: &'static str,
        down: bool,
        licence: &str,
    ) -> (Result<Image>, Licence) {
        let ended = licensed(
            root,
            kept(root),
            &key(),
            |paid| {
                paid.ask(AttemptId::new(), &overlay(root), KEY)?;
                let went = heard(paid, Some(said), KEY, || {
                    down.then_some(())
                        .ok_or_else(|| Error::Preparation("Windows did not shut down".into()))
                })?;
                assert_eq!(went, down);
                Ok(exit(0, said))
            },
            |paid, _, _| {
                paid.finish(root, KEY)?;
                look(licence)
            },
        );
        fs::remove_file(root.join("overlay")).unwrap();
        (ended, now(root))
    }

    #[test]
    fn a_machine_that_did_not_ask_leaves_the_image_as_it_was_and_loses_no_activation() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let before = Licence::Trial { ends_ms: 7 };
        let (ended, licence) = told(root, SPARED, true, UNLICENSED);
        assert_eq!(
            ended.unwrap_err().to_string(),
            nothing("Error: the service ClipSVC is disabled", &key()).to_string()
        );
        assert_eq!(licence, before);
        assert!(!dir(root).join(".paid").exists());

        // What Windows says counts for more.
        let (ended, licence) = told(root, SPARED, true, LICENSED);
        assert!(ended.is_ok() && matches!(licence, Licence::Activated { .. }));

        // Of one that was ended by force, and where Windows says nothing, nobody knows.
        for (down, says) in [(false, UNLICENSED), (true, "there are 0 licences")] {
            let root = tempfile::tempdir().unwrap();
            let (ended, licence) = told(root.path(), SPARED, down, says);
            assert!(ended.unwrap_err().to_string().contains("is kept"));
            assert!(licence.is_kept());
        }
    }

    #[test]
    fn a_refusal_counts_whether_or_not_the_machine_went_down() {
        for down in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let said = "Error: 0xC004C003\r\nrefused\r\nnot asked\r\n";
            let (ended, licence) = told(root.path(), said, down, UNLICENSED);
            let reason = "Error: 0xC004C003".to_owned();
            assert_eq!(ended.unwrap().licence, Licence::Refused { reason });
            assert!(!licence.is_kept());
        }
    }

    /// What the events say is from learn.microsoft.com/troubleshoot: 8198 from `activation-event-8198-error-0xc0020017-...`,
    /// 8208 from `activation-failures-not-genuine-notifications-...`. Neither shows a key; the log here does.
    #[test]
    fn a_refusal_says_what_windows_logged_without_any_part_of_the_key() {
        let whole = str::from_utf8(KEY).unwrap();
        let said = format!(
            "Activating Windows(R) ...\r\nError: 0x87E10BC6\r\nrefused\r\nAsked 4 times in 16 minutes with a key of the kind Retail.\r\n\
             log: Security-SPP 8208: Acquisition of genuine ticket failed (hr=0xC004C4A2) {whole} ends in EEE12\r\n\
             log: Security-SPP 8198: License Activation failed. {}{whole}\r\n",
            "x".repeat(MAX_LOGGED - 60)
        );
        let why = reason(&said, KEY);
        assert!(
            why.starts_with("Error: 0x87E10BC6 Asked 4 times in 16 minutes with a key of the kind Retail. Security-SPP 8208: Acquisition of genuine ticket failed (hr=0xC004C4A2) (key) ends in (key) Security-SPP 8198: License Activation failed. x"),
            "{why}"
        );
        assert!(!why.contains("EEE12") && !why.contains("AAAA"), "{why}");
        let licence = Licence::Refused { reason: why };
        assert!(licence.is_service_error());
    }

    /// A controller ends the connection of a worker that says more.
    #[test]
    fn the_longest_reason_fits_what_a_controller_takes() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let long = "Error: ".to_owned() + &"x".repeat(5000);
        let refused = Licence::Refused {
            reason: reason(&long, KEY),
        };
        let image = Image {
            name: "n".repeat(64),
            licence: refused.clone(),
            ..trial(root)
        };
        let kept = licensed(
            root,
            kept(root),
            &key(),
            |paid| {
                paid.ask(AttemptId::new(), &overlay(root), KEY)?;
                Ok(exit(0, ""))
            },
            |_, _, _| Ok(exit(1, &long)),
        );
        for failed in [kept.unwrap_err(), nothing(&long, &key())] {
            let said = sentinel_protocol::windows::Image {
                name: image.name.clone(),
                id: image.id.clone(),
                licence: refused.clone(),
                refusal: image.refusal(false, sentinel_core::UnixMillis(0)),
                activating: false,
                failed: Some(failed.to_string()),
            };
            assert!(said.is_sound(), "{}", failed.to_string().len());
        }
    }

    #[test]
    fn what_the_asking_machine_wrote_is_taken_only_with_its_own_key_and_overwritten_when_given_up()
    {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let paid = kept(root);
        let disk = overlay(root);
        paid.ask(AttemptId::new(), &disk, KEY).unwrap();
        let other = paid.finish(root, b"BBBBB-BBBBB-CCCCC-DDDDD-EEE12");
        assert!(
            other
                .unwrap_err()
                .to_string()
                .contains("another product key")
        );
        assert!(fs::read(&disk).unwrap().contains(&3));
        assert!(super::super::discard_activation(root).unwrap());
        assert!(fs::read(&disk).unwrap().iter().all(|byte| *byte == 0));

        fs::remove_file(&disk).unwrap();
        let paid = kept(root);
        paid.ask(AttemptId::new(), &overlay(root), KEY).unwrap();
        paid.finish(root, KEY).unwrap();
        // It is in the copy, and any key goes on.
        paid.finish(root, b"other").unwrap();
    }

    #[test]
    fn a_key_that_cannot_be_removed_is_not_published_and_the_copy_is_kept() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let mut scripts = Vec::new();
        let ended = licensed(
            root,
            kept(root),
            &key(),
            |paid| {
                paid.ask(AttemptId::new(), &overlay(root), KEY)?;
                Ok(exit(0, ""))
            },
            |_, script, _| {
                scripts.push(script.to_owned());
                Ok(exit(1, "Error: a product key is still in HKLM"))
            },
        );
        assert!(ended.unwrap_err().to_string().contains("HKLM"));
        assert_eq!(scripts, [STATE_SCRIPT, CLEAR_SCRIPT, STATE_SCRIPT]);
        assert!(now(root).is_kept());
    }

    /// At every step of putting it in its place.
    #[test]
    fn a_worker_that_ends_while_the_activated_disk_takes_its_place_finishes_that_when_it_is_back() {
        let licence = Licence::Activated {
            edition: "ServerDatacenter".into(),
            channel: "Volume:MAK".into(),
        };
        for step in 0..3 {
            let root = tempfile::tempdir().unwrap();
            let root = root.path();
            let paid = kept(root);
            let there = dir(root).join("server");
            let mut image = paid.image.clone();
            image.id = format!("sha256:{}", "b".repeat(64));
            image.licence = licence.clone();
            image.write(&dir(root).join(".paid")).unwrap();
            if step > 0 {
                fs::remove_file(there.join("image.json")).unwrap();
            }
            if step > 1 {
                fs::rename(paid.disk(), there.join(DISK)).unwrap();
            }
            build::sweep(root);
            assert_eq!(Image::open(root, "server").unwrap(), image, "step {step}");
            assert_eq!(fs::read(&image.disk).unwrap(), [2; 4096]);
            assert!(!dir(root).join(".paid").exists());
        }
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
