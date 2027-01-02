//! Changes an image in place, so that updates and newer tools need no second activation. An activation is paid for and may not
//! be had again, so the image is only read: everything happens in a copy, in machines like those of an activation, and the copy
//! takes the image's place only when it says of its licence what the image said, after one more start without a network. No key
//! is needed and Microsoft's activation is not asked: Windows is told not to do that by itself before it gets a network.

use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use sentinel_core::UnixMillis;

use super::{
    DISK, Image, Licence, Windows,
    build::{self, Order, unprepared},
    licence::{Over, RESTART, State, Step, state, taken},
    paid::Paid,
};
use crate::{
    Result,
    microvm::{Network, net, snapshot::clone_file_unless},
    podman::Exit,
    room::beside_worker,
};

/// What is written beside the copy, by the last machine, which only looks at it.
const BESIDE: u64 = 4 << 30;
const MAX_SCRIPT: u64 = 1 << 20;
/// Everything together. Each step has its own limit as well.
const TIME: Duration = Duration::from_secs(8 * 3600);
const SHORT: Duration = Duration::from_secs(600);
/// `rest.ps1` gives up after 45 minutes.
const REST: Duration = Duration::from_secs(3000);
const INSTALL: Duration = Duration::from_secs(7200);
/// As `build.sh`.
const ROUNDS: usize = 5;
const RESTARTS: usize = 6;
const MAX_LINES: usize = 200;
const MAX_REASON: usize = 800;
/// What the minutes of an evaluation may differ by after a change.
const DAY: u64 = 24 * 60;

const KEY: &str = include_str!("image/key.ps1");
const FLUSH: &str = include_str!("image/flush.ps1");
const MANUAL: &str = include_str!("image/manual.ps1");
const STATE: &str = include_str!("image/state.ps1");
const LOOK: &str = include_str!("image/look.ps1");
const REST_SCRIPT: &str = include_str!("image/rest.ps1");
const UPDATES: &str = include_str!("image/updates.ps1");
const TOOLS: &str = include_str!("image/tools.ps1");
const RUST: &str = include_str!("image/rust.ps1");
const CLOSE: &str = include_str!("image/close.ps1");
/// The leftovers of a change, and the firewall of `finish.ps1`.
const LEAVE: &str = r"Remove-Item -Recurse -Force C:\sentinel, C:\run\sentinel-step -ErrorAction Ignore
Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -NotifyOnListen False
";

/// A script with parameters, as a part of another: an error in it is said where the others say theirs.
fn called(script: &str, arguments: &str) -> String {
    format!("try {{ & {{\n{script}\n}} {arguments} }} catch {{ \"Error: $_\"; exit 1 }}\n")
}

/// What a Windows says of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// In Windows' words: the edition, the channel of its key, and the minutes until the licence ends, if it does.
    pub licence: String,
    /// As in 26100.1742.
    pub build: String,
    /// The Build Tools and Rust with their versions.
    pub tools: Vec<String>,
}

/// What became of a change.
#[derive(Debug)]
pub struct Changed {
    pub image: Image,
    pub before: Seen,
    pub after: Seen,
    /// The updates that were installed.
    pub updates: Vec<String>,
}

fn seen(said: &str) -> Option<(State, Seen, bool)> {
    let state = state(said)?;
    let lines = |word: &'static str| {
        said.lines()
            .filter_map(move |l| l.trim().strip_prefix(word))
    };
    let ends = match state.minutes {
        0 => "does not end".to_owned(),
        minutes => format!("ends in {} days", minutes / DAY),
    };
    let licensed = if state.licensed {
        "licensed"
    } else {
        "not licensed"
    };
    let seen = Seen {
        licence: format!("{licensed}, {} {}, {ends}", state.edition, state.channel),
        build: lines("build ").next()?.to_owned(),
        tools: lines("tool ").map(str::to_owned).collect(),
    };
    let off = lines("updates ").next() == Some("Disabled");
    Some((state, seen, off))
}

/// Why an image whose record says `licence` is not what its Windows says.
fn another(licence: &Licence, now: &State) -> Option<String> {
    let right = now.licensed
        && match licence {
            Licence::Activated { edition, channel } => {
                now.minutes == 0 && now.edition == *edition && now.channel == *channel
            }
            _ => true,
        };
    (!right).then(|| "its Windows does not say of its licence what the image's record says".into())
}

/// Why a copy that says `now` may not take the place of an image that said `before`.
fn lost(before: &State, now: &State) -> Option<String> {
    let same = now.licensed == before.licensed
        && now.edition == before.edition
        && now.channel == before.channel
        && (now.minutes == 0) == (before.minutes == 0)
        && now.minutes.abs_diff(before.minutes) <= DAY;
    (!same).then(|| {
        let say = |state: &State| {
            format!(
                "{} {} {}, {} minutes",
                if state.licensed {
                    "licensed"
                } else {
                    "not licensed"
                },
                state.edition,
                state.channel,
                state.minutes
            )
        };
        format!(
            "the changed Windows says of its licence \"{}\" and not \"{}\"",
            say(now),
            say(before)
        )
    })
}

/// A line of a machine, without anything that has the form of a product key and without what moves a terminal.
fn clean(line: &str) -> String {
    const LONG: usize = 29;
    let is_key = |bytes: &[u8]| {
        bytes.iter().enumerate().all(|(at, byte)| match at % 6 {
            5 => *byte == b'-',
            _ => byte.is_ascii_alphanumeric(),
        })
    };
    let line: String = line.chars().filter(|c| !c.is_control()).collect();
    let bytes = line.as_bytes();
    let mut kept = String::with_capacity(line.len());
    let (mut at, mut from) = (0, 0);
    while at + LONG <= bytes.len() {
        if is_key(&bytes[at..at + LONG]) {
            kept.push_str(&line[from..at]);
            kept.push_str("(key)");
            at += LONG;
            from = at;
        } else {
            at += 1;
        }
    }
    kept.push_str(&line[from..]);
    kept
}

fn text(exit: &Exit) -> String {
    String::from_utf8_lossy(&exit.stdout).into_owned()
}

/// Why a step failed, from what it said last.
fn why(exit: &Exit) -> String {
    let (said, errors) = (text(exit), String::from_utf8_lossy(&exit.stderr));
    let lines: Vec<&str> = said
        .lines()
        .chain(errors.lines())
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let from = lines
        .iter()
        .position(|line| line.starts_with("Error"))
        .unwrap_or(lines.len().saturating_sub(5));
    let said: Vec<_> = lines[from..].iter().map(|line| clean(line)).collect();
    let mut said = said.join(" ");
    said.truncate(said.floor_char_boundary(MAX_REASON));
    match (said.is_empty(), exit.code) {
        (false, _) => said,
        (true, Some(code)) => format!("it ended with {code}"),
        (true, None) => "it was ended".into(),
    }
}

/// Where a machine runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// Without a network.
    Alone,
    Online,
    /// Without a network, and what it writes goes with it.
    Look,
}

/// Runs steps in a machine until one does not end with 0. How each that ran ended.
trait Machines: FnMut(Place, &[Step]) -> Result<Vec<Exit>> {}
impl<T: FnMut(Place, &[Step]) -> Result<Vec<Exit>>> Machines for T {}

/// Runs `script` once Windows has come to rest, which can take it several starts. What it said.
fn rested(
    what: &str,
    place: Place,
    script: &str,
    own: bool,
    limit: Duration,
    machine: &mut impl Machines,
) -> Result<String> {
    let step = |script, own, restarts, limit| Step {
        script,
        own,
        restarts,
        env: &[],
        limit,
    };
    let steps = [
        step(REST_SCRIPT, false, true, REST),
        step(script, own, false, limit),
    ];
    for _ in 0..RESTARTS {
        match &machine(place, &steps)?[..] {
            [_, ended] if ended.code == Some(0) => return Ok(text(ended)),
            [_, ended] => return Err(unprepared(format!("{what} failed: {}", why(ended)))),
            [rest] if rest.code == Some(RESTART) => {}
            _ => break,
        }
    }
    Err(unprepared(format!(
        "before {what}: Windows does not come to rest"
    )))
}

/// Asks a Windows what it is. Also whether its update service is off.
fn looked(place: Place, script: &str, machine: &mut impl Machines) -> Result<(State, Seen, bool)> {
    let step = Step {
        script,
        own: false,
        restarts: false,
        env: &[],
        limit: SHORT,
    };
    let said = match machine(place, &[step])?.last() {
        Some(exit) if exit.code == Some(0) => text(exit),
        Some(exit) => return Err(unprepared(why(exit))),
        None => String::new(),
    };
    seen(&said).ok_or_else(|| unprepared("Windows does not say what it is"))
}

/// Changes the copy and looks at it. What the image was and what the copy is, and the updates that were installed.
fn changed(
    licence: &Licence,
    order: &Order,
    script: Option<&str>,
    say: &mut dyn FnMut(&str),
    machine: &mut impl Machines,
) -> Result<(Seen, Seen, Vec<String>)> {
    let activated = matches!(licence, Licence::Activated { .. });
    let no_key = if activated { "Assert-NoKey\n" } else { "" };
    say("starting the copy without a network");
    let first = called(FLUSH, "on") + KEY + no_key + MANUAL + STATE + LOOK;
    let (was, before, _) = looked(Place::Alone, &first, machine)?;
    if let Some(why) = another(licence, &was) {
        return Err(unprepared(why));
    }
    say(&format!("Windows {}: {}", before.build, before.licence));

    let mut updates = Vec::new();
    let mut tell = |said: &str| {
        let lines = said.lines().map(str::trim).filter(|line| !line.is_empty());
        for line in lines.take(MAX_LINES) {
            say(&clean(line));
        }
    };
    if order.updates {
        for round in 1.. {
            if round > ROUNDS {
                return Err(unprepared(format!(
                    "Windows still has updates to install after {ROUNDS} rounds"
                )));
            }
            tell(&format!("Windows updates, round {round}"));
            let script = called(UPDATES, "");
            let said = rested("updating", Place::Online, &script, false, INSTALL, machine)?;
            tell(&said);
            let lines = || said.lines().map(str::trim);
            for name in lines().filter_map(|line| line.strip_prefix("installed ")) {
                let name = clean(name);
                if !updates.contains(&name) {
                    updates.push(name);
                }
            }
            if !lines().any(|line| line == "updates done") {
                return Err(unprepared("the updates broke off"));
            }
            if lines().any(|line| line == "offered 0") {
                break;
            }
        }
    }
    let rust = order.rust.as_ref();
    let ours = [
        order.build_tools.then(|| {
            (
                "the Build Tools",
                called(TOOLS, "-Online"),
                "build tools done",
            )
        }),
        // Only digits and points, see `Order::check`.
        rust.map(|version| ("Rust", called(RUST, version), "rust done")),
    ];
    for (what, script, end) in ours.into_iter().flatten() {
        tell(what);
        let said = rested(what, Place::Online, &script, false, INSTALL, machine)?;
        tell(&said);
        if !said.lines().any(|line| line.trim() == end) {
            return Err(unprepared(format!("{what} broke off")));
        }
    }
    if let Some(script) = script {
        tell("your script");
        let said = rested("your script", Place::Online, script, true, INSTALL, machine)?;
        tell(&said);
    }

    tell("closing the copy");
    let clear = if activated {
        "Clear-Key | Out-Null\n"
    } else {
        ""
    };
    let close = [KEY, CLOSE, LEAVE, clear].concat();
    rested(
        "closing the copy",
        Place::Alone,
        &close,
        false,
        SHORT,
        machine,
    )?;
    tell("starting it once more without a network");
    let last = [KEY, no_key, STATE, LOOK].concat();
    let (now, after, off) = looked(Place::Look, &last, machine)?;
    if let Some(why) = lost(&was, &now) {
        return Err(unprepared(why));
    }
    if !off {
        return Err(unprepared(
            "the update service of the changed Windows is not off",
        ));
    }
    Ok((before, after, updates))
}

/// Whether the image can be changed at all, from what costs nothing to look at.
fn changeable(image: &Image, now: UnixMillis) -> Option<String> {
    if image.licence.is_kept() {
        return Some(format!(
            "an activation of Windows image {} is under way or its copy is kept: finish it first",
            image.name
        ));
    }
    // An evaluation that has ended shuts its machines down.
    matches!(image.licence, Licence::Trial { .. })
        .then(|| image.refusal(true, now))
        .flatten()
}

fn script(order: &Order) -> Result<Option<String>> {
    let Some(path) = &order.more else {
        return Ok(None);
    };
    let wrong = |why: &str| unprepared(format!("{}: {why}", path.display()));
    let about = fs::metadata(path).map_err(|error| wrong(&error.to_string()))?;
    if !about.is_file() || about.len() > MAX_SCRIPT {
        return Err(wrong("no file, or more than 1 MiB"));
    }
    let text = fs::read(path).map_err(|error| wrong(&error.to_string()))?;
    let text = String::from_utf8(text).map_err(|_| wrong("its text is not UTF-8"))?;
    Ok(Some(text.trim_prefix('\u{feff}').to_owned()))
}

/// What can be refused before anything is locked or copied.
fn refused(order: &Order) -> std::result::Result<(), String> {
    order.check()?;
    if order.medium.is_some() {
        return Err("an image is not changed from another medium: build a new one".into());
    }
    if !order.updates && !order.build_tools && order.rust.is_none() && order.more.is_none() {
        return Err(
            "say what to change: --windows-updates, --build-tools, --rust or --script".into(),
        );
    }
    Ok(())
}

impl Windows {
    /// Changes the image `order` names as it says; `say` gets every line on the way. Jobs go on from the old one until the new
    /// one takes its place in one step, and the next job starts from that. An error means that the image is what it was. Its
    /// machines reach what those of a build do. `cancel` ends it.
    pub fn change(
        &self,
        root: &Path,
        order: &Order,
        guard: &net::Guard,
        say: &mut dyn FnMut(&str),
        cancel: &AtomicBool,
    ) -> Result<Changed> {
        refused(order).map_err(unprepared)?;
        self.setup().check().map_err(unprepared)?;
        beside_worker(taken()).map_err(|short| unprepared(format!("not now: {short}")))?;
        let script = script(order)?;
        let missing = net::missing_prerequisites();
        if !missing.is_empty() {
            return Err(unprepared(format!(
                "the network of its machines needs {}",
                missing.join(", ")
            )));
        }
        let deadline = Instant::now() + TIME;
        let network = Network::Egress(guard.clone());
        let machine = |work: &Path, image: &Image, place, steps: &[Step]| {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(unprepared("it takes too long"));
            }
            let steps: Vec<Step> = steps
                .iter()
                .map(|step| Step {
                    limit: step.limit.min(left),
                    ..*step
                })
                .collect();
            let over = match place {
                Place::Alone => Over::Copy(work, &Network::None),
                Place::Online => Over::Copy(work, &network),
                Place::Look => Over::Look(work),
            };
            let empty = work.join("workspace");
            self.machine(root, &empty, over, image, &steps, None, cancel)
        };
        beside(root, order, script.as_deref(), BESIDE, say, cancel, machine)
    }
}

/// Copies the image, changes the copy in the machines `machine` runs over it, and puts it in the image's place.
fn beside(
    root: &Path,
    order: &Order,
    script: Option<&str>,
    more: u64,
    say: &mut dyn FnMut(&str),
    cancel: &AtomicBool,
    mut machine: impl FnMut(&Path, &Image, Place, &[Step]) -> Result<Vec<Exit>>,
) -> Result<Changed> {
    let open = || {
        let image = Image::open(root, &order.name).map_err(unprepared)?;
        match changeable(&image, UnixMillis::now()) {
            Some(why) => Err(unprepared(why)),
            None => Ok(image),
        }
    };
    let image = open()?;
    // Updates fill the copy, however little the image takes now.
    let work = build::claim(root, image.bytes.saturating_add(more))?;
    let _memory = build::hold_memory(&work, taken())?;
    // One that was just finished there, or by whoever had the lock, is another.
    let image = open()?;
    // An error when a copy is kept.
    Paid::of(root, &image)?;
    let going = || {
        if cancel.load(Ordering::Acquire) {
            return Err(unprepared("it was interrupted"));
        }
        if build::is_ended(&work) {
            return Err(unprepared(
                "the worker has ended this, because its jobs need the memory. Only a copy was worked on, so the licence of the image is untouched: change it when fewer of them run",
            ));
        }
        Ok(())
    };
    say("copying the image");
    let copied = clone_file_unless(&image.disk, &work.join(DISK), cancel);
    going()?;
    copied?;
    let ended = changed(
        &image.licence,
        order,
        script,
        say,
        &mut |place, steps: &[Step]| {
            going()?;
            machine(&work, &image, place, steps)
        },
    );
    // Before what a machine says that was ended.
    going()?;
    let (before, after, updates) = ended?;
    let image = build::put(root, &work, image)?;
    Ok(Changed {
        image,
        before,
        after,
        updates,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt;

    use sentinel_core::AttemptId;

    use super::{super::dir, *};
    use crate::microvm::vm_dir;

    const SAID: &str = "flush on\r\nstate 1 0 ServerDatacenter Volume:MAK\r\nbuild 26100.1742\r\nupdates Disabled\r\ntool rustc 1.100.0 (abc 2026-11-01)\r\n";

    fn exit(code: i32, said: &str) -> Exit {
        Exit {
            code: Some(code),
            signal: None,
            timed_out: false,
            stdout: said.into(),
            stderr: Vec::new(),
        }
    }

    fn activated() -> Licence {
        Licence::Activated {
            edition: "ServerDatacenter".into(),
            channel: "Volume:MAK".into(),
        }
    }

    fn image(root: &Path, licence: Licence) -> Image {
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
        image
    }

    fn everything() -> Order {
        Order {
            name: "server".into(),
            updates: true,
            build_tools: true,
            rust: Some("1.101.0".into()),
            more: Some("more.ps1".into()),
            ..Order::default()
        }
    }

    /// Which of the steps of a change a script is.
    fn name(step: &Step) -> &'static str {
        let has = |text: &str| step.script.contains(text);
        match () {
            () if step.own => "own",
            () if step.script == REST_SCRIPT => "rest",
            () if has(UPDATES) => "updates",
            () if has(TOOLS) => "tools",
            () if has(RUST) => "rust",
            () if has(CLOSE) => "close",
            () if has(FLUSH) => "first",
            () => "last",
        }
    }

    /// A machine in which everything works: the first round of updates installs one.
    fn good(rounds: &mut u32, step: &Step) -> Exit {
        exit(
            0,
            match name(step) {
                "first" | "last" => SAID,
                "updates" => {
                    *rounds += 1;
                    match *rounds {
                        1 => "offered 1\r\ninstalled KB5072033\r\nround done\r\nupdates done\r\n",
                        _ => "offered 0\r\nround done\r\nupdates done\r\n",
                    }
                }
                "tools" => "build tools done\r\n",
                "rust" => "rust done\r\n",
                _ => "",
            },
        )
    }

    type Done = Result<(Seen, Seen, Vec<String>)>;
    type Ran = Vec<(Place, Vec<&'static str>)>;

    /// A change of a Windows where `odd` may answer for a step. How it ended, what was printed and what ran.
    fn run(
        licence: &Licence,
        order: &Order,
        mut odd: impl FnMut(&str) -> Option<Exit>,
    ) -> (Done, String, Ran) {
        let (mut printed, mut ran, mut rounds) = (String::new(), Vec::new(), 0);
        let ended = changed(
            licence,
            order,
            order.more.is_some().then_some("exit 0"),
            &mut |line| {
                printed.push_str(line);
                printed.push('\n');
            },
            &mut |place, steps: &[Step]| {
                let mut exits = Vec::new();
                ran.push((place, Vec::new()));
                for step in steps {
                    ran.last_mut().unwrap().1.push(name(step));
                    exits.push(odd(name(step)).unwrap_or_else(|| good(&mut rounds, step)));
                    if exits.last().unwrap().code != Some(0) {
                        break;
                    }
                }
                Ok(exits)
            },
        );
        (ended, printed, ran)
    }

    fn failed(licence: &Licence, order: &Order, odd: impl FnMut(&str) -> Option<Exit>) -> String {
        run(licence, order, odd).0.unwrap_err().to_string()
    }

    #[test]
    fn a_change_that_cannot_work_is_refused_before_anything_is_copied() {
        let order = |change: fn(&mut Order)| {
            let mut order = Order {
                name: "server".into(),
                ..Order::default()
            };
            change(&mut order);
            order
        };
        let refusal = |order: &Order| refused(order).unwrap_err();
        assert!(refusal(&order(|_| ())).contains("say what to change"));
        assert!(refusal(&order(|o| o.rust = Some("stable".into()))).contains("version"));
        assert!(refusal(&order(|o| o.name = "../a".into())).contains("no name"));
        let medium = order(|o| {
            o.updates = true;
            o.medium = Some("a.iso".into());
        });
        assert!(refusal(&medium).contains("medium"));
        let updates = order(|o| o.updates = true);
        assert_eq!(refused(&updates), Ok(()));
    }

    #[test]
    fn a_script_that_cannot_be_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("more.ps1");
        let order = Order {
            more: Some(path.clone()),
            ..Order::default()
        };
        assert!(script(&order).is_err());
        for wrong in [
            vec![0xff, 0xfe, b'a', 0],
            vec![b'a'; MAX_SCRIPT as usize + 1],
        ] {
            fs::write(&path, wrong).unwrap();
            assert!(script(&order).is_err());
        }
        fs::write(&path, "\u{feff}'é'").unwrap();
        assert_eq!(script(&order).unwrap().unwrap(), "'é'");
        assert_eq!(script(&Order::default()).unwrap(), None);
    }

    #[test]
    fn a_change_gets_a_network_only_in_between_and_looks_at_the_end_at_what_it_made() {
        let (ended, printed, ran) = run(&activated(), &everything(), |_| None);
        let (before, after, updates) = ended.unwrap();
        assert_eq!(updates, ["KB5072033"]);
        assert_eq!(before.build, "26100.1742");
        assert_eq!(after.tools, ["rustc 1.100.0 (abc 2026-11-01)"]);
        assert_eq!(
            after.licence,
            "licensed, ServerDatacenter Volume:MAK, does not end"
        );
        assert!(printed.contains("installed KB5072033\n"), "{printed}");
        let online = |step| (Place::Online, vec!["rest", step]);
        assert_eq!(
            ran,
            [
                (Place::Alone, vec!["first"]),
                online("updates"),
                online("updates"),
                online("tools"),
                online("rust"),
                online("own"),
                (Place::Alone, vec!["rest", "close"]),
                (Place::Look, vec!["last"]),
            ]
        );
    }

    /// An evaluation has the key of every evaluation in its registry, and it stays there.
    #[test]
    fn no_script_asks_for_an_activation_and_a_key_goes_only_from_an_activated_windows() {
        for (licence, said, clears) in [
            (activated(), "0 ServerDatacenter Volume:MAK", true),
            (
                Licence::Trial { ends_ms: 7 },
                "200000 ServerStandardEval Retail:TB:Eval",
                false,
            ),
        ] {
            let said = format!("state 1 {said}\nbuild 1.2\nupdates Disabled\n");
            let (mut scripts, mut rounds) = (Vec::new(), 0);
            let ended = changed(
                &licence,
                &everything(),
                None,
                &mut |_| (),
                &mut |_, steps: &[Step]| {
                    Ok(steps
                        .iter()
                        .map(|step| {
                            assert!(step.env.is_empty());
                            scripts.push((name(step), step.script.to_owned()));
                            match name(step) {
                                "first" | "last" => exit(0, &said),
                                _ => good(&mut rounds, step),
                            }
                        })
                        .collect())
                },
            );
            ended.unwrap();
            for (name, script) in scripts {
                assert!(!script.contains("/ato") && !script.contains("SENTINEL_KEY"));
                let asserts = script.contains("\nAssert-NoKey\n");
                assert_eq!(asserts, clears && ["first", "last"].contains(&name));
                let clear = script.contains("\nClear-Key | Out-Null\n");
                assert_eq!(clear, clears && name == "close");
            }
        }
        let first = called(FLUSH, "on") + KEY + MANUAL;
        assert!(first.contains("Set-ItemProperty $activation Manual 1"));
    }

    #[test]
    fn an_image_that_is_not_what_its_record_says_gets_no_network() {
        for other in [
            SAID.replace("state 1", "state 5"),
            SAID.replace("1 0 Server", "1 9 Server"),
            SAID.replace("Datacenter", "Standard"),
            SAID.replace("Volume:MAK", "Retail"),
            "Error".into(),
        ] {
            let (ended, _, ran) = run(&activated(), &everything(), |step| {
                (step == "first").then(|| exit(0, &other))
            });
            assert!(ended.is_err(), "{other}");
            assert_eq!(ran.len(), 1);
        }
        let why = failed(&activated(), &everything(), |step| {
            (step == "first").then(|| exit(1, "Error: a product key is still in HKLM"))
        });
        assert!(why.contains("still in HKLM"), "{why}");
    }

    #[test]
    fn a_copy_that_says_something_else_of_its_licence_is_not_taken() {
        for other in [
            SAID.replace("state 1", "state 5"),
            SAID.replace("1 0 Server", "1 259200 Server"),
            SAID.replace("Datacenter", "Standard"),
            SAID.replace("Volume:MAK", "Retail"),
            SAID.replace("updates Disabled", "updates Manual"),
            "there are 0 licences".into(),
        ] {
            let why = failed(&activated(), &everything(), |step| {
                (step == "last").then(|| exit(0, &other))
            });
            assert!(why.contains("Windows"), "{why}");
        }
        let state = |minutes| State {
            licensed: true,
            minutes,
            edition: "ServerStandardEval".into(),
            channel: "Retail:TB:Eval".into(),
        };
        assert_eq!(lost(&state(200_000), &state(199_700)), None);
        for minutes in [0, 190_000, 259_200] {
            assert!(lost(&state(200_000), &state(minutes)).is_some());
        }
    }

    #[test]
    fn updates_and_restarts_have_an_end() {
        let mut rounds = 0;
        let why = failed(&activated(), &everything(), |step| {
            (step == "updates").then(|| {
                rounds += 1;
                exit(
                    0,
                    "offered 1\nfailed KB1 0x80070002\nround done\nupdates done\n",
                )
            })
        });
        assert!(why.contains("after 5 rounds"), "{why}");
        assert_eq!(rounds, ROUNDS);

        let restarts = |mut left: i32| {
            move |step: &str| {
                (step == "rest" && left > 0).then(|| {
                    left -= 1;
                    exit(RESTART, "")
                })
            }
        };
        assert!(run(&activated(), &everything(), restarts(5)).0.is_ok());
        let why = failed(&activated(), &everything(), restarts(6));
        assert!(why.contains("does not come to rest"), "{why}");
        let why = failed(&activated(), &everything(), |step| {
            (step == "rest").then(|| exit(1, ""))
        });
        assert!(why.contains("does not come to rest"), "{why}");
    }

    #[test]
    fn a_step_that_fails_or_breaks_off_ends_the_change_with_its_own_words() {
        for (step, code, said, says) in [
            ("updates", 1, "Error: 0x8024402C", "0x8024402C"),
            ("updates", 0, "offered 0\n", "broke off"),
            ("tools", 0, "", "the Build Tools broke off"),
            ("rust", 0, "", "Rust broke off"),
            ("own", 7, "", "your script failed: it ended with 7"),
            ("own", RESTART, "", "your script failed"),
            (
                "own",
                1,
                "one\nError: two\nthree",
                "failed: Error: two three",
            ),
            (
                "close",
                1,
                "Error: no",
                "closing the copy failed: Error: no",
            ),
        ] {
            let why = failed(&activated(), &everything(), |now| {
                (now == step).then(|| exit(code, said))
            });
            assert!(why.contains(says), "{step}: {why}");
        }
    }

    #[test]
    fn nothing_that_looks_like_a_product_key_is_printed() {
        const LINE: &str =
            "é AAAAA-BBBBB-CCCCC-DDDDD-EEE12, aaaaa-bbbbb-ccccc-ddddd-eee12\u{1b}[2J é";
        assert_eq!(clean(LINE), "é (key), (key)[2J é");
        assert_eq!(clean("2026-12-24 AAAAA-BBBBB"), "2026-12-24 AAAAA-BBBBB");
        for code in [0, 1] {
            let (ended, printed, _) = run(&activated(), &everything(), |step| {
                (step == "own").then(|| exit(code, LINE))
            });
            let said = ended.map_or_else(|error| error.to_string(), |_| printed);
            assert!(said.contains("(key)") && !said.contains("BBBBB"), "{said}");
            assert!(!said.to_lowercase().contains("bbbbb"), "{said}");
        }
    }

    type Ended = (Result<Changed>, usize);

    /// A change with real files, whose machines write `2` over the copy. `odd` can end it before one of them.
    fn files(
        root: &Path,
        cancel: &AtomicBool,
        mut odd: impl FnMut(usize, &Path) -> Result<()>,
    ) -> Ended {
        let (mut ran, mut rounds) = (0, 0);
        let ended = beside(
            root,
            &everything(),
            Some("exit 0"),
            0,
            &mut |_| (),
            cancel,
            |work, image, place, steps| {
                odd(ran, work)?;
                ran += 1;
                assert_eq!(
                    fs::read(&image.disk).unwrap(),
                    [1; 4096],
                    "the image in use"
                );
                assert_eq!(&Image::open(root, "server").unwrap(), image);
                if place != Place::Look {
                    let disk = fs::OpenOptions::new().write(true).open(work.join(DISK));
                    disk.unwrap().write_all_at(&[2; 4096], 0).unwrap();
                }
                Ok(steps.iter().map(|step| good(&mut rounds, step)).collect())
            },
        );
        (ended, ran)
    }

    #[test]
    fn a_changed_copy_takes_the_place_of_the_image_with_its_licence_and_an_id_of_its_own() {
        for licence in [
            activated(),
            Licence::Refused {
                reason: "Error: 0xC004C020".into(),
            },
        ] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path();
            let before = image(root, licence);
            let held = fs::File::open(&before.disk).unwrap();
            let done = files(root, &false.into(), |_, _| Ok(())).0.unwrap();
            let now = Image::open(root, "server").unwrap();
            assert_eq!(now, done.image);
            assert_eq!(now.licence, before.licence);
            assert_ne!(now.id, before.id);
            assert_eq!(fs::read(&now.disk).unwrap(), [2; 4096]);
            // A machine that runs keeps the disk it has.
            let mut old = [0; 4096];
            held.read_exact_at(&mut old, 0).unwrap();
            assert_eq!(old, [1; 4096]);
            assert!(!dir(root).join(".build").exists());
        }
    }

    #[test]
    fn whatever_ends_a_change_leaves_the_image_and_nothing_else() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let before = image(root, activated());
        let same = || {
            assert_eq!(Image::open(root, "server").unwrap(), before);
            assert_eq!(fs::read(&before.disk).unwrap(), [1; 4096]);
            assert!(!dir(root).join(".build").exists());
        };
        for at in 0..8 {
            let (ended, ran) = files(root, &false.into(), |now, _| match now == at {
                true => Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into()),
                false => Ok(()),
            });
            assert!(ended.is_err());
            assert_eq!(ran, at);
            same();
        }
        let cancel = AtomicBool::new(false);
        let (ended, ran) = files(root, &cancel, |now, _| {
            cancel.store(now == 7, Ordering::Release);
            Ok(())
        });
        assert!(ended.unwrap_err().to_string().contains("interrupted"));
        assert_eq!(ran, 8);
        same();
    }

    /// What its machine says when its scope is ended must not hide why.
    #[test]
    fn a_change_that_its_worker_ends_for_jobs_says_so_and_takes_memory_until_then() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let before = image(root, activated());
        let takes = || build::change_takes(root, |_| false);
        assert_eq!(takes(), 0);
        let (ended, ran) = files(root, &false.into(), |now, work| {
            // Also where no machine has run yet.
            assert_eq!(takes(), taken());
            if now == 3 {
                // As the job that needs it does, while the command goes on.
                fs::write(work.join("ended-for-jobs"), "").unwrap();
                return Err(unprepared("the guest agent closed the connection"));
            }
            Ok(())
        });
        let why = ended.unwrap_err().to_string();
        assert!(
            why.contains("jobs need the memory")
                && why.contains("licence of the image is untouched"),
            "{why}"
        );
        assert_eq!((ran, takes()), (3, 0));
        assert_eq!(Image::open(root, "server").unwrap(), before);
        assert_eq!(fs::read(&before.disk).unwrap(), [1; 4096]);
    }

    #[test]
    fn a_job_waits_until_the_change_it_ends_is_gone_and_for_no_copy_that_is_still_written() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let work = dir(root).join(".build");
        fs::create_dir_all(&work).unwrap();
        let held = build::hold_memory(&work, 7).unwrap();
        let began = Instant::now();
        build::end_for_jobs(root);
        assert!(build::is_ended(&work));
        assert!(began.elapsed() < Duration::from_secs(5), "no machine runs");

        fs::remove_file(work.join("ended-for-jobs")).unwrap();
        build::note_machine(&work, AttemptId::new()).unwrap();
        std::thread::scope(|scope| {
            let command = scope.spawn(|| {
                while !build::is_ended(&work) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                std::thread::sleep(Duration::from_millis(300));
                drop(held);
                Instant::now()
            });
            build::end_for_jobs(root);
            assert!(Instant::now() >= command.join().unwrap());
        });
    }

    #[test]
    fn a_disk_without_room_for_all_a_copy_can_take_is_told_before_anything_is_copied() {
        const SIZE: u64 = 8 << 40;
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let mut before = image(root, activated());
        let disk = fs::OpenOptions::new()
            .write(true)
            .open(&before.disk)
            .unwrap();
        disk.set_len(SIZE).unwrap();
        before.bytes = SIZE;
        before.publish(root).unwrap();
        let ended = beside(
            root,
            &everything(),
            None,
            0,
            &mut |line| panic!("{line}"),
            &false.into(),
            |_, _, _, _| panic!("a machine"),
        );
        let why = ended.unwrap_err().to_string();
        assert!(why.contains("GiB of free space"), "{why}");
        assert_eq!(Image::open(root, "server").unwrap(), before);
    }

    #[test]
    fn what_a_killed_change_left_goes_with_its_machine_at_the_next_start() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let before = image(root, activated());
        let work = dir(root).join(".build");
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join(DISK), [2; 4096]).unwrap();
        let attempt = AttemptId::new();
        build::note_machine(&work, attempt).unwrap();
        fs::create_dir_all(vm_dir(root, attempt)).unwrap();
        build::sweep(root);
        assert!(!work.exists() && !vm_dir(root, attempt).exists());
        assert_eq!(Image::open(root, "server").unwrap(), before);
        assert_eq!(fs::read(&before.disk).unwrap(), [1; 4096]);
    }

    /// Jobs go on at every step of putting it in its place.
    #[test]
    fn a_change_that_is_cut_off_while_its_disk_takes_the_place_always_leaves_an_image() {
        for step in 0..2 {
            let root = tempfile::tempdir().unwrap();
            let root = root.path();
            let before = image(root, activated());
            let work = dir(root).join(".build");
            fs::create_dir_all(&work).unwrap();
            fs::write(work.join(DISK), [2; 4096]).unwrap();
            let now = Image {
                id: format!("sha256:{}", "b".repeat(64)),
                ..before.clone()
            };
            now.write(&work).unwrap();
            if step == 1 {
                fs::rename(work.join(DISK), &before.disk).unwrap();
            }
            assert_eq!(Image::open(root, "server").unwrap(), before);
            build::sweep(root);
            assert_eq!(Image::open(root, "server").unwrap(), now);
            assert_eq!(fs::read(&now.disk).unwrap(), [2; 4096]);
        }
        // The record is never gone: a directory in the disk's place stops it where the disk would be exchanged.
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let before = image(root, activated());
        let work = dir(root).join(".build");
        fs::create_dir_all(work.join(DISK)).unwrap();
        before.write(&work).unwrap();
        assert!(build::settle(root, &work).is_err());
        assert_eq!(Image::open(root, "server").unwrap(), before);
    }

    #[test]
    fn an_activation_and_a_change_exclude_each_other() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let refusal = |why: &str| {
            let (ended, ran) = files(root, &false.into(), |_, _| Ok(()));
            let said = ended.unwrap_err().to_string();
            assert!(said.contains(why), "{said}");
            assert_eq!(ran, 0);
        };
        refusal("has built none");
        let trial = image(root, activated());
        {
            let _activation = build::lock(root).unwrap();
            refusal("another image is being made");
        }
        image(root, Licence::kept());
        refusal("under way");
        // Of another image, as it is when this one was built after it.
        let work = dir(root).join(".build");
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join(DISK), [2; 4096]).unwrap();
        Paid::keep(root, &work, &trial).unwrap();
        fs::remove_dir(work).unwrap();
        let other = Image {
            id: format!("sha256:{}", "c".repeat(64)),
            ..trial
        };
        other.publish(root).unwrap();
        refusal("is kept");
        assert!(dir(root).join(".paid").join(DISK).exists());
        other.publish(root).unwrap();
        image(root, Licence::Trial { ends_ms: 7 });
        refusal("has ended");
    }
}
