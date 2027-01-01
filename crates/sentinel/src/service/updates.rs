//! The controller's part in updating itself: it looks for a release, asks root's updater for it, and repeats what that says.
//! It installs nothing, and it can name nothing but a version.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use sentinel_core::UnixMillis;
use sentinel_protocol::update::{Phase, Request, SERVER_UNIT, Status, Version};
use sentinel_store::{
    Store,
    lane::{Lane, Stop},
    objects::Objects,
    settings::UpdateMode,
    updates::{self, Found, Look, State, Wants},
};

use crate::update::{
    Origin, ask,
    github::{Github, Newest},
};

const HOUR_MS: i64 = 3_600_000;
const LOOK_EVERY_MS: i64 = 6 * HOUR_MS;
/// A release that is taken back is taken back on its first day.
const SETTLED_MS: i64 = 24 * HOUR_MS;
/// An update that was refused, for want of room or of a network, is tried again by itself after this.
const AGAIN_MS: i64 = 20 * HOUR_MS;
/// How long the updater has to take a request.
const ANSWERS: Duration = Duration::from_secs(5 * 60);
/// Longer than systemd lets an update run.
const CUT_OFF_MS: i64 = 150 * 60_000;
const WATCH: Duration = Duration::from_secs(2);
/// How often it is looked whether the hours have begun and no backup is being made.
const WAITS: Duration = Duration::from_secs(5 * 60);
const REST: Duration = Duration::from_secs(3600);
/// At most one read of the store in this time, however busy it is.
const GAP: Duration = Duration::from_secs(1);

/// What of this machine it looks at.
pub struct Places {
    /// The directory with `update.toml`.
    pub conf: PathBuf,
    pub request: PathBuf,
    /// Where root says how updates go.
    pub said: PathBuf,
    /// There when the machine can update its controller.
    pub unit: PathBuf,
}

impl Places {
    /// As the installer makes them. A controller that was installed otherwise finds no unit, and asks for nothing.
    pub fn installed(data_dir: &std::path::Path) -> Places {
        Places {
            conf: "/etc/sentinel".into(),
            request: data_dir.join(ask::REQUEST),
            said: "/var/lib/sentinel-update".into(),
            unit: PathBuf::from("/etc/systemd/system").join(SERVER_UNIT),
        }
    }
}

pub fn start(store: Arc<Store>, objects: Arc<Objects>, places: Places) -> Lane {
    Lane::start("sentinel-updates", store, move |store, stop| {
        let busy = || {
            objects
                .backups()
                .is_some_and(|backups| backups.status()["running"] == true)
        };
        Updates {
            places,
            installed: installed(),
            handed: None,
            heard: false,
            backup: &busy,
            hour: &hour,
        }
        .run(store, stop);
    })
}

/// What updates this controller by hand, if it is the one that the installer puts on a machine.
pub fn command() -> Option<&'static str> {
    std::env::current_exe()
        .is_ok_and(|program| program.starts_with("/opt/sentinel/releases"))
        .then_some("sudo sentinel server update")
}

pub fn installed() -> Version {
    env!("CARGO_PKG_VERSION")
        .parse()
        .expect("the version of this package is one")
}

/// This machine's own time of day.
fn local(at: UnixMillis) -> (i32, i32) {
    let seconds = at.0.div_euclid(1000) as libc::time_t;
    // SAFETY: a `tm` of zeros is valid, and both pointers are good for the call.
    let local = unsafe {
        let mut local: libc::tm = std::mem::zeroed();
        libc::localtime_r(&seconds, &mut local);
        local
    };
    (local.tm_hour, local.tm_min)
}

fn hour(at: UnixMillis) -> u8 {
    u8::try_from(local(at).0).unwrap_or(0)
}

pub fn clock() -> String {
    let (hour, minute) = local(UnixMillis::now());
    format!("{hour:02}:{minute:02}")
}

struct Updates<'a> {
    places: Places,
    installed: Version,
    /// The request that lies in front of the updater, and since when.
    handed: Option<(u64, Instant)>,
    /// What root wrote before this process started is known.
    heard: bool,
    backup: &'a dyn Fn() -> bool,
    hour: &'a dyn Fn(UnixMillis) -> u8,
}

type Done<T> = sentinel_store::Result<T>;

impl Updates<'_> {
    fn run(mut self, store: &Store, stop: &Stop) {
        loop {
            let seen = store.changes().generation();
            if stop.requested() {
                return;
            }
            let polled = Instant::now();
            let rest = self.pass(store, UnixMillis::now()).unwrap_or_else(|error| {
                tracing::warn!(event = "updates_failed", %error, "looked at again in a while");
                WAITS
            });
            stop.idle(store, seen, polled, polled + rest, GAP, |_| Ok(None));
        }
    }

    /// Returns how long nothing is due.
    fn pass(&mut self, store: &Store, now: UnixMillis) -> Done<Duration> {
        let mut state = store.read(updates::state)?;
        if (!self.heard || state.is_busy()) && self.listen(store, &state, now)? {
            state = store.read(updates::state)?;
        }
        self.heard = true;
        if state.is_busy() {
            return self.follow(store, &state, now);
        }
        self.handed = None;
        let settings = store.settings().updates;
        if settings.mode == UpdateMode::Off {
            return Ok(REST);
        }
        let due = |state: &State| {
            state.checked.map_or(0, |at| {
                // A clock that was set back would put the next look off for as long.
                let wait = at.0 + LOOK_EVERY_MS + self.jitter() - now.0;
                if at.0 > now.0 { 0 } else { wait.max(0) }
            })
        };
        if state.look || due(&state) == 0 {
            let found = self.look(state.etag.as_deref());
            if let Look::Failed(why) = &found {
                tracing::warn!(event = "release_check_failed", reason = %why);
            }
            store
                .writer()
                .write(move |tx| updates::looked(tx, found, now))?;
            state = store.read(updates::state)?;
        }
        let next = Duration::from_millis(due(&state).cast_unsigned()).min(REST);
        if settings.mode != UpdateMode::Auto {
            return Ok(next);
        }
        let Some(version) = self.ripe(&state, now) else {
            return Ok(next);
        };
        if !settings.is_open((self.hour)(now)) || (self.backup)() || !self.places.unit.exists() {
            return Ok(next.min(WAITS));
        }
        let installed = self.installed.clone();
        tracing::info!(event = "update_due", %version);
        store
            .writer()
            .write(move |tx| updates::ask(tx, Wants::Itself, &version, &installed, now))?;
        Ok(Duration::ZERO)
    }

    /// So that not every installation asks at the same minute. It is made from the clock of the process, and says nothing
    /// about the installation.
    fn jitter(&self) -> i64 {
        static JITTER: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
        *JITTER.get_or_init(|| i64::from(uuid::Uuid::new_v4().as_fields().0) % HOUR_MS)
    }

    fn look(&self, etag: Option<&str>) -> Look {
        let origin = match Origin::read(&self.places.conf) {
            Ok(origin) => origin,
            Err(why) => return Look::Failed(why),
        };
        let github = Github::new(&origin);
        let (found, etag) = match github.newest(self.installed.is_candidate(), etag) {
            Ok(Newest::Unchanged) => return Look::Unchanged,
            Ok(Newest::None) => return Look::Newest(None, None),
            Ok(Newest::Found(found, etag)) => (found, etag),
            Err(failure) => return Look::Failed(failure.message),
        };
        // What could not be installed is not offered, and the day is from under the signature: GitHub dates an old release
        // that is put up again like a new one.
        match github.manifest(&found) {
            Ok((manifest, ..)) => Look::Newest(
                Some(Found {
                    version: found.version,
                    date: manifest.date,
                    notes: found.notes,
                    published_ms: found.published_ms,
                    page: found.page,
                }),
                etag,
            ),
            Err(failure) => Look::Failed(failure.message),
        }
    }

    /// The release that may be installed without anybody's word.
    fn ripe(&self, state: &State, now: UnixMillis) -> Option<Version> {
        let found = state.found.as_ref()?;
        let version = &found.version;
        let settled = found
            .published_ms
            .is_some_and(|at| now.0 - at >= SETTLED_MS);
        let refused = state.status.as_ref().is_some_and(|status| {
            status.version == *version
                && status.phase == Phase::Refused
                && (0..AGAIN_MS).contains(&(now.0 - status.at_ms))
        });
        (*version > self.installed
            && (self.installed.is_candidate() || !version.is_candidate())
            && settled
            && !refused
            && state.avoid() != Some(version))
        .then(|| version.clone())
    }

    /// Takes over what root wrote. Returns whether that is news.
    fn listen(&self, store: &Store, state: &State, now: UnixMillis) -> Done<bool> {
        // A request that met another update is answered beside that one.
        if let Some(asked) = &state.asked
            && state.answer().is_none()
            && let Some(said) = ask::answers(&self.places.said).find(|said| {
                said.request == Some(asked.number)
                    && said.phase == Phase::Refused
                    && said.at_ms >= asked.at.0
            })
        {
            log(&said);
            store.writer().write(move |tx| updates::said(tx, &said))?;
            return Ok(true);
        }
        let Some(mut said) = ask::read(&self.places.said) else {
            return Ok(false);
        };
        if !said.phase.is_over() && !(0..CUT_OFF_MS).contains(&(now.0 - said.at_ms)) {
            // Somewhere between the two releases, and what it is now is what was installed before or what came up.
            if said.phase == Phase::Installing && said.version != self.installed {
                said.avoid = Some(said.version.clone());
            }
            said.phase = Phase::Refused;
            said.message =
                "the update was cut off. `journalctl -u sentinel-update` on the controller's machine has the rest"
                    .into();
        }
        if state.status.as_ref() == Some(&said) {
            return Ok(false);
        }
        // An older word than the one that is known: this request was ended here, because nobody answered it.
        if let Some(known) = &state.status
            && known.at_ms > said.at_ms
        {
            return Ok(false);
        }
        log(&said);
        store.writer().write(move |tx| updates::said(tx, &said))?;
        Ok(true)
    }

    /// Something is asked for, or is being done.
    fn follow(&mut self, store: &Store, state: &State, now: UnixMillis) -> Done<Duration> {
        let Some(asked) = &state.asked else {
            return Ok(WATCH);
        };
        if state.answer().is_some() {
            return Ok(WATCH);
        }
        let number = asked.number;
        let give_up = |why: String| {
            tracing::warn!(event = "update_not_begun", reason = %why);
            store
                .writer()
                .write(move |tx| updates::unanswered(tx, number, &why, now))
        };
        match self.handed {
            Some((handed, since)) if handed == number => {
                if since.elapsed() >= ANSWERS {
                    let _ = std::fs::remove_file(&self.places.request);
                    give_up(format!(
                        "nothing on the controller's machine took the request. `systemctl status {SERVER_UNIT}` says why; `sudo sentinel server update` does the same by hand"
                    ))?;
                }
            }
            _ => {
                if !self.places.unit.exists() {
                    give_up("this installation cannot update itself yet. Run `sudo sentinel server update` on the controller's machine once".into())?;
                    return Ok(Duration::ZERO);
                }
                if (self.backup)() {
                    return Ok(WATCH);
                }
                let request = Request {
                    number,
                    version: asked.version.clone(),
                    // By itself the controller does not ask for such a one.
                    again: state.avoid() == Some(&asked.version),
                };
                match ask::leave(&self.places.request, &request) {
                    Ok(()) => {
                        tracing::info!(event = "update_asked", version = %request.version);
                        self.handed = Some((number, Instant::now()));
                    }
                    Err(error) => give_up(format!("the request cannot be written: {error}"))?,
                }
            }
        }
        Ok(WATCH)
    }
}

fn log(said: &Status) {
    match said.phase {
        Phase::Refused | Phase::Failed => {
            tracing::warn!(event = "update_ended", version = %said.version, phase = ?said.phase);
        }
        _ => tracing::info!(event = "update_phase", version = %said.version, phase = ?said.phase),
    }
}

/// The version whose packages this controller can hand to workers that check them: its own, signed.
pub fn signed(setup: &sentinel_api::WorkerSetup) -> Option<Version> {
    let (text, signature) = setup.manifest()?;
    let origin = Origin::read("/etc/sentinel".as_ref()).ok()?;
    let manifest = crate::update::manifest::Manifest::verified(
        &origin.keys,
        text.as_bytes(),
        signature.as_bytes(),
    );
    match manifest {
        Ok(manifest) if manifest.version == installed() => Some(manifest.version),
        _ => {
            tracing::warn!(
                event = "release_not_signed",
                "the manifest beside this release is not its own, so the workers do not follow by themselves"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicU8, Ordering},
        },
    };

    use sentinel_store::{Durability, METADATA_FILE, registration::Authority, settings};
    use serde_json::json;

    use super::*;
    use crate::update::manifest::testing::{Signer, manifest};

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

    struct Fx {
        dir: tempfile::TempDir,
        store: Store,
        /// What GitHub was asked, and what it answers: the status, and the version of the newest release.
        asked: Arc<Mutex<Vec<String>>>,
        answer: Arc<Mutex<(u16, &'static str)>>,
        backup: AtomicBool,
        hour: AtomicU8,
    }

    /// The fields are those of the example at docs.github.com/en/rest/releases/releases, "Get the latest release"; that
    /// an answer to `if-none-match` is a 304 without a body is from "Best practices for using the REST API".
    fn serve(
        asked: Arc<Mutex<Vec<String>>>,
        answer: Arc<Mutex<(u16, &'static str)>>,
        signer: Signer,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let asset = move |name: &str| json!({ "name": name, "browser_download_url": format!("http://{address}/{name}") });
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let request: Vec<String> = lines
                    .map(|line| line.unwrap())
                    .take_while(|line| !line.is_empty())
                    .collect();
                asked.lock().unwrap().push(request.join("\n"));
                let (status, version) = *answer.lock().unwrap();
                let path = request[0].split(' ').nth(1).unwrap();
                // `docs/releasing.md`, what a release consists of.
                let text = manifest(version, &[]);
                let file = match path {
                    "/release-manifest.json" => Some(text),
                    "/release-manifest.json.sig" => Some(signer.sign(text.as_bytes())),
                    _ => None,
                };
                let body = json!({
                    "url": "https://api.github.com/repos/octocat/Hello-World/releases/1",
                    "html_url": format!("https://github.com/octocat/Hello-World/releases/v{version}"),
                    "id": 1,
                    "tag_name": format!("v{version}"),
                    "name": format!("v{version}"),
                    "body": "Description of the release",
                    "draft": false,
                    "prerelease": false,
                    "created_at": "2013-02-27T19:35:32Z",
                    "published_at": "2013-02-27T19:35:32Z",
                    "assets": [asset("release-manifest.json"), asset("release-manifest.json.sig")],
                });
                let body = if let Some(file) = file {
                    file
                } else if status == 200 {
                    body.to_string()
                } else {
                    String::new()
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\netag: \"644b5b0155e6404a9cc4bd9d8b1ae730\"\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        format!("http://{address}")
    }

    impl Fx {
        fn new(mode: &str) -> Fx {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(dir.path().join(METADATA_FILE), Durability::Normal).unwrap();
            let (asked, answer) = (Arc::default(), Arc::new(Mutex::new((200, "99.0.0"))));
            let signer = Signer::new();
            let key = signer.key();
            let api = serve(Arc::clone(&asked), Arc::clone(&answer), signer);
            let conf =
                format!("repository = 'octocat/Hello-World'\napi = '{api}'\nkey = '{key}'\n");
            std::fs::write(dir.path().join("update.toml"), conf).unwrap();
            std::fs::write(dir.path().join("unit"), "").unwrap();
            let patch = json!({ "updates": { "mode": mode, "from_hour": 2, "to_hour": 5 } });
            settings::change(&store, Authority::HostLocal, patch, NOW).unwrap();
            Fx {
                dir,
                store,
                asked,
                answer,
                backup: AtomicBool::new(false),
                hour: AtomicU8::new(3),
            }
        }

        /// The passes of one process until nothing more is due at once.
        fn run(&self, after_ms: i64) -> State {
            let now = UnixMillis(NOW.0 + after_ms);
            let (backup, hour) = (
                || self.backup.load(Ordering::Relaxed),
                |_| self.hour.load(Ordering::Relaxed),
            );
            let at = |name| self.dir.path().join(name);
            let mut lane = Updates {
                places: Places {
                    conf: at(""),
                    request: at("request"),
                    said: at("said"),
                    unit: at("unit"),
                },
                installed: "1.0.0".parse().unwrap(),
                handed: None,
                heard: false,
                backup: &backup,
                hour: &hour,
            };
            while lane.pass(&self.store, now).unwrap().is_zero() {}
            self.store.read(updates::state).unwrap()
        }

        fn requested(&self) -> Option<String> {
            std::fs::read_to_string(self.dir.path().join("request")).ok()
        }

        fn say(&self, number: u64, phase: Phase, after_ms: i64) {
            let status = Status {
                request: Some(number),
                version: "99.0.0".parse().unwrap(),
                phase,
                started_ms: NOW.0,
                at_ms: NOW.0 + after_ms,
                message: String::new(),
                avoid: (phase == Phase::Failed).then(|| "99.0.0".parse().unwrap()),
            };
            let _ = std::fs::create_dir(self.dir.path().join("said"));
            let text = serde_json::to_vec(&status).unwrap();
            std::fs::write(self.dir.path().join("said/status.json"), text).unwrap();
        }

        fn questions(&self) -> Vec<String> {
            let mut asked = self.asked.lock().unwrap().clone();
            asked.retain(|request| request.starts_with("GET /repos/"));
            asked
        }
    }

    #[test]
    fn a_release_is_looked_for_every_six_hours_and_nothing_is_said_about_who_asks() {
        let fx = Fx::new("tell");
        let state = fx.run(0);
        let found = state.found.unwrap();
        assert_eq!(
            (found.version, &*found.notes),
            ("99.0.0".parse().unwrap(), "Description of the release")
        );
        assert_eq!(found.published_ms, Some(1_361_993_732_000));
        assert_eq!(found.date, "2013-02-27");
        assert!(fx.requested().is_none(), "it only tells");
        fx.run(5 * HOUR_MS);
        assert_eq!(fx.questions().len(), 1);
        fx.answer.lock().unwrap().0 = 304;
        assert!(fx.run(8 * HOUR_MS).found.is_some());
        let asked = fx.questions();
        assert_eq!(asked.len(), 2);
        assert!(asked[0].starts_with("GET /repos/octocat/Hello-World/releases/latest HTTP/1.1"));
        assert!(asked[1].contains("if-none-match: \"644b5b0155e6404a9cc4bd9d8b1ae730\""));
        for request in fx.asked.lock().unwrap().iter() {
            let names: Vec<&str> = request
                .lines()
                .skip(1)
                .map(|line| line.split(':').next().unwrap())
                .collect();
            for name in names {
                assert!(
                    [
                        "accept",
                        "accept-encoding",
                        "host",
                        "if-none-match",
                        "user-agent",
                        "x-github-api-version"
                    ]
                    .contains(&&*name.to_ascii_lowercase()),
                    "{request}"
                );
            }
            assert!(
                request.contains("user-agent: sentinel\n")
                    || request.ends_with("user-agent: sentinel"),
                "{request}"
            );
        }
        fx.answer.lock().unwrap().0 = 404;
        assert!(fx.run(20 * HOUR_MS).found.is_none(), "it was taken back");
        fx.answer.lock().unwrap().0 = 403;
        let state = fx.run(40 * HOUR_MS);
        assert!(state.check_error.unwrap().contains("403"));
    }

    #[test]
    fn switched_off_nothing_asks_anybody_anything() {
        let fx = Fx::new("off");
        fx.run(0);
        let asked = fx
            .store
            .writer()
            .write(|tx| updates::look(tx, Authority::HostLocal, NOW));
        assert!(asked.is_err());
        fx.run(100 * HOUR_MS);
        assert!(fx.asked.lock().unwrap().is_empty() && fx.requested().is_none());
    }

    #[test]
    fn by_itself_only_in_its_hours_and_not_beside_a_backup() {
        let fx = Fx::new("auto");
        fx.hour.store(6, Ordering::Relaxed);
        fx.run(0);
        assert!(fx.requested().is_none(), "not in the hours");
        fx.hour.store(3, Ordering::Relaxed);
        fx.backup.store(true, Ordering::Relaxed);
        fx.run(1);
        assert!(fx.requested().is_none(), "a backup is being made");
        fx.backup.store(false, Ordering::Relaxed);
        std::fs::remove_file(fx.dir.path().join("unit")).unwrap();
        fx.run(2);
        assert!(fx.requested().is_none(), "nothing could take it");
        std::fs::write(fx.dir.path().join("unit"), "").unwrap();
        fx.run(3);
        assert_eq!(fx.requested().as_deref(), Some("1 99.0.0\n"));
        // It did not come up: never again by itself.
        fx.say(1, Phase::Installing, 4);
        assert!(fx.run(5).is_busy());
        fx.say(1, Phase::Failed, 6);
        std::fs::remove_file(fx.dir.path().join("request")).unwrap();
        assert!(!fx.run(7).is_busy());
        fx.run(1000 * HOUR_MS);
        assert!(fx.requested().is_none());
        // Somebody can still want it.
        fx.store
            .writer()
            .write(|tx| {
                let who = Wants::Somebody(Authority::HostLocal);
                updates::ask(
                    tx,
                    who,
                    &"99.0.0".parse().unwrap(),
                    &"1.0.0".parse().unwrap(),
                    NOW,
                )
            })
            .unwrap();
        fx.run(1000 * HOUR_MS + 1);
        assert_eq!(fx.requested().as_deref(), Some("2 99.0.0 again\n"));
    }

    #[test]
    fn a_release_without_a_signature_of_a_known_key_is_not_offered() {
        let fx = Fx::new("auto");
        let conf = fx.dir.path().join("update.toml");
        let text = std::fs::read_to_string(&conf).unwrap();
        let key = text.find("key").unwrap();
        let other = format!("{}key = '{}'\n", &text[..key], Signer::new().key());
        std::fs::write(conf, other).unwrap();
        let state = fx.run(0);
        assert!(state.found.is_none() && state.check_error.unwrap().contains("from no key"));
    }

    #[test]
    fn a_request_that_met_another_update_ends_with_that_answer() {
        let fx = Fx::new("auto");
        fx.run(0);
        assert!(fx.requested().is_some());
        let turned_away = |at_ms| {
            let status = Status {
                request: Some(1),
                version: "99.0.0".parse().unwrap(),
                phase: Phase::Refused,
                started_ms: at_ms,
                at_ms,
                message: "another update is not finished".into(),
                avoid: None,
            };
            let _ = std::fs::create_dir(fx.dir.path().join("said"));
            let text = serde_json::to_vec(&status).unwrap();
            std::fs::write(fx.dir.path().join("said/turned-away.json"), text).unwrap();
        };
        turned_away(NOW.0 - 1);
        assert!(
            fx.run(1).is_busy(),
            "the answer to one from before a restored backup"
        );
        turned_away(NOW.0 + 2);
        let state = fx.run(3);
        assert!(!state.is_busy());
        assert!(state.status.unwrap().message.contains("another update"));
    }

    #[test]
    fn a_young_release_and_a_refused_one_wait_a_day() {
        let fx = Fx::new("auto");
        let look = |found: Option<i64>| {
            let found = Found {
                version: "99.0.0".parse().unwrap(),
                date: "2013-02-27".into(),
                notes: String::new(),
                published_ms: found,
                page: None,
            };
            fx.store
                .writer()
                .write(move |tx| updates::looked(tx, Look::Newest(Some(found), None), NOW))
                .unwrap();
        };
        for published in [None, Some(NOW.0 - SETTLED_MS + 10)] {
            look(published);
            fx.run(1);
            assert!(fx.requested().is_none(), "{published:?}");
        }
        fx.run(11);
        assert!(fx.requested().is_some());
        std::fs::remove_file(fx.dir.path().join("request")).unwrap();
        fx.say(1, Phase::Refused, 12);
        fx.run(13);
        assert!(fx.requested().is_none());
        fx.run(AGAIN_MS + 13);
        assert_eq!(fx.requested().as_deref(), Some("2 99.0.0\n"));
    }

    #[test]
    fn an_update_that_was_cut_off_ends() {
        let fx = Fx::new("auto");
        fx.run(0);
        fx.say(1, Phase::Installing, 0);
        assert!(fx.run(1).is_busy());
        let state = fx.run(CUT_OFF_MS + 1);
        assert!(!state.is_busy());
        assert_eq!(
            state.avoid(),
            Some(&"99.0.0".parse().unwrap()),
            "not again by itself"
        );
        assert!(state.status.unwrap().message.contains("cut off"));
    }
}
