//! How a service without rights asks root for an update, and how root says what became of it: one small file each way.

use std::{
    fs::{self, File},
    io,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use sentinel_core::UnixMillis;
use sentinel_protocol::update::{
    MAX_REQUEST_BYTES, MAX_STATUS_BYTES, Phase, Request, Status, Version, shortened,
};

use super::package;
use crate::host::{self, Failure, Host, Result, at, rename, replace, staged};

/// In a directory of the service that asks.
pub const REQUEST: &str = "update-request";
/// In a directory of root's that everybody can read.
const STATUS: &str = "status.json";

/// Leaves a request. The unit that waits for it sees the whole file or none.
pub fn leave(path: &Path, request: &Request) -> io::Result<()> {
    let staged = staged(path);
    let _ = fs::remove_file(&staged);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&staged)
        .and_then(|mut file| io::Write::write_all(&mut file, request.to_string().as_bytes()))?;
    rename(&staged, path)
}

/// Takes the request away, as root, from a directory where a service may have put anything in its place. It is gone
/// before it is judged, or the unit that waits for it would start over and over. None when nobody asks.
pub fn take(path: &Path) -> Result<Option<Request>> {
    // A link is not followed, and a pipe keeps nobody waiting.
    let opened = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let there = path.symlink_metadata();
    if let Err(error) = &there
        && error.kind() == io::ErrorKind::NotFound
    {
        return Ok(None);
    }
    if there.is_ok_and(|found| found.is_dir()) {
        fs::remove_dir(path).map_err(at("remove", path))?;
    } else {
        fs::remove_file(path).map_err(at("remove", path))?;
    }
    // What was there instead is not repeated: it may be a file the service cannot read.
    let asked = opened
        .ok()
        .filter(|file| file.metadata().is_ok_and(|found| found.is_file()))
        .and_then(|file| sentinel::bounded::read(file, MAX_REQUEST_BYTES as u64).ok())
        .and_then(|bytes| Request::parse(&bytes));
    asked
        .map(Some)
        .ok_or_else(|| Failure::refused(format!("{} was no request for an update", path.display())))
}

pub fn read(dir: &Path) -> Option<Status> {
    let bytes = sentinel::bounded::file(&dir.join(STATUS), MAX_STATUS_BYTES as u64).ok()?;
    Status::parse(&bytes)
}

/// The status while root works on an update.
pub struct Journal {
    dir: PathBuf,
    status: Status,
    /// The end of what the installer printed.
    said: String,
    /// Held until the update is over: one at a time.
    _alone: File,
}

/// Nobody else updates this product until the file is closed.
pub fn alone(dir: &Path) -> Result<File> {
    host::directory(dir, 0o755)?;
    let lock = File::open(dir).map_err(at("open", dir))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(fs::TryLockError::WouldBlock) => {
            Err(Failure::refused("another update is not finished"))
        }
        Err(fs::TryLockError::Error(error)) => Err(at("lock", dir)(error)),
    }
}

impl Journal {
    pub fn begin(
        dir: &Path,
        alone: File,
        request: Option<u64>,
        version: Version,
    ) -> Result<Journal> {
        let now = UnixMillis::now().0;
        let journal = Journal {
            dir: dir.to_owned(),
            status: Status {
                request,
                version,
                phase: Phase::Checking,
                started_ms: now,
                at_ms: now,
                message: String::new(),
                avoid: read(dir).and_then(|before| before.avoid),
            },
            said: String::new(),
            _alone: alone,
        };
        journal.write()?;
        Ok(journal)
    }

    pub fn phase(&mut self, phase: Phase) -> Result<()> {
        self.status.phase = phase;
        self.write()
    }

    /// Hands over to the program of the unpacked release.
    pub fn run(&mut self, stage: &Path, args: &[&str]) -> Result<()> {
        self.phase(Phase::Installing)?;
        let (outcome, said) = package::run(stage, args);
        self.said = said;
        outcome
    }

    /// Does `work` and writes down how it ended.
    pub fn keep(
        mut self,
        host: &dyn Host,
        work: impl FnOnce(&mut Journal) -> Result<()>,
    ) -> Result<()> {
        let outcome = work(&mut self);
        self.end(&outcome, host.interrupted());
        outcome
    }

    fn end(mut self, outcome: &Result<()>, interrupted: bool) {
        let installing = self.status.phase == Phase::Installing;
        let (phase, message) = match outcome {
            Ok(()) => {
                // Somebody who goes back and forward again has changed their mind.
                self.status
                    .avoid
                    .take_if(|avoid| *avoid == self.status.version);
                (Phase::Done, String::new())
            }
            Err(failure) => {
                let why = match &*failure.message {
                    "" => self.said.as_str(),
                    told => told,
                };
                // An installer that refuses says so by this code, and has changed nothing.
                if installing && failure.code != 2 && !interrupted {
                    self.status.avoid = Some(self.status.version.clone());
                    (Phase::Failed, why.to_owned())
                } else {
                    (Phase::Refused, why.to_owned())
                }
            }
        };
        self.status.phase = phase;
        self.status.message = shortened(&message);
        if let Err(failure) = self.write() {
            sentinel::outln!("{}", failure.message);
        }
    }

    fn write(&self) -> Result<()> {
        let mut status = self.status.clone();
        status.at_ms = UnixMillis::now().0;
        write(&self.dir, &status)
    }
}

fn write(dir: &Path, status: &Status) -> Result<()> {
    let text = serde_json::to_vec(status)
        .map_err(|error| Failure::failed(format!("cannot write the status: {error}")))?;
    replace(&dir.join(STATUS), &text, 0o644)
}

/// Notes that somebody went from one version to another by hand. What they went back from is not installed again unasked.
pub fn went_back(dir: &Path, from: Option<Version>, to: Option<Version>) {
    let (Some(from), Some(to)) = (from, to) else {
        return;
    };
    let now = UnixMillis::now().0;
    let mut status = read(dir).unwrap_or(Status {
        request: None,
        version: to.clone(),
        phase: Phase::Done,
        started_ms: now,
        at_ms: now,
        message: String::new(),
        avoid: None,
    });
    if from > to {
        status.avoid = Some(from);
    } else {
        status.avoid.take_if(|avoid| *avoid == to);
    }
    let written = host::directory(dir, 0o755).and_then(|()| write(dir, &status));
    if let Err(failure) = written {
        sentinel::outln!("{}", failure.message);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn asked(number: u64, version: &str) -> Request {
        Request {
            number,
            version: version.parse().unwrap(),
        }
    }

    #[test]
    fn a_request_is_taken_once_and_whatever_lies_there_instead_is_removed_unread() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(REQUEST);
        let taken = || take(&path).map_err(|f| f.message);
        assert_eq!(taken(), Ok(None));
        leave(&path, &asked(7, "1.2.3")).unwrap();
        leave(&path, &asked(8, "1.2.4")).unwrap();
        assert_eq!(taken(), Ok(Some(asked(8, "1.2.4"))));
        assert_eq!(taken(), Ok(None));

        let secret = dir.path().join("secret");
        fs::write(&secret, "9 1.2.3\n").unwrap();
        symlink(&secret, &path).unwrap();
        assert!(taken().unwrap_err().contains("no request"));
        assert!(
            path.symlink_metadata().is_err() && secret.exists(),
            "the link goes, not the file"
        );

        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &path,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();
        assert!(taken().is_err() && path.symlink_metadata().is_err());
        fs::create_dir(&path).unwrap();
        assert!(taken().is_err() && path.symlink_metadata().is_err());
        for text in [&b"8 https://example.com\n"[..], b"", &[b'1'; 10_000]] {
            fs::write(&path, text).unwrap();
            let refused = taken().unwrap_err();
            assert!(!refused.contains("example.com") && path.symlink_metadata().is_err());
        }
    }

    #[test]
    fn a_release_that_did_not_come_up_is_named_and_one_that_was_refused_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("updates");
        let run = |phase, outcome: Result<()>, interrupted| {
            let alone = alone(&dir).unwrap_or_else(|f| panic!("{}", f.message));
            assert!(super::alone(&dir).is_err(), "one at a time");
            let mut journal = Journal::begin(&dir, alone, Some(7), "1.2.3".parse().unwrap())
                .unwrap_or_else(|f| panic!("{}", f.message));
            assert_eq!(read(&dir).unwrap().phase, Phase::Checking);
            journal
                .phase(phase)
                .unwrap_or_else(|f| panic!("{}", f.message));
            journal.said = "the last line".into();
            journal.end(&outcome, interrupted);
            read(&dir).unwrap()
        };
        let silent = |code| {
            Err(Failure {
                code,
                message: String::new(),
            })
        };
        let refused = run(
            Phase::Downloading,
            Err(Failure::failed("no network")),
            false,
        );
        assert_eq!(
            (refused.phase, &*refused.message, refused.avoid),
            (Phase::Refused, "no network", None)
        );
        assert_eq!(run(Phase::Installing, silent(2), false).avoid, None);
        assert_eq!(
            run(Phase::Installing, silent(1), true).phase,
            Phase::Refused
        );
        let back = run(Phase::Installing, silent(1), false);
        assert_eq!(
            (back.phase, &*back.message),
            (Phase::Failed, "the last line")
        );
        assert_eq!(back.avoid, Some("1.2.3".parse().unwrap()));
        assert!(
            run(Phase::Downloading, silent(1), false).avoid.is_some(),
            "it is remembered"
        );
        let done = run(Phase::Installing, Ok(()), false);
        assert_eq!(
            (done.phase, done.avoid, done.request),
            (Phase::Done, None, Some(7))
        );

        let (old, new) = (
            Some("1.2.2".parse().unwrap()),
            Some("1.2.3".parse().unwrap()),
        );
        went_back(&dir, new.clone(), old.clone());
        assert_eq!(read(&dir).unwrap().avoid, new);
        went_back(&dir, old, new);
        assert_eq!(read(&dir).unwrap().avoid, None);
    }
}
