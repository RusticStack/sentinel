//! The keys of the machines whose agent is reached over their network ([`auth`]). They are in this process's memory and nowhere
//! else: after a restart of the worker nobody can speak to such a machine, and recovery removes it as it removes every one.

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_protocol::agent::auth;

fn doors() -> MutexGuard<'static, Vec<(PathBuf, Door)>> {
    static DOORS: Mutex<Vec<(PathBuf, Door)>> = Mutex::new(Vec::new());
    DOORS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What is known of the machine's side.
#[derive(Default)]
struct Way {
    /// Whether the machine may have taken the key.
    claimed: AtomicBool,
    /// Whether it has shown that it did.
    known: AtomicBool,
    /// Whether its agent is the one that fits this worker.
    fits: AtomicBool,
    /// When it was given that one in place of its own.
    given: OnceLock<Instant>,
}

/// How long an agent may take to answer in the place of the image's.
const EXCHANGE: Duration = Duration::from_secs(60);

/// How a connection to a machine begins.
#[derive(Clone)]
pub(super) struct Door {
    /// None for a machine that stays unclaimed, because its state is to be saved.
    key: Option<auth::Key>,
    /// The agent the machine is to run, unless it is known that it does.
    agent: Option<Arc<[u8]>>,
    way: Arc<Way>,
}

impl Door {
    /// The first connection to a machine claims it. One that broke off may have done so too, so after a failure the next
    /// one tries the other way. That ends with the first success: a claim carries the key, and from then on whoever
    /// answers in the agent's place may be the job.
    ///
    /// An image's agent is exchanged first where it is not the worker's. What goes wrong then is [`io::ErrorKind::Unsupported`]:
    /// the machine takes no job, and another connection would change nothing.
    pub(super) fn enter(&self, stream: &mut (impl Read + Write)) -> io::Result<()> {
        if let Some(agent) = &self.agent
            && !self.way.fits.load(Ordering::SeqCst)
        {
            self.exchange(stream, agent)?;
        }
        let Some(key) = &self.key else {
            return auth::open(stream);
        };
        let way = &self.way;
        let claimed = way.known.load(Ordering::SeqCst) || way.claimed.load(Ordering::SeqCst);
        let entered = if claimed {
            auth::prove(stream, key)
        } else {
            auth::claim(stream, key)
        };
        if entered.is_ok() {
            way.known.store(true, Ordering::SeqCst);
        } else {
            way.claimed.store(!claimed, Ordering::SeqCst);
        }
        entered
    }

    fn exchange(&self, stream: &mut (impl Read + Write), agent: &[u8]) -> io::Result<()> {
        let failed = |why: String| io::Error::new(io::ErrorKind::Unsupported, why);
        let given = self.way.given.get();
        match auth::is(stream, &blake3::hash(agent)) {
            Ok(true) => {
                self.way.fits.store(true, Ordering::SeqCst);
                Ok(())
            }
            Ok(false) if given.is_none() => {
                auth::give(stream, agent)
                    .map_err(|e| failed(format!("it was not exchanged for this worker's: {e}")))?;
                let _ = self.way.given.set(Instant::now());
                Err(io::Error::other("the agent is being exchanged"))
            }
            Ok(false) => Err(failed("it still runs after it was exchanged".into())),
            Err(e) if given.is_some_and(|at| at.elapsed() > EXCHANGE) => Err(failed(format!(
                "this worker's does not answer in its place: {e}"
            ))),
            Err(e) => Err(e),
        }
    }
}

/// Says how the machine of `dir` is entered, until [`close`]: with a key of its own, or `keyed` not, as nobody's. A machine
/// that starts from an image is to run `agent`.
pub(super) fn open(dir: &Path, keyed: bool, agent: Option<Arc<[u8]>>) -> io::Result<()> {
    let door = Door {
        key: keyed.then(auth::random).transpose()?,
        agent,
        way: Arc::default(),
    };
    // A cold boot follows a failed restore in the same directory.
    close(dir);
    doors().push((dir.to_owned(), door));
    Ok(())
}

pub(super) fn of(dir: &Path) -> Option<Door> {
    let doors = doors();
    doors
        .iter()
        .find(|(at, _)| at == dir)
        .map(|(_, door)| door.clone())
}

pub(super) fn close(dir: &Path) {
    doors().retain(|(at, _)| at != dir);
}

#[cfg(test)]
mod tests {
    use std::{os::unix::net::UnixStream, thread};

    use super::*;

    fn image(program: &[u8]) -> auth::Program {
        let hash = blake3::hash(program);
        auth::Program {
            hash,
            renewable: true,
        }
    }

    /// One connection by `door` to an agent that does `then` with a program it was given.
    fn call(
        door: &Door,
        own: &'static [u8],
        then: impl FnOnce(&mut UnixStream) + Send + 'static,
    ) -> io::Result<()> {
        let (mut near, mut far) = UnixStream::pair().unwrap();
        let agent = thread::spawn(move || {
            let entered = auth::accept(&mut far, &OnceLock::new(), &image(own));
            if let Ok(auth::Entered::Newer(_)) = entered {
                then(&mut far);
            }
        });
        let entered = door.enter(&mut near);
        drop(near);
        agent.join().unwrap();
        entered
    }

    #[test]
    fn a_machine_with_the_agent_of_its_image_is_claimed_only_after_the_exchange() {
        let (dir, newer) = (Path::new("/door/older"), b"newer");
        open(dir, true, Some(newer.as_slice().into())).unwrap();
        let door = of(dir).unwrap();
        let taken = |far: &mut UnixStream| auth::taken(far).unwrap();
        let again = call(&door, b"older", taken).unwrap_err();
        assert_ne!(again.kind(), io::ErrorKind::Unsupported, "{again}");
        assert!(!door.way.known.load(Ordering::SeqCst));
        call(&door, newer, |_| ()).unwrap();
        assert!(door.way.known.load(Ordering::SeqCst));
        close(dir);
    }

    #[test]
    fn an_exchange_that_fails_half_way_is_final_and_says_why() {
        let dir = Path::new("/door/half");
        open(dir, true, Some(b"newer".as_slice().into())).unwrap();
        let door = of(dir).unwrap();
        // The agent has the program and ends before it says so.
        let half = call(&door, b"older", |_| ()).unwrap_err();
        assert_eq!(half.kind(), io::ErrorKind::Unsupported);
        assert!(half.to_string().contains("not exchanged"), "{half}");
        // It says so, and still runs.
        call(&door, b"older", |far| auth::taken(far).unwrap()).unwrap_err();
        let still = call(&door, b"older", |_| ()).unwrap_err();
        assert_eq!(still.kind(), io::ErrorKind::Unsupported);
        assert!(!door.way.known.load(Ordering::SeqCst));
        close(dir);
    }

    /// Enters by `door` where the agent of a machine answers.
    fn meet(door: &Door, claimed: &Arc<OnceLock<auth::Key>>) -> bool {
        let (mut near, mut far) = UnixStream::pair().unwrap();
        let claimed = Arc::clone(claimed);
        let agent = thread::spawn(move || auth::accept(&mut far, &claimed, &image(b"own")).is_ok());
        let entered = door.enter(&mut near).is_ok();
        drop(near);
        agent.join().unwrap() && entered
    }

    /// What somebody who only listens and hangs up is sent.
    fn overheard(door: &Door) -> Vec<u8> {
        let (mut near, mut far) = UnixStream::pair().unwrap();
        let listener = thread::spawn(move || {
            let mut heard = [0; 256];
            let read = far.read(&mut heard).unwrap();
            heard[..read].to_vec()
        });
        assert!(door.enter(&mut near).is_err());
        listener.join().unwrap()
    }

    #[test]
    fn every_connection_after_the_first_proves_the_key_and_each_machine_has_its_own() {
        let (one, two) = (Path::new("/door/one"), Path::new("/door/two"));
        open(one, true, None).unwrap();
        open(two, true, None).unwrap();
        let (first, second) = (Arc::default(), Arc::default());
        assert!(meet(&of(one).unwrap(), &first));
        assert!(meet(&of(one).unwrap(), &first));
        assert!(meet(&of(two).unwrap(), &second));
        assert_ne!(first.get(), second.get());
        assert!(!meet(&of(two).unwrap(), &first));
        close(one);
        assert!(of(one).is_none() && of(two).is_some());
        close(two);
    }

    #[test]
    fn a_claim_whose_answer_was_lost_is_found_out() {
        let dir = Path::new("/door/lost");
        open(dir, true, None).unwrap();
        let door = of(dir).unwrap();
        let claimed = Arc::new(OnceLock::from(door.key.unwrap()));
        assert!(!meet(&door, &claimed));
        assert!(meet(&door, &claimed));
        close(dir);
    }

    /// With the key a process of the job on the agent's port could answer for the steps.
    #[test]
    fn who_takes_the_agents_place_never_gets_the_key() {
        let dir = Path::new("/door/impostor");
        open(dir, true, None).unwrap();
        let door = of(dir).unwrap();
        let key = door.key.unwrap();
        assert!(meet(&door, &Arc::default()));
        for _ in 0..3 {
            let heard = overheard(&door);
            assert!(!heard.is_empty() && !heard.windows(key.len()).any(|part| part == key));
        }
        close(dir);
    }

    #[test]
    fn a_machine_whose_state_is_saved_stays_unclaimed() {
        let dir = Path::new("/door/template");
        open(dir, false, None).unwrap();
        let claimed = Arc::default();
        assert!(meet(&of(dir).unwrap(), &claimed));
        assert!(claimed.get().is_none());
        close(dir);
    }
}
