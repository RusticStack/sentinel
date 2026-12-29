//! The keys of the machines whose agent is reached over their network ([`auth`]). They are in this process's memory and nowhere
//! else: after a restart of the worker nobody can speak to such a machine, and recovery removes it as it removes every one.

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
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
}

/// How a connection to a machine begins.
#[derive(Clone)]
pub(super) struct Door {
    /// None for a machine that stays unclaimed, because its state is to be saved.
    key: Option<auth::Key>,
    way: Arc<Way>,
}

impl Door {
    /// The first connection to a machine claims it. One that broke off may have done so too, so after a failure the next
    /// one tries the other way. That ends with the first success: a claim carries the key, and from then on whoever
    /// answers in the agent's place may be the job.
    pub(super) fn enter(&self, stream: &mut (impl Read + Write)) -> io::Result<()> {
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
}

/// Says how the machine of `dir` is entered, until [`close`]: with a key of its own, or `keyed` not, as nobody's.
pub(super) fn open(dir: &Path, keyed: bool) -> io::Result<()> {
    let door = Door {
        key: keyed.then(auth::random).transpose()?,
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
    use std::{os::unix::net::UnixStream, sync::OnceLock, thread};

    use super::*;

    /// Enters by `door` where the agent of a machine answers.
    fn meet(door: &Door, claimed: &Arc<OnceLock<auth::Key>>) -> bool {
        let (mut near, mut far) = UnixStream::pair().unwrap();
        let claimed = Arc::clone(claimed);
        let agent = thread::spawn(move || auth::accept(&mut far, &claimed).is_ok());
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
        open(one, true).unwrap();
        open(two, true).unwrap();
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
        open(dir, true).unwrap();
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
        open(dir, true).unwrap();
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
        open(dir, false).unwrap();
        let claimed = Arc::default();
        assert!(meet(&of(dir).unwrap(), &claimed));
        assert!(claimed.get().is_none());
        close(dir);
    }
}
