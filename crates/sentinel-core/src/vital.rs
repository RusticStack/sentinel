//! Threads that a process cannot run without.
//!
//! A panic ends one thread and leaves the rest of the process looking healthy. A thread started with [`spawn`] tells
//! whoever [`watch`]es that it has ended, for whatever reason, at that moment. In a process nobody watches it is a
//! plain thread.

use std::{
    io,
    sync::OnceLock,
    thread::{Builder, JoinHandle},
};

type Watcher = Box<dyn Fn(&str) + Send + Sync>;

static WATCHER: OnceLock<Watcher> = OnceLock::new();
static ENDED: OnceLock<String> = OnceLock::new();

/// Has `told` called on every vital thread that ends, with its name and on that thread. The first caller in a process
/// is the one that watches; the answer says whether this was it.
pub fn watch(told: impl Fn(&str) + Send + Sync + 'static) -> bool {
    WATCHER.set(Box::new(told)).is_ok()
}

/// The vital thread that ended first, in a process that is watched.
pub fn ended() -> Option<&'static str> {
    ENDED.get().map(String::as_str)
}

/// Starts a thread that runs until the process stops it.
pub fn spawn<T: Send + 'static>(
    name: impl Into<String>,
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<JoinHandle<T>> {
    let name = name.into();
    let end = End(name.clone());
    Builder::new().name(name).spawn(move || {
        let _end = end;
        work()
    })
}

struct End(String);

impl Drop for End {
    fn drop(&mut self) {
        if let Some(told) = WATCHER.get() {
            let _ = ENDED.set(self.0.clone());
            told(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, mpsc};

    use super::*;

    #[test]
    fn a_thread_that_returns_or_panics_is_reported_by_name() {
        let before = spawn("early", || ()).unwrap();
        before.join().unwrap();
        assert_eq!(ended(), None, "nobody watched yet");

        let (tell, told) = mpsc::channel();
        let tell = Mutex::new(tell);
        assert!(watch(move |name| {
            let _ = tell.lock().unwrap().send(name.to_owned());
        }));
        assert!(!watch(|_| ()), "one watcher per process");

        let panicked = spawn("dispatch", || panic!("a defect")).unwrap();
        assert_eq!(told.recv().unwrap(), "dispatch");
        assert!(panicked.join().is_err());
        assert_eq!(spawn("mail", || 7).unwrap().join().unwrap(), 7);
        assert_eq!(told.recv().unwrap(), "mail");
        assert_eq!(ended(), Some("dispatch"), "the first one is the cause");
    }
}
