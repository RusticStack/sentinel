//! What ends the process: a signal, or a thread it cannot run without. And how it ends: every part is told at once, and
//! what has not stopped in time is left behind.

use std::{
    mem::DropGuard,
    process,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_core::vital;

use super::Error;
use crate::notify::Notifier;

/// The exit status after a second signal, which does not wait for anything.
const CUT_SHORT: i32 = 130;

enum Event {
    Signal,
    Ended(String),
}

/// Why the process stops.
#[derive(Debug, PartialEq, Eq)]
pub enum Reason {
    Asked,
    /// A vital thread ended by itself.
    Lost(String),
}

pub struct Supervisor {
    role: &'static str,
    started: Instant,
    events: Receiver<Event>,
    notifier: Notifier,
}

/// Something that has to be told to stop, and how.
pub struct Part {
    name: &'static str,
    stop: Box<dyn FnOnce() + Send>,
}

impl Part {
    pub fn new(name: &'static str, stop: impl FnOnce() + Send + 'static) -> Part {
        Part {
            name,
            stop: Box::new(stop),
        }
    }

    /// A part that stops when it is dropped.
    #[cfg(feature = "server")]
    pub fn held(name: &'static str, part: impl Send + 'static) -> Part {
        Part::new(name, move || drop(part))
    }
}

impl Supervisor {
    /// Watches from here on, so that a signal or a loss during the start is not missed.
    pub fn install(role: &'static str, started: Instant) -> Result<Supervisor, Error> {
        let (tell, events) = mpsc::channel();
        let signal = tell.clone();
        let asked = AtomicBool::new(false);
        ctrlc::set_handler(move || {
            if asked.swap(true, Ordering::AcqRel) {
                process::exit(CUT_SHORT);
            }
            let _ = signal.send(Event::Signal);
        })
        .map_err(|error| Error::runtime(format!("cannot install shutdown handler: {error}")))?;
        vital::watch(move |name| {
            let _ = tell.send(Event::Ended(name.to_owned()));
        });
        Ok(Supervisor {
            role,
            started,
            events,
            notifier: Notifier::from_env(),
        })
    }

    /// The status line of the service manager while the role starts.
    pub fn status(&self, what: &str) {
        self.notifier.send(&format!("STATUS={what}"));
    }

    /// Every part runs.
    pub fn started(&self) {
        tracing::info!(
            event = "service_initialized",
            role = self.role,
            took_ms = self.started.elapsed().as_millis() as u64,
            "{} initialized",
            self.role
        );
    }

    #[cfg(feature = "server")]
    pub fn ready(&self, what: &str) {
        self.started();
        self.notifier.send(&format!("READY=1\nSTATUS={what}"));
    }

    /// Waits until the process has to stop, and says so to the service manager.
    pub fn wait(&self) -> Reason {
        // The senders live as long as the process, so there is always an event to come.
        self.stopping(self.events.recv().unwrap_or(Event::Signal))
    }

    /// The same, for a start that waits for something: nothing when the process may go on after `limit`.
    #[cfg(feature = "worker")]
    pub fn wait_at_most(&self, limit: Duration) -> Option<Reason> {
        let event = self.events.recv_timeout(limit).ok()?;
        Some(self.stopping(event))
    }

    fn stopping(&self, event: Event) -> Reason {
        let reason = match event {
            Event::Ended(thread) => Reason::Lost(thread),
            Event::Signal => Reason::Asked,
        };
        self.notifier.send("STOPPING=1\nSTATUS=stopping");
        match &reason {
            Reason::Asked => tracing::info!(
                event = "shutdown_requested",
                "{} shutdown requested",
                self.role
            ),
            Reason::Lost(thread) => tracing::error!(
                event = "thread_ended",
                thread = thread.as_str(),
                "a thread the {} cannot run without has ended; the process stops",
                self.role
            ),
        }
        reason
    }
}

impl Reason {
    /// The outcome of a process that stopped for this reason and otherwise as it should.
    pub fn outcome(self) -> Result<(), Error> {
        match self {
            Reason::Asked => Ok(()),
            Reason::Lost(thread) => Err(Error::runtime(format!(
                "the thread {thread} ended while the service was running"
            ))),
        }
    }
}

/// Stops all parts at the same time and waits for them, but not longer than `limit`. Returns those that had not stopped
/// by then; they end with the process.
pub fn stop(parts: Vec<Part>, limit: Duration) -> Vec<&'static str> {
    let deadline = Instant::now() + limit;
    let (tell, told) = mpsc::channel();
    let mut running: Vec<&'static str> = Vec::with_capacity(parts.len());
    for part in parts {
        let tell = tell.clone();
        // Also when stopping it panics.
        let done = DropGuard::new(part.name, move |name| {
            let _ = tell.send(name);
        });
        let spawned = thread::Builder::new()
            .name(format!("stop-{}", part.name))
            .spawn(move || {
                let _done = done;
                (part.stop)();
            });
        if spawned.is_ok() {
            running.push(part.name);
        }
    }
    drop(tell);
    while !running.is_empty() {
        match told.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(name) => running.retain(|running| *running != name),
            Err(RecvTimeoutError::Timeout) => break,
            Err(RecvTimeoutError::Disconnected) => running.clear(),
        }
    }
    if !running.is_empty() {
        tracing::warn!(
            event = "parts_left_running",
            parts = running.join(" "),
            limit_ms = limit.as_millis() as u64,
            "these did not stop in time and end with the process"
        );
    }
    running
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_stop_together_and_a_stuck_one_is_named_when_the_time_is_up() {
        let (release, held) = mpsc::channel::<()>();
        let slow = || Part::new("slow", || thread::sleep(Duration::from_millis(300)));
        let began = Instant::now();
        assert!(stop(vec![slow(), slow(), slow()], Duration::from_secs(20)).is_empty());
        assert!(
            began.elapsed() < Duration::from_millis(850),
            "one after the other"
        );

        let left = stop(
            vec![
                slow(),
                Part::new("broken", || panic!("while stopping")),
                Part::new("backup", move || {
                    let _ = held.recv();
                }),
            ],
            Duration::from_millis(800),
        );
        assert_eq!(left, ["backup"]);
        drop(release);
    }

    #[test]
    fn a_lost_thread_ends_the_wait_at_once_and_is_an_error() {
        let supervisor = Supervisor::install("server", Instant::now())
            .unwrap_or_else(|error| panic!("{}", error.message));
        let part = vital::spawn("dispatch", || panic!("a defect")).unwrap();
        let reason = supervisor.wait();
        assert_eq!(reason, Reason::Lost("dispatch".into()));
        assert!(part.join().is_err());
        let error = reason.outcome().expect_err("a failure");
        assert_eq!(error.code, 1);
        assert!(error.message.contains("dispatch"), "{}", error.message);
    }
}
