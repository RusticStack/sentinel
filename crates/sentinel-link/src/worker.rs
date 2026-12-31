//! The worker's end: it dials, serves the session and dials again, for as long as the process runs.
//!
//! The wait between attempts doubles from [`BACKOFF_MIN`] to [`BACKOFF_MAX`] with jitter and starts over after a session
//! that lasted [`STABLE_SESSION`]. While the worker holds attempts it is at most [`BACKOFF_HELD`], because their leases run
//! on. A controller of another release is asked every [`MISMATCH_RETRY`], because only an
//! upgrade helps. [`run`] ends with an error only when the controller says that it does not know this worker or has revoked
//! it: no retry changes that.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_auth::secret::Digest;
use sentinel_core::WorkerId;
use sentinel_protocol::negotiate::{Hello, Profile};

use crate::{
    Error, Result,
    address::{Dialed, Endpoint},
    identity::Identity,
    session::{self, Capacity, Executor, Link, LoadSource, Sender, TransportStats},
    tls,
};

#[derive(Default)]
pub struct Handle {
    stop: AtomicBool,
    link: Mutex<Option<Sender>>,
    sessions: std::sync::atomic::AtomicU64,
    load: Mutex<Option<LoadSource>>,
}

impl Handle {
    pub fn new() -> Handle {
        Handle::default()
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(link) = self.link.lock().unwrap_or_else(|p| p.into_inner()).take() {
            link.close();
        }
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    pub fn sessions(&self) -> u64 {
        self.sessions.load(Ordering::Acquire)
    }

    /// Where the host's load comes from; without one the profile's figure stands for as long as the worker runs.
    pub fn set_load_source(&self, source: LoadSource) {
        *self.load.lock().unwrap_or_else(|p| p.into_inner()) = Some(source);
    }

    fn load_source(&self) -> Option<LoadSource> {
        self.load.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A lease lasts 30 s and takes some of them to find the old session dead, so a controller that is back in time must not be
/// missed.
pub const BACKOFF_HELD: Duration = Duration::from_secs(4);
pub const STABLE_SESSION: Duration = Duration::from_secs(30);
/// The wait after a refusal that only an upgrade or a changed configuration ends.
pub const MISMATCH_RETRY: Duration = Duration::from_secs(180);

pub struct Config {
    pub controller: Endpoint,
    /// Where the last dial found the controller; whoever holds a clone sees it change.
    pub dialed: Dialed,
    pub server: Digest,
    /// Further certificates the controller may show, tried in turn when it does not answer to `server`.
    pub also_pinned: Vec<Digest>,
    pub worker: WorkerId,
    pub hello: Hello,
    pub capacity: Capacity,
    pub profile: Profile,
    pub remote_cache: bool,
}

#[derive(Debug)]
pub enum Event {
    Connected { worker: WorkerId },
    Disconnected(Error),
    Backoff(Duration),
}

fn redial_after(backoff: Duration, mismatch: bool, holds: bool) -> Duration {
    if mismatch {
        MISMATCH_RETRY
    } else if holds {
        backoff.min(BACKOFF_HELD)
    } else {
        backoff
    }
}

fn jitter(base: Duration, seed: &mut u64) -> Duration {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    let quarter = base.as_millis() as u64 / 4;
    let offset = if quarter == 0 {
        0
    } else {
        *seed % (2 * quarter + 1)
    };
    Duration::from_millis(base.as_millis() as u64 - quarter + offset)
}

pub fn session(
    config: &Config,
    client: &tls::Client,
    executor: &dyn Executor,
    handle: &Handle,
    welcomed: &AtomicBool,
    on_event: &dyn Fn(Event),
) -> Result<()> {
    let ready = executor.ready();
    let unable = executor.unable();
    let mut hello = config.hello.clone();
    hello.capabilities = hello.capabilities.difference(unable);
    let withheld = executor.withhold();
    let mut link: Link = session::connect(
        &config.controller,
        &config.dialed,
        client,
        config.worker,
        hello,
        if ready {
            Capacity {
                cpu_millis: config
                    .capacity
                    .cpu_millis
                    .saturating_sub(withheld.cpu_millis),
                memory_bytes: config
                    .capacity
                    .memory_bytes
                    .saturating_sub(withheld.memory_bytes),
            }
        } else {
            Capacity::default()
        },
    )?;
    handle
        .sessions
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    link.set_remote_cache(config.remote_cache);
    let mut profile = config.profile.clone();
    if let Some((version, availability)) = executor.availability() {
        profile.availability.images = availability.images;
        profile.availability.cache_bytes = availability.cache_bytes;
        profile.availability.missing_images = availability.missing_images;
        link.set_availability_sent(version);
    }
    if let Some(source) = handle.load_source() {
        if let Some(load) = source() {
            profile.availability.load_ns = load;
        }
        link.set_load_source(source);
    }
    link.send_profile(&profile)?;
    link.report_transport(&TransportStats {
        reconnects: handle.sessions().saturating_sub(1),
        ..TransportStats::default()
    })?;
    welcomed.store(true, Ordering::Release);
    *handle.link.lock().unwrap_or_else(|p| p.into_inner()) = Some(link.sender());
    if handle.stopped() {
        handle.stop();
    }
    on_event(Event::Connected {
        worker: link.worker,
    });
    let dialer = link.bulk_dialer();
    let bulk = dialer.open().ok();
    let closer = dialer.clone();
    let stop_bulk = Arc::new(AtomicBool::new(false));
    let outcome = std::thread::scope(|scope| {
        if let Some(bulk) = bulk {
            let gate = Arc::clone(&stop_bulk);
            let seed = 0xD1B5_4A32_D192_ED03
                ^ u64::from_le_bytes(config.worker.as_bytes()[8..].try_into().expect("8 bytes"));
            scope.spawn(move || serve_bulk(&dialer, bulk, executor, &gate, seed));
        }
        let outcome = link.run(executor, || {
            handle.stopped()
                || executor.ready() != ready
                || executor.unable() != unable
                || executor.withholds_otherwise()
        });
        stop_bulk.store(true, Ordering::Release);
        closer.close();
        outcome
    });
    handle.link.lock().unwrap_or_else(|p| p.into_inner()).take();
    outcome
}

fn wait_unless_stopped(stop: &AtomicBool, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(STOP_POLL.min(left));
    }
}

const STOP_POLL: Duration = Duration::from_millis(50);

fn serve_bulk(
    dialer: &session::BulkDialer,
    first: session::BulkLink,
    executor: &dyn Executor,
    stop: &AtomicBool,
    mut seed: u64,
) {
    let mut backoff = BACKOFF_MIN;
    let mut next = Some(first);
    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        if let Some(mut bulk) = next.take() {
            let started = Instant::now();
            let _ = bulk.run(executor, || stop.load(Ordering::Acquire));
            // Only a stable session resets the back-off: an accept-then-drop peer must not cause a tight redial loop.
            if started.elapsed() >= STABLE_SESSION {
                backoff = BACKOFF_MIN;
            }
        }
        if !wait_unless_stopped(stop, jitter(backoff, &mut seed)) {
            return;
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
        match dialer.open() {
            Ok(bulk) => next = Some(bulk),
            Err(_) => {
                if stop.load(Ordering::Acquire) {
                    return;
                }
            }
        }
    }
}

/// Keeps a session with the controller until the handle is stopped. A lost, refused or unreachable controller is
/// dialed again with back-off; only a refusal the operator has to resolve ([`session::Rejection::permanent`])
/// is returned.
pub fn run(
    config: Config,
    identity: Identity,
    executor: &dyn Executor,
    handle: &Handle,
    on_event: &dyn Fn(Event),
) -> Result<()> {
    let pins: Vec<Digest> = std::iter::once(config.server)
        .chain(config.also_pinned.iter().copied())
        .collect();
    let client = tls::client_pinned(identity, &pins)?;
    // Which pin the next dial knocks with: the one that worked, or the next one after each dial that did not.
    let mut pin = 0;
    let mut backoff = BACKOFF_MIN;
    let mut seed = 0x9E37_79B9_7F4A_7C15
        ^ u64::from_le_bytes(config.worker.as_bytes()[..8].try_into().expect("8 bytes"));
    while !handle.stopped() {
        let started = Instant::now();
        let welcomed = AtomicBool::new(false);
        let outcome = session(
            &config,
            &client.pick(pin),
            executor,
            handle,
            &welcomed,
            on_event,
        );
        if matches!(outcome, Err(Error::NoAnswer | Error::WrongController)) {
            pin = pin.wrapping_add(1);
        }
        // A session this side ended while it is not stopping is redialed for the new capacity or capabilities.
        let ended = outcome.is_ok();
        let mismatch = matches!(&outcome, Err(Error::Rejected(why)) if why.mismatch());
        match outcome {
            Err(Error::Rejected(why)) if why.permanent() => return Err(Error::Rejected(why)),
            _ if handle.stopped() => return Ok(()),
            Ok(()) => {}
            Err(error) => on_event(Event::Disconnected(error)),
        }
        if started.elapsed() >= STABLE_SESSION || ended {
            backoff = BACKOFF_MIN;
        }
        let wait = redial_after(backoff, mismatch, !executor.held().is_empty());
        let wait = jitter(wait, &mut seed);
        on_event(Event::Backoff(wait));
        if !wait_unless_stopped(&handle.stop, wait) {
            break;
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_stays_within_a_quarter_of_the_back_off_and_spreads_workers() {
        for base in [BACKOFF_MIN, BACKOFF_MIN * 4, BACKOFF_MAX] {
            let quarter = Duration::from_millis(base.as_millis() as u64 / 4);
            let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
            let mut waits = std::collections::BTreeSet::new();
            for _ in 0..200 {
                let wait = jitter(base, &mut seed);
                assert!(
                    wait >= base - quarter && wait <= base + quarter,
                    "{wait:?} outside ±25 % of {base:?}"
                );
                waits.insert(wait);
            }
            assert!(waits.len() > 50, "a reconnecting fleet would stampede");
        }
    }

    #[test]
    fn a_worker_that_holds_attempts_redials_well_within_their_lease() {
        assert_eq!(redial_after(BACKOFF_MAX, false, false), BACKOFF_MAX);
        assert_eq!(redial_after(BACKOFF_MIN, false, true), BACKOFF_MIN);
        let mut seed = 1;
        let longest = jitter(redial_after(BACKOFF_MAX, false, true), &mut seed);
        assert!(longest <= Duration::from_secs(5), "{longest:?}");
        assert_eq!(redial_after(BACKOFF_MIN, true, true), MISMATCH_RETRY);
    }

    #[test]
    fn workers_with_different_streams_do_not_redial_in_step() {
        let (mut a, mut b) = (0x9E37_79B9_7F4A_7C15_u64, 0xD1B5_4A32_D192_ED03_u64);
        let apart = (0..20)
            .filter(|_| jitter(BACKOFF_MIN, &mut a) != jitter(BACKOFF_MIN, &mut b))
            .count();
        assert!(apart >= 15, "{apart} of 20 waits differed");
    }

    #[test]
    fn a_zero_back_off_has_no_jitter() {
        let mut seed = 1;
        assert_eq!(jitter(Duration::ZERO, &mut seed), Duration::ZERO);
    }
}
