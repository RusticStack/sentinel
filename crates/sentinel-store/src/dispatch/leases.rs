//! Until when each worker may go on with what it holds.
//!
//! The row of an attempt says who holds it and whether that has ended. How long the holder has left is kept here, in the
//! memory of the one process that owns the database, so that a heartbeat waits for no disk: a disk that stands still for
//! 20 s would otherwise end every running job.
//!
//! What keeps the two from contradicting each other:
//!
//! - Only [`Leases::over`] ends a lease by time, inside the transaction that then ends the row. It and
//!   [`Leases::renew`] decide under one lock, and what was once over stays over: a worker is never given more time for an
//!   attempt that is being ended because its time was up.
//! - Everybody else (placement, locks, credentials) looks only at whether the row has ended.
//! - Every end of an attempt goes through `attempts::end`, which notes it here. A note counts from the commit, before the
//!   writer answers whoever asked for the change. A heartbeat answered before that saw an attempt that was still held.
//! - After a start every worker has the time of a whole lease to come back ([`Leases::suspend`], [`Leases::resume`]).
//!
//! `attempts.lease_until_ms` is what the attempt was given when it was offered. A clean stop writes the rest back, for an
//! older release that reads it.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex, MutexGuard,
        mpsc::{self, Receiver, Sender},
    },
    time::Instant,
};

use rusqlite::{Connection, OptionalExtension, Transaction, functions::FunctionFlags, params};
use sentinel_core::{AttemptId, UnixMillis, WorkerId};

use super::{DEFAULT_LEASE_MS, MAX_HELD_ATTEMPTS};
use crate::{Error, Result, Store};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Running,
    /// Its job has ended; the worker still puts away what it left.
    Settling,
    /// Its time was up. The row ends in the same transaction, or in the next that tries.
    Over,
    /// The row has ended. Kept until the worker stops naming it, so that this is answered from here too.
    Gone,
}

#[derive(Clone, Copy, Debug)]
struct Lease {
    until: i64,
    stage: Stage,
}

#[derive(Default)]
struct Machine {
    revoked: bool,
    leases: HashMap<AttemptId, Lease>,
}

struct Known {
    machines: HashMap<WorkerId, Machine>,
    /// Nothing is over before this.
    not_before: i64,
    /// Counts the commits that changed what is held.
    generation: u64,
    /// See [`Leases::follow_ends`].
    ends: Option<Sender<(WorkerId, AttemptId)>>,
}

pub struct Leases(Mutex<Known>);

#[derive(Clone, Copy, Debug)]
enum Note {
    Held(WorkerId, AttemptId, i64),
    Settling(WorkerId, AttemptId),
    Gone(WorkerId, AttemptId),
    Revoked(WorkerId),
}

impl Note {
    /// The note as it counts now that the commit is through. No heartbeat could renew the lease while the commit waited
    /// for the disk, so that time is not the worker's. Whole seconds: less does not matter to a lease.
    fn after(self, noted: Instant) -> Note {
        match self {
            Note::Held(worker, attempt, until) => {
                let waited = i64::try_from(noted.elapsed().as_secs()).unwrap_or(i64::MAX);
                let until = until.saturating_add(waited.saturating_mul(1000));
                Note::Held(worker, attempt, until)
            }
            note => note,
        }
    }
}

/// What a heartbeat renewed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renewed {
    pub until: UnixMillis,
    /// The named attempts the worker has nothing more to run for: it lost them, or their verdict is in.
    pub stop: Vec<AttemptId>,
    /// Attempts whose verdict is in and which the worker no longer names: [`super::free_unnamed`] is for them.
    pub unnamed: Vec<AttemptId>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

impl Leases {
    /// Knows every attempt a worker holds, with what the row says it has left.
    pub(crate) fn load(conn: &Connection) -> Result<Leases> {
        let mut machines: HashMap<WorkerId, Machine> = HashMap::new();
        let mut stmt = conn.prepare(
            "SELECT worker_id, id, lease_until_ms, released_ms IS NULL FROM attempts
             WHERE freed_ms IS NULL AND acked_ms IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            // A row that does not decode is the sweeps' to report.
            let (Ok(worker), Ok(attempt)) = (
                WorkerId::from_bytes(row.get(0)?),
                AttemptId::from_bytes(row.get(1)?),
            ) else {
                continue;
            };
            let stage = if row.get(3)? {
                Stage::Running
            } else {
                Stage::Settling
            };
            let until = row.get(2)?;
            let machine = machines.entry(worker).or_default();
            machine.leases.insert(attempt, Lease { until, stage });
        }
        Ok(Leases(Mutex::new(Known {
            machines,
            not_before: i64::MIN,
            generation: 0,
            ends: None,
        })))
    }

    /// No lease is over until [`Leases::resume`]: no worker can reach a controller that is starting.
    pub fn suspend(&self) {
        lock(&self.0).not_before = i64::MAX;
    }

    /// Workers can connect from `now` on, and have the time of a whole lease to do it.
    pub fn resume(&self, now: UnixMillis) {
        lock(&self.0).not_before = now.0.saturating_add(DEFAULT_LEASE_MS);
    }

    /// When the lease ends as things stand; `None` for an attempt nobody holds.
    pub fn until(&self, worker: WorkerId, attempt: AttemptId) -> Option<UnixMillis> {
        let known = lock(&self.0);
        let lease = known.machines.get(&worker)?.leases.get(&attempt)?;
        matches!(lease.stage, Stage::Running | Stage::Settling)
            .then(|| UnixMillis(lease.until.max(known.not_before)))
    }

    /// Whether the lease is over. Then it is over for good: the caller ends the row.
    ///
    /// `stored` is what the row says, for an attempt this memory does not have.
    pub(super) fn over(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        stored: i64,
        now: UnixMillis,
    ) -> bool {
        let mut known = lock(&self.0);
        let not_before = known.not_before;
        let machine = known.machines.entry(worker).or_default();
        let until = match machine.leases.get(&attempt) {
            Some(lease) if lease.stage == Stage::Over => return true,
            Some(lease) if lease.stage != Stage::Gone => lease.until,
            _ => stored,
        };
        let over = until.max(not_before) < now.0;
        if over {
            let stage = Stage::Over;
            machine.leases.insert(attempt, Lease { until, stage });
        } else if machine.leases.is_empty() {
            known.machines.remove(&worker);
        }
        over
    }

    /// As [`Leases::over`], and changes nothing.
    pub(super) fn looks_over(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        stored: i64,
        now: UnixMillis,
    ) -> bool {
        let known = lock(&self.0);
        let lease = known.machines.get(&worker);
        let until = match lease.and_then(|machine| machine.leases.get(&attempt)) {
            Some(lease) if lease.stage == Stage::Over => return true,
            Some(lease) if lease.stage != Stage::Gone => lease.until,
            _ => stored,
        };
        until.max(known.not_before) < now.0
    }

    /// Forgets the ended attempts of workers that no longer come to hear of it.
    pub(super) fn tidy(&self, now: UnixMillis) {
        let mut known = lock(&self.0);
        known.machines.retain(|_, machine| {
            machine
                .leases
                .retain(|_, lease| lease.stage != Stage::Gone || lease.until >= now.0);
            !machine.leases.is_empty()
        });
    }

    /// Renews what is known. The rest is the second value, and the third is the generation all this was judged at.
    fn renew(
        &self,
        worker: WorkerId,
        held: &[AttemptId],
        until: i64,
        now: UnixMillis,
    ) -> Result<(Renewed, Vec<AttemptId>, u64)> {
        let mut renewed = Renewed {
            until: UnixMillis(until),
            stop: Vec::new(),
            unnamed: Vec::new(),
        };
        let mut known = lock(&self.0);
        let (not_before, generation) = (known.not_before, known.generation);
        let Some(machine) = known.machines.get_mut(&worker) else {
            return Ok((renewed, held.to_vec(), generation));
        };
        if machine.revoked {
            return Err(Error::Forbidden);
        }
        let mut unknown = Vec::new();
        for attempt in held {
            let Some(lease) = machine.leases.get_mut(attempt) else {
                unknown.push(*attempt);
                continue;
            };
            if matches!(lease.stage, Stage::Running | Stage::Settling) {
                if lease.until.max(not_before) < now.0 {
                    lease.stage = Stage::Over;
                } else {
                    lease.until = lease.until.max(until);
                }
            }
            if lease.stage != Stage::Running {
                renewed.stop.push(*attempt);
            }
        }
        machine.leases.retain(|attempt, lease| match lease.stage {
            Stage::Running | Stage::Over => true,
            Stage::Settling => {
                if !held.contains(attempt) {
                    renewed.unnamed.push(*attempt);
                }
                true
            }
            Stage::Gone => held.contains(attempt),
        });
        if machine.leases.is_empty() {
            known.machines.remove(&worker);
        }
        Ok((renewed, unknown, generation))
    }

    /// Takes in what the database said at `generation` and answers what of it the worker has to stop. `None` when a
    /// commit has changed since what is held.
    fn learn(
        &self,
        worker: WorkerId,
        found: &[(AttemptId, Stage)],
        until: i64,
        generation: u64,
    ) -> Option<Vec<AttemptId>> {
        let mut known = lock(&self.0);
        if known.generation != generation {
            return None;
        }
        let mut stop = Vec::new();
        for &(attempt, stage) in found {
            if stage != Stage::Gone {
                let machine = known.machines.entry(worker).or_default();
                let fresh = Lease { until, stage };
                // The expirer may have judged it by its row meanwhile, and that stands.
                if machine.leases.entry(attempt).or_insert(fresh).stage == Stage::Running {
                    continue;
                }
            }
            stop.push(attempt);
        }
        Some(stop)
    }

    fn apply(&self, notes: impl Iterator<Item = Note>) {
        let mut known = lock(&self.0);
        known.generation += 1;
        for note in notes {
            match note {
                Note::Held(worker, attempt, until) => {
                    let machine = known.machines.entry(worker).or_default();
                    let stage = Stage::Running;
                    machine.leases.insert(attempt, Lease { until, stage });
                }
                Note::Settling(worker, attempt) | Note::Gone(worker, attempt) => {
                    let stage = if matches!(note, Note::Gone(..)) {
                        Stage::Gone
                    } else {
                        Stage::Settling
                    };
                    if let Some(ends) = &known.ends {
                        let _ = ends.send((worker, attempt));
                    }
                    let machine = known.machines.get_mut(&worker);
                    if let Some(lease) = machine.and_then(|m| m.leases.get_mut(&attempt)) {
                        lease.stage = stage;
                    }
                }
                Note::Revoked(worker) => {
                    if let Some(machine) = known.machines.get_mut(&worker) {
                        machine.revoked = true;
                    }
                }
            }
        }
    }

    /// Tells every attempt that a commit ends from now on, whoever asked for it and whether or not they heard that it was
    /// written. One whose worker still had to put things away comes again when that is done. The writer never waits for
    /// whoever listens; a disk that holds the listener up holds up the commits that end attempts too.
    pub fn follow_ends(&self) -> Receiver<(WorkerId, AttemptId)> {
        let (sender, ends) = mpsc::channel();
        lock(&self.0).ends = Some(sender);
        ends
    }

    /// Whoever follows the ends still gets those there were, and then the end of the channel.
    pub fn unfollow_ends(&self) {
        lock(&self.0).ends = None;
    }

    /// Writes what every lease has left to its row.
    pub fn store(&self, tx: &Transaction<'_>) -> Result<()> {
        let left: Vec<(AttemptId, i64)> = lock(&self.0)
            .machines
            .values()
            .flat_map(|machine| &machine.leases)
            .filter(|(_, lease)| matches!(lease.stage, Stage::Running | Stage::Settling))
            .map(|(attempt, lease)| (*attempt, lease.until))
            .collect();
        let mut stmt = tx.prepare_cached(
            "UPDATE attempts SET lease_until_ms = ?2
             WHERE id = ?1 AND freed_ms IS NULL AND lease_until_ms < ?2",
        )?;
        for (attempt, until) in left {
            stmt.execute(params![attempt.as_bytes(), until])?;
        }
        Ok(())
    }

    /// For tests that need a lease to have run out without waiting for it.
    #[doc(hidden)]
    pub fn cut(&self, worker: WorkerId, attempt: AttemptId, until: UnixMillis) {
        let mut known = lock(&self.0);
        known.not_before = i64::MIN;
        let machine = known.machines.get_mut(&worker);
        if let Some(lease) = machine.and_then(|m| m.leases.get_mut(&attempt)) {
            lease.until = until.0;
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        let known = lock(&self.0);
        known.machines.values().map(|m| m.leases.len()).sum()
    }
}

/// Extends the lease of every attempt the worker names. A lease goes on until the machine is free of the attempt.
///
/// `waiting` are attempts with a word of their worker that has not reached the database yet: until it has, none of them
/// is stopped. It has to be taken before this is called.
///
/// Reads the database only for an attempt this process never saw held, and fails only for a worker that is revoked or
/// names too many. What cannot be read is neither renewed nor stopped: the next heartbeat asks again.
pub fn renew(
    store: &Store,
    worker: WorkerId,
    held: &[AttemptId],
    waiting: &HashSet<AttemptId>,
    lease_ms: i64,
    now: UnixMillis,
) -> Result<Renewed> {
    if held.len() > MAX_HELD_ATTEMPTS {
        return Err(Error::InvalidInput("held attempts"));
    }
    let until = now.0.saturating_add(lease_ms);
    let leases = store.leases();
    let (mut renewed, mut unknown, generation) = leases.renew(worker, held, until, now)?;
    if !waiting.is_empty() {
        renewed.stop.retain(|attempt| !waiting.contains(attempt));
        unknown.retain(|attempt| !waiting.contains(attempt));
    }
    if unknown.is_empty() {
        return Ok(renewed);
    }
    let found = store.read(|conn| {
        if crate::workers::revoked(conn, worker)? {
            return Err(Error::Forbidden);
        }
        let mut stmt = conn.prepare_cached(
            "SELECT released_ms IS NULL FROM attempts
             WHERE id = ?1 AND worker_id = ?2 AND acked_ms IS NOT NULL AND freed_ms IS NULL",
        )?;
        let mut found = Vec::with_capacity(unknown.len());
        for attempt in &unknown {
            let running: Option<bool> = stmt
                .query_row(params![attempt.as_bytes(), worker.as_bytes()], |r| r.get(0))
                .optional()?;
            let stage = match running {
                Some(true) => Stage::Running,
                Some(false) => Stage::Settling,
                None => Stage::Gone,
            };
            found.push((*attempt, stage));
        }
        Ok(found)
    });
    match found {
        Err(Error::Forbidden) => Err(Error::Forbidden),
        Err(_) => Ok(renewed),
        Ok(found) => {
            let stop = leases.learn(worker, &found, until, generation);
            renewed.stop.extend(stop.unwrap_or_default());
            Ok(renewed)
        }
    }
}

/// What the transaction the writer runs has done to leases so far, and when.
pub(crate) struct Noted(Arc<Mutex<Vec<(Note, Instant)>>>);

const HELD: i64 = 0;
const SETTLING: i64 = 1;
const GONE: i64 = 2;
const REVOKED: i64 = 3;

impl Noted {
    pub(crate) fn install(conn: &Connection) -> Result<Noted> {
        let noted = Arc::new(Mutex::new(Vec::new()));
        let notes = Arc::clone(&noted);
        conn.create_scalar_function(
            "sentinel_lease",
            4,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DIRECTONLY,
            move |ctx| {
                let worker = WorkerId::from_bytes(ctx.get(1)?);
                let attempt = ctx.get::<Option<[u8; 16]>>(2)?.map(AttemptId::from_bytes);
                let note = match (ctx.get::<i64>(0)?, worker, attempt) {
                    (HELD, Ok(worker), Some(Ok(attempt))) => {
                        Note::Held(worker, attempt, ctx.get(3)?)
                    }
                    (SETTLING, Ok(worker), Some(Ok(attempt))) => Note::Settling(worker, attempt),
                    (GONE, Ok(worker), Some(Ok(attempt))) => Note::Gone(worker, attempt),
                    (REVOKED, Ok(worker), None) => Note::Revoked(worker),
                    _ => return Ok(None::<i64>),
                };
                lock(&notes).push((note, Instant::now()));
                Ok(None::<i64>)
            },
        )?;
        Ok(Noted(noted))
    }

    /// The transaction is over, and its changes stand if `committed`.
    pub(crate) fn settle(&self, committed: bool, leases: &Leases) {
        let mut notes = lock(&self.0);
        if committed && !notes.is_empty() {
            leases.apply(notes.drain(..).map(|(note, at)| note.after(at)));
        } else {
            notes.clear();
        }
    }
}

fn note(
    tx: &Transaction<'_>,
    kind: i64,
    worker: WorkerId,
    attempt: Option<AttemptId>,
    until: i64,
) -> Result<()> {
    let attempt = attempt.as_ref().map(AttemptId::as_bytes);
    tx.prepare_cached("SELECT sentinel_lease(?1, ?2, ?3, ?4)")?
        .query_row(params![kind, worker.as_bytes(), attempt, until], |_| Ok(()))?;
    Ok(())
}

/// The worker took the attempt. Its lease counts from the commit, not from the offer: see [`Note::after`].
pub(super) fn note_held(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    now: UnixMillis,
) -> Result<()> {
    let until = now.0.saturating_add(DEFAULT_LEASE_MS);
    note(tx, HELD, worker, Some(attempt), until)
}

pub(super) fn note_end(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    freed: bool,
) -> Result<()> {
    let kind = if freed { GONE } else { SETTLING };
    note(tx, kind, worker, Some(attempt), 0)
}

/// From the commit on, no heartbeat of the worker renews anything.
pub(crate) fn note_revoked(tx: &Transaction<'_>, worker: WorkerId) -> Result<()> {
    note(tx, REVOKED, worker, None, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEASE: i64 = DEFAULT_LEASE_MS;

    fn empty() -> Leases {
        Leases(Mutex::new(Known {
            machines: HashMap::new(),
            not_before: i64::MIN,
            generation: 0,
            ends: None,
        }))
    }

    fn at(ms: i64) -> UnixMillis {
        UnixMillis(ms)
    }

    fn held(leases: &Leases, worker: WorkerId, until: i64) -> AttemptId {
        let attempt = AttemptId::new();
        leases.apply([Note::Held(worker, attempt, until)].into_iter());
        attempt
    }

    #[test]
    fn a_commit_that_waits_for_the_disk_takes_nothing_from_a_new_lease() {
        let (leases, worker, attempt) = (empty(), WorkerId::new(), AttemptId::new());
        let mut conn = Connection::open_in_memory().unwrap();
        let noted = Noted::install(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        note_held(&tx, worker, attempt, at(0)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        tx.commit().unwrap();
        noted.settle(true, &leases);
        assert!(leases.until(worker, attempt) >= Some(at(LEASE + 1000)));
    }

    #[test]
    fn what_was_judged_over_is_never_renewed_again() {
        let (leases, worker) = (empty(), WorkerId::new());
        let attempt = held(&leases, worker, 100);
        assert!(!leases.over(worker, attempt, 0, at(100)));
        assert!(leases.over(worker, attempt, 0, at(101)));
        // A heartbeat that took its time before the expirer did and gets the lock after it.
        let (renewed, unknown, _) = leases
            .renew(worker, &[attempt], 90 + LEASE, at(90))
            .unwrap();
        assert_eq!((renewed.stop, unknown), (vec![attempt], vec![]));
        assert!(leases.over(worker, attempt, 0, at(102)));
    }

    #[test]
    fn a_heartbeat_too_late_ends_the_lease_itself() {
        let (leases, worker) = (empty(), WorkerId::new());
        let attempt = held(&leases, worker, 100);
        let (renewed, ..) = leases
            .renew(worker, &[attempt], 101 + LEASE, at(101))
            .unwrap();
        assert_eq!(renewed.stop, [attempt]);
        assert!(leases.over(worker, attempt, i64::MAX, at(101)));
    }

    #[test]
    fn an_end_counts_from_its_commit_and_is_forgotten_when_the_worker_has_heard_of_it() {
        let (leases, worker) = (empty(), WorkerId::new());
        let (one, two) = (held(&leases, worker, 100), held(&leases, worker, 100));
        leases.apply([Note::Settling(worker, one), Note::Gone(worker, two)].into_iter());
        let (renewed, unknown, _) = leases
            .renew(worker, &[one, two], 10 + LEASE, at(10))
            .unwrap();
        assert_eq!(renewed.stop, [one, two]);
        assert!(renewed.unnamed.is_empty() && unknown.is_empty());
        assert_eq!(leases.until(worker, one), Some(at(10 + LEASE)));
        assert_eq!(leases.until(worker, two), None);

        let (renewed, ..) = leases.renew(worker, &[], 20 + LEASE, at(20)).unwrap();
        assert_eq!(renewed.unnamed, [one]);
        assert_eq!(leases.len(), 1);
        leases.apply([Note::Gone(worker, one)].into_iter());
        leases.renew(worker, &[], 30 + LEASE, at(30)).unwrap();
        assert_eq!(lock(&leases.0).machines.len(), 0);
    }

    #[test]
    fn an_end_is_told_once_it_is_committed_and_only_once() {
        let (leases, worker, attempt) = (empty(), WorkerId::new(), AttemptId::new());
        let ends = leases.follow_ends();
        let mut conn = Connection::open_in_memory().unwrap();
        let noted = Noted::install(&conn).unwrap();
        for committed in [false, true] {
            let tx = conn.transaction().unwrap();
            note_end(&tx, worker, attempt, true).unwrap();
            assert!(ends.try_recv().is_err());
            drop(tx);
            noted.settle(committed, &leases);
        }
        leases.unfollow_ends();
        assert_eq!(ends.iter().collect::<Vec<_>>(), [(worker, attempt)]);
    }

    #[test]
    fn a_worker_that_never_comes_back_leaves_nothing_behind() {
        let (leases, worker) = (empty(), WorkerId::new());
        let attempt = held(&leases, worker, 100);
        assert!(leases.over(worker, attempt, 0, at(101)));
        leases.apply([Note::Gone(worker, attempt)].into_iter());
        leases.tidy(at(101));
        assert_eq!(lock(&leases.0).machines.len(), 0);
    }

    #[test]
    fn a_revoked_worker_renews_nothing() {
        let (leases, worker) = (empty(), WorkerId::new());
        let attempt = held(&leases, worker, 100);
        leases.apply([Note::Revoked(worker)].into_iter());
        let refused = leases.renew(worker, &[attempt], 10 + LEASE, at(10));
        assert!(matches!(refused, Err(Error::Forbidden)));
        assert_eq!(leases.until(worker, attempt), Some(at(100)));
    }

    #[test]
    fn a_start_gives_everybody_a_whole_lease_however_long_it_takes() {
        let (leases, worker) = (empty(), WorkerId::new());
        let attempt = held(&leases, worker, 100);
        leases.suspend();
        assert!(!leases.over(worker, attempt, 0, at(1_000_000)));
        assert!(!leases.looks_over(WorkerId::new(), AttemptId::new(), 0, at(1_000_000)));
        leases.resume(at(1_000_000));
        assert!(!leases.over(worker, attempt, 0, at(1_000_000 + LEASE)));
        assert!(leases.over(worker, attempt, 0, at(1_000_001 + LEASE)));
    }

    #[test]
    fn what_was_read_before_a_commit_is_not_learned_after_it() {
        let (leases, worker, attempt) = (empty(), WorkerId::new(), AttemptId::new());
        let (_, unknown, generation) = leases.renew(worker, &[attempt], LEASE, at(0)).unwrap();
        assert_eq!(unknown, [attempt]);
        leases.apply([Note::Gone(worker, attempt)].into_iter());
        let found = [(attempt, Stage::Running)];
        assert_eq!(leases.learn(worker, &found, LEASE, generation), None);
        assert_eq!(leases.until(worker, attempt), None);
        let stop = leases.learn(worker, &found, LEASE, generation + 1);
        assert_eq!(stop, Some(vec![]));
        assert_eq!(leases.until(worker, attempt), Some(at(LEASE)));
    }

    #[test]
    fn an_unknown_attempt_judged_over_by_its_row_is_not_learned() {
        let (leases, worker, attempt) = (empty(), WorkerId::new(), AttemptId::new());
        let (_, _, generation) = leases.renew(worker, &[attempt], LEASE, at(0)).unwrap();
        assert!(leases.over(worker, attempt, 5, at(6)));
        let stop = leases.learn(worker, &[(attempt, Stage::Running)], LEASE, generation);
        assert_eq!(stop, Some(vec![attempt]));
    }
}
