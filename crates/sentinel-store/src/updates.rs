//! New releases of Sentinel: what was found, what somebody asked for, how the updater says it goes, and the workers, which
//! follow one after another. Root does the updating; what is here is the controller's side of it.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{UnixMillis, UserId, WorkerId};
use sentinel_protocol::{
    negotiate::{Capabilities, ProtocolVersion},
    update::{Phase, SELF_UPDATE, Status, Version, shortened},
};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    local_auth::{Event, audit},
    registration::Authority,
    settings::{self, UpdateMode},
    skipped,
};

/// How long a worker may take to finish its jobs, and how long it then has its peace.
const FINISHES_MS: i64 = 2 * 3_600_000;
const PEACE_MS: i64 = 6 * 3_600_000;
/// How long a worker has to come back with the new release: its download, its start, and the way back if it does not.
const RETURNS_MS: i64 = 45 * 60_000;
/// Who asks again sooner is told what was found before.
const LOOK_AGAIN_MS: i64 = 60_000;

const DRAINS: i64 = 0;
const TOLD: i64 = 1;
const FAILED: i64 = 2;
const LATER: i64 = 3;
const DONE: i64 = 4;

/// A release that is offered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    pub version: Version,
    /// The day it was made on, which its signature covers, as `2027-01-31`.
    pub date: String,
    pub notes: String,
    pub published_ms: Option<i64>,
    pub page: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub number: u64,
    pub version: Version,
    pub at: UnixMillis,
    pub by: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub found: Option<Found>,
    pub etag: Option<String>,
    pub checked: Option<UnixMillis>,
    pub check_error: Option<String>,
    pub look: bool,
    pub asked: Option<Asked>,
    pub status: Option<Status>,
    pub workers_asked: bool,
}

impl State {
    /// A version that did not come up on this machine, or that somebody went back from.
    pub fn avoid(&self) -> Option<&Version> {
        self.status.as_ref()?.avoid.as_ref()
    }

    /// What the updater says of the request that is open.
    pub fn answer(&self) -> Option<&Status> {
        let number = self.asked.as_ref()?.number;
        self.status.as_ref().filter(|s| s.request == Some(number))
    }

    /// Whether this installation may change any moment.
    pub fn is_busy(&self) -> bool {
        self.asked.is_some() || self.status.as_ref().is_some_and(|s| !s.phase.is_over())
    }
}

pub fn state(conn: &Connection) -> Result<State> {
    let state = conn
        .prepare_cached(
            "SELECT s.found, s.etag, s.checked_ms, s.check_error, s.look, s.number, s.version, s.asked_ms, u.display_name,
                    s.status, s.workers_asked
             FROM updates s LEFT JOIN users u ON u.id = s.asked_by",
        )?
        .query_row([], |r| {
            let version = r.get::<_, Option<String>>(6)?.and_then(|v| v.parse().ok());
            let asked = match (version, r.get::<_, Option<i64>>(7)?) {
                (Some(version), Some(at)) => Some(Asked {
                    number: r.get::<_, i64>(5)?.cast_unsigned(),
                    version,
                    at: UnixMillis(at),
                    by: r.get(8)?,
                }),
                _ => None,
            };
            // What cannot be read is found again, or said again.
            let found = r.get::<_, Option<String>>(0)?;
            let status = r.get::<_, Option<String>>(9)?;
            Ok(State {
                found: found.and_then(|text| serde_json::from_str(&text).ok()),
                etag: r.get(1)?,
                checked: r.get::<_, Option<i64>>(2)?.map(UnixMillis),
                check_error: r.get(3)?,
                look: r.get(4)?,
                asked,
                status: status.and_then(|text| Status::parse(text.as_bytes())),
                workers_asked: r.get(10)?,
            })
        })
        .optional()?;
    Ok(state.unwrap_or_default())
}

fn set(tx: &Transaction<'_>, what: &str, values: impl rusqlite::Params) -> Result<()> {
    tx.execute("INSERT OR IGNORE INTO updates(id) VALUES (1)", [])?;
    tx.execute(&format!("UPDATE updates SET {what}"), values)?;
    Ok(())
}

/// What a look for a release brought.
pub enum Look {
    /// As it was at the answer before.
    Unchanged,
    Newest(Option<Found>, Option<String>),
    Failed(String),
}

pub fn looked(tx: &Transaction<'_>, look: Look, now: UnixMillis) -> Result<()> {
    match look {
        Look::Unchanged => set(tx, "checked_ms = ?1, check_error = NULL, look = 0", [now.0]),
        Look::Newest(found, etag) => {
            let found = found
                .map(|found| serde_json::to_string(&found))
                .transpose()
                .map_err(|_| Error::InvalidInput("release"))?;
            set(
                tx,
                "found = ?1, etag = ?2, checked_ms = ?3, check_error = NULL, look = 0",
                params![found, etag, now.0],
            )
        }
        Look::Failed(why) => set(
            tx,
            "check_error = ?1, checked_ms = ?2, look = 0",
            params![shortened(&why), now.0],
        ),
    }
}

/// Whoever has switched updates off wants nobody asked, also not because of a button.
fn not_off(conn: &Connection) -> Result<()> {
    if settings::load(conn)?.updates.mode == UpdateMode::Off {
        return Err(Error::InvalidInput(
            "updates: they are off. Choose another mode first",
        ));
    }
    Ok(())
}

/// Has the controller look for a release now.
pub fn look(tx: &Transaction<'_>, authority: Authority, now: UnixMillis) -> Result<()> {
    authority.require_platform(tx)?;
    not_off(tx)?;
    let recent = state(tx)?
        .checked
        .is_some_and(|at| (0..LOOK_AGAIN_MS).contains(&(now.0 - at.0)));
    if recent {
        Ok(())
    } else {
        set(tx, "look = 1", [])
    }
}

/// Who wants an update.
#[derive(Clone, Copy, Debug)]
pub enum Wants {
    Somebody(Authority),
    /// The settings say that it is time.
    Itself,
}

/// Asks the updater for the release that was found. `installed` is what runs now.
pub fn ask(
    tx: &Transaction<'_>,
    who: Wants,
    version: &Version,
    installed: &Version,
    now: UnixMillis,
) -> Result<()> {
    let (actor, host_local) = match who {
        Wants::Somebody(authority) => {
            authority.require_platform(tx)?;
            (authority.actor(), authority.host_local())
        }
        Wants::Itself => (None, false),
    };
    not_off(tx)?;
    let state = state(tx)?;
    if state.is_busy() {
        return Err(Error::InvalidInput(
            "version: an update is not finished yet",
        ));
    }
    if state
        .found
        .as_ref()
        .is_none_or(|found| found.version != *version)
    {
        return Err(Error::InvalidInput(
            "version: this is not the newest release any more",
        ));
    }
    if version <= installed {
        return Err(Error::InvalidInput("version: it is installed already"));
    }
    // What root wrote is no part of a backup, so it can be the answer to a later request than a restored database knows.
    let answered = state.status.and_then(|status| status.request).unwrap_or(0);
    set(
        tx,
        "number = MAX(number, ?1) + 1, version = ?2, asked_ms = ?3, asked_by = ?4",
        params![
            answered.cast_signed(),
            version.to_string(),
            now.0,
            actor.as_ref().map(UserId::as_bytes)
        ],
    )?;
    audit(
        tx,
        Event::UpdateAsked,
        actor,
        None,
        host_local,
        Some(&version.to_string()),
    )
}

/// What the updater says. The request it answers is over when the update is.
pub fn said(tx: &Transaction<'_>, status: &Status) -> Result<()> {
    let text = serde_json::to_string(status).map_err(|_| Error::InvalidInput("update status"))?;
    set(tx, "status = ?1", [text])?;
    if let Some(number) = status.request
        && status.phase.is_over()
    {
        tx.execute(
            "UPDATE updates SET version = NULL, asked_ms = NULL, asked_by = NULL WHERE number = ?1",
            [number.cast_signed()],
        )?;
    }
    Ok(())
}

/// Ends the open request, because nobody answers it.
pub fn unanswered(tx: &Transaction<'_>, number: u64, why: &str, now: UnixMillis) -> Result<()> {
    let state = state(tx)?;
    let Some(asked) = state.asked.filter(|asked| asked.number == number) else {
        return Ok(());
    };
    said(
        tx,
        &Status {
            request: Some(number),
            version: asked.version,
            phase: Phase::Refused,
            started_ms: asked.at.0,
            at_ms: now.0,
            message: why.to_owned(),
            avoid: state.status.and_then(|status| status.avoid),
        },
    )
}

/// Has the workers follow now, also those that failed or were left for later.
pub fn ask_workers(tx: &Transaction<'_>, authority: Authority) -> Result<()> {
    authority.require_platform(tx)?;
    set(tx, "workers_asked = 1", [])?;
    tx.execute(
        "DELETE FROM worker_updates WHERE state IN (?1, ?2)",
        [FAILED, LATER],
    )?;
    audit(
        tx,
        Event::WorkersUpdateAsked,
        authority.actor(),
        None,
        authority.host_local(),
        None,
    )
}

/// Refuses what would put work on a worker whose machine may be exchanging its program right now, or that nothing may stop
/// half way. It ends with the worker's answer, or when its time to come back is over.
pub(crate) fn not_told_yet(conn: &Connection, worker: WorkerId) -> Result<()> {
    if is_told(conn, worker)? {
        return Err(Error::InvalidInput(
            "worker: its update is being installed. Try again once it is back",
        ));
    }
    Ok(())
}

pub(crate) fn is_told(conn: &Connection, worker: WorkerId) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM worker_updates WHERE worker_id = ?1 AND state = ?2)",
        )?
        .query_row(params![worker.as_bytes(), TOLD], |r| r.get(0))?)
}

/// A person drains the worker, so it stays drained after its update.
pub(crate) fn drained_by_somebody(tx: &Transaction<'_>, worker: WorkerId) -> Result<()> {
    tx.prepare_cached(
        "UPDATE worker_updates SET drained = 0 WHERE worker_id = ?1 AND drained = 1",
    )?
    .execute([worker.as_bytes()])?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Drains,
    Told,
    Failed,
    Later,
}

/// A worker, as far as its version goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Follower {
    pub worker: WorkerId,
    pub name: String,
    /// What it last said it runs, if that is a version.
    pub version: Option<Version>,
    /// Whether its machine can update it. Somebody has to do it otherwise.
    pub able: bool,
    pub progress: Option<(Progress, Option<String>)>,
}

struct Row {
    follower: Follower,
    /// The worker came back with the release it was told of. The row stays, because its machine may still go back.
    came: bool,
    wants: Option<String>,
    /// Of one that was told, this is also the number of its request, and it stays that afterwards.
    since: i64,
    drained: bool,
    drains: bool,
    /// It holds no job and no runner, and its Windows image is not being activated.
    idle: bool,
}

fn rows(conn: &Connection) -> Result<Vec<Row>> {
    let mut stmt = conn.prepare_cached(
        "SELECT w.id, w.name, w.software, w.protocol, w.capabilities, w.drain_ms IS NOT NULL,
                u.version, u.state, u.since_ms, u.drained, u.detail,
                NOT EXISTS(SELECT 1 FROM attempts a WHERE a.worker_id = w.id AND a.freed_ms IS NULL)
                AND NOT EXISTS(SELECT 1 FROM runner_leases r WHERE r.worker_id = w.id AND r.released_ms IS NULL)
                AND NOT EXISTS(SELECT 1 FROM windows_images i WHERE i.worker_id = w.id AND i.asked_ms IS NOT NULL)
         FROM workers w LEFT JOIN worker_updates u ON u.worker_id = w.id
         WHERE w.revoked_ms IS NULL AND w.uninstall_ms IS NULL ORDER BY w.name, w.id",
    )?;
    let read = |r: &rusqlite::Row<'_>| {
        let software = r.get::<_, Option<String>>(2)?;
        let protocol = r.get::<_, Option<u16>>(3)?;
        let capabilities = r.get::<_, Option<i64>>(4)?.unwrap_or(0);
        let progress = match r.get::<_, Option<i64>>(7)? {
            None => None,
            Some(DRAINS) => Some(Progress::Drains),
            Some(TOLD) => Some(Progress::Told),
            Some(FAILED) => Some(Progress::Failed),
            Some(DONE) => None,
            Some(_) => Some(Progress::Later),
        };
        let worker = WorkerId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("worker id"))?;
        Ok::<_, Error>(Row {
            follower: Follower {
                worker,
                name: r.get(1)?,
                version: software.as_deref().and_then(Version::of_software),
                able: protocol.is_some_and(|p| ProtocolVersion(p) >= SELF_UPDATE)
                    && Capabilities(capabilities.cast_unsigned()).contains(Capabilities::UPDATES),
                progress: progress.zip(Some(r.get(10)?)),
            },
            came: r.get::<_, Option<i64>>(7)? == Some(DONE),
            wants: r.get(6)?,
            since: r.get::<_, Option<i64>>(8)?.unwrap_or(0),
            drained: r.get::<_, Option<bool>>(9)?.unwrap_or(false),
            drains: r.get(5)?,
            idle: r.get(11)?,
        })
    };
    let (mut found, mut rows) = (Vec::new(), stmt.query([])?);
    while let Some(row) = rows.next()? {
        match read(row) {
            Ok(row) => found.push(row),
            // It is no worker that could follow, and keeps nobody else from it.
            Err(_) => skipped::note_blob("workers", row.get_ref(0)?.as_bytes().unwrap_or(&[])),
        }
    }
    Ok(found)
}

pub fn followers(conn: &Connection) -> Result<Vec<Follower>> {
    Ok(rows(conn)?.into_iter().map(|row| row.follower).collect())
}

fn undrain(tx: &Transaction<'_>, row: &Row) -> Result<()> {
    if row.drained {
        tx.execute(
            "UPDATE workers SET drain_ms = NULL WHERE id = ?1",
            [row.follower.worker.as_bytes()],
        )?;
    }
    Ok(())
}

fn over(tx: &Transaction<'_>, row: &Row) -> Result<()> {
    undrain(tx, row)?;
    tx.execute(
        "DELETE FROM worker_updates WHERE worker_id = ?1",
        [row.follower.worker.as_bytes()],
    )?;
    Ok(())
}

/// What it was told stays known by its number, for the answer may come later and say why.
fn fail(tx: &Transaction<'_>, row: &Row, why: &str) -> Result<()> {
    park(tx, row, FAILED, why, row.since)
}

fn park(tx: &Transaction<'_>, row: &Row, state: i64, why: &str, since: i64) -> Result<()> {
    undrain(tx, row)?;
    tx.execute(
        "UPDATE worker_updates SET state = ?2, since_ms = ?3, drained = 0, detail = ?4 WHERE worker_id = ?1",
        params![row.follower.worker.as_bytes(), state, since, shortened(why)],
    )?;
    Ok(())
}

enum Step {
    /// The worker has what it was to get, or something else is wanted of it now.
    Over,
    /// The worker has come back with the release, and can run jobs.
    Came,
    Park(i64, &'static str),
    Tell,
    Drain,
}

/// A worker that is connected, and can be told something.
#[derive(Clone, Copy, Debug)]
pub struct Online {
    pub worker: WorkerId,
    /// Since when, by the steady clock, if it says that it can run jobs.
    pub able: Option<UnixMillis>,
}

/// What the workers follow: the release that their controller runs itself.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub version: &'a Version,
    /// Whether they follow unasked.
    pub follow: bool,
    pub online: &'a [Online],
}

/// What is to be done now, which at rest is nothing. And whether all have followed that can.
fn plan(
    conn: &Connection,
    state: &State,
    target: Target<'_>,
    steady: UnixMillis,
) -> Result<(Vec<(Row, Step)>, bool)> {
    // The release may still be taken back, and the workers would be ahead of it.
    if state.is_busy() {
        return Ok((Vec::new(), false));
    }
    let wanted = target.version.to_string();
    let (mut steps, mut waits) = (Vec::new(), Vec::new());
    let (mut next, mut done) = (true, true);
    let rows = rows(conn)?;
    // One can also fail after it was done, when the next one drains already.
    let failed = rows.iter().any(|row| {
        let runs = row.follower.version.as_ref();
        row.wants.as_ref() == Some(&wanted)
            && !runs.is_some_and(|runs| runs >= target.version)
            && (row.came || matches!(row.follower.progress, Some((Progress::Failed, _))))
    });
    for row in rows {
        let online = target
            .online
            .iter()
            .find(|online| online.worker == row.follower.worker);
        let has = |runs: &Version| runs >= target.version;
        let has = row.follower.version.as_ref().is_some_and(has);
        let another = row.wants.as_ref().is_some_and(|wants| *wants != wanted);
        if row.came && !another {
            if !has {
                steps.push((row, Step::Park(FAILED, "it runs the version before again")));
                (next, done) = (false, false);
            }
            continue;
        }
        if row.came {
            steps.push((row, Step::Over));
            done = false;
            continue;
        }
        let Some((progress, _)) = &row.follower.progress else {
            if row.follower.able && row.follower.version.is_some() && !has {
                done = false;
                if online.is_some() {
                    waits.push(row);
                }
            }
            continue;
        };
        done = false;
        let age = steady.0 - row.since;
        let step = match progress {
            _ if another => Step::Over,
            // It connects before it knows whether it can run jobs, and its installer takes it back when it cannot.
            Progress::Told if has => match online.and_then(|online| online.able) {
                Some(since) if since.0 >= row.since => Step::Came,
                _ if age >= RETURNS_MS => {
                    Step::Park(FAILED, "it runs no jobs with the new version")
                }
                _ => {
                    next = false;
                    continue;
                }
            },
            _ if has => Step::Over,
            Progress::Drains if !row.drains => {
                Step::Park(LATER, "somebody lets it take jobs again")
            }
            Progress::Drains if failed => Step::Over,
            Progress::Drains if row.idle && online.is_some() => Step::Tell,
            Progress::Drains if age >= FINISHES_MS => Step::Park(
                LATER,
                if online.is_some() {
                    "its jobs took too long"
                } else {
                    "it was not connected"
                },
            ),
            Progress::Told if age >= RETURNS_MS => {
                Step::Park(FAILED, "it did not come back with the new version")
            }
            Progress::Later if age >= PEACE_MS => Step::Over,
            Progress::Later => continue,
            Progress::Drains | Progress::Told | Progress::Failed => {
                next = false;
                continue;
            }
        };
        next &= matches!(step, Step::Over | Step::Came | Step::Park(LATER, _));
        steps.push((row, step));
    }
    if next && (target.follow || state.workers_asked) {
        // One with nothing to do keeps nobody waiting.
        waits.sort_by_key(|row| !row.idle);
        steps.extend(waits.into_iter().next().map(|row| (row, Step::Drain)));
    }
    Ok((steps, done))
}

/// Whether [`advance`] has something to do.
pub fn is_due(conn: &Connection, target: Target<'_>, steady: UnixMillis) -> Result<bool> {
    let state = state(conn)?;
    let (steps, done) = plan(conn, &state, target, steady)?;
    Ok(!steps.is_empty() || (done && state.workers_asked))
}

/// What a worker is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tell {
    pub worker: WorkerId,
    pub number: u64,
    /// A person wants it, so its machine may also try what it went back from before.
    pub again: bool,
}

/// Takes the workers one step further. Returns whom to tell now. That one counts as told from here on, so call
/// [`not_told`] when it could not be.
///
/// One worker at a time, and none after one that failed: what broke it would break the next one too.
pub fn advance(
    tx: &Transaction<'_>,
    target: Target<'_>,
    steady: UnixMillis,
) -> Result<Option<Tell>> {
    let state = state(tx)?;
    let (steps, done) = plan(tx, &state, target, steady)?;
    let asked = state.workers_asked;
    if done && asked {
        set(tx, "workers_asked = 0", [])?;
    }
    let mut tell = None;
    for (row, step) in steps {
        let worker = row.follower.worker;
        match step {
            Step::Over => over(tx, &row)?,
            Step::Came => {
                undrain(tx, &row)?;
                tx.execute(
                    "UPDATE worker_updates SET state = ?2, drained = 0 WHERE worker_id = ?1",
                    params![worker.as_bytes(), DONE],
                )?;
            }
            Step::Park(FAILED, why) => fail(tx, &row, why)?,
            Step::Park(state, why) => park(tx, &row, state, why, steady.0)?,
            Step::Tell => {
                tx.execute(
                    "UPDATE worker_updates SET state = ?2, since_ms = ?3 WHERE worker_id = ?1",
                    params![worker.as_bytes(), TOLD, steady.0],
                )?;
                tell = Some(Tell {
                    worker,
                    number: steady.0.cast_unsigned(),
                    again: asked,
                });
            }
            Step::Drain => {
                tx.execute(
                    "INSERT INTO worker_updates(worker_id, version, state, since_ms, drained) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        worker.as_bytes(),
                        target.version.to_string(),
                        DRAINS,
                        steady.0,
                        !row.drains
                    ],
                )?;
                tx.execute(
                    "UPDATE workers SET drain_ms = COALESCE(drain_ms, ?2) WHERE id = ?1",
                    params![worker.as_bytes(), UnixMillis::now().0],
                )?;
            }
        }
    }
    Ok(tell)
}

/// Nothing of what [`advance`] returned was sent.
pub fn not_told(tx: &Transaction<'_>, worker: WorkerId) -> Result<()> {
    tx.execute(
        "UPDATE worker_updates SET state = ?2 WHERE worker_id = ?1 AND state = ?3",
        params![worker.as_bytes(), DRAINS, TOLD],
    )?;
    Ok(())
}

/// The worker says that its update ended without the new release. It may say so more than once, long after, and when it has
/// already been back with the new one for a moment.
pub fn worker_failed(tx: &Transaction<'_>, worker: WorkerId, number: u64, why: &str) -> Result<()> {
    let row = rows(tx)?.into_iter().find(|row| {
        row.follower.worker == worker
            && row.since.cast_unsigned() == number
            && (row.came
                || match &row.follower.progress {
                    Some((Progress::Told, _)) => true,
                    Some((Progress::Failed, before)) => before.as_deref() != Some(&*shortened(why)),
                    _ => false,
                })
    });
    match row {
        Some(row) => fail(tx, &row, why),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::{Durability, METADATA_FILE, Store, workers};

    struct Fx {
        _dir: tempfile::TempDir,
        store: Store,
        /// Since when the workers can run jobs, and whether none is connected.
        able: std::cell::Cell<Option<UnixMillis>>,
        away: std::cell::Cell<bool>,
    }

    fn version(text: &str) -> Version {
        text.parse().unwrap()
    }

    impl Fx {
        fn new() -> Fx {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(dir.path().join(METADATA_FILE), Durability::Normal).unwrap();
            let fx = Fx {
                _dir: dir,
                store,
                able: std::cell::Cell::new(Some(UnixMillis(i64::MAX))),
                away: std::cell::Cell::default(),
            };
            fx.write(|tx| {
                tx.execute(
                    "INSERT INTO pools(id, name, kind, created_ms) VALUES (?1, 'shared', 1, 1)",
                    [[1u8; 16]],
                )?;
                Ok(())
            });
            fx
        }

        fn write<T: Send + 'static>(
            &self,
            f: impl FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
        ) -> T {
            self.store.writer().write(f).unwrap()
        }

        fn worker(&self, name: &'static str, software: &'static str, able: bool) -> WorkerId {
            let worker = WorkerId::new();
            self.write(move |tx| {
                let bits = if able { Capabilities::UPDATES.0 } else { 0 };
                tx.execute(
                    "INSERT INTO workers(id, pool_id, fingerprint, name, arch, capabilities, protocol, enrolled_ms, software)
                     VALUES (?1, ?2, ?3, ?4, 'x86_64', ?5, 5, 1, ?6)",
                    params![worker.as_bytes(), [1u8; 16], [name.as_bytes()[0]; 32], name, bits.cast_signed(), software],
                )?;
                Ok(())
            });
            worker
        }

        fn runs(&self, worker: WorkerId, software: &'static str) {
            self.write(move |tx| {
                tx.execute(
                    "UPDATE workers SET software = ?2 WHERE id = ?1",
                    params![worker.as_bytes(), software],
                )?;
                Ok(())
            });
        }

        /// As the dispatcher does it, with every worker connected.
        fn step(&self, minutes: i64) -> Option<(WorkerId, u64)> {
            self.advance(minutes).map(|tell| (tell.worker, tell.number))
        }

        fn advance(&self, minutes: i64) -> Option<Tell> {
            let online = self.all();
            let steady = UnixMillis(minutes * 60_000);
            if !self.due(minutes) {
                return None;
            }
            self.write(move |tx| {
                let target = Target {
                    version: &version("1.1.0"),
                    follow: true,
                    online: &online,
                };
                advance(tx, target, steady)
            })
        }

        fn all(&self) -> Vec<Online> {
            let all = self.store.read(followers).unwrap();
            let online = |worker| Online {
                worker,
                able: self.able.get(),
            };
            let all = all.iter().map(|f| online(f.worker)).collect();
            if self.away.get() { Vec::new() } else { all }
        }

        fn due(&self, minutes: i64) -> bool {
            self.due_for("1.1.0", minutes)
        }

        fn due_for(&self, text: &str, minutes: i64) -> bool {
            let online = self.all();
            let (version, steady) = (version(text), UnixMillis(minutes * 60_000));
            let target = Target {
                version: &version,
                follow: true,
                online: &online,
            };
            self.store.read(|c| is_due(c, target, steady)).unwrap()
        }

        fn progress(&self, worker: WorkerId) -> Option<Progress> {
            let all = self.store.read(followers).unwrap();
            let one = all.into_iter().find(|f| f.worker == worker).unwrap();
            one.progress.map(|(progress, _)| progress)
        }

        fn drained(&self, worker: WorkerId) -> bool {
            self.store
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT drain_ms IS NOT NULL FROM workers WHERE id = ?1",
                        [worker.as_bytes()],
                        |r| r.get(0),
                    )?)
                })
                .unwrap()
        }

        fn busy(&self, worker: WorkerId, busy: bool) {
            self.write(move |tx| {
                tx.execute("DELETE FROM windows_images", [])?;
                if busy {
                    tx.execute(
                        "INSERT INTO windows_images(worker_id, image, said_ms, asked_ms) VALUES (?1, '{}', 1, 1)",
                        [worker.as_bytes()],
                    )?;
                }
                Ok(())
            });
        }
    }

    #[test]
    fn workers_follow_one_after_another_and_finish_first() {
        let fx = Fx::new();
        let (a, b) = (
            fx.worker("a", "sentinel 1.0.0", true),
            fx.worker("b", "sentinel 1.0.0", true),
        );
        let old = fx.worker("c", "sentinel 0.9.0", false);
        let new = fx.worker("d", "sentinel 1.1.0", true);
        fx.write(move |tx| workers::drain(tx, Authority::HostLocal, b, UnixMillis(1)));
        fx.busy(a, true);
        assert_eq!(fx.step(0), None);
        assert_eq!(fx.progress(b), Some(Progress::Drains), "the idle one first");
        let told = fx.step(1).unwrap();
        assert_eq!(told, (b, 60_000));
        assert_eq!(fx.step(2), None, "once");
        assert_eq!(fx.progress(a), None, "one at a time");
        fx.runs(b, "sentinel 1.1.0");
        assert_eq!(fx.step(3), None);
        assert!(
            fx.progress(b).is_none() && fx.drained(b),
            "a person drained it"
        );
        assert_eq!(fx.progress(a), Some(Progress::Drains));
        assert!(fx.drained(a));
        assert_eq!(fx.step(4), None, "it is not idle");
        fx.busy(a, false);
        assert_eq!(fx.step(5).unwrap().0, a);
        fx.runs(a, "sentinel 1.1.0");
        assert_eq!(fx.step(6), None);
        assert!(fx.progress(a).is_none() && !fx.drained(a));
        assert!(fx.progress(old).is_none() && fx.progress(new).is_none() && !fx.drained(old));
        assert!(!fx.due(7), "nothing is written at rest");
    }

    #[test]
    fn the_first_that_fails_ends_the_series_until_somebody_asks_again() {
        let fx = Fx::new();
        let (a, b) = (
            fx.worker("a", "sentinel 1.0.0", true),
            fx.worker("b", "sentinel 1.0.0", true),
        );
        fx.step(0);
        let (_, number) = fx.step(1).unwrap();
        fx.write(move |tx| worker_failed(tx, a, number + 1, "from before"));
        assert_eq!(fx.progress(a), Some(Progress::Told));
        fx.write(move |tx| worker_failed(tx, a, number, "it does not start"));
        assert!(!fx.drained(a), "it takes jobs again");
        for minutes in [3, 10_000] {
            assert_eq!(fx.step(minutes), None);
        }
        assert_eq!(
            (fx.progress(a), fx.progress(b)),
            (Some(Progress::Failed), None)
        );
        assert!(!fx.due(10_000), "nothing is written at rest");
        fx.write(|tx| ask_workers(tx, Authority::HostLocal));
        fx.step(10_001);
        assert_eq!(fx.step(10_002).unwrap().0, a);
        // It says nothing and does not come back.
        fx.step(10_002 + 45);
        assert_eq!(fx.progress(a), Some(Progress::Failed));
        // Another release is another matter.
        assert!(fx.due_for("1.2.0", 10_050));
    }

    #[test]
    fn a_worker_that_does_not_finish_or_is_wanted_back_has_its_peace_for_a_while() {
        let fx = Fx::new();
        let a = fx.worker("a", "sentinel 1.0.0", true);
        fx.busy(a, true);
        fx.step(0);
        fx.step(119);
        assert_eq!(fx.progress(a), Some(Progress::Drains));
        fx.step(120);
        assert_eq!(fx.progress(a), Some(Progress::Later));
        assert!(!fx.drained(a));
        fx.step(121);
        assert_eq!(fx.progress(a), Some(Progress::Later));
        fx.step(120 + 360);
        fx.step(481);
        assert_eq!(fx.progress(a), Some(Progress::Drains));
        fx.write(move |tx| workers::undrain(tx, Authority::HostLocal, a));
        fx.step(482);
        assert_eq!(fx.progress(a), Some(Progress::Later));
        fx.write(|tx| ask_workers(tx, Authority::HostLocal));
        fx.step(483);
        assert!(fx.drained(a));
        fx.write(move |tx| workers::drain(tx, Authority::HostLocal, a, UnixMillis(1)));
        fx.runs(a, "sentinel 1.1.0");
        fx.step(484);
        assert!(
            fx.progress(a).is_none() && fx.drained(a),
            "somebody drained it meanwhile"
        );
    }

    #[test]
    fn a_worker_that_connected_and_was_taken_back_then_ends_the_series() {
        let fx = Fx::new();
        let (a, b) = (
            fx.worker("a", "sentinel 1.0.0", true),
            fx.worker("b", "sentinel 1.0.0", true),
        );
        fx.step(0);
        let (_, number) = fx.step(1).unwrap();
        // The link connects before the container runtime has answered. The installer waits for both, and goes back.
        fx.runs(a, "sentinel 1.1.0");
        fx.step(2);
        fx.runs(a, "sentinel 1.0.0");
        fx.write(move |tx| worker_failed(tx, a, number, "no Podman"));
        let told: Vec<_> = (4..8).filter_map(|minute| fx.step(minute)).collect();
        assert_eq!(
            (fx.progress(a), told),
            (Some(Progress::Failed), vec![]),
            "nobody is told after it, {b} neither"
        );
    }

    #[test]
    fn a_worker_is_done_only_when_it_runs_the_version_and_can_run_jobs() {
        let fx = Fx::new();
        let (a, b) = (
            fx.worker("a", "sentinel 1.0.0", true),
            fx.worker("b", "sentinel 1.0.0", true),
        );
        fx.step(0);
        let (_, number) = fx.step(1).unwrap();
        fx.runs(a, "sentinel 1.1.0");
        // None that is able, and one that was so in the session before.
        for able in [None, Some(UnixMillis(0))] {
            fx.able.set(able);
            assert!(!fx.due(2));
            assert_eq!(
                (fx.progress(a), fx.progress(b)),
                (Some(Progress::Told), None)
            );
        }
        fx.able.set(Some(UnixMillis(120_000)));
        fx.step(3);
        assert_eq!((fx.progress(a), fx.drained(a)), (None, false));
        assert_eq!(fx.progress(b), Some(Progress::Drains), "the next one");
        // Its installer went back all the same. That counts before the worker says why, and then it says why.
        fx.runs(a, "sentinel 1.0.0");
        fx.step(4);
        assert_eq!(fx.progress(a), Some(Progress::Failed));
        fx.write(move |tx| worker_failed(tx, a, number, "no Podman"));
        let all = fx.store.read(followers).unwrap();
        let why = all.into_iter().find(|f| f.worker == a).unwrap().progress;
        assert_eq!(why, Some((Progress::Failed, Some("no Podman".into()))));

        let fx = Fx::new();
        let a = fx.worker("a", "sentinel 1.0.0", true);
        fx.step(0);
        fx.step(1);
        fx.runs(a, "sentinel 1.1.0");
        fx.able.set(None);
        fx.step(46);
        assert_eq!(fx.progress(a), Some(Progress::Failed), "it has to, in time");
    }

    #[test]
    fn a_worker_is_told_to_try_again_only_because_of_a_person() {
        let fx = Fx::new();
        let a = fx.worker("a", "sentinel 1.0.0", true);
        fx.step(0);
        let told = fx.advance(1).unwrap();
        assert!(!told.again);
        fx.write(move |tx| worker_failed(tx, a, told.number, "no"));
        fx.write(|tx| ask_workers(tx, Authority::HostLocal));
        fx.step(2);
        assert!(fx.advance(3).unwrap().again);
        let asked: i64 = fx
            .store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM auth_audit WHERE event = ?1",
                    [Event::WorkersUpdateAsked as i64],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(asked, 1, "the log of the platform has it");
    }

    #[test]
    fn a_worker_that_was_away_is_not_said_to_be_busy() {
        let fx = Fx::new();
        let a = fx.worker("a", "sentinel 1.0.0", true);
        fx.step(0);
        fx.away.set(true);
        fx.step(120);
        let all = fx.store.read(followers).unwrap();
        let why = all.into_iter().find(|f| f.worker == a).unwrap().progress;
        assert_eq!(
            why,
            Some((Progress::Later, Some("it was not connected".into())))
        );
    }

    #[test]
    fn a_worker_that_is_being_updated_gets_no_work_and_no_key() {
        let fx = Fx::new();
        let a = fx.worker("a", "sentinel 1.0.0", true);
        fx.step(0);
        fx.step(1).unwrap();
        let undrain = || {
            let writer = fx.store.writer();
            writer.write(move |tx| workers::undrain(tx, Authority::HostLocal, a))
        };
        assert_matches!(undrain(), Err(Error::InvalidInput(why)) if why.contains("update"));
        assert!(fx.drained(a));
        fx.busy(a, true);
        let ask = || {
            fx.store.writer().write(move |tx| {
                let who = Authority::HostLocal;
                crate::windows_images::ask(tx, who, None, a, false, UnixMillis(9))
            })
        };
        assert_matches!(ask(), Err(Error::InvalidInput(why)) if why.contains("update"));
        let give = || fx.write(move |tx| crate::windows_images::give(tx, a, UnixMillis(9)));
        assert!(!give(), "the key waits");
        fx.runs(a, "sentinel 1.1.0");
        fx.step(2);
        assert!(give());
        undrain().unwrap();
    }

    #[test]
    fn a_row_that_cannot_be_read_keeps_no_other_worker_from_following() {
        let fx = Fx::new();
        let b = fx.worker("b", "sentinel 1.0.0", true);
        fx.write(|tx| {
            tx.execute_batch("PRAGMA ignore_check_constraints = ON")?;
            tx.execute(
                "INSERT INTO workers(id, pool_id, fingerprint, name, arch, capabilities, protocol, enrolled_ms, software)
                 SELECT x'00', pool_id, zeroblob(32), 'a', arch, capabilities, protocol, enrolled_ms, software FROM workers",
                [],
            )?;
            Ok(())
        });
        fx.step(0);
        assert_eq!(fx.step(1).unwrap().0, b);
    }

    #[test]
    fn an_answer_from_before_a_backup_was_restored_answers_no_new_request() {
        let fx = Fx::new();
        fx.write(|tx| looked(tx, found("1.1.0"), UnixMillis(3)));
        // What root wrote is no part of the database, so it can be of a request that the restored one has not seen.
        fx.write(|tx| said(tx, &status(1, Phase::Done)));
        fx.write(|tx| {
            let who = Wants::Somebody(Authority::HostLocal);
            ask(tx, who, &version("1.1.0"), &version("1.0.0"), UnixMillis(5))
        });
        let state = fx.store.read(state).unwrap();
        assert!(state.asked.is_some() && state.answer().is_none());
    }

    fn found(text: &str) -> Look {
        let found = Found {
            version: version(text),
            date: "2027-01-31".into(),
            notes: "Faster.".into(),
            published_ms: Some(1),
            page: None,
        };
        Look::Newest(Some(found), Some("\"tag\"".into()))
    }

    fn status(number: u64, phase: Phase) -> Status {
        Status {
            request: Some(number),
            version: version("1.1.0"),
            phase,
            started_ms: 1,
            at_ms: 2,
            message: String::new(),
            avoid: None,
        }
    }

    #[test]
    fn only_the_newest_release_is_asked_for_and_one_at_a_time() {
        let fx = Fx::new();
        let ask = |wanted: &'static str, installed: &'static str| {
            fx.store.writer().write(move |tx| {
                ask(
                    tx,
                    Wants::Somebody(Authority::HostLocal),
                    &version(wanted),
                    &version(installed),
                    UnixMillis(5),
                )
            })
        };
        let state = || fx.store.read(state).unwrap();
        assert_eq!(state(), State::default());
        assert_matches!(ask("1.1.0", "1.0.0"), Err(Error::InvalidInput(_)));
        fx.write(|tx| looked(tx, found("1.1.0"), UnixMillis(3)));
        assert_matches!(ask("1.2.0", "1.0.0"), Err(Error::InvalidInput(_)));
        assert_matches!(ask("1.1.0", "1.1.0"), Err(Error::InvalidInput(_)));
        assert_matches!(ask("1.1.0", "1.2.0"), Err(Error::InvalidInput(_)));
        ask("1.1.0", "1.0.0").unwrap();
        let asked = state().asked.unwrap();
        assert_eq!((asked.number, asked.version), (1, version("1.1.0")));
        assert_matches!(ask("1.1.0", "1.0.0"), Err(Error::InvalidInput(_)));
        let a = fx.worker("a", "sentinel 1.0.0", true);
        fx.step(0);
        assert_eq!(fx.progress(a), None, "the controller comes first");
        // An answer to another request ends nothing.
        fx.write(|tx| said(tx, &status(0, Phase::Done)));
        fx.write(|tx| said(tx, &status(1, Phase::Installing)));
        assert!(state().answer().is_some());
        fx.write(|tx| said(tx, &status(1, Phase::Failed)));
        assert!(!state().is_busy());
        ask("1.1.0", "1.0.0").unwrap();
        fx.write(|tx| unanswered(tx, 1, "no", UnixMillis(9)));
        assert!(state().asked.is_some());
        fx.write(|tx| unanswered(tx, 2, "nobody answers", UnixMillis(9)));
        let now = state();
        assert_eq!(
            (now.asked, now.status.unwrap().phase),
            (None, Phase::Refused)
        );
        fx.write(|tx| looked(tx, Look::Failed("no network".into()), UnixMillis(10)));
        let now = state();
        assert!(now.found.is_some() && now.check_error.is_some());
        fx.write(|tx| look(tx, Authority::HostLocal, UnixMillis(11)));
        assert!(!state().look, "a moment ago");
        fx.write(|tx| look(tx, Authority::HostLocal, UnixMillis(70_000)));
        assert!(state().look);
        fx.write(|tx| looked(tx, Look::Unchanged, UnixMillis(70_001)));
        assert!(!state().look && state().check_error.is_none());
    }
}
