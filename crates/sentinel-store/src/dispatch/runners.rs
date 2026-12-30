//! The GitHub runners that wait for room on a worker, so that jobs leave it to one that has waited longer than they have.

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
};

use rusqlite::Connection;
use sentinel_core::{RepoId, TenantId, UnixMillis, WorkerId};

use super::{
    capacity::Capacity,
    placing::{Path, cores_held, older},
    waiting::First,
};
use crate::Result;

/// A runner that some repository has waited for longer than [`PATIENCE_MS`](super::PATIENCE_MS).
#[derive(Clone, Debug)]
pub(crate) struct Waiting {
    pub(crate) tenant: TenantId,
    pub(crate) repo: RepoId,
    pub(crate) need: Capacity,
    /// When the job at GitHub it is for was queued.
    pub(crate) queued_ms: i64,
    /// The bounds of its repository and its organization would let it start now.
    pub(crate) admitted: bool,
}

/// How long what a pass found holds. There is one each second while jobs wait at GitHub; when nothing waits any more, or
/// the worker left, none says so.
const VALID_MS: i64 = 10_000;

/// Written by the pass that places runners, which knows whose registration fails and what a worker serves. Read here it costs
/// the placement of a job no query, and after a restart the next pass has it again.
static WAITING: LazyLock<Mutex<Found>> = LazyLock::new(Mutex::default);

/// By worker, with the time of the pass.
type Found = HashMap<WorkerId, (UnixMillis, Vec<Waiting>)>;

fn waiting() -> MutexGuard<'static, Found> {
    WAITING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a pass found no room for on `worker`.
pub(crate) fn note_waiting(worker: WorkerId, found: Vec<Waiting>, now: UnixMillis) {
    let mut waiting = waiting();
    if found.is_empty() {
        waiting.remove(&worker);
        return;
    }
    waiting.retain(|_, (at, _)| now.0.saturating_sub(at.0) < VALID_MS);
    waiting.insert(worker, (now, found));
}

/// The waiting runners of one worker, for all jobs that one pass looks at.
#[derive(Default)]
pub(super) struct OlderRunners {
    waiting: Vec<Waiting>,
    held: HashMap<TenantId, i64>,
    /// The oldest that jobs of this organization leave room for on the machine.
    machine: Option<(TenantId, Option<Path>)>,
}

impl OlderRunners {
    /// Within a share only those of the organization itself, which is `own`.
    pub(super) fn on(worker: WorkerId, own: Option<TenantId>, now: UnixMillis) -> OlderRunners {
        let mut found = match waiting().get(&worker) {
            Some((at, found)) if now.0.saturating_sub(at.0) < VALID_MS => found.clone(),
            _ => Vec::new(),
        };
        found.retain(|w| own.is_none_or(|own| own == w.tenant));
        OlderRunners {
            waiting: found,
            ..OlderRunners::default()
        }
    }

    /// The oldest of an organization, or of one repository of it, for the room within its bound.
    pub(super) fn within(&self, tenant: TenantId, repo: Option<&[u8; 16]>) -> Option<Path> {
        self.waiting
            .iter()
            .filter(|w| w.tenant == tenant && repo.is_none_or(|repo| repo == w.repo.as_bytes()))
            .map(Waiting::path)
            .min_by_key(|path| path.since)
    }

    /// The oldest that jobs of `tenant` leave room for: one of its own, or of an organization that holds no more cores.
    pub(super) fn before(&mut self, conn: &Connection, tenant: TenantId) -> Result<Option<Path>> {
        if let Some((of, path)) = self.machine
            && of == tenant
        {
            return Ok(path);
        }
        let mut oldest = None;
        for w in self.waiting.iter().filter(|w| w.admitted) {
            if w.tenant == tenant
                || cores_held(conn, &mut self.held, w.tenant)?
                    <= cores_held(conn, &mut self.held, tenant)?
            {
                oldest = older(oldest, w.path());
            }
        }
        self.machine = Some((tenant, oldest));
        Ok(oldest)
    }
}

impl Waiting {
    /// Everything behind it leaves the room.
    fn path(&self) -> Path {
        Path {
            job: None,
            need: self.need,
            since: self.queued_ms.saturating_add(1),
            below: i64::MAX,
            first: First::Older,
        }
    }
}
