//! The schedule lane: due occurrences become runs.
//!
//! The pass claims occurrences in one writer transaction — that is where dedup, overlap, the missed
//! bound, suspension and the attempt count are decided — and then resolves each claimed occurrence
//! outside any transaction, because reading a repository is network work. A claim the controller dies
//! holding, or one that met a transient fault, is claimed again after `CLAIM_TTL_MS`, so neither loses
//! the occurrence nor runs it twice.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};

use sentinel_core::{RepoId, TenantId, UnixMillis};
use sentinel_store::{Changes, Error as StoreError, Store, schedule};

use crate::{
    pool::{Busy, Next, Pace, Pool, Share, Work},
    resolve::Resolver,
};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub share: Share,
    /// How long an idle pass waits before looking for due occurrences again.
    pub idle: Duration,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            share: Share::default(),
            idle: Duration::from_millis(500),
            min_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Notice {
    /// The schedule's repository, absent on a pass that could not read the store at all.
    pub repo: Option<RepoId>,
    /// The occurrence instant, UTC milliseconds: the identity a run was fired for.
    pub at_ms: i64,
    pub outcome: String,
    pub error: Option<String>,
}

pub struct Lane {
    _pool: Pool,
}

struct Schedules<N> {
    store: Arc<Store>,
    resolver: Arc<Resolver>,
    notice: N,
    damage: Damage,
}

/// When a schedule that cannot be claimed was last told of. It stays due, so every pass meets it: the
/// others keep their cadence and only the notice is spaced out.
struct Damage {
    every: Duration,
    told: Mutex<Option<Instant>>,
}

impl Damage {
    fn tell(&self) -> bool {
        let mut told = self.told.lock().unwrap_or_else(|p| p.into_inner());
        let due = told.is_none_or(|at| at.elapsed() >= self.every);
        if due {
            *told = Some(Instant::now());
        }
        due
    }
}

impl Lane {
    pub fn start(
        store: Arc<Store>,
        resolver: Arc<Resolver>,
        config: Config,
        notice: impl Fn(&Notice) + Send + Sync + 'static,
    ) -> Lane {
        let work = Schedules {
            store,
            resolver,
            notice,
            damage: Damage {
                every: config.max_backoff,
                told: Mutex::new(None),
            },
        };
        let pace = Pace {
            idle: config.idle,
            min_backoff: config.min_backoff,
            max_backoff: config.max_backoff,
        };
        Lane {
            _pool: Pool::start("sentinel-schedule", work, config.share, pace)
                .expect("spawn schedule lane"),
        }
    }
}

impl<N: Fn(&Notice) + Send + Sync + 'static> Work for Schedules<N> {
    type Item = schedule::Claim;

    fn key(claim: &schedule::Claim) -> (TenantId, RepoId) {
        (claim.schedule.tenant, claim.schedule.repo)
    }

    fn changes(&self) -> &Changes {
        self.store.changes()
    }

    fn next(&self, busy: Busy) -> Result<Next<schedule::Claim>, StoreError> {
        // A schedule is wall-clock work: its occurrences are UTC instants, not offsets from a process
        // that started at an arbitrary moment.
        let now = UnixMillis::now();
        let free = busy.free();
        let due = self.store.read(schedule::next_due)?;
        let items = if free == 0 || due.is_none_or(|due| due > now) {
            Vec::new()
        } else {
            let (claims, swept) = self.store.writer().write(move |tx| {
                schedule::claim_where(tx, now, free, |claims, tenant, repo| {
                    let mut busy = busy.clone();
                    for claim in claims {
                        busy.admit(claim.schedule.tenant, claim.schedule.repo);
                    }
                    busy.allows(tenant, repo)
                })
            })?;
            if let Some(error) = &swept.error
                && self.damage.tell()
            {
                self.failed(error);
            }
            claims
        };
        Ok(Next {
            items,
            again: false,
            due,
        })
    }

    fn run(&self, claim: schedule::Claim, _: &AtomicBool) -> Result<(), StoreError> {
        let resolved = catch_unwind(AssertUnwindSafe(|| {
            self.resolver.resolve_scheduled(&claim, UnixMillis::now())
        }));
        let (outcome, error) = match resolved {
            Ok(Ok(outcome)) => (outcome.describe(), outcome.into_detail()),
            // A transport or capacity fault leaves the claim for the reclaim to retry; anything else
            // would fail the same way every pass, so the occurrence records why instead.
            Ok(Err(e)) if retryable(&e) => ("store_unavailable".into(), Some(e.to_string())),
            Ok(Err(e)) => (self.refused(&claim), Some(e.to_string())),
            Err(_) => (
                "resolver_panicked".into(),
                Some("the resolver panicked".to_owned()),
            ),
        };
        (self.notice)(&Notice {
            repo: Some(claim.schedule.repo),
            at_ms: claim.at_ms,
            outcome,
            error,
        });
        Ok(())
    }

    fn failed(&self, error: &StoreError) {
        (self.notice)(&Notice {
            repo: None,
            at_ms: 0,
            outcome: "claim_failed".into(),
            error: Some(error.to_string()),
        });
    }
}

/// Whether a store error is a fault worth another pass, or a refusal this occurrence would hit
/// again: only transport and capacity faults are worth the retry.
fn retryable(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::Sqlite(_)
            | StoreError::Overloaded
            | StoreError::WriterUnavailable
            | StoreError::WriteAmbiguous
            | StoreError::WriterPanicked
            | StoreError::Io(_)
    )
}

impl<N> Schedules<N> {
    /// Record an occurrence whose dispatch the store refused outright, so the row says why it did not
    /// run rather than staying claimed until its attempts are spent.
    fn refused(&self, claim: &schedule::Claim) -> String {
        let (repo, at_ms) = (claim.schedule.repo, claim.at_ms);
        let settled = self.store.writer().write(move |tx| {
            schedule::settle(
                tx,
                repo,
                at_ms,
                schedule::State::Failed,
                Some("store_rejected"),
                UnixMillis::now(),
            )
        });
        if settled.is_err() {
            return "store_unavailable".into();
        }
        "failed:store_rejected".into()
    }
}
