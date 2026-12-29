//! Resolution does Git and HTTP work outside any transaction, so the writer is never held across network I/O.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use sentinel_core::{DeliveryId, RepoId, TenantId, UnixMillis};
use sentinel_store::{Changes, Error as StoreError, Store, intake};

use crate::{
    pool::{Busy, Next, Pace, Pool, Share, Waker, Work},
    resolve::{Outcome, Resolver},
};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Deliveries one writer transaction validates.
    pub batch: u16,
    pub share: Share,
    pub idle: Duration,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            batch: 64,
            share: Share::default(),
            idle: Duration::from_millis(250),
            min_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Settled {
    pub id: DeliveryId,
    pub outcome: String,
    /// What the outcome's reason leaves out: a compile error with its line, or the fault behind a retry.
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Batch {
    pub settled: Vec<Settled>,
    pub failed: usize,
    pub retried: usize,
    pub error: Option<String>,
}

pub struct Lane(Pool);

struct Intake<N> {
    store: Arc<Store>,
    resolver: Option<Arc<Resolver>>,
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
    batch: u16,
    notice: N,
}

impl Lane {
    pub fn start(
        store: Arc<Store>,
        resolver: Option<Arc<Resolver>>,
        wake: Option<Arc<dyn Fn() + Send + Sync>>,
        config: Config,
        notice: impl Fn(&Batch) + Send + Sync + 'static,
    ) -> Lane {
        let work = Intake {
            store,
            resolver,
            wake,
            batch: config.batch,
            notice,
        };
        let pace = Pace {
            idle: config.idle,
            min_backoff: config.min_backoff,
            max_backoff: config.max_backoff,
        };
        Lane(Pool::start("sentinel-intake", work, config.share, pace).expect("spawn intake lane"))
    }

    pub fn waker(&self) -> Waker {
        self.0.waker()
    }
}

impl<N: Fn(&Batch) + Send + Sync + 'static> Work for Intake<N> {
    type Item = intake::Delivery;

    fn key(delivery: &intake::Delivery) -> (TenantId, RepoId) {
        (delivery.tenant, delivery.repo)
    }

    fn changes(&self) -> &Changes {
        self.store.changes()
    }

    fn next(&self, mut busy: Busy) -> Result<Next<intake::Delivery>, StoreError> {
        let due = self.store.read(intake::next_due)?;
        if due.is_none_or(|due| due > UnixMillis::now()) {
            return Ok(Next {
                items: Vec::new(),
                again: false,
                due,
            });
        }
        let again = self.validate()?;
        let free = busy.free();
        let items = if self.resolver.is_none() || free == 0 {
            Vec::new()
        } else {
            self.store.read(|c| {
                let now = UnixMillis::now();
                intake::due_where(c, intake::State::Ready, now, free, |tenant, repo| {
                    busy.admit(tenant, repo)
                })
            })?
        };
        Ok(Next { items, again, due })
    }

    fn run(&self, delivery: intake::Delivery, _: &AtomicBool) -> Result<(), StoreError> {
        let Some(resolver) = &self.resolver else {
            return Ok(());
        };
        let resolved = catch_unwind(AssertUnwindSafe(|| {
            resolver.resolve(&delivery, UnixMillis::now())
        }));
        let outcome = match resolved {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => self.park(&delivery, "store_fault", error.to_string())?,
            // The hook has printed the panic itself; its payload may quote the file it was reading.
            Err(_) => self.park(
                &delivery,
                "resolver_panicked",
                "the resolver panicked".to_owned(),
            )?,
        };
        if matches!(outcome, Outcome::Dispatched { .. })
            && let Some(wake) = &self.wake
        {
            wake();
        }
        (self.notice)(&Batch {
            failed: usize::from(matches!(outcome, Outcome::Failed { .. })),
            retried: usize::from(matches!(outcome, Outcome::Retried { .. })),
            settled: vec![Settled {
                id: delivery.id,
                outcome: outcome.describe(),
                detail: outcome.into_detail(),
            }],
            error: None,
        });
        Ok(())
    }

    fn failed(&self, error: &StoreError) {
        (self.notice)(&Batch {
            error: Some(error.to_string()),
            ..Batch::default()
        });
    }
}

impl<N: Fn(&Batch)> Intake<N> {
    /// Settle a batch of pending deliveries, saying whether there were any. The writer, and the commit
    /// every change watcher wakes on, is taken only when one is due.
    fn validate(&self) -> Result<bool, StoreError> {
        let now = UnixMillis::now();
        if !self
            .store
            .read(move |c| intake::any_due(c, intake::State::Pending, now))?
        {
            return Ok(false);
        }
        let limit = self.batch;
        let settled = self
            .store
            .writer()
            .write(move |tx| intake::resolve_due(tx, UnixMillis::now(), limit))?;
        if settled.is_empty() {
            return Ok(false);
        }
        let mut batch = Batch::default();
        for (id, resolution) in settled {
            batch.failed += usize::from(matches!(resolution, intake::Resolution::Failed(_)));
            batch.settled.push(Settled {
                id,
                outcome: resolution.describe(),
                detail: None,
            });
        }
        (self.notice)(&batch);
        Ok(true)
    }

    fn park(
        &self,
        delivery: &intake::Delivery,
        reason: &'static str,
        detail: String,
    ) -> Result<Outcome, StoreError> {
        let parked = delivery.clone();
        let detail = Some(detail);
        match self.store.writer().write(move |tx| {
            let exhausted = intake::Resolution::Failed("resolution_attempts");
            intake::defer(tx, &parked, UnixMillis::now(), exhausted)
        }) {
            Ok(intake::Retry::Scheduled { .. }) => Ok(Outcome::Retried {
                reason,
                detail,
                pause: None,
            }),
            Ok(intake::Retry::Exhausted) => Ok(Outcome::Failed {
                reason: "resolution_attempts",
                detail,
            }),
            Err(StoreError::Conflict) => Ok(Outcome::Skipped),
            Err(e) => Err(e),
        }
    }
}
