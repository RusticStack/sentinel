//! The publications in flight, and what they hold of each run's artifact budget. The lock never leaves this
//! module: settling a publication takes it, so a caller that could keep the guard could deadlock on itself.

use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{Arc, Mutex, MutexGuard},
};

use sentinel_core::{AttemptId, RunId};

use super::publishing::{InFlight, Publication};

#[derive(Default)]
struct State {
    in_flight: HashMap<AttemptId, (u64, Publication)>,
    runs: HashMap<RunId, u64>,
    /// The last grant given out: no two publications share one, so a frame or a connection that outlived its
    /// publication cannot touch the attempt's next.
    grants: u64,
}

#[derive(Default)]
pub(super) struct Publications(Mutex<State>);

impl Publications {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn get(&self, attempt: AttemptId, grant: u64) -> Option<Publication> {
        let state = self.state();
        let (current, publication) = state.in_flight.get(&attempt)?;
        (*current == grant).then(|| Arc::clone(publication))
    }

    /// Whatever the attempt is publishing now.
    pub(super) fn current(&self, attempt: AttemptId) -> Option<Publication> {
        let state = self.state();
        state.in_flight.get(&attempt).map(|(_, p)| Arc::clone(p))
    }

    pub(super) fn open(&self, attempt: AttemptId, publication: InFlight) -> u64 {
        let mut state = self.state();
        state.grants += 1;
        let grant = state.grants;
        let publication = InFlight {
            grant,
            ..publication
        };
        state
            .in_flight
            .insert(attempt, (grant, Arc::new(Mutex::new(publication))));
        grant
    }

    /// What the publications in flight hold of the run's budget.
    pub(super) fn charged(&self, run: RunId) -> u64 {
        self.state().runs.get(&run).copied().unwrap_or(0)
    }

    /// Charges `bytes` to the run unless they would take it past `limit`, `committed` included.
    pub(super) fn charge(&self, run: RunId, bytes: u64, committed: u64, limit: u64) -> bool {
        let mut state = self.state();
        let held = state
            .runs
            .get(&run)
            .copied()
            .unwrap_or(0)
            .saturating_add(bytes);
        let fits = committed.saturating_add(held) <= limit;
        if fits && bytes > 0 {
            state.runs.insert(run, held);
        }
        fits
    }

    pub(super) fn close(&self, attempt: AttemptId, grant: u64, run: RunId, charged: u64) {
        let mut state = self.state();
        if let Entry::Occupied(open) = state.in_flight.entry(attempt)
            && open.get().0 == grant
        {
            open.remove();
        }
        if let Entry::Occupied(mut held) = state.runs.entry(run) {
            *held.get_mut() = held.get().saturating_sub(charged);
            if *held.get() == 0 {
                held.remove();
            }
        }
    }
}
