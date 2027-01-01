//! Which worker is offered the next job, and which images a worker is told to fetch ahead.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use sentinel_core::{PoolId, UnixMillis, WorkerId};
use sentinel_protocol::negotiate::{MAX_PREFETCH_IMAGES, Profile};
use sentinel_store::{dispatch, settings::PlacementOrder};

use super::{Inner, Peer};
use crate::session::{self, Offer};

pub const PREFETCH_INTERVAL: Duration = Duration::from_millis(500);

const _: () = assert!(
    dispatch::MAX_PREFETCH_HINTS <= MAX_PREFETCH_IMAGES,
    "a hint must fit the wire bound"
);

/// The busy CPU time `Availability::load_ns` counts is measured over this window (the worker samples
/// `/proc/stat` for 100 ms), so `load_ns / LOAD_WINDOW_NS` is the number of busy cores.
const LOAD_WINDOW_NS: i64 = 100_000_000;
/// Placement ranks workers by when a reference job would finish on them: [`REFERENCE_JOB_MILLIS`] of CPU
/// and [`REFERENCE_WORK_NS`] of service with no contention. Only the ratios matter; neither is a claim
/// about real jobs.
const REFERENCE_JOB_MILLIS: i64 = 1_000;
const REFERENCE_WORK_NS: i128 = 10_000_000_000;
/// A host already fully used runs the reference job `1 / INTERFERENCE_DIVISOR` slower even before the
/// job oversubscribes it (memory bandwidth, disk and cache are shared).
const INTERFERENCE_DIVISOR: i64 = 16;
/// A warm cache of `CACHE_CREDIT_FULL_BYTES` or more is worth at most a tenth of the reference service
/// time. The credit is bounded on purpose: locality can offset a mild slowdown but never an
/// oversubscribed host, so cache affinity cannot strand work behind a saturated machine.
const CACHE_CREDIT_FULL_BYTES: i64 = 4 << 30;
const CACHE_CREDIT_MAX_NS: i128 = REFERENCE_WORK_NS / 10;

/// What the controller knows of one worker when it ranks it. `committed_millis` is the **host's**
/// commitment, not the identity's: the larger of what every connected identity on the host has been
/// offered and what the host measured busy (the two overlap, running attempts are inside the
/// measurement, so they are not added).
#[derive(Clone, Copy, Debug)]
pub(super) struct Standing {
    cpu_millis: i64,
    memory_bytes: i64,
    committed_millis: i64,
    cache_bytes: i64,
}

fn busy_millis(load_ns: i64) -> i64 {
    load_ns.max(0) / (LOAD_WINDOW_NS / 1_000)
}

/// Nanoseconds until the reference job would finish if it started on this worker now, less the bounded
/// credit for a warm cache. Processor sharing: once the host's commitment plus the job exceeds its
/// cores, every core's share falls with it. Lower is better.
fn expected_finish_ns(standing: Standing) -> i64 {
    let cpu = i128::from(standing.cpu_millis.max(1));
    let committed = i128::from(standing.committed_millis.max(0));
    let after = committed + i128::from(REFERENCE_JOB_MILLIS);
    let slowdown_ppm = (after * 1_000_000 / cpu).max(1_000_000);
    let busy_ppm = committed.min(cpu) * 1_000_000 / cpu;
    let factor_ppm = slowdown_ppm + busy_ppm / i128::from(INTERFERENCE_DIVISOR);
    let service = REFERENCE_WORK_NS * factor_ppm / 1_000_000;
    let warm = i128::from(standing.cache_bytes.clamp(0, CACHE_CREDIT_FULL_BYTES));
    let credit = CACHE_CREDIT_MAX_NS * warm / i128::from(CACHE_CREDIT_FULL_BYTES);
    i64::try_from(service - credit).unwrap_or(i64::MAX)
}

/// Earliest expected finish first; among equals the smaller worker (best fit keeps the larger one free
/// for work only it can hold), then the smaller memory.
fn rank(standing: Standing) -> (i64, i64, i64) {
    (
        expected_finish_ns(standing),
        standing.cpu_millis,
        standing.memory_bytes,
    )
}

/// The first thing that puts one worker ahead of the next in the order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderFactor {
    /// A higher operator priority (only under [`PlacementOrder::Priority`]).
    Priority,
    /// The next one can do more, and is kept for jobs that need that: see [`tiers`].
    Abilities,
    /// An earlier expected finish.
    ExpectedFinish,
    /// Equal finish: the smaller worker, which keeps the larger one free.
    BestFit,
    /// Everything equal: the worker identifier, so the order is deterministic.
    Identity,
}

impl OrderFactor {
    pub fn as_str(self) -> &'static str {
        match self {
            OrderFactor::Priority => "priority",
            OrderFactor::Abilities => "abilities",
            OrderFactor::ExpectedFinish => "expected_finish",
            OrderFactor::BestFit => "best_fit",
            OrderFactor::Identity => "identity",
        }
    }
}

/// One free worker as the next placement round orders it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ranked {
    pub worker: WorkerId,
    /// The priority the controller approved for the host (0 when it has none).
    pub priority: i32,
    pub expected_finish_ns: i64,
    /// Why this worker is ahead of the next one; `None` for the last.
    pub ahead_because: Option<OrderFactor>,
}

type OrderKey = (i32, (i64, i64, i64));

/// The (negated) priority under [`PlacementOrder::Priority`] and a constant under [`PlacementOrder::Fastest`].
fn lead(order: PlacementOrder, priority: i32) -> i32 {
    match order {
        PlacementOrder::Fastest => 0,
        PlacementOrder::Priority => priority.saturating_neg(),
    }
}

/// The sort key of one worker within its tier: what an operator has set, then the speed rank. Lower sorts first.
fn order_key(order: PlacementOrder, priority: i32, standing: Standing) -> OrderKey {
    (lead(order, priority), rank(standing))
}

/// Kinds of workers beyond which labels are not looked at: every kind is compared with every other.
const MAX_KINDS: usize = 64;

/// What [`tiers`] goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Kind<'a> {
    lead: i32,
    abilities: dispatch::Abilities<'a>,
    pool: PoolId,
}

/// In which tier each worker is offered jobs. The next tier begins when the one before takes no more. A worker that can do
/// more than another of its pool comes after it, or it would be full of jobs for which the other has room when one comes
/// that only it can run. What an operator has set goes before that: a worker never comes after one of lower priority.
///
/// A job waits for none of this, because every tier has its turn in the same pass.
fn tiers(workers: &[Kind<'_>]) -> Vec<usize> {
    // The usual fleet.
    if workers.array_windows().all(|[a, b]| a == b) {
        return vec![0; workers.len()];
    }
    let (kinds, of) = kinds(workers.iter().copied(), MAX_KINDS).unwrap_or_else(|| {
        let plain = workers.iter().map(|kind| Kind {
            abilities: kind.abilities.without_labels(),
            ..*kind
        });
        kinds(plain, usize::MAX).unwrap_or_default()
    });
    // Whoever has to come before a kind is before it here.
    let mut order: Vec<usize> = (0..kinds.len()).collect();
    order.sort_unstable_by_key(|&i| (kinds[i].lead, kinds[i].abilities.count()));
    let mut tier = vec![0; kinds.len()];
    for (done, &i) in order.iter().enumerate() {
        let kind = &kinds[i];
        let after = order[..done].iter().filter_map(|&b| {
            let before = &kinds[b];
            if before.pool != kind.pool {
                None
            } else if kind.abilities.outdo(before.abilities) {
                Some(tier[b] + 1)
            } else {
                (before.lead < kind.lead).then_some(tier[b])
            }
        });
        tier[i] = after.max().unwrap_or(0);
    }
    of.into_iter().map(|kind| tier[kind]).collect()
}

/// The different ones, and which of them each worker is; `None` when there are more than `most`.
fn kinds<'a>(
    workers: impl Iterator<Item = Kind<'a>>,
    most: usize,
) -> Option<(Vec<Kind<'a>>, Vec<usize>)> {
    let mut kinds: Vec<Kind<'a>> = Vec::new();
    let mut of = Vec::with_capacity(workers.size_hint().0);
    for worker in workers {
        let at = kinds.iter().position(|kind| *kind == worker);
        of.push(at.unwrap_or(kinds.len()));
        if at.is_none() {
            if kinds.len() == most {
                return None;
            }
            kinds.push(worker);
        }
    }
    Some((kinds, of))
}

fn ahead_because(
    (tier, ahead): (usize, OrderKey),
    (next, behind): (usize, OrderKey),
) -> OrderFactor {
    if ahead.0 < behind.0 {
        OrderFactor::Priority
    } else if tier != next {
        OrderFactor::Abilities
    } else if (ahead.1).0 != (behind.1).0 {
        OrderFactor::ExpectedFinish
    } else if ((ahead.1).1, (ahead.1).2) != ((behind.1).1, (behind.1).2) {
        OrderFactor::BestFit
    } else {
        OrderFactor::Identity
    }
}

/// The order the next round uses, with the reason each worker is ahead of the next. The placement
/// pass goes by the same [`tiers`] and sorts by the same [`order_key`], so this is the order, not a description of it.
/// `tiers` has one for each entry, or is empty when there is only one.
fn ranking(
    order: PlacementOrder,
    entries: &[(WorkerId, i32, Standing)],
    tiers: &[usize],
) -> Vec<Ranked> {
    let mut keyed: Vec<((usize, OrderKey), WorkerId, i32)> = entries
        .iter()
        .enumerate()
        .map(|(i, (w, priority, standing))| {
            let tier = tiers.get(i).copied().unwrap_or(0);
            (
                (tier, order_key(order, *priority, *standing)),
                *w,
                *priority,
            )
        })
        .collect();
    keyed.sort_unstable_by_key(|(key, worker, _)| (*key, *worker));
    (0..keyed.len())
        .map(|i| Ranked {
            worker: keyed[i].1,
            priority: keyed[i].2,
            expected_finish_ns: ((keyed[i].0.1).1).0,
            ahead_because: keyed
                .get(i + 1)
                .map(|next| ahead_because(keyed[i].0, next.0)),
        })
        .collect()
}

/// A worker the store has not listed yet has stated nothing that could put it behind another.
fn kind<'a>(
    peer: &Peer,
    approved: Option<&'a dispatch::Approved>,
    order: PlacementOrder,
) -> Kind<'a> {
    Kind {
        pool: peer.pool,
        lead: lead(order, approved.map_or(0, |a| a.priority)),
        abilities: approved.map_or(
            dispatch::Abilities::new(0, &[]),
            dispatch::Approved::abilities,
        ),
    }
}

/// The size the controller offers a worker: the store's effective size (the report under the approved
/// ceilings), not the size its hello claimed. A worker the store has not listed yet keeps its hello.
fn effective_size(peer: &Peer, approved: Option<&dispatch::Approved>) -> dispatch::Capacity {
    match approved {
        Some(a) => dispatch::Capacity {
            cpu_millis: a.size.cpu_millis,
            memory_bytes: a.size.memory_bytes,
            disk_bytes: a.size.disk_bytes,
        },
        None => peer.size(),
    }
}

/// Per machine: the CPU its identities hold and the busy cores the machine measured. Identities are
/// grouped by machine over the whole fleet, busy sessions included: their attempts and their
/// measurements are still the host's.
fn host_commitments(
    fleet: &[(WorkerId, Arc<Peer>)],
    hosts: &HashMap<WorkerId, [u8; 16]>,
    held: &HashMap<WorkerId, i64>,
) -> (HashMap<[u8; 16], i64>, HashMap<[u8; 16], i64>) {
    let mut host_held: HashMap<[u8; 16], i64> = HashMap::new();
    let mut host_busy: HashMap<[u8; 16], i64> = HashMap::new();
    for (worker, peer) in fleet {
        let host = hosts[worker];
        *host_held.entry(host).or_default() += held.get(worker).copied().unwrap_or(0);
        let busy = host_busy.entry(host).or_default();
        *busy = (*busy).max(busy_millis(peer.load_ns.load(Ordering::Relaxed)));
    }
    (host_held, host_busy)
}

/// The machine key placement groups identities by: the reported host, or the worker itself when it
/// reported none (each such identity is accounted alone, as the store does).
fn host_key(worker: WorkerId, host: Option<[u8; 16]>) -> [u8; 16] {
    host.unwrap_or(*worker.as_bytes())
}

impl Peer {
    fn host(&self) -> Option<[u8; 16]> {
        *self.host.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether the next placement round may rank this session. Everything placement reads about a
    /// machine — which identities share it, how busy it measured, what cache it holds — is stated in
    /// its profile, so a session that has not sent one yet would be ranked as an idle machine of its own, and a
    /// second identity on that machine would take work in the same round. A worker sends its profile once it has
    /// read its welcome, so this is also what the other pushes wait for: none may overtake the welcome.
    pub(super) fn ranked(&self) -> bool {
        self.profiled.load(Ordering::Acquire)
    }
}

struct Reach {
    pools: Vec<PoolReach>,
}

struct PoolReach {
    pool: PoolId,
    workers: usize,
    cpu: (i64, usize, i64),
    memory: (i64, usize, i64),
    disk: (i64, usize, i64),
}

fn top_two(top: &mut (i64, usize, i64), value: i64, index: usize) {
    if value > top.0 {
        *top = (value, index, top.0);
    } else if value > top.2 {
        top.2 = value;
    }
}

fn other_than(top: (i64, usize, i64), index: usize) -> i64 {
    if top.1 == index { top.2 } else { top.0 }
}

impl Peer {
    pub(super) fn stated(&self) -> std::sync::MutexGuard<'_, Option<Profile>> {
        self.stated.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn unstated(
        &self,
    ) -> std::sync::MutexGuard<'_, Option<(Profile, session::Capacity)>> {
        self.unstated.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn size(&self) -> dispatch::Capacity {
        dispatch::Capacity {
            cpu_millis: self.cpu_millis,
            memory_bytes: self.memory_bytes,
            disk_bytes: self.disk_bytes.load(Ordering::Relaxed),
        }
    }
}

impl Reach {
    fn of(sizes: impl IntoIterator<Item = (PoolId, dispatch::Capacity)>) -> Reach {
        let mut pools: Vec<PoolReach> = Vec::new();
        for (index, (pool, size)) in sizes.into_iter().enumerate() {
            let at = match pools.iter().position(|r| r.pool == pool) {
                Some(at) => at,
                None => {
                    pools.push(PoolReach {
                        pool,
                        workers: 0,
                        cpu: (i64::MIN, usize::MAX, i64::MIN),
                        memory: (i64::MIN, usize::MAX, i64::MIN),
                        disk: (i64::MIN, usize::MAX, i64::MIN),
                    });
                    pools.len() - 1
                }
            };
            let r = &mut pools[at];
            r.workers += 1;
            top_two(&mut r.cpu, size.cpu_millis, index);
            top_two(&mut r.memory, size.memory_bytes, index);
            top_two(&mut r.disk, size.disk_bytes, index);
        }
        Reach { pools }
    }

    fn elsewhere(&self, index: usize, pool: PoolId) -> Option<dispatch::Capacity> {
        let r = self.pools.iter().find(|r| r.pool == pool)?;
        (r.workers > 1).then(|| dispatch::Capacity {
            cpu_millis: other_than(r.cpu, index),
            memory_bytes: other_than(r.memory, index),
            disk_bytes: other_than(r.disk, index),
        })
    }
}

impl Inner {
    /// Returns whether every worker has the hints of now.
    pub(super) fn prefetch_pass(&self) -> bool {
        let peers: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, p)| p.ranked())
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        if peers.is_empty() {
            return true;
        }
        {
            let mut at = self.prefetch_at.lock().unwrap_or_else(|p| p.into_inner());
            if at.is_some_and(|at| at.elapsed() < PREFETCH_INTERVAL) {
                return false;
            }
            *at = Some(Instant::now());
        }
        let workers: Vec<WorkerId> = peers.iter().map(|(w, _)| *w).collect();
        let hints = match self
            .store
            .read(move |c| dispatch::prefetch_hints(c, &workers))
        {
            Ok(hints) => hints,
            Err(e) => {
                self.failed(true, "prefetch", &e);
                return false;
            }
        };
        let mut told = true;
        for ((_, images), (_, peer)) in hints.into_iter().zip(&peers) {
            // The names of other people's images are not for such a machine to hold when no job needs them.
            if *peer.exposed_sent.lock().unwrap_or_else(|p| p.into_inner()) == Some(true) {
                continue;
            }
            let mut sent = peer.prefetch_sent.lock().unwrap_or_else(|p| p.into_inner());
            if sent.as_ref() == Some(&images) {
                continue;
            }
            if session::prefetch(&peer.sender, &images).is_ok() {
                self.stats.prefetch_hints.fetch_add(1, Ordering::Relaxed);
                *sent = Some(images);
            } else {
                told = false;
            }
        }
        told
    }

    pub(super) fn placement_order(&self) -> PlacementOrder {
        self.store.settings().placement_order
    }

    /// The order the next placement round would use, from the same inputs and the same sort key as
    /// the pass, with the reason each free worker is ahead of the next. Read-only.
    pub(super) fn placement_ranking(&self) -> Vec<Ranked> {
        let fleet: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        let (held, approved) = match (
            self.store.read(dispatch::held_by_worker),
            self.store.read(dispatch::approved_by_worker),
        ) {
            (Ok(held), Ok(approved)) => (held, approved),
            _ => return Vec::new(),
        };
        let hosts: HashMap<WorkerId, [u8; 16]> = fleet
            .iter()
            .map(|(w, p)| (*w, host_key(*w, p.host())))
            .collect();
        let (host_held, host_busy) = host_commitments(&fleet, &hosts, &held);
        let order = self.placement_order();
        // Looked at once: a session can state its profile meanwhile.
        let (kinds, entries): (Vec<Kind<'_>>, Vec<(WorkerId, i32, Standing)>) = fleet
            .iter()
            .filter(|(_, p)| p.ranked())
            .map(|(w, p)| {
                let size = effective_size(p, approved.get(w));
                let host = hosts[w];
                let standing = Standing {
                    cpu_millis: size.cpu_millis,
                    memory_bytes: size.memory_bytes,
                    committed_millis: host_held
                        .get(&host)
                        .copied()
                        .unwrap_or(0)
                        .max(host_busy.get(&host).copied().unwrap_or(0)),
                    cache_bytes: p.cache_bytes.load(Ordering::Relaxed),
                };
                let priority = approved.get(w).map_or(0, |a| a.priority);
                (kind(p, approved.get(w), order), (*w, priority, standing))
            })
            .unzip();
        ranking(order, &entries, &tiers(&kinds))
    }

    pub(super) fn placement_pass(&self) {
        // A job whose output cannot be stored would only use capacity to find that out.
        if !self.objects.admission().is_none_or(|a| a.is_open()) {
            return;
        }
        let fleet: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        // The candidates are the whole fleet that has stated what placement ranks, never the workers
        // an instant's sender check happened to pass: a snapshot that drops the session which is mid
        // frame offers its job to the next-ranked host instead, and, because a lease is not moved
        // once it is taken, the worker it dropped gets nothing for the rest of the round and the
        // burst it should have shared stays on one machine. A sender that is busy for the moment is
        // waited on by [`session::offer`], which bounds the wait.
        let mut peers: Vec<(WorkerId, Arc<Peer>)> = fleet
            .iter()
            .filter(|(_, p)| p.ranked() && !p.declined.load(Ordering::Acquire))
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        if peers.is_empty() {
            return;
        }
        match self.store.read(dispatch::any_ready) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => return self.failed(true, "ready", &e),
        }
        let mut held = match self.store.read(dispatch::held_by_worker) {
            Ok(held) => held,
            Err(e) => return self.failed(true, "held", &e),
        };
        // The effective size and the approved priority come from the store on every pass, so a
        // ceiling lowered or a priority changed after a worker connected is used at once.
        let approved = match self.store.read(dispatch::approved_by_worker) {
            Ok(approved) => approved,
            Err(e) => return self.failed(true, "approved", &e),
        };
        peers.sort_unstable_by_key(|(worker, p)| {
            let size = effective_size(p, approved.get(worker));
            (size.cpu_millis, size.memory_bytes, *worker)
        });
        let sizes: Vec<dispatch::Capacity> = peers
            .iter()
            .map(|(w, p)| effective_size(p, approved.get(w)))
            .collect();
        let priorities: Vec<i32> = peers
            .iter()
            .map(|(w, _)| approved.get(w).map_or(0, |a| a.priority))
            .collect();
        let order = self.placement_order();
        let reach = Reach::of(
            peers
                .iter()
                .zip(&sizes)
                .map(|((_, p), size)| (p.pool, *size)),
        );
        let hosts: HashMap<WorkerId, [u8; 16]> = fleet
            .iter()
            .map(|(w, p)| (*w, host_key(*w, p.host())))
            .collect();
        let host_of: Vec<[u8; 16]> = peers.iter().map(|(w, _)| hosts[w]).collect();
        let kinds: Vec<Kind<'_>> = peers
            .iter()
            .map(|(w, p)| kind(p, approved.get(w), order))
            .collect();
        let tiers = tiers(&kinds);
        let mut tier = 0;
        let last = tiers.iter().copied().max().unwrap_or(0);
        let in_tier = |tier| (0..peers.len()).filter(|&i| tiers[i] == tier).collect();
        let mut active: Vec<usize> = in_tier(tier);
        let mut rounds = 0;
        loop {
            if active.is_empty() || rounds == dispatch::MAX_HELD_ATTEMPTS {
                if tier == last {
                    return;
                }
                tier += 1;
                rounds = 0;
                active = in_tier(tier);
                continue;
            }
            rounds += 1;
            let (host_held, host_busy) = host_commitments(&fleet, &hosts, &held);
            active.sort_by_cached_key(|&i| {
                let (worker, peer) = &peers[i];
                let host = host_of[i];
                (
                    order_key(
                        order,
                        priorities[i],
                        Standing {
                            cpu_millis: sizes[i].cpu_millis,
                            memory_bytes: sizes[i].memory_bytes,
                            committed_millis: host_held
                                .get(&host)
                                .copied()
                                .unwrap_or(0)
                                .max(host_busy.get(&host).copied().unwrap_or(0)),
                            cache_bytes: peer.cache_bytes.load(Ordering::Relaxed),
                        },
                    ),
                    *worker,
                )
            });
            // One identity per machine per round: the next placement on a host is ranked again
            // against what this round just committed, so several identities on one host cannot
            // each take a job from the same stale view and oversubscribe it.
            let mut taken: HashSet<[u8; 16]> = HashSet::new();
            let round: Vec<(usize, WorkerId, PoolId, Option<dispatch::Capacity>)> = active
                .iter()
                .copied()
                .filter(|&i| taken.insert(host_of[i]))
                .map(|i| {
                    (
                        i,
                        peers[i].0,
                        peers[i].1.pool,
                        reach.elsewhere(i, peers[i].1.pool),
                    )
                })
                .collect();
            let now = UnixMillis::steady();
            let placed: Vec<(usize, Option<dispatch::Offer>)> = {
                let batch = round.clone();
                match self.write_store(move |tx| {
                    let mut placed = Vec::with_capacity(batch.len());
                    for (i, worker, pool, elsewhere) in batch {
                        let offer = dispatch::place_in_fleet(
                            tx,
                            worker,
                            pool,
                            elsewhere,
                            dispatch::DEFAULT_LEASE_MS,
                            now,
                        )?;
                        placed.push((i, offer));
                    }
                    Ok(placed)
                }) {
                    Ok(placed) => placed,
                    Err(e) => {
                        self.failed(true, "round", &e);
                        round
                            .into_iter()
                            .map(|(i, worker, pool, elsewhere)| {
                                let offer = self
                                    .write_store(move |tx| {
                                        dispatch::place_in_fleet(
                                            tx,
                                            worker,
                                            pool,
                                            elsewhere,
                                            dispatch::DEFAULT_LEASE_MS,
                                            now,
                                        )
                                    })
                                    .unwrap_or_else(|e| {
                                        self.failed(true, "place", &e);
                                        None
                                    });
                                (i, offer)
                            })
                            .collect()
                    }
                }
            };
            let mut done: Vec<usize> = Vec::new();
            for (i, offer) in placed {
                let Some(placed) = offer else {
                    done.push(i);
                    continue;
                };
                let (worker, peer) = &peers[i];
                let offer = Offer {
                    attempt: placed.attempt,
                    tenant: placed.tenant,
                    run: placed.run,
                    job: placed.job,
                    fence: placed.fence,
                    lease_until: placed.lease_until,
                    cpu_millis: placed.cpu_millis as u64,
                    memory_bytes: placed.memory_bytes as u64,
                    image_digest: placed.image.digest,
                    image_platform: placed.image.platform,
                    job_index: placed.job_index,
                };
                if let Err(sent) = session::offer(&peer.sender, &offer) {
                    let busy = session::is_busy(&sent);
                    let attempt = offer.attempt;
                    match self
                        .write_store(move |tx| dispatch::lapse(tx, attempt, UnixMillis::steady()))
                    {
                        Ok(()) => {}
                        Err(e) if Self::benign(&e) => {}
                        Err(e) => self.failed(false, "lapse", &e),
                    }
                    if !busy {
                        peer.sender.close();
                    }
                    done.push(i);
                    continue;
                }
                self.stats.offers.fetch_add(1, Ordering::Relaxed);
                *held.entry(*worker).or_insert(0) += placed.cpu_millis;
            }
            active.retain(|i| !done.contains(i));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size(cpu_millis: i64, memory_bytes: i64, disk_bytes: i64) -> dispatch::Capacity {
        dispatch::Capacity {
            cpu_millis,
            memory_bytes,
            disk_bytes,
        }
    }

    #[test]
    fn reach_is_what_every_other_worker_of_the_pool_can_hold() {
        let (pool, other) = (PoolId::new(), PoolId::new());
        let reach = Reach::of([
            (pool, size(2_500, 2, 64)),
            (pool, size(5_000, 8, i64::MAX)),
            (other, size(64_000, 64, 64)),
            (pool, size(7_000, 16, 256)),
        ]);
        assert_eq!(reach.elsewhere(3, pool), Some(size(5_000, 8, i64::MAX)));
        assert_eq!(reach.elsewhere(0, pool), Some(size(7_000, 16, i64::MAX)));
        assert_eq!(reach.elsewhere(1, pool), Some(size(7_000, 16, 256)));
        assert_eq!(reach.elsewhere(2, other), None);
    }

    fn standing(cpu_millis: i64, committed_millis: i64, cache_bytes: i64) -> Standing {
        Standing {
            cpu_millis,
            memory_bytes: 8 << 30,
            committed_millis,
            cache_bytes,
        }
    }

    #[test]
    fn measured_load_is_busy_cores_over_the_sampling_window() {
        assert_eq!(busy_millis(0), 0);
        assert_eq!(busy_millis(100_000_000), 1_000);
        assert_eq!(busy_millis(800_000_000), 8_000);
        assert_eq!(busy_millis(-5), 0);
    }

    #[test]
    fn the_sweep_ranks_workers_by_expected_finish() {
        let idle = standing(8_000, 0, 0);
        // A host with spare cores is slowed only by sharing; the idle one finishes first.
        assert!(rank(idle) < rank(standing(8_000, 4_000, 0)));
        // The same absolute commitment hurts the smaller host more.
        assert!(rank(standing(16_000, 8_000, 0)) < rank(standing(8_000, 8_000, 0)));
        // At equal finish the smaller worker goes first, keeping the larger one free.
        assert!(rank(standing(2_500, 0, 0)) < rank(idle));
        let mut bigger_memory = idle;
        bigger_memory.memory_bytes += 1;
        assert!(rank(idle) < rank(bigger_memory));
    }

    #[test]
    fn a_warm_cache_offsets_sharing_but_never_an_oversubscribed_host() {
        let idle = standing(8_000, 0, 0);
        // Warm and half busy still finishes before cold and idle...
        assert!(rank(standing(8_000, 4_000, 4 << 30)) < rank(idle));
        // ...and so does warm and full to the last core, since the job still gets a core of its own...
        assert!(rank(standing(8_000, 7_000, 4 << 30)) < rank(idle));
        // ...but once the job would oversubscribe the host, no amount of cache wins.
        assert!(rank(idle) < rank(standing(8_000, 8_000, 1 << 50)));
        assert!(rank(idle) < rank(standing(8_000, 20_000, 1 << 50)));
        // The credit is bounded by the warm size and saturates.
        assert!(rank(standing(8_000, 0, 1 << 30)) < rank(idle));
        assert!(rank(standing(8_000, 0, 4 << 30)) < rank(standing(8_000, 0, 1 << 30)));
        assert_eq!(
            expected_finish_ns(standing(8_000, 0, 4 << 30)),
            expected_finish_ns(standing(8_000, 0, i64::MAX))
        );
    }

    /// A valid identifier whose order is `n`'s.
    fn wrk(n: u8) -> WorkerId {
        let mut bytes = [0u8; 16];
        bytes[0] = n;
        bytes[6] = 0x40;
        bytes[8] = 0x80;
        WorkerId::from_bytes(bytes).unwrap()
    }

    fn order_of(order: PlacementOrder, entries: &[(WorkerId, i32, Standing)]) -> Vec<WorkerId> {
        ranking(order, entries, &[])
            .into_iter()
            .map(|r| r.worker)
            .collect()
    }

    #[test]
    fn the_default_order_ignores_priority() {
        let idle = standing(8_000, 0, 0);
        let busy = standing(8_000, 4_000, 0);
        let entries = [(wrk(1), 100, busy), (wrk(2), -100, idle)];
        assert_eq!(
            order_of(PlacementOrder::Fastest, &entries),
            vec![wrk(2), wrk(1)],
            "the fastest eligible host goes first however it is ranked by the operator"
        );
        let ranked = ranking(PlacementOrder::Fastest, &entries, &[]);
        assert_eq!(ranked[0].ahead_because, Some(OrderFactor::ExpectedFinish));
        assert_eq!(ranked[1].ahead_because, None);
    }

    #[test]
    fn priority_overrides_speed_and_falls_back_to_speed_within_a_priority() {
        let idle = standing(8_000, 0, 0);
        let busy = standing(8_000, 4_000, 0);
        let entries = [
            (wrk(1), 0, idle),
            (wrk(2), 10, busy),
            (wrk(3), 10, idle),
            (wrk(4), -5, idle),
        ];
        let ranked = ranking(PlacementOrder::Priority, &entries, &[]);
        assert_eq!(
            ranked.iter().map(|r| r.worker).collect::<Vec<_>>(),
            vec![wrk(3), wrk(2), wrk(1), wrk(4)]
        );
        assert_eq!(
            ranked.iter().map(|r| r.ahead_because).collect::<Vec<_>>(),
            vec![
                Some(OrderFactor::ExpectedFinish),
                Some(OrderFactor::Priority),
                Some(OrderFactor::Priority),
                None
            ],
            "the busy priority-10 host is ahead of the idle neutral one because of priority, not speed"
        );
        assert_eq!(ranked[1].priority, 10);
        assert!(ranked[1].expected_finish_ns > ranked[2].expected_finish_ns);
    }

    #[test]
    fn equal_priority_and_finish_go_to_the_smaller_worker_then_the_identifier() {
        let small = standing(2_500, 0, 0);
        let large = standing(8_000, 0, 0);
        let order = PlacementOrder::Priority;
        // The smaller worker is first among equals, whatever the input order.
        for entries in [
            [(wrk(1), 7, large), (wrk(2), 7, small)],
            [(wrk(2), 7, small), (wrk(1), 7, large)],
        ] {
            let ranked = ranking(order, &entries, &[]);
            assert_eq!(ranked[0].worker, wrk(2));
            assert_eq!(ranked[0].ahead_because, Some(OrderFactor::BestFit));
        }
        let twins = [(wrk(9), 7, small), (wrk(3), 7, small)];
        let ranked = ranking(order, &twins, &[]);
        assert_eq!(ranked[0].worker, wrk(3));
        assert_eq!(ranked[0].ahead_because, Some(OrderFactor::Identity));
    }

    #[test]
    fn the_priority_bounds_order_without_overflow() {
        let idle = standing(8_000, 0, 0);
        let entries = [
            (wrk(1), -100, idle),
            (wrk(2), 100, idle),
            (wrk(3), i32::MIN, idle),
        ];
        assert_eq!(
            order_of(PlacementOrder::Priority, &entries),
            vec![wrk(2), wrk(1), wrk(3)]
        );
    }

    #[test]
    fn extreme_inputs_rank_without_overflow() {
        let huge = standing(i64::MAX, i64::MAX, i64::MAX);
        let tiny = standing(0, i64::MAX, i64::MIN);
        assert!(expected_finish_ns(huge) > 0);
        assert_eq!(expected_finish_ns(tiny), i64::MAX);
        assert!(rank(huge) < rank(tiny));
    }

    /// The ordering step of one placement round (the sort key of every free worker, then the sort) at
    /// the fleet size of `tests/fleet_sessions.rs`. Ignored because it measures time.
    #[test]
    #[ignore = "ordering cost: cargo test --release -p sentinel-link --lib ranking_cost -- --ignored --nocapture"]
    fn ranking_cost_stays_microseconds_for_a_hundred_and_a_thousand_workers() {
        for (workers, bound_us) in [(100usize, 40u128), (1_000, 500)] {
            let entries: Vec<(WorkerId, i32, Standing)> = (0..workers)
                .map(|i| {
                    let n = i as i64;
                    let key = u32::try_from(i).unwrap().to_be_bytes();
                    let mut bytes = [0u8; 16];
                    bytes[..4].copy_from_slice(&key);
                    bytes[6] = 0x40;
                    bytes[8] = 0x80;
                    (
                        WorkerId::from_bytes(bytes).unwrap(),
                        i32::try_from(i % 7).unwrap() - 3,
                        standing(2_000 + (n % 5) * 2_000, (n % 9) * 500, (n % 4) * (1 << 30)),
                    )
                })
                .collect();
            let pool = PoolId::new();
            for order in [PlacementOrder::Fastest, PlacementOrder::Priority] {
                let kinds: Vec<Kind<'_>> = (entries.iter().enumerate())
                    .map(|(i, (_, priority, _))| Kind {
                        pool,
                        lead: lead(order, *priority),
                        abilities: dispatch::Abilities::new(
                            1 << 10 | (i as i64 % 3) << 7,
                            [&b""[..], b"gpu"][i % 2],
                        ),
                    })
                    .collect();
                let rounds = 200u32;
                let tier_of = tiers(&kinds);
                let start = std::time::Instant::now();
                for _ in 0..rounds {
                    std::hint::black_box(ranking(order, std::hint::black_box(&entries), &tier_of));
                }
                let per_round = start.elapsed() / rounds;
                let start = std::time::Instant::now();
                for _ in 0..rounds {
                    std::hint::black_box(tiers(std::hint::black_box(&kinds)));
                }
                let of_tiers = start.elapsed() / rounds;
                println!(
                    "ranking_cost workers={workers} order={} per_round_ns={} of_tiers_ns={}",
                    order.as_str(),
                    per_round.as_nanos(),
                    of_tiers.as_nanos()
                );
                assert!(
                    per_round.as_micros() < bound_us,
                    "ordering {workers} workers took {per_round:?} per round"
                );
                // Once for all rounds of a pass.
                assert!(of_tiers.as_micros() < 4 * bound_us, "{of_tiers:?}");
            }
        }
    }

    fn bits(all: &[sentinel_protocol::negotiate::Capabilities]) -> i64 {
        all.iter().fold(0, |bits, c| bits | c.0) as i64
    }

    #[test]
    fn a_worker_that_can_do_more_comes_after_those_of_its_pool_that_can_do_less() {
        use sentinel_protocol::negotiate::Capabilities as C;
        let pool = PoolId::new();
        let linux = bits(&[C::OS_LINUX, C::ISOLATION_CONTAINER]);
        let microvm = linux | bits(&[C::ISOLATION_MICROVM, C::MICROVM_DEFAULT]);
        let windows = microvm | bits(&[C::OS_WINDOWS]);
        let of = |pool, lead, capabilities, labels| Kind {
            pool,
            lead,
            abilities: dispatch::Abilities::new(capabilities, labels),
        };
        let plain = of(pool, 0, linux, b"");
        assert_eq!(tiers(&[]), [0; 0]);
        assert_eq!(tiers(&[plain, plain]), [0, 0]);
        assert_eq!(
            tiers(&[of(pool, 0, windows, b""), plain, of(pool, 0, microvm, b"")]),
            [2, 0, 1]
        );
        // Labels: one more, another, and one that does not make up for a system.
        assert_eq!(
            tiers(&[
                of(pool, 0, linux, b"gpu\nssd"),
                of(pool, 0, linux, b"ssd"),
                of(pool, 0, linux, b"zfs"),
                of(pool, 0, windows, b""),
            ]),
            [1, 0, 0, 2]
        );
        // What a machine does for a job that asks for nothing is no ability.
        let defaults = linux | bits(&[C::MICROVM_DEFAULT]);
        assert_eq!(tiers(&[plain, of(pool, 0, defaults, b"")]), [0, 0]);
        // Another pool's worker takes none of its jobs.
        assert_eq!(
            tiers(&[of(pool, 0, windows, b""), of(PoolId::new(), 0, linux, b"")]),
            [0, 0]
        );
    }

    #[test]
    fn an_operators_priority_goes_before_what_workers_can_do() {
        use sentinel_protocol::negotiate::Capabilities as C;
        let pool = PoolId::new();
        let linux = bits(&[C::OS_LINUX]);
        let windows = bits(&[C::OS_LINUX, C::OS_WINDOWS]);
        let engine = windows | bits(&[C::DOCKER]);
        let of = |priority, capabilities| Kind {
            pool,
            lead: lead(PlacementOrder::Priority, priority),
            abilities: dispatch::Abilities::new(capabilities, &[]),
        };
        assert_eq!(tiers(&[of(10, windows), of(0, linux)]), [0, 0]);
        assert_eq!(tiers(&[of(0, windows), of(0, linux)]), [1, 0]);
        // The last one could go first but for its priority.
        let kinds = [of(10, windows), of(5, engine), of(-5, linux)];
        let tiers = tiers(&kinds);
        assert_eq!(tiers, [0, 1, 1]);
        let idle = standing(8_000, 0, 0);
        let entries = [(wrk(1), 10, idle), (wrk(2), 5, idle), (wrk(3), -5, idle)];
        let ranked = ranking(PlacementOrder::Priority, &entries, &tiers);
        let order: Vec<WorkerId> = ranked.iter().map(|r| r.worker).collect();
        assert_eq!(order, [wrk(1), wrk(2), wrk(3)]);
        assert_eq!(ranked[0].ahead_because, Some(OrderFactor::Priority));
        assert_eq!(ranked[1].ahead_because, Some(OrderFactor::Priority));
    }

    #[test]
    fn in_a_fleet_of_many_kinds_labels_are_not_compared() {
        use sentinel_protocol::negotiate::Capabilities as C;
        let pool = PoolId::new();
        let labels: Vec<String> = (0..=MAX_KINDS).map(|n| format!("l{n:03}")).collect();
        let mut kinds: Vec<Kind<'_>> = labels
            .iter()
            .map(|label| Kind {
                pool,
                lead: 0,
                abilities: dispatch::Abilities::new(bits(&[C::OS_LINUX]), label.as_bytes()),
            })
            .collect();
        kinds.push(Kind {
            abilities: dispatch::Abilities::new(bits(&[C::OS_LINUX]), &[]),
            ..kinds[0]
        });
        kinds.push(Kind {
            abilities: dispatch::Abilities::new(bits(&[C::OS_LINUX, C::OS_WINDOWS]), &[]),
            ..kinds[0]
        });
        let tiers = tiers(&kinds);
        assert!(tiers[..=MAX_KINDS + 1].iter().all(|tier| *tier == 0));
        assert_eq!(tiers[MAX_KINDS + 2], 1);
    }

    #[test]
    fn equal_largest_workers_hold_nothing_exclusive() {
        let pool = PoolId::new();
        let reach = Reach::of([(pool, size(7_000, 16, 256)), (pool, size(7_000, 16, 256))]);
        assert_eq!(reach.elsewhere(0, pool), Some(size(7_000, 16, 256)));
        assert_eq!(reach.elsewhere(1, pool), Some(size(7_000, 16, 256)));
    }
}
