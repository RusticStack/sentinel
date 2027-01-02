//! The order workers are offered jobs in.

use sentinel_core::{PoolId, WorkerId};
use sentinel_store::{dispatch, settings::PlacementOrder};

use crate::controller::Peer;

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
    pub(super) cpu_millis: i64,
    pub(super) memory_bytes: i64,
    pub(super) committed_millis: i64,
    pub(super) cache_bytes: i64,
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
pub(super) fn order_key(order: PlacementOrder, priority: i32, standing: Standing) -> OrderKey {
    (lead(order, priority), rank(standing))
}

/// Kinds of workers beyond which labels are not looked at: every kind is compared with every other.
const MAX_KINDS: usize = 64;

/// What [`tiers`] goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Kind<'a> {
    lead: i32,
    abilities: dispatch::Abilities<'a>,
    pool: PoolId,
}

/// In which tier each worker is offered jobs. The next tier begins when the one before takes no more. A worker that can do
/// more than another of its pool comes after it, or it would be full of jobs for which the other has room when one comes
/// that only it can run. What an operator has set goes before that: a worker never comes after one of lower priority.
///
/// A job waits for none of this, because every tier has its turn in the same pass.
pub(super) fn tiers(workers: &[Kind<'_>]) -> Vec<usize> {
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
pub(super) fn ranking(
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
pub(super) fn kind<'a>(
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

#[cfg(test)]
mod tests {
    use super::*;

    fn standing(cpu_millis: i64, committed_millis: i64, cache_bytes: i64) -> Standing {
        Standing {
            cpu_millis,
            memory_bytes: 8 << 30,
            committed_millis,
            cache_bytes,
        }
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
}
