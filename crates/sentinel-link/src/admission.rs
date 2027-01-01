//! How many connections may be in their handshake, by source address, before anything is known about them.
//!
//! A source that workers came from within [`KNOWN_TTL`] gets a larger share and may use the last quarter of the pool, so a
//! flood from strangers leaves room for a worker that reconnects. The store keeps those sources, so this also holds right
//! after a restart.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
};

pub const PENDING_PER_SOURCE: usize = 8;
pub const PENDING_PER_KNOWN_SOURCE: usize = 64;
pub const KNOWN_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const KNOWN_MAX: usize = 4096;
/// A known source is written to the store when first seen and then at most this often.
const KNOWN_PERSIST_EVERY: Duration = Duration::from_secs(60 * 60);

/// The key the store keeps a known source under.
pub fn source_bytes(ip: IpAddr) -> [u8; 16] {
    match source_key(ip) {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn source_from_bytes(bytes: [u8; 16]) -> IpAddr {
    source_key(IpAddr::V6(Ipv6Addr::from(bytes)))
}

/// IPv6 is counted per /64: the unit an attacker controls, so rotating low bits buys nothing.
pub fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut octets = v6.octets();
                octets[8..].fill(0);
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        },
        v4 => v4,
    }
}

#[derive(Default)]
pub struct Pending {
    book: Mutex<Book>,
}

#[derive(Default)]
struct Book {
    total: usize,
    by_source: HashMap<IpAddr, usize>,
    known: HashMap<IpAddr, Known>,
}

#[derive(Clone, Copy)]
struct Known {
    seen: Instant,
    persisted: Option<Instant>,
}

impl Pending {
    /// The last quarter of the pool is for sources a worker has authenticated from.
    pub fn enter(&self, ip: IpAddr, max_pending: usize, now: Instant) -> bool {
        let key = source_key(ip);
        let mut book = self.book.lock().unwrap_or_else(|p| p.into_inner());
        let known = book
            .known
            .get(&key)
            .is_some_and(|k| now.saturating_duration_since(k.seen) < KNOWN_TTL);
        let (ceiling, share) = if known {
            (max_pending, PENDING_PER_KNOWN_SOURCE)
        } else {
            (max_pending - max_pending / 4, PENDING_PER_SOURCE)
        };
        if book.total >= ceiling || book.by_source.get(&key).copied().unwrap_or(0) >= share {
            return false;
        }
        book.total += 1;
        *book.by_source.entry(key).or_insert(0) += 1;
        true
    }

    pub fn leave(&self, ip: IpAddr) {
        let key = source_key(ip);
        let mut book = self.book.lock().unwrap_or_else(|p| p.into_inner());
        book.total = book.total.saturating_sub(1);
        if let Some(count) = book.by_source.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                book.by_source.remove(&key);
            }
        }
    }

    /// Record that `ip` authenticated a worker. Returns the key to persist when the store should hear
    /// of it: at first sight, and again after `KNOWN_PERSIST_EVERY`.
    pub fn vouch(&self, ip: IpAddr, now: Instant) -> Option<[u8; 16]> {
        let key = source_key(ip);
        let mut book = self.book.lock().unwrap_or_else(|p| p.into_inner());
        if book.known.len() >= KNOWN_MAX && !book.known.contains_key(&key) {
            book.known
                .retain(|_, k| now.saturating_duration_since(k.seen) < KNOWN_TTL);
            if book.known.len() >= KNOWN_MAX {
                return None;
            }
        }
        let stale = book.known.get(&key).is_none_or(|k| {
            k.persisted
                .is_none_or(|at| now.saturating_duration_since(at) >= KNOWN_PERSIST_EVERY)
        });
        let persisted = if stale {
            Some(now)
        } else {
            book.known.get(&key).and_then(|k| k.persisted)
        };
        book.known.insert(
            key,
            Known {
                seen: now,
                persisted,
            },
        );
        stale.then(|| source_bytes(key))
    }

    /// Load sources stored by an earlier run: each `(key, age)` is how long ago it was last seen.
    pub fn restore(&self, sources: impl IntoIterator<Item = ([u8; 16], Duration)>, now: Instant) {
        let mut book = self.book.lock().unwrap_or_else(|p| p.into_inner());
        for (bytes, age) in sources {
            if book.known.len() >= KNOWN_MAX {
                break;
            }
            let ip = source_from_bytes(bytes);
            let Some(seen) = now.checked_sub(age).filter(|_| age < KNOWN_TTL) else {
                continue;
            };
            book.known.insert(
                ip,
                Known {
                    seen,
                    persisted: Some(seen),
                },
            );
        }
    }

    /// Sources currently vouched for (expired ones included until the next prune).
    pub fn known(&self) -> usize {
        self.book
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .known
            .len()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.book.lock().unwrap_or_else(|p| p.into_inner()).total
    }
}

/// Descriptors one session holds on the link: its socket and the clone its writer half uses.
pub const FDS_PER_SESSION: usize = 2;
/// Descriptors a session's attempt adds: an open log writer is two files. The store keeps at most
/// `MAX_OPEN_WRITERS` writers open and `MAX_SESSIONS` does not exceed it, so one pair per session bounds them all.
pub const LOG_FDS_PER_SESSION: usize = 2;
/// Descriptors outside any session: standard streams, the link and API listeners, the API's connection pool
/// (`sentinel_api::CONNECTIONS`), the database files, the object and log directories and a margin
/// for outbound sockets (GitHub, mail, S3, checks).
pub const FD_BASE: usize = 192;
/// Fewer sessions than this is not a controller worth starting: refuse with a message instead.
pub const MIN_SESSIONS: usize = 16;

/// The descriptors the controller needs to hold `sessions` sessions at once: the fixed base plus a share per session,
/// so the headroom follows the configured session limit instead of a constant.
pub const fn descriptors_for(sessions: usize) -> usize {
    FD_BASE + sessions * (FDS_PER_SESSION + LOG_FDS_PER_SESSION)
}

/// How many sessions a soft descriptor limit holds, at most `wanted`; the pure half of [`session_cap`].
pub fn sessions_within(soft: u64, wanted: usize) -> usize {
    let usable = usize::try_from(soft)
        .unwrap_or(usize::MAX)
        .saturating_sub(FD_BASE)
        / (FDS_PER_SESSION + LOG_FDS_PER_SESSION);
    usable.min(wanted)
}

/// The session cap for the process's current soft descriptor limit. This only reads the limit: raising it is the
/// service's one startup decision (it owns the process), never a side effect of constructing a controller. A limit that
/// cannot hold [`MIN_SESSIONS`] fails with the numbers an operator needs instead of shedding every worker at runtime.
pub fn session_cap(wanted: usize) -> crate::Result<usize> {
    let Some(soft) = soft_limit() else {
        return Ok(wanted);
    };
    let cap = sessions_within(soft, wanted);
    if cap < MIN_SESSIONS.min(wanted) {
        return Err(crate::Error::Descriptors(format!(
            "the soft open-files limit is {soft}, which holds {cap} worker sessions; at least {} are required, and {wanted} sessions need {} descriptors. Raise it (systemd: LimitNOFILE=, shell: ulimit -n) and restart",
            MIN_SESSIONS.min(wanted),
            descriptors_for(wanted),
        )));
    }
    Ok(cap)
}

/// The soft `RLIMIT_NOFILE`, `None` where it cannot be read or does not apply.
#[cfg(unix)]
#[allow(
    clippy::unnecessary_cast,
    reason = "`rlim_t` is 32 bits on 32-bit targets"
)]
pub fn soft_limit() -> Option<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, writable `rlimit` for the whole call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return None;
    }
    Some(if limit.rlim_cur == libc::RLIM_INFINITY {
        u64::MAX
    } else {
        limit.rlim_cur as u64
    })
}

#[cfg(not(unix))]
pub fn soft_limit() -> Option<u64> {
    None
}

pub fn accept_backoff(failures: u32) -> Duration {
    Duration::from_millis(10u64 << failures.min(5)).min(Duration::from_millis(250))
}

pub fn accept_error_is_peer_local(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted};
    matches!(
        error.kind(),
        ConnectionAborted | ConnectionReset | Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    #[test]
    fn the_descriptor_headroom_follows_the_session_limit() {
        assert_eq!(descriptors_for(0), FD_BASE);
        assert_eq!(descriptors_for(1024), FD_BASE + 1024 * 4);
        for wanted in [16, 100, 1024] {
            assert_eq!(
                sessions_within(descriptors_for(wanted) as u64, 4096),
                wanted
            );
            assert_eq!(
                sessions_within(descriptors_for(wanted) as u64 - 1, 4096),
                wanted - 1
            );
        }
        assert_eq!(sessions_within(u64::MAX, 1024), 1024);
        assert_eq!(sessions_within(100, 1024), 0, "below the base nothing fits");
    }

    #[test]
    fn one_source_cannot_fill_the_pool_and_others_still_enter() {
        let pending = Pending::default();
        let now = Instant::now();
        for _ in 0..PENDING_PER_SOURCE {
            assert!(pending.enter(ip(1), 256, now));
        }
        assert!(!pending.enter(ip(1), 256, now));
        assert!(pending.enter(ip(2), 256, now));
        pending.leave(ip(1));
        assert!(pending.enter(ip(1), 256, now));
    }

    #[test]
    fn the_last_quarter_of_the_pool_is_for_known_sources() {
        let pending = Pending::default();
        let now = Instant::now();
        pending.vouch(ip(200), now);
        let mut taken = 0;
        'fill: for host in 1..=60u8 {
            for _ in 0..PENDING_PER_SOURCE {
                if !pending.enter(ip(host), 256, now) {
                    break 'fill;
                }
                taken += 1;
            }
        }
        assert_eq!(taken, 192);
        assert!(!pending.enter(ip(100), 256, now), "a stranger is shed");
        assert!(pending.enter(ip(200), 256, now), "a known worker enters");
        assert_eq!(pending.len(), 193);
    }

    /// Fill the unreserved part of the pool with strangers, one share each; returns how many slots are held.
    fn fill_unreserved(pending: &Pending, now: Instant) -> usize {
        let mut taken = 0;
        'fill: for host in 1..=60u8 {
            for _ in 0..PENDING_PER_SOURCE {
                if !pending.enter(ip(host), 256, now) {
                    break 'fill;
                }
                taken += 1;
            }
        }
        taken
    }

    #[test]
    fn a_restart_restores_known_sources_so_the_reserve_still_admits_them() {
        use sentinel_store::{Durability, Store, known_sources};
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
        let ttl = KNOWN_TTL.as_millis() as i64;
        let start = Instant::now();

        let before = Pending::default();
        let key = before.vouch(ip(200), start).expect("first sight is stored");
        assert!(
            before
                .vouch(ip(200), start + Duration::from_secs(600))
                .is_none(),
            "a source seen again within the hour is not rewritten"
        );
        assert!(
            before
                .vouch(
                    ip(200),
                    start + KNOWN_PERSIST_EVERY + Duration::from_secs(1)
                )
                .is_some(),
            "and is refreshed once the hour is past"
        );
        let seen_ms = 5_000_000;
        store
            .writer()
            .write(move |tx| known_sources::record(tx, key, seen_ms, ttl))
            .unwrap();

        // The controller restarts three hours later and reads the set back.
        let wall = seen_ms + 3 * 60 * 60 * 1000;
        let stored = store.read(|c| known_sources::load(c, wall, ttl)).unwrap();
        let after = Pending::default();
        let now = Instant::now();
        after.restore(
            stored
                .into_iter()
                .map(|(source, at)| (source, Duration::from_millis((wall - at) as u64))),
            now,
        );
        assert_eq!(after.known(), 1);
        assert_eq!(fill_unreserved(&after, now), 192);
        assert!(!after.enter(ip(100), 256, now), "a stranger is still shed");
        assert!(
            after.enter(ip(200), 256, now),
            "the restored worker enters the reserve"
        );

        let forgetful = Pending::default();
        assert_eq!(fill_unreserved(&forgetful, now), 192);
        assert!(
            !forgetful.enter(ip(200), 256, now),
            "without the stored set the same worker is shed"
        );
    }

    #[test]
    fn restoring_skips_what_is_past_the_day() {
        let pending = Pending::default();
        let now = Instant::now() + KNOWN_TTL * 2;
        pending.restore(
            [
                (source_bytes(ip(7)), Duration::from_secs(3600)),
                (source_bytes(ip(8)), KNOWN_TTL + Duration::from_secs(1)),
            ],
            now,
        );
        assert_eq!(pending.known(), 1);
    }

    #[test]
    fn ipv6_sources_are_held_to_one_share_per_prefix() {
        let pending = Pending::default();
        let now = Instant::now();
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::ffff:2".parse().unwrap();
        assert_eq!(source_key(a), source_key(b));
        for _ in 0..PENDING_PER_SOURCE {
            assert!(pending.enter(a, 256, now));
        }
        assert!(!pending.enter(b, 256, now));
    }

    #[test]
    fn accept_backoff_grows_and_is_capped() {
        assert_eq!(accept_backoff(0), Duration::from_millis(10));
        assert!(accept_backoff(2) > accept_backoff(1));
        assert_eq!(accept_backoff(100), Duration::from_millis(250));
    }
}
