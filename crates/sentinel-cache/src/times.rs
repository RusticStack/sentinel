//! File times as the listing records them: signed nanoseconds since the epoch.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How far behind the clock a file's time may be: file systems stamp from the kernel's last tick.
pub const TICK: Duration = Duration::from_millis(20);

const SECOND: i64 = 1_000_000_000;

/// The first instant that also a tool which compares whole seconds, as BusyBox does, takes for later than `ns`.
pub fn second_after(ns: i64) -> i64 {
    (ns.div_euclid(SECOND) + 1).saturating_mul(SECOND)
}

/// The last instant that also such a tool takes for earlier than `ns`.
pub(crate) fn second_before(ns: i64) -> i64 {
    ns.div_euclid(SECOND) * SECOND - 1
}

pub fn to_ns(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_nanos()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_nanos()).map_or(i64::MIN, |ns| -ns),
    }
}

pub fn from_ns(ns: i64) -> SystemTime {
    let distance = Duration::from_nanos(ns.unsigned_abs());
    if ns < 0 {
        UNIX_EPOCH - distance
    } else {
        UNIX_EPOCH + distance
    }
}
