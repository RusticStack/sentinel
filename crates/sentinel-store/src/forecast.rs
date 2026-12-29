//! When the controller's disk will be full, from its free space once an hour over the last week.
//!
//! It is the disk that is measured and not what Sentinel stores, so the database, backups and anything else on it count
//! too. The line through all hours is taken instead of the first and the last, because a backup that is made and pruned
//! makes the space go up and down every day.

use rusqlite::{Connection, Transaction, params};
use sentinel_auth::sealed::Key;
use sentinel_core::UnixMillis;

use crate::{Result, email, notices::bytes_text};

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;
const HOURS_KEPT: i64 = 7 * 24;
/// Less says nothing about a rate: the day's work comes and goes.
const MIN_SPAN_HOURS: i64 = 24;
const MIN_SAMPLES: usize = 12;
/// A disk that is full within this is told to the platform's administrators.
pub const WARN_MS: i64 = 7 * DAY_MS;
/// Further ahead a week of figures says nothing.
const FURTHEST_DAYS: f64 = 90.0;
const MAX_RECIPIENTS: i64 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forecast {
    /// When so little is free that nothing new starts.
    pub full: UnixMillis,
    pub bytes_per_day: u64,
    /// The first hour that counted.
    pub since: UnixMillis,
}

impl Forecast {
    pub const fn is_near(&self, now: UnixMillis) -> bool {
        self.full.0 - now.0 < WARN_MS
    }
}

/// With `free` bytes left now, of which the last `stop` are not given out. None when the disk does not fill, or when too
/// little was measured to say so.
pub fn forecast(
    conn: &Connection,
    free: u64,
    stop: u64,
    now: UnixMillis,
) -> Result<Option<Forecast>> {
    let samples = conn
        .prepare_cached("SELECT hour, free_bytes FROM storage_free ORDER BY hour")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<Vec<(i64, i64)>, _>>()?;
    Ok(judge(&samples, free, stop, now))
}

fn judge(samples: &[(i64, i64)], free: u64, stop: u64, now: UnixMillis) -> Option<Forecast> {
    let (&(first, _), &(last, _)) = (samples.first()?, samples.last()?);
    if samples.len() < MIN_SAMPLES || last - first < MIN_SPAN_HOURS {
        return None;
    }
    let count = samples.len() as f64;
    let mean_hour = samples.iter().map(|(h, _)| (h - first) as f64).sum::<f64>() / count;
    let mean_free = samples.iter().map(|(_, f)| *f as f64).sum::<f64>() / count;
    let (mut together, mut squares) = (0.0, 0.0);
    for (hour, free) in samples {
        let hour = (hour - first) as f64 - mean_hour;
        together += hour * (*free as f64 - mean_free);
        squares += hour * hour;
    }
    let per_day = -together / squares * 24.0;
    if per_day < 1.0 {
        return None;
    }
    let days = free.saturating_sub(stop) as f64 / per_day;
    (days <= FURTHEST_DAYS).then_some(Forecast {
        full: UnixMillis(now.0 + (days * DAY_MS as f64).round() as i64),
        bytes_per_day: per_day.round() as u64,
        since: UnixMillis(first * HOUR_MS),
    })
}

/// Keeps the free space of this hour, and answers with the forecast when it is time to warn: at most once in a week. The
/// mail to the platform's administrators is queued in the same transaction.
pub fn sample(
    tx: &Transaction<'_>,
    key: Option<&Key>,
    free: u64,
    stop: u64,
    now: UnixMillis,
) -> Result<Option<Forecast>> {
    // A file system that cannot be measured has everything free, and one such hour would make a trend.
    let Ok(measured) = i64::try_from(free) else {
        return Ok(None);
    };
    let hour = now.0 / HOUR_MS;
    // Hours to come are left by a clock that was ahead.
    tx.prepare_cached("DELETE FROM storage_free WHERE hour <= ?1 OR hour > ?2")?
        .execute(params![hour - HOURS_KEPT, hour])?;
    tx.prepare_cached("INSERT OR IGNORE INTO storage_free(hour, free_bytes) VALUES(?1, ?2)")?
        .execute(params![hour, measured])?;
    let Some(forecast) = forecast(tx, free, stop, now)?.filter(|f| f.is_near(now)) else {
        return Ok(None);
    };
    let told: bool = tx
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM storage_free WHERE told = 1)")?
        .query_row([], |r| r.get(0))?;
    if told {
        return Ok(None);
    }
    tx.prepare_cached("UPDATE storage_free SET told = 1 WHERE hour = ?1")?
        .execute([hour])?;
    if let Some(key) = key
        && email::delivery_enabled(tx)?
    {
        let (subject, body) = message(&forecast, free, now);
        for address in recipients(tx)? {
            let outgoing = email::Outgoing {
                kind: email::Kind::StorageNotice,
                recipient: &address,
                subject: &subject,
                body: &body,
                ttl_ms: DAY_MS,
            };
            email::enqueue(tx, key, &outgoing, now)?;
        }
    }
    Ok(Some(forecast))
}

fn recipients(conn: &Connection) -> Result<Vec<String>> {
    Ok(conn
        .prepare_cached(
            "SELECT email FROM users
             WHERE super_admin = 1 AND kind = 0 AND active = 1 AND email IS NOT NULL
               AND email_verified_ms IS NOT NULL
             ORDER BY id LIMIT ?1",
        )?
        .query_map([MAX_RECIPIENTS], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?)
}

fn message(forecast: &Forecast, free: u64, now: UnixMillis) -> (String, String) {
    let when = match (forecast.full.0 - now.0) / DAY_MS {
        0 => "within a day".to_owned(),
        1 => "in 1 day".to_owned(),
        days => format!("in {days} days"),
    };
    let body = format!(
        "At the rate of the last days the disk of your Sentinel controller is full {when}.\n\
         \n\
         {} are free, and {} more are used each day. Before the disk is really full, new jobs, uploads and \
         artifacts wait.\n\
         \n\
         The page \"Storage and backups\" of the platform shows what takes the space. There you can delete old logs and \
         artifacts, or keep them for a shorter time.\n\
         \n\
         You get this message at most once a week.\n",
        bytes_text(free),
        bytes_text(forecast.bytes_per_day),
    );
    (
        format!("The disk of your Sentinel controller is full {when}"),
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Durability, Store};

    const GIB: u64 = 1 << 30;
    const START: i64 = 400_000;

    fn at(hour: i64) -> UnixMillis {
        UnixMillis((START + hour) * HOUR_MS)
    }

    fn hours(count: i64, free: impl Fn(i64) -> u64) -> Vec<(i64, i64)> {
        (0..count).map(|h| (START + h, free(h) as i64)).collect()
    }

    #[test]
    fn a_disk_that_fills_says_when_and_one_that_does_not_says_nothing() {
        // 24 GiB a day, 100 GiB left, the last 4 not given out.
        let filling = hours(49, |h| (148 - h as u64) * GIB);
        let found = judge(&filling, 100 * GIB, 4 * GIB, at(48)).unwrap();
        assert_eq!((found.full.0 - at(48).0) / HOUR_MS, 96);
        assert_eq!(found.bytes_per_day / GIB, 24);
        assert_eq!(found.since, at(0));
        assert!(found.is_near(at(48)));
        assert_eq!(judge(&hours(49, |_| 100 * GIB), 100 * GIB, 0, at(48)), None);
        assert_eq!(
            judge(&hours(49, |h| (100 + h as u64) * GIB), 148 * GIB, 0, at(48)),
            None
        );
        let already = judge(&filling, 3 * GIB, 4 * GIB, at(48)).unwrap();
        assert_eq!(already.full, at(48));
    }

    #[test]
    fn less_than_a_day_says_nothing_and_a_daily_backup_is_no_trend() {
        assert_eq!(judge(&[], GIB, 0, at(0)), None);
        assert_eq!(
            judge(&hours(24, |h| (148 - h as u64) * GIB), GIB, 0, at(23)),
            None
        );
        // Two samples a day apart: the controller was off between them.
        let two = [(START, 100 * GIB as i64), (START + 30, GIB as i64)];
        assert_eq!(judge(&two, GIB, 0, at(30)), None);
        // Each day 20 GiB come and go.
        let daily = hours(168, |h| if h % 24 < 6 { 80 * GIB } else { 100 * GIB });
        let found = judge(&daily, 100 * GIB, 4 * GIB, at(167));
        assert!(found.is_none_or(|f| !f.is_near(at(167))), "{found:?}");
    }

    #[test]
    fn hours_without_a_figure_make_no_trend() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("db"), Durability::Normal).unwrap();
        for hour in 0..48 {
            let free = if hour < 40 { 100 * GIB } else { u64::MAX };
            let told = store
                .writer()
                .write(move |tx| sample(tx, None, free, 0, at(hour)))
                .unwrap();
            assert_eq!(told, None);
        }
        let found = store.read(|c| forecast(c, 100 * GIB, 0, at(48))).unwrap();
        assert_eq!(found, None);
    }

    #[test]
    fn a_warning_comes_once_in_a_week_and_a_week_is_all_that_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("db"), Durability::Normal).unwrap();
        let mut warned = Vec::new();
        for hour in 0..400 {
            // Slow enough to go on for all of it, and near its end the whole time.
            let free = (4000 - hour as u64) * GIB / 10;
            let stop = free - 5 * GIB;
            for minute in [0, 30] {
                let now = UnixMillis(at(hour).0 + minute * 60_000);
                let told = store
                    .writer()
                    .write(move |tx| sample(tx, None, free, stop, now))
                    .unwrap();
                if told.is_some() {
                    warned.push(hour);
                }
            }
        }
        assert_eq!(warned, [24, 24 + 168, 24 + 2 * 168]);
        let kept: i64 = store
            .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM storage_free", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(kept, HOURS_KEPT);
    }
}
