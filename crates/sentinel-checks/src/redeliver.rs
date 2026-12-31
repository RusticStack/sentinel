//! Webhooks that start work and did not get here are asked for again: GitHub never does that by itself.
//!
//! GitHub's own list is the only record. It has every attempt of the last three days, so a controller that starts reads
//! back in it and knows what is missing and how often it was tried. After that a look reads only what is new.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use sentinel_core::{GithubAppId, UnixMillis};
use sentinel_github::{
    Error,
    app::{App, Delivery},
    apps::Apps,
};
use sentinel_store::lane::{Stop, backoff};

use crate::reconcile::Notice;

const MINUTE_MS: i64 = 60_000;
/// What was first sent longer ago is not asked for: a release from days before must not start by itself. GitHub itself
/// would send again what is up to three days old.
const MAX_AGE_MS: i64 = 24 * 60 * MINUTE_MS;
/// Read twice, because an attempt has the time it began and is listed when it has ended, by GitHub's clock.
const OVERLAP_MS: i64 = 10 * MINUTE_MS;
/// The pause after the first attempt, the second and so on. After as many attempts and one more nothing is asked again.
const PAUSES_MS: [i64; 5] = [
    0,
    4 * MINUTE_MS,
    30 * MINUTE_MS,
    2 * 60 * MINUTE_MS,
    8 * 60 * MINUTE_MS,
];
/// Pages and requests of one turn, after which the lane does its other work.
const PAGES: usize = 5;
const ASKED: usize = 20;
/// Pages of one way back, each with a hundred attempts. A list that goes on is cut there.
const MAX_PAGES: usize = 50;
/// What fits in memory of one App. The newest are kept.
const MAX_MISSING: usize = 5_000;
const MAX_DELAY: Duration = Duration::from_secs(60 * 60);

#[derive(Default)]
pub(crate) struct Redeliver(HashMap<GithubAppId, Look>);

impl Redeliver {
    /// When the next look is due, if there is an App.
    pub fn due(&self) -> Option<Instant> {
        self.0.values().map(|look| look.due).min()
    }

    /// One turn for the App that has waited longest, if one is due.
    pub fn turn(&mut self, apps: &Apps, every: Duration, stop: &Stop, notice: &dyn Fn(&Notice)) {
        let apps = apps.all();
        self.0.retain(|id, _| apps.iter().any(|app| app.id == *id));
        for app in &apps {
            self.0.entry(app.id).or_insert_with(Look::new);
        }
        let now = Instant::now();
        let next = self.0.iter_mut().min_by_key(|(_, look)| look.due);
        let Some((id, look)) = next.filter(|(_, look)| look.due <= now) else {
            return;
        };
        // One without a key is looked for again when it may have got one.
        let Some(app) = apps
            .iter()
            .find(|app| app.id == *id)
            .and_then(|a| a.app.clone())
        else {
            look.due = now + every;
            return;
        };
        let wait = match look.turn(&app, stop, notice) {
            Ok(done) => {
                look.failures = 0;
                if done {
                    every
                } else {
                    Duration::from_secs(1).min(every)
                }
            }
            Err(error) => {
                if look.failures == 0 {
                    let (app, error) = (app.id(), error.to_string());
                    notice(&Notice::Unlisted { app, error });
                }
                let wait = backoff(every, MAX_DELAY, look.failures);
                look.failures = look.failures.saturating_add(1);
                match error {
                    Error::RateLimited {
                        retry_after_ms: Some(ms),
                    } => wait
                        .max(Duration::from_millis(ms.max(0) as u64))
                        .min(MAX_DELAY),
                    Error::RateLimited { .. } => wait,
                    _ => {
                        // The cursor may be what GitHub does not take.
                        look.reading = None;
                        wait
                    }
                }
            }
        };
        look.due = Instant::now() + wait;
    }
}

struct Look {
    due: Instant,
    failures: u32,
    /// Everything before this was read.
    since_ms: i64,
    reading: Option<Reading>,
    /// By guid, what no attempt brought here.
    missing: HashMap<String, Missing>,
}

/// A way back through the list that takes more than one turn.
struct Reading {
    began_ms: i64,
    pages: usize,
    cursor: Option<String>,
    /// What an attempt that was asked for brought here: the ones before it failed and come later in the list.
    arrived: HashSet<String>,
}

struct Missing {
    newest: Delivery,
    /// When it was first sent. Without that it may be of any age, and is not asked for.
    sent_ms: Option<i64>,
    attempts: Vec<u64>,
    /// Attempts there were, with those that were asked for and are not listed yet.
    tries: usize,
    last_ms: i64,
}

impl Look {
    fn new() -> Look {
        Look {
            due: Instant::now(),
            failures: 0,
            since_ms: 0,
            reading: None,
            missing: HashMap::new(),
        }
    }

    /// Whether nothing is left to do for now.
    fn turn(&mut self, app: &App, stop: &Stop, notice: &dyn Fn(&Notice)) -> Result<bool, Error> {
        let now = UnixMillis::now().0;
        self.missing
            .retain(|_, one| one.sent_ms.unwrap_or(one.newest.delivered_ms) > now - MAX_AGE_MS);
        if !self.read(app, now, stop, notice)? {
            return Ok(false);
        }
        self.ask(app, now, stop, notice)
    }

    /// Reads on in the list. Whether it is read as far back as it has to be.
    fn read(
        &mut self,
        app: &App,
        now: i64,
        stop: &Stop,
        notice: &dyn Fn(&Notice),
    ) -> Result<bool, Error> {
        let floor = (self.since_ms - OVERLAP_MS).max(now - MAX_AGE_MS);
        let mut reading = self.reading.take().unwrap_or_else(|| Reading {
            began_ms: now,
            pages: 0,
            cursor: None,
            arrived: HashSet::new(),
        });
        for _ in 0..PAGES {
            if stop.requested() {
                break;
            }
            let (list, next) = match app.deliveries(reading.cursor.as_deref(), now) {
                Ok(page) => page,
                Err(error) => {
                    self.reading = Some(reading);
                    return Err(error);
                }
            };
            let reached = list.last().is_some_and(|last| last.delivered_ms < floor);
            for one in list
                .into_iter()
                .filter(|one| one.delivered_ms >= floor && one.starts_work())
            {
                self.take(one, &mut reading.arrived);
            }
            reading.cursor = next;
            reading.pages += 1;
            let ended = reached || reading.cursor.is_none();
            if !ended && reading.pages >= MAX_PAGES {
                notice(&Notice::Cut {
                    app: app.id(),
                    pages: reading.pages,
                });
            }
            if ended || reading.pages >= MAX_PAGES {
                self.since_ms = reading.began_ms;
                return Ok(true);
            }
        }
        self.reading = Some(reading);
        Ok(false)
    }

    fn take(&mut self, one: Delivery, arrived: &mut HashSet<String>) {
        if one.arrived() {
            self.missing.remove(&one.guid);
            if one.again {
                arrived.insert(one.guid);
            }
            return;
        }
        if arrived.contains(&one.guid) {
            return;
        }
        if let Some(known) = self.missing.get_mut(&one.guid) {
            if known.attempts.contains(&one.id) {
                return;
            }
            known.attempts.push(one.id);
            known.tries = known.tries.max(known.attempts.len());
            known.last_ms = known.last_ms.max(one.delivered_ms);
            known.sent_ms = known.sent_ms.or(one.first_ms());
            if one.delivered_ms > known.newest.delivered_ms {
                known.newest = one;
            }
        } else if self.missing.len() < MAX_MISSING {
            let known = Missing {
                attempts: vec![one.id],
                tries: 1,
                last_ms: one.delivered_ms,
                sent_ms: one.first_ms(),
                newest: one,
            };
            self.missing.insert(known.newest.guid.clone(), known);
        }
    }

    /// Asks for what is due, in the order it was sent in. Whether that was all.
    fn ask(
        &mut self,
        app: &App,
        now: i64,
        stop: &Stop,
        notice: &dyn Fn(&Notice),
    ) -> Result<bool, Error> {
        let mut due: Vec<&mut Missing> = self
            .missing
            .values_mut()
            .filter(|one| {
                let pause = PAUSES_MS.get(one.tries - 1);
                one.sent_ms.is_some() && pause.is_some_and(|pause| now - one.last_ms >= *pause)
            })
            .collect();
        due.sort_by_key(|one| one.attempts.iter().min().copied());
        let all = due.len() <= ASKED;
        for one in due.into_iter().take(ASKED) {
            if stop.requested() {
                return Ok(false);
            }
            let accepted = app.redeliver(one.newest.id, now)?;
            one.tries += 1;
            one.last_ms = now;
            notice(&Notice::AskedAgain {
                accepted,
                age_ms: now - one.newest.delivered_ms,
                delivery: one.newest.clone(),
            });
        }
        Ok(all)
    }
}
