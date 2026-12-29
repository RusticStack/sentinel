//! Ends the GitHub token of a job once its attempt has ended.
//! GitHub ends every one after an hour, so one it could not be asked about is not good for longer than that.

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};

use sentinel_auth::sealed::Key;
use sentinel_core::UnixMillis;
use sentinel_github::apps::Apps;
use sentinel_store::{
    Store, job_tokens,
    lane::{Lane, Stop, backoff},
};

const BATCH: u32 = 32;
/// A commit wakes an idle lane, and so does the next row that falls due. This is only the net below both.
const IDLE: Duration = Duration::from_secs(600);
/// On a busy store the queue is read once in this time and not once per commit.
const COMMIT_GAP: Duration = Duration::from_millis(250);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

pub struct JobTokens {
    _lane: Lane,
}

impl JobTokens {
    /// `failed` hears why GitHub did not end a token. It is asked again.
    pub fn start(
        store: Arc<Store>,
        apps: Apps,
        key: Arc<Key>,
        failed: impl Fn(&sentinel_github::Error) + Send + 'static,
    ) -> JobTokens {
        let lane = Lane::start("sentinel-job-tokens", store, move |store, stop| {
            run(store, &apps, &key, stop, &failed)
        });
        JobTokens { _lane: lane }
    }
}

fn run(
    store: &Store,
    apps: &Apps,
    key: &Key,
    stop: &Stop,
    failed: &dyn Fn(&sentinel_github::Error),
) {
    let mut failures: u32 = 0;
    loop {
        // Read before the stop flag: a drop that lands in between has already moved the generation.
        let seen = store.changes().generation();
        if stop.requested() {
            return;
        }
        let polled = Instant::now();
        match pass(store, apps, key, stop, failed) {
            Ok(0) => {
                failures = 0;
                let ceiling = polled + IDLE;
                stop.idle(
                    store,
                    seen,
                    polled,
                    ceiling,
                    COMMIT_GAP,
                    job_tokens::next_due_ms,
                );
            }
            Ok(_) => failures = 0,
            Err(_) => {
                failures = failures.saturating_add(1);
                stop.wait(backoff(MIN_BACKOFF, MAX_BACKOFF, failures));
            }
        }
    }
}

/// One batch, and how many tokens it was about.
fn pass(
    store: &Store,
    apps: &Apps,
    key: &Key,
    stop: &Stop,
    failed: &dyn Fn(&sentinel_github::Error),
) -> sentinel_store::Result<usize> {
    let due = store.read(|conn| job_tokens::due(conn, key, UnixMillis::now(), BATCH))?;
    let count = due.len();
    // One App whose GitHub does not answer costs the others one timeout, not one per token.
    let mut silent = HashSet::new();
    let mut settled = Vec::with_capacity(count);
    for token in due {
        if stop.requested() {
            break;
        }
        let ended = match &token.token {
            None => true,
            Some((app, _)) if silent.contains(app) => false,
            Some((id, secret)) => match (apps.app(*id), str::from_utf8(secret.as_slice())) {
                (Some(app), Ok(secret)) => match app.revoke(secret) {
                    Ok(()) => true,
                    Err(error) => {
                        failed(&error);
                        silent.insert(*id);
                        false
                    }
                },
                // Without the App nobody knows where its GitHub is. The token ends by itself.
                _ => false,
            },
        };
        settled.push((token.seq, ended));
    }
    store.writer().write(move |tx| {
        for (seq, ended) in settled {
            if ended {
                job_tokens::ended(tx, seq)?;
            } else {
                job_tokens::postpone(tx, seq, UnixMillis::now())?;
            }
        }
        Ok(())
    })?;
    Ok(count)
}
