//! Refreshes ask GitHub, never the webhook body, and commit under the row's seq fence so a stale pass cannot overwrite a newer schedule.
//! Nothing is taken away on a guess: only a 404, or a complete list without the repository, proves that access is gone; other failures retry under back-off.
//! The lane never holds the writer while a request is on the wire.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_core::UnixMillis;
use sentinel_github::app::{App, Installation, InstallationRepos};
use sentinel_store::{
    Error as StoreError, Store,
    forge_repos::{self, Change, MAX_CHANGES, Seen},
    github_events, sources_forge,
};

/// The shortest gap between two reads of the queue: a commit wakes an idle lane, but a busy store must not
/// turn that into a read per commit.
const COMMIT_GAP: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The longest an idle lane sleeps. It wakes earlier for a commit or when the next row falls due, so this
    /// is only the net for a write the commit notifier cannot see.
    pub idle: Duration,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(2),
            min_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Notice {
    pub outcome: String,
}

pub struct Reconcile {
    store: Arc<Store>,
    stop: Arc<AtomicBool>,
    settled: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Reconcile {
    pub fn start(
        store: Arc<Store>,
        app: Arc<App>,
        config: Config,
        notice: impl Fn(&Notice) + Send + Sync + 'static,
    ) -> Reconcile {
        let stop = Arc::new(AtomicBool::new(false));
        let settled = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let handle = Arc::clone(&store);
        let thread = {
            let (stop, settled) = (Arc::clone(&stop), Arc::clone(&settled));
            thread::Builder::new()
                .name("sentinel-github-reconcile".into())
                .spawn(move || {
                    let worker = Worker { store, app };
                    run(&worker, &config, &stop, &settled, &notice)
                })
                .expect("spawn github reconcile lane")
        };
        Reconcile {
            store: handle,
            stop,
            settled,
            thread: Some(thread),
        }
    }

    /// Whether the lane's thread still runs. It ends before a shutdown only by a panic.
    pub fn running(&self) -> bool {
        self.thread
            .as_ref()
            .is_some_and(|thread| !thread.is_finished())
    }
}

impl Drop for Reconcile {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let (lock, cv) = &*self.settled;
        *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
        cv.notify_all();
        self.store.changes().nudge();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Worker {
    store: Arc<Store>,
    app: Arc<App>,
}

fn run(
    worker: &Worker,
    config: &Config,
    stop: &AtomicBool,
    settled: &(std::sync::Mutex<bool>, std::sync::Condvar),
    notice: &dyn Fn(&Notice),
) {
    let mut failures: u32 = 0;
    while !stop.load(Ordering::Acquire) {
        let seeded = worker
            .store
            .writer()
            .write(|tx| github_events::seed(tx, UnixMillis::now()))
            .is_ok();
        if seeded {
            break;
        }
        failures = failures.saturating_add(1);
        wait(settled, backoff(config, failures));
    }
    loop {
        // Read before the stop flag: a drop that lands in between has already moved the generation.
        let seen = worker.store.changes().generation();
        if stop.load(Ordering::Acquire) {
            break;
        }
        let polled = Instant::now();
        let work = match worker
            .store
            .read(|c| github_events::due(c, UnixMillis::now()))
        {
            Ok(work) => work,
            Err(_) => {
                failures = failures.saturating_add(1);
                wait(settled, backoff(config, failures));
                continue;
            }
        };
        let Some(work) = work else {
            failures = 0;
            sleep_until_work(&worker.store, config, settled, seen, polled);
            continue;
        };
        let outcome = worker.installation(&work);
        let unrecorded = outcome == STORE;
        if unrecorded {
            failures = failures.saturating_add(1);
        } else {
            failures = 0;
        }
        notice(&Notice { outcome });
        if unrecorded {
            wait(settled, backoff(config, failures));
        }
    }
}

const STORE: &str = "store";

impl Worker {
    fn settle(&self, work: &github_events::Refresh, retry: bool) -> &'static str {
        let work = *work;
        if self
            .store
            .writer()
            .write(move |tx| github_events::settled(tx, &work, UnixMillis::now(), retry))
            .is_err()
        {
            return "store";
        }
        if retry { "retry" } else { "settled" }
    }

    /// A row whose stored content cannot be read is settled with a retry, which moves its `next_ms`, so it
    /// cannot stay at the head of the queue and starve every other installation. A fault of the database
    /// itself is not that row's: it is reported as a store failure and the lane backs off.
    fn unreadable(&self, work: &github_events::Refresh, error: &StoreError) -> String {
        if error.is_row_specific() {
            self.settle(work, true).into()
        } else {
            STORE.into()
        }
    }

    fn finish(&self, work: &github_events::Refresh) -> &'static str {
        let work = *work;
        if self
            .store
            .writer()
            .write(move |tx| github_events::finished(tx, &work))
            .is_err()
        {
            return "store";
        }
        "target gone"
    }

    fn installation(&self, work: &github_events::Refresh) -> String {
        let target = match self
            .store
            .read(|c| github_events::install_target(c, &work.id))
        {
            Ok(Some(target)) => target,
            Ok(None) => return self.finish(work).into(),
            Err(error) => return self.unreadable(work, &error),
        };
        let mut installed = match self
            .app
            .installation_status(target.external, UnixMillis::now().0)
        {
            Ok(Some(installed)) => installed,
            Ok(None) => {
                let work = *work;
                let gone = self
                    .store
                    .writer()
                    .write(move |tx| github_events::installation_gone(tx, &work, UnixMillis::now()))
                    .is_ok();
                return if gone {
                    "installation gone".into()
                } else {
                    "store".into()
                };
            }
            Err(_) => return self.settle(work, true).into(),
        };
        let (changes, more) = if installed.suspended || !installed.permissions_valid {
            (Vec::new(), false)
        } else {
            match self.repositories(&installed, &work.id) {
                Ok(changes) => changes,
                Err(()) => return self.settle(work, true).into(),
            }
        };
        let snapshot = sources_forge::Snapshot {
            external_id: installed.id,
            account_id: installed.account_id,
            login: "",
            personal: installed.personal,
            suspended: installed.suspended,
            permissions_valid: installed.permissions_valid,
            runner: sentinel_core::RunnerPermissions::grants(
                installed.actions_read,
                installed.registers_runners,
            ),
            migration: sentinel_core::MigrationPermissions::grants(
                installed.contents_write,
                installed.pull_requests_write,
                installed.workflows_write,
            ),
            expected: target.expected,
        };
        let login = std::mem::take(&mut installed.login);
        let (work, count) = (*work, changes.len());
        match self.store.writer().write(move |tx| {
            github_events::apply_installation(
                tx,
                &work,
                sources_forge::Snapshot {
                    login: &login,
                    ..snapshot
                },
                &changes,
                more,
                UnixMillis::now(),
            )
        }) {
            Ok(()) if count == 0 => "refreshed".into(),
            Ok(()) => format!("refreshed, {count} repositories changed"),
            Err(_) => self.settle(&work, true).into(),
        }
    }

    /// What brings the tenant's repositories in step with GitHub's list, and whether some was left for the next pass.
    fn repositories(
        &self,
        installed: &Installation,
        row: &[u8; 16],
    ) -> Result<(Vec<Change>, bool), ()> {
        let token = self
            .app
            .reconciliation_token(installed, UnixMillis::now().0)
            .map_err(|_| ())?;
        let list = self.app.installation_repositories(&token).map_err(|_| ())?;
        let seen = seen(&list, installed.account_id);
        let mut changes = self
            .store
            .read(|c| forge_repos::plan(c, row, &seen, !list.truncated))
            .map_err(|_| ())?;
        let more = changes.len() > MAX_CHANGES;
        changes.truncate(MAX_CHANGES);
        Ok((changes, more))
    }
}

/// The listed repositories that belong to the installation's account.
pub fn seen(list: &InstallationRepos, account: u64) -> Vec<Seen> {
    list.repos
        .iter()
        .filter(|repo| repo.owner == account)
        .map(|repo| Seen {
            id: repo.id,
            name: repo.name.clone(),
            remote: repo.clone_url.clone(),
            default_branch: repo.default_branch.clone(),
            archived: repo.archived,
        })
        .collect()
}

/// Sleeps until a commit may have queued work or the earliest row falls due, never longer than `config.idle`.
fn sleep_until_work(
    store: &Store,
    config: &Config,
    settled: &(std::sync::Mutex<bool>, std::sync::Condvar),
    seen: u64,
    polled: Instant,
) {
    let ceiling = polled + config.idle;
    // A commit since `seen` ends the wait at once, so the earliest-row read would be wasted: on a busy
    // store this keeps the lane at one read per gap, as the fixed poll it replaced.
    let deadline = if store.changes().generation() != seen {
        ceiling
    } else {
        match store.read(github_events::next_due_ms) {
            Ok(Some(due_ms)) => {
                let wait_ms = due_ms.saturating_sub(UnixMillis::now().0).max(0) as u64;
                (polled + Duration::from_millis(wait_ms)).min(ceiling)
            }
            _ => ceiling,
        }
    };
    store.changes().wait_past(seen, deadline);
    if let Some(rest) = COMMIT_GAP.min(config.idle).checked_sub(polled.elapsed()) {
        wait(settled, rest);
    }
}

fn backoff(config: &Config, failures: u32) -> Duration {
    config
        .min_backoff
        .saturating_mul(1u32 << failures.min(5))
        .min(config.max_backoff)
}

fn wait(settled: &(std::sync::Mutex<bool>, std::sync::Condvar), timeout: Duration) {
    let (lock, cv) = settled;
    let settled = lock.lock().unwrap_or_else(|p| p.into_inner());
    if *settled {
        return;
    }
    let (mut settled, _) = cv
        .wait_timeout(settled, timeout)
        .unwrap_or_else(|p| p.into_inner());
    *settled = false;
}
