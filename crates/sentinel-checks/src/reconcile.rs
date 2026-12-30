//! Refreshes ask GitHub, never the webhook body, and commit under the row's seq fence so a stale pass cannot overwrite a newer schedule.
//! Nothing is taken away on a guess: only a 404, or a complete list without the repository, proves that access is gone; other failures retry under back-off.
//! The lane never holds the writer while a request is on the wire.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use sentinel_core::UnixMillis;
use sentinel_github::{
    app::{App, Delivery, Installation, InstallationRepos},
    apps::Apps,
};
use sentinel_store::{
    Error as StoreError, Store,
    forge_repos::{self, Change, MAX_CHANGES, Seen},
    github_events,
    lane::{Lane, Stop, backoff},
    sources_forge,
};

use crate::redeliver::Redeliver;

/// The shortest gap between two reads of the queue: a commit wakes an idle lane, but a busy store must not
/// turn that into a read per commit.
const COMMIT_GAP: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The longest an idle lane sleeps. It wakes earlier for a commit or when the next row falls due, so this
    /// is only the net for a write the commit notifier cannot see.
    pub idle: Duration,
    /// How often the list of each App is looked at for webhooks that did not arrive.
    pub look: Duration,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(2),
            look: Duration::from_secs(5 * 60),
            min_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Notice {
    /// An installation was looked at.
    Installation { outcome: String },
    /// GitHub was asked to deliver a webhook again that had not arrived. `age_ms` is since its last attempt.
    AskedAgain {
        delivery: Delivery,
        age_ms: i64,
        accepted: bool,
    },
    /// GitHub did not say which webhooks arrived. Told once until it does again.
    Unlisted { app: u64, error: String },
    /// The list of webhooks was longer than what is read of it, so older ones that are missing are not known.
    Cut { app: u64, pages: usize },
}

pub struct Reconcile {
    _lane: Lane,
}

impl Reconcile {
    pub fn start(
        store: Arc<Store>,
        apps: Apps,
        config: Config,
        notice: impl Fn(&Notice) + Send + Sync + 'static,
    ) -> Reconcile {
        let lane = Lane::start(
            "sentinel-github-reconcile",
            Arc::clone(&store),
            move |_, stop| {
                let worker = Worker { store, apps };
                run(&worker, &config, stop, &notice)
            },
        );
        Reconcile { _lane: lane }
    }
}

struct Worker {
    store: Arc<Store>,
    apps: Apps,
}

fn run(worker: &Worker, config: &Config, stop: &Stop, notice: &dyn Fn(&Notice)) {
    let mut failures: u32 = 0;
    let mut redeliver = Redeliver::default();
    while !stop.requested() {
        let seeded = worker
            .store
            .writer()
            .write(|tx| github_events::seed(tx, UnixMillis::now()))
            .is_ok();
        if seeded {
            break;
        }
        failures = failures.saturating_add(1);
        stop.wait(backoff(config.min_backoff, config.max_backoff, failures));
    }
    loop {
        // Read before the stop flag: a drop that lands in between has already moved the generation.
        let seen = worker.store.changes().generation();
        if stop.requested() {
            break;
        }
        redeliver.turn(&worker.apps, config.look, stop, notice);
        let polled = Instant::now();
        let work = match worker
            .store
            .read(|c| github_events::due(c, UnixMillis::now()))
        {
            Ok(work) => work,
            Err(_) => {
                failures = failures.saturating_add(1);
                stop.wait(backoff(config.min_backoff, config.max_backoff, failures));
                continue;
            }
        };
        let Some(work) = work else {
            failures = 0;
            let ceiling = polled + config.idle;
            let ceiling = redeliver.due().map_or(ceiling, |due| due.min(ceiling));
            let gap = COMMIT_GAP.min(config.idle);
            stop.idle(
                &worker.store,
                seen,
                polled,
                ceiling,
                gap,
                github_events::next_due_ms,
            );
            continue;
        };
        let outcome = worker.installation(&work);
        let unrecorded = outcome == STORE;
        if unrecorded {
            failures = failures.saturating_add(1);
        } else {
            failures = 0;
        }
        notice(&Notice::Installation { outcome });
        if unrecorded {
            stop.wait(backoff(config.min_backoff, config.max_backoff, failures));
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
        let Some(app) = self.apps.app(target.app) else {
            return self.settle(work, true).into();
        };
        let mut installed = match app.installation_status(target.external, UnixMillis::now().0) {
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
            match self.repositories(&app, &installed, &work.id) {
                Ok(changes) => changes,
                Err(()) => return self.settle(work, true).into(),
            }
        };
        let snapshot = sources_forge::Snapshot {
            app: target.app,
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
            write: sentinel_core::WritePermissions::grants(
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
        app: &App,
        installed: &Installation,
        row: &[u8; 16],
    ) -> Result<(Vec<Change>, bool), ()> {
        let token = app
            .reconciliation_token(installed, UnixMillis::now().0)
            .map_err(|_| ())?;
        let list = app.installation_repositories(&token).map_err(|_| ())?;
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
