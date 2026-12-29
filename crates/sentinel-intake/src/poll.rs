//! The cursor and the delivery it produced commit in one transaction, so a restart neither skips nor replays a change.

use std::{
    collections::HashSet,
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use sentinel_auth::sealed::Key;
use sentinel_core::{RepoId, TenantId, UnixMillis};
use sentinel_github::apps::Apps;
use sentinel_protocol::source::{Access, ref_matches};
use sentinel_store::{Changes, Error as StoreError, Store, forge_repos, poll};

use crate::{
    head::{self, Heads},
    pool::{Busy, Next, Pace, Pool, Share, Work},
    source,
};

pub trait Lister: Send + Sync {
    fn refs(
        &self,
        request: &ListRequest<'_>,
    ) -> Result<Vec<sentinel_git::RefTip>, sentinel_git::Error>;

    /// One ref's tip, asked for by name: a schedule reads one ref and never lists a repository's
    /// whole head and tag set to find it. The default branch comes in the same answer.
    fn tip(&self, request: &TipRequest<'_>) -> Result<sentinel_git::Asked, sentinel_git::Error>;

    /// The default branch alone; `max_refs` of the request is not read. A listing cannot have it: asked for whole
    /// kinds of refs, a server leaves out HEAD.
    fn head(&self, request: &ListRequest<'_>) -> Result<Option<String>, sentinel_git::Error>;
}

pub struct TipRequest<'a> {
    pub dir: &'a Path,
    pub remote: &'a str,
    pub access: Option<&'a Access>,
    pub ref_name: &'a str,
    pub budget: Duration,
}

pub struct ListRequest<'a> {
    pub dir: &'a Path,
    pub remote: &'a str,
    pub access: Option<&'a Access>,
    pub max_refs: usize,
    pub budget: Duration,
}

pub struct GitLister;

impl Lister for GitLister {
    fn refs(
        &self,
        request: &ListRequest<'_>,
    ) -> Result<Vec<sentinel_git::RefTip>, sentinel_git::Error> {
        sentinel_git::ls_remote(
            request.dir,
            request.remote,
            request.access,
            request.max_refs,
            request.budget,
        )
    }

    fn tip(&self, request: &TipRequest<'_>) -> Result<sentinel_git::Asked, sentinel_git::Error> {
        sentinel_git::ls_remote_ref(
            request.dir,
            request.remote,
            request.access,
            request.ref_name,
            request.budget,
        )
    }

    fn head(&self, request: &ListRequest<'_>) -> Result<Option<String>, sentinel_git::Error> {
        sentinel_git::head(request.dir, request.remote, request.access, request.budget)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub share: Share,
    pub idle: Duration,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
    pub timeout: Duration,
    pub max_refs: usize,
    pub max_failure_backoff_ms: i64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            share: Share::default(),
            idle: Duration::from_millis(250),
            min_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            timeout: Duration::from_secs(20),
            max_refs: 4096,
            max_failure_backoff_ms: 15 * 60 * 1_000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Notice {
    pub repo: RepoId,
    pub outcome: String,
    pub failed: bool,
}

pub struct Poll {
    _pool: Pool,
}

struct Inner {
    store: Arc<Store>,
    key: Option<Arc<Key>>,
    apps: Apps,
    lister: Arc<dyn Lister>,
    heads: Heads,
    work_root: PathBuf,
    config: Config,
    notice: Box<dyn Fn(&Notice) + Send + Sync>,
}

impl Poll {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        store: Arc<Store>,
        key: Option<Arc<Key>>,
        apps: Apps,
        lister: Arc<dyn Lister>,
        work_root: PathBuf,
        config: Config,
        notice: impl Fn(&Notice) + Send + Sync + 'static,
    ) -> std::io::Result<Poll> {
        fs::create_dir_all(&work_root)?;
        if let Ok(entries) = fs::read_dir(&work_root) {
            for entry in entries.flatten() {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        let pace = Pace {
            idle: config.idle,
            min_backoff: config.min_backoff,
            max_backoff: config.max_backoff,
        };
        let inner = Inner {
            store,
            key,
            apps,
            lister,
            heads: Heads::default(),
            work_root,
            config,
            notice: Box::new(notice),
        };
        Ok(Poll {
            _pool: Pool::start("sentinel-poll", inner, config.share, pace)?,
        })
    }
}

impl Work for Inner {
    type Item = poll::Config;

    fn key(config: &poll::Config) -> (TenantId, RepoId) {
        (config.tenant, config.repo)
    }

    fn changes(&self) -> &Changes {
        self.store.changes()
    }

    fn next(&self, mut busy: Busy) -> Result<Next<poll::Config>, StoreError> {
        let free = busy.free();
        let (items, due) = self.store.read(|conn| {
            let now = UnixMillis::now();
            let due = poll::next_due(conn)?;
            let items = if free == 0 || due.is_none_or(|due| due > now) {
                Vec::new()
            } else {
                poll::due_where(conn, now, free, |tenant, repo| busy.admit(tenant, repo))?
            };
            Ok((items, due))
        })?;
        Ok(Next {
            items,
            again: false,
            due,
        })
    }

    fn run(&self, config: poll::Config, stop: &AtomicBool) -> Result<(), StoreError> {
        let polled = catch_unwind(AssertUnwindSafe(|| self.poll_one(&config, stop)));
        let notice = match polled {
            Ok(Ok(notice)) => notice,
            Ok(Err(error)) => Some(self.fail(&config, &format!("store: {error}"))?),
            Err(_) => Some(self.fail(&config, "the poll panicked")?),
        };
        if let Some(notice) = notice {
            (self.notice)(&notice);
        }
        Ok(())
    }

    fn failed(&self, _: &StoreError) {}
}

impl Inner {
    /// One poll and what it found, or nothing when a stop cut it short: the row stays due.
    fn poll_one(
        &self,
        config: &poll::Config,
        stop: &AtomicBool,
    ) -> Result<Option<Notice>, StoreError> {
        let repo = config.repo;
        // Revoked bindings drop their config; suspended ones back off because they may return.
        let binding = match source::classify(&self.store, repo)? {
            source::Lookup::Bound(binding) => binding,
            source::Lookup::Unbound | source::Lookup::Unusable("binding_revoked") => {
                self.store
                    .writer()
                    .write(move |tx| poll::drop_config(tx, repo))?;
                return Ok(Some(Notice {
                    repo,
                    outcome: "unbound".into(),
                    failed: false,
                }));
            }
            source::Lookup::Unusable(reason) => return self.fail(config, reason).map(Some),
        };
        if !source::destination_allowed(&self.store, &binding) {
            return self.fail(config, "destination_refused").map(Some);
        }

        let now = UnixMillis::now();
        let access =
            match source::issue(&self.store, self.key.as_deref(), &self.apps, &binding, now) {
                Ok(access) => access,
                Err(error) => return self.fail(config, &error.to_string()).map(Some),
            };

        let dir = self.work_root.join(repo.to_string());
        let request = ListRequest {
            dir: &dir,
            remote: &access.binding.remote,
            access: Some(&access),
            max_refs: self.config.max_refs,
            budget: self.config.timeout,
        };
        let tips = match self.lister.refs(&request) {
            Ok(tips) => tips,
            Err(_) if stop.load(Ordering::Acquire) => return Ok(None),
            Err(error) => return self.fail(config, &error.to_string()).map(Some),
        };

        // A default branch that is no longer there was renamed: another one is it by now.
        let renamed = binding.forge.is_none()
            && self
                .store
                .read(|c| forge_repos::default_branch(c, repo))?
                .is_some_and(|branch| {
                    let of = |tip: &sentinel_git::RefTip| {
                        tip.name.strip_prefix("refs/heads/") == Some(&*branch)
                    };
                    !tips.iter().any(of)
                });

        let mut seen = HashSet::with_capacity(tips.len());
        let tips: Vec<poll::Tip> = tips
            .into_iter()
            .filter(|tip| config.refs.iter().any(|p| ref_matches(p, &tip.name)))
            .filter(|tip| seen.insert(tip.name.clone()))
            .map(|tip| poll::Tip {
                name: tip.name,
                oid: tip.oid,
                peeled: tip.peeled,
            })
            .collect();

        let interval_ms = config.interval_ms;
        let admitted = self.store.writer().write(move |tx| {
            let now = UnixMillis::now();
            let admitted = poll::admit(tx, repo, &tips, now)?;
            let next = now.0 + interval_ms + jitter(repo, interval_ms);
            poll::schedule(tx, repo, next, 0, None, now)?;
            Ok(admitted)
        })?;
        // Behind what was found, which does not wait for it.
        if (self.heads.due(repo) || renamed) && !stop.load(Ordering::Acquire) {
            match self.lister.head(&request) {
                Ok(branch) => head::heard(&self.store, &binding, branch.as_deref())?,
                Err(_) => self.heads.failed(repo),
            }
        }
        let outcome = match admitted {
            None => "disabled".to_owned(),
            Some(a) if a.baseline > 0 => format!("baseline:{}", a.baseline),
            Some(a) => {
                let mut parts = Vec::with_capacity(4);
                if a.created > 0 {
                    parts.push(format!("created:{}", a.created));
                }
                if a.moved > 0 {
                    parts.push(format!("moved:{}", a.moved));
                }
                if a.deleted > 0 {
                    parts.push(format!("deleted:{}", a.deleted));
                }
                if a.deferred > 0 {
                    parts.push(format!("deferred:{}", a.deferred));
                }
                if parts.is_empty() {
                    "unchanged".to_owned()
                } else {
                    parts.join(",")
                }
            }
        };
        Ok(Some(Notice {
            repo,
            outcome,
            failed: false,
        }))
    }

    fn fail(&self, config: &poll::Config, reason: &str) -> Result<Notice, StoreError> {
        let repo = config.repo;
        let failures = config.failures + 1;
        let backoff = (config.interval_ms << failures.min(6) as u32)
            .min(self.config.max_failure_backoff_ms)
            .max(config.interval_ms);
        // A byte cut through a multibyte character would panic, so truncate on a char boundary.
        let reason = truncate_chars(reason, 256).to_owned();
        let stored = reason.clone();
        self.store.writer().write(move |tx| {
            let now = UnixMillis::now();
            poll::schedule(tx, repo, now.0 + backoff, failures, Some(&stored), now)
        })?;
        Ok(Notice {
            repo,
            outcome: format!("failed:{reason}"),
            failed: true,
        })
    }
}

fn truncate_chars(text: &str, max: usize) -> &str {
    &text[..text.floor_char_boundary(max)]
}

fn jitter(repo: RepoId, interval_ms: i64) -> i64 {
    let spread = (interval_ms / 4).max(1) as u64;
    let bytes: [u8; 8] = repo.as_bytes()[..8].try_into().unwrap_or_default();
    (u64::from_le_bytes(bytes) % spread) as i64
}
