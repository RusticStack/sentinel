//! Remote work never runs inside a writer transaction, so the writer is never held over the network.
//! A pull request whose head lives in another repository is refused: Git refs alone do not prove fork trust.

use std::{
    fs,
    mem::DropGuard,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use sentinel_auth::sealed::Key;
use sentinel_core::{Labelled, RunId, UnixMillis};
use sentinel_github::apps::Apps;
use sentinel_pipeline::{
    CompiledPipeline, Event, EventKind, PinnedSource, RunSpec,
    permissions::{Access, Scope},
};
use sentinel_store::{
    Error as StoreError, Store, actions_imports,
    intake::{self, Delivery, MergeDelivery, PrDelivery},
    overview,
    provenance::Provenance,
    runner, runs,
    secrets::Login,
    sources_forge, space,
};

use crate::{
    head::{self, Heads},
    images::{self, Images},
    pin::{Questions, Unpinned},
    poll::{ListRequest, Lister, TipRequest},
    source,
};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub budget: Duration,
    pub max_pipeline_bytes: usize,
    pub ancestry_depth: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            budget: Duration::from_secs(120),
            max_pipeline_bytes: sentinel_protocol::limits::MAX_PIPELINE_FILE_BYTES,
            ancestry_depth: 1024,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Dispatched {
        run: RunId,
        /// What kept other pipelines of the same document from running beside it.
        refused: Option<String>,
    },
    Ignored(&'static str),
    Failed {
        reason: &'static str,
        detail: Option<String>,
    },
    Retried {
        reason: &'static str,
        detail: Option<String>,
        /// How long a server that limits requests or is down asked to be left alone. Without it the attempts are counted.
        pause: Option<Duration>,
    },
    Skipped,
}

impl Outcome {
    pub fn describe(&self) -> String {
        match self {
            Self::Dispatched { run, .. } => format!("dispatched:{run}"),
            Self::Ignored(reason) => format!("ignored:{reason}"),
            Self::Failed { reason, .. } => format!("failed:{reason}"),
            Self::Retried { reason, .. } => format!("retried:{reason}"),
            Self::Skipped => "skipped".into(),
        }
    }

    /// What `describe` leaves out.
    pub fn into_detail(self) -> Option<String> {
        match self {
            Self::Dispatched { refused, .. } => refused,
            Self::Failed { detail, .. } | Self::Retried { detail, .. } => detail,
            Self::Ignored(_) | Self::Skipped => None,
        }
    }
}

pub struct FileRequest<'a> {
    pub work: &'a std::path::Path,
    pub remote: &'a str,
    pub access: Option<&'a sentinel_protocol::source::Access>,
    pub sha: &'a str,
    /// The ref that `sha` is or was on, if one is known.
    pub ref_name: Option<&'a str>,
    pub path: &'a str,
    pub max_bytes: usize,
    pub budget: Duration,
}

pub struct MergeRequest<'a> {
    pub work: &'a std::path::Path,
    pub remote: &'a str,
    pub access: Option<&'a sentinel_protocol::source::Access>,
    pub merge_ref: &'a str,
    pub head: &'a str,
    pub base: Option<sentinel_git::Base<'a>>,
    pub path: &'a str,
    pub max_bytes: usize,
    pub budget: Duration,
}

pub struct AncestryRequest<'a> {
    pub work: &'a std::path::Path,
    pub remote: &'a str,
    pub access: Option<&'a sentinel_protocol::source::Access>,
    pub ancestor: &'a str,
    pub tip: &'a str,
    pub depth: u32,
    pub budget: Duration,
}

#[derive(Clone, Copy)]
pub struct ChangedRequest<'a> {
    /// Where `commit` was read.
    pub work: &'a std::path::Path,
    pub remote: &'a str,
    pub access: Option<&'a sentinel_protocol::source::Access>,
    /// `None`: the first parent of `commit`.
    pub base: Option<&'a str>,
    pub commit: &'a str,
    pub max_files: usize,
    pub budget: Duration,
}

pub trait Fetch: Send + Sync {
    fn file_at(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error>;
    fn merge_at(
        &self,
        request: MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error>;
    /// The file as the first parent of `sha` has it, where `sha` was read into `work` before.
    fn parent_file(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        let _ = request;
        Err(sentinel_git::Error::UnsupportedPlatform)
    }
    fn is_ancestor(&self, request: AncestryRequest<'_>) -> Result<bool, sentinel_git::Error>;
    /// An error means that nobody knows what changed, never that nothing did.
    fn changed(&self, request: ChangedRequest<'_>) -> Result<Vec<String>, sentinel_git::Error> {
        let _ = request;
        Err(sentinel_git::Error::UnsupportedPlatform)
    }
    /// The default branch as it is now; `sha` of the request is not read.
    fn overview(
        &self,
        request: FileRequest<'_>,
    ) -> Result<Option<sentinel_git::Overview>, sentinel_git::Error> {
        let _ = request;
        Err(sentinel_git::Error::UnsupportedPlatform)
    }
    /// Every branch with its tip; `sha`, `path` and `max_bytes` of the request are not read.
    fn branches(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::Branches, sentinel_git::Error> {
        let _ = request;
        Err(sentinel_git::Error::UnsupportedPlatform)
    }
}

/// What a repository makes the controller store while it is read is bounded, and a disk that is short of space takes none.
struct Bounded {
    fetch: Arc<dyn Fetch>,
    store: Arc<Store>,
    space: Option<Arc<space::Admission>>,
    under_way: AtomicU64,
}

impl Bounded {
    fn within<T>(
        &self,
        read: impl FnOnce(&dyn Fetch) -> Result<T, sentinel_git::Error>,
    ) -> Result<T, sentinel_git::Error> {
        let limit = self.store.settings().storage.source_fetch_bytes;
        let others = self.under_way.fetch_add(1, Ordering::Relaxed);
        let _under_way = DropGuard::new(&self.under_way, |count| {
            count.fetch_sub(1, Ordering::Relaxed);
        });
        // Not charged: almost every read stays far below the limit, and a charge would close the store to everyone else.
        if let Some(space) = &self.space {
            space
                .check(limit.saturating_mul(others + 1))
                .map_err(|_| sentinel_git::Error::Io(std::io::ErrorKind::StorageFull.into()))?;
        }
        sentinel_git::fetch_limit_scope(limit, || read(&*self.fetch))
    }
}

impl Fetch for Bounded {
    fn file_at(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.within(|fetch| fetch.file_at(request))
    }

    fn merge_at(
        &self,
        request: MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.within(|fetch| fetch.merge_at(request))
    }

    fn parent_file(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.within(|fetch| fetch.parent_file(request))
    }

    fn is_ancestor(&self, request: AncestryRequest<'_>) -> Result<bool, sentinel_git::Error> {
        self.within(|fetch| fetch.is_ancestor(request))
    }

    fn changed(&self, request: ChangedRequest<'_>) -> Result<Vec<String>, sentinel_git::Error> {
        self.within(|fetch| fetch.changed(request))
    }

    fn overview(
        &self,
        request: FileRequest<'_>,
    ) -> Result<Option<sentinel_git::Overview>, sentinel_git::Error> {
        self.within(|fetch| fetch.overview(request))
    }

    fn branches(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::Branches, sentinel_git::Error> {
        // Only listed: nothing is stored.
        self.fetch.branches(request)
    }
}

fn disk_full(error: &sentinel_git::Error) -> bool {
    matches!(error, sentinel_git::Error::Io(e) if e.kind() == std::io::ErrorKind::StorageFull)
}

/// Why a repository that was read will not be read better the next time.
fn hopeless(error: &sentinel_git::Error) -> Option<&'static str> {
    match error {
        sentinel_git::Error::Remote {
            cause: sentinel_git::Cause::NotOnRef,
            ..
        } => Some("commit_not_on_ref"),
        sentinel_git::Error::FetchLimit(_) => Some("source_too_large"),
        _ => None,
    }
}

/// How soon a delivery that found the disk too full looks again.
const SPACE_PAUSE: Duration = Duration::from_secs(60);

/// Longest that asking for a default branch holds a place of the lane.
const HEAD_BUDGET: Duration = Duration::from_secs(20);

/// A commit's pipeline file.
pub struct Committed {
    pub commit: String,
    pub file: Vec<u8>,
}

#[derive(Debug)]
pub enum Uncommitted {
    NoRef,
    /// It is not among the newest commits of the ref that are looked through.
    NotOnRef,
    Git(sentinel_git::Error),
}

pub struct GitFetch;

impl Fetch for GitFetch {
    fn file_at(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        sentinel_git::file_at(
            request.work,
            request.remote,
            request.access,
            request.sha,
            request.ref_name,
            request.path,
            request.max_bytes,
            request.budget,
        )
    }

    fn merge_at(
        &self,
        request: MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        sentinel_git::file_at_merge(
            request.work,
            request.remote,
            request.access,
            sentinel_git::Merge {
                r#ref: request.merge_ref,
                head: request.head,
                base: request.base,
            },
            request.path,
            request.max_bytes,
            request.budget,
        )
    }

    fn parent_file(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        sentinel_git::file_at_parent(
            request.work,
            request.remote,
            request.access,
            request.sha,
            request.path,
            request.max_bytes,
            request.budget,
        )
    }

    fn is_ancestor(&self, request: AncestryRequest<'_>) -> Result<bool, sentinel_git::Error> {
        sentinel_git::is_ancestor(
            request.work,
            request.remote,
            request.access,
            request.ancestor,
            request.tip,
            request.depth,
            request.budget,
        )
    }

    fn changed(&self, request: ChangedRequest<'_>) -> Result<Vec<String>, sentinel_git::Error> {
        sentinel_git::changed_files(
            request.work,
            request.remote,
            request.access,
            request.base,
            request.commit,
            request.max_files,
            request.budget,
        )
    }

    fn overview(
        &self,
        request: FileRequest<'_>,
    ) -> Result<Option<sentinel_git::Overview>, sentinel_git::Error> {
        sentinel_git::overview(
            request.work,
            request.remote,
            request.access,
            request.path,
            request.max_bytes,
            request.budget,
        )
    }

    fn branches(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::Branches, sentinel_git::Error> {
        sentinel_git::branches(request.work, request.remote, request.access, request.budget)
    }
}

/// The pipelines of one document the event matched: those pinned at one revision with their images,
/// ready to create runs from and never none, and those that cannot run.
struct Pinned {
    ready: Vec<(RunSpec, Vec<(String, String)>)>,
    refused: Vec<intake::Refusal>,
    /// Those of the document that the event did not match.
    others: Vec<CompiledPipeline>,
}

/// The pipelines of the base branch that run for pull requests and that a pull request keeps from running for itself.
/// `others` are the pipelines of its merge that do not want it.
fn dropped(
    base: &str,
    event: &Event<'_>,
    others: Option<&[CompiledPipeline]>,
) -> Vec<intake::Refusal> {
    // One that does not compile there runs for nobody.
    sentinel_pipeline::compile_document(base)
        .unwrap_or_default()
        .into_iter()
        .filter(|was| was.on.admits(event))
        .filter(|was| others.is_none_or(|now| now.iter().any(|now| now.name == was.name)))
        .map(|was| intake::Refusal {
            pipeline: was.name,
            reason: "pull_request_dropped",
            detail: "the pull request takes `pull_request` out of `on:`".into(),
        })
        .collect()
}

/// A pinned pipeline with the provenance its run records and the jobs its change does not concern, ready to create.
type Part = (RunSpec, Vec<(String, String)>, Provenance, Vec<bool>);

pub struct Resolver {
    store: Arc<Store>,
    key: Option<Arc<Key>>,
    apps: Apps,
    fetch: Bounded,
    lister: Arc<dyn Lister>,
    heads: Heads,
    images: Arc<Images>,
    work_root: PathBuf,
    config: Config,
}

impl Resolver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<Store>,
        key: Option<Arc<Key>>,
        apps: Apps,
        fetch: Arc<dyn Fetch>,
        lister: Arc<dyn Lister>,
        work_root: PathBuf,
        config: Config,
    ) -> std::io::Result<Resolver> {
        fs::create_dir_all(&work_root)?;
        if let Ok(entries) = fs::read_dir(&work_root) {
            for entry in entries.flatten() {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        Ok(Resolver {
            key,
            apps,
            fetch: Bounded {
                fetch,
                store: Arc::clone(&store),
                space: None,
                under_way: AtomicU64::new(0),
            },
            lister,
            heads: Heads::default(),
            images: Arc::new(Images::of_store(Arc::clone(&store))),
            store,
            work_root,
            config,
        })
    }

    /// The repository's source, if this controller may read it now.
    pub fn source(
        &self,
        repo: sentinel_core::RepoId,
    ) -> Result<Option<source::Binding>, StoreError> {
        Ok(match source::classify(&self.store, repo)? {
            source::Lookup::Bound(binding)
                if source::destination_allowed(&self.store, &binding) =>
            {
                Some(*binding)
            }
            _ => None,
        })
    }

    /// One file at a commit, as [`Fetch::file_at`] reads the pipeline file: over the network, in `budget` at most.
    pub fn source_file(
        &self,
        binding: &source::Binding,
        sha: &str,
        ref_name: Option<&str>,
        path: &str,
        max_bytes: usize,
        budget: Duration,
    ) -> Result<Vec<u8>, sentinel_git::Error> {
        self.reading(binding, |work, access| {
            let request = FileRequest {
                work,
                remote: &binding.metadata.binding.remote,
                access: Some(access),
                sha,
                ref_name,
                path,
                max_bytes,
                budget,
            };
            Ok(self.fetch.file_at(request)?.bytes)
        })
    }

    /// The pipeline file of a commit that is on this ref now, both read from the source itself: over the network, for each
    /// of its up to three steps in `budget` at most. Without `sha` it is the newest commit.
    ///
    /// A server gives a commit to whoever names it, also one that only a fork has, so the ref is what proves it.
    pub fn committed(
        &self,
        binding: &source::Binding,
        ref_name: &str,
        sha: Option<&str>,
        budget: Duration,
    ) -> Result<Committed, Uncommitted> {
        self.reading(binding, |work, access| {
            let remote = &*binding.metadata.binding.remote;
            let access = Some(access);
            let asked = self.lister.tip(&TipRequest {
                dir: work,
                remote,
                access,
                ref_name,
                budget,
            })?;
            self.heard(binding, asked.default.as_deref());
            let Some(tip) = asked.tip else {
                return Ok(Err(Uncommitted::NoRef));
            };
            let tip = tip.peeled.unwrap_or(tip.oid);
            let sha = sha.unwrap_or(&tip);
            if sha != tip {
                let ancestry = work.join("ancestry");
                fs::create_dir(&ancestry).map_err(sentinel_git::Error::Io)?;
                if !self.fetch.is_ancestor(AncestryRequest {
                    work: &ancestry,
                    remote,
                    access,
                    ancestor: sha,
                    tip: &tip,
                    depth: self.config.ancestry_depth,
                    budget,
                })? {
                    return Ok(Err(Uncommitted::NotOnRef));
                }
            }
            let files = work.join("file");
            fs::create_dir(&files).map_err(sentinel_git::Error::Io)?;
            let fetched = self.fetch.file_at(FileRequest {
                work: &files,
                remote,
                access,
                sha,
                ref_name: Some(ref_name),
                path: &binding.metadata.binding.pipeline_path,
                max_bytes: self.config.max_pipeline_bytes,
                budget,
            })?;
            Ok(Ok(Committed {
                commit: fetched.commit,
                file: fetched.bytes,
            }))
        })
        .map_err(Uncommitted::Git)?
    }

    /// Why the App cannot give a job of this pipeline what it declares, or that GitHub could not be asked.
    pub fn ungranted(
        &self,
        binding: &source::Binding,
        spec: &RunSpec,
    ) -> Result<Result<Option<String>, Outcome>, StoreError> {
        let mut specs = vec![spec.clone()];
        let refused = self.granted(binding, &mut specs, &Event::manual(), None)?;
        Ok(refused.map(|refused| detail_of(&refused)))
    }

    /// The default branch as it is now, with its pipeline file: over the network, in `budget` at most.
    pub fn overview(
        &self,
        binding: &source::Binding,
        budget: Duration,
    ) -> Result<Option<sentinel_git::Overview>, sentinel_git::Error> {
        self.reading(binding, |work, access| {
            let found = self.fetch.overview(FileRequest {
                work,
                remote: &binding.metadata.binding.remote,
                access: Some(access),
                sha: "",
                ref_name: None,
                path: &binding.metadata.binding.pipeline_path,
                max_bytes: self.config.max_pipeline_bytes,
                budget,
            })?;
            self.heard(binding, found.as_ref().and_then(|of| of.branch.as_deref()));
            Ok(found)
        })
    }

    /// Its branches as they are now: over the network, in `budget` at most.
    pub fn branches(
        &self,
        binding: &source::Binding,
        budget: Duration,
    ) -> Result<sentinel_git::Branches, sentinel_git::Error> {
        self.reading(binding, |work, access| {
            let found = self.fetch.branches(FileRequest {
                work,
                remote: &binding.metadata.binding.remote,
                access: Some(access),
                sha: "",
                ref_name: None,
                path: "",
                max_bytes: 0,
                budget,
            })?;
            self.heard(binding, found.default.as_deref());
            Ok(found)
        })
    }

    /// Keeps the default branch a remote named beside what it was asked for. That a write failed is no reason to refuse
    /// the answer: whoever hears it next writes it.
    fn heard(&self, binding: &source::Binding, branch: Option<&str>) {
        let _ = head::heard(&self.store, binding, branch);
    }

    /// Asks a Git server that only sends hooks for its default branch, which no hook names.
    fn ask_head(&self, delivery: &Delivery) -> Result<(), StoreError> {
        if delivery.provider != "generic" || !self.heads.due(delivery.repo) {
            return Ok(());
        }
        let Some(binding) = self.source(delivery.repo)? else {
            return Ok(());
        };
        let asked = self.reading(&binding, |work, access| {
            self.lister.head(&ListRequest {
                dir: work,
                remote: &binding.metadata.binding.remote,
                access: Some(access),
                max_refs: 0,
                budget: self.config.budget.min(HEAD_BUDGET),
            })
        });
        match asked {
            Ok(branch) => head::heard(&self.store, &binding, branch.as_deref()),
            Err(_) => {
                self.heads.failed(delivery.repo);
                Ok(())
            }
        }
    }

    /// Whether a push that does not follow what ran last is about a commit the branch has left behind. `tip` is what ran
    /// last, and `None` when that was the branch's deletion.
    fn outdated(
        &self,
        delivery: &Delivery,
        binding: &source::Binding,
        access: &sentinel_protocol::source::Access,
        tip: Option<&str>,
        new_sha: &str,
    ) -> Result<bool, sentinel_git::Error> {
        let work = self.work_root.join(format!("{}-ancestry", delivery.id));
        let _scratch = Scratch(work.clone());
        fs::create_dir(&work).map_err(sentinel_git::Error::Io)?;
        let part_of = |tip: &str, dir: &str| {
            let work = work.join(dir);
            fs::create_dir(&work).map_err(sentinel_git::Error::Io)?;
            self.fetch.is_ancestor(AncestryRequest {
                work: &work,
                remote: &binding.metadata.binding.remote,
                access: Some(access),
                ancestor: new_sha,
                tip,
                depth: self.config.ancestry_depth,
                budget: self.config.budget,
            })
        };
        if let Some(tip) = tip
            && part_of(tip, "last")?
        {
            return Ok(true);
        }
        // Not in what ran last: the branch was rewritten either by this push or since. Only the branch itself knows.
        let current = match self.ref_now(delivery, binding, access, &work.join("ref")) {
            Ok(Some(current)) => current,
            Ok(None) => return Ok(true),
            // A name that cannot be asked for alone.
            Err(sentinel_git::Error::Preparation(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        // A server that answers from a copy may not have the push yet, and dropping it then would lose it.
        if current == new_sha || Some(&*current) == delivery.old_sha.as_deref() {
            return Ok(false);
        }
        Ok(Some(&*current) == tip || !part_of(&current, "now")?)
    }

    /// The commit the delivery's ref has at the remote now.
    fn ref_now(
        &self,
        delivery: &Delivery,
        binding: &source::Binding,
        access: &sentinel_protocol::source::Access,
        dir: &std::path::Path,
    ) -> Result<Option<String>, sentinel_git::Error> {
        let Some(ref_name) = delivery.ref_name.as_deref() else {
            return Err(sentinel_git::Error::Preparation("no ref is named".into()));
        };
        let asked = self.lister.tip(&TipRequest {
            dir,
            remote: &binding.metadata.binding.remote,
            access: Some(access),
            ref_name,
            budget: self.config.budget,
        })?;
        Ok(asked.tip.map(|tip| tip.peeled.unwrap_or(tip.oid)))
    }

    /// Reads a source with its own credential, in a directory that goes afterwards.
    fn reading<T>(
        &self,
        binding: &source::Binding,
        read: impl FnOnce(
            &std::path::Path,
            &sentinel_protocol::source::Access,
        ) -> Result<T, sentinel_git::Error>,
    ) -> Result<T, sentinel_git::Error> {
        let access = source::issue(
            &self.store,
            self.key.as_deref(),
            &self.apps,
            binding,
            UnixMillis::now(),
        )
        .map_err(|e| sentinel_git::Error::Remote {
            cause: sentinel_git::Cause::Auth,
            what: e.to_string(),
        })?;
        let work = self.work_root.join(format!("read-{}", RunId::new()));
        let _scratch = Scratch(work.clone());
        fs::create_dir(&work).map_err(sentinel_git::Error::Io)?;
        read(&work, &access)
    }

    pub fn images(&self) -> &Arc<Images> {
        &self.images
    }

    /// Shares what is known of images with whoever else creates runs.
    #[must_use]
    pub fn with_images(mut self, images: Arc<Images>) -> Resolver {
        self.images = images;
        self
    }

    /// Reads no repository while the disk behind `space` is too full for it.
    #[must_use]
    pub fn with_space(mut self, space: Arc<space::Admission>) -> Resolver {
        self.fetch.space = Some(space);
        self
    }

    pub fn resolve(&self, delivery: &Delivery, now: UnixMillis) -> Result<Outcome, StoreError> {
        let outcome = self.settled(delivery, now)?;
        // Behind the run, which does not wait for it, and only once the server answered.
        if !matches!(outcome, Outcome::Retried { .. } | Outcome::Skipped) {
            let _ = self.ask_head(delivery);
        }
        Ok(outcome)
    }

    fn settled(&self, delivery: &Delivery, now: UnixMillis) -> Result<Outcome, StoreError> {
        if delivery.state != intake::State::Ready {
            return Ok(Outcome::Skipped);
        }
        let binding = match source::classify(&self.store, delivery.repo)? {
            source::Lookup::Bound(binding) => binding,
            source::Lookup::Unbound => {
                return self.settle(
                    delivery,
                    Outcome::Failed {
                        reason: "binding_revoked",
                        detail: None,
                    },
                    now,
                );
            }
            source::Lookup::Unusable(reason) => {
                return self.settle(
                    delivery,
                    Outcome::Failed {
                        reason,
                        detail: None,
                    },
                    now,
                );
            }
        };
        if !source::destination_allowed(&self.store, &binding) {
            return self.settle(
                delivery,
                Outcome::Failed {
                    reason: "destination_refused",
                    detail: None,
                },
                now,
            );
        }

        // A GitHub-orchestrated job: no pipeline, no fetch, no lease of this build's own.
        if delivery.event == runner::EVENT {
            return self.runner_job(delivery, now);
        }

        // One point read, and only for the event class that has terms to read.
        let (pr, merge): (Option<PrDelivery>, Option<MergeDelivery>) = match delivery.event.as_str()
        {
            "pull_request" => (self.store.read(|c| intake::pr_for(c, delivery.id))?, None),
            "merge_group" => (
                None,
                self.store.read(|c| intake::merge_for(c, delivery.id))?,
            ),
            _ => (None, None),
        };
        if let Some(merge) = merge.as_ref()
            && let Some(outcome) = self.merge_group(delivery, merge, now)?
        {
            return Ok(outcome);
        }
        let mut plan = match self.plan(delivery, pr.as_ref(), merge.as_ref(), &binding) {
            Ok(plan) => plan,
            Err(outcome) => return self.settle(delivery, outcome, now),
        };
        if self.own_doing(delivery, &binding, &plan.event(), None)? {
            return self.settle(delivery, Outcome::Ignored("own_token"), now);
        }

        // A merge group is its own stream: its ordering and duplication are the
        // group's (above), never the base branch push stream's — the queue branch
        // commit is not history of the base branch and must not be judged by it.
        // A pull request that comes back to a branch looks like the delivery that was built there, but the newest
        // check on its head is about the branch between.
        let unordered = plan.kind == EventKind::MergeGroup || pr.as_ref().is_some_and(retargeted);
        let prove_stale = if unordered {
            None
        } else {
            let stream = plan.policy_ref.clone();
            let (tenant, repo, number) = (delivery.tenant, delivery.repo, plan.pr_number);
            let head = pr.as_ref().map(|pr| pr.head_sha.clone());
            let previous = self.store.read(move |c| {
                let Some(number) = number else {
                    return intake::last_dispatched(c, tenant, repo, &stream);
                };
                let last = intake::last_dispatched_pull(c, tenant, repo, number)?;
                // The event of a push can still name the merge of the head before it, and then nothing in the delivery
                // itself is new.
                Ok(match &last {
                    Some(last) if intake::pr_for(c, last.id)?.map(|pr| pr.head_sha) != head => None,
                    _ => last,
                })
            })?;
            match order(delivery, previous.as_ref(), plan.kind) {
                Order::Settle(outcome) => return self.settle(delivery, outcome, now),
                Order::New => None,
                Order::Prove { tip } => Some(tip),
            }
        };

        // Everything from here on is work on input the controller does not control.
        let begun = delivery.clone();
        match self
            .store
            .writer()
            .write(move |tx| intake::begin(tx, &begun, now))
        {
            Ok(intake::Retry::Scheduled { .. }) => {}
            Ok(intake::Retry::Exhausted) => {
                return Ok(Outcome::Failed {
                    reason: "resolution_attempts",
                    detail: None,
                });
            }
            Err(StoreError::Conflict) => return Ok(Outcome::Skipped),
            Err(e) => return Err(e),
        }

        // Before the source is read: until GitHub was asked for the pull request there may be nothing to read.
        let mut unread = None;
        if plan.kind == EventKind::PullRequest
            && let (Some(pr), Some(grant)) = (&pr, &binding.forge)
        {
            match self.test_merge(grant, pr) {
                TestMerge::Made => {}
                TestMerge::Unread(why) => unread = why,
                TestMerge::Pending { met, pause } => {
                    return self.await_merge(delivery, met, pause, now);
                }
                TestMerge::Conflict => return self.conflict(delivery, now),
                TestMerge::Gone => {
                    return self.settle(delivery, Outcome::Ignored("superseded"), now);
                }
            }
        }

        let access =
            match source::issue(&self.store, self.key.as_deref(), &self.apps, &binding, now) {
                Ok(access) => access,
                Err(source::Error::Refused(why)) => {
                    return self.settle(
                        delivery,
                        Outcome::Failed {
                            reason: why,
                            detail: None,
                        },
                        now,
                    );
                }
                Err(source::Error::Unavailable(why)) => {
                    return self.retry(
                        delivery,
                        why,
                        None,
                        intake::Resolution::Failed("resolution_attempts"),
                        now,
                    );
                }
            };

        // A run for a commit behind the newest dispatched tip would cancel that tip's run under cancel_in_progress.
        if let (Some(tip), Some(new_sha)) = (prove_stale, delivery.new_sha.as_deref()) {
            match self.outdated(delivery, &binding, &access, tip.as_deref(), new_sha) {
                Ok(true) => return self.settle(delivery, Outcome::Ignored("superseded"), now),
                Ok(false) => {}
                Err(sentinel_git::Error::UnsupportedPlatform) => {
                    return self.settle(
                        delivery,
                        Outcome::Failed {
                            reason: "source_unavailable",
                            detail: None,
                        },
                        now,
                    );
                }
                Err(e) => return self.unreachable(delivery, &e, now),
            }
        }

        let work = self.work_root.join(delivery.id.to_string());
        let _scratch = Scratch(work.clone());
        fs::create_dir(&work)?;
        let fetched = match &plan.source {
            Revision::Default => {
                let found = self.fetch.overview(FileRequest {
                    work: &work,
                    remote: &binding.metadata.binding.remote,
                    access: Some(&access),
                    sha: "",
                    ref_name: None,
                    path: &binding.metadata.binding.pipeline_path,
                    max_bytes: self.config.max_pipeline_bytes,
                    budget: self.config.budget,
                });
                if let Ok(found) = &found {
                    self.heard(&binding, found.as_ref().and_then(|of| of.branch.as_deref()));
                }
                match found {
                    Ok(Some(sentinel_git::Overview {
                        branch: Some(branch),
                        commit,
                        file: Some(bytes),
                        ..
                    })) if binding
                        .metadata
                        .binding
                        .allows(&format!("refs/heads/{branch}")) =>
                    {
                        plan.checkout_ref = format!("refs/heads/{branch}");
                        Ok(sentinel_git::FetchedFile { commit, bytes })
                    }
                    Ok(_) => return self.settle(delivery, Outcome::Ignored("ref_deleted"), now),
                    Err(error) => Err(error),
                }
            }
            Revision::Commit(sha) => self.fetch.file_at(FileRequest {
                work: &work,
                remote: &binding.metadata.binding.remote,
                access: Some(&access),
                sha,
                ref_name: Some(&plan.checkout_ref),
                path: &binding.metadata.binding.pipeline_path,
                max_bytes: self.config.max_pipeline_bytes,
                budget: self.config.budget,
            }),
            Revision::Merge {
                merge_ref,
                head,
                base,
            } => match self.fetch.merge_at(MergeRequest {
                work: &work,
                remote: &binding.metadata.binding.remote,
                access: Some(&access),
                merge_ref,
                head,
                base: base.as_deref().map(|sha| sentinel_git::Base {
                    r#ref: &plan.policy_ref,
                    sha,
                }),
                path: &binding.metadata.binding.pipeline_path,
                max_bytes: self.config.max_pipeline_bytes,
                budget: self.config.budget,
            }) {
                Err(sentinel_git::Error::Merge) => {
                    return self.await_merge(delivery, unread, Duration::ZERO, now);
                }
                other => other,
            },
        };
        let fetched = match fetched {
            Ok(fetched) => fetched,
            // Every repository of an account may be here, most of them without a pipeline.
            Err(sentinel_git::Error::Missing) => {
                if plan.kind == EventKind::Push {
                    self.note_pushed(delivery, &plan.policy_ref, Vec::new())?;
                }
                return self.settle(delivery, Outcome::Ignored("no_pipeline"), now);
            }
            Err(sentinel_git::Error::TooLarge(_)) => {
                return self.settle(
                    delivery,
                    Outcome::Failed {
                        reason: "pipeline_too_large",
                        detail: None,
                    },
                    now,
                );
            }
            Err(sentinel_git::Error::UnsupportedPlatform) => {
                return self.settle(
                    delivery,
                    Outcome::Failed {
                        reason: "source_unavailable",
                        detail: None,
                    },
                    now,
                );
            }
            Err(e) => return self.unreachable(delivery, &e, now),
        };
        // The pipeline of the branch a pull request was merged into; empty where it has none that could run.
        let before = |merge: &str| match self.fetch.parent_file(FileRequest {
            work: &work,
            remote: &binding.metadata.binding.remote,
            access: Some(&access),
            sha: merge,
            ref_name: None,
            path: &binding.metadata.binding.pipeline_path,
            max_bytes: self.config.max_pipeline_bytes,
            budget: self.config.budget,
        }) {
            Ok(file) => Ok(String::from_utf8(file.bytes).unwrap_or_default()),
            Err(sentinel_git::Error::Missing | sentinel_git::Error::TooLarge(_)) => {
                Ok(String::new())
            }
            Err(e) => Err(e),
        };

        let Ok(text) = String::from_utf8(fetched.bytes) else {
            return self.settle(
                delivery,
                Outcome::Failed {
                    reason: "pipeline_invalid",
                    detail: None,
                },
                now,
            );
        };
        let pinned = match self.pinned_runs(
            &binding,
            &text,
            &fetched.commit,
            &plan.checkout_ref,
            &plan.event(),
            Some(delivery),
            now.0 - delivery.received.0,
        )? {
            Ok(pinned) => pinned,
            Err(Outcome::Retried {
                reason,
                detail,
                pause: Some(pause),
            }) => {
                return self.wait(delivery, reason, detail, pause, now);
            }
            Err(Outcome::Retried { reason, detail, .. }) => {
                return self.retry(
                    delivery,
                    reason,
                    detail,
                    intake::Resolution::Failed("resolution_attempts"),
                    now,
                );
            }
            Err(Outcome::Ignored("no_trigger")) if plan.kind == EventKind::PullRequest => {
                let refusals = match before(&fetched.commit) {
                    Ok(base) => dropped(&base, &plan.event(), None),
                    Err(e) => return self.unreachable(delivery, &e, now),
                };
                if refusals.is_empty() {
                    return self.settle(delivery, Outcome::Ignored("no_trigger"), now);
                }
                let id = delivery.id;
                return match self
                    .store
                    .writer()
                    .write(move |tx| intake::settle_refused(tx, id, &refusals, now))
                {
                    Ok(()) => Ok(Outcome::Ignored("pull_request_dropped")),
                    Err(StoreError::Conflict) => Ok(Outcome::Skipped),
                    Err(e) => Err(e),
                };
            }
            // Most deletions are of no interest to anybody, which is no fault of the pipeline.
            Err(Outcome::Ignored("no_trigger")) if plan.kind == EventKind::Delete => {
                return self.settle(delivery, Outcome::Ignored("ref_deleted"), now);
            }
            Err(outcome) => return self.settle(delivery, outcome, now),
        };
        // Told late, a deletion would take down what belongs to the ref that stands there again.
        if plan.kind == EventKind::Delete {
            let work = self.work_root.join(format!("{}-ref", delivery.id));
            let _scratch = Scratch(work.clone());
            match self.ref_now(delivery, &binding, &access, &work) {
                Ok(None) | Err(sentinel_git::Error::Preparation(_)) => {}
                Ok(Some(_)) => {
                    return self.settle(delivery, Outcome::Ignored("superseded"), now);
                }
                Err(error) => return self.unreachable(delivery, &error, now),
            }
        }
        let left_out = self.left_out(
            &plan,
            &binding,
            &pinned.ready,
            ChangedRequest {
                work: &work,
                remote: &binding.metadata.binding.remote,
                access: Some(&access),
                base: None,
                commit: &fetched.commit,
                max_files: sentinel_pipeline::paths::MAX_CHANGED_FILES,
                budget: self.config.budget,
            },
        )?;
        let mut refusals = pinned.refused;
        // Only one that runs for the push of the same commit can pass there in place of the pull request, so nothing is
        // read for the others.
        if let Some(pr) = &pr
            && let head = format!("refs/heads/{}", pr.head_ref)
            && pinned
                .others
                .iter()
                .any(|other| other.on.admits(&Event::push(&head)))
        {
            match before(&fetched.commit) {
                Ok(base) => refusals.extend(dropped(&base, &plan.event(), Some(&pinned.others))),
                Err(e) => return self.unreachable(delivery, &e, now),
            }
        }
        let refused = detail_of(&refusals);
        let parts: Vec<Part> = pinned
            .ready
            .into_iter()
            .zip(left_out)
            .map(|((spec, images), left_out)| {
                let provenance = plan.provenance(delivery, &binding, &spec, &fetched.commit);
                (spec, images, provenance, left_out)
            })
            .collect();
        let dispatched = delivery.clone();
        // `now` predates the pipeline fetch: stamping jobs with it would count the fetch as queue time.
        let run = match self.store.writer().write(move |tx| {
            let parts: Vec<intake::Part<'_>> = parts
                .iter()
                .map(|(spec, images, provenance, left_out)| intake::Part {
                    spec,
                    images,
                    provenance,
                    left_out,
                })
                .collect();
            let now = UnixMillis::steady();
            let run = intake::dispatch_all(tx, &dispatched, &parts, now)?;
            intake::refuse_pipelines(tx, dispatched.id, &refusals, now)?;
            Ok(run)
        }) {
            Ok(run) => run,
            Err(StoreError::Conflict) => return Ok(Outcome::Skipped),
            Err(e) => return Err(e),
        };
        Ok(Outcome::Dispatched { run, refused })
    }

    /// For each pipeline, which of its jobs the change does not concern: empty when all of them run. A job is left out only
    /// when it is known what changed since a state it was fine in, so whatever cannot be found out makes everything run.
    fn left_out(
        &self,
        plan: &Plan,
        binding: &source::Binding,
        ready: &[(RunSpec, Vec<(String, String)>)],
        request: ChangedRequest<'_>,
    ) -> Result<Vec<Vec<bool>>, StoreError> {
        // The pipelines of a document mostly share a base.
        let mut known: Vec<(Option<String>, Option<Vec<String>>)> = Vec::new();
        let mut out = Vec::with_capacity(ready.len());
        for (spec, _) in ready {
            out.push(Vec::new());
            if !spec.pipeline.filters_paths() {
                continue;
            }
            let base = match plan.kind {
                // GitHub's merge commit has the tip of the base branch as its first parent.
                EventKind::PullRequest => None,
                EventKind::MergeGroup => plan.base_sha.clone(),
                // Not the commit before the push: that one may have failed, been canceled or never run, and what it
                // broke would then be left out of every later run.
                EventKind::Push => {
                    let (tenant, repo) = (binding.tenant, binding.repo);
                    let (branch, name) = (plan.policy_ref.clone(), spec.pipeline.name.clone());
                    let file = &binding.metadata.binding.pipeline_path;
                    let good = self.store.read(move |c| {
                        runs::last_good_commit(c, tenant, repo, &branch, name.as_deref(), file)
                    })?;
                    if good.is_none() {
                        continue;
                    }
                    good
                }
                EventKind::Tag | EventKind::Delete | EventKind::Manual | EventKind::Schedule => {
                    continue;
                }
            };
            if plan.kind == EventKind::MergeGroup && base.is_none() {
                continue;
            }
            let at = match known.iter().position(|(b, _)| *b == base) {
                Some(at) => at,
                None => {
                    let changed = self.fetch.changed(ChangedRequest {
                        base: base.as_deref(),
                        ..request
                    });
                    known.push((base, changed.ok()));
                    known.len() - 1
                }
            };
            if let Some(changed) = &known[at].1
                && let Some(last) = out.last_mut()
            {
                *last = spec
                    .pipeline
                    .left_out(changed, &binding.metadata.binding.pipeline_path);
            }
        }
        Ok(out)
    }

    /// Keeps which pipelines a push to the default branch starts, so that one that failed and is not started again is told
    /// from one that is gone.
    fn note_pushed(
        &self,
        delivery: &Delivery,
        ref_name: &str,
        pipelines: Vec<Option<String>>,
    ) -> Result<(), StoreError> {
        let pushed = overview::Pushed {
            tenant: delivery.tenant,
            repo: delivery.repo,
            ref_name: ref_name.to_owned(),
            received: delivery.received,
            pipelines,
        };
        if self.store.read(|c| pushed.is_new(c))? {
            self.store.writer().write(move |tx| pushed.keep(tx))?;
        }
        Ok(())
    }

    /// Compile the pipeline document fetched at `commit` and pin every pipeline it declares that
    /// matches the event, or say why none of them can run.
    ///
    /// Each pipeline is independent: its own triggers decide whether it runs, its own jobs are
    /// pinned, and its own checks are published. One that names an artifact class this deployment
    /// does not define, or an image its registry does not have, is refused alone; only when none is
    /// left does the delivery fail.
    #[expect(
        clippy::too_many_arguments,
        reason = "what a schedule and a delivery know"
    )]
    fn pinned_runs(
        &self,
        binding: &source::Binding,
        text: &str,
        commit: &str,
        checkout_ref: &str,
        event: &Event<'_>,
        delivery: Option<&Delivery>,
        waited_ms: i64,
    ) -> Result<Result<Pinned, Outcome>, StoreError> {
        let compiled = match sentinel_pipeline::compile_document(text) {
            Ok(compiled) => compiled,
            Err(e) => {
                return Ok(Err(Outcome::Failed {
                    reason: "pipeline_invalid",
                    detail: Some(e.report(text).chars().take(MAX_DETAIL_CHARS).collect()),
                }));
            }
        };
        let (admitted, others): (Vec<_>, Vec<_>) = compiled
            .into_iter()
            .partition(|pipeline| pipeline.on.admits(event));
        if event.kind == EventKind::Push
            && let Some(delivery) = delivery
        {
            let names = admitted.iter().map(|pipeline| pipeline.name.clone());
            self.note_pushed(delivery, event.ref_name, names.collect())?;
        }
        if admitted.is_empty() {
            return Ok(Err(Outcome::Ignored("no_trigger")));
        }
        let classes = self
            .store
            .read(sentinel_store::retention::artifact_classes)?;
        let Ok(source) =
            PinnedSource::new(&binding.metadata.binding.remote, commit, Some(checkout_ref))
        else {
            return Ok(Err(Outcome::Failed {
                reason: "pipeline_invalid",
                detail: None,
            }));
        };
        let mut pinned = Pinned {
            ready: Vec::with_capacity(admitted.len()),
            refused: Vec::new(),
            others,
        };
        let mut specs = Vec::with_capacity(admitted.len());
        for pipeline in admitted {
            let name = pipeline.name.clone();
            match specify(&classes, &source, pipeline) {
                Ok(spec) => specs.push(spec),
                Err((reason, detail)) => pinned.refused.push(intake::Refusal {
                    pipeline: name,
                    reason,
                    detail,
                }),
            }
        }
        let patient = waited_ms < intake::WAIT_MS;
        match self.granted(binding, &mut specs, event, delivery)? {
            Ok(mut refused) => pinned.refused.append(&mut refused),
            Err(outcome) => return Ok(Err(outcome)),
        }
        match self.pin(binding.repo, specs, patient)? {
            Ok(mut resolved) => {
                pinned.ready.append(&mut resolved.ready);
                pinned.refused.append(&mut resolved.refused);
            }
            Err(outcome) => return Ok(Err(outcome)),
        }
        if pinned.ready.is_empty() {
            return Ok(Err(Outcome::Failed {
                reason: pinned.refused[0].reason,
                detail: detail_of(&pinned.refused),
            }));
        }
        Ok(Ok(pinned))
    }

    /// Whether a job of the repository caused the event with its token, on a ref whose runs may have one that writes.
    ///
    /// What an App's token does sends webhooks, unlike what GitHub's own `GITHUB_TOKEN` does, so a job that pushes would
    /// start itself for ever. Everywhere else the run it starts cannot write, and the chain ends there by itself.
    /// `slug` is the App's name on GitHub now, where it was asked: a renamed App has a new bot.
    fn own_doing(
        &self,
        delivery: &Delivery,
        binding: &source::Binding,
        event: &Event<'_>,
        slug: Option<&str>,
    ) -> Result<bool, StoreError> {
        let Some(app) = binding.forge.as_ref().map(|grant| grant.app) else {
            return Ok(false);
        };
        let reference = match event.kind {
            // A merge queue waits for the runs of its group, whoever filled it.
            EventKind::MergeGroup => return Ok(false),
            EventKind::PullRequest => sentinel_store::job_tokens::PULL_REQUESTS,
            _ => event.ref_name,
        };
        self.store.read(|conn| {
            let Some(sender) = intake::sender_app(conn, delivery.id)? else {
                return Ok(false);
            };
            let own = slug == Some(&*sender)
                || sentinel_store::github_app::facts(conn, app)?
                    .is_some_and(|app| app.slug == sender);
            // What a deletion starts builds the default branch, whatever ref is gone.
            Ok(own
                && (event.kind == EventKind::Delete
                    || sentinel_store::job_tokens::write_refs(conn, delivery.repo)?
                        .allow(reference)))
        })
    }

    /// The rule of [`Resolver::own_doing`] for a change that polling found, which no event names a sender for: GitHub is
    /// asked who made it. Takes out the pipelines that could move refs themselves when it does not know, because one that
    /// pushes would then start itself for ever.
    fn unattributed(
        &self,
        delivery: &Delivery,
        binding: &source::Binding,
        specs: &mut Vec<RunSpec>,
        event: &Event<'_>,
        installed: &sentinel_github::app::Installation,
    ) -> Result<Result<Vec<intake::Refusal>, Outcome>, StoreError> {
        let pushes = |spec: &RunSpec| {
            spec.pipeline.jobs.iter().find_map(|job| {
                job.spec
                    .permissions
                    .iter()
                    .any(|p| p.scope == Scope::Contents && p.access == Access::Write)
                    .then(|| job.name.clone())
            })
        };
        let (Some(grant), Some(commit)) = (&binding.forge, &delivery.new_sha) else {
            return Ok(Ok(Vec::new()));
        };
        let (id, repo) = (delivery.id, delivery.repo);
        let (writable, own) = self.store.read(|conn| {
            let asks = intake::observed(conn, id)?
                && (event.kind == EventKind::Delete
                    || sentinel_store::job_tokens::write_refs(conn, repo)?.allow(event.ref_name));
            Ok((asks, sentinel_store::github_app::facts(conn, grant.app)?))
        })?;
        if !writable || specs.iter().all(|spec| pushes(spec).is_none()) {
            return Ok(Ok(Vec::new()));
        }
        let Some(app) = self.apps.app(grant.app) else {
            return Ok(Err(Outcome::Failed {
                reason: "github_unconfigured",
                detail: None,
            }));
        };
        let mover = if event.kind != EventKind::Delete && event.ref_name.starts_with("refs/heads/")
        {
            match app.mover(
                grant.installation,
                grant.account,
                grant.repo,
                &binding.metadata.binding.remote,
                UnixMillis::now().0,
                event.ref_name,
                commit,
            ) {
                Ok(Some(mover)) => Some(mover),
                Ok(None) => {
                    return Ok(Err(Outcome::Retried {
                        reason: "github_unavailable",
                        detail: Some("GitHub does not say yet who pushed this commit".into()),
                        pause: None,
                    }));
                }
                Err(error) => {
                    return Ok(Err(Outcome::Retried {
                        reason: "github_unavailable",
                        detail: Some(error.to_string()),
                        pause: None,
                    }));
                }
            }
        } else {
            None
        };
        if let Some(mover) = mover {
            let own = mover.app.is_some_and(|mover| {
                installed.app_slug.as_ref() == Some(&mover)
                    || own.is_some_and(|own| own.slug == mover)
            });
            return Ok(if own {
                Err(Outcome::Ignored("own_token"))
            } else {
                Ok(Vec::new())
            });
        }
        let (found, unknown) = if event.kind == EventKind::Delete {
            ("that this was deleted: ", "who deletes a branch or tag")
        } else {
            ("", "who made a tag")
        };
        let mut refused = Vec::new();
        specs.retain(|spec| {
            let Some(job) = pushes(spec) else {
                return true;
            };
            refused.push(intake::Refusal {
                pipeline: spec.pipeline.name.clone(),
                reason: "pusher_unknown",
                detail: format!(
                    "jobs.{job}.permissions: polling found {found}{}, and GitHub does not tell {unknown}, so a job with `contents: write` could start itself for ever. Let GitHub send its events to this controller, or start the run by hand",
                    event.ref_name
                ),
            });
            false
        });
        Ok(Ok(refused))
    }

    /// Takes out the pipelines whose jobs declare a permission the App does not have, so that they are refused before a run
    /// exists and with the way to grant it. GitHub is asked: a permission counts once the account's owner accepted it.
    fn granted(
        &self,
        binding: &source::Binding,
        specs: &mut Vec<RunSpec>,
        event: &Event<'_>,
        delivery: Option<&Delivery>,
    ) -> Result<Result<Vec<intake::Refusal>, Outcome>, StoreError> {
        let declares = |spec: &RunSpec| {
            let mut jobs = spec.pipeline.jobs.iter();
            jobs.any(|job| !job.spec.permissions.is_empty())
        };
        if !specs.iter().any(declares) {
            return Ok(Ok(Vec::new()));
        }
        let installed = match &binding.forge {
            None => None,
            Some(grant) => {
                let Some(app) = self.apps.app(grant.app) else {
                    return Ok(Err(Outcome::Failed {
                        reason: "github_unconfigured",
                        detail: None,
                    }));
                };
                match app.installation(grant.installation, UnixMillis::now().0) {
                    Ok(installed) => Some((installed, grant.app)),
                    Err(error) => {
                        return Ok(Err(Outcome::Retried {
                            reason: "github_unavailable",
                            detail: Some(error.to_string()),
                            pause: None,
                        }));
                    }
                }
            }
        };
        let mut web = String::new();
        let mut refused = Vec::new();
        if let Some((at, app)) = &installed {
            if let Some(delivery) = delivery {
                if self.own_doing(delivery, binding, event, at.app_slug.as_deref())? {
                    return Ok(Err(Outcome::Ignored("own_token")));
                }
                match self.unattributed(delivery, binding, specs, event, at)? {
                    Ok(mut unattributed) => refused.append(&mut unattributed),
                    Err(outcome) => return Ok(Err(outcome)),
                }
            }
            let facts = self
                .store
                .read(|conn| sentinel_store::github_app::facts(conn, *app))?;
            web = facts.map_or_default(|app| app.web_url);
        }
        specs.retain(|spec| {
            let lacking = spec.pipeline.jobs.iter().find_map(|job| {
                let permission = job.spec.permissions.iter().find(|permission| {
                    installed.as_ref().is_none_or(|(at, _)| {
                        !at.grants(permission.scope.api(), permission.access.as_str())
                    })
                })?;
                Some((&job.name, permission))
            });
            let Some((job, permission)) = lacking else {
                return true;
            };
            let detail = match &installed {
                None => format!(
                    "jobs.{job}.permissions: only a repository connected through a GitHub App can have a token"
                ),
                Some((at, _)) => {
                    let owner = if at.personal {
                        String::new()
                    } else {
                        format!("/organizations/{}", at.login)
                    };
                    format!(
                        "jobs.{job}.permissions: the GitHub App does not have `{permission}`. Its owner adds it under \"Permissions & events\" in the App's settings on GitHub, then {} accepts it at {}{owner}/settings/installations/{}",
                        at.login,
                        web.trim_end_matches('/'),
                        at.id
                    )
                }
            };
            refused.push(intake::Refusal {
                pipeline: spec.pipeline.name.clone(),
                reason: "app_permission",
                detail,
            });
            false
        });
        Ok(Ok(refused))
    }

    /// Gives every image named by tag the digest its registry has for it now: one digest for one name, whichever jobs and
    /// pipelines use it. A registry that gives no answer is asked again later while `patient`.
    fn pin(
        &self,
        repo: sentinel_core::RepoId,
        mut specs: Vec<RunSpec>,
        patient: bool,
    ) -> Result<Result<Pinned, Outcome>, StoreError> {
        let mut questions = Questions::default();
        let mut asked = Vec::with_capacity(specs.len());
        for spec in &specs {
            asked.push(questions.of(spec, |job, name| self.registry_auth(repo, job, name))?);
        }
        let answers = self.images.digests(questions.wanted());
        if patient
            && let Some((why, pause)) = answers
                .iter()
                .filter_map(|answer| match answer {
                    Err(images::Error::Unavailable { why, pause }) => Some((why, *pause)),
                    _ => None,
                })
                .max_by_key(|(_, pause)| *pause)
        {
            return Ok(Err(Outcome::Retried {
                reason: "registry_unreachable",
                detail: Some(why.clone()),
                pause: Some(pause),
            }));
        }
        let mut pinned = Pinned {
            ready: Vec::with_capacity(specs.len()),
            refused: Vec::new(),
            others: Vec::new(),
        };
        for (mut spec, open) in specs.drain(..).zip(asked) {
            let refusal = match open {
                Ok(open) => {
                    open.settle(&mut spec, &answers)?
                        .err()
                        .map(|Unpinned { field, why }| {
                            let (images::Error::Refused(why)
                            | images::Error::Unavailable { why, .. }) = why;
                            format!("{field}: {why}")
                        })
                }
                Err(guarded) => Some(guarded),
            };
            match refusal {
                Some(detail) => pinned.refused.push(intake::Refusal {
                    pipeline: spec.pipeline.name.clone(),
                    reason: "image_unresolved",
                    detail,
                }),
                None => {
                    let images = runs::pinned_images(&spec)?;
                    pinned.ready.push((spec, images));
                }
            }
        }
        Ok(Ok(pinned))
    }

    /// The credential a job names for its registry. Only for a pipeline that was read from the repository: see
    /// [`sentinel_store::provenance::Word::of_repository`].
    pub fn registry_auth(
        &self,
        repo: sentinel_core::RepoId,
        job: &str,
        name: &str,
    ) -> Result<Login, StoreError> {
        let Some(key) = &self.key else {
            return Ok(Login::Missing);
        };
        let key = Arc::clone(key);
        let (job, name) = (job.to_owned(), name.to_owned());
        self.store.writer().write(move |tx| {
            sentinel_store::secrets::registry_auth(tx, &key, repo, &job, &name, UnixMillis::now())
        })
    }

    /// One occurrence of a stored schedule: read the ref the schedule names, pin the commit it holds
    /// right now, and dispatch the pipeline from it.
    ///
    /// Two occurrences of one schedule therefore may run different commits, and each run carries the
    /// revision its own occurrence resolved. Everything that is not a dispatch settles the occurrence
    /// with its reason, so a pass over a repository that cannot be read costs one recorded row, never
    /// an occurrence that disappears.
    pub fn resolve_scheduled(
        &self,
        claim: &sentinel_store::schedule::Claim,
        now: UnixMillis,
    ) -> Result<Outcome, StoreError> {
        let (tenant, repo) = (claim.schedule.tenant, claim.schedule.repo);
        let binding = match source::classify(&self.store, repo)? {
            source::Lookup::Bound(binding) if binding.tenant == tenant => binding,
            source::Lookup::Bound(_) => return self.settle_scheduled(claim, "tenant_changed", now),
            source::Lookup::Unbound => return self.settle_scheduled(claim, "binding_revoked", now),
            source::Lookup::Unusable(reason) => return self.settle_scheduled(claim, reason, now),
        };
        if !source::destination_allowed(&self.store, &binding) {
            return self.settle_scheduled(claim, "destination_refused", now);
        }
        let access =
            match source::issue(&self.store, self.key.as_deref(), &self.apps, &binding, now) {
                Ok(access) => access,
                Err(source::Error::Refused(why)) => return self.settle_scheduled(claim, why, now),
                Err(source::Error::Unavailable(why)) => {
                    return self.retry_scheduled(claim, why, None, now);
                }
            };
        // A ref the binding narrowed itself out of since the schedule was configured is refused
        // before the fetch, as every other read of the binding is.
        if !binding
            .metadata
            .binding
            .allowed_refs
            .iter()
            .any(|p| sentinel_protocol::source::ref_matches(p, &claim.schedule.ref_name))
        {
            return self.settle_scheduled(claim, "ref_not_allowed", now);
        }

        let work = self
            .work_root
            .join(format!("{}-{}", repo, claim.at_ms.div_euclid(60_000)));
        let _scratch = Scratch(work.clone());
        fs::create_dir(&work)?;
        let asked = self.lister.tip(&TipRequest {
            dir: &work,
            remote: &binding.metadata.binding.remote,
            access: Some(&access),
            ref_name: &claim.schedule.ref_name,
            budget: self.config.budget,
        });
        if let Ok(asked) = &asked {
            self.heard(&binding, asked.default.as_deref());
        }
        let tip = match asked.map(|asked| asked.tip) {
            Ok(Some(tip)) => tip.peeled.unwrap_or(tip.oid),
            Ok(None) => return self.settle_scheduled(claim, "ref_missing", now),
            Err(sentinel_git::Error::UnsupportedPlatform) => {
                return self.settle_scheduled(claim, "source_unavailable", now);
            }
            Err(e) => {
                let detail = Some(e.to_string());
                return self.retry_scheduled(claim, "source_unreachable", detail, now);
            }
        };
        let fetched = match self.fetch.file_at(FileRequest {
            work: &work,
            remote: &binding.metadata.binding.remote,
            access: Some(&access),
            sha: &tip,
            ref_name: Some(&claim.schedule.ref_name),
            path: &binding.metadata.binding.pipeline_path,
            max_bytes: self.config.max_pipeline_bytes,
            budget: self.config.budget,
        }) {
            Ok(fetched) => fetched,
            Err(sentinel_git::Error::Missing) => {
                return self.settle_scheduled(claim, "no_pipeline", now);
            }
            Err(sentinel_git::Error::TooLarge(_)) => {
                return self.settle_scheduled(claim, "pipeline_too_large", now);
            }
            Err(sentinel_git::Error::UnsupportedPlatform) => {
                return self.settle_scheduled(claim, "source_unavailable", now);
            }
            Err(e) => {
                if let Some(reason) = hopeless(&e) {
                    return self.settle_scheduled(claim, reason, now);
                }
                let reason = if disk_full(&e) {
                    "storage_full"
                } else {
                    "source_unreachable"
                };
                return self.retry_scheduled(claim, reason, Some(e.to_string()), now);
            }
        };
        let Ok(text) = String::from_utf8(fetched.bytes) else {
            return self.settle_scheduled(claim, "pipeline_invalid", now);
        };
        let event = Event::schedule(&claim.schedule.ref_name);
        let pinned = match self.pinned_runs(
            &binding,
            &text,
            &fetched.commit,
            &claim.schedule.ref_name,
            &event,
            None,
            now.0 - claim.at_ms,
        )? {
            Ok(pinned) => pinned,
            Err(Outcome::Retried {
                reason,
                detail,
                pause: Some(pause),
            }) => {
                let waiting = claim.clone();
                self.store.writer().write(move |tx| {
                    sentinel_store::schedule::wait(tx, &waiting, reason, now, pause)
                })?;
                return Ok(Outcome::Retried {
                    reason,
                    detail,
                    pause: Some(pause),
                });
            }
            Err(Outcome::Retried { reason, detail, .. }) => {
                return self.retry_scheduled(claim, reason, detail, now);
            }
            Err(Outcome::Ignored(reason)) => return self.settle_scheduled(claim, reason, now),
            Err(Outcome::Failed { reason, detail }) => {
                self.settle_scheduled(claim, reason, now)?;
                return Ok(Outcome::Failed { reason, detail });
            }
            Err(_) => return self.settle_scheduled(claim, "pipeline_invalid", now),
        };
        let refused = detail_of(&pinned.refused);
        let complete = pinned.refused.is_empty();
        let parts: Vec<Part> = pinned
            .ready
            .into_iter()
            .map(|(spec, images)| {
                let provenance = Provenance {
                    tenant,
                    repo,
                    trigger: "schedule".into(),
                    delivery: None,
                    provider: None,
                    ref_name: Some(claim.schedule.ref_name.clone()),
                    old_sha: None,
                    new_sha: Some(fetched.commit.clone()),
                    head_sha: None,
                    base_sha: None,
                    merge_sha: None,
                    pipeline_sha: fetched.commit.clone(),
                    pipeline_path: Some(binding.metadata.binding.pipeline_path.clone()),
                    pipeline_digest: spec.pipeline.digest.to_le_bytes(),
                    pr_number: None,
                    group_ref: None,
                };
                // A schedule runs because of the time, not because of a change.
                (spec, images, provenance, Vec::new())
            })
            .collect();
        let dispatched = claim.clone();
        // `now` predates the resolution: stamping jobs with it would count the fetch as queue time.
        match self.store.writer().write(move |tx| {
            let parts: Vec<intake::Part<'_>> = parts
                .iter()
                .map(|(spec, images, provenance, left_out)| intake::Part {
                    spec,
                    images,
                    provenance,
                    left_out,
                })
                .collect();
            sentinel_store::schedule::dispatch_all(
                tx,
                &dispatched,
                &parts,
                complete,
                UnixMillis::steady(),
            )
        }) {
            Ok(run) => Ok(Outcome::Dispatched { run, refused }),
            Err(StoreError::Conflict) => Ok(Outcome::Skipped),
            Err(e) => Err(e),
        }
    }

    /// Leave the occurrence claimed for the reclaim to try again, or record why it did not run when
    /// this was its last attempt.
    fn retry_scheduled(
        &self,
        claim: &sentinel_store::schedule::Claim,
        reason: &'static str,
        detail: Option<String>,
        now: UnixMillis,
    ) -> Result<Outcome, StoreError> {
        if claim.is_last() {
            self.settle_scheduled(claim, reason, now)?;
            return Ok(Outcome::Failed { reason, detail });
        }
        Ok(Outcome::Retried {
            reason,
            detail,
            pause: None,
        })
    }

    /// Record what became of a scheduled occurrence that dispatched no run.
    fn settle_scheduled(
        &self,
        claim: &sentinel_store::schedule::Claim,
        reason: &'static str,
        now: UnixMillis,
    ) -> Result<Outcome, StoreError> {
        let claim = claim.clone();
        self.store.writer().write(move |tx| {
            sentinel_store::schedule::settle(
                tx,
                claim.schedule.repo,
                claim.at_ms,
                sentinel_store::schedule::State::Failed,
                Some(reason),
                now,
            )
        })?;
        Ok(Outcome::Failed {
            reason,
            detail: None,
        })
    }

    /// One `workflow_job` delivery. Only a queued job is demand: it becomes one durable job of
    /// the class its labels name, and the tenant's switch and the installation's permissions
    /// decide whether Sentinel offers to serve it. The later activities record what GitHub did
    /// with the job it already has. Every refusal is settled with its reason and an audit row,
    /// never retried, because no later attempt can change any of those facts.
    fn runner_job(&self, delivery: &Delivery, now: UnixMillis) -> Result<Outcome, StoreError> {
        let (tenant, repo) = (delivery.tenant, delivery.repo);
        let access = match self.store.read(move |c| runner::access(c, tenant, repo)) {
            Ok(access) => access,
            Err(StoreError::NotFound) => {
                return self.refuse(delivery, "runner_no_installation", now);
            }
            Err(e) => return Err(e),
        };
        let Some(terms) = self
            .store
            .read(move |c| runner::terms_for(c, delivery.id))?
        else {
            return self.refuse(delivery, "runner_terms", now);
        };
        // Ingest stores only a job whose labels name a Sentinel class; one class must survive
        // to here, and a set naming two of them is a class no one runner can satisfy.
        let class = match terms.class() {
            Labelled::Class(class) => class,
            Labelled::None => return self.refuse(delivery, "runner_label", now),
            Labelled::Conflict => return self.refuse(delivery, "runner_labels_conflict", now),
        };
        if terms.action == runner::QUEUED {
            if !access.enabled {
                return self.refuse(delivery, "runner_mode_off", now);
            }
            if !access.permissions.missing(access.personal).is_empty() {
                return self.refuse(delivery, "runner_permissions", now);
            }
            // A label naming a class the deployment does not serve is refused visibly, never run elsewhere.
            if !self.store.settings().runners.parsed().contains(&class) {
                return self.refuse(delivery, "runner_class_unavailable", now);
            }
        }
        let dispatched = delivery.clone();
        match self
            .store
            .writer()
            .write(move |tx| runner::record(tx, &dispatched, &terms, class, now))
        {
            // Recorded, not dispatched: the job row is the work; GitHub runs that job itself.
            Ok(()) => Ok(Outcome::Ignored("runner_job")),
            Err(StoreError::Conflict) => Ok(Outcome::Skipped),
            Err(e) => Err(e),
        }
    }

    /// Settle a delivery with its reason and its audit row in one transaction.
    fn refuse(
        &self,
        delivery: &Delivery,
        reason: &'static str,
        now: UnixMillis,
    ) -> Result<Outcome, StoreError> {
        let settled = delivery.clone();
        match self
            .store
            .writer()
            .write(move |tx| runner::refuse(tx, &settled, reason, now))
        {
            Ok(()) => Ok(Outcome::Failed {
                reason,
                detail: None,
            }),
            Err(StoreError::Conflict) => Ok(Outcome::Skipped),
            Err(e) => Err(e),
        }
    }

    fn plan(
        &self,
        delivery: &Delivery,
        pr: Option<&PrDelivery>,
        merge: Option<&MergeDelivery>,
        binding: &source::Binding,
    ) -> Result<Plan, Outcome> {
        let (Some(ref_name), Some(new_sha)) = (&delivery.ref_name, &delivery.new_sha) else {
            return Err(Outcome::Ignored("no_ref"));
        };
        let gone = sentinel_protocol::intake::is_zero_sha(new_sha);
        match delivery.event.as_str() {
            // Sentinel made that branch for an hour: removing it is nobody's wish to clean something up.
            _ if gone && actions_imports::is_branch(ref_name) => {
                Err(Outcome::Ignored("ref_deleted"))
            }
            "push" | "ref_update" if gone => Ok(Plan {
                kind: EventKind::Delete,
                policy_ref: ref_name.clone(),
                source: Revision::Default,
                // Known once the default branch is read.
                checkout_ref: String::new(),
                head_sha: None,
                base_sha: None,
                pr_number: None,
                group_ref: None,
            }),
            _ if gone => Err(Outcome::Ignored("ref_deleted")),
            "push" | "ref_update" => {
                let kind = if ref_name.starts_with("refs/tags/") {
                    EventKind::Tag
                } else {
                    EventKind::Push
                };
                Ok(Plan {
                    kind,
                    policy_ref: ref_name.clone(),
                    source: Revision::Commit(new_sha.clone()),
                    checkout_ref: ref_name.clone(),
                    head_sha: None,
                    base_sha: None,
                    pr_number: None,
                    group_ref: None,
                })
            }
            "pull_request" => {
                let Some(pr) = pr else {
                    return Err(Outcome::Failed {
                        reason: "pr_metadata",
                        detail: None,
                    });
                };
                let Some(bound_repo) = binding.forge.as_ref().map(|f| f.repo) else {
                    return Err(Outcome::Failed {
                        reason: "no_forge_association",
                        detail: None,
                    });
                };
                if pr.head_repo != bound_repo {
                    return Err(Outcome::Ignored("fork_pr"));
                }
                Ok(Plan {
                    kind: EventKind::PullRequest,
                    policy_ref: format!("refs/heads/{}", pr.base_ref),
                    source: Revision::Merge {
                        merge_ref: format!("refs/pull/{}/merge", pr.number),
                        head: pr.head_sha.clone(),
                        base: retargeted(pr).then(|| pr.base_sha.clone()),
                    },
                    checkout_ref: format!("refs/heads/{}", pr.base_ref),
                    head_sha: Some(pr.head_sha.clone()),
                    base_sha: Some(pr.base_sha.clone()),
                    pr_number: Some(pr.number),
                    group_ref: None,
                })
            }
            "merge_group" => {
                let Some(merge) = merge else {
                    return Err(Outcome::Failed {
                        reason: "merge_group_terms",
                        detail: None,
                    });
                };
                let Some(bound_repo) = binding.forge.as_ref().map(|f| f.repo) else {
                    return Err(Outcome::Failed {
                        reason: "no_forge_association",
                        detail: None,
                    });
                };
                // The group's commits are merged into this repository's own queue
                // branch; a binding that now points at another repository cannot
                // read them.
                if merge.head_repo != bound_repo {
                    return Err(Outcome::Ignored("merge_group_repository"));
                }
                Ok(Plan {
                    kind: EventKind::MergeGroup,
                    policy_ref: format!("refs/heads/{}", merge.base_ref),
                    // GitHub states the head commit; it is read by that object id,
                    // never by a branch name that may have moved since.
                    source: Revision::Commit(merge.head_sha.clone()),
                    checkout_ref: merge.head_ref.clone(),
                    head_sha: Some(merge.head_sha.clone()),
                    base_sha: Some(merge.base_sha.clone()),
                    pr_number: None,
                    group_ref: Some(merge.head_ref.clone()),
                })
            }
            _ => Err(Outcome::Failed {
                reason: "unsupported_event",
                detail: Some(delivery.event.clone()),
            }),
        }
    }

    /// The decisions a merge group's own record makes before any remote work, so a
    /// redelivery, a group that already went away and a destroyed group are all
    /// settled without a fetch: `None` means the delivery should be resolved.
    fn merge_group(
        &self,
        delivery: &Delivery,
        merge: &MergeDelivery,
        now: UnixMillis,
    ) -> Result<Option<Outcome>, StoreError> {
        if merge.action == "destroyed" {
            let closed = delivery.clone();
            let (head_ref, head_sha) = (merge.head_ref.clone(), merge.head_sha.clone());
            let reason = match self.store.writer().write(move |tx| {
                intake::destroy_merge_group(tx, &closed, &head_ref, &head_sha, now)
            }) {
                Ok(reason) => reason,
                Err(StoreError::Conflict) => return Ok(Some(Outcome::Skipped)),
                Err(e) => return Err(e),
            };
            return Ok(Some(Outcome::Ignored(reason)));
        }
        let state = self
            .store
            .read(|c| intake::merge_group_state(c, delivery, &merge.head_ref, &merge.head_sha))?;
        let outcome = if state.run.is_some() || state.earlier_open {
            Outcome::Ignored("merge_group_duplicate")
        } else if state.gone {
            Outcome::Ignored("merge_group_merged")
        } else {
            return Ok(None);
        };
        self.settle(delivery, outcome, now).map(Some)
    }

    fn settle(
        &self,
        delivery: &Delivery,
        outcome: Outcome,
        now: UnixMillis,
    ) -> Result<Outcome, StoreError> {
        let resolution = match &outcome {
            Outcome::Ignored(reason) => intake::Resolution::Ignored(reason),
            Outcome::Failed { reason, .. } => intake::Resolution::Failed(reason),
            Outcome::Dispatched { .. } | Outcome::Retried { .. } | Outcome::Skipped => {
                return Ok(outcome);
            }
        };
        let id = delivery.id;
        let detail = match &outcome {
            Outcome::Failed { detail, .. } => detail.clone(),
            _ => None,
        };
        match self
            .store
            .writer()
            .write(move |tx| intake::settle_with(tx, id, resolution, detail.as_deref(), now))
        {
            Ok(()) => Ok(outcome),
            Err(StoreError::Conflict) => Ok(Outcome::Skipped),
            Err(e) => Err(e),
        }
    }

    /// Leaves the delivery for when a server wants to be asked again, and says so to whoever looks in between.
    fn wait(
        &self,
        delivery: &Delivery,
        reason: &'static str,
        detail: Option<String>,
        pause: Duration,
        now: UnixMillis,
    ) -> Result<Outcome, StoreError> {
        let (waiting, met) = (delivery.clone(), detail.clone());
        match self.store.writer().write(move |tx| {
            intake::note(tx, waiting.id, met.as_deref().unwrap_or(reason))?;
            intake::wait(tx, &waiting, now, pause)
        }) {
            Ok(()) => Ok(Outcome::Retried {
                reason,
                detail,
                pause: Some(pause),
            }),
            Err(StoreError::Conflict) => Ok(Outcome::Skipped),
            Err(e) => Err(e),
        }
    }

    /// What GitHub says of its test merge. It makes one only for whoever asks, see [`sentinel_github::app::App::pull`].
    fn test_merge(&self, grant: &sources_forge::Grant, pr: &PrDelivery) -> TestMerge {
        let Some(app) = self.apps.app(grant.app) else {
            return TestMerge::Unread(None);
        };
        let pull = match app.pull(
            grant.installation,
            grant.account,
            grant.repo,
            pr.number,
            UnixMillis::now().0,
        ) {
            Ok(pull) => pull,
            Err(sentinel_github::Error::Refused(_)) => {
                return TestMerge::Unread(Some(
                    "GitHub does not let the App read this pull request, which needs the permission `Pull requests: read`"
                        .into(),
                ));
            }
            Err(error) => {
                let pause = match error {
                    sentinel_github::Error::RateLimited {
                        retry_after_ms: Some(ms),
                    } => Duration::from_millis(ms.max(0).unsigned_abs()),
                    _ => Duration::ZERO,
                };
                return TestMerge::Pending {
                    met: Some(error.to_string()),
                    pause,
                };
            }
        };
        // With another base it is a merge into a branch whose filters and policies this event is not judged by.
        if !pull.open || pull.head != pr.head_sha || pull.base != pr.base_ref {
            // The answer can be from before the event. GitHub's times are whole seconds.
            let older =
                matches!((pull.updated_ms, pr.updated), (Some(seen), Some(told)) if seen <= told.0);
            return if older {
                TestMerge::Pending {
                    met: None,
                    pause: Duration::ZERO,
                }
            } else {
                TestMerge::Gone
            };
        }
        match pull.mergeable {
            Some(true) => TestMerge::Made,
            Some(false) => TestMerge::Conflict,
            None => TestMerge::Pending {
                met: None,
                pause: Duration::ZERO,
            },
        }
    }

    fn await_merge(
        &self,
        delivery: &Delivery,
        met: Option<String>,
        pause: Duration,
        now: UnixMillis,
    ) -> Result<Outcome, StoreError> {
        let (waiting, detail) = (delivery.clone(), met.clone());
        match self
            .store
            .writer()
            .write(move |tx| intake::await_merge(tx, &waiting, met.as_deref(), pause, now))
        {
            Ok(intake::Retry::Scheduled { .. }) => Ok(Outcome::Retried {
                reason: "merge_pending",
                detail,
                pause: None,
            }),
            Ok(intake::Retry::Exhausted) => Ok(Outcome::Ignored(intake::MERGE_UNANSWERED)),
            Err(StoreError::Conflict) => Ok(Outcome::Skipped),
            Err(e) => Err(e),
        }
    }

    fn conflict(&self, delivery: &Delivery, now: UnixMillis) -> Result<Outcome, StoreError> {
        const REASON: &str = "merge_unavailable";
        let id = delivery.id;
        match self.store.writer().write(move |tx| {
            // The check says what GitHub said now, not what an attempt before met.
            intake::note(tx, id, "")?;
            intake::settle(tx, id, intake::Resolution::Ignored(REASON), now)
        }) {
            Ok(()) => Ok(Outcome::Ignored(REASON)),
            Err(StoreError::Conflict) => Ok(Outcome::Skipped),
            Err(e) => Err(e),
        }
    }

    fn unreachable(
        &self,
        delivery: &Delivery,
        error: &sentinel_git::Error,
        now: UnixMillis,
    ) -> Result<Outcome, StoreError> {
        let detail = Some(error.to_string());
        if let Some(reason) = hopeless(error) {
            return self.settle(delivery, Outcome::Failed { reason, detail }, now);
        }
        let full = disk_full(error);
        if full && now.0 - delivery.received.0 < intake::WAIT_MS {
            return self.wait(delivery, "storage_full", None, SPACE_PAUSE, now);
        }
        self.retry(
            delivery,
            if full {
                "storage_full"
            } else {
                "source_unreachable"
            },
            detail,
            intake::Resolution::Failed("resolution_attempts"),
            now,
        )
    }

    fn retry(
        &self,
        delivery: &Delivery,
        reason: &'static str,
        detail: Option<String>,
        exhausted: intake::Resolution,
        now: UnixMillis,
    ) -> Result<Outcome, StoreError> {
        let deferred = delivery.clone();
        let met = detail.clone();
        match self.store.writer().write(move |tx| {
            if let Some(met) = &met {
                intake::note(tx, deferred.id, met)?;
            }
            intake::defer(tx, &deferred, now, exhausted)
        }) {
            Ok(intake::Retry::Scheduled { .. }) => Ok(Outcome::Retried {
                reason,
                detail,
                pause: None,
            }),
            Ok(intake::Retry::Exhausted) => Ok(match exhausted {
                intake::Resolution::Ignored(reason) => Outcome::Ignored(reason),
                intake::Resolution::Failed(reason) => Outcome::Failed { reason, detail },
                intake::Resolution::Ready => Outcome::Failed {
                    reason: "resolution_attempts",
                    detail,
                },
            }),
            Err(StoreError::Conflict) => Ok(Outcome::Skipped),
            Err(e) => Err(e),
        }
    }
}

const MAX_DETAIL_CHARS: usize = 500;

fn detail_of(refused: &[intake::Refusal]) -> Option<String> {
    (!refused.is_empty()).then(|| {
        let mut detail = intake::describe_refusals(refused);
        if let Some((end, _)) = detail.char_indices().nth(MAX_DETAIL_CHARS) {
            detail.truncate(end);
        }
        detail
    })
}

/// One pipeline as the spec of a run, or the reason and the job that keep it from one.
fn specify(
    classes: &[String],
    source: &PinnedSource,
    pipeline: CompiledPipeline,
) -> Result<RunSpec, (&'static str, String)> {
    for job in &pipeline.jobs {
        let declared = job.spec.artifacts.iter().filter_map(|a| a.class.as_deref());
        if let Some(class) = sentinel_store::retention::unknown_class(classes, declared) {
            return Err((
                "artifact_class_unknown",
                format!("jobs.{}.artifacts: no retention class `{class}`", job.name),
            ));
        }
    }
    let names: Vec<String> = pipeline.jobs.iter().map(|job| job.name.clone()).collect();
    RunSpec::new(source.clone(), pipeline).map_err(|error| {
        let detail = match error {
            sentinel_pipeline::run::SpecError::Image { job, .. } => {
                format!("jobs.{}.image: not an image reference", names[job])
            }
            _ => "an image reference".to_owned(),
        };
        ("pipeline_invalid", detail)
    })
}

enum TestMerge {
    /// GitHub made it. Git still checks that it is of the head and the base that are wanted.
    Made,
    Conflict,
    /// The pull request was closed, or its next event comes or came.
    Gone,
    /// Not there yet, or GitHub gave no answer.
    Pending {
        met: Option<String>,
        pause: Duration,
    },
    /// The App may not ask. The merge is there if something else asked for it.
    Unread(Option<String>),
}

/// Intake takes an `edited` event only for a new base branch.
fn retargeted(pr: &PrDelivery) -> bool {
    pr.action == "edited"
}

#[derive(Debug, PartialEq, Eq)]
enum Order {
    New,
    Settle(Outcome),
    /// Against what ran last, which has no commit when it was the deletion.
    Prove {
        tip: Option<String>,
    },
}

fn order(delivery: &Delivery, previous: Option<&Delivery>, kind: EventKind) -> Order {
    let Some(previous) = previous else {
        return Order::New;
    };
    let (old, new) = (delivery.old_sha.as_deref(), delivery.new_sha.as_deref());
    // A ref can be made again at the same commit and deleted again, and nothing need have run in between. Only what both
    // polling and an event tell is one deletion told twice.
    if kind == EventKind::Delete && previous.provider == delivery.provider {
        return Order::New;
    }
    if previous.old_sha.as_deref() == old && previous.new_sha.as_deref() == new {
        return Order::Settle(Outcome::Ignored("duplicate"));
    }
    if old.is_some() && old == previous.new_sha.as_deref() {
        return Order::New;
    }
    if new.is_some() && new == previous.old_sha.as_deref() {
        return Order::Settle(Outcome::Ignored("superseded"));
    }
    match previous.new_sha.as_deref() {
        Some(tip) if kind == EventKind::Push => Order::Prove {
            tip: (!sentinel_protocol::intake::is_zero_sha(tip)).then(|| tip.to_owned()),
        },
        _ => Order::New,
    }
}

enum Revision {
    /// The default branch as it is when the delivery is resolved.
    Default,
    Commit(String),
    Merge {
        merge_ref: String,
        head: String,
        /// Set when the base branch changed: until GitHub has made the new merge, the ref holds the one before.
        base: Option<String>,
    },
}

struct Plan {
    kind: EventKind,
    policy_ref: String,
    source: Revision,
    checkout_ref: String,
    head_sha: Option<String>,
    base_sha: Option<String>,
    pr_number: Option<u64>,
    group_ref: Option<String>,
}

impl Plan {
    fn event(&self) -> Event<'_> {
        match self.kind {
            EventKind::Push => Event::push(&self.policy_ref),
            EventKind::Tag => Event::tag(&self.policy_ref),
            EventKind::PullRequest => Event::pull_request(&self.policy_ref),
            EventKind::MergeGroup => Event::merge_group(&self.policy_ref),
            EventKind::Delete => Event::delete(&self.policy_ref),
            EventKind::Manual => Event::manual(),
            // A delivery never carries this kind: a schedule resolves its occurrence directly.
            EventKind::Schedule => Event::schedule(&self.policy_ref),
        }
    }

    fn provenance(
        &self,
        delivery: &Delivery,
        binding: &source::Binding,
        spec: &RunSpec,
        commit: &str,
    ) -> Provenance {
        // Permissions, secrets and caches go by the ref of the run, which is the one whose code it builds.
        let (ref_name, new_sha) = match self.source {
            Revision::Default => (Some(self.checkout_ref.clone()), Some(commit.to_owned())),
            _ => (delivery.ref_name.clone(), delivery.new_sha.clone()),
        };
        Provenance {
            tenant: delivery.tenant,
            repo: delivery.repo,
            trigger: self.kind.as_str().to_owned(),
            delivery: Some(delivery.id),
            provider: Some(delivery.provider.clone()),
            ref_name,
            old_sha: delivery.old_sha.clone(),
            new_sha,
            head_sha: self.head_sha.clone(),
            base_sha: self.base_sha.clone(),
            merge_sha: match &self.source {
                Revision::Merge { .. } => Some(commit.to_owned()),
                Revision::Commit(_) | Revision::Default => None,
            },
            pipeline_sha: commit.to_owned(),
            pipeline_path: Some(binding.metadata.binding.pipeline_path.clone()),
            pipeline_digest: spec.pipeline.digest.to_le_bytes(),
            pr_number: self.pr_number,
            // The queue branch a merge group was read from; no other event has one.
            group_ref: self.group_ref.clone(),
        }
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::{DeliveryId, RepoId, TenantId};

    fn sha(c: char) -> String {
        c.to_string().repeat(40)
    }

    fn transition(old: char, new: char) -> Delivery {
        Delivery {
            id: DeliveryId::new(),
            tenant: TenantId::new(),
            repo: RepoId::new(),
            provider: "generic".into(),
            external_id: "x".into(),
            event: "ref_update".into(),
            ref_name: Some("refs/heads/main".into()),
            old_sha: Some(sha(old)),
            new_sha: Some(sha(new)),
            state: intake::State::Ready,
            reason: None,
            attempts: 0,
            received: UnixMillis(1),
            settled: None,
            run: None,
        }
    }

    #[test]
    fn the_first_transition_of_a_stream_is_new_work() {
        assert_eq!(
            order(&transition('a', 'b'), None, EventKind::Push),
            Order::New
        );
    }

    #[test]
    fn identical_successor_and_predecessor_transitions_are_decided_without_git() {
        let tip = transition('c', 'd');
        assert_eq!(
            order(&transition('c', 'd'), Some(&tip), EventKind::Push),
            Order::Settle(Outcome::Ignored("duplicate"))
        );
        assert_eq!(
            order(&transition('d', 'e'), Some(&tip), EventKind::Push),
            Order::New
        );
        assert_eq!(
            order(&transition('b', 'c'), Some(&tip), EventKind::Push),
            Order::Settle(Outcome::Ignored("superseded"))
        );
    }

    #[test]
    fn a_rewind_and_a_repeated_transition_continue_the_stream() {
        let built = transition('a', 'b');
        let rewind = transition('b', 'a');
        assert_eq!(order(&rewind, Some(&built), EventKind::Push), Order::New);
        assert_eq!(
            order(&transition('a', 'b'), Some(&rewind), EventKind::Push),
            Order::New
        );
    }

    #[test]
    fn a_non_adjacent_push_must_be_proved_against_the_tip_and_only_for_branches() {
        let tip = transition('c', 'd');
        assert_eq!(
            order(&transition('a', 'b'), Some(&tip), EventKind::Push),
            Order::Prove {
                tip: Some(sha('d'))
            }
        );
        assert_eq!(
            order(&transition('a', 'b'), Some(&tip), EventKind::Tag),
            Order::New
        );
        assert_eq!(
            order(&transition('a', 'b'), Some(&tip), EventKind::PullRequest),
            Order::New
        );
    }
}
