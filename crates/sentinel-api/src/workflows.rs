//! What a repository's GitHub Actions workflows use and where their jobs can run, and the one pull
//! request that moves chosen jobs to Sentinel runners by editing their `runs-on` labels
//! ([runner mode](../../../docs/runner-mode.md#move-the-jobs)).
//!
//! Every answer is made from the files GitHub holds at a commit, never from what the caller sends, so
//! the change a person previewed is the change that is written.

use std::sync::Arc;

use sentinel_core::auth::Scopes;
use sentinel_core::{GithubAppId, RepoId, TenantId, UnixMillis};
use sentinel_github::{
    app::App,
    workflows::{
        self as remote, Access, BRANCH, BRANCH_CHANGED, Description, Edit, File, MAX_DESCRIPTION,
        MAX_FILES, Repository, Snapshot,
    },
};
use sentinel_pipeline::workflow::{
    self, Deployment, Destination, DockerHosts, Job, Relabelled, Standing, Workflow,
};
use sentinel_protocol::{
    error::{ApiError, ErrorCode},
    negotiate::Capabilities,
};
use sentinel_store::{
    Connection, Error as StoreError, auth as authz, lookup, runner, sources, sources_forge,
    workflows::{self as stored, Change as Recorded, Step},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{self, Identity};
use crate::http::Request;
use crate::routes::{Route, body_limit, err, identify, ok, parse, query_param, store_error};
use crate::{Share, State};

/// The answers' shapes ([compatibility](../../../docs/compatibility.md)).
const INVENTORY_SCHEMA: &str = "sentinel.workflow-inventory/1";
const LABELS: Recorded = Recorded::RunnerLabels;
const LABELS_SCHEMA: &str = "sentinel.runner-labels/1";

/// A commit, and the name of every job a change may choose.
const MAX_BODY_BYTES: usize = 64 << 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    /// The default branch's head when it is not stated.
    #[serde(default)]
    commit: Option<String>,
    /// Without it, every job that can move and gives no sign of publishing or deploying.
    #[serde(default)]
    jobs: Option<Vec<JobName>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    commit: String,
    jobs: Vec<JobName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobName {
    workflow: String,
    job: String,
}

/// The repository as the store binds it, read under the caller's authority.
struct Bound {
    app: GithubAppId,
    tenant: TenantId,
    repo: RepoId,
    installation: u64,
    account: u64,
    forge_repo: u64,
    remote: String,
    /// The write permissions the installation lacks.
    missing: &'static [&'static str],
    runner_mode: bool,
}

fn bound(c: &Connection, who: &Identity, slug: &str, name: &str) -> Result<Bound, StoreError> {
    let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
    let repo = lookup::repo_by_name(c, tenant, name)?;
    authz::require_tenant_admin(c, who.principal, tenant)?;
    let grant = sources_forge::grant(c, tenant, repo)?;
    Ok(Bound {
        app: grant.app,
        tenant,
        repo,
        installation: grant.installation,
        account: grant.account,
        forge_repo: grant.repo,
        remote: sources::load_metadata(c, repo)?.binding.remote,
        missing: stored::missing(c, tenant, repo)?,
        runner_mode: runner::mode(c, tenant)?,
    })
}

/// `GET /api/v1/tenants/{slug}/repos/{name}/workflows?commit=`: every workflow at a commit, what each
/// job uses, where it can run and what keeps it where it is.
pub(crate) fn inventory(
    state: &State,
    request: &Request,
    slug: &str,
    name: &str,
    query: &str,
) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let commit = query_param(query, "commit").map(commit_id).transpose()?;
    let reader = Reader::open(state, request, &who, slug, name, Access::Read)?;
    let at = reader.at(commit)?;
    let read = at.analyze(state)?;
    ok(json!({
        "schema": INVENTORY_SCHEMA,
        "commit": at.snapshot.commit,
        "default_branch": reader.repository.default_branch,
        "private": reader.repository.private,
        "runner_mode": reader.bound.runner_mode,
        "missing": reader.bound.missing,
        "workflows": read.iter().map(|(file, workflow)| match workflow {
            Ok(workflow) => json!({
                "path": file.path,
                "name": workflow.name,
                "events": workflow.events,
                "jobs": workflow.jobs.iter().map(job_json).collect::<Vec<Value>>(),
            }),
            Err(why) => json!({"path": file.path, "error": why}),
        }).collect::<Vec<Value>>(),
    }))
}

/// `POST /api/v1/tenants/{slug}/repos/{name}/workflows/preview`: the label change as a diff, for the
/// jobs named or for those that can move. It writes nothing.
pub(crate) fn preview(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let asked: Preview = parse(&body_limit(request, MAX_BODY_BYTES)?)?;
    let commit = asked.commit.as_deref().map(commit_id).transpose()?;
    let reader = Reader::open(state, request, &who, slug, name, Access::Read)?;
    let at = reader.at(commit)?;
    let read = at.analyze(state)?;
    let change = Chosen::of(&read, asked.jobs.as_deref())?;
    ok(change.json(&at.snapshot.commit, &change.relabelled()?))
}

/// `POST /api/v1/tenants/{slug}/repos/{name}/workflows/pull-request`: writes the change of exactly the
/// jobs named to [`BRANCH`] and opens its pull request, or updates the open one. A job left out of a
/// later call goes back to the label the default branch has.
pub(crate) fn pull_request(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let asked: Change = parse(&body_limit(request, MAX_BODY_BYTES)?)?;
    let commit = commit_id(&asked.commit)?;
    if asked.jobs.is_empty() {
        return Err(err(ErrorCode::InvalidRequest, "name the jobs to move"));
    }
    let reader = Reader::open(state, request, &who, slug, name, Access::Write)?;
    if !reader.repository.private {
        return Err(conflict(
            "public",
            "Sentinel runs jobs of private repositories only",
        ));
    }
    let at = reader.at(Some(commit))?;
    let base = reader.current(&at.snapshot)?;
    let read = at.analyze(state)?;
    let change = Chosen::of(&read, Some(&asked.jobs))?;
    if change.jobs.is_empty() {
        return Err(conflict(
            "no_change",
            "every job named is on a Sentinel runner already",
        ));
    }
    let relabelled = change.relabelled()?;
    let files: Vec<Edit<'_>> = relabelled
        .iter()
        .map(|(file, change)| file.with(&change.text))
        .collect();

    // Reading took a while: the authority and the binding are judged again in the transaction that
    // records the write.
    let (slug, name) = (slug.to_owned(), name.to_owned());
    let read_from = (reader.bound.installation, reader.bound.forge_repo);
    state
        .store
        .writer()
        .write(move |tx| {
            let bound = writable(tx, &who, &slug, &name)?;
            if (bound.installation, bound.forge_repo) != read_from {
                return Err(StoreError::Conflict);
            }
            if bound.missing.is_empty() && bound.runner_mode {
                let (tenant, repo) = (bound.tenant, bound.repo);
                let now = UnixMillis::now();
                stored::record(tx, tenant, repo, who.user, LABELS, Step::Requested, now)?;
            }
            Ok(bound)
        })
        .map_err(store_error)
        .and_then(|bound| refuse_unready(&bound))?;
    let body = describe(&change);
    let away = request.away();
    let written = reader.app.propose(
        &reader.repository,
        &base,
        &files,
        Description {
            branch: BRANCH,
            title: "Run jobs on Sentinel runners",
            body: &body,
        },
    );
    drop(away);
    let step = match &written {
        Ok(pull) if pull.opened => Step::Opened,
        Ok(_) => Step::Updated,
        Err(error) => step_of(error),
    };
    let (tenant, repo, actor) = (reader.bound.tenant, reader.bound.repo, who.user);
    state
        .store
        .writer()
        .write(move |tx| stored::record(tx, tenant, repo, actor, LABELS, step, UnixMillis::now()))
        .map_err(store_error)?;
    let pull = written.map_err(upstream)?;
    let mut answer = change.json(&base.commit, &relabelled);
    answer["pull_request"] = json!({
        "number": pull.number,
        "url": pull.url,
        "branch": BRANCH,
        "base": reader.repository.default_branch,
        "head": pull.head,
        "state": if pull.opened { "opened" } else { "updated" },
    });
    ok(answer)
}

/// What the audit trail says of a proposal that failed.
pub(crate) fn step_of(error: &sentinel_github::Error) -> Step {
    match error {
        sentinel_github::Error::Refused(_) => Step::Refused,
        _ => Step::Failed,
    }
}

/// [`bound`], for a caller whose session proved itself recently.
fn writable(c: &Connection, who: &Identity, slug: &str, name: &str) -> Result<Bound, StoreError> {
    let bound = bound(c, who, slug, name)?;
    who.authority().require_fresh(c)?;
    Ok(bound)
}

fn refuse_unready(bound: &Bound) -> Result<(), ApiError> {
    if !bound.runner_mode {
        return Err(conflict(
            "runner_mode_off",
            "runner mode is off, so a moved job would wait forever",
        ));
    }
    if !bound.missing.is_empty() {
        return Err(conflict(
            "permissions",
            "the GitHub App's installation may not open this pull request",
        )
        .with_detail("missing", bound.missing));
    }
    Ok(())
}

/// One repository, open to be read or written through the App.
struct Reader<'a, 'r> {
    request: &'a Request<'r>,
    app: Arc<App>,
    bound: Bound,
    repository: Repository,
    _slot: Share,
}

impl<'a, 'r> Reader<'a, 'r> {
    fn open(
        state: &State,
        request: &'a Request<'r>,
        who: &Identity,
        slug: &str,
        name: &str,
        access: Access,
    ) -> Result<Self, ApiError> {
        let (who, slug, name) = (*who, slug.to_owned(), name.to_owned());
        let bound = state
            .store
            .read(move |c| match access {
                Access::Read => bound(c, &who, &slug, &name),
                _ => writable(c, &who, &slug, &name),
            })
            .map_err(store_error)?;
        if access == Access::Write {
            refuse_unready(&bound)?;
        }
        let app = state.github_app.app(bound.app)?;
        let slot = crate::repositories::lookup(state, bound.tenant)?;
        let away = request.away();
        let repository = app
            .workflow_repository(
                bound.installation,
                bound.account,
                bound.forge_repo,
                &bound.remote,
                UnixMillis::now().0,
                access,
            )
            .map_err(upstream)?;
        drop(away);
        Ok(Self {
            request,
            app,
            bound,
            repository,
            _slot: slot,
        })
    }

    /// The workflow files at a commit, or at the default branch's head.
    fn at(&self, commit: Option<String>) -> Result<Read, ApiError> {
        let _away = self.request.away();
        let commit = match commit {
            Some(commit) => commit,
            None => self.app.default_head(&self.repository).map_err(upstream)?,
        };
        let snapshot = self
            .app
            .snapshot(&self.repository, &commit)
            .map_err(upstream)?
            .ok_or_else(|| err(ErrorCode::NotFound, "the repository has no such commit"))?;
        let files = self
            .app
            .workflow_files(&self.repository, &snapshot)
            .map_err(upstream)?;
        Ok(Read { snapshot, files })
    }

    /// The default branch as it is now, while it still holds the workflows of `previewed`: other
    /// files moving on does not make a preview stale.
    fn current(&self, previewed: &Snapshot) -> Result<Snapshot, ApiError> {
        let _away = self.request.away();
        let head = self.app.default_head(&self.repository).map_err(upstream)?;
        if head == previewed.commit {
            return Ok(previewed.clone());
        }
        let current = self
            .app
            .snapshot(&self.repository, &head)
            .map_err(upstream)?
            .filter(|current| current.workflows == previewed.workflows);
        current.ok_or_else(|| {
            conflict(
                "stale",
                "the default branch's workflows are not the ones previewed; preview them again",
            )
            .with_detail("commit", head)
        })
    }
}

struct Read {
    snapshot: Snapshot,
    files: Vec<File>,
}

type Analyzed<'a> = Vec<(&'a File, Result<Workflow, String>)>;

impl Read {
    fn analyze(&self, state: &State) -> Result<Analyzed<'_>, ApiError> {
        let classes = state.store.settings().runners.parsed();
        let deployment = Deployment {
            docker: docker_hosts(state)?,
            classes: &classes,
        };
        Ok(self
            .files
            .iter()
            .map(|file| {
                let workflow = match &file.text {
                    Ok(text) => workflow::analyze(&file.path, text, &deployment)
                        .map_err(|error| error.to_string()),
                    Err(why) => Err((*why).to_owned()),
                };
                (file, workflow)
            })
            .collect())
    }
}

/// A job that needs a Docker daemon can only move where a microVM guest serves its class.
fn docker_hosts(state: &State) -> Result<DockerHosts, ApiError> {
    let microvm = state
        .store
        .read(|c| {
            Ok(c.prepare_cached("SELECT EXISTS(SELECT 1 FROM workers WHERE revoked_ms IS NULL AND (capabilities & ?1) != 0)")?.query_row(
                [Capabilities::ISOLATION_MICROVM.0 as i64],
                |row| row.get::<_, bool>(0),
            )?)
        })
        .map_err(store_error)?;
    Ok(if microvm {
        DockerHosts::MicrovmGuests
    } else {
        DockerHosts::ContainerOnly
    })
}

/// The jobs one change moves, by file.
struct Chosen<'a> {
    jobs: Vec<(&'a File, Vec<&'a Job>)>,
    /// Jobs that could move but look like they publish or deploy, left out until they are named.
    held: Vec<(&'a File, &'a Job)>,
}

impl<'a> Chosen<'a> {
    fn of(read: &'a Analyzed<'a>, named: Option<&[JobName]>) -> Result<Self, ApiError> {
        let mut chosen = Self {
            jobs: Vec::new(),
            held: Vec::new(),
        };
        let Some(named) = named else {
            for (file, workflow) in read {
                let Ok(workflow) = workflow else {
                    continue;
                };
                let movable = workflow
                    .jobs
                    .iter()
                    .filter(|job| matches!(job.standing, Standing::Movable(_)));
                let (moved, held): (Vec<&Job>, Vec<&Job>) =
                    movable.partition(|job| job.delivers.is_empty());
                if !moved.is_empty() {
                    chosen.jobs.push((file, moved));
                }
                chosen.held.extend(held.into_iter().map(|job| (*file, job)));
            }
            return Ok(chosen);
        };
        for JobName { workflow, job } in named {
            let place = |error: ApiError| {
                error
                    .with_detail("workflow", workflow.as_str())
                    .with_detail("job", job.as_str())
            };
            let Some((file, found)) = read
                .iter()
                .find(|(file, _)| file.path == *workflow)
                .and_then(|(file, workflow)| {
                    let jobs = &workflow.as_ref().ok()?.jobs;
                    Some((*file, jobs.iter().find(|found| found.id == *job)?))
                })
            else {
                return Err(place(err(ErrorCode::InvalidRequest, "no such job")));
            };
            match &found.standing {
                Standing::Movable(_) => {}
                Standing::Sentinel => continue,
                Standing::Blocked(blocker) => {
                    return Err(place(conflict(blocker.as_str(), &blocker.to_string())));
                }
            }
            match chosen
                .jobs
                .iter_mut()
                .find(|(known, _)| known.path == file.path)
            {
                Some((_, jobs)) if jobs.iter().any(|known| known.id == found.id) => {}
                Some((_, jobs)) => jobs.push(found),
                None => chosen.jobs.push((file, vec![found])),
            }
        }
        Ok(chosen)
    }

    fn relabelled(&self) -> Result<Vec<(&'a File, Relabelled)>, ApiError> {
        self.jobs
            .iter()
            .map(|(file, jobs)| {
                let text = file.text.as_deref().unwrap_or_default();
                let change = workflow::relabel(&file.path, text, jobs).map_err(|error| {
                    err(ErrorCode::Internal, error.to_string())
                        .with_detail("workflow", file.path.as_str())
                })?;
                Ok((*file, change))
            })
            .collect()
    }

    fn json(&self, commit: &str, relabelled: &[(&File, Relabelled)]) -> Value {
        json!({
            "schema": LABELS_SCHEMA,
            "commit": commit,
            "jobs": self.moves().map(|(file, job)| {
                let mut moved = job_json(job);
                moved["workflow"] = json!(file.path);
                moved
            }).collect::<Vec<Value>>(),
            "held": self.held.iter().map(|(file, job)| json!({
                "workflow": file.path,
                "job": job.id,
                "delivers": delivers(job),
            })).collect::<Vec<Value>>(),
            "workflows": relabelled.iter().map(|(file, change)| json!({
                "path": file.path,
                "diff": change.diff,
            })).collect::<Vec<Value>>(),
        })
    }

    fn moves(&self) -> impl Iterator<Item = (&'a File, &'a Job)> {
        self.jobs
            .iter()
            .flat_map(|(file, jobs)| jobs.iter().map(|job| (*file, *job)))
    }
}

fn delivers(job: &Job) -> Vec<String> {
    job.delivers.iter().map(ToString::to_string).collect()
}

fn job_json(job: &Job) -> Value {
    let (standing, to, blocked) = match &job.standing {
        Standing::Sentinel => ("sentinel", None, None),
        Standing::Movable(to) => ("movable", Some(&to.to), None),
        Standing::Blocked(blocker) => ("blocked", None, Some(blocker)),
    };
    json!({
        "job": job.id,
        "name": job.name,
        "line": job.line,
        "runs_on": job.runs_on.labels,
        "group": job.runs_on.group,
        "standing": standing,
        "to": to.map(|to| json!({
            "label": to.class.to_string(),
            "change": to.change,
            "microvm": to.requires_microvm,
        })),
        "blocked": blocked.map(|blocker| json!({
            "reason": blocker.as_str(),
            "note": blocker.to_string(),
        })),
        "runners": job.placements.iter().map(|placement| match placement.destination {
            Destination::Class(to) => json!({
                "runs_on": placement.labels,
                "label": to.class.to_string(),
            }),
            Destination::Keep(reason) => json!({
                "runs_on": placement.labels,
                "reason": reason.as_str(),
            }),
        }).collect::<Vec<Value>>(),
        "delivers": delivers(job),
        "uses": {
            "actions": job.uses.actions,
            "workflow": job.uses.workflow,
            "container": job.uses.container,
            "services": job.uses.services,
            "docker": job.uses.docker,
            "secrets": job.uses.secrets,
            "environment": job.uses.environment,
            "permissions": job.uses.permissions.iter()
                .map(|(scope, access)| (scope.clone(), json!(access)))
                .collect::<serde_json::Map<String, Value>>(),
        },
    })
}

/// What the pull request says: every job it moves, what differs, and how to take it back.
fn describe(change: &Chosen<'_>) -> String {
    use std::fmt::Write;

    let mut out = String::from(
        "Each job below moves to a Sentinel runner. Only its `runs-on` label changes.\n\n\
         | Workflow | Job | Was | Now | Note |\n|---|---|---|---|---|\n",
    );
    let mut left = 0usize;
    for (file, job) in change.moves() {
        let Standing::Movable(to) = &job.standing else {
            continue;
        };
        if out.len() > MAX_DESCRIPTION - 8 * 1024 {
            left += 1;
            continue;
        }
        let mut notes: Vec<String> = to.to.change.iter().map(|note| cell(note, 200)).collect();
        if !job.delivers.is_empty() {
            notes.push("**publishes or deploys**".to_owned());
        }
        let _ = writeln!(
            out,
            "| {} | {} | {} | `{}` | {} |",
            code(&file.path),
            code(&job.id),
            code(&job.runs_on.labels.join(", ")),
            to.to.class,
            notes.join("; "),
        );
    }
    if left > 0 {
        let _ = writeln!(out, "\n{left} more jobs are in the diff.");
    }
    out.push_str(
        "\n**To take it back:** close this pull request, or after merging it press *Revert* on it. \
         Nothing else was changed.\n\n\
         Opening it again from Sentinel updates this pull request and its branch.\n",
    );
    out
}

/// Text a table cell holds as it is written: one line, no cell break, no way out of a code span.
fn cell(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| match c {
            '|' | '`' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

fn code(text: &str) -> String {
    format!("`{}`", cell(text, 300))
}

fn commit_id(text: &str) -> Result<String, ApiError> {
    if remote::commit_id(text) {
        Ok(text.to_ascii_lowercase())
    } else {
        Err(err(
            ErrorCode::InvalidRequest,
            "commit is not a full commit id",
        ))
    }
}

fn conflict(reason: &str, message: &str) -> ApiError {
    err(ErrorCode::Conflict, message).with_detail("reason", reason)
}

/// GitHub's answer as the API states it. Nothing GitHub said is echoed.
pub(crate) fn upstream(error: sentinel_github::Error) -> ApiError {
    upstream_on(BRANCH, error)
}

/// The same for a change on a branch of its own.
pub(crate) fn upstream_on(branch: &str, error: sentinel_github::Error) -> ApiError {
    use sentinel_github::Error as Github;
    match error {
        Github::Refused(BRANCH_CHANGED) => conflict(
            "branch_changed",
            &format!(
                "{branch} holds a commit Sentinel did not write; merge or delete that branch, then try again"
            ),
        ),
        Github::Refused(what) => conflict(
            "refused",
            &format!(
                "GitHub declined {what}: a rule or a missing permission of the repository stops it"
            ),
        ),
        Github::Response("workflow count" | "workflow size") => err(
            ErrorCode::PayloadTooLarge,
            "the repository's workflows are more than one read covers",
        )
        .with_detail("limit", MAX_FILES),
        Github::RateLimited { retry_after_ms } => err(
            ErrorCode::RateLimited,
            "GitHub asks for a pause; retry later",
        )
        .with_detail("retry_after_ms", retry_after_ms.unwrap_or(60_000)),
        Github::Config(_) | Github::Callback(_) => {
            err(ErrorCode::Internal, "the request to GitHub was built wrong")
        }
        Github::Denied(_) | Github::Response(_) | Github::Transport(_) => err(
            ErrorCode::UpstreamFailed,
            "GitHub did not answer as expected; retry shortly",
        ),
    }
}
