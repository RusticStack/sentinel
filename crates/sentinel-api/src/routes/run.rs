//! A run as the API states it, written straight from the store's view: the page people keep open builds no JSON tree.
use sentinel_core::{
    AttemptId, JobId, JobState, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
};
use sentinel_store::{
    on_github::Check,
    provenance::RunActor,
    sources::Forge,
    status::{Earlier, JobStatus, RunStatus},
};
use serde::{Serialize, Serializer};
use serde_json::Value;
use std::fmt::Display;

use super::approvals::Approval;

/// `logs`: whether the reader may see what a log says, which the reason of a failure quotes.
pub(crate) fn run_json(view: &RunStatus, logs: bool) -> impl Serialize {
    Run {
        id: Id(view.id),
        tenant: Id(view.tenant),
        number: view.number,
        repo: Id(view.repo),
        repository: Repository {
            tenant: &view.tenant_slug,
            name: &view.repo_name,
        },
        web_page: view.web_page.as_ref().map(|page| WebPage {
            forge: match page.forge {
                Forge::GitHub => "github",
                Forge::GitLab => "gitlab",
                Forge::Gitea => "gitea",
            },
            url: &page.url,
        }),
        sha: &view.sha,
        ref_name: view.ref_name.as_deref(),
        head_ref: view.head_ref.as_deref(),
        pr: view.pr_number,
        subject: view.subject.as_deref(),
        author: view.author.as_deref(),
        created_ms: view.created.0,
        queued_ms: view.queued.0,
        started_ms: ms(view.started),
        finished_ms: ms(view.finished),
        usual_ms: view.usual_ms,
        cancel_requested: view.cancel_requested,
        state: super::run_state(view.state),
        trigger: view.trigger.as_deref(),
        pipeline: view.pipeline.as_deref(),
        actor: named(view.actor.as_ref()),
        jobs: Jobs(&view.jobs, logs),
        on_github: OnGithub(&view.on_github),
    }
}

fn job_json(job: &JobStatus, logs: bool) -> Job<'_> {
    let at = &job.timestamps;
    Job {
        id: Id(job.id),
        name: &job.name,
        state: job.state.as_str(),
        terminal: matches!(job.state, JobState::Terminal(_)),
        failure_class: job.failure_class.map(|class| class.as_str()),
        skip_reason: job.skip_reason.map(|reason| reason.as_str()),
        cancel_requested: job.cancel_requested,
        attempt: job.attempt.map(Id),
        attempt_number: job.attempt_number,
        started_by: named(job.started_by.as_ref()),
        earlier: Attempts(&job.earlier, logs),
        log_state: job.log_state.map(|state| state.as_str()),
        fence: job.fence,
        outputs: Outputs(&job.outputs),
        lock_wait: job.lock_wait.as_deref(),
        approval: job.approval.as_ref().map(Approval::from),
        timestamps: Timestamps {
            queued_ms: ms(at.queued),
            leased_ms: ms(at.leased),
            preparing_ms: ms(at.preparing),
            running_ms: ms(at.running),
            finalizing_ms: ms(at.finalizing),
            terminal_ms: ms(at.terminal),
        },
        worker: job
            .worker
            .as_ref()
            .map(|(id, name)| Worker { id: Id(*id), name }),
        usual_ms: job.usual_ms,
        failure_pending: job.failure_pending,
        failure: logs.then(|| {
            job.failure
                .as_deref()
                .and_then(|body| serde_json::from_str(body).ok())
        }),
    }
}

pub(super) fn named(who: Option<&RunActor>) -> Option<Actor<'_>> {
    who.map(|who| Actor {
        user_id: Id(who.user),
        display_name: who.display_name.as_deref(),
    })
}

fn ms(at: Option<UnixMillis>) -> Option<i64> {
    at.map(|at| at.0)
}

struct Id<T>(T);

impl<T: Display> Serialize for Id<T> {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.collect_str(&self.0)
    }
}

struct Jobs<'a>(&'a [JobStatus], bool);

impl Serialize for Jobs<'_> {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.collect_seq(self.0.iter().map(|job| job_json(job, self.1)))
    }
}

pub(crate) struct OnGithub<'a>(pub(crate) &'a [Check]);

impl Serialize for OnGithub<'_> {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.collect_seq(self.0.iter().map(|check| GithubCheck {
            name: &check.name,
            app: &check.app,
            status: check.status.as_str(),
            conclusion: check.conclusion.as_deref(),
            started_ms: ms(check.started),
            completed_ms: ms(check.completed),
            url: check.url.as_deref(),
        }))
    }
}

#[derive(Serialize)]
struct GithubCheck<'a> {
    name: &'a str,
    app: &'a str,
    status: &'static str,
    conclusion: Option<&'a str>,
    started_ms: Option<i64>,
    completed_ms: Option<i64>,
    url: Option<&'a str>,
}

/// Declared outputs are public within the tenant: plain text the worker refused to store if it repeated a delivered
/// secret ([pipeline schema](../../../../docs/pipeline-schema.md)).
struct Outputs<'a>(&'a [(String, String)]);

impl Serialize for Outputs<'_> {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.collect_map(self.0.iter().map(|(name, value)| (name, value)))
    }
}

/// With whether the reader may see logs, which a failure is taken from.
struct Attempts<'a>(&'a [Earlier], bool);

impl Serialize for Attempts<'_> {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.collect_seq(self.0.iter().map(|before| {
            Attempt {
                attempt: Id(before.attempt),
                number: before.number,
                state: before.state.as_str(),
                failure_class: before.failure_class.map(|class| class.as_str()),
                started_ms: before.started.0,
                finished_ms: before.finished.0,
                started_by: named(before.started_by.as_ref()),
                failure: before
                    .failure
                    .as_deref()
                    .filter(|_| self.1)
                    .and_then(|body| serde_json::from_str(body).ok()),
            }
        }))
    }
}

#[derive(Serialize)]
struct Attempt<'a> {
    attempt: Id<AttemptId>,
    number: u64,
    state: &'static str,
    failure_class: Option<&'static str>,
    started_ms: i64,
    finished_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_by: Option<Actor<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<Value>,
}

#[derive(Serialize)]
struct Run<'a> {
    id: Id<RunId>,
    tenant: Id<TenantId>,
    repo: Id<RepoId>,
    repository: Repository<'a>,
    web_page: Option<WebPage<'a>>,
    number: i64,
    sha: &'a str,
    #[serde(rename = "ref")]
    ref_name: Option<&'a str>,
    head_ref: Option<&'a str>,
    pr: Option<u64>,
    subject: Option<&'a str>,
    author: Option<&'a str>,
    created_ms: i64,
    queued_ms: i64,
    started_ms: Option<i64>,
    finished_ms: Option<i64>,
    usual_ms: Option<i64>,
    cancel_requested: bool,
    state: &'static str,
    trigger: Option<&'a str>,
    pipeline: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<Actor<'a>>,
    jobs: Jobs<'a>,
    on_github: OnGithub<'a>,
}

#[derive(Serialize)]
struct Repository<'a> {
    tenant: &'a str,
    name: &'a str,
}

#[derive(Serialize)]
struct WebPage<'a> {
    forge: &'static str,
    url: &'a str,
}

#[derive(Serialize)]
pub(super) struct Actor<'a> {
    user_id: Id<UserId>,
    display_name: Option<&'a str>,
}

#[derive(Serialize)]
struct Job<'a> {
    id: Id<JobId>,
    name: &'a str,
    state: &'static str,
    terminal: bool,
    failure_class: Option<&'static str>,
    skip_reason: Option<&'static str>,
    cancel_requested: bool,
    attempt: Option<Id<AttemptId>>,
    attempt_number: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_by: Option<Actor<'a>>,
    earlier: Attempts<'a>,
    log_state: Option<&'static str>,
    fence: u64,
    outputs: Outputs<'a>,
    lock_wait: Option<&'a str>,
    /// Null for a job that asks nobody.
    approval: Option<Approval<'a>>,
    timestamps: Timestamps,
    worker: Option<Worker<'a>>,
    usual_ms: Option<i64>,
    failure_pending: bool,
    /// Absent for a reader who may not see logs, null where there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<Option<Value>>,
}

#[derive(Serialize)]
struct Timestamps {
    queued_ms: Option<i64>,
    leased_ms: Option<i64>,
    preparing_ms: Option<i64>,
    running_ms: Option<i64>,
    finalizing_ms: Option<i64>,
    terminal_ms: Option<i64>,
}

#[derive(Serialize)]
struct Worker<'a> {
    id: Id<WorkerId>,
    name: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::Outcome;

    #[test]
    fn the_fault_of_an_earlier_attempt_is_told_to_those_who_may_see_logs() {
        let earlier = [Earlier {
            attempt: AttemptId::new(),
            number: 1,
            state: JobState::Terminal(Outcome::InfraFailed),
            failure_class: None,
            started: UnixMillis(1),
            finished: UnixMillis(2),
            started_by: None,
            failure: Some(r#"{"message":"image pull: no answer"}"#.into()),
        }];
        let told = |logs| serde_json::to_value(Attempts(&earlier, logs)).unwrap();
        assert_eq!(told(true)[0]["failure"]["message"], "image pull: no answer");
        assert!(told(false)[0].get("failure").is_none());
    }
}
