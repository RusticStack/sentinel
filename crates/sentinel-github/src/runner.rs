//! Runner mode's GitHub calls: who may see a repository, the registration of one ephemeral runner, what became of
//! it, its removal, and the jobs of a repository.
//!
//! What GitHub documents, and what the code takes from it:
//! - [`workflow_job`](https://docs.github.com/en/webhooks/webhook-events-and-payloads#workflow_job) names no pull request
//!   and no head repository, so a delivery is demand and never says whose code a job runs.
//! - [Runners](https://docs.github.com/en/rest/actions/self-hosted-runners): a registration may answer `409`, the listing
//!   filters by name, a runner has `busy`, and a removal may answer `422`. An unclear registration is therefore looked up
//!   by name, `busy` is read before an idle runner is removed, and a refused removal means it has a job.
//! - An ephemeral runner not heard from for a day is
//!   [removed](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/remove-runners) by GitHub, which
//!   ends a registration that a crash hid from Sentinel.
//! - A job waits [at most 24 hours](https://docs.github.com/en/actions/reference/limits) for a runner, so older demand is
//!   dropped.
//!
//! Not documented: what removing a busy runner does, and which labels a just-in-time runner carries besides the one asked
//! for.
//!
//! The encoded configuration is a credential for one runner and one job: nothing here writes it, logs it or puts it
//! in an error.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::{
    Error, Result,
    app::{App, Token, valid_path_part},
};

/// Where a repository's runners are registered: at the organization that owns the installation or, in a personal
/// namespace, at the repository itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope<'a> {
    Organization(&'a str),
    Repository { owner: &'a str, repo: &'a str },
}

impl Scope<'_> {
    fn path(&self) -> String {
        match self {
            Self::Organization(org) => format!("/orgs/{org}"),
            Self::Repository { owner, repo } => format!("/repos/{owner}/{repo}"),
        }
    }

    /// The permission that registers and removes runners here.
    const fn permission(&self) -> (&'static str, &'static str) {
        match self {
            Self::Organization(_) => ("organization_self_hosted_runners", "write"),
            Self::Repository { .. } => ("administration", "write"),
        }
    }
}

/// One runner GitHub registered, and the configuration it starts with. The bytes are the caller's to wipe.
pub struct JitConfig {
    pub runner: u64,
    pub encoded: Vec<u8>,
}

impl std::fmt::Debug for JitConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JitConfig")
            .field("runner", &self.runner)
            .field("encoded", &"<redacted>")
            .finish()
    }
}

/// Why no configuration came back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unregistered {
    /// GitHub said no: nothing was registered.
    Refused,
    /// No usable answer, or the name is taken: a runner of that name may exist.
    Unknown,
}

/// What GitHub says about one registered runner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Not registered: removed, or an ephemeral runner whose job is over.
    Gone,
    /// It has a job.
    Busy,
    Free,
}

/// A job's `status`, as far as runner mode acts on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Queued,
    InProgress,
    Completed,
    /// Waiting for an approval or a concurrency group: not asking for a runner yet.
    Held,
}

/// One job of a repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: u64,
    pub run: u64,
    pub status: Status,
    pub labels: Vec<String>,
    pub runner: Option<String>,
    pub conclusion: Option<String>,
}

/// The largest encoded configuration accepted. GitHub's is a few kilobytes.
pub const MAX_JIT_BYTES: usize = 65_536;

/// Pages of an installation's repositories read when runner mode is turned on, 100 to a page.
const MAX_REPOSITORY_PAGES: usize = 50;

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The path of a repository's Actions API, for names that cannot change it.
fn actions_path(owner: &str, repo: &str) -> Result<String> {
    if !valid_path_part(owner) || !valid_path_part(repo) {
        return Err(Error::Config("repository"));
    }
    Ok(format!("/repos/{owner}/{repo}/actions"))
}

/// A repository GitHub calls private: not public, and not internal either, which a whole enterprise may read, fork
/// and open pull requests against. A state that is not stated is not private.
pub(crate) fn is_private(repository: &Value) -> bool {
    repository["private"].as_bool() == Some(true)
        && repository["visibility"].as_str() == Some("private")
}

impl App {
    /// A token for one repository's jobs and the runners of `scope`.
    pub fn runner_token(
        &self,
        installation: u64,
        account: u64,
        repository: u64,
        scope: &Scope<'_>,
        now_ms: i64,
    ) -> Result<Token> {
        self.scoped_token(
            installation,
            account,
            Some(repository),
            now_ms,
            &[("actions", "read"), scope.permission()],
        )
    }

    fn ask(&self, method: &str, token: &Token, path: &str) -> Result<crate::http::Reply> {
        self.http.send_json(
            method,
            &format!("{}{path}", self.endpoint),
            &token.secret,
            None,
        )
    }

    /// Whether the repository is private now. One that is gone, renamed or another account's is an error.
    pub fn repository_private(
        &self,
        token: &Token,
        repository: u64,
        account: u64,
        remote: &str,
    ) -> Result<bool> {
        let reply = self.ask("GET", token, &format!("/repositories/{repository}"))?;
        if reply.status != 200 {
            return Err(reply.failure());
        }
        if reply.body["id"].as_u64() != Some(repository)
            || reply.body["owner"]["id"].as_u64() != Some(account)
            || reply.body["clone_url"].as_str() != Some(remote)
        {
            return Err(Error::Response("repository identity"));
        }
        Ok(is_private(&reply.body))
    }

    /// Whether each repository the installation covers is private, by GitHub's id.
    pub fn repositories_private(
        &self,
        installation: u64,
        account: u64,
        now_ms: i64,
    ) -> Result<HashMap<u64, bool>> {
        let token =
            self.scoped_token(installation, account, None, now_ms, &[("metadata", "read")])?;
        let mut out = HashMap::new();
        for page in 1..=MAX_REPOSITORY_PAGES {
            let reply = self.ask(
                "GET",
                &token,
                &format!("/installation/repositories?per_page=100&page={page}"),
            )?;
            let listed = match reply.body["repositories"].as_array() {
                Some(listed) if reply.status == 200 => listed,
                _ => return Err(reply.failure()),
            };
            out.extend(
                listed
                    .iter()
                    .filter_map(|r| Some((r["id"].as_u64()?, is_private(r)))),
            );
            if listed.len() < 100 {
                break;
            }
        }
        Ok(out)
    }

    /// Whether the organization's runner group keeps its runners from public repositories.
    pub fn group_excludes_public(&self, token: &Token, org: &str, group: u64) -> Result<bool> {
        let reply = self.ask(
            "GET",
            token,
            &format!("/orgs/{org}/actions/runner-groups/{group}"),
        )?;
        match reply.body["allows_public_repositories"].as_bool() {
            Some(allows) if reply.status == 200 => Ok(!allows),
            _ => Err(reply.failure()),
        }
    }

    /// Register one ephemeral runner under `name`, for jobs that ask for `label`.
    pub fn generate_jitconfig(
        &self,
        token: &Token,
        scope: &Scope<'_>,
        name: &str,
        group: u64,
        label: &str,
    ) -> std::result::Result<JitConfig, Unregistered> {
        if !valid_name(name) || !valid_name(label) || group == 0 {
            return Err(Unregistered::Refused);
        }
        let reply = self
            .http
            .send_json(
                "POST",
                &format!(
                    "{}{}/actions/runners/generate-jitconfig",
                    self.endpoint,
                    scope.path()
                ),
                &token.secret,
                Some(&json!({"name": name, "runner_group_id": group, "labels": [label]})),
            )
            .map_err(|_| Unregistered::Unknown)?;
        match reply.status {
            201 => {}
            409 => return Err(Unregistered::Unknown),
            400..=499 => return Err(Unregistered::Refused),
            _ => return Err(Unregistered::Unknown),
        }
        let runner = reply.body["runner"]["id"].as_u64().filter(|id| *id > 0);
        let encoded = reply.body["encoded_jit_config"]
            .as_str()
            .filter(|text| !text.is_empty() && text.len() <= MAX_JIT_BYTES);
        match (runner, encoded) {
            (Some(runner), Some(encoded)) => Ok(JitConfig {
                runner,
                encoded: encoded.as_bytes().to_vec(),
            }),
            _ => Err(Unregistered::Unknown),
        }
    }

    /// The id of the runner registered under exactly this name, if there is one.
    pub fn runner_named(
        &self,
        token: &Token,
        scope: &Scope<'_>,
        name: &str,
    ) -> Result<Option<u64>> {
        if !valid_name(name) {
            return Err(Error::Config("runner name"));
        }
        let reply = self.ask(
            "GET",
            token,
            &format!("{}/actions/runners?name={name}&per_page=100", scope.path()),
        )?;
        match reply.body["runners"].as_array() {
            Some(runners) if reply.status == 200 => Ok(runners
                .iter()
                .find(|r| r["name"].as_str() == Some(name))
                .and_then(|r| r["id"].as_u64())),
            _ => Err(reply.failure()),
        }
    }

    pub fn runner_standing(
        &self,
        token: &Token,
        scope: &Scope<'_>,
        runner: u64,
    ) -> Result<Standing> {
        let reply = self.ask(
            "GET",
            token,
            &format!("{}/actions/runners/{runner}", scope.path()),
        )?;
        match (reply.status, reply.body["busy"].as_bool()) {
            (404, _) => Ok(Standing::Gone),
            (200, Some(true)) => Ok(Standing::Busy),
            (200, Some(false)) => Ok(Standing::Free),
            _ => Err(reply.failure()),
        }
    }

    /// Remove a registration. False when GitHub keeps it, which is its answer for a runner that has a job.
    pub fn remove_runner(&self, token: &Token, scope: &Scope<'_>, runner: u64) -> Result<bool> {
        let reply = self.ask(
            "DELETE",
            token,
            &format!("{}/actions/runners/{runner}", scope.path()),
        )?;
        match reply.status {
            204 | 404 => Ok(true),
            422 => Ok(false),
            _ => Err(reply.failure()),
        }
    }

    /// The jobs of the repository that wait for a runner, from the newest `runs` queued and `runs` running
    /// workflow runs: a run in progress may have jobs that are still queued.
    pub fn queued_jobs(
        &self,
        token: &Token,
        owner: &str,
        repo: &str,
        runs: usize,
    ) -> Result<Vec<Job>> {
        let actions = actions_path(owner, repo)?;
        let mut out = Vec::new();
        for status in ["queued", "in_progress"] {
            let listing = self.ask(
                "GET",
                token,
                &format!("{actions}/runs?status={status}&per_page={runs}"),
            )?;
            let listed = match listing.body["workflow_runs"].as_array() {
                Some(listed) if listing.status == 200 => listed,
                _ => return Err(listing.failure()),
            };
            for run in listed.iter().filter_map(|run| run["id"].as_u64()) {
                let reply = self.ask(
                    "GET",
                    token,
                    &format!("{actions}/runs/{run}/jobs?filter=latest&per_page=100"),
                )?;
                match reply.body["jobs"].as_array() {
                    Some(jobs) if reply.status == 200 => out.extend(
                        jobs.iter()
                            .filter_map(parse_job)
                            .filter(|job| job.status == Status::Queued),
                    ),
                    _ => return Err(reply.failure()),
                }
            }
        }
        Ok(out)
    }

    /// One job, or `None` when GitHub no longer has it.
    pub fn job(&self, token: &Token, owner: &str, repo: &str, job: u64) -> Result<Option<Job>> {
        let reply = self.ask(
            "GET",
            token,
            &format!("{}/jobs/{job}", actions_path(owner, repo)?),
        )?;
        match reply.status {
            200 => parse_job(&reply.body)
                .filter(|found| found.id == job)
                .map(Some)
                .ok_or(Error::Response("workflow job")),
            404 => Ok(None),
            _ => Err(reply.failure()),
        }
    }
}

fn parse_job(v: &Value) -> Option<Job> {
    let text = |key: &str, max: usize| {
        v[key]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= max && !s.bytes().any(|b| b < 32 || b == 127))
            .map(str::to_owned)
    };
    Some(Job {
        id: v["id"].as_u64().filter(|id| *id > 0)?,
        run: v["run_id"].as_u64().filter(|id| *id > 0)?,
        status: match v["status"].as_str()? {
            "queued" => Status::Queued,
            "in_progress" => Status::InProgress,
            "completed" => Status::Completed,
            _ => Status::Held,
        },
        labels: v["labels"]
            .as_array()?
            .iter()
            .filter_map(|l| l.as_str().map(str::to_owned))
            .collect(),
        runner: text("runner_name", 128),
        conclusion: text("conclusion", 32),
    })
}
