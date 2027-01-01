//! Brings the secrets of a repository over from GitHub Actions. The person's own gh puts a commit without a parent on a branch
//! of its own, and that commit has nothing but the workflow that Sentinel made: so no other workflow runs, and no branch of
//! the repository is touched. The run, the branch and an import nobody answered go again, whatever happens.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use super::{
    logs::printable,
    secrets::{repo_target, validate_name, with_query},
};
use crate::{
    client::{self, Client, Error, Exit, Output},
    commands::ActionsImportArgs,
};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// How often GitHub is asked about the run; it has no way to tell us.
const AGAIN: Duration = Duration::from_secs(3);
/// GitHub starts a run within seconds of a push.
const STARTS: Duration = Duration::from_secs(90);
/// A job whose label no runner has would wait for a day.
const TAKEN: Duration = Duration::from_secs(10 * 60);
/// An import is open for an hour.
const WHOLE: Duration = Duration::from_secs(60 * 60);
const ENDS: Duration = Duration::from_secs(90);
/// What a workflow gets of an organization's secrets: the first by name ("Secrets reference", docs.github.com).
const MAX_ORGANIZATION: usize = 100;

pub fn run(client: &Client, output: Output, args: &ActionsImportArgs) -> Result<(), Error> {
    for name in &args.only {
        validate_name(name)?;
    }
    let tenant = repo_target(client, &args.target)?;
    let base = format!("/api/v1/tenants/{tenant}/secrets/actions-imports");
    let imports = Imports {
        client,
        base: &base,
        repo: &args.target.repo,
    };
    let known = imports.list()?;
    let refused = &known["refused"];
    let private = ["private_address", "tailnet_only", "single_label_host"];
    let reachable_by_own = args.runner.is_some()
        && refused["reason"]
            .as_str()
            .is_some_and(|reason| private.contains(&reason));
    if !refused.is_null() && !reachable_by_own {
        return Err(Error::new(Exit::Conflict, text(&refused["message"])));
    }
    let number = known["github_id"]
        .as_u64()
        .ok_or_else(|| Error::remote("controller returned an invalid list of imports"))?;

    // Before anything is pushed, so that an interruption never leaves what it would have removed.
    ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Release))
        .map_err(|e| Error::remote(format!("Ctrl-C cannot be caught: {e}")))?;
    let github = Github::find(number)?;
    github.check(args.allow_delete_workflows)?;
    for environment in &args.environment {
        github.check_environment(environment)?;
    }
    let plan = github.plan(args)?;
    let mut done = Done::default();
    for (name, why) in plan.unfit {
        done.names
            .push(json!({"name": name, "result": "bad_name", "message": why}));
    }
    let mut result = Ok(());
    for (environment, names) in &plan.parts {
        eprintln!(
            "{} secret(s) of {}{}",
            names.len(),
            github.name,
            environment.map_or_default(|e| format!(", environment {}", printable(e)))
        );
        result = one(&imports, &github, args, *environment, names, &mut done);
        if result.is_err() {
            break;
        }
    }
    let document = json!({
        "schema": "sentinel.actions-import/1",
        "repository": github.name,
        "secrets": done.names,
        "left": done.left,
    });
    if !done.names.is_empty() {
        client::emit(output, &document, || done.lines());
    }
    for command in &done.left {
        eprintln!("left at GitHub, remove it with: {command}");
    }
    result?;
    if !done.left.is_empty() {
        return Err(Error::remote(
            "the secrets were brought over, but not everything at GitHub could be removed again",
        ));
    }
    let bad = done
        .names
        .iter()
        .filter(|row| row["result"].as_str().is_none_or(|r| r.starts_with("bad_")))
        .count();
    if bad > 0 {
        return Err(Error::remote(format!("{bad} secret(s) were not stored")));
    }
    Ok(())
}

/// What Sentinel knows of the repository's imports.
struct Imports<'a> {
    client: &'a Client,
    base: &'a str,
    repo: &'a str,
}

impl Imports<'_> {
    fn path(&self, id: Option<&str>) -> String {
        let path = match id {
            Some(id) => format!("{}/{id}", self.base),
            None => self.base.to_owned(),
        };
        with_query(&path, &[("repo", Some(self.repo))])
    }

    fn list(&self) -> Result<Value, Error> {
        self.client.get(&self.path(None))
    }

    fn get(&self, id: &str) -> Result<Value, Error> {
        self.client.get(&self.path(Some(id)))
    }

    /// Only a run of this commit may bring the secrets.
    fn pin(&self, id: &str, commit: &str) -> Result<Value, Error> {
        let path = self.path(Some(&format!("{id}/commit")));
        self.client.put(&path, &json!({ "sha": commit }))
    }
}

#[derive(Default)]
struct Done {
    names: Vec<Value>,
    /// Commands that remove what could not be removed.
    left: Vec<String>,
}

impl Done {
    fn lines(&self) -> String {
        self.names
            .iter()
            .map(|row| format!("{} {}\n", text(&row["name"]), text(&row["message"])))
            .collect()
    }
}

/// One import from its opening to the last thing that is removed.
fn one(
    imports: &Imports<'_>,
    github: &Github,
    args: &ActionsImportArgs,
    environment: Option<&str>,
    names: &BTreeSet<String>,
    done: &mut Done,
) -> Result<(), Error> {
    let opened = imports.client.post(
        &imports.path(None),
        &json!({
            "names": names,
            "environment": environment,
            "runner": args.runner,
            "replace": args.replace,
            "bind": !args.no_bind,
        }),
        None,
    )?;
    let invalid = || Error::remote("controller returned an invalid import");
    let id = opened["id"].as_str().ok_or_else(invalid)?;
    // The branch of this name is removed at the end, so it must be one that nobody else has.
    let branch = opened["branch"]
        .as_str()
        .filter(|branch| is_import_branch(branch))
        .ok_or_else(invalid)?;
    let mut trace = Trace {
        branch,
        commit: None,
        pushed: false,
        run: None,
    };
    let (import, error) = match bring(imports, github, &opened, id, environment, &mut trace) {
        Ok(import) => (import, None),
        // First of all: from here on no run brings anything, and the answer says whether one already did.
        Err(error) => {
            let ended = imports.client.delete(&imports.path(Some(id)));
            (ended.unwrap_or_default(), Some(error))
        }
    };
    github.clean(&trace, &mut done.left);
    let brought = import["delivered"]["names"].as_array();
    for row in brought.into_iter().flatten() {
        let mut row = row.clone();
        row["environment"] = json!(environment);
        row["run"] = import["delivered"]["run"].clone();
        done.names.push(row);
    }
    match error {
        None => Ok(()),
        Some(error) if brought.is_some() => Err(Error {
            message: format!(
                "{}. The secrets had come before that, and Sentinel keeps them",
                error.message
            ),
            ..error
        }),
        Some(error) => Err(error),
    }
}

fn is_import_branch(branch: &str) -> bool {
    branch.strip_prefix(BRANCH_PREFIX).is_some_and(|rest| {
        rest.len() == 16 && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// How long a job has waited for a runner. A wait for somebody's approval is none, and begins it again.
#[derive(Default)]
struct Queue(Option<Instant>);

impl Queue {
    fn waited(&mut self, status: Option<&str>, now: Instant) -> Duration {
        match status {
            Some("queued" | "pending") => now.saturating_duration_since(*self.0.get_or_insert(now)),
            _ => {
                self.0 = None;
                Duration::ZERO
            }
        }
    }
}

/// What is at GitHub because of us.
struct Trace<'a> {
    branch: &'a str,
    /// The commit that was made for it. A branch or a run of any other is not ours.
    commit: Option<String>,
    /// Set before the branch is asked for: an answer that never came does not say that there is none.
    pushed: bool,
    run: Option<u64>,
}

fn bring(
    imports: &Imports<'_>,
    github: &Github,
    opened: &Value,
    id: &str,
    environment: Option<&str>,
    trace: &mut Trace<'_>,
) -> Result<Value, Error> {
    github.push(imports, id, opened, trace)?;
    let started = Instant::now();
    let (mut told, mut queue) = (false, Queue::default());
    loop {
        pause(AGAIN)?;
        if trace.run.is_none() {
            trace.run = github.find_run(trace);
        }
        let Some(run) = trace.run else {
            if started.elapsed() > STARTS {
                return Err(Error::remote(
                    "GitHub started no run for the workflow. Actions may be off for the repository, or restricted by its organization (Settings, Actions, General)",
                ));
            }
            continue;
        };
        // One answer that does not come is no reason to give up.
        let Some(seen) = github.run(run) else {
            if started.elapsed() > WHOLE {
                return Err(Error::new(
                    Exit::Timeout,
                    "GitHub does not say what became of the run",
                ));
            }
            continue;
        };
        let waited = queue.waited(seen["status"].as_str(), Instant::now());
        match seen["status"].as_str() {
            Some("completed") => {
                let import = imports.get(id)?;
                if import["state"] == "delivered" {
                    return Ok(import);
                }
                return Err(github.failure(run, &seen));
            }
            Some("waiting" | "action_required") if !told => {
                eprintln!(
                    "the run waits until somebody lets it use the environment {}: https://github.com/{}/actions/runs/{run}",
                    printable(environment.unwrap_or_default()),
                    github.name
                );
                told = true;
            }
            _ if waited > TAKEN => {
                return Err(Error::new(
                    Exit::Timeout,
                    "no runner took the job within ten minutes. Name one that is there with --runner LABEL",
                ));
            }
            _ => {}
        }
        if started.elapsed() > WHOLE {
            return Err(Error::new(
                Exit::Timeout,
                "the run did not end within the hour",
            ));
        }
    }
}

fn pause(time: Duration) -> Result<(), Error> {
    let until = Instant::now() + time;
    while !INTERRUPTED.load(Ordering::Acquire) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        thread::sleep(left.min(Duration::from_millis(100)));
    }
    Err(Error::remote("interrupted"))
}

struct Answer {
    status: u16,
    scopes: Option<String>,
    body: Value,
}

impl Answer {
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// GitHub's own words for a refusal.
    fn message(&self) -> String {
        let message = text(&self.body["message"]);
        format!("{message} (HTTP {})", self.status)
    }
}

struct Github {
    /// OWNER/NAME as GitHub calls it now.
    name: String,
    repository: Value,
    scopes: Option<String>,
}

const BRANCH_PREFIX: &str = "sentinel-import-";
/// A name as the branch of an import has one, to ask for the rules before there is an import.
const ANY_BRANCH: &str = "sentinel-import-0000000000000000";
const WORKFLOW_SCOPE: &str = "gh may not put a workflow file on a branch yet. Allow it with: gh auth refresh -h github.com -s workflow";

impl Github {
    /// The repository by GitHub's number, so that a new name there is no matter.
    fn find(number: u64) -> Result<Github, Error> {
        let answer = call("GET", &format!("repositories/{number}"), None)?;
        if answer.status == 404 {
            return Err(Error::new(
                Exit::NotFound,
                "the account that gh is signed in with does not see the repository on GitHub",
            ));
        }
        if !answer.ok() {
            return Err(Error::remote(format!("GitHub: {}", answer.message())));
        }
        let name = answer.body["full_name"].as_str().filter(|name| {
            // It becomes a part of paths.
            name.split('/').count() == 2
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
        });
        Ok(Github {
            name: name
                .ok_or_else(|| Error::remote("GitHub returned no name of the repository"))?
                .to_owned(),
            repository: answer.body,
            scopes: answer.scopes,
        })
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Answer, Error> {
        call(method, &format!("repos/{}/{path}", self.name), body)
    }

    /// Everything that would stop the import later, or start something of the repository.
    fn check(&self, allow_delete_workflows: bool) -> Result<(), Error> {
        // A fine-grained token has no scopes, and what it may do shows when it tries.
        if let Some(scopes) = self.scopes.as_deref().filter(|scopes| !scopes.is_empty())
            && !scopes.split(',').any(|scope| scope.trim() == "workflow")
        {
            return Err(Error::new(Exit::Auth, WORKFLOW_SCOPE));
        }
        if self.repository["archived"] == true {
            return Err(Error::new(
                Exit::Conflict,
                "the repository is archived on GitHub, so no workflow runs there",
            ));
        }
        if self.repository["permissions"]["push"] == false {
            return Err(Error::new(
                Exit::Auth,
                "the account that gh is signed in with may not write to the repository on GitHub",
            ));
        }
        // Only an administrator of the repository is told; for others the push shows it.
        let actions = self.call("GET", "actions/permissions", None)?;
        if actions.ok() && actions.body["enabled"] == false {
            return Err(Error::new(
                Exit::Conflict,
                "Actions are off for the repository on GitHub (Settings, Actions, General)",
            ));
        }
        self.check_branch()?;
        if allow_delete_workflows {
            return Ok(());
        }
        let started = self.started_by_deletion()?;
        if !started.is_empty() {
            return Err(Error::new(
                Exit::Conflict,
                format!(
                    "the import removes its branch at the end, and that would start {}: on GitHub \"on: delete\" means any branch. If that does no harm, go on with --allow-delete-workflows",
                    started.join(", ")
                ),
            ));
        }
        Ok(())
    }

    /// Rules for branches that would keep the import's from being made or removed.
    fn check_branch(&self) -> Result<(), Error> {
        let refused = |what: &str, rule: &str| {
            Error::new(
                Exit::Conflict,
                format!(
                    "{rule} of the repository on GitHub lets nobody {what} the branch of the import. Except sentinel-import-* from it for that time, or store the values with sentinel secret import --env-file"
                ),
            )
        };
        // Neither is shown to everybody and on every plan; where it is not, GitHub's refusal comes later.
        let rules = self.call(
            "GET",
            &format!("rules/branches/{ANY_BRANCH}?per_page=100"),
            None,
        )?;
        for rule in rules.body.as_array().into_iter().flatten() {
            let what = match rule["type"].as_str() {
                Some("deletion") => "remove",
                Some("creation") => "make",
                _ => continue,
            };
            let set = self.call("GET", &format!("rulesets/{}", rule["ruleset_id"]), None)?;
            let bypassed = set.body["current_user_can_bypass"].as_str();
            if !matches!(bypassed, Some("always" | "exempt")) {
                let name = set.body["name"]
                    .as_str()
                    .map_or_default(|name| format!(" {}", text(&json!(name))));
                return Err(refused(what, &format!("The ruleset{name}")));
            }
        }
        const QUERY: &str = "query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { branchProtectionRules(first: 100) { nodes { pattern allowsDeletions } } } }";
        let answer = self.graphql(QUERY)?;
        let rules = &answer.body["data"]["repository"]["branchProtectionRules"]["nodes"];
        for rule in rules.as_array().into_iter().flatten() {
            let pattern = rule["pattern"].as_str().unwrap_or_default();
            if rule["allowsDeletions"] == false && matches_branch(pattern) == Some(true) {
                let rule = format!("The branch protection rule {}", text(&rule["pattern"]));
                return Err(refused("remove", &rule));
            }
        }
        Ok(())
    }

    /// What of an environment would end the run at once: its branch is a new one, and it makes no deployment.
    fn check_environment(&self, name: &str) -> Result<(), Error> {
        let path = environment_path(name);
        let found = self.call("GET", &path, None)?;
        let refused = |why: String| {
            let name = printable(name);
            Err(Error::new(
                Exit::Conflict,
                format!("the environment {name} on GitHub {why}"),
            ))
        };
        let allows = &found.body["deployment_branch_policy"];
        if allows["custom_branch_policies"] == true {
            let path = format!("{path}/deployment-branch-policies?per_page=100");
            let policies = self.call("GET", &path, None)?;
            let taken = policies.body["branch_policies"]
                .as_array()
                .is_none_or(|all| {
                    all.iter()
                        .filter(|policy| policy["type"] != "tag")
                        .any(|policy| {
                            matches_branch(policy["name"].as_str().unwrap_or_default())
                                != Some(false)
                        })
                });
            if !taken {
                return refused("takes only selected branches. Add the pattern sentinel-import-* to them for the time of the import (Settings, Environments, Deployment branches and tags)".into());
            }
        }
        if allows["protected_branches"] == true {
            // Without any protected branch GitHub lets every branch in.
            let some = self.call("GET", "branches?protected=true&per_page=1", None)?;
            if some.body.as_array().is_some_and(|some| !some.is_empty()) {
                return refused("takes only protected branches, and the import's is none. Choose selected branches with the pattern sentinel-import-* for the time of the import (Settings, Environments, Deployment branches and tags)".into());
            }
        }
        let rules = self.call("GET", &format!("{path}/deployment_protection_rules"), None)?;
        let rules = rules.body["custom_deployment_protection_rules"].as_array();
        let custom = rules
            .into_iter()
            .flatten()
            .find(|rule| rule["enabled"] == true);
        match custom {
            Some(rule) => refused(format!(
                "has a protection rule of the app {}, and with one GitHub fails a job that makes no deployment, as the import's does not. Turn the rule off for the time of the import",
                text(&rule["app"]["slug"])
            )),
            None => Ok(()),
        }
    }

    fn graphql(&self, query: &str) -> Result<Answer, Error> {
        let (owner, name) = self.name.split_once('/').expect("checked");
        let body = json!({"query": query, "variables": {"owner": owner, "name": name}});
        call("POST", "graphql", Some(&body))
    }

    /// Workflows of the default branch that run when a branch is deleted.
    fn started_by_deletion(&self) -> Result<Vec<String>, Error> {
        const QUERY: &str = "query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { object(expression: \"HEAD:.github/workflows\") { ... on Tree { entries { name object { ... on Blob { text } } } } } } }";
        let answer = self.graphql(QUERY)?;
        if !answer.ok() || answer.body["data"]["repository"].is_null() {
            return Err(Error::remote(format!(
                "GitHub did not show the workflows of the repository: {}",
                answer.message()
            )));
        }
        let files = &answer.body["data"]["repository"]["object"]["entries"];
        Ok(files
            .as_array()
            .into_iter()
            .flatten()
            .filter(|file| {
                file["object"]["text"]
                    .as_str()
                    .is_some_and(runs_on_deletion)
            })
            .map(|file| text(&file["name"]))
            .collect())
    }

    /// Which names are asked for where.
    fn plan<'a>(&self, args: &'a ActionsImportArgs) -> Result<Plan<'a>, Error> {
        let mut at: BTreeMap<String, Option<&str>> = BTreeMap::new();
        let mut unfit = BTreeMap::new();
        for name in self.names("actions/secrets")? {
            at.insert(name, None);
        }
        // Of a repository of a person GitHub answers this question with 422.
        if self.repository["owner"]["type"] != "User" {
            let organization = self.names("actions/organization-secrets")?;
            for name in organization.into_iter().take(MAX_ORGANIZATION) {
                at.insert(name, None);
            }
        }
        for environment in &args.environment {
            for name in self.names(&format!("{}/secrets", environment_path(environment)))? {
                if let Some(Some(other)) = at.insert(name.clone(), Some(environment))
                    && other != environment
                {
                    return Err(Error::usage(format!(
                        "{} is a secret of the environments {} and {}, and Sentinel keeps one value for a name. Import one of them, or name the others with --only",
                        printable(&name),
                        printable(other),
                        printable(environment)
                    )));
                }
            }
        }
        if !args.only.is_empty() {
            let missing: Vec<&str> = args
                .only
                .iter()
                .filter(|name| !at.contains_key(*name))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                return Err(Error::new(
                    Exit::NotFound,
                    format!("{} has no secret {}", self.name, missing.join(", ")),
                ));
            }
            at.retain(|name, _| args.only.contains(name));
        }
        let mut parts: BTreeMap<Option<&str>, BTreeSet<String>> = BTreeMap::new();
        for (name, environment) in at {
            if validate_name(&name).is_ok() {
                parts.entry(environment).or_default().insert(name);
            } else {
                unfit.insert(
                    text(&json!(name)),
                    "not stored: a name here has at most 64 characters of A-Z, 0-9 and _",
                );
            }
        }
        if parts.is_empty() && unfit.is_empty() {
            return Err(Error::new(
                Exit::NotFound,
                format!("{} has no secrets for Actions on GitHub", self.name),
            ));
        }
        Ok(Plan { parts, unfit })
    }

    /// Sorted, in capitals as GitHub keeps them.
    fn names(&self, path: &str) -> Result<BTreeSet<String>, Error> {
        let mut names = BTreeSet::new();
        for page in 1..=10 {
            let answer = self.call("GET", &format!("{path}?per_page=100&page={page}"), None)?;
            if !answer.ok() {
                return Err(Error::remote(format!(
                    "GitHub did not list the names of the secrets ({path}): {}",
                    answer.message()
                )));
            }
            let found = answer.body["secrets"]
                .as_array()
                .ok_or_else(|| Error::remote("GitHub returned an invalid list of secrets"))?;
            names.extend(
                found
                    .iter()
                    .filter_map(|secret| secret["name"].as_str())
                    .map(str::to_ascii_uppercase),
            );
            if found.len() < 100 {
                break;
            }
        }
        Ok(names)
    }

    /// The commit first, then Sentinel learns of it, then the branch: from the moment others can read the branch, no commit
    /// of theirs is taken for it.
    fn push(
        &self,
        imports: &Imports<'_>,
        id: &str,
        import: &Value,
        trace: &mut Trace<'_>,
    ) -> Result<(), Error> {
        let made = |answer: Answer, what: &str| -> Result<Value, Error> {
            if answer.ok() {
                return Ok(answer.body);
            }
            let hint = match answer.status {
                403 | 404 => {
                    ". A fine-grained token needs write access to Contents and Workflows; otherwise: gh auth refresh -h github.com -s workflow"
                }
                409 => ". A repository without a commit has no secrets a workflow could read",
                _ => "",
            };
            Err(Error::remote(format!(
                "GitHub did not take the {what}: {}{hint}",
                answer.message()
            )))
        };
        let workflow = &import["workflow"];
        if !workflow["path"].is_string() || !workflow["text"].is_string() {
            return Err(Error::remote(
                "controller returned an import without its workflow",
            ));
        }
        let tree = json!({"tree": [{
            "path": workflow["path"],
            "mode": "100644",
            "type": "blob",
            "content": workflow["text"],
        }]});
        let tree = made(
            self.call("POST", "git/trees", Some(&tree))?,
            "workflow file",
        )?;
        let commit = json!({
            "message": "Bring secrets to Sentinel\n\nThis branch is removed again by itself.",
            "tree": tree["sha"],
            "parents": [],
        });
        let commit = made(self.call("POST", "git/commits", Some(&commit))?, "commit")?;
        let sha = commit["sha"]
            .as_str()
            .ok_or_else(|| Error::remote("GitHub returned no commit"))?;
        imports.pin(id, sha)?;
        pause(Duration::ZERO)?;
        trace.commit = Some(sha.to_owned());
        trace.pushed = true;
        // Creates a branch and never moves one: GitHub refuses a name that exists.
        let reference = json!({
            "ref": format!("refs/heads/{}", trace.branch),
            "sha": sha,
        });
        let answer = self.call("POST", "git/refs", Some(&reference))?;
        // Refused is refused: a branch of this name is somebody else's. Only after a failure of GitHub may it be ours.
        trace.pushed = answer.ok() || answer.status >= 500;
        made(answer, "branch")?;
        eprintln!("pushed the branch {}", trace.branch);
        Ok(())
    }

    fn find_run(&self, trace: &Trace<'_>) -> Option<u64> {
        let commit = trace.commit.as_deref()?;
        let path = format!(
            "actions/runs?branch={}&head_sha={commit}&per_page=1",
            trace.branch
        );
        let answer = self.call("GET", &path, None).ok()?;
        let run = &answer.body["workflow_runs"][0];
        (run["head_sha"] == commit).then(|| run["id"].as_u64())?
    }

    fn run(&self, run: u64) -> Option<Value> {
        let answer = self
            .call("GET", &format!("actions/runs/{run}"), None)
            .ok()?;
        answer.ok().then_some(answer.body)
    }

    /// Why a run brought nothing, in the words that GitHub or the workflow put on it.
    fn failure(&self, run: u64, seen: &Value) -> Error {
        let mut said = Vec::new();
        let jobs = self.call("GET", &format!("actions/runs/{run}/jobs"), None);
        if let Ok(jobs) = jobs
            && let Some(job) = jobs.body["jobs"][0]["id"].as_u64()
            && let Ok(notes) = self.call("GET", &format!("check-runs/{job}/annotations"), None)
        {
            said.extend(
                notes
                    .body
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|note| note["annotation_level"] == "failure")
                    .map(|note| text(&note["message"])),
            );
        }
        let ours = said.iter().any(|note| note.contains("Sentinel"));
        let mut message = format!(
            "the run brought nothing ({})",
            seen["conclusion"].as_str().unwrap_or("no result")
        );
        for note in &said {
            message.push_str(": ");
            message.push_str(note);
        }
        if !ours {
            message.push_str(
                ". If GitHub starts no jobs for the repository, name a runner of your own with --runner LABEL; if the values are larger than about 2 MB together, bring them in parts with --only",
            );
        }
        Error::new(Exit::RunFailed, message)
    }

    /// Takes away what `trace` names, and says in `left` how to remove what stays.
    fn clean(&self, trace: &Trace<'_>, left: &mut Vec<String>) {
        if !trace.pushed {
            return;
        }
        // An interruption can come between the push and the run.
        let run = trace.run.or_else(|| tries(5, || self.find_run(trace)));
        if let Some(run) = run {
            // Refused for one that has ended.
            let _ = self.call("POST", &format!("actions/runs/{run}/cancel"), None);
        }
        // Where the branch is: nowhere, or at a commit.
        let at = || {
            let path = format!("git/ref/heads/{}", trace.branch);
            let answer = self.call("GET", &path, None).ok()?;
            match answer.status {
                404 => Some(None),
                _ => Some(Some(answer.body["object"]["sha"].as_str()?.to_owned())),
            }
        };
        let gone = tries(3, || match at()? {
            None => Some(true),
            Some(sha) if Some(&sha) != trace.commit.as_ref() => Some(false),
            Some(_) => {
                let path = format!("git/refs/heads/{}", trace.branch);
                let answer = self.call("DELETE", &path, None).ok()?;
                // GitHub refuses in the same way for a branch that is not there and for one that a rule protects.
                (answer.ok() || at() == Some(None)).then_some(true)
            }
        });
        if gone == Some(false) {
            eprintln!(
                "somebody pushed another commit to the branch {}, so it was left as it is",
                trace.branch
            );
        }
        if gone != Some(true) {
            left.push(format!(
                "gh api -X DELETE repos/{}/git/refs/heads/{}",
                self.name, trace.branch
            ));
        }
        let Some(run) = run else {
            return;
        };
        // A run that has not ended cannot be removed.
        let started = Instant::now();
        while started.elapsed() < ENDS
            && self
                .run(run)
                .is_none_or(|seen| seen["status"] != "completed")
        {
            thread::sleep(Duration::from_secs(2));
        }
        let gone = tries(3, || {
            let answer = self
                .call("DELETE", &format!("actions/runs/{run}"), None)
                .ok()?;
            (answer.ok() || answer.status == 404).then_some(())
        });
        if gone.is_none() {
            left.push(format!("gh run delete {run} -R {}", self.name));
        }
    }
}

struct Plan<'a> {
    /// The names of each environment, and under none those of the repository and its organization.
    parts: BTreeMap<Option<&'a str>, BTreeSet<String>>,
    unfit: BTreeMap<String, &'static str>,
}

fn environment_path(name: &str) -> String {
    let part: String = form_urlencoded::byte_serialize(name.as_bytes()).collect();
    format!("environments/{}", part.replace('+', "%20"))
}

/// Whether a pattern for branches, which GitHub reads with Ruby's File.fnmatch, takes the branch of an import. `None` where
/// it has more than the signs * and ?.
fn matches_branch(pattern: &str) -> Option<bool> {
    fn fits(pattern: &[u8], name: &[u8]) -> bool {
        match (pattern, name) {
            ([], []) => true,
            ([b'*', rest @ ..], _) => (0..=name.len()).any(|at| fits(rest, &name[at..])),
            ([b'?', rest @ ..], [_, name @ ..]) => fits(rest, name),
            ([sign, rest @ ..], [first, name @ ..]) => sign == first && fits(rest, name),
            _ => false,
        }
    }
    let mut signs = pattern.as_bytes().to_vec();
    // Several are as good as one, and would each be tried at every place.
    signs.dedup_by(|a, b| *a == b'*' && *b == b'*');
    let plain = !pattern.contains(['[', ']', '{', '}', '\\'])
        && signs.iter().filter(|sign| **sign == b'*').count() <= 4;
    plain.then(|| fits(&signs, ANY_BRANCH.as_bytes()))
}

fn tries<T>(times: u32, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    for again in 0..times {
        if again > 0 {
            thread::sleep(Duration::from_secs(2));
        }
        if let Some(found) = f() {
            return Some(found);
        }
    }
    None
}

fn text(value: &Value) -> String {
    printable(value.as_str().unwrap_or("?"))
        .chars()
        .take(500)
        .collect()
}

/// Whether the block under `on:` of a workflow names the event "delete". It may say so of a file where the word is a
/// branch: then somebody looks at the file, which is better than starting it.
fn runs_on_deletion(workflow: &str) -> bool {
    let mut inside = false;
    workflow.lines().any(|line| {
        let line = line.split(" #").next().unwrap_or_default();
        let top = line.starts_with(|c: char| !c.is_whitespace() && c != '#' && c != '-');
        let mut named = line;
        if top {
            let key = line.split(':').next().unwrap_or_default().trim();
            inside = key.trim_matches(['"', '\'']) == "on";
            named = line.split_once(':').map_or("", |(_, rest)| rest);
        }
        inside
            && !named.trim_start().starts_with('#')
            && named
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .any(|word| word == "delete")
    })
}

/// Longer than GitHub takes for anything that is asked here.
const ANSWERS: Duration = Duration::from_secs(60);
const MAX_ANSWER: u64 = 16 << 20;

/// One call of GitHub's API through gh, which has the person's own credentials.
fn call(method: &str, path: &str, body: Option<&Value>) -> Result<Answer, Error> {
    let mut command = Command::new("gh");
    command
        .args(["api", "--hostname", "github.com", "-i", "-X", method, path])
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .env("NO_COLOR", "1")
        // It prints the requests and answers.
        .env_remove("GH_DEBUG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if body.is_some() {
        command.args(["--input", "-"]).stdin(Stdio::piped());
    }
    // Ctrl-C goes to every program of the terminal; gh has to go on, since it is what cleans up.
    cfg_select! {
        unix => {
            std::os::unix::process::CommandExt::process_group(&mut command, 0);
        }
        windows => {
            std::os::windows::process::CommandExt::creation_flags(
                &mut command,
                windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP,
            );
        }
        _ => {}
    }
    let mut child = command.spawn().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::usage(
            "this needs gh, the command of GitHub (https://cli.github.com), signed in with: gh auth login -s workflow. Without it, the Secrets page of the interface shows the file to put on a branch by hand",
        ),
        _ => Error::remote(format!("gh did not start: {e}")),
    })?;
    if let (Some(mut input), Some(body)) = (child.stdin.take(), body) {
        // What gh says counts, also when it ended without reading.
        let _ = input.write_all(body.to_string().as_bytes());
    }
    let read = |from: Box<dyn Read + Send>| {
        thread::spawn(move || {
            let mut out = Vec::new();
            let _ = from.take(MAX_ANSWER).read_to_end(&mut out);
            String::from_utf8_lossy_owned(out)
        })
    };
    let out = read(Box::new(child.stdout.take().expect("piped")));
    let err = read(Box::new(child.stderr.take().expect("piped")));
    let until = Instant::now() + ANSWERS;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < until => thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::new(
                    Exit::Timeout,
                    "gh gave no answer within a minute",
                ));
            }
        }
    }
    let (out, err) = (
        out.join().unwrap_or_default(),
        err.join().unwrap_or_default(),
    );
    parse(&out).ok_or_else(|| {
        // Nothing of GitHub came: gh itself has a reason, such as that nobody is signed in.
        let first = err.lines().find(|line| !line.trim().is_empty());
        Error::new(
            Exit::Auth,
            format!(
                "gh could not ask GitHub: {}. To sign in: gh auth login -s workflow",
                text(&json!(
                    first.unwrap_or("it said nothing").trim_end_matches('.')
                ))
            ),
        )
    })
}

/// The answer as `gh api -i` prints it: the status, the headers, an empty line and the body.
fn parse(out: &str) -> Option<Answer> {
    let mut lines = out.split_inclusive('\n');
    let first = lines.next()?;
    let status = first
        .strip_prefix("HTTP/")?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let mut scopes = None;
    let mut at = first.len();
    for line in lines {
        at += line.len();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("x-oauth-scopes")
        {
            scopes = Some(value.trim().to_owned());
        }
    }
    Some(Answer {
        status,
        scopes,
        body: serde_json::from_str(&out[at..]).unwrap_or(Value::Null),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recorded from gh 2.99.0, shortened.
    #[test]
    fn an_answer_is_read_as_gh_prints_it() {
        let seen = "HTTP/2.0 404 Not Found\nContent-Type: application/json; charset=utf-8\r\nX-Oauth-Scopes: gist, repo, workflow\r\n\r\n{\"message\":\"Not Found\",\"status\":\"404\"}";
        let answer = parse(seen).unwrap();
        assert_eq!((answer.status, answer.ok()), (404, false));
        assert_eq!(answer.scopes.as_deref(), Some("gist, repo, workflow"));
        assert_eq!(answer.message(), "Not Found (HTTP 404)");
        let empty = parse("HTTP/2.0 204 No Content\nServer: github.com\r\n\r\n").unwrap();
        assert!(empty.ok() && empty.body.is_null() && empty.scopes.is_none());
        assert!(parse("").is_none());
    }

    #[test]
    fn only_a_wait_for_a_runner_is_counted_and_it_begins_again_after_an_approval() {
        let (mut queue, start) = (Queue::default(), Instant::now());
        let mut waited = |status: &str, minutes: u64| {
            let now = start + Duration::from_secs(minutes * 60);
            queue.waited(Some(status), now) > TAKEN
        };
        assert!(!waited("queued", 0));
        assert!(!waited("waiting", 9));
        assert!(!waited("waiting", 40));
        assert!(!waited("queued", 41));
        assert!(!waited("queued", 50));
        assert!(waited("queued", 52));
        assert!(!waited("in_progress", 53));
    }

    #[test]
    fn only_a_name_that_sentinel_makes_is_taken_for_the_branch() {
        assert!(is_import_branch(ANY_BRANCH));
        for name in [
            "main",
            "sentinel-import-",
            "sentinel-import-main",
            "sentinel-import-0123456789ABCDEF",
            "sentinel-import-0123456789abcdef0",
            "sentinel-import-0123456789abcde/",
            "x/sentinel-import-0123456789abcdef",
        ] {
            assert!(!is_import_branch(name), "{name}");
        }
    }

    #[test]
    fn a_pattern_for_branches_is_read_as_github_reads_it() {
        for (pattern, taken) in [
            ("sentinel-import-*", Some(true)),
            ("*", Some(true)),
            ("**", Some(true)),
            ("sentinel-*-????????????????", Some(true)),
            ("main", Some(false)),
            ("release/*", Some(false)),
            ("sentinel-import-", Some(false)),
            ("", Some(false)),
            ("sentinel-import-[0-9]*", None),
        ] {
            assert_eq!(matches_branch(pattern), taken, "{pattern}");
        }
    }

    #[test]
    fn workflows_that_a_deletion_starts_are_found() {
        for text in [
            "on: delete\njobs: {}",
            "on: [push, delete]\n",
            "'on':\n  push:\n  delete:\n",
            "name: x\n\"on\":\n- create\n- delete\njobs:\n",
            "on:\n\n  # comment\n  delete: # why\n",
        ] {
            assert!(runs_on_deletion(text), "{text}");
        }
        for text in [
            "on: push\njobs:\n  delete:\n    runs-on: x\n",
            "on:\n  push:\n  # delete:\nenv:\n  delete: 1\n",
            "on:\n  pull_request: # delete\n",
            "name: delete\non: push\n",
            "on:\n  push:\n    branches: [delete-me]\n",
        ] {
            assert!(!runs_on_deletion(text), "{text}");
        }
    }
}
