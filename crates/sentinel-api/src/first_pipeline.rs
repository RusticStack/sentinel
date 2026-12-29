//! Whether a repository has a pipeline on its default branch and whether it compiles, what to start with when it has none,
//! and the pull request that adds it.

use std::time::Duration;

use sentinel_core::{RepoId, TenantId, UnixMillis, auth::Scopes};
use sentinel_git::{Cause, Error as GitError, Overview};
use sentinel_github::workflows::{Access, Description, Edit, PIPELINE_BRANCH};
use sentinel_intake::source::Binding;
use sentinel_pipeline::{
    CompiledPipeline,
    starter::{self, Runs},
};
use sentinel_protocol::{
    error::{ApiError, ErrorCode},
    limits::MAX_PIPELINE_FILE_BYTES,
};
use sentinel_store::{
    Connection, Error as StoreError, auth as authz, dispatch, lookup, sources_forge,
    workflows::{self as stored, Change, Step},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::State;
use crate::auth::{self, Identity};
use crate::http::Request;
use crate::repositories::conflict;
use crate::routes::{Route, body_limit, err, identify, ok, parse, store_error};
use crate::workflows::{step_of, upstream_on};

const READ_BUDGET: Duration = Duration::from_secs(20);
const TITLE: &str = "Add a Sentinel pipeline";

pub(crate) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
) -> Option<Route> {
    Some(match (method, parts) {
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "pipeline"]) => {
            view(state, request, slug, name)
        }
        (
            "POST",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "repos",
                name,
                "pipeline",
                "pull-request",
            ],
        ) => propose(state, request, slug, name),
        _ => return None,
    })
}

struct Place {
    tenant: TenantId,
    repo: RepoId,
    /// The write permissions the App's installation lacks; `None` for a repository that is not GitHub's.
    missing: Option<Vec<&'static str>>,
}

fn place(c: &Connection, who: &Identity, slug: &str, name: &str) -> Result<Place, StoreError> {
    let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
    authz::require_tenant_admin(c, who.principal, tenant)?;
    let repo = lookup::repo_by_name(c, tenant, name)?;
    let missing = match stored::missing(c, tenant, repo) {
        // The pull request adds no workflow file.
        Ok(missing) => Some(
            missing
                .iter()
                .copied()
                .filter(|permission| *permission != "workflows")
                .collect(),
        ),
        Err(StoreError::NotFound) => None,
        Err(error) => return Err(error),
    };
    Ok(Place {
        tenant,
        repo,
        missing,
    })
}

/// Whether some worker the tenant's jobs can reach gives them the network.
fn network(c: &Connection, tenant: TenantId) -> Result<bool, StoreError> {
    let mut stmt = c.prepare_cached(
        "SELECT w.labels FROM workers w JOIN pools p ON p.id = w.pool_id         LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = ?1
         WHERE w.revoked_ms IS NULL AND (p.owner_tenant_id = ?1 OR g.tenant_id IS NOT NULL)",
    )?;
    let mut rows = stmt.query([tenant.as_bytes()])?;
    while let Some(row) = rows.next()? {
        let labels: Vec<u8> = row.get(0)?;
        if labels
            .split(|&b| b == b'\n')
            .any(|label| label == dispatch::NETWORK_LABEL.as_bytes())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn source(state: &State, repo: RepoId) -> Result<Binding, ApiError> {
    let none = || {
        conflict(
            "no_source",
            "this repository's source cannot be read: it has none, it was removed, or access to it is gone",
        )
    };
    state
        .sources
        .as_ref()
        .ok_or_else(none)?
        .0
        .source(repo)
        .map_err(store_error)?
        .ok_or_else(none)
}

fn read(state: &State, request: &Request, binding: &Binding) -> Result<Option<Overview>, ApiError> {
    let Some(sources) = &state.sources else {
        return Err(conflict(
            "no_source",
            "this controller reads no repositories",
        ));
    };
    let slot = crate::repositories::lookup(state, binding.tenant)?;
    request.yield_handler();
    let found = sources.0.overview(binding, READ_BUDGET);
    drop(slot);
    request.resume_handler();
    found.map_err(refused)
}

/// Why a repository could not be read, for the person who asked.
pub(crate) fn refused(error: GitError) -> ApiError {
    match error {
        GitError::Remote {
            cause: Cause::Auth, ..
        } => conflict(
            "refused",
            "the Git server does not give the repository to its credential",
        ),
        GitError::TooLarge("git ls-remote") => {
            conflict("too_large", "the repository has too many branches to list")
        }
        GitError::TooLarge(_) => conflict("too_large", "the pipeline file is over the size limit"),
        GitError::FetchLimit(_) => conflict("too_large", error.to_string()),
        GitError::Io(e) if e.kind() == std::io::ErrorKind::StorageFull => err(
            ErrorCode::StorageFull,
            "the controller's disk is too full to read a repository",
        ),
        GitError::UnsupportedPlatform => {
            conflict("no_source", "this controller reads no repositories")
        }
        _ => err(
            ErrorCode::UpstreamFailed,
            "the Git server did not answer in time; retry shortly",
        ),
    }
}

/// `GET /tenants/{slug}/repos/{name}/pipeline`
fn view(state: &State, request: &Request, slug: &str, name: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let (place, network) = state
        .store
        .read(|c| {
            let place = place(c, &who, slug, name)?;
            let network = network(c, place.tenant)?;
            Ok((place, network))
        })
        .map_err(store_error)?;
    let binding = source(state, place.repo)?;
    let found = read(state, request, &binding)?;
    let path = &binding.metadata.binding.pipeline_path;
    let github = place.missing.is_some();
    let mut answer = json!({
        "path": path,
        "branch": null,
        "commit": null,
        "state": "empty",
        "error": null,
        "pipelines": [],
        "starters": [],
        "new_file_url": null,
        // Whether a worker lets this tenant's jobs use the network, which most starters need.
        "network": network,
        "pull_request": place.missing.as_ref().map(|missing| json!({
            "allowed": missing.is_empty(),
            "missing": missing,
        })),
    });
    let Some(found) = found else {
        return ok(answer);
    };
    if github && let Some(branch) = &found.branch {
        answer["new_file_url"] =
            json!(new_file_url(&binding.metadata.binding.remote, branch, path));
    }
    answer["branch"] = json!(found.branch);
    answer["commit"] = json!(found.commit);
    match found.file {
        Some(bytes) => match compiled(&bytes) {
            Ok(pipelines) => {
                answer["state"] = json!("valid");
                answer["pipelines"] = Value::Array(pipelines);
            }
            Err(error) => {
                answer["state"] = json!("invalid");
                answer["error"] = error;
            }
        },
        None => {
            answer["state"] = json!("missing");
            let runs = match found.branch.as_deref() {
                Some(branch) if github => Runs::Around(branch),
                _ => Runs::EveryPush,
            };
            answer["starters"] = starter::starters(&found.root, runs)
                .iter()
                .map(|starter| {
                    json!({
                        "id": starter.id,
                        "title": starter.title,
                        "because": starter.because,
                        "needs_network": starter.network,
                        "text": starter.text,
                    })
                })
                .collect();
        }
    }
    ok(answer)
}

/// GitHub's own page for a new file at that path, where a person commits with their own rights. A `value` parameter fills it.
fn new_file_url(remote: &str, branch: &str, path: &str) -> Option<String> {
    let mut url = url::Url::parse(remote.strip_suffix(".git").unwrap_or(remote)).ok()?;
    url.path_segments_mut()
        .ok()?
        .push("new")
        .extend(branch.split('/'));
    url.query_pairs_mut().append_pair("filename", path);
    Some(url.into())
}

/// The pipelines of a file, or its error with the line it is on.
pub(crate) fn compile(bytes: &[u8]) -> Result<Vec<CompiledPipeline>, Value> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| json!({"line": null, "message": "the file is not UTF-8"}))?;
    sentinel_pipeline::compile_document(text).map_err(|error| {
        let report = error.report(text);
        let (line, message) = report
            .strip_prefix("line ")
            .and_then(|rest| rest.split_once(": "))
            .and_then(|(line, message)| Some((line.parse::<u32>().ok()?, message)))
            .map_or((None, report.as_str()), |(line, message)| {
                (Some(line), message)
            });
        json!({"line": line, "message": message})
    })
}

fn compiled(bytes: &[u8]) -> Result<Vec<Value>, Value> {
    Ok(compile(bytes)?
        .iter()
        .map(|pipeline| {
            json!({
                "name": pipeline.name,
                "jobs": pipeline.jobs.iter().map(|job| &job.name).collect::<Vec<_>>(),
            })
        })
        .collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposeBody {
    /// The file as the person read it, edited or not.
    text: String,
}

/// `POST /tenants/{slug}/repos/{name}/pipeline/pull-request`: opens the pull request that adds the file, or updates the one
/// that is open.
fn propose(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let body: ProposeBody = parse(&body_limit(request, 2 * MAX_PIPELINE_FILE_BYTES)?)?;
    if body.text.len() > MAX_PIPELINE_FILE_BYTES {
        return Err(err(ErrorCode::PayloadTooLarge, "pipeline too large")
            .with_detail("limit_bytes", MAX_PIPELINE_FILE_BYTES));
    }
    if let Err(error) = compiled(body.text.as_bytes()) {
        return Err(err(
            ErrorCode::InvalidRequest,
            format!(
                "pipeline: {}",
                error["message"].as_str().unwrap_or_default()
            ),
        )
        .with_detail("line", error["line"].clone()));
    }
    let (owned_slug, owned_name) = (slug.to_owned(), name.to_owned());
    let (place, grant) = state
        .store
        .writer()
        .write(move |tx| {
            let place = place(tx, &who, &owned_slug, &owned_name)?;
            who.authority().require_fresh(tx)?;
            let grant = match &place.missing {
                Some(missing) if missing.is_empty() => {
                    let grant = sources_forge::grant(tx, place.tenant, place.repo)?;
                    stored::record(
                        tx,
                        place.tenant,
                        place.repo,
                        who.user,
                        Change::FirstPipeline,
                        Step::Requested,
                        UnixMillis::now(),
                    )?;
                    Some(grant)
                }
                _ => None,
            };
            Ok((place, grant))
        })
        .map_err(store_error)?;
    let Some(missing) = &place.missing else {
        return Err(conflict(
            "not_github",
            "only a repository on GitHub gets a pull request; commit the file by hand",
        ));
    };
    let Some(grant) = grant else {
        return Err(conflict(
            "permissions",
            "the GitHub App's installation may not open this pull request; commit the file by hand",
        )
        .with_detail("missing", missing.clone()));
    };
    let binding = source(state, place.repo)?.metadata.binding;
    let app = state.github_app.app(grant.app)?;
    let slot = crate::repositories::lookup(state, place.tenant)?;
    request.yield_handler();
    let written = app
        .workflow_repository(
            grant.installation,
            grant.account,
            grant.repo,
            &binding.remote,
            UnixMillis::now().0,
            Access::WriteFiles,
        )
        .and_then(|repository| {
            let head = app.default_head(&repository)?;
            let base = app
                .snapshot(&repository, &head)?
                .ok_or(sentinel_github::Error::Response("default branch"))?;
            if app.holds(&repository, &base, &binding.pipeline_path)? {
                return Ok(None);
            }
            let file = Edit {
                path: &binding.pipeline_path,
                mode: "100644",
                text: &body.text,
            };
            let about = Description {
                branch: PIPELINE_BRANCH,
                title: TITLE,
                body: &describe(&binding.pipeline_path),
            };
            app.propose(&repository, &base, &[file], about)
                .map(|pull| Some((pull, repository.default_branch.clone())))
        });
    drop(slot);
    request.resume_handler();
    let step = match &written {
        Ok(Some((pull, _))) if pull.opened => Step::Opened,
        Ok(Some(_)) => Step::Updated,
        Ok(None) => Step::Refused,
        Err(error) => step_of(error),
    };
    let (tenant, repo, actor) = (place.tenant, place.repo, who.user);
    state
        .store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::now();
            stored::record(tx, tenant, repo, actor, Change::FirstPipeline, step, now)
        })
        .map_err(store_error)?;
    let Some((pull, base)) = written.map_err(|error| upstream_on(PIPELINE_BRANCH, error))? else {
        return Err(conflict(
            "exists",
            "the default branch already has that file",
        ));
    };
    ok(json!({
        "pull_request": {
            "number": pull.number,
            "url": pull.url,
            "branch": PIPELINE_BRANCH,
            "base": base,
            "head": pull.head,
            "state": if pull.opened { "opened" } else { "updated" },
        },
    }))
}

fn describe(path: &str) -> String {
    format!(
        "This adds `{path}`, which tells Sentinel what to run for this repository.\n\n\
         Sentinel runs it on this pull request already; the result is in its checks. Edit the file here until they pass, then merge.\n"
    )
}
