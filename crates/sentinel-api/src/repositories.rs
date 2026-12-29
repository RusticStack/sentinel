//! Which repositories a tenant builds, and where each one comes from: added from its GitHub installations or from any Git
//! server the deployment approves, changed, removed, and what became of the events of each. A credential goes in and never
//! comes out ([sources](../../../docs/sources.md)).

use std::sync::Arc;

use sentinel_core::{
    InstallationId, RepoId, TenantId, UnixMillis,
    auth::{Permissions, Scopes},
};
use sentinel_github::app::{InstallationRepo, InstallationRepos};
use sentinel_protocol::{
    error::{ApiError, ErrorCode},
    source::{Binding, Credential, MAX_SOURCE_BYTES},
};
use sentinel_store::{
    Connection, Error as StoreError, Transaction,
    auth::{self as authz, Authority},
    forge_repos::{self, Seen},
    github_app, intake, job_tokens, lookup, on_github, poll, sources, tenancy,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{self, Identity};
use crate::http::Request;
use crate::routes::{
    OnGithub, Reply, Route, body_limit, err, id, identify, ok, parse,
    proof::{Final, last_step},
    query_param, store_error,
};
use crate::{Share, State};

const MAX_BODY_BYTES: usize = 64 << 10;
/// Repositories one request adds.
const MAX_ADDED: usize = 500;
const MAX_DELIVERIES: u16 = 100;

pub(crate) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
    query: &str,
) -> Option<Route> {
    Some(match (method, parts) {
        ("GET", ["api", "v1", "tenants", slug, "github", "installations"]) => {
            installations(state, request, slug)
        }
        (
            "PUT",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "github",
                "installations",
                installation,
            ],
        ) => follow(state, request, slug, installation),
        (
            "DELETE",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "github",
                "installations",
                installation,
            ],
        ) => release(state, request, slug, installation),
        ("GET", ["api", "v1", "tenants", slug, "github", "repositories"]) => {
            available(state, request, slug, query)
        }
        ("POST", ["api", "v1", "tenants", slug, "github", "repositories"]) => {
            add(state, request, slug)
        }
        ("POST", ["api", "v1", "tenants", slug, "repos"]) => create(state, request, slug),
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "source"]) => {
            source(state, request, slug, name)
        }
        ("PUT", ["api", "v1", "tenants", slug, "repos", name, "source"]) => {
            change(state, request, slug, name)
        }
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "bound"]) => {
            bound(state, request, slug, name)
        }
        ("PUT", ["api", "v1", "tenants", slug, "repos", name, "bound"]) => {
            set_bound(state, request, slug, name)
        }
        ("DELETE", ["api", "v1", "tenants", slug, "repos", name, "source"]) => {
            remove(state, request, slug, name)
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
                "source",
                "hook-token",
            ],
        ) => hook_token(state, request, slug, name),
        (
            "DELETE",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "repos",
                name,
                "source",
                "hook-token",
            ],
        ) => forget_hook_token(state, request, slug, name),
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "deliveries"]) => {
            deliveries(state, request, slug, name, query)
        }
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "on-github"]) => {
            on_github_only(state, request, slug, name)
        }
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "undelivered"]) => {
            undelivered(state, request, slug, name)
        }
        _ => return None,
    })
}

pub(crate) fn conflict(reason: &str, message: impl Into<String>) -> ApiError {
    err(ErrorCode::Conflict, message).with_detail("reason", reason)
}

/// A caller whose credential may administer a tenant; which one is judged in the store.
fn administrator(state: &State, request: &Request, change: bool) -> Result<Identity, ApiError> {
    let who = identify(state, request, change)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    Ok(who)
}

fn tenant_of(c: &Connection, who: &Identity, slug: &str) -> Result<TenantId, StoreError> {
    let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
    authz::require_tenant_admin(c, who.principal, tenant)?;
    Ok(tenant)
}

fn repo_of(c: &Connection, who: &Identity, slug: &str, name: &str) -> Result<RepoId, StoreError> {
    let tenant = tenant_of(c, who, slug)?;
    lookup::repo_by_name(c, tenant, name)
}

/// `GET /tenants/{slug}/github/installations`
fn installations(state: &State, request: &Request, slug: &str) -> Route {
    let who = administrator(state, request, false)?;
    let found = state
        .store
        .read(|c| forge_repos::installations(c, tenant_of(c, &who, slug)?))
        .map_err(store_error)?;
    ok(json!({ "installations": found.iter().map(installation_json).collect::<Vec<_>>() }))
}

fn installation_json(found: &forge_repos::Installation) -> Value {
    let missing: Vec<&str> = found
        .writes
        .missing()
        .iter()
        .copied()
        .filter(|permission| *permission != "workflows")
        .collect();
    json!({
        "id": found.id.to_string(),
        "account": found.account,
        "kind": if found.personal { "user" } else { "organization" },
        "state": if found.suspended {
            "suspended"
        } else if found.permissions_valid {
            "active"
        } else {
            "permissions"
        },
        "follow": found.follow,
        "repositories": found.repositories,
        // What a pull request of Sentinel's would need besides.
        "missing": missing,
        // Where the account's owner chooses the repositories the App sees, and accepts its permissions.
        "settings_url": if found.personal {
            format!("https://github.com/settings/installations/{}", found.external)
        } else {
            format!(
                "https://github.com/organizations/{}/settings/installations/{}",
                found.account, found.external
            )
        },
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FollowBody {
    follow: bool,
}

/// `PUT /tenants/{slug}/github/installations/{id}`: whether every repository, present and future, is added.
fn follow(state: &State, request: &mut Request, slug: &str, installation: &str) -> Route {
    let who = administrator(state, request, true)?;
    let installation: InstallationId = id(installation, "installation")?;
    let body: FollowBody = parse(&body_limit(request, MAX_BODY_BYTES)?)?;
    let slug = slug.to_owned();
    let found = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = tenant_of(tx, &who, &slug)?;
            forge_repos::set_follow(
                tx,
                who.authority(),
                tenant,
                installation,
                body.follow,
                UnixMillis::now(),
            )?;
            forge_repos::installations(tx, tenant)
        })
        .map_err(store_error)?;
    found
        .iter()
        .find(|found| found.id == installation)
        .map(installation_json)
        .map_or_else(|| Err(store_error(StoreError::NotFound)), ok)
}

/// `DELETE /tenants/{slug}/github/installations/{id}`
fn release(state: &State, request: &mut Request, slug: &str, installation: &str) -> Route {
    let who = administrator(state, request, true)?;
    let installation: InstallationId = id(installation, "installation")?;
    let slug = slug.to_owned();
    state
        .store
        .writer()
        .write(move |tx| {
            let tenant = tenant_of(tx, &who, &slug)?;
            forge_repos::release(tx, who.authority(), tenant, installation, UnixMillis::now())
        })
        .map_err(store_error)?;
    ok(json!({ "released": true }))
}

/// A place among the few requests that may wait for someone else's server at once, given back when it is dropped.
pub(crate) fn lookup(
    state: &State,
    tenant: impl Into<Option<TenantId>>,
) -> Result<Share, ApiError> {
    state.lookups.take(tenant).ok_or_else(|| {
        err(
            ErrorCode::RateLimited,
            "GitHub is being asked too many things at once; retry",
        )
        .with_detail("retry_after_ms", 2_000)
    })
}

/// What GitHub lists for an installation, asked now and without a handler permit.
fn listed(
    state: &State,
    request: &Request,
    live: &forge_repos::Live,
) -> Result<InstallationRepos, ApiError> {
    let app = state.github_app.app(live.app)?;
    let _slot = lookup(state, live.tenant)?;
    let away = request.away();
    let now = UnixMillis::now().0;
    let found = app
        .installation(live.external, now)
        .and_then(|installed| app.reconciliation_token(&installed, now))
        .and_then(|token| app.installation_repositories(&token));
    drop(away);
    let mut found = found.map_err(crate::workflows::upstream)?;
    found.repos.retain(|repo| repo.owner == live.account);
    Ok(found)
}

fn live(
    state: &State,
    who: &Identity,
    slug: &str,
    installation: InstallationId,
) -> Result<forge_repos::Live, ApiError> {
    state
        .store
        .read(|c| forge_repos::live(c, tenant_of(c, who, slug)?, installation))
        .map_err(|error| match error {
            StoreError::Conflict => conflict(
                "no_access",
                "the installation is suspended on GitHub, or its owner has not accepted the App's permissions",
            ),
            other => store_error(other),
        })
}

/// `GET /tenants/{slug}/github/repositories?installation=`: every repository GitHub shows the App, newest push first.
fn available(state: &State, request: &Request, slug: &str, query: &str) -> Route {
    let who = administrator(state, request, false)?;
    let asked: Option<InstallationId> = query_param(query, "installation")
        .map(|text| id(text, "installation"))
        .transpose()?;
    let bound = state
        .store
        .read(|c| forge_repos::installations(c, tenant_of(c, &who, slug)?))
        .map_err(store_error)?;
    let mut repositories: Vec<(InstallationId, InstallationRepo)> = Vec::new();
    let mut truncated = false;
    for installation in bound
        .iter()
        .filter(|found| asked.is_none_or(|asked| asked == found.id))
        .filter(|found| asked.is_some() || !found.suspended && found.permissions_valid)
    {
        let live = live(state, &who, slug, installation.id)?;
        let found = listed(state, request, &live)?;
        truncated |= found.truncated;
        repositories.extend(found.repos.into_iter().map(|repo| (installation.id, repo)));
    }
    if let Some(asked) = asked
        && !bound.iter().any(|found| found.id == asked)
    {
        return Err(store_error(StoreError::NotFound));
    }
    repositories.sort_unstable_by(|(_, a), (_, b)| {
        b.pushed_ms
            .cmp(&a.pushed_ms)
            .then_with(|| a.full_name.cmp(&b.full_name))
    });
    let held = state
        .store
        .read(|c| forge_repos::held(c, tenant_of(c, &who, slug)?))
        .map_err(store_error)?;
    let rows: Vec<Value> = repositories
        .iter()
        .map(|(installation, repo)| {
            let known = held.get(&repo.id);
            json!({
                "id": repo.id,
                "installation": installation.to_string(),
                "full_name": repo.full_name,
                "private": repo.private,
                "fork": repo.fork,
                "archived": repo.archived,
                "default_branch": repo.default_branch,
                "pushed_ms": repo.pushed_ms,
                // The name it has here, while it is added.
                "added": known.filter(|known| !known.revoked).map(|known| &known.name),
                // It was here before: adding it brings its runs back.
                "known": known.map(|known| &known.name),
            })
        })
        .collect();
    ok(json!({ "repositories": rows, "truncated": truncated }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddBody {
    installation: String,
    repositories: Vec<u64>,
}

/// `POST /tenants/{slug}/github/repositories`: adds the named ones, as GitHub describes them now.
fn add(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = administrator(state, request, true)?;
    let body: AddBody = parse(&body_limit(request, MAX_BODY_BYTES)?)?;
    let installation: InstallationId = id(&body.installation, "installation")?;
    if body.repositories.is_empty() || body.repositories.len() > MAX_ADDED {
        return Err(err(
            ErrorCode::InvalidRequest,
            format!("name 1 to {MAX_ADDED} repositories"),
        ));
    }
    let live = live(state, &who, slug, installation)?;
    let found = listed(state, request, &live)?;
    let mut chosen: Vec<Seen> = Vec::with_capacity(body.repositories.len());
    for wanted in &body.repositories {
        let repo = found
            .repos
            .iter()
            .find(|repo| repo.id == *wanted)
            .ok_or_else(|| {
                conflict(
                    "not_visible",
                    "GitHub does not show the App that repository; its owner chooses which in the App's settings",
                )
                .with_detail("repository", *wanted)
            })?;
        if repo.archived {
            return Err(conflict(
                "archived",
                format!("{} is archived on GitHub", repo.full_name),
            )
            .with_detail("repository", *wanted));
        }
        if !chosen.iter().any(|known| known.id == repo.id) {
            chosen.push(Seen {
                id: repo.id,
                name: repo.name.clone(),
                remote: repo.clone_url.clone(),
                default_branch: repo.default_branch.clone(),
                archived: false,
            });
        }
    }
    let slug = slug.to_owned();
    let added = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = tenant_of(tx, &who, &slug)?;
            forge_repos::add(
                tx,
                who.authority(),
                tenant,
                installation,
                &chosen,
                UnixMillis::now(),
            )
        })
        .map_err(store_error)?;
    ok(json!({
        "repositories": added.iter().map(|added| json!({
            "id": added.id,
            "repository": added.repo.to_string(),
            "name": added.name,
            "state": if added.already { "already" } else { "added" },
        })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CredentialBody {
    /// Nothing: the repository is public.
    None,
    Https {
        username: String,
        secret: String,
    },
    Ssh {
        private_key: String,
    },
}

impl From<CredentialBody> for Credential {
    fn from(body: CredentialBody) -> Self {
        match body {
            CredentialBody::None => Self::Public,
            CredentialBody::Https { username, secret } => Self::Https { username, secret },
            CredentialBody::Ssh { private_key } => Self::Ssh { private_key },
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Polling {
    interval_ms: i64,
    refs: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceBody {
    remote: String,
    #[serde(default)]
    allowed_refs: Option<Vec<String>>,
    #[serde(default)]
    pipeline_path: Option<String>,
    /// The server's host key lines for SSH, or its certificate authority for HTTPS.
    #[serde(default)]
    trust: Option<String>,
    #[serde(default)]
    credential: Option<CredentialBody>,
    #[serde(default)]
    polling: Option<Polling>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    name: String,
    #[serde(default)]
    source: Option<SourceBody>,
}

fn every_ref() -> Vec<String> {
    vec!["refs/heads/*".into(), "refs/tags/*".into()]
}

fn sealing_key(state: &State) -> Result<Arc<sentinel_auth::sealed::Key>, ApiError> {
    state.secret_key.clone().ok_or_else(|| {
        conflict(
            "no_master_key",
            "the controller has no master key to seal a credential with",
        )
    })
}

/// A refusal of a source, with what the person can do about it.
fn source_error(remote: &str) -> impl Fn(StoreError) -> ApiError {
    let destination = sentinel_protocol::source::remote(remote).map(str::to_owned);
    move |error| match error {
        StoreError::InvalidInput(sources::DESTINATION) => conflict(
            "destination_not_allowed",
            "a platform administrator has to allow this Git server first",
        )
        .with_detail("destination", destination.clone()),
        StoreError::InvalidInput("source remote") => err(
            ErrorCode::InvalidRequest,
            "remote must be https://host/path or ssh://user@host/path, without a password in it",
        ),
        StoreError::InvalidInput("credential for this transport") => err(
            ErrorCode::InvalidRequest,
            "an ssh remote needs a private key, an https remote a user name and secret or nothing",
        ),
        StoreError::Conflict => err(
            ErrorCode::Conflict,
            "the source was changed meanwhile; read it again",
        )
        .with_detail("reason", "version"),
        other => store_error(other),
    }
}

/// `POST /tenants/{slug}/repos`: a repository, and where it comes from. Without a source it runs only what a person
/// dispatches by hand.
fn create(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = administrator(state, request, true)?;
    let body: CreateBody = parse(&body_limit(request, MAX_SOURCE_BYTES)?)?;
    let name = body.name;
    let valid = (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(err(
            ErrorCode::InvalidRequest,
            "name must be 1-128 letters, digits, '-', '_' or '.'",
        ));
    }
    let key = match &body.source {
        Some(_) => Some(sealing_key(state)?),
        None => None,
    };
    let remote = body
        .source
        .as_ref()
        .map(|source| source.remote.clone())
        .unwrap_or_default();
    let settings = state.store.settings();
    let repo = RepoId::new();
    let (slug, asked) = (slug.to_owned(), name.clone());
    state
        .store
        .writer()
        .write(move |tx| {
            let tenant = tenant_of(tx, &who, &slug)?;
            if lookup::repo_by_name(tx, tenant, &asked).is_ok() {
                return Ok(Err(()));
            }
            let now = UnixMillis::now();
            authz::create_repo(tx, who.principal, tenant, repo, &asked, now)?;
            if let (Some(source), Some(key)) = (body.source, key) {
                who.authority().require_fresh(tx)?;
                let binding = Binding {
                    remote: source.remote,
                    allowed_refs: source.allowed_refs.unwrap_or_else(every_ref),
                    pipeline_path: source
                        .pipeline_path
                        .unwrap_or_else(|| forge_repos::PIPELINE_PATH.to_owned()),
                    trust: source.trust.unwrap_or_default(),
                };
                let credential = source
                    .credential
                    .map_or(Credential::Public, Credential::from);
                sources::bind(
                    tx,
                    who.authority(),
                    None,
                    sources::Update {
                        repo,
                        expected: 0,
                        binding: &binding,
                        credential: &credential,
                        forge: None,
                    },
                    &settings.source_destinations,
                    &key,
                    now,
                )?;
                if let Some(polling) = source.polling {
                    configure(tx, who.authority(), repo, polling, now)?;
                }
            }
            Ok(Ok(()))
        })
        .map_err(source_error(&remote))?
        .map_err(|()| err(ErrorCode::Conflict, "repository name already taken"))?;
    Ok(Reply::Json(
        201,
        json!({ "id": repo.to_string(), "name": name }),
        Vec::new(),
    ))
}

fn configure(
    tx: &Transaction<'_>,
    authority: Authority,
    repo: RepoId,
    polling: Polling,
    now: UnixMillis,
) -> Result<(), StoreError> {
    let spec = poll::Spec {
        interval_ms: polling.interval_ms,
        refs: polling.refs,
    };
    poll::configure(tx, authority, None, repo, &spec, now)
}

/// `GET /tenants/{slug}/repos/{name}/source`
fn source(state: &State, request: &Request, slug: &str, name: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let found = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            source_json(c, repo)
        })
        .map_err(store_error)?;
    ok(found)
}

fn source_json(c: &Connection, repo: RepoId) -> Result<Value, StoreError> {
    let meta = match sources::load_metadata(c, repo) {
        Ok(meta) => meta,
        Err(StoreError::NotFound) => return Ok(json!({ "bound": false })),
        Err(error) => return Err(error),
    };
    let hook_token = intake::token_issued(c, repo)?;
    let polling = poll::of_repo(c, repo)?;
    let write_refs = job_tokens::write_refs(c, repo)?;
    Ok(json!({
        "bound": true,
        "kind": if meta.forge.is_some() { "github" } else { "git" },
        "remote": meta.binding.remote,
        "allowed_refs": meta.binding.allowed_refs,
        "pipeline_path": meta.binding.pipeline_path,
        // Where a job's GitHub token may write. No other repository has one.
        "write_refs": meta.forge.map(|_| json!({
            "refs": write_refs.refs,
            "chosen": write_refs.chosen,
        })),
        "trust_pinned": !meta.binding.trust.is_empty(),
        "version": meta.version,
        "revoked": meta.revoked,
        // Of a revoked one: a person removed it, or GitHub no longer shows it to the App.
        "removed": meta.revoked.then_some(if meta.lost { "access_lost" } else { "removed" }),
        "github_repository_id": meta.forge.map(|(_, id)| id),
        "installation": meta.forge.map(|(installation, _)| installation.to_string()),
        "hook_token_ms": hook_token.map(|at| at.0),
        "polling": polling.map(|polling| json!({
            "interval_ms": polling.interval_ms,
            "refs": polling.refs,
            "next_poll_ms": polling.next_poll_ms,
            "failures": polling.failures,
            "last_error": polling.last_error,
        })),
    }))
}

/// Tells `"polling": null`, which turns it off, and `"write_refs": null`, which is the default, from no word of it.
fn stated<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeBody {
    version: u64,
    #[serde(default)]
    remote: Option<String>,
    #[serde(default)]
    allowed_refs: Option<Vec<String>>,
    #[serde(default)]
    pipeline_path: Option<String>,
    #[serde(default)]
    trust: Option<String>,
    #[serde(default)]
    credential: Option<CredentialBody>,
    #[serde(default, deserialize_with = "stated")]
    polling: Option<Option<Polling>>,
    #[serde(default, deserialize_with = "stated")]
    write_refs: Option<Option<Vec<String>>>,
}

/// `PUT /tenants/{slug}/repos/{name}/source`: what is named changes, the rest stays.
fn change(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = administrator(state, request, true)?;
    let body: ChangeBody = parse(&body_limit(request, MAX_SOURCE_BYTES)?)?;
    let key = state.secret_key.clone();
    let settings = state.store.settings();
    let remote = body.remote.clone().unwrap_or_default();
    let (slug, name) = (slug.to_owned(), name.to_owned());
    let changed = state
        .store
        .writer()
        .write(move |tx| {
            let repo = repo_of(tx, &who, &slug, &name)?;
            who.authority().require_fresh(tx)?;
            let now = UnixMillis::now();
            let credential = body.credential.map(Credential::from);
            sources::edit(
                tx,
                who.authority(),
                repo,
                sources::Edit {
                    expected: body.version,
                    remote: body.remote,
                    allowed_refs: body.allowed_refs,
                    pipeline_path: body.pipeline_path,
                    trust: body.trust,
                    credential,
                },
                &settings.source_destinations,
                key.as_deref(),
                now,
            )?;
            if let Some(refs) = body.write_refs {
                job_tokens::set_write_refs(tx, who.authority(), repo, refs.as_deref(), now)?;
            }
            match body.polling {
                None => {}
                Some(Some(polling)) => configure(tx, who.authority(), repo, polling, now)?,
                Some(None) => match poll::disable(tx, who.authority(), None, repo, now) {
                    Ok(()) | Err(StoreError::NotFound) => {}
                    Err(error) => return Err(error),
                },
            }
            source_json(tx, repo)
        })
        .map_err(source_error(&remote))?;
    ok(changed)
}

/// `GET /tenants/{slug}/repos/{name}/bound`
fn bound(state: &State, request: &Request, slug: &str, name: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let found = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            bound_json(c, &who, tenant, repo)
        })
        .map_err(store_error)?;
    ok(found)
}

/// The pools are those that the organization's jobs reach.
fn bound_json(
    c: &Connection,
    who: &Identity,
    tenant: TenantId,
    repo: RepoId,
) -> Result<Value, StoreError> {
    let pools = tenancy::pools_for_tenant(c, who.authority(), tenant)?;
    Ok(json!({
        "percent": tenancy::repository_bound(c, repo)?,
        "pools": pools.iter().map(|pool| json!({
            "name": pool.name,
            "percent": pool.hold_percent,
        })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundBody {
    /// `null` goes back to what the pools say.
    percent: Option<i64>,
}

/// `PUT /tenants/{slug}/repos/{name}/bound`
fn set_bound(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = administrator(state, request, true)?;
    let BoundBody { percent } = parse(&body_limit(request, MAX_SOURCE_BYTES)?)?;
    let (slug, name) = (slug.to_owned(), name.to_owned());
    let changed = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = tenant_of(tx, &who, &slug)?;
            let repo = repo_of(tx, &who, &slug, &name)?;
            tenancy::bound_repository(tx, who.authority(), repo, percent, UnixMillis::now())?;
            bound_json(tx, &who, tenant, repo)
        })
        .map_err(store_error)?;
    // What waited for the bound may start now.
    state.controller.wake();
    ok(changed)
}

/// `DELETE /tenants/{slug}/repos/{name}/source`: nothing builds any more; the runs stay.
fn remove(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = administrator(state, request, true)?;
    state
        .store
        .read(|c| sources::load_metadata(c, repo_of(c, &who, slug, name)?))
        .map_err(store_error)?;
    let given = Final::read(request)?;
    last_step(state, request, &who, given.proof.as_ref(), name)?;
    let (slug, name) = (slug.to_owned(), name.to_owned());
    state
        .store
        .writer()
        .write(move |tx| {
            let repo = repo_of(tx, &who, &slug, &name)?;
            let version = sources::load_metadata(tx, repo)?.version;
            sources::revoke(tx, who.authority(), None, repo, version, UnixMillis::now())
        })
        .map_err(store_error)?;
    ok(json!({ "removed": true }))
}

/// `POST /tenants/{slug}/repos/{name}/source/hook-token`: a new secret for the Git hook. The one before stops working.
fn hook_token(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = administrator(state, request, true)?;
    let (slug, name) = (slug.to_owned(), name.to_owned());
    let (repo, secret) = state
        .store
        .writer()
        .write(move |tx| {
            let repo = repo_of(tx, &who, &slug, &name)?;
            who.authority().require_fresh(tx)?;
            Ok((
                repo,
                intake::issue_token(tx, who.authority(), repo, UnixMillis::now())?,
            ))
        })
        .map_err(store_error)?;
    ok(json!({
        "token": intake::hook_token_text(&secret),
        "url": format!("{}/api/v1/intake/{repo}", state.oauth.issuer),
    }))
}

fn forget_hook_token(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = administrator(state, request, true)?;
    let (slug, name) = (slug.to_owned(), name.to_owned());
    state
        .store
        .writer()
        .write(move |tx| {
            let repo = repo_of(tx, &who, &slug, &name)?;
            intake::revoke_token(tx, who.authority(), repo, UnixMillis::now())
        })
        .map_err(store_error)?;
    ok(json!({ "revoked": true }))
}

/// `GET /tenants/{slug}/repos/{name}/deliveries?limit=`: what each event of the repository became, newest first.
fn deliveries(state: &State, request: &Request, slug: &str, name: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let limit = query_param(query, "limit")
        .and_then(|text| text.parse::<u16>().ok())
        .unwrap_or(20)
        .clamp(1, MAX_DELIVERIES);
    let records = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            intake::records(c, tenant, repo, limit)
        })
        .map_err(store_error)?;
    let rows: Vec<Value> = records
        .iter()
        .map(|record| {
            let delivery = &record.delivery;
            json!({
                "id": delivery.id.to_string(),
                "event": delivery.event,
                "ref": delivery.ref_name,
                "sha": delivery.new_sha,
                "subject": record.subject,
                "state": delivery.state.as_str(),
                "reason": delivery.reason,
                "detail": record.detail,
                "attempts": delivery.attempts,
                "next_attempt_ms": record.next_attempt.map(|at| at.0),
                "received_ms": delivery.received.0,
                "settled_ms": delivery.settled.map(|at| at.0),
                "run": delivery.run.map(|run| run.to_string()),
            })
        })
        .collect();
    ok(json!({ "deliveries": rows }))
}

/// `GET /tenants/{slug}/repos/{name}/on-github`: the newest commits that have no run here, with what others say of them on
/// GitHub. It states no result of its own: nothing of ours looked at these commits.
fn on_github_only(state: &State, request: &Request, slug: &str, name: &str) -> Route {
    #[derive(serde::Serialize)]
    struct Commit<'a> {
        sha: &'a str,
        pr: Option<u64>,
        r#ref: &'a str,
        subject: Option<&'a str>,
        author: Option<&'a str>,
        at_ms: i64,
        on_github: OnGithub<'a>,
    }
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let commits = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            on_github::commits(c, tenant, repo)
        })
        .map_err(store_error)?;
    let commits: Vec<Commit> = commits
        .iter()
        .map(|commit| Commit {
            sha: &commit.head,
            pr: commit.pull,
            r#ref: &commit.ref_name,
            subject: commit.subject.as_deref(),
            author: commit.author.as_deref(),
            at_ms: commit.at.0,
            on_github: OnGithub(&commit.checks),
        })
        .collect();
    ok(json!({ "commits": commits }))
}

/// `GET /tenants/{slug}/repos/{name}/undelivered`: what GitHub says about the last webhook for the repository, if that
/// did not get here. Nothing else can tell a repository without pushes from a controller that GitHub cannot reach.
fn undelivered(state: &State, request: &Request, slug: &str, name: &str) -> Route {
    let who = administrator(state, request, false)?;
    let asked = state
        .store
        .read(|c| {
            let tenant = tenant_of(c, &who, slug)?;
            let source = match sources::load_metadata(c, lookup::repo_by_name(c, tenant, name)?) {
                Ok(source) => source,
                Err(StoreError::NotFound) => return Ok(None),
                Err(error) => return Err(error),
            };
            let Some((installation, repository)) = source.forge.filter(|_| !source.revoked) else {
                return Ok(None);
            };
            let live = match forge_repos::live(c, tenant, installation) {
                Ok(live) => live,
                // Suspended: the page says so by itself.
                Err(StoreError::Conflict) => return Ok(None),
                Err(error) => return Err(error),
            };
            // The list is the App's. Of a shared one it is as long as what all organizations do, which only the
            // platform's administrators may notice.
            let own = github_app::owned(c, Some(tenant))?.is_some_and(|app| app.id == live.app);
            Ok((own || authz::is_platform_admin(c, who.principal)?).then_some((live, repository)))
        })
        .map_err(store_error)?;
    let Some((live, repository)) = asked else {
        return ok(json!({ "undelivered": null }));
    };
    let app = state.github_app.app(live.app)?;
    let _slot = lookup(state, live.tenant)?;
    let away = request.away();
    let last = app.last_delivery(live.external, repository, UnixMillis::now().0);
    drop(away);
    let last = last.map_err(crate::workflows::upstream)?;
    ok(json!({
        "undelivered": last.filter(|last| !last.arrived()).map(|last| json!({
            "event": last.event,
            "at_ms": last.delivered_ms,
            "status": last.status,
            "status_code": (last.status_code > 0).then_some(last.status_code),
        })),
    }))
}
