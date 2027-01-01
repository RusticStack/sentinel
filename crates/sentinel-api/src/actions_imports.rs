//! Secrets that a repository has on GitHub, brought over by a workflow run. Somebody signed in opens an import and gets the
//! workflow; the run delivers to the one route here that has no sign-in. What proves the run is the token GitHub signed for
//! it, and it is checked whole before a byte of the body is read.

use std::{
    collections::HashSet,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sentinel_core::{ActionsImportId, RepoId, TenantId, UnixMillis, auth::Scopes};
use sentinel_github::{
    actions::{Issuer, Refused},
    manifest::Unreachable,
};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{
    Connection, Error as StoreError,
    actions_imports::{
        self as imports, Claims, Fate, Import, MAX_NAMES, MAX_TOLD_NAME, Opening, Refusal,
    },
};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Value, json};

use crate::{
    Shares, State,
    auth::Identity,
    http::Request,
    oauth::limit::{Limiter, Rate},
    routes::{Reply, Route, body_limit, err, header_value, id, ok, parse, store_error},
    secret_routes::{params, read_identity, resolve, secret_body, write_identity, write_key},
};

mod workflow;

/// One import is a token or two. Every token costs a signature check, which is why there is a ceiling for all.
const CLIENT: Rate = Rate::new(Duration::from_secs(2), 10);
const CEILING: Rate = Rate::per_sec(20, 40);
/// 200 secrets of 48 KB, GitHub's limits, and what JSON adds to them.
const MAX_BODY: usize = 12 << 20;
/// Bodies in memory at once, no more than one of an organization.
const BODIES: usize = 2;
/// Names and settings of an import that is opened.
const MAX_OPENING: usize = 32 << 10;
const DELIVERY_PATH: &str = "/api/v1/hooks/actions-secrets";

pub(crate) struct Runtime {
    issuer: Issuer,
    budget: Mutex<Limiter>,
    bodies: Arc<Shares>,
}

impl Runtime {
    /// `issuer`: who signs the tokens, for tests; GitHub without it.
    pub(crate) fn new(issuer: Option<&str>) -> Runtime {
        Runtime {
            issuer: issuer.map_or_else(Issuer::default, Issuer::at),
            budget: Mutex::new(Limiter::new(CLIENT, Some(CEILING), Instant::now())),
            bodies: Shares::new(BODIES),
        }
    }
}

const NOT_CONNECTED: &str = "this repository is not connected through a GitHub App, so nothing proves that a workflow run is its own; connect it under Add repositories, or store the values with sentinel secret import --env-file";

/// Why an import cannot be opened, as a word and a sentence.
fn unreachable(why: Unreachable) -> (&'static str, &'static str) {
    let text = match why {
        Unreachable::NoPublicUrl => {
            "this Sentinel has no public_url, so a workflow run would not know where to bring the secrets; set it, or store the values with sentinel secret import --env-file"
        }
        Unreachable::NotHttps => {
            "the public_url of this Sentinel is not https, and no secret is sent over anything else; change it, or store the values with sentinel secret import --env-file"
        }
        Unreachable::PrivateAddress | Unreachable::TailnetOnly | Unreachable::SingleLabelHost => {
            "GitHub's machines do not reach this Sentinel, because its public_url is a private address; name the label of a runner of your own that does (--runner), or store the values with sentinel secret import --env-file"
        }
    };
    (why.as_str(), text)
}

/// Whether a run on `runner` reaches this controller.
fn reaches(state: &State, runner: Option<&str>) -> Result<(), (&'static str, &'static str)> {
    match state.github_app.reachable() {
        Ok(()) => Ok(()),
        // A runner of the repository's owner may stand in the same network.
        Err(
            Unreachable::PrivateAddress | Unreachable::TailnetOnly | Unreachable::SingleLabelHost,
        ) if runner.is_some() => Ok(()),
        Err(why) => Err(unreachable(why)),
    }
}

fn refusal(why: Refusal, now: UnixMillis) -> (&'static str, String) {
    match why {
        Refusal::NotConnected => ("not_connected", NOT_CONNECTED.to_owned()),
        Refusal::OtherServer => (
            "other_server",
            "only repositories of github.com can be imported from; store the values with sentinel secret import --env-file".to_owned(),
        ),
        Refusal::Open { expires_ms } => (
            "open",
            format!(
                "somebody else has an import of this repository open, for {} more minutes at most; wait for it or end it first",
                (expires_ms - now.0).max(0) / 60_000 + 1
            ),
        ),
    }
}

fn conflict((reason, text): (&'static str, impl Into<String>)) -> ApiError {
    err(ErrorCode::Conflict, text).with_detail("reason", reason)
}

/// What became of a name, for people.
fn told(fate: Fate) -> &'static str {
    match fate {
        Fate::Stored => "stored",
        Fate::Replaced => "replaced",
        Fate::Kept => "kept: the repository has one of this name",
        Fate::KeptOrganization => "kept: the organization gives the repository one of this name",
        Fate::BadName => "not stored: a name here has at most 64 characters of A-Z, 0-9 and _",
        Fate::BadValue => {
            "not stored: GitHub gave no value, or one that does not have 4 to 65,536 bytes"
        }
    }
}

fn import_json(import: &Import, now: UnixMillis) -> Value {
    let state = match () {
        () if import.delivered.is_some() => "delivered",
        () if import.closed_ms.is_some() => "ended",
        () if import.is_open(now) => "open",
        () => "expired",
    };
    json!({
        "id": import.id.to_string(),
        "state": state,
        "branch": import.branch,
        "names": import.names,
        "environment": import.environment,
        "runner": import.runner,
        "replace": import.replace,
        "bind": import.bind,
        "opened_by": import.opened_by,
        "opened_ms": import.opened_ms,
        "expires_ms": import.expires_ms,
        "delivered": import.delivered.as_ref().map(|delivered| json!({
            "at_ms": delivered.at_ms,
            "run": delivered.run.to_string(),
            "attempt": delivered.attempt,
            "names": delivered.names.iter().map(|(name, fate)| json!({
                "name": name,
                "result": fate.as_str(),
                "message": told(*fate),
            })).collect::<Vec<_>>(),
        })),
    })
}

/// The same with the workflow that answers it, for who may write the secrets.
fn with_workflow(state: &State, who: &Identity, import: &Import, now: UnixMillis) -> Value {
    let mut out = import_json(import, now);
    if import.is_open(now)
        && who.scopes.contains(Scopes::SECRETS_WRITE)
        && let Some(url) = state.github_app.public_url()
    {
        out["workflow"] = json!({
            "path": workflow::PATH,
            "text": workflow::render(import, &format!("{url}{DELIVERY_PATH}")),
        });
    }
    out
}

/// The repository that `query` names, in the caller's transaction.
fn repository(
    conn: &Connection,
    who: &Identity,
    slug: &str,
    repo: &str,
) -> Result<(TenantId, RepoId), StoreError> {
    match resolve(conn, who, slug, Some(repo))? {
        (tenant, sentinel_store::secrets::Scope::Repo(repo)) => Ok((tenant, repo)),
        _ => Err(StoreError::NotFound),
    }
}

fn named(query: &str) -> Result<String, ApiError> {
    params(query)?
        .repo
        .ok_or_else(|| err(ErrorCode::InvalidRequest, "repo is required"))
}

pub(crate) fn list(state: &State, request: &Request, slug: &str, query: &str) -> Route {
    let who = read_identity(state, request)?;
    let repo = named(query)?;
    let now = UnixMillis::now();
    let (connected, rows) = state
        .store
        .read(|c| {
            let (tenant, repo) = repository(c, &who, slug, &repo)?;
            let rows = imports::list(c, who.principal, repo)?;
            Ok((imports::connected(c, tenant, repo)?, rows))
        })
        .map_err(store_error)?;
    let refused = connected.err().map(|why| refusal(why, now)).or_else(|| {
        let (reason, text) = reaches(state, None).err()?;
        Some((reason, text.to_owned()))
    });
    ok(json!({
        // GitHub's number of it: what it is called there can change.
        "github_id": connected.ok(),
        // Why none can be opened, when a workflow runs on GitHub's own machines.
        "refused": refused.map(|(reason, message)| json!({"reason": reason, "message": message})),
        "imports": rows.iter().map(|row| with_workflow(state, &who, row, now)).collect::<Vec<_>>(),
    }))
}

pub(crate) fn get(
    state: &State,
    request: &Request,
    slug: &str,
    import: &str,
    query: &str,
) -> Route {
    let who = read_identity(state, request)?;
    let (import, repo): (ActionsImportId, _) = (id(import, "import")?, named(query)?);
    let found = state
        .store
        .read(|c| {
            let (_, repo) = repository(c, &who, slug, &repo)?;
            imports::get(c, who.principal, repo, import)
        })
        .map_err(store_error)?;
    ok(with_workflow(state, &who, &found, UnixMillis::now()))
}

const fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenBody {
    #[serde(default)]
    names: Option<Vec<String>>,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    runner: Option<String>,
    #[serde(default)]
    replace: bool,
    #[serde(default = "yes")]
    bind: bool,
}

pub(crate) fn open(state: &State, request: &mut Request, slug: &str, query: &str) -> Route {
    let who = write_identity(state, request)?;
    let repo = named(query)?;
    let body: OpenBody = parse(&body_limit(request, MAX_OPENING)?)?;
    write_key(state)?;
    let reached = reaches(state, body.runner.as_deref());
    let opening = Opening {
        names: body.names,
        environment: body.environment,
        runner: body.runner,
        replace: body.replace,
        bind: body.bind,
    };
    let slug = slug.to_owned();
    let now = UnixMillis::now();
    let opened = state
        .store
        .writer()
        .write(move |tx| {
            let (_, repo) = repository(tx, &who, &slug, &repo)?;
            sentinel_store::secrets::authorize(
                tx,
                who.principal,
                sentinel_store::secrets::Scope::Repo(repo),
                true,
            )?;
            // Said only to somebody who may open one.
            if let Err(why) = reached {
                return Ok(Err((why.0, why.1.to_owned())));
            }
            let opened = imports::open(tx, who.principal, repo, &opening, now)?;
            Ok(opened.map_err(|why| refusal(why, now)))
        })
        .map_err(store_error)?
        .map_err(conflict)?;
    Ok(Reply::Json(
        201,
        with_workflow(state, &who, &opened, now),
        Vec::new(),
    ))
}

pub(crate) fn close(
    state: &State,
    request: &Request,
    slug: &str,
    import: &str,
    query: &str,
) -> Route {
    let who = write_identity(state, request)?;
    let (import, repo): (ActionsImportId, _) = (id(import, "import")?, named(query)?);
    let slug = slug.to_owned();
    let now = UnixMillis::now();
    let ended = state
        .store
        .writer()
        .write(move |tx| {
            let (_, repo) = repository(tx, &who, &slug, &repo)?;
            imports::close(tx, who.principal, repo, import, now)
        })
        .map_err(store_error)?;
    ok(import_json(&ended, now))
}

/// The one answer to everything that is not a run somebody waits for, so that it tells nobody what there is.
fn nobody() -> ApiError {
    err(
        ErrorCode::Unauthenticated,
        "no open import waits for this run",
    )
}

/// `POST /hooks/actions-secrets`: a run brings what it was given.
pub(crate) fn deliver(state: &State, request: &mut Request) -> Route {
    let client = crate::oauth::client_of(state, request);
    let admitted = state
        .actions
        .budget
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .admit(client, Instant::now());
    if !admitted {
        return Err(
            err(ErrorCode::RateLimited, "too many requests; retry shortly")
                .with_detail("retry_after_ms", 2000),
        );
    }
    let now = UnixMillis::now();
    let token = header_value(request, "authorization")
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
        .ok_or_else(nobody)?;
    let run = state
        .actions
        .issuer
        .verify(token, now, || request.away())
        .map_err(|why| match why {
            Refused::Invalid => nobody(),
            Refused::Unavailable => err(
                ErrorCode::RateLimited,
                "GitHub's signing keys could not be read; retry in a minute",
            )
            .with_detail("retry_after_ms", 60_000),
        })?;
    let claims = Claims {
        audience: &run.audience,
        git_ref: &run.git_ref,
        repository: run.repository,
        owner: run.owner,
        run: run.run,
        attempt: run.attempt,
    };
    let expected = match run.event.as_str() {
        "push" => state
            .store
            .read(|c| imports::expected(c, &claims, now))
            .map_err(store_error)?,
        _ => None,
    };
    let Some(expected) = expected else {
        // GitHub vouched for the run, so this is somebody's workflow and worth a line.
        tracing::info!(
            event = "actions_import_refused",
            repository = run.repository,
            run = run.run,
            "a workflow run brought secrets that no import waits for"
        );
        return Err(nobody());
    };
    let key = write_key(state)?;
    let _share = state
        .actions
        .bodies
        .take(expected.tenant)
        .ok_or_else(|| err(ErrorCode::RateLimited, "busy; retry shortly"))?;
    let body = secret_body(request, MAX_BODY)?;
    let brought: Brought = serde_json::from_slice(&body.0).map_err(|_| {
        // Nothing of the reason: it can quote the body.
        err(
            ErrorCode::InvalidRequest,
            "the body is no JSON object of at most 200 names with text",
        )
    })?;
    drop(body);
    let (number, attempt) = (run.run, run.attempt);
    let stored = state
        .store
        .writer()
        .write(move |tx| {
            let claims = Claims {
                audience: &run.audience,
                git_ref: &run.git_ref,
                repository: run.repository,
                owner: run.owner,
                run: run.run,
                attempt: run.attempt,
            };
            let values: Vec<(&str, &[u8])> = brought
                .0
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_bytes()))
                .collect();
            imports::deliver(tx, &claims, &values, &key, UnixMillis::now())
        })
        .map_err(store_error)?
        .ok_or_else(nobody)?;
    tracing::info!(
        event = "actions_import_delivered",
        tenant = %expected.tenant,
        run = number,
        attempt,
        names = stored.len(),
        "a workflow run brought the secrets of an import"
    );
    ok(json!({ "ok": true }))
}

/// What a run sends: names with values, each name once.
struct Brought(Vec<(String, String)>);

impl Drop for Brought {
    fn drop(&mut self) {
        for (_, value) in &mut self.0 {
            sentinel_auth::secret::wipe_string(value);
        }
    }
}

impl<'de> Deserialize<'de> for Brought {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct Names;
        impl<'de> de::Visitor<'de> for Names {
            type Value = Brought;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of names with text")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Brought, A::Error> {
                let mut out = Brought(Vec::new());
                let mut seen = HashSet::new();
                while let Some(name) = map.next_key::<String>()? {
                    let fits = (1..=MAX_TOLD_NAME).contains(&name.len())
                        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
                    // One more than an import takes: the token of the run itself comes along.
                    if !fits || out.0.len() > MAX_NAMES || !seen.insert(name.clone()) {
                        return Err(de::Error::custom("name"));
                    }
                    // GitHub writes null or nothing for a secret that it does not have.
                    let value = map.next_value::<Option<String>>()?.unwrap_or_default();
                    out.0.push((name, value));
                }
                Ok(out)
            }
        }
        from.deserialize_map(Names)
    }
}
