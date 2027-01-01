//! The GitHub Apps of the deployment: registered with GitHub's manifest flow and put in force without a restart, and
//! their installations bound to tenants ([GitHub App](../../../docs/github-app.md)).
//!
//! GitHub shows an App's name and owner to everybody who meets it, so an organization registers one of its own. A platform
//! administrator may register one that all organizations without their own share; its name and owner are then no secret.
//! What an organization is told here never depends on another organization's App.
//!
//! The browser returns from GitHub to sentinel-web pages, which call these routes same-origin with the session cookie
//! and the CSRF header. Only the controller talks to GitHub; no response, error or audit row ever carries an App's
//! private key, client secret or webhook secret.

use std::{fmt, sync::Arc};

use sentinel_auth::{sealed::Key, secret::Secret};
use sentinel_core::{
    GithubAppId, RunnerPermissions, SessionId, TenantId, UnixMillis, UserId, WritePermissions,
    auth::Scopes,
};
use sentinel_github::{
    app::{Answer, App, OrgRole},
    apps::{Apps, Registered, SignIn},
    http::Client,
    manifest::{self, Owner, Unreachable},
    oauth::Endpoints,
};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{
    Error as StoreError, Store, auth as authz,
    github_app::{self as stored, Facts, Purpose, Refusal, Spent},
    runner as stored_runner,
    switch::Switch,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    State,
    auth::{Identity, Via},
    http::Request,
    routes::{
        Route, body_limit, err, identify, ok, parse,
        proof::{Final, last_step},
        store_error,
    },
};

const MAX_BODY_BYTES: usize = 4 << 10;
/// One answer for every refused state, so a caller never learns which case applied.
const STATE_REFUSED: &str = "this GitHub setup link is not valid any more (used, expired or started elsewhere); start again";
const NO_APP: &str = "no GitHub App serves this organization yet";
const NOT_CONNECTABLE: &str =
    "this GitHub account cannot be connected here; ask the administrator of this Sentinel";

/// Told that an App was put in force, so what acts for Apps can start.
pub type OnActivate = Arc<dyn Fn(&Facts) + Send + Sync>;

/// The API's part of the GitHub App configuration.
#[derive(Clone)]
pub struct GithubAppSetup {
    /// GitHub's web origin (`https://github.com`) and REST API base (`https://api.github.com`), for the first App. Later
    /// ones are registered where it lives.
    pub web_url: String,
    pub api_url: String,
    /// The Apps in force, shared with the controller's other components.
    pub apps: Apps,
    pub on_activate: Option<OnActivate>,
}

impl Default for GithubAppSetup {
    fn default() -> Self {
        GithubAppSetup {
            web_url: "https://github.com".into(),
            api_url: "https://api.github.com".into(),
            apps: Apps::default(),
            on_activate: None,
        }
    }
}

impl fmt::Debug for GithubAppSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubAppSetup")
            .field("web_url", &self.web_url)
            .field("api_url", &self.api_url)
            .field("apps", &self.apps)
            .finish_non_exhaustive()
    }
}

/// Opens a stored App and puts it in force. What does not open is logged and leaves that App without it: the others, and
/// what the App can still do, go on.
pub fn put_in_force(store: &Store, key: &Key, apps: &Apps, facts: Facts) -> Result<(), StoreError> {
    let opened = store.read(|c| stored::load(c, key, facts))?;
    let facts = &opened.facts;
    let app = opened.pem.as_deref().and_then(|pem| {
        App::new(facts.app_id, pem)
            .and_then(|app| app.with_endpoint(&facts.api_url))
            .ok()
    });
    if app.is_none() || opened.unopened > 0 {
        tracing::error!(
            event = "github_app_credentials_unreadable",
            app = %facts.id,
            github_app = facts.app_id,
            key = app.is_some(),
            "master.key does not open every credential of a GitHub App; give it new ones with sentinel admin github add"
        );
    }
    let sign_in = facts.client_id.as_ref().zip(opened.client_secret.as_ref());
    apps.put(Registered {
        id: facts.id,
        tenant: facts.tenant,
        app: app.map(Arc::new),
        webhook_secret: opened
            .webhook_secret
            .as_ref()
            .map(|secret| secret.as_bytes().into()),
        sign_in: sign_in.and_then(|(client_id, client_secret)| {
            Some(SignIn {
                client_id: client_id.clone(),
                client_secret: client_secret.clone(),
                endpoints: Endpoints::of(&facts.web_url, &facts.api_url).ok()?,
            })
        }),
    });
    Ok(())
}

pub(crate) struct Runtime {
    setup: GithubAppSetup,
    public_url: Option<String>,
    reachable: Result<(), Unreachable>,
    http: Client,
}

impl Runtime {
    pub(crate) fn new(setup: GithubAppSetup, public_url: Option<&str>) -> Runtime {
        Runtime {
            reachable: manifest::reachability(public_url),
            public_url: public_url.map(str::to_owned),
            setup,
            http: Client::new(),
        }
    }

    pub(crate) fn public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    /// Whether what runs at GitHub reaches this controller.
    pub(crate) fn reachable(&self) -> Result<(), Unreachable> {
        self.reachable
    }

    pub(crate) fn apps(&self) -> &Apps {
        &self.setup.apps
    }

    /// The App an installation is of, to act as it.
    pub(crate) fn app(&self, id: GithubAppId) -> Result<Arc<App>, ApiError> {
        self.setup.apps.app(id).ok_or_else(|| {
            err(
                ErrorCode::Conflict,
                "the GitHub App this repository came through cannot be used now; ask the administrator of this Sentinel",
            )
            .with_detail("reason", "not_configured")
        })
    }

    fn webhook_url(&self, app: GithubAppId) -> Option<String> {
        self.public_url
            .as_deref()
            .map(|url| format!("{url}{}", manifest::webhook_path(app)))
    }

    /// Why no App can be registered now, if so. `registered` says that the asking side has one.
    fn create_refusal(&self, state: &State, registered: bool) -> Option<&'static str> {
        match self.public_url.as_deref() {
            _ if registered => Some("configured"),
            None => Some("no_public_url"),
            Some(url) if !manifest::is_origin(url) => Some("public_url_has_path"),
            Some(_) if state.secret_key.is_none() => Some("no_master_key"),
            Some(_) => None,
        }
    }

    fn app_json(&self, facts: &Facts) -> Value {
        json!({
            "id": facts.id.to_string(),
            "github_id": facts.app_id,
            "slug": facts.slug,
            "name": facts.name,
            "html_url": facts.html_url,
            "owner": facts.owner,
            "shared": facts.tenant.is_none(),
            // Its key opens. Without it nothing can be built, reported or connected through the App.
            "usable": self.setup.apps.app(facts.id).is_some(),
        })
    }

    /// GitHub's web and API origins for the next App.
    fn server(&self, state: &State) -> Result<(String, String), ApiError> {
        let known = state.store.read(stored::server).map_err(store_error)?;
        Ok(known.unwrap_or_else(|| (self.setup.web_url.clone(), self.setup.api_url.clone())))
    }
}

pub(crate) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
) -> Option<Route> {
    Some(match (method, parts) {
        ("GET", ["api", "v1", "github", "apps"]) => all(state, request),
        ("GET", ["api", "v1", "github", "app"]) => view_shared(state, request),
        ("DELETE", ["api", "v1", "github", "app"]) => remove(state, request, None),
        ("POST", ["api", "v1", "github", "app", "manifest"]) => {
            create_manifest(state, request, None)
        }
        ("POST", ["api", "v1", "github", "app", "conversion"]) => convert(state, request),
        ("POST", ["api", "v1", "github", "app", "installation"]) => install(state, request),
        ("GET", ["api", "v1", "tenants", slug, "github", "app"]) => view(state, request, slug),
        ("DELETE", ["api", "v1", "tenants", slug, "github", "app"]) => {
            remove(state, request, Some(slug))
        }
        (
            "POST",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "github",
                "app",
                "sign-in-address",
            ],
        ) => renew_sign_in(state, request, slug),
        ("POST", ["api", "v1", "tenants", slug, "github", "app", "manifest"]) => {
            create_manifest(state, request, Some(slug))
        }
        ("POST", ["api", "v1", "tenants", slug, "github", "installation-url"]) => {
            installation_url(state, request, slug)
        }
        (
            "GET",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "github",
                "app",
                "installation",
            ],
        ) => waiting(state, request, slug),
        (
            "POST",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "github",
                "app",
                "installation",
            ],
        ) => connect(state, request, slug),
        ("GET", ["api", "v1", "tenants", slug, "runner-mode"]) => runner_mode(state, request, slug),
        ("POST", ["api", "v1", "tenants", slug, "runner-mode"]) => {
            set_runner_mode(state, request, slug)
        }
        _ => return None,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchBody {
    enabled: bool,
}

/// What runner mode reads: the tenant's switch, the classes this deployment serves (which is
/// what a workflow's `runs-on:` may name), and what the installations still lack, so an
/// administrator sees why enabling would be refused before trying.
fn runner_mode(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = identify(state, request, false)?;
    crate::auth::require_scope(&who, Scopes::RUNS_READ)?;
    let slug = slug.to_owned();
    let principal = who.principal;
    let (enabled, missing) = state
        .store
        .read(move |c| {
            let tenant = authz::member_tenant_by_slug(c, principal, &slug)?;
            Ok((
                stored_runner::mode(c, tenant)?,
                stored_runner::missing(c, tenant)?,
            ))
        })
        .map_err(store_error)?;
    ok(json!({
        "enabled": enabled,
        "classes": state.store.settings().runners.classes,
        "missing": missing,
    }))
}

/// Turning the switch on is refused while the App's installations do not hold what runner mode needs, naming
/// exactly what is missing, and when GitHub calls none of the tenant's repositories private. The ones it does not
/// are named in the answer: their jobs are refused. Turning it off never is.
fn set_runner_mode(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = identify(state, request, true)?;
    crate::auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let body: SwitchBody = parse(&body_limit(request, MAX_BODY_BYTES)?)?;
    let enabled = body.enabled;
    let authority = who.authority();
    let (tenant, judged) = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            sentinel_store::auth::require_tenant_admin(c, who.principal, tenant)?;
            Ok((tenant, stored_runner::judge(c, tenant, enabled)?))
        })
        .map_err(store_error)?;
    let mut refused = Vec::new();
    if enabled && judged.is_none() {
        let _slot = crate::repositories::lookup(state, tenant)?;
        let _away = request.away();
        let seen =
            sentinel_intake::runner::visibility(&state.store, state.github_app.apps(), tenant)
                .map_err(|e| match e {
                    sentinel_intake::runner::Error::Store(e) => store_error(e),
                    sentinel_intake::runner::Error::Github(_) => {
                        upstream("GitHub did not say which repositories are private; try again")
                    }
                })?;
        if seen.private.is_empty() {
            return Err(err(
                ErrorCode::Conflict,
                "runner mode serves private repositories only, and GitHub calls none of the tenant's private",
            )
            .with_detail("reason", "no_private_repository")
            .with_detail("refused", seen.refused));
        }
        refused = seen.refused;
    }
    let switch = state
        .store
        .writer()
        .write(move |tx| stored_runner::set_mode(tx, authority, tenant, enabled))
        .map_err(store_error)?;
    match switch {
        Switch::Set | Switch::Unchanged => ok(json!({ "enabled": enabled, "refused": refused })),
        Switch::Missing(missing) => Err(err(
            ErrorCode::Conflict,
            "the GitHub App's installations do not grant what runner mode needs",
        )
        .with_detail("missing", missing)),
        Switch::NoInstallation => Err(err(
            ErrorCode::Conflict,
            "the tenant has no GitHub App installation to register a runner through",
        )
        .with_detail("reason", "not_configured")),
    }
}

fn is_platform(state: &State, who: &Identity) -> Result<bool, ApiError> {
    if !who.super_admin {
        return Ok(false);
    }
    let authority = who.authority();
    match state.store.read(move |c| authority.require_platform(c)) {
        Ok(()) => Ok(true),
        Err(StoreError::Forbidden) => Ok(false),
        Err(other) => Err(store_error(other)),
    }
}

/// Every App of the deployment and whose it is, for the platform administrator alone.
fn all(state: &State, request: &mut Request) -> Route {
    let who = identify(state, request, false)?;
    require_platform(state, &who)?;
    let runtime = &state.github_app;
    let found = state
        .store
        .read(|c| {
            stored::all(c)?
                .into_iter()
                .map(|facts| {
                    let slug = match facts.tenant {
                        Some(tenant) => sentinel_store::registration::tenant_slug(c, tenant)?,
                        None => None,
                    };
                    Ok((facts, slug))
                })
                .collect::<Result<Vec<_>, StoreError>>()
        })
        .map_err(store_error)?;
    ok(json!({
        "apps": found.iter().map(|(facts, slug)| {
            let mut app = runtime.app_json(facts);
            app["organization"] = json!(slug);
            app
        }).collect::<Vec<_>>(),
    }))
}

/// `GET /github/app`: the App that organizations without one of their own share, if there is one.
fn view_shared(state: &State, request: &mut Request) -> Route {
    let who = identify(state, request, false)?;
    require_platform(state, &who)?;
    let shared = state
        .store
        .read(|c| stored::owned(c, None))
        .map_err(store_error)?;
    app_view(state, shared.as_ref(), None, true)
}

/// `GET /tenants/{slug}/github/app`: the App the organization speaks through. Members see what GitHub shows of it; its
/// administrators also where its webhooks go and whether they may register one of their own.
fn view(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = identify(state, request, false)?;
    crate::auth::require_scope(&who, Scopes::RUNS_READ)?;
    let (app, own, admin) = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let admin = match authz::require_tenant_admin(c, who.principal, tenant) {
                Ok(()) => true,
                Err(StoreError::Forbidden) => false,
                Err(other) => return Err(other),
            };
            let app = stored::for_tenant(c, tenant)?;
            let own = app.as_ref().is_some_and(|app| app.tenant.is_some());
            Ok((app, own, admin))
        })
        .map_err(store_error)?;
    app_view(state, app.as_ref(), Some(own), admin)
}

/// `own` is whether the asking organization has the App for itself, and nothing on the platform's own page.
fn app_view(state: &State, app: Option<&Facts>, own: Option<bool>, admin: bool) -> Route {
    let runtime = &state.github_app;
    let refusal = if admin {
        runtime.create_refusal(state, own.unwrap_or(app.is_some()))
    } else {
        Some("forbidden")
    };
    let code = app
        .filter(|_| admin && own == Some(true))
        .and_then(|facts| facts.sign_in_code.as_deref());
    // Where a shared App's webhooks go is the platform administrator's business.
    let hook = app.filter(|_| admin && own != Some(false));
    ok(json!({
        "app": app.map(|facts| runtime.app_json(facts)),
        "public_url": admin.then_some(&runtime.public_url),
        "webhook_url": hook.and_then(|facts| runtime.webhook_url(facts.id)),
        "sign_in_url": runtime.public_url.as_ref().zip(code)
            .map(|(url, code)| format!("{url}{}", stored::sign_in_path(code))),
        "webhook_reachable": runtime.reachable.is_ok(),
        "reason": runtime.reachable.err().map(Unreachable::as_str),
        "can_create": refusal.is_none(),
        "create_refusal": refusal,
        "install_url": app.map(|facts| manifest::install_url(&facts.web_url, &facts.slug, None)),
    }))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ReasonBody {
    #[serde(default)]
    reason: Option<String>,
}

fn reason_body(request: &mut Request) -> Result<ReasonBody, ApiError> {
    let bytes = body_limit(request, MAX_BODY_BYTES)?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        Ok(ReasonBody::default())
    } else {
        parse(&bytes)
    }
}

fn reasoned(error: StoreError) -> ApiError {
    match error {
        StoreError::InvalidInput("reason") => err(
            ErrorCode::InvalidRequest,
            "a platform administrator acting in a tenant they do not administer gives a reason",
        ),
        other => store_error(other),
    }
}

/// Forgets the organization's own App, or the shared one. The App stays on GitHub until its owner deletes it there.
fn remove(state: &State, request: &mut Request, slug: Option<&str>) -> Route {
    let who = identify(state, request, true)?;
    crate::auth::require_scope(
        &who,
        if slug.is_some() {
            Scopes::TENANT_ADMIN
        } else {
            Scopes::PLATFORM_ADMIN
        },
    )?;
    let app = state
        .store
        .read(|c| {
            let tenant = match slug {
                Some(slug) => {
                    let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
                    authz::require_tenant_admin(c, who.principal, tenant)?;
                    Some(tenant)
                }
                None => {
                    who.authority().require_platform(c)?;
                    None
                }
            };
            stored::owned(c, tenant)?.ok_or(StoreError::NotFound)
        })
        .map_err(store_error)?;
    let body = Final::read(request)?;
    last_step(state, request, &who, body.proof.as_ref(), &app.name)?;
    let (authority, principal, slug, now) = (
        who.authority(),
        who.principal,
        slug.map(str::to_owned),
        UnixMillis::now(),
    );
    let removed = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = match &slug {
                Some(slug) => {
                    let tenant = authz::member_tenant_by_slug(tx, principal, slug)?;
                    authority.require_tenant_access_change(
                        tx,
                        tenant,
                        true,
                        body.reason.as_deref(),
                    )?;
                    Some(tenant)
                }
                None => {
                    authority.require_privileged(tx)?;
                    None
                }
            };
            let app = stored::owned(tx, tenant)?.ok_or(StoreError::NotFound)?;
            stored::remove(tx, app.id, Some(principal.user), now)?;
            Ok(app)
        })
        .map_err(reasoned)?;
    state.github_app.setup.apps.remove(removed.id);
    ok(json!({ "removed": true, "html_url": removed.html_url }))
}

/// Another sign-in address for the people of the organization, when the one before got to somebody it was not for.
fn renew_sign_in(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = identify(state, request, true)?;
    crate::auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let body = reason_body(request)?;
    let (authority, principal, slug) = (who.authority(), who.principal, slug.to_owned());
    let app = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = authz::member_tenant_by_slug(tx, principal, &slug)?;
            authority.require_tenant_access_change(tx, tenant, true, body.reason.as_deref())?;
            stored::renew_sign_in(tx, tenant, Some(principal.user))?;
            stored::owned(tx, Some(tenant))
        })
        .map_err(reasoned)?;
    app_view(state, app.as_ref(), Some(true), true)
}

/// A browser session's identity and the session it is: the states are bound to both.
fn session_identity(state: &State, request: &Request) -> Result<(Identity, SessionId), ApiError> {
    let who = identify(state, request, true)?;
    if who.via != Via::Session {
        return Err(err(
            ErrorCode::InvalidRequest,
            "only a browser session does this",
        ));
    }
    let session = who
        .authority()
        .created_session()
        .ok_or_else(|| err(ErrorCode::Unauthenticated, "sign in again"))?;
    Ok((who, session))
}

fn require_platform(state: &State, who: &Identity) -> Result<(), ApiError> {
    if is_platform(state, who)? {
        Ok(())
    } else {
        Err(err(ErrorCode::Forbidden, "not permitted"))
    }
}

fn refused_to_create(reason: &'static str) -> ApiError {
    let message = match reason {
        "configured" => "a GitHub App is already registered here; remove it first",
        "no_public_url" => "set the controller's public_url first: GitHub returns to it",
        "public_url_has_path" => {
            "one-click setup needs the web interface at the root of public_url, without a path"
        }
        _ => {
            "master.key is missing, and the App's credentials are sealed with it; restart the controller, which makes one"
        }
    };
    err(ErrorCode::Conflict, message).with_detail("reason", reason)
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum OwnerBody {
    User,
    Organization { login: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestBody {
    owner: OwnerBody,
    /// Whether accounts other than the App's owner may install it. An organization's own App is private unless it says
    /// so; a shared one that nobody else can install would serve nobody.
    #[serde(default)]
    public: Option<bool>,
    /// Ask for the permissions with which jobs publish, too.
    #[serde(default)]
    jobs_write: bool,
    #[serde(default)]
    reason: Option<String>,
}

fn state_text(secret: &Secret) -> String {
    let mut text = String::with_capacity(Secret::TEXT_LEN);
    secret.expose(&mut text);
    text
}

fn random_suffix() -> String {
    let secret = Secret::generate();
    state_text(&secret)[..6].to_owned()
}

/// The manifest of an organization's own App (`slug`), or of the shared one, for the browser to post to GitHub.
fn create_manifest(state: &State, request: &mut Request, slug: Option<&str>) -> Route {
    let (who, session) = session_identity(state, request)?;
    if slug.is_none() {
        require_platform(state, &who)?;
    }
    let body: ManifestBody = parse(&body_limit(request, MAX_BODY_BYTES)?)?;
    let owner = match &body.owner {
        OwnerBody::User => Owner::User,
        OwnerBody::Organization { login } => Owner::Organization(login),
    };
    if !owner.valid() {
        return Err(err(
            ErrorCode::InvalidRequest,
            "owner.login must be a GitHub organization login",
        ));
    }
    let runtime = &state.github_app;
    let public = body.public.unwrap_or(slug.is_none());
    let (authority, principal, now) = (who.authority(), who.principal, UnixMillis::now());
    let jobs_write = body.jobs_write;
    let (of, reason) = (slug.map(str::to_owned), body.reason);
    let own_account = owner == Owner::User && !public;
    let app = GithubAppId::new();
    // Judged before the state is minted and again when the App is stored.
    let registered = state
        .store
        .read(|c| {
            let tenant = match slug {
                Some(slug) => {
                    let tenant = authz::member_tenant_by_slug(c, principal, slug)?;
                    authz::require_tenant_admin(c, principal, tenant)?;
                    Some(tenant)
                }
                None => None,
            };
            Ok(stored::owned(c, tenant)?.is_some())
        })
        .map_err(store_error)?;
    if let Some(reason) = runtime.create_refusal(state, registered) {
        return Err(refused_to_create(reason));
    }
    let (secret, expires, name) = state
        .store
        .writer()
        .write(move |tx| {
            let (tenant, name) = match of {
                Some(slug) => {
                    let tenant = authz::member_tenant_by_slug(tx, principal, &slug)?;
                    authority.require_tenant_access_change(tx, tenant, true, reason.as_deref())?;
                    if own_account && !stored::tenant_is_personal(tx, tenant)? {
                        return Err(StoreError::InvalidInput("owner"));
                    }
                    (Some(tenant), Some(slug))
                }
                None => {
                    authority.require_privileged(tx)?;
                    (
                        None,
                        sentinel_store::setup::instance(tx)?.map(|(name, _)| name),
                    )
                }
            };
            let (secret, expires) = stored::mint(
                tx,
                Purpose::Manifest,
                app,
                principal.user,
                session,
                tenant,
                now,
            )?;
            Ok((secret, expires, name))
        })
        .map_err(|error| match error {
            StoreError::InvalidInput("owner") => err(
                ErrorCode::InvalidRequest,
                "a private App of a personal GitHub account cannot serve an organization; name the GitHub organization as owner",
            ),
            other => reasoned(other),
        })?;
    let (web_url, _) = runtime.server(state)?;
    let state_value = state_text(&secret);
    let name = manifest::name_for(name.as_deref(), &random_suffix());
    let text = manifest::manifest(&manifest::Request {
        app,
        name: &name,
        public_url: runtime.public_url.as_deref().unwrap_or_default(),
        hook_active: runtime.reachable.is_ok(),
        public,
        jobs_write,
    });
    ok(json!({
        "action_url": manifest::action_url(&web_url, &owner, &state_value),
        "manifest": text,
        "state": state_value,
        "expires_ms": expires.0,
    }))
}

/// Spends a state in its own transaction; a refusal is audited there and answered uniformly.
fn spend(
    state: &State,
    purpose: Purpose,
    text: &str,
    user: UserId,
    session: SessionId,
) -> Result<Spent, ApiError> {
    let presented = Secret::parse(text.trim());
    let now = UnixMillis::now();
    let outcome = state
        .store
        .writer()
        .write(move |tx| {
            let outcome = match &presented {
                Some(secret) => stored::spend(tx, purpose, secret, user, session, now)?,
                None => Err(Refusal::Unknown),
            };
            if let Err(refusal) = outcome {
                stored::audit_refusal(tx, purpose, refusal, user, now)?;
            }
            Ok(outcome)
        })
        .map_err(store_error)?;
    outcome.map_err(|_| err(ErrorCode::NotFound, STATE_REFUSED))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConversionBody {
    code: String,
    state: String,
}

fn upstream(message: &'static str) -> ApiError {
    err(ErrorCode::UpstreamFailed, message)
}

/// Completes a registration: whose App it is stands in the state. The answer installs it, for an organization's own App
/// with a state that binds the installation.
fn convert(state: &State, request: &mut Request) -> Route {
    let (who, session) = session_identity(state, request)?;
    let body: ConversionBody = parse(&body_limit(request, MAX_BODY_BYTES)?)?;
    if !manifest::valid_code(&body.code) {
        return Err(err(ErrorCode::InvalidRequest, "malformed code"));
    }
    let runtime = &state.github_app;
    let key = state
        .secret_key
        .clone()
        .ok_or_else(|| refused_to_create("no_master_key"))?;
    let (web_url, api_url) = runtime.server(state)?;
    let Spent { app: id, tenant } =
        spend(state, Purpose::Manifest, &body.state, who.user, session)?;
    match tenant {
        None => require_platform(state, &who)?,
        Some(tenant) => state
            .store
            .read(|c| authz::require_tenant_admin(c, who.principal, tenant))
            .map_err(store_error)?,
    }
    let converted = {
        let _slot = crate::repositories::lookup(state, tenant)?;
        let _away = request.away();
        manifest::convert(&runtime.http, &api_url, &body.code)
    }
    .map_err(|_| {
        upstream(
            "GitHub did not complete the App registration; if GitHub created the App, delete it in its settings and start again",
        )
    })?;
    App::new(converted.id, &converted.pem).map_err(|_| {
        upstream(
            "GitHub returned a private key Sentinel cannot use; delete the new App on GitHub and start again",
        )
    })?;
    let (user, now) = (who.user, UnixMillis::now());
    let sealed = stored::seal(
        &key,
        id,
        converted.id,
        &converted.pem,
        Some(&converted.client_secret),
        converted.webhook_secret.as_deref(),
    );
    let public = stored::Public {
        web_url,
        api_url,
        app_id: converted.id,
        slug: converted.slug.clone(),
        name: converted.name.clone(),
        owner: converted.owner.clone(),
        owner_id: converted.owner_id,
        html_url: converted.html_url.clone(),
        client_id: Some(converted.client_id.clone()),
    };
    let facts = state
        .store
        .writer()
        .write(move |tx| {
            stored::store(tx, id, tenant, &public, &sealed, Some(user), now)?;
            stored::facts(tx, id)?.ok_or(StoreError::NotFound)
        })
        .map_err(|error| match error {
            StoreError::Conflict => err(
                ErrorCode::Conflict,
                "a GitHub App was registered here meanwhile; delete the App just created on GitHub",
            )
            .with_detail("reason", "configured"),
            other => store_error(other),
        })?;
    put_in_force(&state.store, &key, &runtime.setup.apps, facts.clone()).map_err(store_error)?;
    if let Some(on_activate) = &runtime.setup.on_activate {
        on_activate(&facts);
    }
    let install = match tenant {
        Some(tenant) => mint_install(state, &who, session, tenant, None)?.0,
        None => manifest::install_url(&facts.web_url, &facts.slug, None),
    };
    ok(json!({ "app": runtime.app_json(&facts), "install_url": install }))
}

/// Mints an installation state for `tenant`, of the App it speaks through: that tenant's administrator, or a platform
/// administrator acting under the platform-override rule (fresh step-up and a reason).
fn mint_install(
    state: &State,
    who: &Identity,
    session: SessionId,
    tenant: TenantId,
    reason: Option<String>,
) -> Result<(String, UnixMillis), ApiError> {
    let (authority, user, now) = (who.authority(), who.user, UnixMillis::now());
    let (secret, expires, app) = state
        .store
        .writer()
        .write(move |tx| {
            authority.require_tenant_access_change(tx, tenant, false, reason.as_deref())?;
            let app = stored::for_tenant(tx, tenant)?.ok_or(StoreError::Conflict)?;
            let (secret, expires) = stored::mint(
                tx,
                Purpose::Install,
                app.id,
                user,
                session,
                Some(tenant),
                now,
            )?;
            Ok((secret, expires, app))
        })
        .map_err(|error| match error {
            StoreError::Conflict => {
                err(ErrorCode::Conflict, NO_APP).with_detail("reason", "not_configured")
            }
            other => reasoned(other),
        })?;
    let text = state_text(&secret);
    Ok((
        manifest::install_url(&app.web_url, &app.slug, Some(&text)),
        expires,
    ))
}

fn installation_url(state: &State, request: &mut Request, slug: &str) -> Route {
    let (who, session) = session_identity(state, request)?;
    let body = reason_body(request)?;
    let tenant = administered(state, &who, slug)?;
    let (url, expires) = mint_install(state, &who, session, tenant, body.reason)?;
    ok(json!({ "install_url": url, "expires_ms": expires.0 }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationBody {
    installation_id: u64,
    state: String,
    setup_action: String,
    /// The account, named by somebody who was told that it is not the expected one and wants it all the same.
    account: Option<String>,
}

fn forbidden(message: &'static str, reason: &'static str) -> ApiError {
    err(ErrorCode::Forbidden, message).with_detail("reason", reason)
}

/// GitHub's redirect names an installation, but anyone can type that URL: the installation is believed only after the App
/// itself reads it, and bound only for a person GitHub shows to be that account, or an owner of that organization (a
/// platform administrator excepted). The account that owns an organization's own App needs no such proof: who registered
/// the App there controls the account.
///
/// An account that is not the expected one is bound only when the request names it.
fn install(state: &State, request: &mut Request) -> Route {
    let (who, session) = session_identity(state, request)?;
    let body: InstallationBody = parse(&body_limit(request, MAX_BODY_BYTES)?)?;
    if !matches!(body.setup_action.as_str(), "install" | "update") {
        return Err(err(
            ErrorCode::InvalidRequest,
            "setup_action must be install or update; an installation GitHub holds for an owner's approval is bound once approved",
        ));
    }
    if body.installation_id == 0 || body.installation_id > i64::MAX as u64 {
        return Err(err(ErrorCode::InvalidRequest, "malformed installation_id"));
    }
    let spent = spend(state, Purpose::Install, &body.state, who.user, session)?;
    let tenant = spent
        .tenant
        .ok_or_else(|| err(ErrorCode::NotFound, STATE_REFUSED))?;
    let facts = state
        .store
        .read(|c| stored::facts(c, spent.app))
        .map_err(store_error)?;
    let not_configured =
        || err(ErrorCode::Conflict, NO_APP).with_detail("reason", "not_configured");
    let facts = facts.ok_or_else(not_configured)?;
    let app = state
        .github_app
        .apps()
        .app(facts.id)
        .ok_or_else(not_configured)?;
    let now = UnixMillis::now();
    let platform = is_platform(state, &who)?;
    let named = |installed: &sentinel_github::app::Installation| {
        body.account
            .as_deref()
            .is_some_and(|account| account.eq_ignore_ascii_case(&installed.login))
    };
    let expected = |installed: &sentinel_github::app::Installation| {
        state
            .store
            .read(|c| {
                stored::is_expected(
                    c,
                    &facts,
                    tenant,
                    installed.id,
                    installed.account_id,
                    &installed.login,
                )
            })
            .map_err(store_error)
    };
    let installed = {
        let _slot = crate::repositories::lookup(state, tenant)?;
        let _away = request.away();
        let installed = match app.installation_status(body.installation_id, now.0) {
            Ok(Some(installed)) => installed,
            Ok(None) => {
                return Err(forbidden(
                    "that installation does not belong to this GitHub App",
                    "foreign_installation",
                ));
            }
            Err(_) => {
                return Err(upstream(
                    "GitHub did not confirm the installation; start again",
                ));
            }
        };
        let own = facts.tenant == Some(tenant);
        // Of its own App an organization may know every installation, and the way to the right account needs no proof.
        // Where a shared App is installed is told only to who controls the account.
        let meant = named(&installed) || expected(&installed)?;
        if own && !meant {
            return Err(another_account(
                state, &who, session, tenant, &facts, &installed,
            )?);
        }
        let owns_the_app = own && installed.account_id == facts.owner_id;
        if !platform && !owns_the_app {
            prove_account(state, &app, tenant, &installed, who.user, now)?;
        }
        if !meant {
            return Err(another_account(
                state, &who, session, tenant, &facts, &installed,
            )?);
        }
        installed
    };
    bind(state, &who, facts.id, tenant, installed, now)
}

/// Nothing was bound. The new state is good for either way on: the installation on another account, or this one by name.
fn another_account(
    state: &State,
    who: &Identity,
    session: SessionId,
    tenant: TenantId,
    facts: &Facts,
    installed: &sentinel_github::app::Installation,
) -> Result<ApiError, ApiError> {
    let (app, user, now) = (facts.id, who.user, UnixMillis::now());
    let (secret, slug) = state
        .store
        .writer()
        .write(move |tx| {
            let (secret, _) =
                stored::mint(tx, Purpose::Install, app, user, session, Some(tenant), now)?;
            Ok((
                secret,
                sentinel_store::registration::tenant_slug(tx, tenant)?,
            ))
        })
        .map_err(store_error)?;
    let text = state_text(&secret);
    let own = facts.tenant.is_some();
    let url = if own {
        manifest::install_url_on(&facts.web_url, &facts.slug, facts.owner_id, &text)
    } else {
        manifest::install_url(&facts.web_url, &facts.slug, Some(&text))
    };
    Ok(err(
        ErrorCode::Conflict,
        "the App was installed on another account than expected; nothing is connected",
    )
    .with_detail("reason", "another_account")
    .with_detail("tenant", slug)
    .with_detail("account", installed.login.as_str())
    .with_detail("owner", own.then(|| facts.owner.clone()))
    .with_detail("install_url", url)
    .with_detail("state", text))
}

/// Binds an installation GitHub has just described, of an account that was proved to be the person's.
fn bind(
    state: &State,
    who: &Identity,
    app: GithubAppId,
    tenant: TenantId,
    installed: sentinel_github::app::Installation,
    now: UnixMillis,
) -> Route {
    let installation = installed.id;
    let (principal, login) = (who.principal, installed.login.clone());
    let bound = state.store.writer().write(move |tx| {
        stored::bind(
            tx,
            principal,
            app,
            tenant,
            &stored::Observed {
                external_id: installed.id,
                account_id: installed.account_id,
                login: &installed.login,
                personal: installed.personal,
                suspended: installed.suspended,
                permissions_valid: installed.permissions_valid,
                runner: RunnerPermissions::grants(
                    installed.actions_read,
                    installed.registers_runners,
                ),
                write: WritePermissions::grants(
                    installed.contents_write,
                    installed.pull_requests_write,
                    installed.workflows_write,
                ),
            },
            now,
        )?;
        sentinel_store::registration::tenant_slug(tx, tenant)
    });
    let slug = bound.map_err(|error| match error {
        StoreError::Conflict => {
            // Said to the platform administrator, not to the person: it names what others have here.
            let (user, why) = (
                who.user,
                format!("installation {} is bound elsewhere", installation),
            );
            let _ = state
                .store
                .writer()
                .write(move |tx| stored::audit_not_connected(tx, &why, user, now));
            err(ErrorCode::Conflict, NOT_CONNECTABLE).with_detail("reason", "not_connectable")
        }
        StoreError::Forbidden => forbidden(
            "this installation cannot be bound to that tenant: an organization's installation belongs to an organization tenant administered by you",
            "tenant_mismatch",
        ),
        other => store_error(other),
    })?;
    ok(json!({ "tenant": slug, "account": login }))
}

/// The organization's own App with the installation on the account that owns it, if there is one on GitHub. Nothing
/// that came back with a browser is needed for it: who registered the App here controls that account. A shared App
/// gives no such answer, because its installations are other organizations' too.
fn installed_by_owner(
    state: &State,
    request: &mut Request,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<Option<(GithubAppId, sentinel_github::app::Installation)>, ApiError> {
    let facts = state
        .store
        .read(|c| stored::owned(c, Some(tenant)))
        .map_err(store_error)?;
    let Some(facts) = facts else {
        return Ok(None);
    };
    let app = state.github_app.app(facts.id)?;
    let _slot = crate::repositories::lookup(state, tenant)?;
    let _away = request.away();
    app.installed_on(facts.owner_id, now.0)
        .map(|found| found.map(|installed| (facts.id, installed)))
        .map_err(|_| upstream("GitHub did not say whether the App is installed; retry shortly"))
}

/// `GET /tenants/{slug}/github/app/installation`: the account the organization's own App is installed on, for somebody
/// whose browser never came back from GitHub, or who had to wait for an owner there.
fn waiting(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = identify(state, request, false)?;
    crate::auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let tenant = administered(state, &who, slug)?;
    let found = installed_by_owner(state, request, tenant, UnixMillis::now())?;
    ok(json!({ "account": found.map(|(_, installed)| installed.login) }))
}

/// `POST /tenants/{slug}/github/app/installation`: binds the installation that `waiting` names.
fn connect(state: &State, request: &mut Request, slug: &str) -> Route {
    let (who, _) = session_identity(state, request)?;
    let reason = reason_body(request)?.reason;
    let tenant = administered(state, &who, slug)?;
    let authority = who.authority();
    state
        .store
        .writer()
        .write(move |tx| {
            authority.require_tenant_access_change(tx, tenant, false, reason.as_deref())
        })
        .map_err(reasoned)?;
    let now = UnixMillis::now();
    let (app, installed) = installed_by_owner(state, request, tenant, now)?.ok_or_else(|| {
        err(
            ErrorCode::Conflict,
            "the App is not installed on the account that owns it",
        )
        .with_detail("reason", "not_installed")
    })?;
    bind(state, &who, app, tenant, installed, now)
}

fn administered(state: &State, who: &Identity, slug: &str) -> Result<TenantId, ApiError> {
    state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            authz::require_tenant_admin(c, who.principal, tenant)?;
            Ok(tenant)
        })
        .map_err(store_error)
}

/// The person binding must be the installation's account, or an owner of its organization,
/// by the immutable numeric id of their linked GitHub identity.
fn prove_account(
    state: &State,
    app: &App,
    tenant: TenantId,
    installed: &sentinel_github::app::Installation,
    user: UserId,
    now: UnixMillis,
) -> Result<(), ApiError> {
    let linked = state
        .store
        .read(|c| stored::linked_github_id(c, user, Some(tenant)))
        .map_err(store_error)?
        .ok_or_else(|| {
            forbidden(
                "link your GitHub account to Sentinel first: binding proves you control the installation's account",
                "link_github",
            )
        })?;
    if installed.personal {
        return if installed.account_id == linked {
            Ok(())
        } else {
            Err(forbidden(
                "that installation belongs to another GitHub account",
                "cross_account",
            ))
        };
    }
    let token = app.membership_token(installed, now.0).map_err(|_| {
        upstream("GitHub refused a membership token; the App needs the organization permission Members: read")
    })?;
    let login = match app.user_login(&token, linked) {
        Answer::Known(login) => login,
        Answer::Absent => {
            return Err(forbidden(
                "your linked GitHub account no longer exists",
                "cross_account",
            ));
        }
        Answer::Unknown { .. } => return Err(upstream("GitHub did not answer; retry shortly")),
    };
    match app.org_membership(
        &token,
        &installed.login,
        installed.account_id,
        linked,
        &login,
    ) {
        Answer::Known(OrgRole::Owner) => Ok(()),
        Answer::Known(OrgRole::Member) | Answer::Absent => Err(forbidden(
            "only an owner of that GitHub organization binds its installation",
            "not_org_owner",
        )),
        Answer::Unknown { .. } => Err(upstream("GitHub did not answer; retry shortly")),
    }
}
