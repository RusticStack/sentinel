//! Sign in with GitHub. GitHub's own page names the App a person signs in through, and with it the App's owner, so a
//! sign-in belongs to one organization: its address carries a random code of the organization, and only an App shared on
//! purpose serves the general one. Any other code, a name included, is answered like the general address, so nobody can
//! ask whether an organization is here.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sentinel_auth::{
    cookie,
    secret::{Secret, digest_eq},
};
use sentinel_core::{GithubAppId, TenantId, UnixMillis, UserId};
use sentinel_github::{
    PROVIDER,
    apps::{Apps, Registered},
    http::Client,
    oauth::{self, App},
};
use sentinel_protocol::error::ErrorCode;
use sentinel_store::{
    auth::Authority,
    github_app as stored,
    sign_in::{self, Browser, MAX_REDIRECT_BYTES, Outcome, STATE_TTL_MS},
};

use crate::{
    State,
    http::Request,
    oauth::{
        html,
        limit::{Limiter, Rate},
    },
    routes::{self, Reply, Route},
};

/// Answers of GitHub that signed nobody in; one that did is given back.
const CLIENT: Rate = Rate::new(Duration::from_secs(2), 10);
/// Ways to GitHub: a row each, whether the person comes back or not.
const START_CLIENT: Rate = Rate::per_sec(1, 30);
const CEILING: Rate = Rate::per_sec(20, 40);
/// Looks at a sign-in page: one indexed read each, for everybody who opens it.
const LOOK_CLIENT: Rate = Rate::per_sec(5, 60);
const LOOK_CEILING: Rate = Rate::per_sec(100, 200);

pub(crate) struct Github {
    apps: Apps,
    http: Client,
    /// GitHub returns every sign-in here, whichever App it went through: the state names the App.
    callback_url: String,
    start_url: String,
    budget: Mutex<Limiter>,
    starts: Mutex<Limiter>,
    looks: Mutex<Limiter>,
    handoffs: Mutex<VecDeque<Handoff>>,
    links: Mutex<VecDeque<PendingLink>>,
}

struct PendingLink {
    state: sentinel_auth::secret::Digest,
    user: UserId,
    session: sentinel_auth::secret::Digest,
    app: GithubAppId,
    deadline: Instant,
}

const MAX_LINKS: usize = 256;
/// Attempts one account may have pending at once. A fifth start drops that account's own oldest, so
/// a stepped-up user retrying or scripting the route can only ever displace itself.
const MAX_LINKS_PER_USER: usize = 4;

enum Purpose {
    SignIn,
    Link {
        subject: String,
        session: sentinel_auth::secret::Digest,
    },
}

pub(crate) const HANDOFF_TTL: Duration = Duration::from_secs(60);
const MAX_HANDOFFS: usize = 1024;

/// A verified callback on its way to `finish`. The callback is a cross-site navigation, so the browser withholds the
/// `Strict` session cookie there and the session it holds can only be replaced one same-origin hop later. Kept in memory:
/// a restart loses the few sign-ins between the two pages, and those people start again.
struct Handoff {
    cookie: sentinel_auth::secret::Digest,
    user: UserId,
    /// The organization whose App confirmed the person; `None` for the shared one.
    tenant: Option<TenantId>,
    destination: Option<String>,
    purpose: Purpose,
    deadline: Instant,
}

impl Github {
    pub(crate) fn new(apps: Apps, issuer: &str) -> Github {
        let now = Instant::now();
        Github {
            apps,
            http: Client::new(),
            callback_url: format!("{issuer}/auth/github/callback"),
            start_url: format!("{issuer}/auth/github/start"),
            budget: Mutex::new(Limiter::new(CLIENT, Some(CEILING), now)),
            starts: Mutex::new(Limiter::new(START_CLIENT, Some(CEILING), now)),
            looks: Mutex::new(Limiter::new(LOOK_CLIENT, Some(LOOK_CEILING), now)),
            handoffs: Mutex::new(VecDeque::new()),
            links: Mutex::new(VecDeque::new()),
        }
    }

    /// Where the general sign-in page sends people: only an App shared on purpose serves it.
    pub(crate) fn shared_start(&self) -> Option<&str> {
        let shared = self.apps.of(None)?;
        shared.sign_in.is_some().then_some(self.start_url.as_str())
    }

    /// The App that signs people in: an organization's `own`, else the shared one.
    fn signs_in(&self, own: Option<GithubAppId>) -> Option<Arc<Registered>> {
        let app = match own {
            Some(id) => self.apps.get(id),
            None => self.apps.of(None),
        };
        app.filter(|app| app.sign_in.is_some())
    }

    /// The same at the address with this code.
    fn at(
        &self,
        state: &State,
        code: Option<&str>,
    ) -> Result<Option<Arc<Registered>>, sentinel_store::Error> {
        let own = match code {
            Some(code) => state.store.read(|c| stored::at_sign_in(c, code))?,
            None => None,
        };
        Ok(self.signs_in(own))
    }

    fn client(&self, app: &Registered) -> Option<App> {
        let sign_in = app.sign_in.as_ref()?;
        App::new(
            &sign_in.client_id,
            sign_in.client_secret.clone(),
            &self.callback_url,
        )
        .ok()
    }

    fn authorize_url(&self, app: &Registered, state: &str) -> Option<String> {
        let endpoints = &app.sign_in.as_ref()?.endpoints;
        Some(self.client(app)?.authorize_url(endpoints, state))
    }

    /// Who GitHub says the bearer of `code` is.
    fn identity(
        &self,
        app: &Registered,
        code: &str,
    ) -> sentinel_github::Result<oauth::VerifiedIdentity> {
        const GONE: sentinel_github::Error = sentinel_github::Error::Config("sign-in");
        let endpoints = &app.sign_in.as_ref().ok_or(GONE)?.endpoints;
        let token = self
            .client(app)
            .ok_or(GONE)?
            .exchange(&self.http, endpoints, code)?;
        oauth::verified_identity(&self.http, endpoints, &token)
    }

    fn park_link(&self, link: PendingLink, now: Instant) {
        let mut queue = self.links.lock().unwrap_or_else(|p| p.into_inner());
        admit_link(&mut queue, link, now);
    }

    fn take_link(
        &self,
        state: &sentinel_auth::secret::Digest,
        now: Instant,
    ) -> Option<PendingLink> {
        let mut queue = self.links.lock().unwrap_or_else(|p| p.into_inner());
        while queue.front().is_some_and(|l| l.deadline <= now) {
            queue.pop_front();
        }
        let at = queue.iter().position(|l| digest_eq(&l.state, state))?;
        queue.remove(at)
    }

    fn park(&self, handoff: Handoff, now: Instant) {
        let mut queue = self.handoffs.lock().unwrap_or_else(|p| p.into_inner());
        while queue.front().is_some_and(|h| h.deadline <= now) || queue.len() >= MAX_HANDOFFS {
            queue.pop_front();
        }
        queue.push_back(handoff);
    }

    fn take(&self, cookie: &sentinel_auth::secret::Digest, now: Instant) -> Option<Handoff> {
        let mut queue = self.handoffs.lock().unwrap_or_else(|p| p.into_inner());
        while queue.front().is_some_and(|h| h.deadline <= now) {
            queue.pop_front();
        }
        let at = queue.iter().position(|h| digest_eq(&h.cookie, cookie))?;
        queue.remove(at)
    }
}

fn admit(limiter: &Mutex<Limiter>, state: &State, request: &Request) -> bool {
    let client = crate::oauth::client_of(state, request);
    limiter
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .admit(client, Instant::now())
}

/// Parks `link`, keeping the queue in deadline order and bounded without letting one account push
/// out another's attempt: expired entries go first; an account over its own allowance loses its own
/// oldest; and only when the whole queue is full is the oldest attempt of the account holding the
/// most dropped (ties go to the oldest), so the heaviest holder pays and a lone newcomer is admitted.
fn admit_link(queue: &mut VecDeque<PendingLink>, link: PendingLink, now: Instant) {
    while queue.front().is_some_and(|l| l.deadline <= now) {
        queue.pop_front();
    }
    while queue.iter().filter(|l| l.user == link.user).count() >= MAX_LINKS_PER_USER {
        if let Some(at) = queue.iter().position(|l| l.user == link.user) {
            queue.remove(at);
        }
    }
    while queue.len() >= MAX_LINKS {
        let mut counts: std::collections::HashMap<UserId, usize> = std::collections::HashMap::new();
        for l in queue.iter() {
            *counts.entry(l.user).or_default() += 1;
        }
        let heaviest = counts.values().copied().max().unwrap_or(0);
        let Some(at) = queue.iter().position(|l| counts[&l.user] == heaviest) else {
            break;
        };
        queue.remove(at);
    }
    queue.push_back(link);
}

pub(crate) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
    query: &str,
) -> Option<Route> {
    let github = &state.github;
    Some(match (method, parts) {
        ("GET", ["api", "v1", "sign-in"]) => offered(state, github, request, query),
        ("GET", ["auth", "github", "start"]) => Ok(start(state, github, request, query)),
        ("GET", ["auth", "github", "callback"]) => Ok(callback(state, github, request, query)),
        ("GET", ["auth", "github", "finish"]) => Ok(finish(state, github, request)),
        ("POST", ["api", "v1", "identities", "github", "link"]) => {
            link_start(state, github, request)
        }
        _ => return None,
    })
}

fn too_many() -> sentinel_protocol::error::ApiError {
    routes::err(
        ErrorCode::RateLimited,
        "too many sign-in attempts; retry shortly",
    )
    .with_detail("retry_after_ms", 2000)
}

/// `GET /sign-in?organization=`: how a person signs in at the address with that code, besides a password.
fn offered(state: &State, github: &Github, request: &Request, query: &str) -> Route {
    if !admit(&github.looks, state, request) {
        return Err(too_many());
    }
    let organization = form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "organization")
        .map(|(_, value)| value);
    let app = github
        .at(state, organization.as_deref())
        .map_err(routes::store_error)?;
    let start = app.map(|app| match (&organization, app.tenant) {
        (Some(code), Some(_)) => {
            let mut url = format!("{}?organization=", github.start_url);
            url.extend(form_urlencoded::byte_serialize(code.as_bytes()));
            url
        }
        _ => github.start_url.clone(),
    });
    routes::ok(serde_json::json!({ "github": start }))
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct LinkBody {
    /// The name of the organization through whose App; without it, through the shared one.
    #[serde(default)]
    organization: Option<String>,
}

fn link_start(state: &State, github: &Github, request: &mut Request) -> Route {
    let (presented, session, now) = routes::account::whole_session(state, request)?;
    let bytes = routes::body_limit(request, 1024)?;
    let body: LinkBody = if bytes.is_empty() {
        LinkBody::default()
    } else {
        routes::parse(&bytes)?
    };
    if !admit(&github.starts, state, request) {
        return Err(too_many());
    }
    session
        .require_step_up(state.sessions, now)
        .map_err(routes::store_error)?;
    let secret = Secret::generate();
    let mut text = String::with_capacity(Secret::TEXT_LEN);
    secret.expose(&mut text);
    let own = match &body.organization {
        // Only a member may ask by name; to anybody else the organization is not there.
        Some(slug) => state
            .store
            .read(|c| {
                match sentinel_store::auth::member_tenant_by_slug(c, session.principal(), slug) {
                    Ok(tenant) => stored::owned(c, Some(tenant)),
                    Err(sentinel_store::Error::NotFound) => Ok(None),
                    Err(error) => Err(error),
                }
            })
            .map_err(routes::store_error)?,
        None => None,
    };
    let offered = github
        .signs_in(own.map(|app| app.id))
        .and_then(|app| Some((app.id, github.authorize_url(&app, &text)?)));
    let Some((app, authorize_url)) = offered else {
        return Err(routes::err(
            ErrorCode::NotFound,
            "GitHub sign-in is not offered here",
        ));
    };
    let at = Instant::now();
    github.park_link(
        PendingLink {
            state: secret.digest(),
            user: session.user,
            session: presented.digest(),
            app,
            deadline: at + Duration::from_millis(STATE_TTL_MS as u64),
        },
        at,
    );
    let max_age = u32::try_from(STATE_TTL_MS / 1000).unwrap_or(600);
    Ok(Reply::Json(
        200,
        serde_json::json!({
            "authorize_url": authorize_url,
            "expires_in": STATE_TTL_MS / 1000,
        }),
        vec![routes::header(
            "set-cookie",
            &cookie::issue_sign_in(&secret, max_age),
        )],
    ))
}

/// Only issuer-relative sign-in pages may be a destination: anything else is an open redirect.
pub(crate) fn return_acceptable(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_REDIRECT_BYTES {
        return false;
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~%/?&=+:@!$,*()".contains(&b))
    {
        return false;
    }
    match path.split_once('?') {
        None => matches!(path, "/" | "/oauth/authorize" | "/device"),
        Some((route, _)) => matches!(route, "/oauth/authorize" | "/device"),
    }
}

pub(crate) fn start_link(start_url: &str, path: &str) -> String {
    let mut out = String::with_capacity(start_url.len() + 12 + path.len() * 3);
    out.push_str(start_url);
    out.push_str("?return_to=");
    out.extend(form_urlencoded::byte_serialize(path.as_bytes()));
    out
}

fn busy_page(status: u16, message: &str) -> Reply {
    let mut reply = html::error_page(status, message);
    if let Reply::Html(_, _, headers) = &mut reply {
        headers.push(routes::header("retry-after", "2"));
    }
    reply
}

fn start(state: &State, github: &Github, request: &Request, query: &str) -> Reply {
    if !admit(&github.starts, state, request) {
        return busy_page(
            429,
            "Too many sign-in attempts from this address. Wait a moment, then try again.",
        );
    }
    let (mut return_to, mut organization) = (None, None);
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        let slot = match &*name {
            "return_to" => &mut return_to,
            "organization" => &mut organization,
            _ => continue,
        };
        if slot.replace(value.into_owned()).is_some() {
            return html::error_page(400, "This sign-in link is malformed.");
        }
    }
    let return_to = return_to.unwrap_or_else(|| "/".to_owned());
    if !return_acceptable(&return_to) {
        return html::error_page(
            400,
            "This sign-in link cannot return to that page. Start again from the page you were on.",
        );
    }
    let app = match github.at(state, organization.as_deref()) {
        Ok(Some(app)) => app,
        Ok(None) => return html::error_page(404, "GitHub sign-in is not offered here."),
        Err(_) => return busy_page(503, "Sentinel is busy. Try again in a moment."),
    };
    let secret = match sign_in::begin(
        &state.store,
        PROVIDER,
        app.id,
        Some(&return_to),
        UnixMillis::now(),
        STATE_TTL_MS,
    ) {
        Ok(secret) => secret,
        Err(_) => return busy_page(503, "Sentinel is busy. Try again in a moment."),
    };
    let mut text = String::with_capacity(Secret::TEXT_LEN);
    secret.expose(&mut text);
    let Some(location) = github.authorize_url(&app, &text) else {
        return html::error_page(404, "GitHub sign-in is not offered here.");
    };
    let max_age = u32::try_from(STATE_TTL_MS / 1000).unwrap_or(600);
    Reply::Html(
        303,
        String::new(),
        vec![
            routes::header("location", &location),
            routes::header("set-cookie", &cookie::issue_sign_in(&secret, max_age)),
        ],
    )
}

fn ended(status: u16, message: &str) -> Reply {
    let mut reply = html::error_page(status, message);
    if let Reply::Html(_, _, headers) = &mut reply {
        headers.push(routes::header(
            "set-cookie",
            &cookie::clear(cookie::SIGN_IN_COOKIE),
        ));
    }
    reply
}

const START_AGAIN: &str = "This sign-in did not start in this browser, or it has already been used. Start again from the page you were on.";

fn callback(state: &State, github: &Github, request: &Request, query: &str) -> Reply {
    if !admit(&github.budget, state, request) {
        return busy_page(
            429,
            "Too many sign-in attempts from this address. Wait a moment, then reload this page.",
        );
    }
    let callback = match oauth::callback(query) {
        Ok(callback) => callback,
        Err(sentinel_github::Error::Denied(_)) => {
            return ended(403, "GitHub sign-in was cancelled.");
        }
        Err(_) => return html::error_page(400, "The GitHub sign-in response is malformed."),
    };
    // The browser's half of the state must be the parameter: a callback URL alone completes nothing.
    let presented = routes::header_value(request, "cookie")
        .and_then(|header| cookie::read(cookie::SIGN_IN_COOKIE, header));
    let parameter = Secret::parse(&callback.state);
    let (Some(presented), Some(parameter)) = (presented, parameter) else {
        return html::error_page(400, START_AGAIN);
    };
    if !digest_eq(&presented.digest(), &parameter.digest()) {
        return html::error_page(400, START_AGAIN);
    }
    let link = github.take_link(&presented.digest(), Instant::now());
    let (app, destination) = if let Some(link) = &link {
        (link.app, None)
    } else {
        match sign_in::consume(&state.store, PROVIDER, &presented, UnixMillis::now()) {
            Ok(begun) => begun,
            Err(sentinel_store::Error::NotFound) => return ended(400, START_AGAIN),
            Err(_) => return busy_page(503, "Sentinel is busy. Reload this page in a moment."),
        }
    };
    let Some(app) = github.apps.get(app) else {
        return ended(400, START_AGAIN);
    };
    let identity = {
        let Some(_slot) = state.exchanges.take(app.tenant) else {
            return ended(503, "Sentinel is busy. Start again in a moment.");
        };
        let _away = request.away();
        github.identity(&app, &callback.code)
    };
    let Ok(identity) = identity else {
        return ended(
            502,
            "GitHub did not confirm the sign-in. Start again from the page you were on.",
        );
    };
    let (user, purpose) = match link {
        Some(link) => (
            link.user,
            Purpose::Link {
                subject: identity.subject,
                session: link.session,
            },
        ),
        None => match sign_in::resolve(
            &state.store,
            PROVIDER,
            &identity.subject,
            display_name(&identity),
            app.tenant,
            UnixMillis::now(),
        ) {
            Ok(Some(user)) => (user, Purpose::SignIn),
            // One answer for never linked, pending, rejected and suspended: no account enumeration.
            Ok(None) => return ended(403, NO_ACCOUNT),
            Err(_) => return ended(503, "Sentinel is busy. Start again in a moment."),
        },
    };
    let client = crate::oauth::client_of(state, request);
    let budget = &github.budget;
    budget
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .forgive(client);
    let now = Instant::now();
    github.park(
        Handoff {
            cookie: presented.digest(),
            user,
            tenant: app.tenant,
            destination,
            purpose,
            deadline: now + HANDOFF_TTL,
        },
        now,
    );
    let mut target = String::with_capacity(state.oauth.path.len() + 20);
    target.push_str(&state.oauth.path);
    target.push_str("/auth/github/finish");
    let mut body = String::with_capacity(256 + 2 * target.len());
    body.push_str("<meta http-equiv=\"refresh\" content=\"0; url=");
    html::escape_into(&mut body, &target);
    body.push_str("\">\n<p>GitHub confirmed the sign-in. <a href=\"");
    html::escape_into(&mut body, &target);
    body.push_str("\">Continue</a></p>");
    Reply::Html(200, html::document("Signing in", &body), Vec::new())
}

const NO_ACCOUNT: &str = "No active Sentinel account is linked to this GitHub account. Ask an administrator for an invitation, or sign in with a password and link GitHub from your account.";

/// The name an invited account starts with; the client has bounded both and stripped control characters.
fn display_name(identity: &oauth::VerifiedIdentity) -> &str {
    identity
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(&identity.login)
}

fn finish(state: &State, github: &Github, request: &Request) -> Reply {
    // Only the same-origin hop carries the old session's cookie; a cross-site request must not complete the hand-off.
    if routes::header_value(request, "sec-fetch-site").is_some_and(|site| site != "same-origin") {
        return html::error_page(
            403,
            "Finish signing in from the page Sentinel showed after GitHub.",
        );
    }
    let cookies = routes::header_value(request, "cookie");
    let Some(presented) = cookies.and_then(|header| cookie::read(cookie::SIGN_IN_COOKIE, header))
    else {
        return html::error_page(400, START_AGAIN);
    };
    let Some(handoff) = github.take(&presented.digest(), Instant::now()) else {
        return ended(400, START_AGAIN);
    };
    if let Purpose::Link { subject, session } = &handoff.purpose {
        return finish_link(state, cookies, &handoff, subject, session);
    }
    let previous = cookies.and_then(|header| cookie::read(cookie::SESSION_COOKIE, header));
    let issued = match sign_in::finish(
        &state.store,
        PROVIDER,
        handoff.user,
        handoff.tenant,
        Browser {
            previous: previous.as_ref(),
            client: crate::browser::client(state, request),
        },
        state.sessions,
        UnixMillis::now(),
    ) {
        Ok(Outcome::SignedIn(issued)) => issued,
        Ok(Outcome::NoAccount) => return ended(403, NO_ACCOUNT),
        Err(_) => return ended(503, "Sentinel is busy. Start again in a moment."),
    };
    let destination = handoff
        .destination
        .filter(|d| return_acceptable(d))
        .unwrap_or_else(|| "/".to_owned());
    let mut target = String::with_capacity(state.oauth.path.len() + destination.len());
    target.push_str(&state.oauth.path);
    target.push_str(&destination);
    let mut body = String::with_capacity(512 + 2 * target.len());
    body.push_str("<meta http-equiv=\"refresh\" content=\"0; url=");
    html::escape_into(&mut body, &target);
    body.push_str("\">\n<p>Signed in with GitHub. <a href=\"");
    html::escape_into(&mut body, &target);
    body.push_str("\">Continue</a></p>");
    Reply::Html(
        200,
        html::document("Signed in", &body),
        vec![
            routes::header(
                "set-cookie",
                &cookie::issue(cookie::SESSION_COOKIE, &issued.session, issued.max_age_secs),
            ),
            routes::header("set-cookie", &cookie::clear(cookie::SIGN_IN_COOKIE)),
        ],
    )
}

const LINK_AGAIN: &str = "Sign in again, then link GitHub from your account page.";

fn finish_link(
    state: &State,
    cookies: Option<&str>,
    handoff: &Handoff,
    subject: &str,
    began_with: &sentinel_auth::secret::Digest,
) -> Reply {
    let now = UnixMillis::now();
    let presented = cookies
        .and_then(|header| cookie::read(cookie::SESSION_COOKIE, header))
        .filter(|presented| digest_eq(&presented.digest(), began_with));
    let session = presented
        .as_ref()
        .and_then(|presented| {
            state
                .store
                .read(|c| sentinel_store::local_auth::authenticate(c, presented, now))
                .ok()
        })
        .filter(|session| session.user == handoff.user);
    let Some((session, presented)) = session.zip(presented) else {
        return ended(403, LINK_AGAIN);
    };
    // A live session authority, so the step-up is judged from its row inside the linking transaction.
    let authority = Authority::live_session(&session, presented.digest(), state.sessions);
    match sign_in::link(
        &state.store,
        authority,
        PROVIDER,
        subject,
        handoff.tenant,
        now,
    ) {
        Ok(()) => {}
        Err(sentinel_store::Error::StepUpRequired) => {
            return ended(
                403,
                "Confirm it is you again, then link GitHub from your account page.",
            );
        }
        Err(sentinel_store::Error::Forbidden) => return ended(403, LINK_AGAIN),
        Err(sentinel_store::Error::Conflict) => {
            return ended(
                409,
                "That GitHub account is already linked to a Sentinel account.",
            );
        }
        Err(_) => return ended(503, "Sentinel is busy. Start again in a moment."),
    }
    let mut target = String::with_capacity(state.oauth.path.len() + 1);
    target.push_str(&state.oauth.path);
    target.push('/');
    let mut body = String::with_capacity(256 + 2 * target.len());
    body.push_str("<meta http-equiv=\"refresh\" content=\"0; url=");
    html::escape_into(&mut body, &target);
    body.push_str("\">\n<p>GitHub is linked to your account. <a href=\"");
    html::escape_into(&mut body, &target);
    body.push_str("\">Continue</a></p>");
    Reply::Html(
        200,
        html::document("GitHub linked", &body),
        vec![routes::header(
            "set-cookie",
            &cookie::clear(cookie::SIGN_IN_COOKIE),
        )],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_sign_in_pages_are_destinations() {
        for good in [
            "/",
            "/device",
            "/device?user_code=ABCD-EFGH",
            "/oauth/authorize?response_type=code&client_id=sentinel-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A5000%2Fcallback",
        ] {
            assert!(return_acceptable(good), "{good}");
        }
        for bad in [
            "",
            "//evil.example/",
            "https://evil.example/",
            "/\\evil.example",
            "/api/v1/runs",
            "/?x=1",
            "/device/../api",
            "/oauth/authorize/../../x",
            "/oauth/authorizex",
            "/device?x=\"><script>",
            "/device?x=1#frag",
            "/device?x=a b",
            "/device?x='",
            "/device?x=;",
            "evil.example",
        ] {
            assert!(!return_acceptable(bad), "{bad}");
        }
        assert!(!return_acceptable(&format!(
            "/device?{}",
            "a".repeat(MAX_REDIRECT_BYTES)
        )));
    }

    fn pending(user: UserId, at: Instant) -> PendingLink {
        PendingLink {
            state: Secret::generate().digest(),
            user,
            session: Secret::generate().digest(),
            app: GithubAppId::new(),
            deadline: at + Duration::from_secs(600),
        }
    }

    fn held(queue: &VecDeque<PendingLink>, user: UserId) -> usize {
        queue.iter().filter(|l| l.user == user).count()
    }

    #[test]
    fn one_account_only_displaces_its_own_pending_links() {
        let now = Instant::now();
        let (victim, abuser) = (UserId::new(), UserId::new());
        let mut queue = VecDeque::new();
        let first = pending(victim, now);
        let first_state = first.state;
        admit_link(&mut queue, first, now);
        let mut abuser_states = Vec::new();
        for _ in 0..MAX_LINKS * 2 {
            let link = pending(abuser, now);
            abuser_states.push(link.state);
            admit_link(&mut queue, link, now);
        }
        assert_eq!(held(&queue, abuser), MAX_LINKS_PER_USER);
        assert_eq!(held(&queue, victim), 1);
        assert!(queue.iter().any(|l| digest_eq(&l.state, &first_state)));
        // The abuser kept its newest attempts, not its oldest.
        let kept: Vec<_> = queue.iter().filter(|l| l.user == abuser).collect();
        for (l, s) in kept
            .iter()
            .zip(&abuser_states[abuser_states.len() - MAX_LINKS_PER_USER..])
        {
            assert!(digest_eq(&l.state, s));
        }
    }

    #[test]
    fn a_full_queue_drops_from_the_heaviest_holder_not_the_newcomer() {
        let now = Instant::now();
        let mut queue = VecDeque::new();
        let lone = UserId::new();
        admit_link(&mut queue, pending(lone, now), now);
        // Fill the rest with accounts holding the per-account maximum.
        let mut crowd = Vec::new();
        while queue.len() < MAX_LINKS {
            let user = UserId::new();
            crowd.push(user);
            for _ in 0..MAX_LINKS_PER_USER.min(MAX_LINKS - queue.len()) {
                admit_link(&mut queue, pending(user, now), now);
            }
        }
        assert_eq!(queue.len(), MAX_LINKS);
        let newcomer = UserId::new();
        admit_link(&mut queue, pending(newcomer, now), now);
        assert_eq!(queue.len(), MAX_LINKS);
        assert_eq!(held(&queue, newcomer), 1);
        assert_eq!(
            held(&queue, lone),
            1,
            "the account with one attempt is not the one dropped"
        );
        // The oldest heavy holder paid with one attempt.
        assert_eq!(held(&queue, crowd[0]), MAX_LINKS_PER_USER - 1);
    }

    #[test]
    fn expired_attempts_leave_before_any_live_one_is_dropped() {
        let start = Instant::now();
        let mut queue = VecDeque::new();
        let user = UserId::new();
        for _ in 0..MAX_LINKS_PER_USER {
            admit_link(&mut queue, pending(user, start), start);
        }
        let later = start + Duration::from_secs(601);
        admit_link(&mut queue, pending(user, later), later);
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn the_start_link_encodes_the_destination_as_one_value() {
        assert_eq!(
            start_link("https://ci.example/s/auth/github/start", "/device?a=1&b=2"),
            "https://ci.example/s/auth/github/start?return_to=%2Fdevice%3Fa%3D1%26b%3D2"
        );
    }
}
