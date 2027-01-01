//! Enrolling workers. A platform administrator issues a pool-bound, single-use secret together with the command to
//! paste on the machine, follows what became of it, and withdraws it. The machine downloads the installer and its
//! own worker release here, asks what an enrollment is for without spending it, and then redeems it.
//!
//! The same module holds the controller's authority over an enrolled host: read and replace the ceilings and
//! priority approved for one worker, and request its uninstall. A worker's own report can never raise either.

use sentinel_auth::secret::{Digest, Secret};
use sentinel_core::{PoolId, TokenId, UnixMillis, WorkerId};
use sentinel_link::{address::Endpoint, controller::Ranked};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::workers::{
    self, DEFAULT_ENROLLMENT_MS, EnrollmentState, EnrollmentStatus, EnrollmentTerms, HostPolicy,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Held, JSON, Reply, Route, body, err, header, header_value, id, ok, parse,
    proof::{Final, last_step},
    public_body_limit, query_param, store_error, take_slot,
};
use crate::{
    State,
    auth::Identity,
    http::Request,
    interfaces,
    oauth::{self, Budget},
    worker_setup::{self, Archive, JobNetwork, Problem, Script, WorkerSetup, is_worker_name},
};

/// Worker archives streamed at once, apart from the tenants' own transfers.
const DOWNLOADS: usize = 8;

pub(super) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
    query: &str,
) -> Option<Route> {
    Some(match (method, parts) {
        ("GET", ["api", "v1", "worker", "install.sh"]) => install_script(state),
        ("GET", ["api", "v1", "worker", "release"]) => release(state),
        ("GET", ["api", "v1", "worker", "releases", sha256]) => download(state, request, sha256),
        ("POST", ["api", "v1", "worker-enrollments", "inspect"]) => inspect(state, request),
        ("POST", ["api", "v1", "worker-enrollments", "redeem"]) => redeem(state, request),
        ("POST", ["api", "v1", "admin", "worker-enrollments"]) => issue(state, request),
        ("GET", ["api", "v1", "admin", "worker-enrollments"]) => {
            list_enrollments(state, request, query)
        }
        ("GET", ["api", "v1", "admin", "workers"]) => list_hosts(state, request, query),
        ("GET", ["api", "v1", "admin", "worker-setup"]) => setup(state, request),
        ("GET", ["api", "v1", "admin", "worker-enrollments", enrollment]) => {
            show(state, request, enrollment)
        }
        ("DELETE", ["api", "v1", "admin", "worker-enrollments", enrollment]) => {
            withdraw(state, request, enrollment)
        }
        ("GET", ["api", "v1", "admin", "workers", worker, "policy"]) => {
            host_policy(state, request, worker)
        }
        ("PUT", ["api", "v1", "admin", "workers", worker, "policy"]) => {
            set_host_policy(state, request, worker)
        }
        ("PUT", ["api", "v1", "admin", "workers", worker, "exposed"]) => {
            set_exposed(state, request, worker)
        }
        ("GET", ["api", "v1", "admin", "placement"]) => placement(state, request),
        ("POST", ["api", "v1", "admin", "workers", worker, "uninstall"]) => {
            uninstall(state, request, worker)
        }
        _ => return None,
    })
}

fn problems_json(problems: &[Problem]) -> Value {
    problems
        .iter()
        .map(|p| json!({ "code": p.code(), "message": p.message() }))
        .collect()
}

/// The controller's worker setup, when it can enroll machines; what is missing otherwise.
fn ready(state: &State) -> Result<(&WorkerSetup, &Script), ApiError> {
    let setup = state.worker_setup.as_deref().ok_or_else(|| missing(&[]))?;
    let script = setup.script().map_err(missing)?;
    Ok((setup, script))
}

/// The setup and the address workers dial. A machine that has the worker already needs nothing else of it, so an
/// enrollment made on the controller's host works without a public URL or a release to hand out.
fn dialled(state: &State) -> Result<(&WorkerSetup, &Endpoint), ApiError> {
    let setup = state.worker_setup.as_deref().ok_or_else(|| missing(&[]))?;
    let address = setup.address().ok_or_else(|| missing(setup.problems()))?;
    Ok((setup, address))
}

fn missing(problems: &[Problem]) -> ApiError {
    err(
        ErrorCode::Conflict,
        "this controller cannot enroll workers yet",
    )
    .with_detail("problems", problems_json(problems))
}

/// Budgets are kept per administrator, so one account cannot starve another and a shared address cannot
/// lock a legitimate one out.
fn limited(state: &State, who: &Identity, budget: Budget) -> Result<(), ApiError> {
    let actor = u128::from_be_bytes(*who.user.as_bytes());
    if oauth::admitted_as(state, actor, budget) {
        return Ok(());
    }
    Err(
        err(ErrorCode::RateLimited, "too many requests; retry later")
            .with_detail("retry_after_ms", 6_000),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    pool: String,
    /// What the controller lists the worker as; the machine's host name when absent.
    #[serde(default)]
    name: Option<String>,
    /// Only goes into the command: the controller cannot give a worker's jobs the network.
    #[serde(default)]
    job_network: Option<JobNetwork>,
    #[serde(default)]
    lifetime_ms: Option<i64>,
    #[serde(default)]
    cpu_millis: Option<i64>,
    #[serde(default)]
    memory_bytes: Option<i64>,
    #[serde(default)]
    disk_bytes: Option<i64>,
    #[serde(default)]
    priority: Option<i32>,
    /// Other people can get root on the machine, so it keeps nothing readable between jobs.
    #[serde(default)]
    exposed: bool,
}

fn policy_json(policy: &HostPolicy) -> Value {
    json!({
        "cpu_millis": policy.cpu_millis,
        "memory_bytes": policy.memory_bytes,
        "disk_bytes": policy.disk_bytes,
        "priority": policy.priority,
    })
}

/// What the "Add worker" page shows before it offers a form: where workers dial, what is missing for that to work,
/// and the addresses the link could be bound to instead. Nothing here is a credential.
fn setup(state: &State, request: &Request) -> Route {
    super::admin::platform(state, request, false)?;
    let Some(setup) = state.worker_setup.as_deref() else {
        return ok(json!({ "ready": false, "problems": [] }));
    };
    let addresses = interfaces::addresses().unwrap_or_default();
    ok(json!({
        "ready": setup.problems().is_empty(),
        "problems": problems_json(setup.problems()),
        "address": setup.address().map(ToString::to_string),
        "listen": setup.listen().to_string(),
        "private": setup.private(),
        "version": worker_setup::VERSION,
        "archs": setup.archives().iter().map(|a| a.arch).collect::<Vec<_>>(),
        "script": setup.script().ok().map(|s| json!({ "url": s.url(), "sha256": s.sha256() })),
        "upgrade_command": UPGRADE_COMMAND,
        "addresses": addresses.iter().map(|a| json!({
            "address": a.ip.to_string(),
            "interface": a.interface,
            "network": a.network.as_str(),
        })).collect::<Vec<_>>(),
    }))
}

/// What an administrator runs on a worker that is behind the controller's release.
pub(super) const UPGRADE_COMMAND: &str = "sudo sentinel-worker upgrade";

fn issue(state: &State, request: &mut Request) -> Route {
    let who = super::admin::platform(state, request, true)?;
    let (_, script) = ready(state)?;
    let body: IssueBody = parse(&body(request)?)?;
    let pool: PoolId = id(&body.pool, "pool")?;
    if body
        .name
        .as_deref()
        .is_some_and(|name| !is_worker_name(name))
    {
        return Err(err(
            ErrorCode::InvalidRequest,
            "name must be 1-64 letters, digits, dots, dashes and underscores",
        ));
    }
    let terms = EnrollmentTerms {
        pool,
        lifetime_ms: body.lifetime_ms.unwrap_or(DEFAULT_ENROLLMENT_MS),
        policy: HostPolicy {
            cpu_millis: body.cpu_millis,
            memory_bytes: body.memory_bytes,
            disk_bytes: body.disk_bytes,
            priority: body.priority.unwrap_or(0),
        },
        exposed: body.exposed,
    };
    // Charged where a request would write, so a malformed one costs the administrator nothing.
    limited(state, &who, Budget::Enrollment)?;
    let authority = who.authority();
    let enrollment = state
        .store
        .writer()
        .write(move |tx| {
            // The secret admits a machine to the fleet: it needs a fresh step-up like any other credential issue.
            authority.require_privileged(tx)?;
            workers::issue_enrollment_with(tx, authority, terms, UnixMillis::now())
        })
        .map_err(store_error)?;
    let secret = sentinel_auth::token::format(&enrollment.secret);
    Ok(Reply::Json(
        201,
        json!({
            "id": enrollment.id.to_string(),
            "pool": enrollment.pool.to_string(),
            "expires_ms": enrollment.expires.0,
            "host": policy_json(&enrollment.policy),
            // Shown once, like the secret it holds.
            "command": script.command(&secret, body.name.as_deref(), body.job_network),
            "secret": secret,
            "script": { "url": script.url(), "sha256": script.sha256() },
        }),
        Vec::new(),
    ))
}

/// Where an enrollment stands, as the page that waits for the machine shows it.
fn state_name(state: &State, status: &EnrollmentStatus) -> &'static str {
    match status.state {
        EnrollmentState::Pending => {
            let installing = state
                .worker_setup
                .as_deref()
                .is_some_and(|setup| setup.installing(status.id));
            if installing { "installing" } else { "waiting" }
        }
        EnrollmentState::Redeemed => {
            let connected = status
                .worker
                .is_some_and(|worker| state.controller.session(worker).is_some());
            if connected { "connected" } else { "enrolled" }
        }
        EnrollmentState::Revoked => "withdrawn",
        EnrollmentState::Expired => "expired",
    }
}

fn status_json(state: &State, status: &EnrollmentStatus) -> Value {
    json!({
        "id": status.id.to_string(),
        "pool": status.pool.to_string(),
        "state": state_name(state, status),
        "created_ms": status.created.0,
        "expires_ms": status.expires.0,
        "host": policy_json(&status.policy),
        "worker": status.worker.map(|w| w.to_string()),
    })
}

/// One enrollment and, once a machine has redeemed it, that machine: this is where an administrator notices one
/// they did not add. `machine` is null again when the worker has been removed.
fn show(state: &State, request: &Request, enrollment: &str) -> Route {
    let who = super::admin::platform(state, request, false)?;
    let enrollment: TokenId = id(enrollment, "enrollment")?;
    let authority = who.authority();
    let (status, machine) = state
        .store
        .read(move |c| {
            let status = workers::enrollment_status(c, authority, enrollment, UnixMillis::now())?;
            let machine = match status.worker {
                Some(worker) => workers::host(c, authority, worker)?,
                None => None,
            };
            Ok((status, machine))
        })
        .map_err(store_error)?;
    let mut out = status_json(state, &status);
    out["machine"] = json!(machine.map(|(worker, view)| host_json(state, &worker, &view)));
    ok(out)
}

fn withdraw(state: &State, request: &Request, enrollment: &str) -> Route {
    let who = super::admin::platform(state, request, true)?;
    limited(state, &who, Budget::Enrollment)?;
    let enrollment: TokenId = id(enrollment, "enrollment")?;
    let authority = who.authority();
    state
        .store
        .writer()
        .write(move |tx| workers::revoke_enrollment(tx, authority, enrollment, UnixMillis::now()))
        .map_err(store_error)?;
    Ok(Reply::Empty(204, Vec::new()))
}

fn view_json(view: &workers::HostView) -> Value {
    let over = view.over_cap();
    let usual = sentinel_pipeline::ResourcePolicy::DEFAULT.default;
    json!({
        "approved": policy_json(&view.policy),
        "exposed": view.exposed,
        "reported": {
            "cpu_millis": view.reported_cpu_millis,
            "memory_bytes": view.reported_memory_bytes,
            "disk_bytes": view.reported_disk_bytes,
        },
        "effective": {
            "cpu_millis": view.effective_cpu_millis,
            "memory_bytes": view.effective_memory_bytes,
            "disk_bytes": view.effective_disk_bytes,
        },
        "reserved": {
            "cpu_millis": view.reserved_cpu_millis,
            "memory_bytes": view.reserved_memory_bytes,
            "disk_bytes": view.reserved_disk_bytes,
        },
        "usual_job": {
            "cpu_millis": usual.cpu_millis,
            "memory_bytes": usual.memory_bytes,
            "disk_bytes": usual.disk_bytes,
        },
        "over_cap": {
            "over": over.is_over(),
            "cpu_millis": over.cpu_millis,
            "memory_bytes": over.memory_bytes,
            "disk_bytes": over.disk_bytes,
        },
    })
}

/// The most hosts one placement answer names. The order is computed over the whole free fleet in one
/// pass; only the answer is bounded, and `total` says how many hosts it holds.
const MAX_PLACEMENT_HOSTS: usize = 500;

fn placement_json(order: &str, ranking: &[Ranked]) -> Value {
    let workers: Vec<Value> = ranking
        .iter()
        .take(MAX_PLACEMENT_HOSTS)
        .enumerate()
        .map(|(position, r)| {
            json!({
                "position": position + 1,
                "worker": r.worker.to_string(),
                "priority": r.priority,
                "expected_finish_ns": r.expected_finish_ns,
                "ahead_because": r.ahead_because.map(|factor| factor.as_str()),
            })
        })
        .collect();
    json!({
        "order": order,
        "total": ranking.len(),
        "truncated": ranking.len() > MAX_PLACEMENT_HOSTS,
        "workers": workers,
    })
}

/// The order the next placement round uses for the free workers, and why each is ahead of the next.
fn placement(state: &State, request: &Request) -> Route {
    super::admin::platform(state, request, false)?;
    ok(placement_json(
        state.controller.placement_order().as_str(),
        &state.controller.placement_ranking(),
    ))
}

fn host_policy(state: &State, request: &Request, worker: &str) -> Route {
    let who = super::admin::platform(state, request, false)?;
    let worker: WorkerId = id(worker, "worker")?;
    let authority = who.authority();
    let view = state
        .store
        .read(move |c| workers::host_view(c, authority, worker))
        .map_err(store_error)?;
    ok(view_json(&view))
}

/// The whole approved policy: an absent or `null` ceiling removes it, an absent priority is neutral.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBody {
    #[serde(default)]
    cpu_millis: Option<i64>,
    #[serde(default)]
    memory_bytes: Option<i64>,
    #[serde(default)]
    disk_bytes: Option<i64>,
    #[serde(default)]
    priority: Option<i32>,
}

fn set_host_policy(state: &State, request: &mut Request, worker: &str) -> Route {
    let who = super::admin::platform(state, request, true)?;
    let worker: WorkerId = id(worker, "worker")?;
    let body: PolicyBody = parse(&body(request)?)?;
    let policy = HostPolicy {
        cpu_millis: body.cpu_millis,
        memory_bytes: body.memory_bytes,
        disk_bytes: body.disk_bytes,
        priority: body.priority.unwrap_or(0),
    };
    limited(state, &who, Budget::HostPolicy)?;
    let authority = who.authority();
    let view = state
        .store
        .writer()
        .write(move |tx| {
            // A ceiling decides how much of the machine tenants can use: it needs a fresh step-up.
            authority.require_privileged(tx)?;
            workers::set_policy(tx, authority, worker, policy)?;
            workers::host_view(tx, authority, worker)
        })
        .map_err(store_error)?;
    // Placement reads the recorded size on its next pass; wake it so a raise is used at once.
    state.controller.wake();
    ok(view_json(&view))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposedBody {
    exposed: bool,
}

/// Whether people other than its operator can get root on the machine.
fn set_exposed(state: &State, request: &mut Request, worker: &str) -> Route {
    let who = super::admin::platform(state, request, true)?;
    let worker: WorkerId = id(worker, "worker")?;
    let ExposedBody { exposed } = parse(&body(request)?)?;
    limited(state, &who, Budget::HostPolicy)?;
    let authority = who.authority();
    let view = state
        .store
        .writer()
        .write(move |tx| {
            // Taking the mark away leaves tenants' files readable on the machine: it needs a fresh step-up.
            authority.require_privileged(tx)?;
            workers::set_exposed(tx, authority, worker, exposed)?;
            workers::host_view(tx, authority, worker)
        })
        .map_err(store_error)?;
    // The next pass tells the machine.
    state.controller.wake();
    ok(view_json(&view))
}

fn uninstall(state: &State, request: &mut Request, worker: &str) -> Route {
    let who = super::admin::platform(state, request, true)?;
    let worker: WorkerId = id(worker, "worker")?;
    limited(state, &who, Budget::HostPolicy)?;
    let authority = who.authority();
    let name = state
        .store
        .read(|c| workers::name_of(c, authority, worker))
        .map_err(store_error)?;
    let given = Final::read(request)?;
    last_step(state, request, &who, given.proof.as_ref(), &name)?;
    state
        .store
        .writer()
        .write(move |tx| {
            authority.require_privileged(tx)?;
            workers::request_uninstall(tx, authority, worker, UnixMillis::now())
        })
        .map_err(store_error)?;
    state.controller.wake();
    Ok(Reply::Json(
        202,
        json!({ "worker": worker.to_string(), "uninstall": "requested" }),
        Vec::new(),
    ))
}

/// The pool a listing is narrowed to, if the query names one.
fn pool_filter(query: &str) -> Result<Option<PoolId>, ApiError> {
    query_param(query, "pool")
        .filter(|v| !v.is_empty())
        .map(|v| id(v, "pool"))
        .transpose()
}

/// Enrollments newest first, optionally for one pool: terms and state, never a secret.
fn list_enrollments(state: &State, request: &Request, query: &str) -> Route {
    let who = super::admin::platform(state, request, false)?;
    let pool = pool_filter(query)?;
    let before = super::admin::before(query)?.map(UnixMillis);
    let limit = super::admin::limit(query);
    let authority = who.authority();
    let found = state
        .store
        .read(move |c| {
            workers::list_enrollments(c, authority, pool, before, limit, UnixMillis::now())
        })
        .map_err(store_error)?;
    let next = (found.len() == usize::from(limit))
        .then(|| found.last().map(|e| e.created.0))
        .flatten();
    ok(json!({
        "enrollments": found.iter().map(|e| status_json(state, e)).collect::<Vec<_>>(),
        "next_before": next,
    }))
}

/// One live worker as an administrator sees it. No fingerprint or enrollment secret is part of it.
fn host_json(state: &State, w: &workers::Worker, view: &workers::HostView) -> Value {
    let session = state.controller.session(w.id);
    json!({
        "id": w.id.to_string(),
        "pool": w.pool.to_string(),
        "name": w.name,
        "arch": format!("{:?}", w.negotiated.arch).to_lowercase(),
        "enrolled_ms": w.enrolled.0,
        "last_seen_ms": w.last_seen.map(|t| t.0),
        "connected": session.is_some(),
        // Whether its runtime works: a connected worker that cannot run jobs is not ready.
        "ready": session.as_ref().is_some_and(|s| s.ready),
        "source": session.as_ref().map(|s| s.source.to_string()),
        "missing_images": session.map_or_default(|s| s.missing_images),
        "isolation": isolation(w.negotiated.capabilities),
        "software": w.software,
        "outdated": w.software.as_deref().is_some_and(|s| s != worker_setup::SOFTWARE),
        "uninstall_requested_ms": w.uninstall_requested.map(|t| t.0),
        "host": view_json(view),
    })
}

fn isolation(capabilities: Capabilities) -> Vec<&'static str> {
    [
        (Capabilities::ISOLATION_CONTAINER, "container"),
        (Capabilities::ISOLATION_MICROVM, "microvm"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| capabilities.contains(bit).then_some(name))
    .collect()
}

/// Every live worker with the host policy the controller approved, what it reported and what it is offered,
/// optionally for one pool.
fn list_hosts(state: &State, request: &Request, query: &str) -> Route {
    let who = super::admin::platform(state, request, false)?;
    let pool = pool_filter(query)?;
    let authority = who.authority();
    let hosts = state
        .store
        .read(move |c| workers::hosts(c, authority, pool))
        .map_err(store_error)?;
    ok(json!({
        "workers": hosts.iter().map(|(w, view)| host_json(state, w, view)).collect::<Vec<_>>(),
        "upgrade_command": UPGRADE_COMMAND,
    }))
}

/// The installer a machine runs first. Public and the same for everyone; it holds no secret.
fn install_script(state: &State) -> Route {
    let (_, script) = ready(state)?;
    Ok(Reply::Script(200, script.text().to_owned()))
}

/// The worker release of this controller, for a worker that upgrades.
fn release(state: &State) -> Route {
    let (setup, _) = ready(state)?;
    ok(json!({
        "version": worker_setup::VERSION,
        "archives": setup.archives().iter().map(|a: &Archive| json!({
            "arch": a.arch,
            "sha256": a.sha256,
            "url": a.url,
        })).collect::<Vec<_>>(),
        "manifest": setup.manifest().map(|(text, _)| text),
        "signature": setup.manifest().map(|(_, signature)| signature),
    }))
}

/// One worker archive, by its digest. Public like the script that names it, so it is bounded per address and in
/// how many are streamed at once.
fn download(state: &State, request: &Request, sha256: &str) -> Route {
    let Some(archive) = state
        .worker_setup
        .as_deref()
        .and_then(|setup| setup.archives().iter().find(|a| a.sha256 == sha256))
    else {
        return Err(err(ErrorCode::NotFound, "not found"));
    };
    let busy = || {
        err(ErrorCode::RateLimited, "too many downloads; retry later")
            .with_detail("retry_after_ms", 10_000)
    };
    if !oauth::admitted(state, request, Budget::Download) {
        return Err(busy());
    }
    let slot = take_slot(&state.worker_downloads, DOWNLOADS).ok_or_else(busy)?;
    let gone = |_| err(ErrorCode::NotFound, "not found");
    let file = std::fs::File::open(&archive.path).map_err(gone)?;
    let bytes = file.metadata().map_err(gone)?.len();
    Ok(Reply::Stream(
        200,
        Box::new(Held {
            inner: file,
            _slot: slot,
        }),
        bytes,
        vec![
            header("content-type", "application/gzip"),
            header("x-content-type-options", "nosniff"),
        ],
    ))
}

/// The most a redemption body can be: a secret, an identifier, a name and a fingerprint.
const MAX_REDEEM_BODY_BYTES: usize = 2 << 10;
/// One answer for every way a secret can fail, so the response never says which case applied.
const REDEEM_REFUSED: &str = "the enrollment secret is not valid, was already used or has expired";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectBody {
    secret: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedeemBody {
    secret: String,
    worker: String,
    name: String,
    /// BLAKE3 of the worker's link certificate, 64 lower-case hex characters.
    fingerprint: String,
    arch: String,
}

fn digest_of(text: &str) -> Option<Digest> {
    let mut out = [0u8; 32];
    sentinel_core::hex::decode(text.as_bytes(), &mut out)?;
    Some(Digest(out))
}

/// Reads the body of a call whose only credential is the enrollment secret in it, never in a URL.
fn machine_body<T: for<'de> Deserialize<'de>>(request: &mut Request) -> Result<T, ApiError> {
    let json_body = header_value(request, "content-type").is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case(JSON))
    });
    if !json_body {
        return Err(err(
            ErrorCode::InvalidRequest,
            "this route takes an application/json body",
        ));
    }
    if header_value(request, "origin").is_some() {
        return Err(err(
            ErrorCode::Forbidden,
            "requests from a browser page are refused",
        ));
    }
    parse(&public_body_limit(request, MAX_REDEEM_BODY_BYTES)?)
}

/// An enrollment that can still be redeemed, and until when.
type Pending = (TokenId, UnixMillis);

/// The secret in `text` and the pending enrollment it opens, if any. A secret that is still good passes uncharged, so whoever burns the
/// budget cannot keep a real machine out; everything else spends it.
fn presented(
    state: &State,
    request: &Request,
    text: &str,
) -> Result<(Option<Secret>, Option<Pending>), ApiError> {
    let secret = sentinel_auth::token::parse(text);
    let pending = match &secret {
        Some(secret) => state
            .store
            .read(|c| workers::redeemable(c, secret, UnixMillis::now()))
            .map_err(store_error)?,
        None => None,
    };
    if pending.is_none() && !oauth::admitted(state, request, Budget::Redeem) {
        return Err(
            err(ErrorCode::RateLimited, "too many requests; retry later")
                .with_detail("retry_after_ms", 12_000),
        );
    }
    Ok((secret, pending))
}

/// Whom a refused secret is charged to in the audit trail: a hash of the client's address, never the address.
fn peer_of(state: &State, request: &Request) -> workers::Peer {
    let hash = blake3::hash(&oauth::client_of(state, request).to_be_bytes());
    let (peer, _) = hash.as_bytes().split_at(16);
    peer.try_into().expect("16 bytes")
}

/// Tells a machine where its worker would connect, and to which certificate, without spending the secret, so it can
/// check the way there first. Limited and refused exactly like a redemption.
fn inspect(state: &State, request: &mut Request) -> Route {
    let (setup, address) = dialled(state)?;
    let body: InspectBody = machine_body(request)?;
    let (secret, pending) = presented(state, request, &body.secret)?;
    let Some((enrollment, expires)) = pending else {
        // A malformed secret is refused before the store: only well-formed guesses reach the audit trail.
        if secret.is_some() {
            let peer = peer_of(state, request);
            state
                .store
                .writer()
                .write(move |tx| workers::record_refusal(tx, peer, UnixMillis::now()))
                .map_err(store_error)?;
        }
        return Err(err(ErrorCode::Forbidden, REDEEM_REFUSED));
    };
    setup.note_installing(enrollment, expires);
    Ok(Reply::Json(
        200,
        json!({
            "controller": address.to_string(),
            "controller_fingerprint": setup.fingerprint(),
            "private": setup.private(),
            "expires_ms": expires.0,
        }),
        vec![header("cache-control", "no-store")],
    ))
}

/// A machine redeems its enrollment: the secret authorizes the TLS fingerprint it presents, and one store
/// transaction binds that to the pool and spends the secret. The answer is the controller's trust data, so the
/// worker can pin it and connect. Unauthenticated by design (the secret is the credential), so it is bounded: a
/// small body, per-address and overall budgets, one uniform refusal and a capped audit trail.
fn redeem(state: &State, request: &mut Request) -> Route {
    let (setup, address) = dialled(state)?;
    let body: RedeemBody = machine_body(request)?;
    let worker: WorkerId = id(&body.worker, "worker")?;
    let fingerprint = digest_of(&body.fingerprint).ok_or_else(|| {
        err(
            ErrorCode::InvalidRequest,
            "fingerprint must be 64 lower-case hex characters",
        )
    })?;
    let arch = match body.arch.as_str() {
        "x86_64" => Arch::X86_64,
        "aarch64" => Arch::Aarch64,
        _ => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "arch must be x86_64 or aarch64",
            ));
        }
    };
    let (Some(secret), _) = presented(state, request, &body.secret)? else {
        return Err(err(ErrorCode::Forbidden, REDEEM_REFUSED));
    };
    let name = body.name;
    let peer = peer_of(state, request);
    let enrolled = state
        .store
        .writer()
        .write(move |tx| {
            let presentation = workers::Presentation {
                worker,
                fingerprint,
                name: &name,
                negotiated: Negotiated {
                    protocol: ProtocolVersion(1),
                    capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                    arch,
                },
            };
            let Some(enrolled) =
                workers::redeem(tx, &secret, presentation, UnixMillis::now(), peer)?
            else {
                return Ok(None);
            };
            let pool = workers::pool_name(tx, enrolled.pool)?;
            Ok(Some((enrolled, pool)))
        })
        .map_err(|e| match e {
            sentinel_store::Error::Conflict => err(
                ErrorCode::Conflict,
                "this worker identity is already enrolled",
            ),
            e => store_error(e),
        })?;
    let Some((enrolled, pool)) = enrolled else {
        return Err(err(ErrorCode::Forbidden, REDEEM_REFUSED));
    };
    Ok(Reply::Json(
        200,
        json!({
            "worker": enrolled.id.to_string(),
            "name": enrolled.name,
            "pool": pool,
            "host": policy_json(&enrolled.policy),
            "controller": address.to_string(),
            "controller_fingerprint": setup.fingerprint(),
        }),
        vec![header("cache-control", "no-store")],
    ))
}

#[cfg(test)]
mod tests {
    use sentinel_link::controller::OrderFactor;

    use super::*;

    fn ranked(priority: i32, finish: i64, because: Option<OrderFactor>) -> Ranked {
        Ranked {
            worker: WorkerId::new(),
            priority,
            expected_finish_ns: finish,
            ahead_because: because,
        }
    }

    #[test]
    fn the_listing_keeps_the_order_the_round_uses_and_names_the_deciding_factor() {
        let fleet = [
            ranked(10, 30, Some(OrderFactor::Priority)),
            ranked(0, 10, Some(OrderFactor::ExpectedFinish)),
            ranked(0, 20, Some(OrderFactor::BestFit)),
            ranked(0, 20, Some(OrderFactor::Identity)),
            ranked(0, 20, Some(OrderFactor::Abilities)),
            ranked(0, 5, None),
        ];
        let body = placement_json("priority", &fleet);
        assert_eq!(body["order"], "priority");
        assert_eq!(body["total"], 6);
        assert_eq!(body["truncated"], false);
        let listed = body["workers"].as_array().unwrap();
        for (at, row) in listed.iter().enumerate() {
            assert_eq!(row["position"], at + 1);
            assert_eq!(row["worker"], fleet[at].worker.to_string());
            assert_eq!(row["priority"], fleet[at].priority);
            assert_eq!(row["expected_finish_ns"], fleet[at].expected_finish_ns);
        }
        let reasons: Vec<Value> = listed
            .iter()
            .map(|row| row["ahead_because"].clone())
            .collect();
        assert_eq!(
            reasons,
            [
                json!("priority"),
                json!("expected_finish"),
                json!("best_fit"),
                json!("identity"),
                json!("abilities"),
                Value::Null
            ]
        );
    }

    #[test]
    fn an_empty_fleet_lists_nothing() {
        let body = placement_json("fastest", &[]);
        assert_eq!(body["workers"], json!([]));
        assert_eq!(body["total"], 0);
        assert_eq!(body["truncated"], false);
    }

    #[test]
    fn the_listing_is_bounded_and_says_how_many_hosts_it_left_out() {
        let fleet: Vec<Ranked> = (0..MAX_PLACEMENT_HOSTS + 7)
            .map(|i| ranked(0, i as i64, Some(OrderFactor::ExpectedFinish)))
            .collect();
        let body = placement_json("fastest", &fleet);
        let listed = body["workers"].as_array().unwrap();
        assert_eq!(listed.len(), MAX_PLACEMENT_HOSTS);
        assert_eq!(body["total"], MAX_PLACEMENT_HOSTS + 7);
        assert_eq!(body["truncated"], true);
        assert_eq!(listed[0]["expected_finish_ns"], 0);
        assert_eq!(
            listed[MAX_PLACEMENT_HOSTS - 1]["position"],
            MAX_PLACEMENT_HOSTS,
            "the first hosts in the round's order are the ones kept"
        );
    }
}
