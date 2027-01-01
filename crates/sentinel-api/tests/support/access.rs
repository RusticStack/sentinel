#![allow(dead_code)]
//! Every route of the API, who may call it, and how to ask for it: shared by the tests that try each of them.

use sentinel_core::{
    ArtifactId, AttemptId, JobId, PoolId, RepoId, RunId, UploadId, UserId, WorkerId,
};
use serde_json::{Value, json};

pub const PIPELINE: &str = "schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
    steps: [{ id: s, run: 'true' }]
  test:
    image: docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
    needs: [build]
    steps: [{ id: s, run: 'true' }]
";

pub enum Body {
    None,
    Json(Value),
    Raw(&'static [u8]),
}

pub fn send(
    base: &str,
    method: &str,
    path: &str,
    body: &Body,
    credential: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, Value) {
    let url = format!("{base}{path}");
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .build(),
    );
    let mut request = match method {
        "GET" => agent.get(&url).force_send_body(),
        "POST" => agent.post(&url),
        "PUT" => agent.put(&url),
        "PATCH" => agent.patch(&url),
        "DELETE" => agent.delete(&url).force_send_body(),
        other => unreachable!("{other}"),
    };
    if let Some(credential) = credential {
        request = request.header("authorization", credential);
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = match body {
        Body::None => request.send_empty(),
        Body::Json(value) => request
            .header("content-type", "application/json")
            .send(value.to_string().as_bytes()),
        Body::Raw(bytes) => request
            .header("content-type", "application/octet-stream")
            .send(*bytes),
    }
    .unwrap();
    let status = response.status().as_u16();
    let text = response.into_body().read_to_string().unwrap_or_default();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

#[derive(Clone)]
pub struct Target {
    pub org: String,
    pub home: String,
    pub repo: String,
    pub home_repo: String,
    pub run: String,
    pub job: String,
    pub attempt: String,
    pub artifact: String,
    pub digest: String,
    pub upload: String,
    pub user: String,
    pub worker: String,
    pub pool: String,
    pub repo_id: String,
}

impl Target {
    pub fn strings(&self) -> Vec<&str> {
        vec![
            &self.org,
            &self.home,
            &self.repo,
            &self.home_repo,
            &self.run,
            &self.job,
            &self.attempt,
            &self.artifact,
            &self.digest,
            &self.upload,
            &self.user,
            &self.worker,
            &self.pool,
            &self.repo_id,
        ]
    }

    pub fn guess() -> Target {
        Target {
            org: "no-such-organization".into(),
            home: "no-such-person".into(),
            repo: "no-such-repo".into(),
            home_repo: "no-such-notes".into(),
            run: RunId::new().to_string(),
            job: JobId::new().to_string(),
            attempt: AttemptId::new().to_string(),
            artifact: ArtifactId::new().to_string(),
            digest: "0".repeat(64),
            upload: UploadId::new().to_string(),
            user: UserId::new().to_string(),
            worker: WorkerId::new().to_string(),
            pool: PoolId::new().to_string(),
            repo_id: RepoId::new().to_string(),
        }
    }
}

/// The least that opens a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// No credential, or one the route checks itself: a signature, a secret, a link.
    Anybody,
    /// Any account. What it answers is the caller's own, or nobody's.
    SignedIn,
    /// Belonging to the organization, or reading the repository.
    Reader,
    /// Starting and stopping runs, or changing secrets, in a repository.
    Operator,
    OrgAdmin,
    /// The same, in a session that proved itself again.
    OrgAdminAgain,
    Platform,
    PlatformAgain,
}

/// Who may call each route. A new route has no place here until somebody decides that.
pub const ACCESS: &[(Who, &[&str])] = &[
    (
        Who::Anybody,
        &[
            "GET /.well-known/oauth-authorization-server",
            "GET /.well-known/oauth-protected-resource/api/v1",
            "GET /.well-known/oauth-protected-resource/mcp",
            "GET /oauth/authorize",
            "POST /oauth/authorize",
            "POST /oauth/token",
            "POST /oauth/revoke",
            "POST /oauth/register",
            "POST /oauth/device_authorization",
            "GET /device",
            "POST /device",
            "GET /auth/github/start",
            "GET /auth/github/callback",
            "GET /auth/github/finish",
            "GET /dl/{}",
            "GET /api/v1/health",
            "GET /api/v1/ready",
            "POST /api/v1/hooks/github/{}",
            "POST /api/v1/hooks/actions-secrets",
            "GET /api/v1/sign-in",
            "POST /api/v1/intake/{}",
            "GET /api/v1/worker/install.sh",
            "GET /api/v1/worker/release",
            "GET /api/v1/worker/releases/{}",
            "POST /api/v1/worker-enrollments/inspect",
            "POST /api/v1/worker-enrollments/redeem",
            "POST /api/v1/login",
            "POST /api/v1/register",
            "POST /api/v1/email/verify",
            "POST /api/v1/email/resend",
            "GET /api/v1/setup",
            "POST /api/v1/setup",
            "POST /api/v1/setup/mail-test",
        ],
    ),
    (
        Who::SignedIn,
        &[
            "GET /mcp",
            "POST /mcp",
            "DELETE /mcp",
            "GET /api/v1/version",
            "POST /api/v1/logout",
            "GET /api/v1/me",
            "GET /api/v1/me/security",
            "GET /api/v1/me/sessions",
            "DELETE /api/v1/me/sessions/{}",
            "POST /api/v1/me/email",
            "POST /api/v1/me/email/resend",
            "POST /api/v1/step-up",
            "POST /api/v1/password",
            "POST /api/v1/mfa/enroll",
            "POST /api/v1/mfa/enroll/confirm",
            "POST /api/v1/mfa/recovery-codes",
            "POST /api/v1/identities/github/link",
            "POST /api/v1/invitations/accept",
            "GET /api/v1/grants",
            "DELETE /api/v1/grants/{}",
            "GET /api/v1/tenants",
            "GET /api/v1/runs",
            "GET /api/v1/approvals",
            "GET /api/v1/events",
            "GET /api/v1/runs/histogram",
            "GET /api/v1/repositories/summary",
            "POST /api/v1/github/app/conversion",
            "POST /api/v1/github/app/installation",
        ],
    ),
    (
        Who::Reader,
        &[
            "GET /api/v1/workers",
            "GET /api/v1/workers/{}/jobs",
            "GET /api/v1/queue",
            "GET /api/v1/repositories/{}",
            "GET /api/v1/tenants/{}/settings",
            "GET /api/v1/tenants/{}/sync",
            "GET /api/v1/tenants/{}/github/app",
            "GET /api/v1/tenants/{}/runner-mode",
            "GET /api/v1/tenants/{}/repos",
            "GET /api/v1/tenants/{}/repos/{}/source",
            "GET /api/v1/tenants/{}/repos/{}/bound",
            "GET /api/v1/tenants/{}/repos/{}/deliveries",
            "GET /api/v1/tenants/{}/repos/{}/on-github",
            "GET /api/v1/tenants/{}/repos/{}/undelivered",
            "GET /api/v1/tenants/{}/repos/{}/runs",
            "GET /api/v1/tenants/{}/repos/{}/durations",
            "GET /api/v1/tenants/{}/repos/{}/compare",
            "GET /api/v1/tenants/{}/repos/{}/flakes",
            "GET /api/v1/tenants/{}/repos/{}/logs/search",
            "GET /api/v1/tenants/{}/objects/{}",
            "GET /api/v1/tenants/{}/secrets",
            "GET /api/v1/tenants/{}/secrets/{}",
            "GET /api/v1/tenants/{}/secret-bindings",
            "GET /api/v1/runs/{}",
            "GET /api/v1/runs/{}/events",
            "GET /api/v1/runs/{}/wait",
            "GET /api/v1/runs/{}/pipeline",
            "GET /api/v1/runs/{}/sources",
            "GET /api/v1/runs/{}/artifacts",
            "GET /api/v1/runs/{}/summaries",
            "GET /api/v1/runs/{}/artifacts/{}",
            "GET /api/v1/runs/{}/artifacts/{}/archive",
            "GET /api/v1/runs/{}/artifacts/{}/preview",
            "POST /api/v1/runs/{}/artifacts/{}/link",
            "GET /api/v1/attempts/{}/logs",
            "GET /api/v1/attempts/{}/logs/stream",
            "GET /api/v1/attempts/{}/logs/search",
            "GET /api/v1/attempts/{}/logs/outline",
            "GET /api/v1/attempts/{}/steps",
            "GET /api/v1/attempts/{}/summary",
            "GET /api/v1/attempts/{}/failure",
            "GET /api/v1/attempts/{}/evidence",
            "GET /api/v1/attempts/{}/source",
        ],
    ),
    (
        Who::Operator,
        &[
            "GET /api/v1/tenants/{}/repos/{}/start",
            "POST /api/v1/tenants/{}/repos/{}/runs",
            "POST /api/v1/runs/{}/cancel",
            "POST /api/v1/runs/{}/rerun",
            "POST /api/v1/runs/{}/artifacts",
            "POST /api/v1/jobs/{}/cancel",
            "POST /api/v1/jobs/{}/rerun",
            "POST /api/v1/jobs/{}/approve",
            "POST /api/v1/jobs/{}/refuse",
            "POST /api/v1/tenants/{}/uploads",
            "GET /api/v1/uploads/{}",
            "PUT /api/v1/uploads/{}",
            "POST /api/v1/uploads/{}/commit",
            "DELETE /api/v1/uploads/{}",
            "PUT /api/v1/tenants/{}/secrets/{}",
            "DELETE /api/v1/tenants/{}/secrets/{}",
            "POST /api/v1/tenants/{}/secrets/import",
            "GET /api/v1/tenants/{}/secrets/actions-imports",
            "POST /api/v1/tenants/{}/secrets/actions-imports",
            "GET /api/v1/tenants/{}/secrets/actions-imports/{}",
            "DELETE /api/v1/tenants/{}/secrets/actions-imports/{}",
            "PUT /api/v1/tenants/{}/secrets/actions-imports/{}/commit",
            "POST /api/v1/tenants/{}/secrets/{}/versions/{}/revoke",
            "GET /api/v1/tenants/{}/secrets/{}/allow",
            "PUT /api/v1/tenants/{}/secrets/{}/allow",
            "DELETE /api/v1/tenants/{}/secrets/{}/allow",
            "PUT /api/v1/tenants/{}/secrets/{}/reach",
            "PUT /api/v1/tenants/{}/secrets/{}/approval",
            "PUT /api/v1/tenants/{}/secret-bindings/{}",
            "DELETE /api/v1/tenants/{}/secret-bindings/{}",
        ],
    ),
    (
        Who::OrgAdmin,
        &[
            "PUT /api/v1/runs/{}/artifacts/{}/pin",
            "DELETE /api/v1/runs/{}/artifacts/{}/pin",
            "POST /api/v1/tenants/{}/repos",
            "DELETE /api/v1/tenants/{}/repos/{}/source",
            "DELETE /api/v1/tenants/{}/repos/{}/source/hook-token",
            "GET /api/v1/tenants/{}/repos/{}/pipeline",
            "GET /api/v1/tenants/{}/repos/{}/workflows",
            "POST /api/v1/tenants/{}/repos/{}/workflows/preview",
            "PUT /api/v1/tenants/{}/repos/{}/grants/{}",
            "PUT /api/v1/tenants/{}/repos/{}/bound",
            "PUT /api/v1/tenants/{}/repos/{}/storage",
            "GET /api/v1/tenants/{}/repos/{}/storage/shorter",
            "DELETE /api/v1/tenants/{}/repos/{}/storage/shorter",
            "GET /api/v1/tenants/{}/github/installations",
            "PUT /api/v1/tenants/{}/github/installations/{}",
            "GET /api/v1/tenants/{}/github/repositories",
            "POST /api/v1/tenants/{}/github/repositories",
            "POST /api/v1/tenants/{}/github/installation-url",
            "GET /api/v1/tenants/{}/github/app/installation",
            "POST /api/v1/tenants/{}/github/app/installation",
            "GET /api/v1/tenants/{}/members",
            "GET /api/v1/tenants/{}/members/{}/access",
            "GET /api/v1/tenants/{}/repos/{}/grants",
            "PUT /api/v1/tenants/{}/members/{}",
            "DELETE /api/v1/tenants/{}/members/{}",
            "GET /api/v1/tenants/{}/invitations",
            "POST /api/v1/tenants/{}/invitations",
            "DELETE /api/v1/tenants/{}/invitations/{}",
            "GET /api/v1/tenants/{}/service-accounts/{}/grants",
            "GET /api/v1/tenants/{}/storage",
            "GET /api/v1/tenants/{}/storage/cleanups",
            "DELETE /api/v1/tenants/{}/storage/cleanups/{}",
            "GET /api/v1/tenants/{}/audit",
            "POST /api/v1/tenants/{}/runner-mode",
        ],
    ),
    (
        Who::OrgAdminAgain,
        &[
            "PUT /api/v1/tenants/{}/repos/{}/source",
            "POST /api/v1/tenants/{}/repos/{}/source/hook-token",
            "POST /api/v1/tenants/{}/repos/{}/pipeline/pull-request",
            "POST /api/v1/tenants/{}/repos/{}/workflows/pull-request",
            "DELETE /api/v1/tenants/{}/github/installations/{}",
            "POST /api/v1/tenants/{}/github/app/manifest",
            "DELETE /api/v1/tenants/{}/github/app",
            "POST /api/v1/tenants/{}/github/app/sign-in-address",
            "PUT /api/v1/tenants/{}/membership-source",
            "POST /api/v1/tenants/{}/storage/cleanups",
            "POST /api/v1/tenants/{}/service-accounts",
            "PUT /api/v1/tenants/{}/service-accounts/{}/repos/{}",
            "POST /api/v1/tenants/{}/service-accounts/{}/grants",
        ],
    ),
    (
        Who::Platform,
        &[
            "GET /metrics",
            "GET /api/v1/metrics",
            "POST /api/v1/workers/{}/drain",
            "POST /api/v1/workers/{}/undrain",
            "GET /api/v1/admin/tenants",
            "POST /api/v1/admin/tenants",
            "PUT /api/v1/admin/tenants/{}/quota",
            "DELETE /api/v1/admin/tenants/{}/quota",
            "PUT /api/v1/admin/tenants/{}/storage",
            "GET /api/v1/admin/tenants/{}/storage/shorter",
            "DELETE /api/v1/admin/tenants/{}/storage/shorter",
            "GET /api/v1/admin/tenants/{}/storage/cleanups",
            "DELETE /api/v1/admin/tenants/{}/storage/cleanups/{}",
            "GET /api/v1/admin/registrations",
            "POST /api/v1/admin/registrations/{}/approve",
            "POST /api/v1/admin/registrations/{}/reject",
            "GET /api/v1/admin/policy",
            "GET /api/v1/admin/settings",
            "GET /api/v1/admin/audit",
            "GET /api/v1/admin/service-log",
            "GET /api/v1/admin/storage",
            "GET /api/v1/admin/storage/usage",
            "GET /api/v1/admin/storage/shorter",
            "DELETE /api/v1/admin/storage/shorter",
            "GET /api/v1/admin/backups",
            "GET /api/v1/admin/windows",
            "GET /api/v1/admin/updates",
            "POST /api/v1/admin/updates/check",
            "POST /api/v1/admin/updates/workers",
            "GET /api/v1/admin/diagnostics",
            "GET /api/v1/admin/pools",
            "POST /api/v1/admin/pools",
            "PUT /api/v1/admin/pools/{}/grants/{}",
            "DELETE /api/v1/admin/pools/{}/grants/{}",
            "PUT /api/v1/admin/pools/{}/shares",
            "PUT /api/v1/admin/pools/{}/bound",
            "GET /api/v1/admin/workers",
            "GET /api/v1/admin/workers/{}/policy",
            "GET /api/v1/admin/placement",
            "GET /api/v1/admin/worker-setup",
            "GET /api/v1/admin/worker-enrollments",
            "GET /api/v1/admin/worker-enrollments/{}",
            "DELETE /api/v1/admin/worker-enrollments/{}",
            "GET /api/v1/github/apps",
            "GET /api/v1/github/app",
        ],
    ),
    (
        Who::PlatformAgain,
        &[
            "POST /api/v1/admin/tenants/{}/suspend",
            "POST /api/v1/admin/tenants/{}/reactivate",
            "POST /api/v1/admin/tenants/{}/storage/cleanups",
            "PUT /api/v1/admin/policy",
            "PATCH /api/v1/admin/settings",
            "PUT /api/v1/admin/windows/key",
            "DELETE /api/v1/admin/windows/key",
            "POST /api/v1/admin/windows/images/{}/activation",
            "POST /api/v1/admin/updates/now",
            "POST /api/v1/admin/backups",
            "PUT /api/v1/admin/workers/{}/policy",
            "PUT /api/v1/admin/workers/{}/exposed",
            "POST /api/v1/admin/workers/{}/uninstall",
            "POST /api/v1/admin/worker-enrollments",
            "POST /api/v1/github/app/manifest",
            "DELETE /api/v1/github/app",
        ],
    ),
];

/// What these need before they ask for the step-up is not here: a GitHub App, a public URL, or a body that carries the proof
/// itself. Their own suites prove it.
pub const NOT_CONFIGURED: &[&str] = &[
    "POST /api/v1/admin/tenants/{}/storage/cleanups",
    "POST /api/v1/tenants/{}/storage/cleanups",
    "PUT /api/v1/admin/windows/key",
    "DELETE /api/v1/admin/windows/key",
    "POST /api/v1/admin/windows/images/{}/activation",
    "POST /api/v1/admin/updates/now",
    "POST /api/v1/admin/tenants/{}/suspend",
    "POST /api/v1/admin/workers/{}/uninstall",
    "DELETE /api/v1/github/app",
    "DELETE /api/v1/tenants/{}/github/app",
    "POST /api/v1/admin/worker-enrollments",
    "POST /api/v1/github/app/manifest",
    "POST /api/v1/tenants/{}/github/app/manifest",
    "POST /api/v1/tenants/{}/repos/{}/workflows/pull-request",
];

/// The path of a route with every parameter filled in from `t`.
pub fn filled(route: &str, t: &Target) -> String {
    let (_, path) = route.split_once(' ').expect("METHOD /path");
    let segments: Vec<&str> = path.split('/').collect();
    let mut out = Vec::new();
    for (at, segment) in segments.iter().enumerate() {
        let value = match (*segment, segments.get(at.wrapping_sub(1)).copied()) {
            ("{}", Some("tenants")) => t.org.clone(),
            ("{}", Some("repos")) => t.repo.clone(),
            ("{}", Some("repositories")) => t.repo_id.clone(),
            ("{}", Some("runs")) => t.run.clone(),
            ("{}", Some("jobs")) => t.job.clone(),
            ("{}", Some("attempts")) => t.attempt.clone(),
            ("{}", Some("artifacts")) => t.artifact.clone(),
            ("{}", Some("objects" | "releases")) => t.digest.clone(),
            ("{}", Some("uploads")) => t.upload.clone(),
            ("{}", Some("workers" | "images")) => t.worker.clone(),
            ("{}", Some("pools")) => t.pool.clone(),
            ("{}", Some("grants")) if path.contains("/pools/") => t.org.clone(),
            ("{}", Some("grants")) if path.starts_with("/api/v1/grants") => {
                sentinel_core::GrantId::new().to_string()
            }
            ("{}", Some("grants" | "members" | "service-accounts" | "registrations")) => {
                t.user.clone()
            }
            ("{}", Some("cleanups")) => sentinel_core::CleanupId::new().to_string(),
            ("{}", Some("sessions")) => sentinel_core::SessionId::new().to_string(),
            ("{}", Some("secrets" | "secret-bindings")) => "TOKEN".into(),
            ("{}", Some("versions")) => "1".into(),
            ("{}", Some("actions-imports")) => sentinel_core::ActionsImportId::new().to_string(),
            ("{}", Some("invitations")) => sentinel_core::InvitationId::new().to_string(),
            ("{}", Some("github")) => sentinel_core::GithubAppId::new().to_string(),
            ("{}", Some("installations")) => sentinel_core::InstallationId::new().to_string(),
            ("{}", Some("worker-enrollments")) => sentinel_core::TokenId::new().to_string(),
            ("{}", before) => panic!("{route}: what is the parameter after {before:?}?"),
            (literal, _) => literal.to_owned(),
        };
        out.push(value);
    }
    let query = match path {
        "/api/v1/workers" | "/api/v1/queue" => format!("?tenant={}", t.org),
        p if p.ends_with("/logs/search") => "?q=hello".into(),
        p if p.ends_with("/compare") => format!("?base={0}&head={0}", t.attempt),
        p if p.ends_with("/preview") && p.contains("/artifacts/") => "?path=out/report.txt".into(),
        p if p.ends_with("/github/repositories") => {
            format!("?installation={}", sentinel_core::InstallationId::new())
        }
        p if p.contains("/secret-bindings/") => format!("?repo={}&job=build&step=s", t.repo),
        p if p.contains("/secret") => format!("?repo={}", t.repo),
        p if p.starts_with("/api/v1/uploads/") => "?offset=0".into(),
        _ => String::new(),
    };
    out.join("/") + &query
}

/// A body the route accepts, so that a refusal is about the caller.
pub fn accepted_body(route: &str) -> Body {
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let (method, path) = route.split_once(' ').expect("METHOD /path");
    if method == "GET" {
        return Body::None;
    }
    let body = match path.trim_start_matches("/api/v1") {
        "/tenants/{}/repos/{}/runs" => json!({
            "pipeline": PIPELINE,
            "source": { "repo": "https://github.com/o/r.git", "sha": commit, "ref": "main" },
        }),
        "/tenants/{}/secrets/{}" | "/uploads/{}" if method == "PUT" => return Body::Raw(b"abcd"),
        "/tenants/{}/secrets/import" => return Body::Raw(b"TOKEN=abcd\n"),
        "/tenants/{}/secrets/actions-imports" => json!({ "names": ["TOKEN"] }),
        "/tenants/{}/secrets/actions-imports/{}/commit" => json!({ "sha": commit }),
        "/tenants/{}/secrets/{}/reach" => json!({ "repositories": "all" }),
        "/tenants/{}/secrets/{}/approval" => json!({ "approval": "admins" }),
        "/tenants/{}/uploads" => json!({ "len": 4 }),
        "/runs/{}/rerun" => json!({ "jobs": "failed" }),
        "/jobs/{}/approve" => json!({ "asked_ms": 1 }),
        "/jobs/{}/refuse" => json!({ "asked_ms": 1, "reason": "not today" }),
        "/runs/{}/artifacts" => json!({
            "name": "extra",
            "entries": [{ "path": "a", "digest": "0".repeat(64), "len": 1 }],
        }),
        "/tenants/{}/repos" => json!({ "name": "planted" }),
        "/tenants/{}/repos/{}/source" if method == "PUT" => json!({ "version": 1 }),
        "/tenants/{}/repos/{}/bound" | "/admin/pools/{}/bound" => json!({ "percent": 100 }),
        "/tenants/{}/repos/{}/pipeline/pull-request" => json!({ "text": PIPELINE }),
        "/tenants/{}/repos/{}/workflows/pull-request" => json!({
            "commit": commit,
            "jobs": [{ "workflow": ".github/workflows/ci.yml", "job": "build" }],
        }),
        "/tenants/{}/repos/{}/grants/{}" | "/tenants/{}/service-accounts/{}/repos/{}" => {
            json!({ "access": ["read"] })
        }
        "/tenants/{}/github/installations/{}" if method == "PUT" => json!({ "follow": true }),
        "/tenants/{}/github/repositories" => json!({
            "installation": sentinel_core::InstallationId::new().to_string(),
            "repositories": [1],
        }),
        "/tenants/{}/members/{}" if method == "PUT" => json!({ "role": "reader" }),
        "/tenants/{}/membership-source" => json!({ "source": "app" }),
        "/tenants/{}/invitations" => json!({ "email": "planted@example.com" }),
        "/tenants/{}/service-accounts" => json!({ "name": "planted-bot" }),
        "/tenants/{}/service-accounts/{}/grants" => {
            json!({ "name": "planted", "scope": "runs:read" })
        }
        "/tenants/{}/runner-mode" => json!({ "enabled": true }),
        "/admin/workers/{}/exposed" => json!({ "exposed": true }),
        "/admin/windows/key" if method == "PUT" => json!({
            "edition": "ServerStandard",
            "key": "AAAAA-BBBBB-CCCCC-DDDDD-EEE12",
        }),
        "/admin/policy" => json!({
            "registration": "closed",
            "installation_binding": "super_admin_only",
        }),
        "/admin/worker-enrollments" => {
            json!({ "pool": PoolId::new().to_string() })
        }
        "/github/app/manifest" | "/tenants/{}/github/app/manifest" => {
            json!({ "owner": { "kind": "user" } })
        }
        _ => json!({}),
    };
    Body::Json(body)
}
