//! Artifacts somebody adds to a run: the upload in pieces, attaching it, and keeping it.

use std::sync::Arc;

use sentinel_core::{
    ArtifactId, RepoId, RunId, TenantId, UnixMillis, UploadId,
    auth::{Permissions, Principal, Scopes},
};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{
    Error as StoreError, artifacts, auth as authz, lookup,
    objects::{Digest, Touch},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Reply, Route, body, body_limit, err, id, identify, ok, parse, query_param, slot, store_error,
};
use crate::{MAX_UPLOAD_CHUNK, State, auth, http::Request};

#[derive(Deserialize)]
struct UploadBody {
    len: u64,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    ttl_ms: Option<i64>,
}

fn upload_tenant(
    state: &State,
    principal: Principal,
    upload: UploadId,
    write: bool,
) -> Result<TenantId, ApiError> {
    state
        .store
        .read(|c| {
            let tenant = state.objects.upload_owner(c, upload)?;
            authz::require_tenant_member(c, principal, tenant, write)?;
            Ok(tenant)
        })
        .map_err(store_error)
}

pub(super) fn artifact_json(row: &artifacts::Row) -> Value {
    let mut body = json!({
        "id": row.id.to_string(),
        "origin": row.origin.as_str(),
        "run": row.run.to_string(),
        "job": row.job.map(|job| job.to_string()),
        "job_name": row.job_name,
        "attempt": row.attempt.map(|attempt| attempt.to_string()),
        "name": row.name,
        "state": row.state.as_str(),
        "manifest_version": row.manifest_version,
        "entries": row.entries,
        "bytes": row.bytes,
        "class": row.class,
        "charged_bytes": row.charged_bytes,
        "retain_until_ms": row.retain_until_ms.0,
        "pinned_ms": row.pinned_ms.map(|p| p.0),
        "created_ms": row.created_ms.0,
        "failure": row.failure,
    });
    if let Some(uploader) = &row.uploader {
        body["uploader"] = json!({
            "user_id": uploader.user.to_string(),
            "display_name": uploader.display_name,
        });
    }
    body
}

/// Pin keeps an artifact past its deadline (and its bytes counted) until an administrator unpins it;
/// unpinning puts the stored deadline back into effect.
pub(super) fn artifact_pin(
    state: &State,
    request: &mut Request,
    run: &str,
    art: &str,
    pin: bool,
) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let (run, art): (RunId, ArtifactId) = (id(run, "run")?, id(art, "artifact")?);
    let authority = who.authority();
    let pinned = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = lookup::run_tenant(tx, run)?;
            if authz::require_tenant_admin(tx, who.principal, tenant).is_err() {
                // Only somebody who can read the run learns that it is there.
                let repo = lookup::run_repo(tx, run)?;
                authz::require_repo(tx, who.principal, repo, Permissions::READ)?;
                return Err(StoreError::Forbidden);
            }
            if pin {
                Ok(Some(sentinel_store::retention::pin(
                    tx,
                    &authority,
                    tenant,
                    run,
                    art,
                    UnixMillis::now(),
                )?))
            } else {
                sentinel_store::retention::unpin(tx, &authority, tenant, run, art)?;
                Ok(None)
            }
        })
        .map_err(store_error)?;
    ok(json!({ "pinned_ms": pinned.map(|at| at.0) }))
}

fn upload_json(upload: UploadId, status: &sentinel_store::objects::UploadStatus) -> Value {
    json!({
        "upload": upload.to_string(),
        "state": match status.state {
            sentinel_store::objects::UploadState::Open => "open",
            sentinel_store::objects::UploadState::Committed => "committed",
            sentinel_store::objects::UploadState::Aborted => "aborted",
        },
        "declared_len": status.declared_len,
        "received": status.received,
        "ranges": status.ranges.iter().map(|(s, e)| json!([s, e])).collect::<Vec<_>>(),
        "expires_ms": status.expires_ms,
    })
}

pub(super) fn upload_begin(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let body: UploadBody = parse(&body(request)?)?;
    let digest = body
        .digest
        .map(|text| {
            Digest::parse(&text).map_err(|_| err(ErrorCode::InvalidRequest, "malformed digest"))
        })
        .transpose()?;
    let ttl = body
        .ttl_ms
        .unwrap_or(sentinel_store::objects::MAX_UPLOAD_TTL_MS);
    let (name, principal, len) = (slug.to_owned(), who.principal, body.len);
    let scope = move |c: &sentinel_store::Connection| {
        let tenant = authz::member_tenant_by_slug(c, principal, &name)?;
        authz::require_tenant_member(c, principal, tenant, true)?;
        Ok(tenant)
    };
    state.store.read(&scope).map_err(store_error)?;
    let staged = state.objects.stage_upload(len).map_err(store_error)?;
    let objects = Arc::clone(&state.objects);
    let upload = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = scope(tx)?;
            objects.open_upload(tx, staged, tenant, digest, ttl, UnixMillis::now())
        })
        .map_err(|e| {
            // The tenant's caches give way before an upload is refused for good: the eviction runs outside the
            // writer, and a retry is admitted once the tenant's workers reported what they removed.
            if matches!(e, sentinel_store::Error::QuotaExceeded)
                && let Ok(tenant) = state
                    .store
                    .read(|c| authz::member_tenant_by_slug(c, principal, slug))
            {
                state.controller.upload_refused(tenant, len);
            }
            store_error(e)
        })?;
    let status = state
        .store
        .read(|c| {
            let tenant = state.objects.upload_owner(c, upload)?;
            state.objects.upload(c, tenant, upload)
        })
        .map_err(store_error)?;
    Ok(Reply::Json(201, upload_json(upload, &status), Vec::new()))
}

pub(super) fn upload_status(state: &State, request: &mut Request, upload: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let upload: UploadId = id(upload, "upload")?;
    let tenant = upload_tenant(state, who.principal, upload, true)?;
    let status = state
        .store
        .read(|c| state.objects.upload(c, tenant, upload))
        .map_err(store_error)?;
    ok(upload_json(upload, &status))
}

pub(super) fn upload_chunk(
    state: &State,
    request: &mut Request,
    upload: &str,
    query: &str,
) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let upload: UploadId = id(upload, "upload")?;
    let tenant = upload_tenant(state, who.principal, upload, true)?;
    let offset: u64 = query_param(query, "offset")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| err(ErrorCode::InvalidRequest, "offset query parameter required"))?;
    let _slot = slot(state, tenant)?;
    let bytes = body_limit(request, MAX_UPLOAD_CHUNK)?;
    if bytes.is_empty() {
        return Err(err(ErrorCode::InvalidRequest, "empty chunk"));
    }
    let written = state
        .store
        .read(|c| state.objects.upload_session(c, tenant, upload))
        .and_then(|session| {
            state
                .objects
                .write_chunk(session, offset, &bytes, UnixMillis::now())
        })
        .map_err(store_error)?;
    let chunk = match written {
        Touch::Ready(chunk) => chunk,
        Touch::Expired => return Err(retire_expired(state, tenant, upload)),
    };
    let objects = Arc::clone(&state.objects);
    let received = state
        .store
        .writer()
        .write(move |tx| objects.record_chunk(tx, chunk))
        .map_err(store_error)?;
    ok(json!({ "upload": upload.to_string(), "received": received }))
}

/// Retire in its own transaction: inside the refused request's, it would roll back.
fn retire_expired(state: &State, tenant: TenantId, upload: UploadId) -> ApiError {
    let objects = Arc::clone(&state.objects);
    if let Ok(true) = state
        .store
        .writer()
        .write(move |tx| objects.retire_expired(tx, tenant, upload, UnixMillis::now()))
    {
        state.objects.drop_upload(upload);
    }
    err(ErrorCode::InvalidRequest, "invalid upload expired")
}

pub(super) fn upload_commit(state: &State, request: &mut Request, upload: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let upload: UploadId = id(upload, "upload")?;
    let tenant = upload_tenant(state, who.principal, upload, true)?;
    let _slot = slot(state, tenant)?;
    let prepared = state
        .store
        .read(|c| state.objects.upload_session(c, tenant, upload))
        .and_then(|session| state.objects.prepare_seal(session, UnixMillis::now()))
        .map_err(store_error)?;
    let plan = match prepared {
        Touch::Ready(plan) => plan,
        Touch::Expired => return Err(retire_expired(state, tenant, upload)),
    };
    let objects = Arc::clone(&state.objects);
    let digest = state
        .store
        .writer()
        .write(move |tx| objects.finish_seal(tx, plan))
        .map_err(store_error)?;
    ok(json!({ "upload": upload.to_string(), "digest": digest.to_string() }))
}

pub(super) fn upload_abort(state: &State, request: &mut Request, upload: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let upload: UploadId = id(upload, "upload")?;
    let tenant = upload_tenant(state, who.principal, upload, true)?;
    let objects = Arc::clone(&state.objects);
    state
        .store
        .writer()
        .write(move |tx| objects.abort_upload(tx, tenant, upload))
        .map_err(store_error)?;
    ok(json!({ "upload": upload.to_string(), "aborted": true }))
}

/// One file of an artifact an authorized client is recording: bytes it already holds as a
/// committed object, put there through an upload session.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachEntry {
    path: String,
    digest: String,
    len: u64,
    #[serde(default)]
    mode: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachBody {
    name: String,
    entries: Vec<AttachEntry>,
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    retain_secs: Option<u64>,
}

/// The entries of an attach request, validated before the manifest is written: a path the manifest
/// would refuse, an unparsable digest, an entry count or size past the artifact bounds are all
/// `invalid_request`, so a malformed request never stages a manifest.
fn attach_entries(
    entries: &[AttachEntry],
) -> Result<Vec<sentinel_store::objects::Entry>, ApiError> {
    use sentinel_protocol::limits::{MAX_ARTIFACT_BYTES, MAX_ARTIFACT_ENTRIES};
    if entries.is_empty() || entries.len() > MAX_ARTIFACT_ENTRIES {
        return Err(err(ErrorCode::InvalidRequest, "invalid artifact entries"));
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut total = 0u64;
    for entry in entries {
        let digest = Digest::parse(&entry.digest)
            .map_err(|_| err(ErrorCode::InvalidRequest, "malformed digest"))?;
        if !sentinel_store::objects::valid_entry_path(&entry.path) {
            return Err(err(ErrorCode::InvalidRequest, "invalid entry path"));
        }
        total = total.saturating_add(entry.len);
        out.push(sentinel_store::objects::Entry {
            path: entry.path.clone(),
            digest,
            len: entry.len,
            mode: entry.mode.unwrap_or(0o644) & 0o777,
        });
    }
    if total > MAX_ARTIFACT_BYTES {
        return Err(err(ErrorCode::InvalidRequest, "artifact too large"));
    }
    Ok(out)
}

/// The tenant and repository of the run an artifact is attached to, for a caller who may put it there. A name the
/// run already holds is a conflict.
fn attach_scope(
    c: &sentinel_store::Connection,
    principal: Principal,
    run: RunId,
    name: &str,
) -> sentinel_store::Result<(TenantId, RepoId)> {
    let repo = lookup::run_repo(c, run)?;
    let tenant = authz::require_repo(c, principal, repo, Permissions::RUN)?;
    if artifacts::run_upload_exists(c, run, name)? {
        return Err(StoreError::Conflict);
    }
    Ok((tenant, repo))
}

/// Records one artifact from objects the tenant already holds — bytes that went through the
/// existing upload sessions — and answers the row it wrote. It names its run and its uploader and carries
/// no attempt, so it cannot stand in for a job's declared required artifact. The repository quota counts the
/// class's charge and the run's budget its bytes.
pub(super) fn run_artifact_attach(state: &State, request: &mut Request, run: &str) -> Route {
    let run: RunId = id(run, "run")?;
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_WRITE)?;
    let body: AttachBody = parse(&body(request)?)?;
    if body.name.is_empty()
        || body.name.len() > artifacts::MAX_NAME
        || body.name.bytes().any(|b| b < 32 || b == 127)
    {
        return Err(err(ErrorCode::InvalidRequest, "invalid artifact name"));
    }
    let entries = attach_entries(&body.entries)?;
    let bytes: u64 = entries.iter().map(|entry| entry.len).sum();
    let ceiling = sentinel_store::retention::MAX_RETENTION_MS / 1_000;
    if body
        .retain_secs
        .is_some_and(|secs| secs == 0 || secs > u64::try_from(ceiling).unwrap_or(0))
    {
        return Err(err(ErrorCode::InvalidRequest, "retain_secs out of range"));
    }
    let deployment = state.objects.deployment();
    let objects = Arc::clone(&state.objects);
    let principal = who.principal;
    let uploader = who.user;
    let name = body.name;
    let class = body.class;
    let requested = body.retain_secs;
    let (tenant, _) = state
        .store
        .read(|c| attach_scope(c, principal, run, &name))
        .map_err(store_error)?;
    let manifest = artifacts::run_manifest_name(run, &name);
    // Written and synced before the transaction, so no other write waits for this one's disk.
    let staged = state
        .objects
        .stage_manifest(
            tenant,
            sentinel_store::objects::Kind::Artifact,
            &manifest,
            &entries,
        )
        .map_err(store_error)?;
    let count = entries.len() as u64;
    let (slug, row) = state
        .store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::now();
            // Everything the read decided is decided again here: a grant, a name or a slug may have moved since.
            let (tenant, repo) = attach_scope(tx, principal, run, &name)?;
            if !staged.is_for(tenant, &manifest) {
                return Err(StoreError::Conflict);
            }
            let charge = artifacts::charge(tx, class.as_deref(), bytes)?;
            sentinel_store::retention::check_repo(tx, &deployment, tenant, repo, charge.charged)?;
            if artifacts::run_bytes(tx, tenant, run)?.saturating_add(bytes)
                > deployment.run_artifact_bytes
            {
                // The run budget is the artifact's logical size, charged before the row commits.
                return Err(StoreError::QuotaExceeded);
            }
            // The deadline is the request's, or the effective artifact retention of the repository;
            // the insert trigger narrows it further to the class's maximum age.
            let effective =
                sentinel_store::retention::effective(tx, &deployment, tenant, Some(repo))?;
            let retain_until = UnixMillis(
                now.0
                    + requested
                        .and_then(|secs| i64::try_from(secs).ok())
                        .map_or(effective.artifact_retention_ms, |secs| secs * 1_000),
            );
            // The manifest commits in the row's own transaction, so a captured row always names one
            // committed manifest; a row the insert refuses leaves only that manifest's file behind,
            // which the orphan sweep collects once its grace has passed.
            let version = objects.commit_staged_manifest(tx, staged)?;
            let id = artifacts::record_upload(
                tx,
                tenant,
                run,
                &name,
                &charge,
                version,
                count,
                bytes,
                retain_until,
                uploader,
                now,
            )?;
            let row = artifacts::get(tx, tenant, run, id)?;
            let slug = lookup::tenant_slug(tx, tenant)?;
            Ok((slug, row))
        })
        .map_err(store_error)?;
    let mut body = artifact_json(&row);
    body["tenant"] = Value::String(slug);
    Ok(Reply::Json(201, body, Vec::new()))
}
