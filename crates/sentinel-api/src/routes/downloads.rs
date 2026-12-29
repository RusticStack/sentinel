//! Artifacts on their way out: single files, archives, and links that need no login.

use std::{
    io::{Read, Seek, SeekFrom},
    sync::Arc,
};

use sentinel_core::{
    ArtifactId, RunId, TenantId, UnixMillis,
    auth::{Permissions, Scopes},
};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{Error as StoreError, artifacts, auth as authz, lookup, objects::Digest};
use serde::Deserialize;
use serde_json::json;

use super::{
    Reply, Route, body, err, header, header_value, id, identify, ok, parse, query_param, slot,
    store_error,
};
use crate::{
    Share, State,
    archive::{Archive, Format},
    auth, download_link,
    http::Request,
};

fn byte_range(spec: &str, len: u64) -> Result<(u64, u64), ApiError> {
    let invalid = || err(ErrorCode::InvalidRequest, "unsatisfiable range");
    let spec = spec.strip_prefix("bytes=").ok_or_else(invalid)?;
    if spec.contains(',') {
        return Err(err(
            ErrorCode::InvalidRequest,
            "multiple ranges unsupported",
        ));
    }
    let (a, b) = spec.split_once('-').ok_or_else(invalid)?;
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().map_err(|_| invalid())?;
        if n == 0 || len == 0 {
            return Err(invalid());
        }
        (len.saturating_sub(n), len)
    } else {
        let start: u64 = a.parse().map_err(|_| invalid())?;
        let end = if b.is_empty() {
            len
        } else {
            b.parse::<u64>()
                .map_err(|_| invalid())?
                .checked_add(1)
                .ok_or_else(invalid)?
                .min(len)
        };
        (start, end)
    };
    if start >= end {
        return Err(invalid());
    }
    Ok((start, end))
}

/// The whole artifact as one archive, generated from the stored manifest as the body streams: nothing is staged on
/// disk, and the length is stated up front so a damaged entry truncates the body instead of completing it.
pub(super) fn artifact_archive(
    state: &State,
    request: &mut Request,
    run: &str,
    art: &str,
    query: &str,
) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
    let format = match query_param(query, "format") {
        None => Format::Tar,
        Some(text) => Format::parse(text)
            .ok_or_else(|| err(ErrorCode::InvalidRequest, "format is tar or zip"))?,
    };
    let (run, art): (RunId, ArtifactId) = (id(run, "run")?, id(art, "artifact")?);
    let (tenant, row, manifest) = state
        .store
        .read(|c| {
            let repo = lookup::run_repo(c, run)?;
            let (tenant, _) = authz::require_repo_slug(c, who.principal, repo, Permissions::READ)?;
            let row = artifacts::get(c, tenant, run, art)?;
            // Retention is re-checked here and not only by the sweep: an artifact past its deadline is gone to the
            // client from the moment it is due, whatever the maintenance pass has reached. A pin holds it.
            if row.pinned_ms.is_none() && row.retain_until_ms <= UnixMillis::now() {
                return Err(StoreError::NotFound);
            }
            let Some(version) = row.manifest_version else {
                return Err(StoreError::NotFound);
            };
            let manifest = state.objects.manifest(
                c,
                tenant,
                sentinel_store::objects::Kind::Artifact,
                &row.manifest(),
                Some(version),
            )?;
            Ok((tenant, row, manifest))
        })
        .map_err(store_error)?;
    archive_reply(state, tenant, &row, manifest, format)
}

/// Streams one artifact's archive, from the manifest alone.
fn archive_reply(
    state: &State,
    tenant: TenantId,
    row: &artifacts::Row,
    manifest: sentinel_store::objects::Manifest,
    format: Format,
) -> Route {
    let objects = Arc::clone(&state.objects);
    let mut archive = Archive::new(
        format,
        manifest.entries,
        manifest.created_ms.0,
        Box::new(move |entry| {
            objects
                .open_entry(tenant, entry.digest)
                .map(|reader| Box::new(reader) as Box<dyn Read + Send>)
                .map_err(|_| std::io::Error::other("entry unavailable"))
        }),
    );
    // The first entry opens here, so one that cannot be read at all is a response, not a truncated body.
    archive
        .prime()
        .map_err(|_| err(ErrorCode::Internal, "controller fault"))?;
    let len = archive.len();
    let slot = slot(state, tenant)?;
    let headers = vec![
        header("content-type", format.content_type()),
        header(
            "content-disposition",
            &format!(
                "attachment; filename=\"{}\"",
                archive_file_name(row, format)
            ),
        ),
        header("x-content-type-options", "nosniff"),
    ];
    Ok(Reply::Stream(
        200,
        Box::new(Held {
            inner: archive,
            _slot: slot,
        }),
        len,
        headers,
    ))
}

/// The download's file name: the job's and the artifact's own names, cut to what a manifest name may hold and
/// stripped of anything that is not a plain file-name character.
fn archive_file_name(row: &artifacts::Row, format: Format) -> String {
    let owner = row.owner_label();
    let mut name = String::with_capacity(owner.len() + row.name.len() + 8);
    for (at, part) in [owner, row.name.as_str()].into_iter().enumerate() {
        if at > 0 {
            name.push('-');
        }
        for c in part.chars() {
            name.push(match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => c,
                _ => '_',
            });
        }
    }
    name.truncate(200);
    name.push('.');
    name.push_str(format.extension());
    name
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkBody {
    #[serde(default)]
    entry: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    expires_secs: Option<u64>,
}

/// Mints a short-lived link for one artifact — a whole archive or one entry of it — for a caller who could download
/// it now. The response is the only place the token appears.
pub(super) fn artifact_link(state: &State, request: &mut Request, run: &str, art: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
    let Some(key) = state.secret_key.as_deref() else {
        return Err(err(
            ErrorCode::Forbidden,
            "download links require sealed secret storage",
        ));
    };
    let (run, art): (RunId, ArtifactId) = (id(run, "run")?, id(art, "artifact")?);
    let body: LinkBody = parse(&body(request)?)?;
    let secs = body.expires_secs.unwrap_or(download_link::DEFAULT_SECS);
    if !(1..=download_link::MAX_SECS).contains(&secs) {
        return Err(err(
            ErrorCode::InvalidRequest,
            "expires_secs is from 1 to 3600",
        ));
    }
    let target = match (body.entry, body.format) {
        (Some(_), Some(_)) => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "an entry link takes no format",
            ));
        }
        (Some(path), None) if path.is_empty() || path.len() > download_link::MAX_PATH => {
            return Err(err(ErrorCode::InvalidRequest, "invalid entry path"));
        }
        (Some(path), None) => download_link::Target::Entry(path),
        (None, Some(format)) => download_link::Target::Archive(
            Format::parse(&format)
                .ok_or_else(|| err(ErrorCode::InvalidRequest, "format is tar or zip"))?,
        ),
        (None, None) => download_link::Target::Archive(Format::Tar),
    };
    let tenant = state
        .store
        .read(|c| {
            let repo = lookup::run_repo(c, run)?;
            let (tenant, _) = authz::require_repo_slug(c, who.principal, repo, Permissions::READ)?;
            let row = artifacts::get(c, tenant, run, art)?;
            // A link is minted only while the artifact is downloadable: past its deadline unless a pin holds it, or
            // with no manifest, there is nothing it could redeem to.
            if row.pinned_ms.is_none() && row.retain_until_ms <= UnixMillis::now() {
                return Err(StoreError::NotFound);
            }
            let Some(version) = row.manifest_version else {
                return Err(StoreError::NotFound);
            };
            if let download_link::Target::Entry(path) = &target {
                let manifest = state.objects.manifest(
                    c,
                    tenant,
                    sentinel_store::objects::Kind::Artifact,
                    &row.manifest(),
                    Some(version),
                )?;
                if !manifest.entries.iter().any(|entry| entry.path == *path) {
                    return Err(StoreError::NotFound);
                }
            }
            Ok(tenant)
        })
        .map_err(store_error)?;
    let link = download_link::Link {
        tenant,
        artifact: art,
        target,
        expires_ms: UnixMillis::now().0 + i64::try_from(secs * 1_000).unwrap_or(i64::MAX),
    };
    let token = download_link::mint(key, &link, key.active_id());
    ok(json!({
        "url": format!("{}/dl/{token}", state.oauth.issuer),
        "expires_ms": link.expires_ms,
    }))
}

/// Redeems a link. Every refusal — a forged, expired, old-epoch, cross-tenant or retired-artifact token — is the same
/// `not_found`, and the access log keeps a digest of the token rather than the token.
pub(super) fn redeem_link(state: &State, token: &str) -> Route {
    let now = UnixMillis::now();
    let link = state
        .secret_key
        .as_deref()
        .and_then(|key| download_link::verify(key, token, now, key.active_id()));
    let Some(link) = link else {
        log_link(token, None, "refused");
        return Err(err(ErrorCode::NotFound, "not found"));
    };
    let (row, manifest) = match state.store.read(|c| {
        let row = artifacts::for_link(c, link.tenant, link.artifact)?;
        // Retention and tenant status are re-checked at redemption: minting authorized a caller once, and this is what
        // makes a link worthless from the moment its artifact is due unless a pin holds it, whatever happens to the
        // minting session.
        if row.pinned_ms.is_none() && row.retain_until_ms <= now {
            return Err(StoreError::NotFound);
        }
        let Some(version) = row.manifest_version else {
            return Err(StoreError::NotFound);
        };
        let manifest = state.objects.manifest(
            c,
            link.tenant,
            sentinel_store::objects::Kind::Artifact,
            &row.manifest(),
            Some(version),
        )?;
        Ok((row, manifest))
    }) {
        Ok(found) => found,
        Err(error) => {
            log_link(token, Some(link.target.label()), "refused");
            return Err(store_error(error));
        }
    };
    let reply = match &link.target {
        download_link::Target::Archive(format) => {
            archive_reply(state, link.tenant, &row, manifest, *format)
        }
        download_link::Target::Entry(path) => {
            let Some(entry) = manifest.entries.iter().find(|entry| entry.path == *path) else {
                log_link(token, Some(link.target.label()), "refused");
                return Err(err(ErrorCode::NotFound, "not found"));
            };
            entry_reply(state, link.tenant, entry)
        }
    };
    log_link(
        token,
        Some(link.target.label()),
        if reply.is_ok() { "served" } else { "refused" },
    );
    reply
}

/// One entry's bytes, verified while they stream exactly as a whole-object download is.
fn entry_reply(state: &State, tenant: TenantId, entry: &sentinel_store::objects::Entry) -> Route {
    let reader = state
        .objects
        .open_entry(tenant, entry.digest)
        .map_err(|_| err(ErrorCode::Internal, "controller fault"))?;
    let slot = slot(state, tenant)?;
    let headers = vec![
        header(
            "content-disposition",
            &format!("attachment; filename=\"{}\"", entry_file_name(&entry.path)),
        ),
        header("x-content-type-options", "nosniff"),
    ];
    Ok(Reply::Stream(
        200,
        Box::new(Verified {
            inner: Box::new(reader) as Box<dyn Read + Send>,
            left: entry.len,
            hasher: blake3::Hasher::new(),
            digest: entry.digest,
            _slot: slot,
        }),
        entry.len,
        headers,
    ))
}

/// An entry's file name: its last path component, stripped of anything that is not a plain file-name character.
fn entry_file_name(path: &str) -> String {
    let base = path
        .rmatch_indices('/')
        .next()
        .map_or(path, |(at, _)| &path[at + 1..]);
    let mut name: String = base
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => c,
            _ => '_',
        })
        .collect();
    name.truncate(200);
    if name.is_empty() {
        name.push_str("entry");
    }
    name
}

/// One access-log record per redemption attempt, accepted or refused. The token never enters it: the digest
/// correlates a mint with its redemption and cannot be spent.
fn log_link(token: &str, target: Option<&'static str>, outcome: &'static str) {
    let digest = download_link::digest(token);
    tracing::info!(
        event = "download_link",
        token_digest = digest.as_str(),
        target = target.unwrap_or("-"),
        outcome,
        "short-lived download link"
    );
}

pub(super) fn object_download(
    state: &State,
    request: &mut Request,
    slug: &str,
    digest: &str,
) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
    let digest =
        Digest::parse(digest).map_err(|_| err(ErrorCode::InvalidRequest, "malformed digest"))?;
    let (slug, principal) = (slug.to_owned(), who.principal);
    let (tenant, (mut reader, len)) = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, principal, &slug)?;
            authz::require_object_read(c, principal, tenant, digest.as_bytes())?;
            Ok((tenant, state.objects.open_read(c, tenant, digest)?))
        })
        .map_err(store_error)?;
    let slot = slot(state, tenant)?;
    let tag = digest.to_string();
    let mut headers = vec![
        header("accept-ranges", "bytes"),
        header("etag", &format!("\"{tag}\"")),
    ];
    match header_value(request, "range") {
        None => Ok(Reply::Stream(
            200,
            Box::new(Verified {
                inner: reader,
                left: len,
                hasher: blake3::Hasher::new(),
                digest,
                _slot: slot,
            }),
            len,
            headers,
        )),
        Some(spec) => {
            let (start, end) = byte_range(spec, len)?;
            reader
                .seek(SeekFrom::Start(start))
                .map_err(|_| err(ErrorCode::Internal, "controller fault"))?;
            headers.push(header(
                "content-range",
                &format!("bytes {start}-{}/{len}", end - 1),
            ));
            Ok(Reply::Stream(
                206,
                Box::new(Held {
                    inner: reader.take(end - start),
                    _slot: slot,
                }),
                end - start,
                headers,
            ))
        }
    }
}

pub(crate) struct Held<R, S> {
    pub(crate) inner: R,
    pub(crate) _slot: S,
}

impl<R: Read, S> Read for Held<R, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

struct Verified<R> {
    inner: R,
    left: u64,
    hasher: blake3::Hasher,
    digest: Digest,
    _slot: Share,
}

impl<R: Read> Read for Verified<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let got = self.inner.read(&mut buf[..want])?;
        if got == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "object shorter than recorded",
            ));
        }
        self.hasher.update(&buf[..got]);
        self.left -= got as u64;
        if self.left == 0 && self.hasher.finalize().as_bytes() != self.digest.as_bytes() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "object content does not match its digest",
            ));
        }
        Ok(got)
    }
}
