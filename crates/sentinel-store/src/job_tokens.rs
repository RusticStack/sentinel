//! The GitHub tokens of jobs: who may have one, and the ones that are out, so that each ends with its job.
//!
//! A run gets a token when its commit and its pipeline came from the repository, not from whoever started it. One that can
//! write also needs the Git server's word for that ([`Word::Server`]), a ref that the repository's administrators allow,
//! and for a manual run somebody who may publish. A pull request from another repository never becomes a run, so the code
//! of a run is always code that somebody with write access put into the repository.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::sealed::Key;
use sentinel_core::{
    AttemptId, GithubAppId, RepoId, RunId, TenantId, UnixMillis, WorkerId,
    auth::{Permissions, Principal},
};
use sentinel_pipeline::permissions::{Access, Permission};
use sentinel_protocol::{
    secrets::SecretBytes,
    source::{ref_matches, valid_ref_pattern},
};

use crate::{
    Error, Result,
    auth::{self, Authority},
    dispatch,
    provenance::{self, Word},
    sources,
    sources_forge::{self, Grant},
};

pub const MAX_WRITE_REFS: usize = 32;
/// What every pull request's run has as its ref begins like this.
pub const PULL_REQUESTS: &str = "refs/pull/*";
/// Why a run whose code is not the repository's gets neither secrets nor a token.
pub(crate) const SENT_ALONG: &str = "withheld from a run whose pipeline was sent along with it; start the run without one, \
    and it takes the file of the commit";
/// How long a token waits for its next try when GitHub does not answer.
const RETRY_MS: i64 = 30_000;

/// The refs whose runs may have a token that writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteRefs {
    pub refs: Vec<String>,
    /// An administrator chose them. Otherwise they are the default branch, as far as it is known, and every tag.
    pub chosen: bool,
}

impl WriteRefs {
    pub fn allow(&self, reference: &str) -> bool {
        self.refs.iter().any(|p| ref_matches(p, reference))
    }
}

pub fn write_refs(conn: &Connection, repo: RepoId) -> Result<WriteRefs> {
    let (chosen, default_branch): (Option<String>, Option<String>) = conn
        .prepare_cached("SELECT write_refs, default_branch FROM repos WHERE id = ?1")?
        .query_row([repo.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?
        .ok_or(Error::NotFound)?;
    if let Some(chosen) = chosen {
        return Ok(WriteRefs {
            refs: serde_json::from_str(&chosen).map_err(|_| Error::Corrupt("repos.write_refs"))?,
            chosen: true,
        });
    }
    Ok(WriteRefs {
        refs: default_branch
            .map(|branch| format!("refs/heads/{branch}"))
            .into_iter()
            .chain(["refs/tags/*".to_owned()])
            .collect(),
        chosen: false,
    })
}

/// `None` goes back to the default. An empty list allows no ref.
pub fn set_write_refs(
    tx: &Transaction<'_>,
    authority: Authority,
    repo: RepoId,
    refs: Option<&[String]>,
    now: UnixMillis,
) -> Result<()> {
    let tenant = sources::administered(tx, authority, repo)?;
    if refs.is_some_and(|refs| {
        refs.len() > MAX_WRITE_REFS
            || !refs
                .iter()
                .all(|pattern| pattern == PULL_REQUESTS || valid_ref_pattern(pattern))
    }) {
        return Err(Error::InvalidInput("write refs"));
    }
    let stored = refs
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| Error::InvalidInput("write refs"))?;
    let changed = tx
        .prepare_cached("UPDATE repos SET write_refs = ?2 WHERE id = ?1 AND write_refs IS NOT ?2")?
        .execute(params![repo.as_bytes(), stored])?;
    if changed != 0 {
        tx.prepare_cached(
            "INSERT INTO source_audit(tenant_id, repo_id, version, actor, action, at_ms)
             VALUES (?1, ?2, COALESCE((SELECT version FROM source_bindings WHERE repo_id = ?2), 0), ?3, 'write_refs', ?4)",
        )?
        .execute(params![
            tenant.as_bytes(),
            repo.as_bytes(),
            authority.actor().map(|user| *user.as_bytes()),
            now.0
        ])?;
    }
    Ok(())
}

/// Why a run gets no token with these permissions, in words for its author.
///
/// Rights are read as they are now, so a person who lost them starts nothing more with a run they once made.
pub fn withheld(
    conn: &Connection,
    run: RunId,
    repo: RepoId,
    permissions: &[Permission],
) -> Result<Option<String>> {
    let basis = provenance::basis(conn, run)?;
    let reference = provenance::event_facts(conn, run)?.ref_name;
    let starter = basis.manual.then(|| {
        basis
            .actor
            .map(|user| Principal::new(user, Permissions::ALL, None, None))
    });
    refusal(conn, repo, basis.word, &reference, starter, permissions)
}

/// The same for a manual run that is about to be made from the file of a commit on `reference`.
pub fn withheld_from(
    conn: &Connection,
    starter: Principal,
    repo: RepoId,
    reference: &str,
    permissions: &[Permission],
) -> Result<Option<String>> {
    refusal(
        conn,
        repo,
        Word::Server,
        reference,
        Some(Some(starter)),
        permissions,
    )
}

/// `starter` is there for a manual run: who started it, where that is known.
fn refusal(
    conn: &Connection,
    repo: RepoId,
    word: Word,
    reference: &str,
    starter: Option<Option<Principal>>,
    permissions: &[Permission],
) -> Result<Option<String>> {
    if !word.of_repository() {
        return Ok(Some(format!("permissions: {SENT_ALONG}")));
    }
    let Some(write) = permissions.iter().find(|p| p.access == Access::Write) else {
        return Ok(None);
    };
    if word == Word::HookSecret {
        return Ok(Some(format!(
            "permissions: {write} is not given on the word of the hook secret alone; connect the repository through a \
             GitHub App, look for pushes, or start the run by hand"
        )));
    }
    let allowed = write_refs(conn, repo)?;
    if !allowed.allow(reference) {
        return Ok(Some(format!(
            "permissions: {write} is not given to a run of {reference}; the repository allows it for {}",
            if allowed.refs.is_empty() {
                "no ref".to_owned()
            } else {
                allowed.refs.join(", ")
            }
        )));
    }
    let Some(starter) = starter else {
        return Ok(None);
    };
    let publishes = Permissions::RUN.union(Permissions::PUBLISH);
    let may = match starter {
        Some(starter) => match auth::require_repo(conn, starter, repo, publishes) {
            Ok(_) => true,
            Err(Error::NotFound) => false,
            Err(error) => return Err(error),
        },
        None => false,
    };
    Ok((!may).then(|| {
        format!(
            "permissions: {write} is not given to a run started by this account; an administrator of the organization \
             gives it `publish` in the repository's access, or somebody with write access on GitHub starts the run"
        )
    }))
}

/// A token the controller is to ask GitHub for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub grant: Grant,
    pub remote: String,
    pub permissions: Vec<Permission>,
}

/// What the attempt's job declares, `None` for no token. [`Error::Forbidden`] where the run may not have it, for which
/// [`crate::secrets::refuse_delivery`] has the words.
pub fn wanted(
    conn: &Connection,
    worker: WorkerId,
    attempt: AttemptId,
    now: UnixMillis,
) -> Result<Option<Wanted>> {
    let (tenant, repo) = sources::attempt_repo(conn, worker, attempt, now)?;
    let (_, run, _, job) = dispatch::attempt_scope(conn, worker, attempt)?;
    let spec = dispatch::spec_bytes(conn, worker, attempt)?;
    let spec = sentinel_pipeline::RunSpec::decode(&spec).map_err(|_| Error::Corrupt("run spec"))?;
    let permissions = spec
        .pipeline
        .jobs
        .get(job as usize)
        .map(|job| &job.spec.permissions)
        .ok_or(Error::Corrupt("job spec index"))?;
    if permissions.is_empty() {
        return Ok(None);
    }
    if withheld(conn, run, repo, permissions)?.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(Some(Wanted {
        grant: sources_forge::grant(conn, tenant, repo)?,
        remote: sources::load_metadata(conn, repo)?.binding.remote,
        permissions: permissions.clone(),
    }))
}

/// A token GitHub gave for one attempt.
pub struct Issued {
    pub app: GithubAppId,
    pub secret: SecretBytes,
    pub expires_ms: i64,
}

pub(crate) fn context(attempt: &[u8; 16], app: &[u8; 16]) -> Vec<u8> {
    [&b"job-token/v1:\0"[..], attempt, app].concat()
}

/// Notes the token before a worker gets it, so that it is ended whatever becomes of the job, the worker or the controller.
pub fn record(
    tx: &Transaction<'_>,
    key: &Key,
    tenant: TenantId,
    attempt: AttemptId,
    issued: &Issued,
) -> Result<()> {
    let sealed = key.seal(
        &context(attempt.as_bytes(), issued.app.as_bytes()),
        issued.secret.as_slice(),
    );
    tx.prepare_cached(
        "INSERT INTO job_tokens(attempt_id, tenant_id, app_id, sealed, expires_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
    )?
    .execute(params![
        attempt.as_bytes(),
        tenant.as_bytes(),
        issued.app.as_bytes(),
        sealed,
        issued.expires_ms
    ])?;
    Ok(())
}

pub struct Due {
    pub seq: i64,
    /// The App it is of and its text. `None` for one that has ended by itself, or that no longer opens: there is nothing
    /// left to do.
    pub token: Option<(GithubAppId, SecretBytes)>,
}

/// Tokens whose attempt has ended, the longest waiting first.
pub fn due(conn: &Connection, key: &Key, now: UnixMillis, limit: u32) -> Result<Vec<Due>> {
    let mut stmt = conn.prepare_cached(
        "SELECT t.seq, t.attempt_id, t.app_id, t.sealed, t.expires_ms
         FROM job_tokens t LEFT JOIN attempts a ON a.id = t.attempt_id
         WHERE t.expires_ms <= ?1 OR (t.retry_ms <= ?1 AND (a.id IS NULL OR a.released_ms IS NOT NULL))
         ORDER BY t.retry_ms, t.seq LIMIT ?2",
    )?;
    let mut rows = stmt.query(params![now.0, limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let (attempt, app): ([u8; 16], [u8; 16]) = (row.get(1)?, row.get(2)?);
        let (sealed, expires_ms): (Vec<u8>, i64) = (row.get(3)?, row.get(4)?);
        out.push(Due {
            seq: row.get(0)?,
            token: if expires_ms > now.0
                && let Ok(secret) = key.open(&context(&attempt, &app), &sealed)
                && let Ok(app) = GithubAppId::from_bytes(app)
            {
                Some((app, SecretBytes::new(secret)))
            } else {
                None
            },
        });
    }
    Ok(out)
}

/// When a lane that finds nothing due has to look again without a commit.
pub fn next_due_ms(conn: &Connection) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached(
            "SELECT MIN(CASE WHEN a.id IS NULL OR a.released_ms IS NOT NULL
                             THEN MIN(t.retry_ms, t.expires_ms) ELSE t.expires_ms END)
             FROM job_tokens t LEFT JOIN attempts a ON a.id = t.attempt_id",
        )?
        .query_row([], |r| r.get(0))?)
}

pub fn ended(tx: &Transaction<'_>, seq: i64) -> Result<()> {
    tx.prepare_cached("DELETE FROM job_tokens WHERE seq = ?1")?
        .execute([seq])?;
    Ok(())
}

pub fn postpone(tx: &Transaction<'_>, seq: i64, now: UnixMillis) -> Result<()> {
    tx.prepare_cached("UPDATE job_tokens SET retry_ms = ?2 WHERE seq = ?1")?
        .execute(params![seq, now.0 + RETRY_MS])?;
    Ok(())
}
