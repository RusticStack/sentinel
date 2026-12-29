//! A shorter retention, which deletes what is stored, holds only after a while in which it can be called off.
//!
//! The policy in force stays as it is until then, so that nothing is stamped with a time that is taken back: an
//! artifact's deadline never moves away again.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{RepoId, TenantId, UnixMillis};

use crate::{
    Error, Result, Store,
    auth::Authority,
    cleanup::{self, Kind, Preview, Scope},
    local_auth::{self, About, Event},
    retention::{self, Deployment, Policy, Reapply},
    settings, skipped,
};

/// How long a shorter time can still be called off.
pub const DELAY_MS: i64 = cleanup::DELAY_MS;

/// Whose time it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Platform,
    Tenant(TenantId),
    Repo(TenantId, RepoId),
}

impl Level {
    pub fn of(tenant: TenantId, repo: Option<RepoId>) -> Self {
        repo.map_or(Level::Tenant(tenant), |repo| Level::Repo(tenant, repo))
    }

    fn keys(&self) -> (&[u8], &[u8]) {
        match self {
            Level::Platform => (&[], &[]),
            Level::Tenant(tenant) => (tenant.as_bytes(), &[]),
            Level::Repo(tenant, repo) => (tenant.as_bytes(), repo.as_bytes()),
        }
    }

    fn read(tenant: &[u8], repo: &[u8]) -> Result<Self> {
        const CORRUPT: Error = Error::Corrupt("retention_changes");
        let id = |bytes: &[u8]| <[u8; 16]>::try_from(bytes).map_err(|_| CORRUPT);
        if tenant.is_empty() {
            return Ok(Level::Platform);
        }
        let tenant = TenantId::from_bytes(id(tenant)?).map_err(|_| CORRUPT)?;
        if repo.is_empty() {
            return Ok(Level::Tenant(tenant));
        }
        let repo = RepoId::from_bytes(id(repo)?).map_err(|_| CORRUPT)?;
        Ok(Level::Repo(tenant, repo))
    }

    fn about(&self) -> Option<About> {
        match self {
            Level::Platform => None,
            Level::Tenant(tenant) | Level::Repo(tenant, _) => Some(About::Tenant(*tenant)),
        }
    }
}

/// What a change that shortens a time does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shorten {
    /// It is refused: whoever asks has not confirmed it.
    Refused,
    /// It holds after [`DELAY_MS`].
    Later,
    /// From the machine of the controller.
    Now,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiting {
    pub kind: Kind,
    /// None: what the level above has.
    pub retention_ms: Option<i64>,
    pub starts: UnixMillis,
}

pub(crate) const UNCONFIRMED: Error =
    Error::InvalidInput("proof: a shorter time deletes what is stored, so it has to be confirmed");

/// Writes a shorter time down, in place of one that waits already.
pub(crate) fn wait(
    tx: &Transaction<'_>,
    authority: &Authority,
    level: Level,
    kind: Kind,
    retention_ms: Option<i64>,
    now: UnixMillis,
) -> Result<()> {
    authority.require_fresh(tx)?;
    let (tenant, repo) = level.keys();
    tx.prepare_cached(
        "INSERT OR REPLACE INTO retention_changes(tenant_id, repo_id, kind, retention_ms, created_ms, starts_ms)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        tenant,
        repo,
        kind as u8,
        retention_ms,
        now.0,
        now.0 + DELAY_MS
    ])?;
    let time = retention_ms.map_or_else(
        || "the time of the level above".to_owned(),
        |ms| format!("{} s", ms / 1000),
    );
    tell(
        tx,
        Event::RetentionShortened,
        authority,
        level,
        &format!("{} {time}", kind.as_str()),
    )
}

/// Drops what waits because another time is set instead.
pub(crate) fn replaced(tx: &Transaction<'_>, level: Level, kind: Kind) -> Result<()> {
    let (tenant, repo) = level.keys();
    tx.prepare_cached(
        "DELETE FROM retention_changes WHERE tenant_id = ?1 AND repo_id = ?2 AND kind = ?3",
    )?
    .execute(params![tenant, repo, kind as u8])?;
    Ok(())
}

/// Takes back what waits, of one kind or of both. The caller has judged who may. `Conflict` once it has begun.
pub fn call_off(
    tx: &Transaction<'_>,
    authority: &Authority,
    level: Level,
    kind: Option<Kind>,
    now: UnixMillis,
) -> Result<()> {
    let (tenant, repo) = level.keys();
    let found: Vec<(i64, i64)> = tx
        .prepare_cached(
            "SELECT kind, starts_ms FROM retention_changes
             WHERE tenant_id = ?1 AND repo_id = ?2 AND (?3 IS NULL OR kind = ?3)",
        )?
        .query_map(params![tenant, repo, kind.map(|kind| kind as u8)], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    if found.is_empty() {
        return Err(Error::NotFound);
    }
    for (kind, starts) in found {
        if starts <= now.0 {
            return Err(Error::Conflict);
        }
        let kind = Kind::from_code(kind)?;
        replaced(tx, level, kind)?;
        tell(
            tx,
            Event::RetentionCalledOff,
            authority,
            level,
            kind.as_str(),
        )?;
    }
    Ok(())
}

fn tell(
    tx: &Transaction<'_>,
    event: Event,
    authority: &Authority,
    level: Level,
    detail: &str,
) -> Result<()> {
    let name: Option<String> = match level {
        Level::Repo(_, repo) => tx
            .prepare_cached("SELECT name FROM repos WHERE id = ?1")?
            .query_row([repo.as_bytes()], |r| r.get(0))
            .optional()?,
        _ => None,
    };
    let detail = name.map_or_else(|| detail.to_owned(), |name| format!("{detail} of {name}"));
    let (actor, local) = (authority.actor(), authority.host_local());
    match level.about() {
        Some(about) => local_auth::audit_about(tx, event, actor, about, local, Some(&detail)),
        None => local_auth::audit(tx, event, actor, None, local, Some(&detail)),
    }
}

pub fn waiting(conn: &Connection, level: Level) -> Result<Vec<Waiting>> {
    let (tenant, repo) = level.keys();
    conn.prepare_cached(
        "SELECT kind, retention_ms, starts_ms FROM retention_changes
         WHERE tenant_id = ?1 AND repo_id = ?2 ORDER BY kind",
    )?
    .query_map(params![tenant, repo], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?
    .map(|row| {
        let (kind, retention_ms, starts) = row?;
        Ok(Waiting {
            kind: Kind::from_code(kind)?,
            retention_ms,
            starts: UnixMillis(starts),
        })
    })
    .collect()
}

/// What a shorter time of `kind` would delete within minutes.
///
/// It is enough to look for what is older. A repository or an organization with a still shorter time of its own has nothing that
/// old. On the platform an organization with its own time for logs keeps it, while artifacts are bounded by their class,
/// which never lasts longer than the platform keeps any.
pub fn preview(
    conn: &Connection,
    d: &Deployment,
    level: Level,
    kind: Kind,
    retention_ms: Option<i64>,
    now: UnixMillis,
) -> Result<(UnixMillis, Preview)> {
    let (tenant, repo) = match level {
        Level::Platform => (None, None),
        Level::Tenant(tenant) => (Some(tenant), None),
        Level::Repo(tenant, repo) => (Some(tenant), Some(repo)),
    };
    let own = Policy {
        log_retention_ms: retention_ms,
        artifact_retention_ms: retention_ms,
        ..Policy::default()
    };
    let (logs, artifacts) = match tenant {
        Some(tenant) => retention::times(conn, d, tenant, repo, &own)?,
        None => {
            let standard = settings::Settings::default().storage.deployment(0);
            (
                retention_ms.unwrap_or(standard.log_retention_ms),
                retention_ms.unwrap_or(standard.artifact_retention_ms),
            )
        }
    };
    let before = UnixMillis(now.0 - if kind == Kind::Logs { logs } else { artifacts });
    if let Some(tenant) = tenant {
        let scope = Scope {
            tenant,
            repo,
            kind,
            before,
        };
        return Ok((before, cleanup::preview_by_age(conn, &scope)?));
    }
    let tenants = conn
        .prepare_cached(
            "SELECT t.id, t.slug FROM tenants t LEFT JOIN storage_policies p ON p.tenant_id = t.id AND p.repo_id = X''
             WHERE ?1 = 2 OR p.log_retention_ms IS NULL",
        )?
        .query_map([kind as u8], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<Vec<([u8; 16], String)>, _>>()?;
    let mut out = Preview::default();
    for (tenant, slug) in tenants {
        let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
        let one = cleanup::preview_by_age(
            conn,
            &Scope {
                tenant,
                repo: None,
                kind,
                before,
            },
        )?;
        out.pinned += one.pinned;
        if one.items == 0 {
            continue;
        }
        out.items += one.items;
        out.bytes += one.bytes;
        out.runs += one.runs;
        out.oldest = [out.oldest, one.oldest].into_iter().flatten().min();
        out.newest = out.newest.max(one.newest);
        out.repos.push((slug, one.items, one.bytes));
    }
    out.repos
        .sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    Ok((before, out))
}

type Row = (Vec<u8>, Vec<u8>, i64, Option<i64>, i64);

fn due(conn: &Connection, now: UnixMillis) -> Result<Vec<(Level, Waiting)>> {
    let rows = conn
        .prepare_cached(
            "SELECT tenant_id, repo_id, kind, retention_ms, starts_ms FROM retention_changes
             WHERE starts_ms <= ?1 ORDER BY starts_ms LIMIT 64",
        )?
        .query_map([now.0], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<std::result::Result<Vec<Row>, _>>()?;
    let read = |(tenant, repo, kind, retention_ms, starts): &Row| {
        Ok((
            Level::read(tenant, repo)?,
            Waiting {
                kind: Kind::from_code(*kind)?,
                retention_ms: *retention_ms,
                starts: UnixMillis(*starts),
            },
        ))
    };
    let mut out = Vec::new();
    for row in rows {
        match read(&row) {
            Ok(one) => out.push(one),
            Err(Error::Corrupt(_)) => skipped::note_blob("retention_changes", &row.0),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Puts in force what has waited long enough. The row goes last, so a controller that stops in between does all of it
/// again. Returns the platform's limits when they changed, for the caller to hand to its object store.
pub fn put_in_force(store: &Store, d: &Deployment, now: UnixMillis) -> Result<Option<Deployment>> {
    let mut limits = None;
    for (level, one) in store.read(|conn| due(conn, now))? {
        let d = limits.unwrap_or(*d);
        match level {
            Level::Platform => {
                limits = Some(settings::shorten(store, one.kind, one.retention_ms, now)?)
            }
            Level::Tenant(tenant) => set(store, d, tenant, None, one, now)?,
            Level::Repo(tenant, repo) => set(store, d, tenant, Some(repo), one, now)?,
        }
        store.writer().write(move |tx| {
            let (tenant, repo) = level.keys();
            tx.execute(
                "DELETE FROM retention_changes WHERE tenant_id = ?1 AND repo_id = ?2 AND kind = ?3 AND starts_ms = ?4",
                params![tenant, repo, one.kind as u8, one.starts.0],
            )?;
            Ok(())
        })?;
    }
    Ok(limits)
}

fn set(
    store: &Store,
    d: Deployment,
    tenant: TenantId,
    repo: Option<RepoId>,
    one: Waiting,
    now: UnixMillis,
) -> Result<()> {
    store.writer().write(move |tx| {
        let mut policy = retention::policy(tx, tenant, repo)?;
        match one.kind {
            Kind::Logs => policy.log_retention_ms = one.retention_ms,
            Kind::Artifacts => policy.artifact_retention_ms = one.retention_ms,
        }
        retention::write_policy(tx, tenant, repo, &policy, now)
    })?;
    retention::finish_reapply(store, &d, tenant, repo, Reapply::default())
}

/// Splits what is asked for into what holds at once and what waits: a time that gets shorter. `was` is the policy in force.
pub(crate) fn split(
    tx: &Transaction<'_>,
    authority: &Authority,
    d: &Deployment,
    (tenant, repo): (TenantId, Option<RepoId>),
    mut wanted: Policy,
    how: Shorten,
    now: UnixMillis,
) -> Result<Policy> {
    let level = Level::of(tenant, repo);
    let was = retention::policy(tx, tenant, repo)?;
    let before = retention::times(tx, d, tenant, repo, &was)?;
    let after = retention::times(tx, d, tenant, repo, &wanted)?;
    let logs = (Kind::Logs, was.log_retention_ms, after.0 < before.0);
    let artifacts = (
        Kind::Artifacts,
        was.artifact_retention_ms,
        after.1 < before.1,
    );
    for (kind, was, shorter) in [logs, artifacts] {
        let field = match kind {
            Kind::Logs => &mut wanted.log_retention_ms,
            Kind::Artifacts => &mut wanted.artifact_retention_ms,
        };
        // Saving something else beside it does not take back what waits.
        if *field == was {
            continue;
        }
        match (shorter, how) {
            (true, Shorten::Refused) => return Err(UNCONFIRMED),
            (true, Shorten::Later) => {
                wait(tx, authority, level, kind, *field, now)?;
                *field = was;
            }
            _ => replaced(tx, level, kind)?,
        }
    }
    Ok(wanted)
}
