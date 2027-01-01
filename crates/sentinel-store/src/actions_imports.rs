//! Imports of a repository's secrets from GitHub Actions. GitHub shows a value to a workflow only, so somebody who may write
//! the secrets opens an import, and one workflow run of that repository brings them. What the run has to prove is checked
//! here against the import and against the binding of the repository as it is now; that GitHub signed it, by the caller.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::{sealed::Key, secret::Secret};
use sentinel_core::{
    ActionsImportId, RepoId, TenantId, UnixMillis, UserId,
    auth::{Permissions, Principal},
};
use sentinel_protocol::redact::MIN_SECRET_BYTES;
use serde_json::json;

use crate::{
    Error, Result, auth,
    operations::{self, Action, Actor},
    secrets::{self, Binding, MAX_VALUE, Update},
};

pub const LIFETIME_MS: i64 = 60 * 60 * 1000;
/// GitHub gives a workflow up to 100 secrets of the repository and 100 of the organization. Those of an environment, up to
/// 100, are an import of their own.
pub const MAX_NAMES: usize = 200;
/// Delivered imports that no secret has its value from any more are kept as long as what became of a schedule's times.
pub const RETENTION_MS: i64 = crate::schedule::OCCURRENCE_RETENTION_MS;
/// What the branches of imports begin with.
pub const BRANCH_PREFIX: &str = "sentinel-import-";

/// Whether a ref is the branch of an import, which comes and goes with it.
pub fn is_branch(git_ref: &str) -> bool {
    git_ref
        .strip_prefix("refs/heads/")
        .and_then(|branch| branch.strip_prefix(BRANCH_PREFIX))
        .is_some_and(|rest| rest.len() == 16 && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whose tokens are accepted: of the repositories of any other server GitHub's own issuer knows nothing.
const SERVER: &str = "https://github.com";
/// As many delivered imports of a repository as are listed.
const LISTED: u32 = 10;

pub struct Opening {
    pub names: Vec<String>,
    /// Of the repository on GitHub.
    pub environment: Option<String>,
    /// The label of the machine the workflow asks for; `None` for GitHub's own.
    pub runner: Option<String>,
    pub replace: bool,
    /// Every job of the repository gets what is imported, as on GitHub.
    pub bind: bool,
}

/// Why none can be opened for a repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Its number on GitHub is not known: it is not connected through a GitHub App, or no longer.
    NotConnected,
    /// It is on a server of its own, whose tokens are not accepted.
    OtherServer,
    /// Somebody else's is open until then.
    Open { expires_ms: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    Stored,
    Replaced,
    /// The repository has one of that name, and nobody asked to replace it.
    Kept,
    /// The organization gives the repository one of that name, and nobody asked to replace it.
    KeptOrganization,
    /// Empty, too short or too long. Which of them is not said: it would tell the length of a value.
    BadValue,
}

impl Fate {
    const ALL: [Self; 5] = [
        Self::Stored,
        Self::Replaced,
        Self::Kept,
        Self::KeptOrganization,
        Self::BadValue,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Replaced => "replaced",
            Self::Kept => "kept",
            Self::KeptOrganization => "kept_organization",
            Self::BadValue => "bad_value",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|fate| fate.as_str() == text)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivered {
    pub at_ms: i64,
    /// GitHub's number of the run.
    pub run: u64,
    pub attempt: u32,
    pub names: Vec<(String, Fate)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    pub id: ActionsImportId,
    pub repo: RepoId,
    /// GitHub's number of the repository.
    pub forge_repo: u64,
    pub audience: String,
    pub branch: String,
    /// The commit that has the workflow, once it is known.
    pub commit: Option<String>,
    pub names: Vec<String>,
    pub environment: Option<String>,
    pub runner: Option<String>,
    pub replace: bool,
    pub bind: bool,
    /// The display name of who opened it.
    pub opened_by: String,
    pub opened_ms: i64,
    pub expires_ms: i64,
    pub closed_ms: Option<i64>,
    pub delivered: Option<Delivered>,
}

impl Import {
    pub fn is_open(&self, now: UnixMillis) -> bool {
        self.delivered.is_none() && self.closed_ms.is_none() && self.expires_ms > now.0
    }
}

/// What a token of GitHub says of the run that holds it.
#[derive(Clone, Copy, Debug)]
pub struct Claims<'a> {
    pub audience: &'a str,
    pub git_ref: &'a str,
    /// The commit that was pushed, and the one the workflow was read from.
    pub commit: &'a str,
    pub workflow_commit: &'a str,
    pub repository: u64,
    pub owner: u64,
    pub run: u64,
    pub attempt: u32,
}

/// GitHub's number of the repository, when a run can prove to be of it.
pub fn connected(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
) -> Result<std::result::Result<u64, Refusal>> {
    let found: Option<(i64, String)> = conn
        .prepare_cached(
            "SELECT b.forge_repo_id, a.web_url FROM source_bindings b
             JOIN installations n ON n.id = b.installation_id AND n.tenant_id = b.tenant_id
             JOIN github_apps a ON a.id = n.app_id
             WHERE b.repo_id = ?1 AND b.tenant_id = ?2 AND b.revoked = 0 AND n.account_id IS NOT NULL",
        )?
        .query_row(params![repo.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    Ok(match found {
        None => Err(Refusal::NotConnected),
        Some((_, server)) if server != SERVER => Err(Refusal::OtherServer),
        Some((forge_repo, _)) => Ok(forge_repo.cast_unsigned()),
    })
}

/// Opens an import for `repo` and ends the one that the same person had open there.
pub fn open(
    tx: &Transaction<'_>,
    principal: Principal,
    actor: Actor,
    repo: RepoId,
    opening: &Opening,
    now: UnixMillis,
) -> Result<std::result::Result<Import, Refusal>> {
    let tenant = auth::require_repo(tx, principal, repo, Permissions::WRITE_SECRETS)?;
    let fits = |text: &Option<String>, max: usize| {
        text.as_ref().is_none_or(|t| {
            (1..=max).contains(&t.len()) && !t.contains("${{") && !t.contains(char::is_control)
        })
    };
    if !fits(&opening.environment, 255) || !fits(&opening.runner, 256) {
        return Err(Error::InvalidInput("environment or runner"));
    }
    let names = &opening.names;
    let unique: std::collections::HashSet<&String> = names.iter().collect();
    // GitHub keeps names that begin so for itself: GITHUB_TOKEN is the run's own, which every job has.
    let fits = |name: &String| secrets::name_valid(name) && !name.starts_with("GITHUB_");
    if !(1..=MAX_NAMES).contains(&names.len())
        || unique.len() != names.len()
        || !names.iter().all(fits)
    {
        return Err(Error::InvalidInput("secret names"));
    }
    let forge_repo = match connected(tx, tenant, repo)? {
        Ok(forge_repo) => forge_repo,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let held: Option<([u8; 16], UserIdBytes, i64)> = tx
        .prepare_cached(
            "SELECT id, opened_by, expires_ms FROM actions_imports
             WHERE repo_id = ?1 AND delivered_ms IS NULL AND closed_ms IS NULL AND expires_ms > ?2",
        )?
        .query_row(params![repo.as_bytes(), now.0], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    if let Some((id, by, expires_ms)) = held {
        if by != *principal.user.as_bytes() {
            return Ok(Err(Refusal::Open { expires_ms }));
        }
        let details = about(tx, repo, None, None)?;
        operations::record_with(
            tx,
            tenant,
            Action::EndImport,
            id,
            actor,
            Some(&details),
            now,
        )?;
    }
    tx.prepare_cached("DELETE FROM actions_imports WHERE repo_id = ?1 AND delivered_ms IS NULL")?
        .execute([repo.as_bytes()])?;
    let id = ActionsImportId::new();
    let text = || {
        let mut out = String::with_capacity(Secret::TEXT_LEN);
        Secret::generate().expose(&mut out);
        out
    };
    let audience = format!("sentinel-{}", text());
    let branch = format!("{BRANCH_PREFIX}{}", &text()[..16]);
    tx.prepare_cached(
        "INSERT INTO actions_imports(id, tenant_id, repo_id, forge_repo_id, audience, branch, names, environment, runner,
             replaces, binds, opened_by, opened_ms, expires_ms)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?
    .execute(params![
        id.as_bytes(),
        tenant.as_bytes(),
        repo.as_bytes(),
        forge_repo.cast_signed(),
        audience,
        branch,
        json!(names).to_string(),
        opening.environment,
        opening.runner,
        opening.replace,
        opening.bind,
        principal.user.as_bytes(),
        now.0,
        now.0 + LIFETIME_MS
    ])?;
    let asked: Vec<&str> = names.iter().map(String::as_str).collect();
    let details = about(tx, repo, Some(&asked), None)?;
    let target = *id.as_bytes();
    operations::record_with(
        tx,
        tenant,
        Action::OpenImport,
        target,
        actor,
        Some(&details),
        now,
    )?;
    get(tx, principal, repo, id).map(Ok)
}

type UserIdBytes = [u8; 16];

/// What the organization's administrators read beside the import's number. The import itself goes one day.
fn about(
    conn: &Connection,
    repo: RepoId,
    names: Option<&[&str]>,
    run: Option<u64>,
) -> Result<String> {
    let repository: String = conn
        .prepare_cached("SELECT name FROM repos WHERE id = ?1")?
        .query_row([repo.as_bytes()], |r| r.get(0))?;
    let run = run.map(|run| run.to_string());
    Ok(json!({"repository": repository, "names": names, "run": run}).to_string())
}

/// Says which commit has the workflow of an open import. Only a run of that commit may deliver: the branch and the
/// audience can be read by everybody who may push to the repository, and they could push a workflow of their own.
pub fn pin(
    tx: &Transaction<'_>,
    principal: Principal,
    repo: RepoId,
    id: ActionsImportId,
    commit: &str,
    now: UnixMillis,
) -> Result<Import> {
    auth::require_repo(tx, principal, repo, Permissions::WRITE_SECRETS)?;
    if commit.len() != 40
        || !commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::InvalidInput("commit"));
    }
    let import = get(tx, principal, repo, id)?;
    // What the run brings is stored in the name of who opened the import, so nobody else says which run that is.
    let pinned = tx
        .prepare_cached(
            "UPDATE actions_imports SET commit_sha = ?3
             WHERE id = ?1 AND opened_by = ?2 AND delivered_ms IS NULL AND closed_ms IS NULL AND expires_ms > ?4",
        )?
        .execute(params![
            id.as_bytes(),
            principal.user.as_bytes(),
            commit,
            now.0
        ])?;
    match pinned {
        1 => Ok(Import {
            commit: Some(commit.to_owned()),
            ..import
        }),
        _ => Err(Error::Conflict),
    }
}

macro_rules! import_query {
    ($rest:literal) => {
        concat!(
            "SELECT i.id, i.repo_id, i.forge_repo_id, i.audience, i.branch, i.names, i.environment, i.runner, i.replaces,
                 i.binds, u.display_name, i.opened_ms, i.expires_ms, i.closed_ms, i.delivered_ms, i.forge_run_id,
                 i.forge_run_attempt, i.outcome, i.commit_sha
             FROM actions_imports i JOIN users u ON u.id = i.opened_by WHERE i.repo_id = ?1 ",
            $rest
        )
    };
}

const OPEN_SQL: &str = import_query!("AND i.delivered_ms IS NULL");
const DELIVERED_SQL: &str =
    import_query!("AND i.delivered_ms IS NOT NULL ORDER BY i.delivered_ms DESC LIMIT ?2");

fn decode(row: &rusqlite::Row<'_>) -> Result<Import> {
    let delivered_ms: Option<i64> = row.get(14)?;
    let delivered = delivered_ms
        .map(|at_ms| -> Result<Delivered> {
            let names: Vec<(String, String)> = serde_json::from_str(&row.get::<_, String>(17)?)
                .map_err(|_| Error::Corrupt("actions_imports.outcome"))?;
            Ok(Delivered {
                at_ms,
                run: row.get::<_, i64>(15)?.cast_unsigned(),
                attempt: row.get(16)?,
                names: names
                    .into_iter()
                    .map(|(name, fate)| {
                        let fate =
                            Fate::parse(&fate).ok_or(Error::Corrupt("actions_imports.outcome"))?;
                        Ok((name, fate))
                    })
                    .collect::<Result<_>>()?,
            })
        })
        .transpose()?;
    Ok(Import {
        id: ActionsImportId::from_bytes(row.get(0)?).map_err(|_| Error::Corrupt("import id"))?,
        repo: RepoId::from_bytes(row.get(1)?).map_err(|_| Error::Corrupt("repo id"))?,
        forge_repo: row.get::<_, i64>(2)?.cast_unsigned(),
        audience: row.get(3)?,
        branch: row.get(4)?,
        commit: row.get(18)?,
        names: serde_json::from_str(&row.get::<_, String>(5)?)
            .map_err(|_| Error::Corrupt("actions_imports.names"))?,
        environment: row.get(6)?,
        runner: row.get(7)?,
        replace: row.get(8)?,
        bind: row.get(9)?,
        opened_by: row.get(10)?,
        opened_ms: row.get(11)?,
        expires_ms: row.get(12)?,
        closed_ms: row.get(13)?,
        delivered,
    })
}

pub fn get(
    conn: &Connection,
    principal: Principal,
    repo: RepoId,
    id: ActionsImportId,
) -> Result<Import> {
    auth::require_repo(conn, principal, repo, Permissions::WRITE_SECRETS)?;
    conn.prepare_cached(import_query!("AND i.id = ?2"))?
        .query_row(params![repo.as_bytes(), id.as_bytes()], |row| {
            Ok(decode(row))
        })
        .optional()?
        .ok_or(Error::NotFound)?
}

/// The one that waits or was the last to end without secrets, then the newest that brought some.
pub fn list(conn: &Connection, principal: Principal, repo: RepoId) -> Result<Vec<Import>> {
    auth::require_repo(conn, principal, repo, Permissions::WRITE_SECRETS)?;
    let mut out = Vec::new();
    let mut open = conn.prepare_cached(OPEN_SQL)?;
    let mut rows = open.query([repo.as_bytes()])?;
    while let Some(row) = rows.next()? {
        out.push(decode(row)?);
    }
    let mut delivered = conn.prepare_cached(DELIVERED_SQL)?;
    let mut rows = delivered.query(params![repo.as_bytes(), LISTED])?;
    while let Some(row) = rows.next()? {
        out.push(decode(row)?);
    }
    Ok(out)
}

/// Ends an open import. One that is over stays as it is.
pub fn close(
    tx: &Transaction<'_>,
    principal: Principal,
    actor: Actor,
    repo: RepoId,
    id: ActionsImportId,
    now: UnixMillis,
) -> Result<Import> {
    let tenant = auth::require_repo(tx, principal, repo, Permissions::WRITE_SECRETS)?;
    let ended = tx
        .prepare_cached(
            "UPDATE actions_imports SET closed_ms = ?3
         WHERE id = ?1 AND repo_id = ?2 AND delivered_ms IS NULL AND closed_ms IS NULL",
        )?
        .execute(params![id.as_bytes(), repo.as_bytes(), now.0])?;
    if ended == 1 {
        let details = about(tx, repo, None, None)?;
        let target = *id.as_bytes();
        operations::record_with(
            tx,
            tenant,
            Action::EndImport,
            target,
            actor,
            Some(&details),
            now,
        )?;
    }
    get(tx, principal, repo, id)
}

/// An open import that a run may bring secrets for.
#[derive(Clone, Debug)]
pub struct Expected {
    id: ActionsImportId,
    pub tenant: TenantId,
    repo: RepoId,
    opener: UserId,
    names: Vec<String>,
    replace: bool,
    bind: bool,
}

const EXPECTED_SQL: &str =
    "SELECT i.id, i.tenant_id, i.repo_id, i.opened_by, i.names, i.replaces, i.binds
     FROM actions_imports i
     JOIN source_bindings b ON b.repo_id = i.repo_id AND b.tenant_id = i.tenant_id AND b.revoked = 0
         AND b.forge_repo_id = i.forge_repo_id
     JOIN installations n ON n.id = b.installation_id AND n.tenant_id = i.tenant_id
     JOIN github_apps a ON a.id = n.app_id AND a.web_url = ?6
     WHERE i.audience = ?1 AND i.branch = ?2 AND i.commit_sha = ?7 AND i.forge_repo_id = ?3 AND n.account_id = ?4
         AND i.delivered_ms IS NULL AND i.closed_ms IS NULL AND i.expires_ms > ?5";

/// The import these claims answer; `None` when there is none, whatever it is that does not fit. Who opened it must still
/// be allowed to write the secrets.
pub fn expected(
    conn: &Connection,
    claims: &Claims<'_>,
    now: UnixMillis,
) -> Result<Option<Expected>> {
    let Some(branch) = claims.git_ref.strip_prefix("refs/heads/") else {
        return Ok(None);
    };
    // For a push they are the same. A run that took its workflow from elsewhere is not ours.
    if claims.commit != claims.workflow_commit {
        return Ok(None);
    }
    type Row = (
        [u8; 16],
        [u8; 16],
        [u8; 16],
        UserIdBytes,
        String,
        bool,
        bool,
    );
    let row: Option<Row> = conn
        .prepare_cached(EXPECTED_SQL)?
        .query_row(
            params![
                claims.audience,
                branch,
                claims.repository.cast_signed(),
                claims.owner.cast_signed(),
                now.0,
                SERVER,
                claims.commit
            ],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((id, tenant, repo, opener, names, replace, bind)) = row else {
        return Ok(None);
    };
    let expected = Expected {
        id: ActionsImportId::from_bytes(id).map_err(|_| Error::Corrupt("import id"))?,
        tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("import tenant"))?,
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("import repo"))?,
        opener: UserId::from_bytes(opener).map_err(|_| Error::Corrupt("import opener"))?,
        names: serde_json::from_str(&names).map_err(|_| Error::Corrupt("actions_imports.names"))?,
        replace,
        bind,
    };
    let opener = Principal::new(
        expected.opener,
        Permissions::WRITE_SECRETS,
        Some(expected.tenant),
        Some(expected.repo),
    );
    match auth::require_repo(conn, opener, expected.repo, Permissions::WRITE_SECRETS) {
        Ok(_) => Ok(Some(expected)),
        Err(Error::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Stores what the run brought and uses the import up, both or neither. `None` when the claims no longer answer an open
/// import. What was not asked for is passed over, and what was asked for and did not come is told of.
pub fn deliver(
    tx: &Transaction<'_>,
    claims: &Claims<'_>,
    values: &[(&str, &[u8])],
    key: &Key,
    now: UnixMillis,
) -> Result<Option<Vec<(String, Fate)>>> {
    let Some(import) = expected(tx, claims, now)? else {
        return Ok(None);
    };
    let mut fates = Vec::with_capacity(import.names.len());
    for name in &import.names {
        let value = values.iter().find(|(given, _)| given == name);
        let fate = put_one(tx, &import, name, value.map(|(_, value)| *value), key, now)?;
        fates.push((name.clone(), fate));
    }
    let outcome: Vec<(&str, &str)> = fates
        .iter()
        .map(|(name, fate)| (name.as_str(), fate.as_str()))
        .collect();
    let used = tx
        .prepare_cached(
            "UPDATE actions_imports SET delivered_ms = ?2, forge_run_id = ?3, forge_run_attempt = ?4, outcome = ?5
             WHERE id = ?1 AND delivered_ms IS NULL AND closed_ms IS NULL",
        )?
        .execute(params![
            import.id.as_bytes(),
            now.0,
            claims.run.cast_signed(),
            claims.attempt,
            serde_json::to_string(&outcome).expect("strings serialize")
        ])?;
    if used != 1 {
        return Err(Error::Conflict);
    }
    let stored: Vec<&str> = fates
        .iter()
        .filter(|(_, fate)| matches!(fate, Fate::Stored | Fate::Replaced))
        .map(|(name, _)| name.as_str())
        .collect();
    let details = about(tx, import.repo, Some(&stored), Some(claims.run))?;
    operations::record_with(
        tx,
        import.tenant,
        Action::DeliverImport,
        *import.id.as_bytes(),
        Actor::ActionsRun(import.opener),
        Some(&details),
        now,
    )?;
    Ok(Some(fates))
}

fn put_one(
    tx: &Transaction<'_>,
    import: &Expected,
    name: &str,
    value: Option<&[u8]>,
    key: &Key,
    now: UnixMillis,
) -> Result<Fate> {
    let value = match value {
        Some(value) if (MIN_SECRET_BYTES..=MAX_VALUE).contains(&value.len()) => value,
        _ => return Ok(Fate::BadValue),
    };
    let (tenant, repo) = (import.tenant, import.repo);
    let current = match secrets::lookup(tx, tenant, Some(repo), name) {
        Ok(meta) if meta.active => meta.version,
        Ok(_) | Err(Error::NotFound) => 0,
        Err(error) => return Err(error),
    };
    if !import.replace {
        if current != 0 {
            return Ok(Fate::Kept);
        }
        if secrets::given_by_tenant(tx, tenant, repo, name)? {
            return Ok(Fate::KeptOrganization);
        }
    }
    let update = Update {
        scope: secrets::Scope::Repo(repo),
        name,
        expected: current,
        value,
    };
    let from = Some(import.id);
    let meta = secrets::put_owned(
        tx,
        import.opener,
        (tenant, Some(repo)),
        &update,
        from,
        key,
        now,
    )?;
    if import.bind {
        give(tx, import, &meta, now)?;
    }
    Ok(if current == 0 {
        Fate::Stored
    } else {
        Fate::Replaced
    })
}

/// A job that gets the organization's secret of this name gets the repository's from now on, as on GitHub. A name that no
/// job gets goes to all of them; one that only some get stays with those.
fn give(
    tx: &Transaction<'_>,
    import: &Expected,
    meta: &secrets::Metadata,
    now: UnixMillis,
) -> Result<()> {
    let bound: Vec<(String, String, [u8; 16])> = tx
        .prepare_cached(
            "SELECT job, step, secret_id FROM secret_bindings
             WHERE repo_id = ?1 AND name = ?2",
        )?
        .query_map(params![import.repo.as_bytes(), meta.name], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let all = bound
        .is_empty()
        .then(|| (String::new(), String::new(), [0; 16]));
    for (job, step, secret) in bound.into_iter().chain(all) {
        if secret == *meta.id.as_bytes() {
            continue;
        }
        let binding = Binding {
            repo: import.repo,
            job,
            step,
            name: meta.name.clone(),
            secret: meta.id,
            override_tenant: secrets::tenant_name_exists(
                tx,
                import.tenant,
                import.repo,
                &meta.name,
            )?,
        };
        secrets::bind_owned(tx, import.opener, import.tenant, &binding, now)?;
    }
    Ok(())
}

const PURGE_SQL: &str = "WITH old AS MATERIALIZED (
        SELECT i.id FROM actions_imports i WHERE i.delivered_ms <= ?1 AND NOT EXISTS(
            SELECT 1 FROM secret_versions v JOIN secrets s ON s.id = v.secret_id AND s.current_version = v.version
            WHERE v.import_id = i.id)
        ORDER BY i.delivered_ms LIMIT ?2)
    DELETE FROM actions_imports WHERE id IN (SELECT id FROM old)";

/// Removes imports that were delivered before `before`, but none that a secret has its value from: the list of secrets
/// says which run brought that.
pub fn purge(store: &crate::Store, before: UnixMillis, limit: u32) -> Result<usize> {
    store.writer().write(move |tx| {
        Ok(tx
            .prepare_cached(PURGE_SQL)?
            .execute(params![before.0, limit])?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A foreign key has SQLite look for the versions of an import that goes.
    #[test]
    fn an_import_that_goes_reads_no_version_of_others() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO actions_imports(id,tenant_id,repo_id,forge_repo_id,audience,branch,replaces,binds,opened_by,opened_ms,expires_ms)
             VALUES(zeroblob(16),zeroblob(16),zeroblob(16),1,hex(zeroblob(16)),'b',0,0,zeroblob(16),1,2);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1000)
             INSERT INTO secret_versions(secret_id,version,sealed,created_ms) SELECT zeroblob(16),i,CAST(x'01'||zeroblob(45) AS BLOB),1 FROM n;
             PRAGMA foreign_keys=ON;",
        )
        .unwrap();
        let mut stmt = conn
            .prepare("DELETE FROM actions_imports WHERE repo_id = ?1 AND delivered_ms IS NULL")
            .unwrap();
        assert_eq!(stmt.execute([[0_u8; 16]]).unwrap(), 1);
        let steps = stmt.get_status(rusqlite::StatementStatus::VmStep);
        assert!(steps < 500, "{steps} steps");
    }

    #[test]
    fn reads_of_growing_tables_use_their_index() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        for (sql, index) in [
            (OPEN_SQL, "actions_imports_open"),
            (DELIVERED_SQL, "actions_imports_delivered"),
            (EXPECTED_SQL, "sqlite_autoindex_actions_imports"),
            (PURGE_SQL, "actions_imports_old"),
        ] {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let values = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
            let plan: Vec<String> = stmt
                .query_map(rusqlite::params_from_iter(values), |r| r.get(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(plan.iter().any(|p| p.contains(index)), "{plan:?}");
            assert!(
                // "old" are the few rows that one pass takes.
                plan.iter().all(|p| {
                    (p == "SCAN old" || !p.starts_with("SCAN ")) && !p.contains("TEMP B-TREE")
                }),
                "{plan:?}"
            );
        }
    }
}
