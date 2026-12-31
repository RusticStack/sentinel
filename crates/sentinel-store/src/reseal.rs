//! A revoked secret version holds no ciphertext, so every statement here passes it over.
//! Each row's context is derived from its own columns, exactly as the writer that sealed it derived it.
//!
//! A new sealed column belongs in `key_ids`, `stale` and `reseal_all`: retiring the old keys loses every value that
//! `stale` does not count. It belongs in `sealed_rows_exist` and `verify_key` too, which keep a controller
//! from starting with the wrong key file, unless its values may be lost, as queued mail and the tokens of jobs may.

use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, params};
use sentinel_auth::sealed::{Key, key_id, secret_context};
use sentinel_core::{GithubAppId, MailId, RepoId, TenantId, UserId};

use crate::{Error, Result, Store};

pub const BATCH: u32 = 256;

pub fn sealed_rows_exist(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM secret_versions WHERE revoked=0) OR EXISTS(SELECT 1 FROM mfa_totp)
             OR EXISTS(SELECT 1 FROM source_bindings WHERE credential!=x'') OR EXISTS(SELECT 1 FROM github_apps WHERE removed_ms IS NULL)
             OR EXISTS(SELECT 1 FROM windows_key)",
        [],
        |r| r.get(0),
    )?)
}

pub fn key_ids(conn: &Connection) -> Result<std::collections::BTreeSet<u32>> {
    let mut ids = std::collections::BTreeSet::new();
    for sql in [
        "SELECT sealed FROM secret_versions WHERE revoked=0",
        "SELECT sealed_seed FROM mfa_totp",
        "SELECT credential FROM source_bindings WHERE credential!=x''",
        "SELECT sealed_key FROM github_apps",
        "SELECT sealed_client_secret FROM github_apps",
        "SELECT sealed_webhook_secret FROM github_apps",
        "SELECT body FROM mail_outbox WHERE state = 0",
        "SELECT sealed FROM job_tokens",
        "SELECT sealed FROM windows_key",
    ] {
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if let Some(id) = row
                .get::<_, Option<Vec<u8>>>(0)?
                .as_deref()
                .and_then(key_id)
            {
                ids.insert(id);
            }
        }
    }
    Ok(ids)
}

/// Opens the newest value of each table. An old one would also open with a key file from before the last rotation.
///
/// A GitHub App that does not open stops only its organization, so it says the key is the wrong one only when nothing
/// else opens either.
pub fn verify_key(conn: &Connection, key: &Key) -> Result<()> {
    let mut proven = false;
    let secret: Option<Row> = conn
        .query_row(
            "SELECT v.secret_id,v.version,v.sealed,s.tenant_id,s.scope_repo_id,s.name
             FROM secret_versions v JOIN secrets s ON s.id=v.secret_id
             WHERE v.revoked=0 ORDER BY v.created_ms DESC LIMIT 1",
            [],
            secret_row,
        )
        .optional()?;
    if let Some(row) = secret {
        opens(key, &secret_row_context(&row)?, &row.2, "secret_versions")?;
        proven = true;
    }
    let seed: Option<([u8; 16], Vec<u8>)> = conn
        .query_row(
            "SELECT user_id,sealed_seed FROM mfa_totp ORDER BY created_ms DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((user, sealed)) = seed {
        let user = UserId::from_bytes(user).map_err(|_| Error::Corrupt("mfa_totp.user_id"))?;
        opens(key, &crate::mfa::context(user), &sealed, "mfa_totp")?;
        proven = true;
    }
    let source: Option<SourceRow> = conn
        .query_row(
            "SELECT repo_id,tenant_id,version,credential FROM source_bindings
             WHERE credential!=x'' ORDER BY updated_ms DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    if let Some(row) = source {
        let context = source_context(row.0, row.1, row.2)?;
        opens(key, &context, &row.3, "source_bindings")?;
        proven = true;
    }
    if let Some((edition, sealed)) = crate::windows_key::row(conn)? {
        opens(
            key,
            &crate::windows_key::context(&edition),
            &sealed,
            "windows_key",
        )?;
        proven = true;
    }
    let apps = github_app_rows(conn)?;
    let opened = apps.iter().any(|app| {
        app.columns().any(|(column, sealed)| {
            let context = crate::github_app::context(column, app.id, app.app_id);
            opens(key, &context, sealed, "github_apps").is_ok()
        })
    });
    if proven || opened || apps.is_empty() {
        Ok(())
    } else {
        Err(Error::Corrupt("github_apps"))
    }
}

struct GithubAppRow {
    id: GithubAppId,
    app_id: u64,
    key: Vec<u8>,
    client_secret: Option<Vec<u8>>,
    webhook_secret: Option<Vec<u8>>,
}

impl GithubAppRow {
    fn columns(&self) -> impl Iterator<Item = (&'static str, &[u8])> {
        use crate::github_app::{CLIENT_SECRET_COLUMN, KEY_COLUMN, WEBHOOK_SECRET_COLUMN};
        [
            (KEY_COLUMN, Some(self.key.as_slice())),
            (CLIENT_SECRET_COLUMN, self.client_secret.as_deref()),
            (WEBHOOK_SECRET_COLUMN, self.webhook_secret.as_deref()),
        ]
        .into_iter()
        .filter_map(|(column, sealed)| sealed.map(|s| (column, s)))
    }
}

fn github_app_rows(conn: &Connection) -> Result<Vec<GithubAppRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, app_id, sealed_key, sealed_client_secret, sealed_webhook_secret
         FROM github_apps WHERE removed_ms IS NULL ORDER BY id",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(GithubAppRow {
            id: GithubAppId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("github_apps.id"))?,
            app_id: r.get::<_, i64>(1)? as u64,
            key: r.get(2)?,
            client_secret: r.get(3)?,
            webhook_secret: r.get(4)?,
        });
    }
    Ok(out)
}

/// There are as many Apps as organizations at most, so they move in one transaction.
fn reseal_github_apps(tx: &rusqlite::Transaction<'_>, key: &Key) -> Result<Progress> {
    use crate::github_app::{CLIENT_SECRET_COLUMN, KEY_COLUMN, WEBHOOK_SECRET_COLUMN};
    let mut step = Progress::default();
    for row in github_app_rows(tx)? {
        let mut fresh: [Option<Vec<u8>>; 3] = [None, None, None];
        for (column, sealed) in row.columns() {
            step.examined += 1;
            let slot = match column {
                KEY_COLUMN => 0,
                CLIENT_SECRET_COLUMN => 1,
                WEBHOOK_SECRET_COLUMN => 2,
                _ => unreachable!("a column the row names"),
            };
            let context = crate::github_app::context(column, row.id, row.app_id);
            match key.reseal(&context, sealed) {
                Ok(moved) => fresh[slot] = moved,
                Err(_) => crate::skipped::note_blob("github_apps", row.id.as_bytes()),
            }
        }
        let moved = fresh.iter().flatten().count() as u64;
        if moved > 0 {
            let [new_key, new_client, new_hook] = fresh;
            tx.execute(
                "UPDATE github_apps SET sealed_key = COALESCE(?2, sealed_key),
                     sealed_client_secret = COALESCE(?3, sealed_client_secret),
                     sealed_webhook_secret = COALESCE(?4, sealed_webhook_secret)
                 WHERE id = ?1",
                params![row.id.as_bytes(), new_key, new_client, new_hook],
            )?;
        }
        step.resealed += moved;
    }
    Ok(step)
}

fn reseal_windows_key(tx: &rusqlite::Transaction<'_>, key: &Key) -> Result<Progress> {
    let Some((edition, sealed)) = crate::windows_key::row(tx)? else {
        return Ok(Progress::default());
    };
    let fresh = key
        .reseal(&crate::windows_key::context(&edition), &sealed)
        .map_err(|_| Error::Corrupt("windows_key.sealed"))?;
    if let Some(fresh) = &fresh {
        tx.execute("UPDATE windows_key SET sealed = ?1", [fresh])?;
    }
    Ok(Progress {
        examined: 1,
        resealed: u64::from(fresh.is_some()),
    })
}

fn opens(key: &Key, context: &[u8], sealed: &[u8], what: &'static str) -> Result<()> {
    let mut plain = key
        .open(context, sealed)
        .map_err(|_| Error::Corrupt(what))?;
    plain.fill(0);
    core::hint::black_box(&mut plain);
    Ok(())
}

/// Sealed values that still need a key other than the active one.
pub fn stale(conn: &Connection, key: &Key) -> Result<u64> {
    let active = key.active_id().to_be_bytes();
    let count = |sql: &str| -> Result<u64> {
        Ok(conn.query_row(sql, [active.as_slice()], |r| r.get::<_, i64>(0))? as u64)
    };
    Ok(count(
        "SELECT count(*) FROM secret_versions
         WHERE revoked=0 AND (substr(sealed,2,4)!=?1)",
    )? + count(
        "SELECT count(*) FROM mfa_totp
         WHERE substr(sealed_seed,2,4)!=?1",
    )? + count(
        "SELECT count(*) FROM source_bindings
         WHERE credential!=x'' AND substr(credential,2,4)!=?1",
    )? + count(
        "SELECT COALESCE(SUM((substr(sealed_key,2,4)!=?1)
              + COALESCE(substr(sealed_client_secret,2,4)!=?1, 0)
              + COALESCE(substr(sealed_webhook_secret,2,4)!=?1, 0)), 0)
         FROM github_apps WHERE removed_ms IS NULL",
    )? + count(
        "SELECT count(*) FROM mail_outbox
         WHERE state = 0 AND (substr(body,2,4)!=?1)",
    )? + count("SELECT count(*) FROM job_tokens WHERE substr(sealed,2,4)!=?1")?
        + count("SELECT count(*) FROM windows_key WHERE substr(sealed,2,4)!=?1")?)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub examined: u64,
    pub resealed: u64,
}

/// Resumable: rows already on the active key are skipped without decrypting.
/// A row that does not open stops the run, since retiring its key would lose it. A GitHub App that does not is passed
/// over: its values are lost already, and [`stale`] keeps counting them until the App is replaced or removed.
pub fn reseal_all(store: &Store, key: Arc<Key>) -> Result<Progress> {
    let mut progress = Progress::default();
    in_batches(
        store,
        &key,
        ([0u8; 16], 0i64),
        reseal_secrets,
        &mut progress,
    )?;
    in_batches(store, &key, [0u8; 16], reseal_seeds, &mut progress)?;
    in_batches(store, &key, [0u8; 16], reseal_sources, &mut progress)?;
    in_batches(store, &key, [0u8; 16], reseal_mail, &mut progress)?;
    in_batches(store, &key, 0i64, reseal_job_tokens, &mut progress)?;
    let step = store.writer().write(move |tx| {
        let apps = reseal_github_apps(tx, &key)?;
        let windows = reseal_windows_key(tx, &key)?;
        Ok(Progress {
            examined: apps.examined + windows.examined,
            resealed: apps.resealed + windows.resealed,
        })
    })?;
    progress.examined += step.examined;
    progress.resealed += step.resealed;
    Ok(progress)
}

/// One writer transaction per batch, so the writer is never held for a whole table.
fn in_batches<C: Send + 'static>(
    store: &Store,
    key: &Arc<Key>,
    mut after: C,
    batch: fn(&rusqlite::Transaction<'_>, &Key, C) -> Result<Step<C>>,
    progress: &mut Progress,
) -> Result<()> {
    loop {
        let key = Arc::clone(key);
        let (step, next) = store.writer().write(move |tx| batch(tx, &key, after))?;
        progress.examined += step.examined;
        progress.resealed += step.resealed;
        match next {
            Some(cursor) => after = cursor,
            None => return Ok(()),
        }
    }
}

type Row = ([u8; 16], i64, Vec<u8>, [u8; 16], Option<[u8; 16]>, String);
type SourceRow = ([u8; 16], [u8; 16], i64, Vec<u8>);

fn secret_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
    ))
}

fn secret_row_context(row: &Row) -> Result<Vec<u8>> {
    let version = u64::try_from(row.1).map_err(|_| Error::Corrupt("secret version"))?;
    Ok(secret_context(&row.3, row.4.as_ref(), &row.5, version))
}

fn source_context(repo: [u8; 16], tenant: [u8; 16], version: i64) -> Result<[u8; 48]> {
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("source repo"))?;
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("source tenant"))?;
    let version = u64::try_from(version).map_err(|_| Error::Corrupt("source version"))?;
    Ok(crate::sources::context(tenant, repo, version))
}

fn current(key: &Key, sealed: &[u8]) -> bool {
    key_id(sealed) == Some(key.active_id())
}

type Step<C> = (Progress, Option<C>);

fn reseal_secrets(
    tx: &rusqlite::Transaction<'_>,
    key: &Key,
    after: ([u8; 16], i64),
) -> Result<Step<([u8; 16], i64)>> {
    let rows = tx
        .prepare_cached(
            "SELECT v.secret_id,v.version,v.sealed,s.tenant_id,s.scope_repo_id,s.name
             FROM secret_versions v JOIN secrets s ON s.id=v.secret_id
             WHERE (v.secret_id,v.version)>(?1,?2) AND v.revoked=0 ORDER BY v.secret_id,v.version LIMIT ?3",
        )?
        .query_map(params![after.0, after.1, BATCH], secret_row)?
        .collect::<rusqlite::Result<Vec<Row>>>()?;
    let mut step = Progress::default();
    for row in &rows {
        step.examined += 1;
        if current(key, &row.2) {
            continue;
        }
        let fresh = key
            .reseal(&secret_row_context(row)?, &row.2)
            .map_err(|_| Error::Corrupt("sealed secret"))?;
        if let Some(fresh) = fresh {
            tx.prepare_cached(
                "UPDATE secret_versions SET sealed=?3 WHERE secret_id=?1 AND version=?2 AND sealed=?4",
            )?
            .execute(params![row.0, row.1, fresh, row.2])?;
            step.resealed += 1;
        }
    }
    let next = (rows.len() == BATCH as usize).then(|| {
        let last = rows.last().expect("a full batch");
        (last.0, last.1)
    });
    Ok((step, next))
}

fn reseal_seeds(
    tx: &rusqlite::Transaction<'_>,
    key: &Key,
    after: [u8; 16],
) -> Result<Step<[u8; 16]>> {
    let rows = tx
        .prepare_cached(
            "SELECT user_id,sealed_seed FROM mfa_totp WHERE user_id>?1 ORDER BY user_id LIMIT ?2",
        )?
        .query_map(params![after, BATCH], |r| {
            Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut step = Progress::default();
    for (user, sealed) in &rows {
        step.examined += 1;
        if current(key, sealed) {
            continue;
        }
        let id = UserId::from_bytes(*user).map_err(|_| Error::Corrupt("mfa_totp.user_id"))?;
        let fresh = key
            .reseal(&crate::mfa::context(id), sealed)
            .map_err(|_| Error::Corrupt("mfa_totp.sealed_seed"))?;
        if let Some(fresh) = fresh {
            tx.prepare_cached(
                "UPDATE mfa_totp SET sealed_seed=?2 WHERE user_id=?1 AND sealed_seed=?3",
            )?
            .execute(params![user, fresh, sealed])?;
            step.resealed += 1;
        }
    }
    let next = (rows.len() == BATCH as usize).then(|| rows.last().expect("a full batch").0);
    Ok((step, next))
}

fn reseal_sources(
    tx: &rusqlite::Transaction<'_>,
    key: &Key,
    after: [u8; 16],
) -> Result<Step<[u8; 16]>> {
    let rows = tx
        .prepare_cached(
            "SELECT repo_id,tenant_id,version,credential FROM source_bindings
             WHERE repo_id>?1 AND credential!=x'' ORDER BY repo_id LIMIT ?2",
        )?
        .query_map(params![after, BATCH], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<Vec<SourceRow>>>()?;
    let mut step = Progress::default();
    for (repo, tenant, version, sealed) in &rows {
        step.examined += 1;
        if current(key, sealed) {
            continue;
        }
        let fresh = key
            .reseal(&source_context(*repo, *tenant, *version)?, sealed)
            .map_err(|_| Error::Corrupt("source_bindings.credential"))?;
        if let Some(fresh) = fresh {
            tx.prepare_cached(
                "UPDATE source_bindings SET credential=?2 WHERE repo_id=?1 AND credential=?3",
            )?
            .execute(params![repo, fresh, sealed])?;
            step.resealed += 1;
        }
    }
    let next = (rows.len() == BATCH as usize).then(|| rows.last().expect("a full batch").0);
    Ok((step, next))
}

/// Undelivered messages: a settled one has no body left.
fn reseal_mail(
    tx: &rusqlite::Transaction<'_>,
    key: &Key,
    after: [u8; 16],
) -> Result<Step<[u8; 16]>> {
    let rows = tx
        .prepare_cached(
            "SELECT id,body FROM mail_outbox WHERE state=0 AND id>?1 ORDER BY id LIMIT ?2",
        )?
        .query_map(params![after, BATCH], |r| {
            Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut step = Progress::default();
    for (id, sealed) in &rows {
        step.examined += 1;
        if current(key, sealed) {
            continue;
        }
        let mail = MailId::from_bytes(*id).map_err(|_| Error::Corrupt("mail_outbox.id"))?;
        let fresh = key
            .reseal(&crate::email::sealing_context(&mail), sealed)
            .map_err(|_| Error::Corrupt("mail_outbox.body"))?;
        if let Some(fresh) = fresh {
            tx.prepare_cached("UPDATE mail_outbox SET body=?2 WHERE id=?1 AND body=?3")?
                .execute(params![id, fresh, sealed])?;
            step.resealed += 1;
        }
    }
    let next = (rows.len() == BATCH as usize).then(|| rows.last().expect("a full batch").0);
    Ok((step, next))
}

/// One that does not open is passed over: GitHub ends it within the hour, and its row goes with it.
fn reseal_job_tokens(tx: &rusqlite::Transaction<'_>, key: &Key, after: i64) -> Result<Step<i64>> {
    let rows = tx
        .prepare_cached(
            "SELECT seq,attempt_id,app_id,sealed FROM job_tokens WHERE seq>?1 ORDER BY seq LIMIT ?2",
        )?
        .query_map(params![after, BATCH], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<Vec<(i64, [u8; 16], [u8; 16], Vec<u8>)>>>()?;
    let mut step = Progress::default();
    for (seq, attempt, app, sealed) in &rows {
        step.examined += 1;
        if current(key, sealed) {
            continue;
        }
        if let Ok(Some(fresh)) = key.reseal(&crate::job_tokens::context(attempt, app), sealed) {
            tx.prepare_cached("UPDATE job_tokens SET sealed=?2 WHERE seq=?1")?
                .execute(params![seq, fresh])?;
            step.resealed += 1;
        }
    }
    let next = (rows.len() == BATCH as usize).then(|| rows.last().expect("a full batch").0);
    Ok((step, next))
}
