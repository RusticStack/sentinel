//! What takes the room on the controller, and deleting logs and artifacts before their time.

use sentinel_core::{CleanupId, UnixMillis};
use sentinel_store::{
    Error as StoreError, classes,
    cleanup::{self, Asker, Kind, Scope},
    lookup, registration, retention,
};

use super::{Error, Host, duration_ms, fail, note, out};
use crate::cli::{CleanKind, StorageArgs, StorageCommand};

/// Organizations that `usage` prints.
const LISTED: usize = 200;
const HERE: Asker = Asker {
    user: None,
    platform: true,
};

pub fn storage(host: &Host, args: &StorageArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        StorageCommand::Usage { tenant } => usage(host, tenant.as_deref()),
        StorageCommand::Clean {
            tenant,
            repo,
            kind,
            older_than,
            confirm,
        } => {
            let age = duration_ms(older_than, retention::MAX_RETENTION_MS)?;
            if age < cleanup::MIN_AGE_MS {
                return Err(fail("--older-than is at least 1d: what is younger stays"));
            }
            let kind = match kind {
                CleanKind::Logs => Kind::Logs,
                CleanKind::Artifacts => Kind::Artifacts,
            };
            let before = UnixMillis(now.0 - age);
            let scope = host
                .store
                .read(|c| {
                    let id = lookup::tenant_by_slug_any(c, tenant)?;
                    let repo = repo
                        .as_deref()
                        .map(|name| lookup::repo_by_name(c, id, name))
                        .transpose()?;
                    Ok(Scope {
                        tenant: id,
                        repo,
                        kind,
                        before,
                    })
                })
                .map_err(unknown)?;
            clean(
                host,
                &scope,
                repo.as_deref().unwrap_or(tenant),
                confirm.as_deref(),
                now,
            )
        }
        StorageCommand::CallOff { tenant, id } => {
            let id: CleanupId = id
                .parse()
                .map_err(|_| fail("expected the cln_ identifier that clean printed"))?;
            let tenant = host
                .store
                .read(|c| lookup::tenant_by_slug_any(c, tenant))
                .map_err(unknown)?;
            host.store
                .writer()
                .write(move |tx| cleanup::call_off(tx, HERE, tenant, id, now))
                .map_err(|error| match error {
                    StoreError::Conflict => fail("it has ended already"),
                    other => unknown(other),
                })?;
            note!(host, "called off; what it had deleted by now is gone");
            Ok(())
        }
    }
}

fn unknown(error: StoreError) -> Error {
    match error {
        StoreError::NotFound => fail("there is nothing of that name"),
        other => fail(format!("cannot do that: {other}")),
    }
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / f64::from(1 << 20))
}

fn usage(host: &Host, tenant: Option<&str>) -> Result<(), Error> {
    if let Some(slug) = tenant {
        let mut repos = host
            .store
            .read(|c| retention::repos(c, lookup::tenant_by_slug_any(c, slug)?))
            .map_err(unknown)?;
        repos.sort_by_key(|r| std::cmp::Reverse(r.usage.total()));
        for r in repos {
            out!(
                host,
                "{}: logs {}, artifacts {}",
                r.name,
                mib(r.usage.log_bytes),
                mib(r.usage.artifact_bytes)
            );
        }
        return Ok(());
    }
    let (tenants, all) = host
        .store
        .read(|c| classes::by_tenant(c, LISTED))
        .map_err(unknown)?;
    for t in &tenants {
        out!(
            host,
            "{}: logs {}, artifacts {}, shared cache {}",
            t.slug,
            mib(t.classes.logs),
            mib(t.classes.artifacts + t.classes.uploads),
            mib(t.classes.remote_cache)
        );
    }
    if all > tenants.len() as u64 {
        note!(host, "and {} smaller ones", all - tenants.len() as u64);
    }
    out!(host, "database: {}", mib(host.store.metadata_bytes()));
    Ok(())
}

fn clean(
    host: &Host,
    scope: &Scope,
    name: &str,
    confirm: Option<&str>,
    now: UnixMillis,
) -> Result<(), Error> {
    let found = host
        .store
        .read(|c| cleanup::preview(c, scope))
        .map_err(unknown)?;
    let kind = scope.kind.as_str();
    out!(
        host,
        "{} {kind} of {} runs, {}{}",
        found.items,
        found.runs,
        if scope.kind == Kind::Artifacts {
            "up to "
        } else {
            ""
        },
        mib(found.bytes)
    );
    for (repo, items, bytes) in &found.repos {
        out!(host, "  {repo}: {items}, {}", mib(*bytes));
    }
    if found.pinned > 0 {
        out!(host, "{} stay because something is pinned", found.pinned);
    }
    if found.items == 0 {
        return Ok(());
    }
    if confirm != Some(name) {
        return Err(fail(format!(
            "nothing was deleted; to delete them for good, run this again with --confirm {name}"
        )));
    }
    let scope = *scope;
    let id = host
        .store
        .writer()
        .write(move |tx| {
            cleanup::request(tx, &registration::Authority::HostLocal, HERE, &scope, now)
        })
        .map_err(|error| match error {
            StoreError::Conflict => {
                fail("this organization has too many clean-ups that have not ended")
            }
            other => unknown(other),
        })?;
    out!(host, "{id}");
    note!(
        host,
        "a running controller deletes them in {} minutes; until then `storage call-off` stops it{}",
        cleanup::DELAY_MS / 60_000,
        if scope.kind == Kind::Artifacts {
            "; their space comes free a day later"
        } else {
            ""
        }
    );
    Ok(())
}
