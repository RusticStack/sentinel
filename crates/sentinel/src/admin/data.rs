//! The data directory: backups, restoring, upgrades, the key and the stored objects.

use std::{
    os::unix::fs::{MetadataExt, lchown},
    path::Path,
};

use sentinel_store::{MASTER_KEY_FILE, backup};

use super::{Error, Host, fail, note, out};
use crate::cli::{KeyArgs, KeyCommand, ObjectsArgs, ObjectsCommand};

pub fn diagnostics(data_dir: &Path, integrity: bool) -> Result<(), Error> {
    let bundle = sentinel_store::bundle::collect_offline(
        data_dir,
        sentinel_core::UnixMillis::now().0,
        integrity,
    )
    .map_err(|error| fail(format!("cannot read {}: {error}", data_dir.display())))?;
    sentinel::outln!("{bundle:#}");
    Ok(())
}

pub fn upgrade_check(data_dir: &Path) -> Result<(), Error> {
    let report = sentinel_store::upgrade::preflight(data_dir)
        .map_err(|error| fail(format!("cannot inspect {}: {error}", data_dir.display())))?;
    let i = &report.inspection;
    sentinel::outln!(
        "{}",
        serde_json::json!({
            "fresh": i.fresh,
            "schema": { "database": i.database, "binary": i.binary },
            "pending_migrations": i.pending,
            "newer_database": i.newer,
            "newer_needs_schema": i.needs,
            "integrity": i.integrity,
            "database_bytes": i.bytes,
            "free_bytes": report.free_bytes,
            "needed_bytes": report.needed_bytes,
            "copy": report.copy.as_ref().map(|p| p.display().to_string()),
            "steps": report.steps.iter().map(|s| serde_json::json!({
                "migration": s.version,
                "rewrites": s.rewrites.iter().map(|r| serde_json::json!({
                    "table": r.table,
                    "rows": r.rows,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "sealed_values": report.sealed_values,
            "key_present": report.key_present,
            "tenant_defaults": {
                "tenant_quota_bytes": report.tenant_defaults.0,
                "personal_quota_bytes": report.tenant_defaults.1,
            },
            "capped_tenants": {
                "total": report.capped_total,
                "listed": report.capped.iter().map(|t| serde_json::json!({
                    "slug": t.slug,
                    "personal": t.personal,
                    "used_bytes": t.used_bytes,
                    "quota_bytes": t.quota_bytes,
                    "default_bytes": t.default_bytes,
                })).collect::<Vec<_>>(),
            },
            "worker_protocol": {
                "min": sentinel_protocol::negotiate::SUPPORTED_MIN.0,
                "max": sentinel_protocol::negotiate::SUPPORTED_MAX.0,
            },
            "workers": report.workers.iter().map(|w| serde_json::json!({
                "name": w.name,
                "protocol": w.protocol,
                "software": w.software,
                "last_seen_ms": w.last_seen_ms,
                "refused_after_upgrade": w.refused,
            })).collect::<Vec<_>>(),
            "blocking": report.blocking,
        })
    );
    if report.blocking.is_empty() {
        Ok(())
    } else {
        Err(fail(format!(
            "{} blocking finding(s)",
            report.blocking.len()
        )))
    }
}

fn backup_id(dir: &Path, id: Option<&str>) -> Result<String, Error> {
    match id {
        Some(id) => Ok(id.to_owned()),
        None => sentinel_store::backup::list(dir)
            .map_err(|error| fail(format!("cannot list backups: {error}")))?
            .pop()
            .ok_or_else(|| fail(format!("no backup in {}", dir.display()))),
    }
}

pub fn backup_create(host: &Host, to: &Path) -> Result<(), Error> {
    if !to.is_absolute() || to.starts_with(&host.data_dir) {
        return Err(fail(
            "--to must be an absolute directory outside the data directory",
        ));
    }
    let report = backup::create(
        &host.store,
        &host.objects,
        &host.data_dir,
        to,
        env!("CARGO_PKG_VERSION"),
    )
    .map_err(|error| fail(format!("backup failed: {error}")))?;
    out!(
        host,
        "{}",
        serde_json::json!({
            "id": report.id,
            "took_ms": report.took_ms,
            "metadata_bytes": report.metadata_bytes,
            "objects": report.objects,
            "objects_copied": report.objects_copied,
            "object_bytes_copied": report.object_bytes_copied,
            "objects_corrupt": report.objects_corrupt,
            "objects_missing": report.objects_missing,
            "partials_removed": report.partials_removed,
            "manifests": report.manifests,
            "log_files_copied": report.log_files_copied,
            "log_bytes_copied": report.log_bytes_copied,
            "config_files": report.config_files,
            "key_ids": report.key_ids,
            "target_open_to_others": report.target_open_to_others,
        })
    );
    if report.target_open_to_others {
        note!(
            host,
            "the backup directory is open to other accounts and holds every tenant's objects and the sealed database; restrict it to its owner (chmod 700)"
        );
    }
    if !report.objects_corrupt.is_empty() || !report.objects_missing.is_empty() {
        return Err(fail(
            "some objects were missing or failed their digest and were not backed up; run admin objects verify",
        ));
    }
    Ok(())
}

pub fn backup_list(dir: &Path) -> Result<(), Error> {
    let ids = backup::list(dir).map_err(|error| fail(format!("cannot list backups: {error}")))?;
    for id in ids {
        if let Ok(m) = backup::manifest(dir, &id) {
            sentinel::outln!(
                "{}",
                serde_json::json!({
                    "id": id,
                    "schema": m["schema"],
                    "version": m["version"],
                    "started_ms": m["started_ms"],
                    "took_ms": m["took_ms"],
                    "metadata_bytes": m["metadata"]["bytes"],
                    "objects": m["objects"]["rows"],
                    "key_ids": m["key"]["key_ids"],
                })
            );
        }
    }
    Ok(())
}

pub fn backup_verify(dir: &Path, id: Option<&str>) -> Result<(), Error> {
    let id = backup_id(dir, id)?;
    let check =
        backup::verify(dir, &id).map_err(|error| fail(format!("cannot verify {id}: {error}")))?;
    sentinel::outln!(
        "{}",
        serde_json::json!({
            "id": id,
            "ok": check.ok(),
            "integrity": check.integrity,
            "metadata_matches": check.metadata_matches,
            "objects_checked": check.objects_checked,
            "manifests_checked": check.manifests_checked,
            "config_checked": check.config_checked,
            "missing": check.missing,
            "corrupt": check.corrupt,
        })
    );
    if !check.ok() {
        return Err(fail(format!("backup {id} failed verification")));
    }
    Ok(())
}

pub fn restore(
    from: &Path,
    id: Option<&str>,
    key: Option<&Path>,
    data_dir: &Path,
) -> Result<(), Error> {
    if !data_dir.is_absolute() || !from.is_absolute() {
        return Err(fail("--from and --data-dir must be absolute paths"));
    }
    let id = backup_id(from, id)?;
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let owner = std::fs::metadata(data_dir)
        .ok()
        .filter(|owner| owner.uid() != 0 && unsafe { libc::geteuid() } == 0);
    let started = std::time::Instant::now();
    let restored = sentinel_store::backup::restore(from, &id, data_dir, key)
        .map_err(|error| fail(format!("cannot restore {id}: {error}")))?;
    let copied = started.elapsed();
    let store = super::open(data_dir, false)?;
    let objects = sentinel_store::objects::Objects::open(data_dir)
        .map_err(|error| fail(format!("cannot open the object store: {error}")))?;
    let recovery = store
        .read(|c| objects.recover(c))
        .map_err(|error| fail(format!("recovery failed: {error}")))?;
    sentinel::outln!(
        "{}",
        serde_json::json!({
            "id": id,
            "data_dir": data_dir.display().to_string(),
            "objects": restored.objects,
            "manifests": restored.manifests,
            "log_files": restored.log_files,
            "config_files": restored.config_files,
            "key_checked": restored.key_checked,
            "objects_unavailable": restored.objects_unavailable,
            "data_dir_open_to_others": restored.data_dir_open_to_others,
            "copy_ms": copied.as_millis() as u64,
            "total_ms": started.elapsed().as_millis() as u64,
            "recovery": {
                "orphans": recovery.orphans.len(),
                "corrupt": recovery.corrupt.len(),
                "missing": recovery.missing.len(),
            },
        })
    );
    if restored.data_dir_open_to_others {
        eprintln!(
            "the data directory is open to other accounts; restrict it to its owner (chmod 700) before starting the controller"
        );
    }
    if !restored.objects_unavailable.is_empty() {
        eprintln!(
            "{} objects were already missing or corrupt when the backup was taken and are not restored; recovery names them",
            restored.objects_unavailable.len()
        );
    }
    drop(store);
    if let Some(owner) = owner {
        hand_over(data_dir, owner.uid(), owner.gid()).map_err(|error| {
            fail(format!(
                "restored, but {} cannot be given back to its owner: {error}",
                data_dir.display()
            ))
        })?;
    }
    Ok(())
}

/// Gives what root restored to the account that owned the empty directory.
fn hand_over(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    if std::fs::symlink_metadata(path)?.is_dir() {
        for entry in std::fs::read_dir(path)? {
            hand_over(&entry?.path(), uid, gid)?;
        }
    }
    lchown(path, Some(uid), Some(gid))
}

pub fn key(host: &Host, args: &KeyArgs) -> Result<(), Error> {
    match &args.command {
        KeyCommand::Reseal { retire, backup } => reseal(host, *retire, backup.as_deref()),
        KeyCommand::Rotate { backup } => {
            if !backup.is_absolute() {
                return Err(fail("--backup must be an absolute path"));
            }
            let path = host.data_dir.join(MASTER_KEY_FILE);
            let id = sentinel_auth::sealed::Key::rotate(&path, backup)
                .map_err(|error| fail(format!("cannot rotate the key: {error:?}")))?;
            note!(
                host,
                "activated key {id}; retain {} and the pre-rotation backup {} with their matching database snapshots",
                path.display(),
                backup.display()
            );
            Ok(())
        }
    }
}

fn reseal(host: &Host, retire: bool, backup: Option<&Path>) -> Result<(), Error> {
    if backup.is_some_and(|b| !b.is_absolute()) {
        return Err(fail("--backup must be an absolute path"));
    }
    let path = host.data_dir.join(MASTER_KEY_FILE);
    let store = &host.store;
    let key = std::sync::Arc::new(
        sentinel_auth::sealed::Key::load(&path)
            .map_err(|error| fail(format!("cannot load {}: {error:?}", path.display())))?,
    );
    let progress = sentinel_store::reseal::reseal_all(store, std::sync::Arc::clone(&key)).map_err(
        |error| {
            fail(format!(
                "reseal stopped ({error}); values already moved stay moved, rerun to continue"
            ))
        },
    )?;
    note!(
        host,
        "resealed {} of {} sealed values under key {}",
        progress.resealed,
        progress.examined,
        key.active_id()
    );
    if !retire {
        return Ok(());
    }
    let backup = backup.ok_or_else(|| fail("--retire needs --backup"))?;
    let stale = store
        .read(|conn| sentinel_store::reseal::stale(conn, &key))
        .map_err(|error| fail(format!("cannot check sealed values: {error}")))?;
    if stale != 0 {
        return Err(fail(format!(
            "{stale} sealed values still need an older key; nothing was retired"
        )));
    }
    let retired = sentinel_auth::sealed::Key::retire(&path, backup)
        .map_err(|error| fail(format!("cannot retire keys: {error:?}")))?;
    if retired == 0 {
        note!(host, "only the active key remains; nothing to retire");
    } else {
        note!(
            host,
            "retired {retired} keys; {} now holds key {} only, and {} holds the file as it was",
            path.display(),
            key.active_id(),
            backup.display()
        );
    }
    Ok(())
}

pub fn objects(host: &Host, args: &ObjectsArgs) -> Result<(), Error> {
    let (store, objects) = (&host.store, &host.objects);
    match args.command {
        ObjectsCommand::Verify => {
            let corrupt = store
                .read(|conn| objects.verify(conn))
                .map_err(|error| fail(format!("verification failed: {error}")))?;
            out!(
                host,
                "{}",
                serde_json::json!({
                    "corrupt": corrupt
                        .iter()
                        .map(|c| serde_json::json!({
                            "tenant": c.tenant.to_string(),
                            "digest": c.digest.to_string(),
                            "path": c.path.display().to_string(),
                        }))
                        .collect::<Vec<_>>(),
                })
            );
        }
    }
    Ok(())
}
