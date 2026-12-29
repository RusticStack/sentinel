//! The data directory: backups, restoring, upgrades, the key and the stored objects.

use std::path::Path;

use sentinel_auth::sealed::{Key, KeyBackup};
use sentinel_store::{MASTER_KEY_FILE, backup};

use super::{Error, Host, Owner, fail, note, out};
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
            "pending_migrations": i.pending().collect::<Vec<_>>(),
            "newer_database": i.newer(),
            "integrity": i.integrity,
            "database_bytes": i.bytes,
            "free_bytes": report.free_bytes,
            "needed_bytes": report.needed_bytes,
            "copy": report.copy.as_ref().map(|p| p.display().to_string()),
            "sealed_values": report.sealed_values,
            "key_present": report.key_present,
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

fn same_directory(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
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
        backup::Made::ByHand,
    )
    .map_err(|error| fail(format!("backup failed: {error}")))?;
    // Only where the controller keeps its own. Another directory is whoever named it's to clean.
    let removed = if host
        .objects
        .backups()
        .is_some_and(|own| same_directory(own.target(), to))
    {
        backup::prune(to, backup::Made::ByHand, backup::KEEP_BY_HAND)
            .map_err(|error| {
                fail(format!(
                    "{} is made, but an older one was not deleted: {error}",
                    report.id
                ))
            })?
            .backups
    } else {
        Vec::new()
    };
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
            "removed": removed,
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
                    "by_hand": backup::made(&m) == backup::Made::ByHand,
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

/// What a restore reads, open.
pub struct Restoring {
    id: String,
    source: backup::Source,
    key: Option<Key>,
}

pub fn restoring(
    from: &Path,
    id: Option<&str>,
    key: Option<&Path>,
    reader: Option<&Owner>,
) -> Result<Restoring, Error> {
    if !from.is_absolute() {
        return Err(fail("--from must be an absolute path"));
    }
    let id = backup_id(from, id)?;
    let key = key
        .map(|path| {
            Key::load(path)
                .map_err(|error| fail(format!("cannot read {}: {error:?}", path.display())))
        })
        .transpose()?;
    let source = match reader {
        None => backup::Source::open(from),
        Some(owner) => {
            allow_many_files();
            let reader = backup::Reader {
                uid: owner.uid,
                gid: owner.gid,
            };
            backup::Source::open_for(from, &id, reader).map_err(|error| {
                fail(match error.raw_os_error() {
                    Some(libc::EMFILE | libc::ENFILE) => format!(
                        "{} holds more files that only root can read than can be open at once; make them readable to the owner of the data directory first",
                        from.display()
                    ),
                    _ => format!("cannot open {}: {error}", from.display()),
                })
            })?
        }
    };
    Ok(Restoring { id, source, key })
}

/// Every file of the backup that only root can read stays open until it is copied.
fn allow_many_files() {
    let most = std::fs::read_to_string("/proc/sys/fs/nr_open")
        .ok()
        .and_then(|text| text.trim().parse().ok());
    if let Some(most) = most {
        let _ = rustix::process::setrlimit(
            rustix::process::Resource::Nofile,
            rustix::process::Rlimit {
                current: Some(most),
                maximum: Some(most),
            },
        );
    }
}

pub fn restore(restoring: &Restoring, data_dir: &Path) -> Result<(), Error> {
    let Restoring { id, source, key } = restoring;
    let started = std::time::Instant::now();
    let restored = backup::restore(source, id, data_dir, key.as_ref())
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
    Ok(())
}

/// The file a key command copies the key file to, open.
pub fn key_backup(data_dir: &Path, args: &KeyArgs) -> Result<Option<KeyBackup>, Error> {
    let path = match &args.command {
        KeyCommand::Rotate { backup } => backup,
        KeyCommand::Reseal {
            retire: true,
            backup: Some(backup),
        } => backup,
        KeyCommand::Reseal { .. } => return Ok(None),
    };
    let inside = path
        .parent()
        .and_then(|dir| dir.canonicalize().ok())
        .zip(data_dir.canonicalize().ok())
        .is_some_and(|(dir, data)| dir.starts_with(data));
    if !path.is_absolute() || inside {
        return Err(fail(
            "--backup must be an absolute path outside the data directory",
        ));
    }
    KeyBackup::create(path)
        .map(Some)
        .map_err(|error| fail(format!("cannot create {}: {error:?}", path.display())))
}

fn opened_backup(host: &Host) -> Result<KeyBackup, Error> {
    host.key_backup
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
        .ok_or_else(super::elsewhere)
}

pub fn key(host: &Host, args: &KeyArgs) -> Result<(), Error> {
    match &args.command {
        KeyCommand::Reseal { retire, backup } => reseal(host, *retire, backup.as_deref()),
        KeyCommand::Rotate { backup } => {
            let path = host.data_dir.join(MASTER_KEY_FILE);
            let id = Key::rotate(&path, opened_backup(host)?)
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
    let path = host.data_dir.join(MASTER_KEY_FILE);
    let store = &host.store;
    let key = std::sync::Arc::new(
        Key::load(&path)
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
    let retired = Key::retire(&path, opened_backup(host)?)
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
