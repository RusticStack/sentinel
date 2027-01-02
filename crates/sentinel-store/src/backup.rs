//! Objects and manifests are immutable. The object files the snapshot names are pinned before the maintenance lock is released,
//! so no named file can be reclaimed mid-backup while long checksums and copies run outside that lock.
//! ```text
//! <target>/objects/…              committed objects, content-addressed (shared)
//! <target>/manifests/…            manifest versions, immutable (shared)
//! <target>/logs/…                 attempt logs, mirrored incrementally (shared)
//! <target>/<id>/metadata.sqlite   the database at one instant
//! <target>/<id>/config/…          the controller's own files (never the key)
//! <target>/<id>/backup.json       what it holds, with checksums
//! ```

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use rusqlite::{Connection, OpenFlags};
use sentinel_auth::sealed::Key;
use sentinel_core::{AttemptId, TenantId, UnixMillis};
use serde_json::{Value, json};

use crate::{
    Error, Result, Store,
    objects::{Digest, Objects, manifest_relpath, object_relpath, sync_dir},
};

mod source;

#[cfg(target_os = "linux")]
pub use source::Reader;
pub use source::Source;

pub const FORMAT: &str = "sentinel.backup/1";
const METADATA: &str = "metadata.sqlite";
const MANIFEST: &str = "backup.json";
/// The database while the rest of a restore is on its way.
const STAGED: &str = "metadata.sqlite.restoring";
const CONFIG_DIR: &str = "config";
pub const CONFIG_FILES: &[&str] = &["controller.crt", "controller.key"];
const CHUNK: usize = 1 << 20;
/// Object rows read from the snapshot before their files are copied, so a large tenant's rows are never all in memory.
const OBJECT_BATCH: usize = 4_096;
const COPY_WORKERS: usize = 4;
/// How many copied objects, or bytes of them, wait for one sync and then for their names. A backup that is cut short
/// loses this much of its progress.
const PLACED_AT_ONCE: (usize, u64) = (4 * OBJECT_BATCH, 4 << 30);

fn io(context: &str, error: std::io::Error) -> Error {
    Error::Io(std::io::Error::new(
        error.kind(),
        format!("{context}: {error}"),
    ))
}

/// Directories this module creates are owner-only, as the live data directory is: they hold every tenant's objects and the sealed database.
fn private_dir_all(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)
}

/// Files this module creates are owner-only from the first byte, so the key files are never readable between a copy and a chmod.
fn private_file() -> OpenOptions {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// A directory that already existed keeps its mode, so the caller is told when others can open it.
#[cfg(unix)]
fn open_to_others(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(dir).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
}

#[cfg(not(unix))]
fn open_to_others(_dir: &Path) -> bool {
    false
}

fn note_dirs(dirty: &mut BTreeSet<PathBuf>, from: &Path, root: &Path) {
    let mut dir = from;
    loop {
        if dirty.contains(dir) {
            return;
        }
        dirty.insert(dir.to_path_buf());
        match dir.parent() {
            Some(parent) if dir != root && parent.starts_with(root) => dir = parent,
            _ => return,
        }
    }
}

fn sync_dirs(dirty: &BTreeSet<PathBuf>) -> Result<()> {
    for dir in dirty {
        sync_dir(dir)?;
    }
    Ok(())
}

fn copy_file(src: &Path, dst: &Path) -> Result<(Digest, u64)> {
    let mut dirty = BTreeSet::new();
    let copied = copy_file_into(src, dst, dst.parent().unwrap_or(dst), &mut dirty)?;
    sync_dirs(&dirty)?;
    Ok(copied)
}

fn copy_file_into(
    src: &Path,
    dst: &Path,
    root: &Path,
    dirty: &mut BTreeSet<PathBuf>,
) -> Result<(Digest, u64)> {
    copy_into(open_named(src)?, dst, root, dirty, true)
}

fn open_named(path: &Path) -> Result<File> {
    File::open(path).map_err(|e| io(&path.display().to_string(), e))
}

fn copy_into(
    input: File,
    dst: &Path,
    root: &Path,
    dirty: &mut BTreeSet<PathBuf>,
    sync_file: bool,
) -> Result<(Digest, u64)> {
    let copied = write_part(input, dst, root, dirty, sync_file)?;
    fs::rename(part_of(dst), dst)?;
    Ok(copied)
}

/// Where a copy is until it takes its name.
fn part_of(dst: &Path) -> PathBuf {
    dst.with_extension("part")
}

fn write_part(
    mut input: File,
    dst: &Path,
    root: &Path,
    dirty: &mut BTreeSet<PathBuf>,
    sync_file: bool,
) -> Result<(Digest, u64)> {
    if let Some(parent) = dst.parent() {
        private_dir_all(parent)?;
        note_dirs(dirty, parent, root);
    }
    let mut out = private_file()
        .create(true)
        .truncate(true)
        .write(true)
        .open(part_of(dst))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; CHUNK];
    let mut len = 0u64;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        len += n as u64;
    }
    if sync_file {
        out.sync_data()?;
    }
    Ok((Digest::from_bytes(*hasher.finalize().as_bytes()), len))
}

// A prune from another process would delete shared objects that no kept backup names yet.
const LOCK: &str = ".lock";

fn lock_target(target: &Path) -> Result<File> {
    let file = private_file()
        .create(true)
        .truncate(false)
        .write(true)
        .open(target.join(LOCK))?;
    match file.lock() {
        Ok(()) => Ok(file),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(file),
        Err(e) => Err(io("backup lock", e)),
    }
}

fn hash_file(path: &Path) -> Result<(Digest, u64)> {
    let mut input = open_named(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; CHUNK];
    let mut len = 0u64;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len += n as u64;
    }
    Ok((Digest::from_bytes(*hasher.finalize().as_bytes()), len))
}

fn open_snapshot(path: &Path) -> Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

fn tenant(bytes: Vec<u8>) -> Result<TenantId> {
    TenantId::from_bytes(
        <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| Error::Corrupt("tenant_id"))?,
    )
    .map_err(|_| Error::Corrupt("tenant_id"))
}

fn digest(bytes: Vec<u8>) -> Result<Digest> {
    Ok(Digest::from_bytes(
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| Error::Corrupt("digest"))?,
    ))
}

struct ObjectRow {
    tenant: TenantId,
    rel: PathBuf,
    digest: Digest,
    len: u64,
}

fn each_object_row(
    snapshot: &Connection,
    mut row: impl FnMut(ObjectRow) -> Result<()>,
) -> Result<()> {
    let mut stmt = snapshot.prepare("SELECT tenant_id, digest, len FROM objects")?;
    let mut rows = stmt.query([])?;
    while let Some(found) = rows.next()? {
        let t = tenant(found.get(0)?)?;
        let d = digest(found.get(1)?)?;
        row(ObjectRow {
            tenant: t,
            rel: object_relpath(t, &d),
            digest: d,
            len: found.get::<_, i64>(2)?.max(0) as u64,
        })?;
    }
    Ok(())
}

fn each_object_batch(
    snapshot: &Connection,
    mut copy: impl FnMut(&[ObjectRow]) -> Result<()>,
) -> Result<()> {
    let mut batch = Vec::with_capacity(OBJECT_BATCH);
    each_object_row(snapshot, |row| {
        batch.push(row);
        if batch.len() == OBJECT_BATCH {
            copy(&batch)?;
            batch.clear();
        }
        Ok(())
    })?;
    if batch.is_empty() {
        return Ok(());
    }
    copy(&batch)
}

fn each_manifest_row(
    snapshot: &Connection,
    mut row: impl FnMut(PathBuf, Digest) -> Result<()>,
) -> Result<()> {
    let mut stmt =
        snapshot.prepare("SELECT tenant_id, kind, name, version, digest FROM manifests")?;
    let mut rows = stmt.query([])?;
    while let Some(found) = rows.next()? {
        let t = tenant(found.get(0)?)?;
        let kind: i64 = found.get(1)?;
        let name: Vec<u8> = found.get(2)?;
        let version: i64 = found.get(3)?;
        row(
            manifest_relpath(t, kind as u8, &name, version.max(0) as u64),
            digest(found.get(4)?)?,
        )?;
    }
    Ok(())
}

fn manifest_rows(snapshot: &Connection) -> Result<Vec<(PathBuf, Digest)>> {
    let mut out = Vec::new();
    each_manifest_row(snapshot, |rel, digest| {
        out.push((rel, digest));
        Ok(())
    })?;
    Ok(out)
}

fn each_kept_log(snapshot: &Connection, mut row: impl FnMut(AttemptId)) -> Result<()> {
    let mut stmt = snapshot.prepare("SELECT id FROM attempts WHERE log_expired_ms IS NULL")?;
    let mut rows = stmt.query([])?;
    while let Some(found) = rows.next()? {
        let bytes: Vec<u8> = found.get(0)?;
        if let Ok(id) = <[u8; 16]>::try_from(bytes.as_slice())
            && let Ok(id) = AttemptId::from_bytes(id)
        {
            row(id);
        }
    }
    Ok(())
}

fn kept_logs(snapshot: &Connection) -> Result<HashSet<AttemptId>> {
    let mut out = HashSet::new();
    each_kept_log(snapshot, |id| {
        out.insert(id);
    })?;
    Ok(out)
}

pub fn backup_id(now: UnixMillis) -> String {
    let secs = now.0.max(0) as u64 / 1_000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3_600,
        (rem / 60) % 60,
        rem % 60
    )
}

fn valid_id(id: &str) -> bool {
    id.len() == 16
        && id.as_bytes()[8] == b'T'
        && id.ends_with('Z')
        && id.bytes().filter(|b| b.is_ascii_digit()).count() == 14
}

/// What had a backup made. Each kind has its own number that is kept, so that neither pushes out the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Made {
    BySchedule,
    ByHand,
}

/// How many of the backups made by hand stay beside those of the schedule.
pub const KEEP_BY_HAND: usize = 3;

/// One that does not say it, or cannot be read, counts as the schedule's.
pub fn made(manifest: &Value) -> Made {
    if manifest["by_hand"] == true {
        Made::ByHand
    } else {
        Made::BySchedule
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub id: String,
    pub metadata_bytes: u64,
    pub objects: u64,
    pub objects_copied: u64,
    pub object_bytes_copied: u64,
    pub objects_recopied: u64,
    pub manifests_recopied: u64,
    pub objects_corrupt: Vec<String>,
    pub objects_missing: Vec<String>,
    pub partials_removed: u64,
    /// The target directory already existed and group or other accounts can open it: its mode is the operator's to tighten.
    pub target_open_to_others: bool,
    pub manifests: u64,
    pub manifests_copied: u64,
    pub log_files_copied: u64,
    pub log_bytes_copied: u64,
    pub config_files: Vec<String>,
    pub key_ids: BTreeSet<u32>,
    pub took_ms: i64,
}

pub fn create(
    store: &Store,
    objects: &Objects,
    data_dir: &Path,
    target: &Path,
    version: &str,
    made: Made,
) -> Result<Report> {
    create_unless(store, objects, data_dir, target, version, made, &|| false)
}

/// Gives up soon after `stopped` says so. What it leaves is a partial backup, which the next one removes.
fn create_unless(
    store: &Store,
    objects: &Objects,
    data_dir: &Path,
    target: &Path,
    version: &str,
    made: Made,
    stopped: &dyn Fn() -> bool,
) -> Result<Report> {
    let started = UnixMillis::now();
    private_dir_all(target)?;
    let _writer = lock_target(target)?;
    let mut id = backup_id(started);
    if target.join(&id).exists() {
        std::thread::sleep(std::time::Duration::from_millis(1_000));
        id = backup_id(UnixMillis::now());
    }
    let partials_removed = remove_partials(target)?;
    let staging = target.join(format!(".{id}.partial"));
    private_dir_all(&staging)?;

    // Objects the snapshot names are pinned before maintenance is released, so reclamation cannot
    // remove them even while their long checksums and copies run. Manifests and logs have no pin set, so their
    // smaller copies stay inside the maintenance hold.
    let snapshot_path = staging.join(METADATA);
    let (snapshot, _pins, mut report, mut dirty, schema, metadata_digest) = {
        let maintenance = objects.hold_maintenance();
        store.snapshot_into(&snapshot_path)?;
        // The staging directory is closed to others already; the file is restricted too in case the backup is ever moved out of it.
        restrict(&snapshot_path)?;
        File::open(&snapshot_path)?.sync_all()?;
        let (metadata_digest, metadata_bytes) = hash_file(&snapshot_path)?;
        let snapshot = open_snapshot(&snapshot_path)?;
        let mut keys = Vec::new();
        each_object_row(&snapshot, |row| {
            keys.push((row.tenant, row.digest));
            Ok(())
        })?;
        let pins = objects.pin_objects(keys);
        let schema = crate::schema::version(&snapshot)?;
        let mut report = Report {
            id: id.clone(),
            metadata_bytes,
            key_ids: crate::reseal::key_ids(&snapshot)?,
            partials_removed,
            target_open_to_others: open_to_others(target),
            ..Report::default()
        };
        let mut dirty = BTreeSet::new();
        for (rel, want) in manifest_rows(&snapshot)? {
            report.manifests += 1;
            let dst = target.join(&rel);
            if dst.exists() {
                if hash_file(&dst).is_ok_and(|(d, _)| d == want) {
                    continue;
                }
                report.manifests_recopied += 1;
            }
            let (got, _) = copy_file_into(&data_dir.join(&rel), &dst, target, &mut dirty)?;
            if got != want {
                let _ = fs::remove_file(&dst);
                return Err(Error::Corrupt("manifest content"));
            }
            report.manifests_copied += 1;
        }
        mirror_logs(data_dir, target, &mut report, &mut dirty, stopped)?;
        drop(maintenance);
        (snapshot, pins, report, dirty, schema, metadata_digest)
    };

    let bulk = BulkSync::open(target)?;
    let mut copies = Copies::default();
    each_object_batch(&snapshot, |rows| {
        go_on(stopped)?;
        copies.absorb(in_parallel(rows, |row, copies| {
            back_up_object(row, data_dir, target, copies)
        })?);
        if copies.unplaced.len() >= PLACED_AT_ONCE.0 || copies.unplaced_bytes >= PLACED_AT_ONCE.1 {
            place(&mut copies, target, &bulk)?;
        }
        Ok(())
    })?;
    place(&mut copies, target, &bulk)?;
    copies.lost.sort();
    copies.corrupt.sort();
    report.objects = copies.objects;
    report.objects_copied = copies.copied;
    report.object_bytes_copied = copies.bytes_copied;
    report.objects_recopied = copies.recopied;
    report.objects_corrupt = copies.corrupt;
    report.objects_missing = copies.lost;
    dirty.append(&mut copies.dirty);
    drop(snapshot);

    sync_dirs(&dirty)?;

    let config = staging.join(CONFIG_DIR);
    private_dir_all(&config)?;
    // The controller's link identity decides whether workers reconnect, so it is checksummed like the database.
    let mut config_sums = BTreeMap::new();
    for name in CONFIG_FILES {
        let src = data_dir.join(name);
        if src.is_file() {
            let (sum, _) = copy_file(&src, &config.join(name))?;
            restrict(&config.join(name))?;
            config_sums.insert((*name).to_owned(), sum.to_string());
            report.config_files.push((*name).to_owned());
        }
    }

    report.took_ms = UnixMillis::now().0 - started.0;
    let manifest = json!({
        "format": FORMAT,
        "id": id,
        "version": version,
        "by_hand": made == Made::ByHand,
        "schema": schema,
        "started_ms": started.0,
        "took_ms": report.took_ms,
        "metadata": { "file": METADATA, "bytes": report.metadata_bytes, "blake3": metadata_digest.to_string() },
        "objects": {
            "rows": report.objects,
            "copied": report.objects_copied,
            "bytes_copied": report.object_bytes_copied,
            "recopied": report.objects_recopied,
            "corrupt": report.objects_corrupt,
            "missing": report.objects_missing,
        },
        "manifests": { "rows": report.manifests, "copied": report.manifests_copied, "recopied": report.manifests_recopied },
        "logs": { "files_copied": report.log_files_copied, "bytes_copied": report.log_bytes_copied },
        "config": report.config_files,
        "config_blake3": config_sums,
        "key": {
            "required": !report.key_ids.is_empty(),
            "key_ids": report.key_ids,
            "note": "the master key is not in the backup; restore with the key file whose ids include these",
        },
    });
    let body =
        serde_json::to_vec_pretty(&manifest).map_err(|_| Error::Corrupt("backup manifest"))?;
    let mut file = private_file()
        .create(true)
        .truncate(true)
        .write(true)
        .open(staging.join(MANIFEST))?;
    file.write_all(&body)?;
    file.sync_all()?;
    drop(file);
    sync_dir(&staging)?;
    fs::rename(&staging, target.join(&id))?;
    sync_dir(target)?;
    Ok(report)
}

#[cfg(unix)]
fn restrict(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> Result<()> {
    Ok(())
}

fn remove_partials(target: &Path) -> Result<u64> {
    let mut removed = 0;
    for entry in fs::read_dir(target)?.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(id) = name
            .strip_prefix('.')
            .and_then(|n| n.strip_suffix(".partial"))
            && valid_id(id)
            && entry.metadata().is_ok_and(|m| m.is_dir())
        {
            fs::remove_dir_all(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

pub fn list(target: &Path) -> Result<Vec<String>> {
    let mut ids: Vec<String> = match fs::read_dir(target) {
        Ok(read) => read
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| valid_id(n) && target.join(n).join(MANIFEST).is_file())
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    ids.sort();
    Ok(ids)
}

pub fn manifest(target: &Path, id: &str) -> Result<Value> {
    if !valid_id(id) {
        return Err(Error::InvalidInput("backup id"));
    }
    let body = fs::read(target.join(id).join(MANIFEST)).map_err(|_| Error::NotFound)?;
    parse_manifest(&body)
}

fn parse_manifest(body: &[u8]) -> Result<Value> {
    let value: Value =
        serde_json::from_slice(body).map_err(|_| Error::Corrupt("backup manifest"))?;
    if value["format"] != FORMAT {
        return Err(Error::Corrupt("backup format"));
    }
    Ok(value)
}

/// What a loss at `now` would cost, read from the backups' own `started_ms` and `took_ms`.
///
/// A backup is the database at the instant it started but becomes the newest one only when it is listed, `took_ms` later. A
/// loss just before that rolls back to the previous backup, so the longest window between two kept backups is
/// `started(k+1) + took(k+1) - started(k)`, and a loss right now costs `now - started(newest)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exposure {
    pub backups: usize,
    pub newest_id: Option<String>,
    /// Data lost if the data directory vanished at `now`.
    pub age_ms: Option<i64>,
    /// The longest loss any moment between the oldest kept backup and `now` would have cost.
    pub worst_ms: Option<i64>,
}

pub fn exposure(target: &Path, now: UnixMillis) -> Result<Exposure> {
    let mut out = Exposure::default();
    let mut previous: Option<i64> = None;
    for id in list(target)? {
        let m = manifest(target, &id)?;
        let started = m["started_ms"]
            .as_i64()
            .ok_or(Error::Corrupt("backup manifest"))?;
        let took = m["took_ms"].as_i64().unwrap_or(0).max(0);
        if let Some(before) = previous {
            out.worst_ms = out.worst_ms.max(Some(started + took - before));
        }
        previous = Some(started);
        out.backups += 1;
        out.newest_id = Some(id);
    }
    if let Some(started) = previous {
        let age = (now.0 - started).max(0);
        out.age_ms = Some(age);
        out.worst_ms = out.worst_ms.max(Some(age));
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verification {
    pub integrity: String,
    pub metadata_matches: bool,
    pub objects_checked: u64,
    pub missing: Vec<String>,
    pub corrupt: Vec<String>,
    pub manifests_checked: u64,
    pub config_checked: u64,
}

impl Verification {
    pub fn ok(&self) -> bool {
        self.integrity == "ok"
            && self.metadata_matches
            && self.missing.is_empty()
            && self.corrupt.is_empty()
    }
}

fn config_sums(manifest: &Value) -> BTreeMap<String, String> {
    manifest["config_blake3"]
        .as_object()
        .map(|sums| {
            sums.iter()
                .filter_map(|(name, sum)| Some((name.clone(), sum.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

pub fn verify(target: &Path, id: &str) -> Result<Verification> {
    let manifest = manifest(target, id)?;
    let dir = target.join(id);
    let mut out = Verification::default();
    // A snapshot that cannot even be read is a failed verification, not an error: the caller is asking whether the backup is usable.
    match hash_file(&dir.join(METADATA)) {
        Ok((got, _)) => {
            out.metadata_matches =
                manifest["metadata"]["blake3"].as_str() == Some(got.to_string().as_str());
        }
        Err(e) => {
            out.integrity = format!("unreadable: {e}");
            return Ok(out);
        }
    }
    let checked = open_snapshot(&dir.join(METADATA)).and_then(|snapshot| {
        let integrity: String = snapshot.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        Ok((snapshot, integrity))
    });
    let snapshot = match checked {
        Ok((snapshot, integrity)) => {
            out.integrity = integrity;
            snapshot
        }
        Err(e) => {
            out.integrity = format!("unreadable: {e}");
            return Ok(out);
        }
    };
    if out.integrity != "ok" {
        // Its rows cannot be trusted to name the files to check.
        return Ok(out);
    }
    each_object_row(&snapshot, |row| {
        out.objects_checked += 1;
        match hash_file(&target.join(&row.rel)) {
            Ok((d, len)) if d == row.digest && len == row.len => {}
            Ok(_) => out.corrupt.push(row.rel.display().to_string()),
            Err(_) => out.missing.push(row.rel.display().to_string()),
        }
        Ok(())
    })?;
    each_manifest_row(&snapshot, |rel, want| {
        out.manifests_checked += 1;
        match hash_file(&target.join(&rel)) {
            Ok((d, _)) if d == want => {}
            Ok(_) => out.corrupt.push(rel.display().to_string()),
            Err(_) => out.missing.push(rel.display().to_string()),
        }
        Ok(())
    })?;
    for (name, want) in config_sums(&manifest) {
        out.config_checked += 1;
        let shown = format!("{CONFIG_DIR}/{name}");
        match hash_file(&dir.join(CONFIG_DIR).join(&name)) {
            Ok((d, _)) if d.to_string() == want => {}
            Ok(_) => out.corrupt.push(shown),
            Err(_) => out.missing.push(shown),
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub objects: u64,
    pub manifests: u64,
    pub log_files: u64,
    pub config_files: Vec<String>,
    pub key_checked: bool,
    /// Objects the backup itself recorded as missing or corrupt at the source: the restore carries on without them and recovery names them.
    pub objects_unavailable: Vec<String>,
    /// The data directory already existed and group or other accounts can open it: its mode is the operator's to tighten.
    pub data_dir_open_to_others: bool,
}

/// Makes every object copied since it was opened durable with one `syncfs` instead of one fdatasync per file; elsewhere
/// each copy syncs its own file. The descriptor is opened before the first copy, because `syncfs` reports the write-back
/// errors that happened since then, and on the objects directory, which may be a mount of its own.
struct BulkSync {
    #[cfg(target_os = "linux")]
    dir: File,
}

impl BulkSync {
    fn open(root: &Path) -> Result<BulkSync> {
        let dir = root.join(crate::objects::OBJECTS_DIR);
        private_dir_all(&dir)?;
        Ok(BulkSync {
            #[cfg(target_os = "linux")]
            dir: File::open(dir)?,
        })
    }

    fn settle(&self) -> Result<()> {
        #[cfg(feature = "test-support")]
        if FAIL_NEXT_SETTLE.swap(false, Ordering::Relaxed) {
            return Err(Error::Io(std::io::Error::other("the test's disk failed")));
        }
        #[cfg(target_os = "linux")]
        rustix::fs::syncfs(&self.dir).map_err(|e| io("syncfs of the copied objects", e.into()))?;
        Ok(())
    }
}

/// Makes the next sync of copied objects fail as on a disk with an error: `syncfs` is called without the C library, so a
/// test cannot take its place.
#[cfg(feature = "test-support")]
pub static FAIL_NEXT_SETTLE: AtomicBool = AtomicBool::new(false);

/// Gives the copied objects their names once they are on the disk. A name vouches for the object to every later backup,
/// which reads it from memory: after a failed sync that would not show that the disk lacks it.
fn place(copies: &mut Copies, target: &Path, bulk: &BulkSync) -> Result<()> {
    if copies.unplaced.is_empty() {
        return Ok(());
    }
    bulk.settle()?;
    for (tenant, digest) in copies.unplaced.drain(..) {
        let dst = target.join(object_relpath(tenant, &digest));
        fs::rename(part_of(&dst), dst)?;
    }
    copies.unplaced_bytes = 0;
    Ok(())
}

/// What copying objects came to, for one worker and then for all of them.
#[derive(Default)]
struct Copies {
    objects: u64,
    copied: u64,
    bytes_copied: u64,
    recopied: u64,
    corrupt: Vec<String>,
    lost: Vec<String>,
    dirty: BTreeSet<PathBuf>,
    /// Copied by a backup, and still under the name of [`part_of`].
    unplaced: Vec<(TenantId, Digest)>,
    unplaced_bytes: u64,
}

impl Copies {
    fn absorb(&mut self, workers: Vec<Copies>) {
        for mut one in workers {
            self.objects += one.objects;
            self.copied += one.copied;
            self.bytes_copied += one.bytes_copied;
            self.recopied += one.recopied;
            self.corrupt.append(&mut one.corrupt);
            self.lost.append(&mut one.lost);
            self.dirty.append(&mut one.dirty);
            self.unplaced.append(&mut one.unplaced);
            self.unplaced_bytes += one.unplaced_bytes;
        }
    }
}

/// Runs `copy` for every row on a few workers, which overlap the open, hash and rename of many small files. The rows name
/// distinct immutable files. The first failure stops every worker at its next row.
fn in_parallel(
    rows: &[ObjectRow],
    copy: impl Fn(&ObjectRow, &mut Copies) -> Result<()> + Sync,
) -> Result<Vec<Copies>> {
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(COPY_WORKERS)
        .min(rows.len());
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let work = || {
        let mut copies = Copies::default();
        while !failed.load(Ordering::Relaxed) {
            let Some(row) = rows.get(next.fetch_add(1, Ordering::Relaxed)) else {
                break;
            };
            if let Err(e) = copy(row, &mut copies) {
                failed.store(true, Ordering::Relaxed);
                return Err(e);
            }
        }
        Ok(copies)
    };
    let done: Vec<Result<Copies>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers).map(|_| scope.spawn(work)).collect();
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    Err(Error::Io(std::io::Error::other(
                        "object copy worker panicked",
                    )))
                })
            })
            .collect()
    });
    done.into_iter().collect()
}

fn back_up_object(row: &ObjectRow, data_dir: &Path, target: &Path, out: &mut Copies) -> Result<()> {
    out.objects += 1;
    let dst = target.join(&row.rel);
    // A length match proves nothing about rot, so a reused copy is rehashed.
    if fs::metadata(&dst).is_ok_and(|m| m.len() == row.len) {
        if hash_file(&dst).is_ok_and(|(d, len)| d == row.digest && len == row.len) {
            return Ok(());
        }
        out.recopied += 1;
    }
    let copied = open_named(&data_dir.join(&row.rel)).and_then(|input| {
        let sync_file = !cfg!(target_os = "linux");
        write_part(input, &dst, target, &mut out.dirty, sync_file)
    });
    match copied {
        Ok((got, len)) if got == row.digest && len == row.len => {
            out.copied += 1;
            out.bytes_copied += len;
            out.unplaced.push((row.tenant, row.digest));
            out.unplaced_bytes += len;
        }
        Ok(_) => {
            let _ = fs::remove_file(part_of(&dst));
            let _ = fs::remove_file(&dst);
            out.corrupt.push(row.rel.display().to_string());
        }
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            out.lost.push(row.rel.display().to_string());
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

fn restore_object(
    row: &ObjectRow,
    source: &Source,
    data_dir: &Path,
    acknowledged: &HashSet<&str>,
    out: &mut Copies,
) -> Result<()> {
    if !acknowledged.is_empty() && !source.has(&row.rel) {
        let shown = row.rel.display().to_string();
        if acknowledged.contains(shown.as_str()) {
            out.lost.push(shown);
            return Ok(());
        }
    }
    let (got, len) = copy_into(
        open_in(source, &row.rel)?,
        &data_dir.join(&row.rel),
        data_dir,
        &mut out.dirty,
        !cfg!(target_os = "linux"),
    )?;
    if got != row.digest || len != row.len {
        return Err(Error::Corrupt("backup object content"));
    }
    out.copied += 1;
    Ok(())
}

fn go_on(stopped: &dyn Fn() -> bool) -> Result<()> {
    if stopped() {
        return Err(Error::InvalidInput("the controller is shutting down"));
    }
    Ok(())
}

/// Copies what changed in the attempt logs since the last backup.
///
/// Logs keep moving while they are copied. A log's index names its segments, so the index is copied first and every
/// segment it names exists by then. A finished segment is compressed in the background, which writes `seg-N.z` and then
/// removes `seg-N`: a segment that is gone when its turn comes is copied in its other form.
fn mirror_logs(
    data_dir: &Path,
    target: &Path,
    report: &mut Report,
    dirty: &mut BTreeSet<PathBuf>,
    stopped: &dyn Fn() -> bool,
) -> Result<()> {
    let mut stack = vec![data_dir.join(crate::logs::LOGS_DIR)];
    while let Some(dir) = stack.pop() {
        go_on(stopped)?;
        let mut segments = Vec::new();
        let mut advanced = false;
        for (path, is_dir) in log_entries(&dir)? {
            if is_dir {
                stack.push(path);
            } else if is_segment(&path) {
                segments.push(path);
            } else {
                advanced |=
                    mirror_log_file(&path, data_dir, target, report, dirty)? == Mirrored::Copied;
            }
        }
        if advanced {
            segments = log_entries(&dir)?
                .into_iter()
                .filter_map(|(path, is_dir)| (!is_dir && is_segment(&path)).then_some(path))
                .collect();
        }
        for path in segments {
            // With both forms gone the whole log is being deleted.
            if mirror_log_file(&path, data_dir, target, report, dirty)? == Mirrored::Gone
                && path.extension().is_none()
            {
                mirror_log_file(&path.with_extension("z"), data_dir, target, report, dirty)?;
            }
        }
    }
    Ok(())
}

fn is_segment(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("seg-"))
}

/// The files and directories in `dir`, without files still being written; none when `dir` itself is gone.
fn log_entries(dir: &Path) -> Result<Vec<(PathBuf, bool)>> {
    let read = match fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(&dir.display().to_string(), e)),
    };
    let mut out = Vec::new();
    for entry in read {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "tmp") {
            out.push((path, entry.file_type()?.is_dir()));
        }
    }
    Ok(out)
}

#[derive(PartialEq)]
enum Mirrored {
    Copied,
    Current,
    Gone,
}

fn mirror_log_file(
    src: &Path,
    data_dir: &Path,
    target: &Path,
    report: &mut Report,
    dirty: &mut BTreeSet<PathBuf>,
) -> Result<Mirrored> {
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let meta = match fs::metadata(src) {
        Ok(meta) => meta,
        Err(e) if gone(&e) => return Ok(Mirrored::Gone),
        Err(e) => return Err(io(&src.display().to_string(), e)),
    };
    let rel = src
        .strip_prefix(data_dir)
        .map_err(|_| Error::Corrupt("log path"))?;
    let dst = target.join(rel);
    let current = fs::metadata(&dst)
        .is_ok_and(|d| d.len() == meta.len() && d.modified().ok() >= meta.modified().ok());
    if current {
        return Ok(Mirrored::Current);
    }
    match copy_file_into(src, &dst, target, dirty) {
        Ok((_, len)) => {
            report.log_files_copied += 1;
            report.log_bytes_copied += len;
            Ok(Mirrored::Copied)
        }
        Err(Error::Io(e)) if gone(&e) => Ok(Mirrored::Gone),
        Err(e) => Err(e),
    }
}

fn open_in(source: &Source, rel: &Path) -> Result<File> {
    source
        .file(rel)
        .map_err(|e| io(&rel.display().to_string(), e))
}

/// The snapshot, checked against what the backup says about itself and against the key.
fn check_snapshot(path: &Path, key: Option<&Key>) -> Result<Connection> {
    let snapshot = open_snapshot(path)?;
    if let Some(key) = key {
        let required = crate::reseal::key_ids(&snapshot)?;
        if !required.iter().all(|id| key.contains(*id)) {
            return Err(Error::InvalidInput(
                "the master key file does not contain every key the backup needs",
            ));
        }
        crate::reseal::verify_key(&snapshot, key)?;
    }
    Ok(snapshot)
}

pub fn restore(source: &Source, id: &str, data_dir: &Path, key: Option<&Key>) -> Result<Restored> {
    if !valid_id(id) {
        return Err(Error::InvalidInput("backup id"));
    }
    let dir = Path::new(id);
    let mut body = Vec::new();
    source
        .file(&dir.join(MANIFEST))
        .and_then(|mut file| file.read_to_end(&mut body))
        .map_err(|_| Error::NotFound)?;
    let manifest = parse_manifest(&body)?;
    if data_dir.join(METADATA).exists() {
        return Err(Error::InvalidInput(
            "the data directory already holds a database",
        ));
    }
    // A stale journal beside the restored file would be replayed into it when the store opens.
    for suffix in ["-wal", "-shm"] {
        if data_dir.join(format!("{METADATA}{suffix}")).exists() {
            return Err(Error::InvalidInput(
                "the data directory holds the journal of a database that is gone: empty it first",
            ));
        }
    }
    if key.is_none() && manifest["key"]["required"].as_bool().unwrap_or(false) {
        return Err(Error::InvalidInput(
            "the backup holds sealed values: give the master key file that opens them",
        ));
    }
    let existed = data_dir.exists();
    let mut dirty = BTreeSet::new();
    // SQLite opens a file by its name, which the source may not have for this process, so it reads the copy.
    let staged = data_dir.join(STAGED);
    let copied = open_in(source, &dir.join(METADATA))
        .and_then(|input| copy_into(input, &staged, data_dir, &mut dirty, true))
        .and_then(|(got, _)| {
            if manifest["metadata"]["blake3"].as_str() != Some(got.to_string().as_str()) {
                return Err(Error::Corrupt("backup metadata checksum"));
            }
            check_snapshot(&staged, key)
        });
    let snapshot = match copied {
        Ok(snapshot) => snapshot,
        Err(refused) => {
            let _ = fs::remove_file(&staged);
            if !existed {
                let _ = fs::remove_dir(data_dir);
            }
            return Err(refused);
        }
    };
    let mut out = Restored {
        key_checked: key.is_some(),
        data_dir_open_to_others: existed && open_to_others(data_dir),
        ..Restored::default()
    };
    // What the backup itself recorded as lost at the source. Restoring everything else beats refusing to restore at all.
    let acknowledged: HashSet<&str> = ["missing", "corrupt"]
        .iter()
        .flat_map(|list| manifest["objects"][list].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .collect();
    let bulk = BulkSync::open(data_dir)?;
    let mut copies = Copies::default();
    each_object_batch(&snapshot, |rows| {
        copies.absorb(in_parallel(rows, |row, copies| {
            restore_object(row, source, data_dir, &acknowledged, copies)
        })?);
        Ok(())
    })?;
    if copies.copied > 0 {
        bulk.settle()?;
    }
    copies.lost.sort();
    out.objects = copies.copied;
    out.objects_unavailable = copies.lost;
    dirty.append(&mut copies.dirty);
    let mut copy = |from: &Path, to: &Path| {
        copy_into(
            open_in(source, from)?,
            &data_dir.join(to),
            data_dir,
            &mut dirty,
            true,
        )
    };
    each_manifest_row(&snapshot, |rel, want| {
        let (d, _) = copy(&rel, &rel)?;
        if d != want {
            return Err(Error::Corrupt("backup manifest content"));
        }
        out.manifests += 1;
        Ok(())
    })?;
    let kept = kept_logs(&snapshot)?;
    drop(snapshot);
    source.each_file(Path::new(crate::logs::LOGS_DIR), |rel| {
        let keep = rel.iter().filter_map(|part| part.to_str()).any(|part| {
            part.trim_end_matches(".log")
                .parse::<AttemptId>()
                .is_ok_and(|attempt| kept.contains(&attempt))
        });
        if keep {
            copy(rel, rel)?;
            out.log_files += 1;
        }
        Ok(())
    })?;
    let config = dir.join(CONFIG_DIR);
    let mut sums = config_sums(&manifest);
    source.each_file(&config, |path| {
        let rel = path
            .strip_prefix(&config)
            .map_err(|_| Error::Corrupt("config path"))?;
        let (sum, _) = copy(path, rel)?;
        let name = rel.to_string_lossy().replace('\\', "/");
        if sums
            .remove(&name)
            .is_some_and(|want| want != sum.to_string())
        {
            return Err(Error::Corrupt("backup config content"));
        }
        restrict(&data_dir.join(rel))?;
        out.config_files.push(name);
        Ok(())
    })?;
    if !sums.is_empty() {
        return Err(Error::Corrupt("backup config content"));
    }
    if let Some(key) = key {
        key.save(&data_dir.join(crate::MASTER_KEY_FILE))
            .map_err(|_| Error::InvalidInput("the master key cannot be written"))?;
    }
    sync_dirs(&dirty)?;
    // The database lands last, so a half-restored directory is never taken for a controller's.
    fs::rename(&staged, data_dir.join(METADATA))?;
    sync_dir(data_dir)?;
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub backups: Vec<String>,
    pub objects: u64,
    pub manifests: u64,
    pub log_files: u64,
    /// What the target holds afterwards.
    pub kept_bytes: u64,
}

fn tree_bytes(dir: &Path) -> u64 {
    let Ok(read) = fs::read_dir(dir) else {
        return 0;
    };
    read.flatten()
        .filter_map(|entry| Some((entry.metadata().ok()?, entry)))
        .map(|(meta, entry)| {
            if meta.is_dir() {
                tree_bytes(&entry.path())
            } else {
                meta.len()
            }
        })
        .sum()
}

/// Leaves the newest `keep` of one kind and all of the other.
pub fn prune(target: &Path, of: Made, keep: usize) -> Result<Pruned> {
    if keep == 0 {
        return Err(Error::InvalidInput("keep at least one backup"));
    }
    let _writer = match lock_target(target) {
        Ok(lock) => Some(lock),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let (ids, mut kept): (Vec<_>, Vec<_>) = list(target)?
        .into_iter()
        .partition(|id| made(&manifest(target, id).unwrap_or_default()) == of);
    let mut out = Pruned::default();
    let cut = ids.len().saturating_sub(keep);
    for (at, id) in ids.into_iter().enumerate() {
        if at < cut {
            fs::remove_dir_all(target.join(&id))?;
            out.backups.push(id);
        } else {
            kept.push(id);
        }
    }
    let mut objects = HashSet::new();
    let mut manifests = HashSet::new();
    let mut attempts = HashSet::new();
    for id in &kept {
        out.kept_bytes += tree_bytes(&target.join(id));
        let snapshot = open_snapshot(&target.join(id).join(METADATA))?;
        each_object_row(&snapshot, |row| {
            objects.insert(row.rel);
            Ok(())
        })?;
        each_manifest_row(&snapshot, |rel, _| {
            manifests.insert(rel);
            Ok(())
        })?;
        each_kept_log(&snapshot, |attempt| {
            attempts.insert(attempt);
        })?;
    }
    let mut stack = vec![
        target.join(crate::objects::OBJECTS_DIR),
        target.join(crate::objects::MANIFESTS_DIR),
    ];
    while let Some(dir) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in read.flatten() {
            let path = entry.path();
            let meta = entry.metadata().ok();
            if meta.as_ref().is_some_and(fs::Metadata::is_dir) {
                stack.push(path);
                continue;
            }
            let bytes = meta.map_or(0, |m| m.len());
            let rel = path
                .strip_prefix(target)
                .map_err(|_| Error::Corrupt("backup path"))?
                .to_path_buf();
            let is_object = rel.starts_with(crate::objects::OBJECTS_DIR);
            let named = if is_object {
                objects.contains(&rel)
            } else {
                manifests.contains(&rel)
            };
            if !named && fs::remove_file(&path).is_ok() {
                if is_object {
                    out.objects += 1;
                } else {
                    out.manifests += 1;
                }
            } else {
                out.kept_bytes += bytes;
            }
        }
    }
    let logs = target.join(crate::logs::LOGS_DIR);
    if logs.exists() {
        let mut stack = vec![(logs, false)];
        while let Some((dir, keep)) = stack.pop() {
            let Ok(read) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let attempt = name.trim_end_matches(".log").parse::<AttemptId>().ok();
                let keep_here = keep || attempt.is_some_and(|a| attempts.contains(&a));
                let meta = entry.metadata().ok();
                if meta.as_ref().is_some_and(fs::Metadata::is_dir) {
                    if attempt.is_some() && !keep_here {
                        if let Ok(n) = fs::read_dir(&path).map(|r| r.count()) {
                            out.log_files += n as u64;
                        }
                        let _ = fs::remove_dir_all(&path);
                    } else {
                        stack.push((path, keep_here));
                    }
                } else if attempt.is_some() && !keep_here && fs::remove_file(&path).is_ok() {
                    out.log_files += 1;
                } else {
                    out.kept_bytes += meta.map_or(0, |m| m.len());
                }
            }
        }
    }
    Ok(out)
}

/// How long a scheduler starting now waits for its first backup: what is left of the interval after the newest backup of the schedule, never more than one interval.
///
/// A controller restarted more often than the interval would otherwise never reach its first deadline. No backup, an overdue one
/// or one that cannot be read means a backup at once; a newest backup dated in the future (clock skew) waits one interval at most.
fn first_wait(target: &Path, interval: std::time::Duration) -> std::time::Duration {
    let newest = list(target)
        .unwrap_or_default()
        .iter()
        .rev()
        .map(|id| manifest(target, id).unwrap_or_default())
        .find(|m| made(m) == Made::BySchedule)
        .and_then(|m| m["started_ms"].as_i64());
    let Some(started) = newest else {
        return std::time::Duration::ZERO;
    };
    let interval_ms = i64::try_from(interval.as_millis()).unwrap_or(i64::MAX);
    let left = started
        .saturating_add(interval_ms)
        .saturating_sub(UnixMillis::now().0);
    std::time::Duration::from_millis(left.clamp(0, interval_ms).unsigned_abs())
}

pub trait Control: Send + Sync {
    fn trigger(&self) -> bool;
    fn status(&self) -> Value;
    fn target(&self) -> &Path;
}

/// How often a waiting scheduler looks at its interval, and whether an update is over.
const LOOKS: std::time::Duration = std::time::Duration::from_secs(60);

pub struct Scheduler {
    store: std::sync::Weak<Store>,
    objects: std::sync::Weak<Objects>,
    data_dir: PathBuf,
    target: PathBuf,
    version: String,
    state: std::sync::Mutex<SchedulerState>,
    wake: std::sync::Condvar,
}

#[derive(Default)]
struct SchedulerState {
    running: bool,
    requested: bool,
    stop: bool,
    stored_bytes: Option<u64>,
    schedule: Past,
    by_hand: Past,
}

/// What became of the backups of one kind that the scheduler made since the start. Apart, because one by hand that works
/// says nothing about a schedule that fails. The command `backup create` tells whoever ran it, and is not in here.
#[derive(Default)]
struct Past {
    last_success: Option<Report>,
    last_success_ms: Option<i64>,
    last_failure: Option<String>,
    last_failure_ms: Option<i64>,
}

impl Past {
    fn status(&self) -> Value {
        json!({
            "last_success_ms": self.last_success_ms,
            "last_backup": self.last_success.as_ref().map(|r| json!({
                "id": r.id,
                "took_ms": r.took_ms,
                "metadata_bytes": r.metadata_bytes,
                "objects": r.objects,
                "objects_copied": r.objects_copied,
                "object_bytes_copied": r.object_bytes_copied,
                "objects_corrupt": r.objects_corrupt.len(),
                "objects_missing": r.objects_missing.len(),
                "log_bytes_copied": r.log_bytes_copied,
                "target_open_to_others": r.target_open_to_others,
            })),
            "last_failure_ms": self.last_failure_ms,
            "last_failure": self.last_failure,
        })
    }
}

impl Scheduler {
    pub fn new(
        store: std::sync::Arc<Store>,
        objects: std::sync::Arc<Objects>,
        data_dir: PathBuf,
        target: PathBuf,
        version: String,
    ) -> std::sync::Arc<Scheduler> {
        std::sync::Arc::new(Scheduler {
            store: std::sync::Arc::downgrade(&store),
            objects: std::sync::Arc::downgrade(&objects),
            data_dir,
            target,
            version,
            state: std::sync::Mutex::new(SchedulerState::default()),
            wake: std::sync::Condvar::new(),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, SchedulerState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn start(self: &std::sync::Arc<Self>) -> std::io::Result<std::thread::JoinHandle<()>> {
        let me = std::sync::Arc::clone(self);
        sentinel_core::vital::spawn("sentinel-backup", move || me.run())
    }

    /// Ends the scheduler's thread, a backup that is running included.
    pub fn stop(&self) {
        self.state().stop = true;
        self.wake.notify_all();
    }

    pub fn once(&self, made: Made) -> Result<Report> {
        let (Some(store), Some(objects)) = (self.store.upgrade(), self.objects.upgrade()) else {
            return Err(Error::InvalidInput("the controller is shutting down"));
        };
        let report = create_unless(
            &store,
            &objects,
            &self.data_dir,
            &self.target,
            &self.version,
            made,
            &|| self.state().stop,
        )?;
        let keep = match made {
            Made::BySchedule => store.settings().backup.keep,
            Made::ByHand => KEEP_BY_HAND,
        };
        let pruned = prune(&self.target, made, keep)?;
        self.state().stored_bytes = Some(pruned.kept_bytes);
        Ok(report)
    }

    /// Whether an update of this controller is open. Each has an end, so a backup waits for no more than that.
    fn updating(&self) -> bool {
        self.store.upgrade().is_some_and(|store| {
            store
                .read(crate::updates::state)
                .is_ok_and(|state| state.is_busy())
        })
    }

    fn schedule(&self) -> crate::settings::Backup {
        self.store
            .upgrade()
            .map(|store| store.settings().backup)
            .unwrap_or_default()
    }

    fn run(&self) {
        let interval = || std::time::Duration::from_secs(self.schedule().interval_secs);
        // What had passed of the interval when `since` was: part of it at a start, nothing after a backup of the schedule. One
        // by hand changes neither, or whoever repeats it would hold the schedule off for good.
        let mut passed = {
            let interval = interval();
            interval.saturating_sub(first_wait(&self.target, interval))
        };
        let mut since = std::time::Instant::now();
        loop {
            let made = {
                let mut state = self.state();
                let made = loop {
                    if state.stop {
                        return;
                    }
                    let wait = interval().saturating_sub(passed + since.elapsed());
                    let due = wait.is_zero();
                    // What is due goes first, for the same reason. An update stops the controller, and a backup with it.
                    if due && !self.updating() {
                        break Made::BySchedule;
                    }
                    if state.requested {
                        state.requested = false;
                        break Made::ByHand;
                    }
                    // Not longer, because the interval can change meanwhile.
                    let wait = if due { LOOKS } else { wait.min(LOOKS) };
                    state = self
                        .wake
                        .wait_timeout(state, wait)
                        .unwrap_or_else(|p| p.into_inner())
                        .0;
                };
                state.running = true;
                made
            };
            // The interval runs from the start of a backup: counting from its end would add its duration to the recovery point.
            let started = std::time::Instant::now();
            let outcome = self.once(made);
            let now = UnixMillis::now().0;
            let mut state = self.state();
            state.running = false;
            let past = match made {
                Made::BySchedule => &mut state.schedule,
                Made::ByHand => &mut state.by_hand,
            };
            match outcome {
                Ok(report) => {
                    past.last_success = Some(report);
                    past.last_success_ms = Some(now);
                    past.last_failure = None;
                }
                Err(e) => {
                    past.last_failure = Some(e.to_string());
                    past.last_failure_ms = Some(now);
                }
            }
            drop(state);
            if made == Made::BySchedule {
                (passed, since) = (std::time::Duration::ZERO, started);
            }
        }
    }
}

impl Control for Scheduler {
    fn trigger(&self) -> bool {
        let mut state = self.state();
        if state.running || state.requested {
            return false;
        }
        state.requested = true;
        drop(state);
        self.wake.notify_all();
        true
    }

    fn status(&self) -> Value {
        let schedule = self.schedule();
        let same_disk = crate::space::same_disk(&self.target, &self.data_dir);
        let state = self.state();
        json!({
            "target": self.target.display().to_string(),
            "interval_secs": schedule.interval_secs,
            "keep": schedule.keep,
            "running": state.running || state.requested,
            // Measured with each backup, so unknown from a start to the first one.
            "stored_bytes": state.stored_bytes,
            "same_disk": same_disk,
            "schedule": state.schedule.status(),
            "by_hand": state.by_hand.status(),
        })
    }

    fn target(&self) -> &Path {
        &self.target
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_first_backup_waits_for_what_is_left_of_the_interval_and_never_longer() {
        let target = tempfile::tempdir().unwrap();
        let hour = Duration::from_secs(3_600);
        assert_eq!(
            first_wait(target.path(), hour),
            Duration::ZERO,
            "no backup yet"
        );
        let backup = target.path().join("20260101T000000Z");
        std::fs::create_dir(&backup).unwrap();
        let dated = |started_ms: i64| {
            let text = json!({ "format": FORMAT, "started_ms": started_ms }).to_string();
            std::fs::write(backup.join("backup.json"), text).unwrap();
            first_wait(target.path(), hour)
        };
        let now = UnixMillis::now().0;
        assert_eq!(dated(now - 2 * 3_600_000), Duration::ZERO);
        let left = dated(now - 600_000);
        assert!(left > Duration::from_secs(2_900) && left <= Duration::from_secs(3_000));
        assert_eq!(dated(now + 864_000_000), hour, "a clock that ran ahead");
    }

    #[test]
    fn a_backup_that_is_told_to_stop_gives_up_and_the_next_one_clears_what_it_left() {
        let dir = tempfile::tempdir().unwrap();
        let (data, target) = (dir.path().join("data"), dir.path().join("backups"));
        std::fs::create_dir(&data).unwrap();
        let store =
            Store::open(data.join(crate::METADATA_FILE), crate::Durability::Normal).unwrap();
        let objects = Objects::open(&data).unwrap();
        create_unless(
            &store,
            &objects,
            &data,
            &target,
            "test",
            Made::ByHand,
            &|| true,
        )
        .unwrap_err();
        assert!(list(&target).unwrap().is_empty());
        let report = create(&store, &objects, &data, &target, "test", Made::ByHand).unwrap();
        assert_eq!(report.partials_removed, 1);
        assert_eq!(list(&target).unwrap(), [report.id]);
    }
}
