use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use sentinel_pipeline::schema::{Cache, valid_cache_path};
use sentinel_protocol::cache::Class;

use crate::{
    attach::{self, Attached, Stats, Target, entry_key},
    clone::{self, Backend, Times, Tree},
    lease::{self, Lease},
    manifest::{self, Basis, FilesBlob, Request},
    outcome::{Miss, Outcome},
    publish::MAX_WALK_DEPTH,
    scope::{self, Scope},
    settled, times,
};

const MAX_CURRENT_BYTES: u64 = 128;

const FIRST_TOUCH_BYTES: usize = 4 * 1024;

/// How far ahead of this machine's clock a restored time may be. Every source has to become newer than it, which a
/// job can wait for this long; what is further ahead was made on a machine whose clock is wrong.
const CLOCK_AHEAD: Duration = Duration::from_secs(2);

fn ns(started: Instant) -> u64 {
    started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
}

#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub cache_root: &'a Path,
    pub workspace: &'a Path,
    pub workspace_mount: &'a str,
    pub backend: Backend,
    /// When the checkout of this workspace began: no file it wrote is older.
    pub checkout_began: SystemTime,
    /// The compiler entries already restored into this workspace. Restore those first: what they were built beside
    /// decides which times every other entry's files get.
    pub compiled: &'a [Attached],
    /// Where the scratch directories of overlay mounts go, on the workspace's file system and outside the workspace.
    /// `None` when the job's sandbox cannot mount one: every target is then a copy.
    pub overlay: Option<&'a Path>,
}

pub fn restore(
    env: &Context<'_>,
    decl: &Cache,
    key: Option<String>,
    scope: Scope,
    owner: &str,
) -> Attached {
    restore_remote(env, decl, key, scope, owner, None)
}

pub fn restore_remote(
    env: &Context<'_>,
    decl: &Cache,
    key: Option<String>,
    scope: Scope,
    owner: &str,
    remote: Option<crate::remote::Policy<'_>>,
) -> Attached {
    let key = key.unwrap_or_default();
    let compat = attach::declared_compat(decl, &key, scope.platform);
    let mut attached = Attached {
        name: decl.name.clone(),
        scope,
        key,
        compat,
        generation: None,
        outcome: Outcome::Miss(Miss::Absent),
        refused: false,
        basis: Basis::default(),
        at: None,
        newest: None,
        targets: Vec::with_capacity(decl.paths.len()),
        finished: false,
        lease: None,
        stats: Stats::default(),
    };

    let mut usable = !attached.key.is_empty();
    for (index, declared) in decl.paths.iter().enumerate() {
        let (target, miss) = target(env, &decl.name, index, declared);
        attached.targets.push(target);
        usable &= miss.is_none();
    }
    if !usable {
        attached.refused = true;
        attached.outcome = Outcome::Miss(Miss::Invalid);
        return attached;
    }

    let entry_dir = attached
        .scope
        .entry_dir(env.cache_root, entry_key(decl.class, &attached.key));
    // Pin before trusting `current`, and re-read it under the pin: GC cannot reclaim the
    // generation between the read and the clone.
    let started = Instant::now();
    let probe = current(&entry_dir);
    let mut lookup_ns = ns(started);
    let lease = match probe {
        Ok(_) => {
            let waited = Instant::now();
            let pinned = Lease::acquire(&entry_dir, owner, lease::DEFAULT_TTL);
            attached.stats.lock_wait_ns = Some(ns(waited));
            match pinned {
                Ok(lease) => Some(lease),
                Err(_) => {
                    attached.stats.lookup_ns = Some(lookup_ns);
                    attached.outcome = Outcome::Miss(Miss::Unavailable);
                    return attached;
                }
            }
        }
        Err(_) => None,
    };
    let started = Instant::now();
    let found = match probe {
        Err(miss) => Err(miss),
        Ok(_) => {
            let want = Request {
                scope: &attached.scope,
                key: &attached.key,
                compat: &attached.compat,
                paths: attached.paths(),
            };
            current(&entry_dir)
                .map(|(name, dir)| (name, dir.clone(), manifest::lookup(&dir, &want)))
        }
    };
    lookup_ns += ns(started);
    attached.stats.lookup_ns = Some(lookup_ns);
    let (name, gen_dir, hit, lease) = match (found, lease) {
        (Ok((name, dir, Outcome::Hit(hit))), Some(lease)) => (name, dir, hit, lease),
        (Ok((_, _, Outcome::Hit(_))), None) => {
            attached.outcome = Outcome::Miss(Miss::Unavailable);
            return attached;
        }
        (Ok((_, _, Outcome::Miss(miss))), _) | (Err(miss), _) => {
            attached.outcome = Outcome::Miss(miss);
            if let Some(policy) = remote {
                match crate::remote::hydrate(env, &mut attached, owner, policy) {
                    crate::remote::Hydro::Served(hydrated) => {
                        attached.outcome = Outcome::Hit(Box::new(hydrated.hit));
                        attached.generation = Some(hydrated.generation);
                        attached.lease = Some(hydrated.lease);
                    }
                    crate::remote::Hydro::Nothing => {}
                    crate::remote::Hydro::Refused(miss) => attached.outcome = Outcome::Miss(miss),
                }
            }
            return attached;
        }
    };

    let started = Instant::now();
    attached.stats.reflink = env.backend == Backend::Reflink;
    match materialize(env, &gen_dir, &hit.manifest, &mut attached) {
        Ok(blob) => {
            attached.stats.clone_ns = Some(ns(started));
            attached.stats.first_touch_ns = first_touch(&blob, &attached.targets);
            crate::gc::touch(&entry_dir);
            attached.basis = blob.basis;
            attached.generation = Some(name);
            attached.lease = Some(lease);
            attached.outcome = Outcome::Hit(hit);
        }
        Err(miss) => {
            let miss = if miss == Miss::Corrupt && !gen_dir.is_dir() {
                Miss::Unavailable
            } else {
                miss
            };
            attached.outcome = Outcome::Miss(miss);
        }
    }
    attached
}

fn current(entry: &Path) -> Result<(String, PathBuf), Miss> {
    let file = fs::File::open(entry.join(scope::CURRENT_NAME)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Miss::Absent,
        _ => Miss::Unavailable,
    })?;
    let mut raw = Vec::new();
    file.take(MAX_CURRENT_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Miss::Unavailable)?;
    if raw.len() as u64 > MAX_CURRENT_BYTES {
        return Err(Miss::Corrupt);
    }
    let text = std::str::from_utf8(&raw).map_err(|_| Miss::Corrupt)?;
    let name = text.strip_suffix('\n').unwrap_or(text);
    if !gen_name_shape(name) {
        return Err(Miss::Corrupt);
    }
    Ok((name.to_owned(), entry.join(name)))
}

fn gen_name_shape(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("gen-") else {
        return false;
    };
    let Some((ms, rand)) = rest.rsplit_once('-') else {
        return false;
    };
    !ms.is_empty()
        && ms.bytes().all(|b| b.is_ascii_digit())
        && rand.len() == 8
        && rand.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn files_blob(gen_dir: &Path, manifest: &manifest::Manifest) -> Result<FilesBlob, Miss> {
    let file = fs::File::open(gen_dir.join(scope::FILES_NAME)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Miss::Corrupt,
        _ => Miss::Unavailable,
    })?;
    let mut raw = Vec::new();
    file.take(manifest::MAX_FILES_BLOB_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Miss::Unavailable)?;
    if raw.len() as u64 > manifest::MAX_FILES_BLOB_BYTES
        || blake3::hash(&raw).as_bytes() != &manifest.files_digest
    {
        return Err(Miss::Corrupt);
    }
    FilesBlob::decode(&raw)
}

/// The target a payload path belongs to and the path below it, which is empty for the target itself.
fn payload_parts(path: &str) -> Option<(usize, &str)> {
    let rest = path.strip_prefix("payload/")?;
    let (index, rel) = rest.split_once('/').unwrap_or((rest, ""));
    Some((index.parse().ok()?, rel))
}

fn check_payload_tree(src: &Path, listed: &Tree<'_>) -> Result<(), Miss> {
    let files: HashMap<&str, u64> = listed.files.iter().map(|(p, e)| (*p, e.size)).collect();
    let dirs: HashSet<&str> = listed.dirs.iter().map(|(p, _)| *p).collect();
    if files.len() != listed.files.len() || dirs.len() != listed.dirs.len() {
        return Err(Miss::Invalid);
    }
    let mut stack = vec![(src.to_path_buf(), String::new(), 0usize)];
    let mut seen = 0usize;
    let mut key = String::new();
    while let Some((dir, rel, depth)) = stack.pop() {
        if depth >= MAX_WALK_DEPTH || !dirs.contains(rel.as_str()) {
            return Err(Miss::Corrupt);
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Miss::Corrupt),
            Err(_) => return Err(Miss::Unavailable),
        };
        for child in entries {
            let child = child.map_err(|_| Miss::Unavailable)?;
            let meta = child.metadata().map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => Miss::Corrupt,
                _ => Miss::Unavailable,
            })?;
            let file_name = child.file_name();
            let Some(name) = file_name.to_str() else {
                return Err(Miss::Corrupt);
            };
            key.clear();
            if !rel.is_empty() {
                key.push_str(&rel);
                key.push('/');
            }
            key.push_str(name);
            if meta.is_dir() {
                stack.push((child.path(), key.clone(), depth + 1));
            } else if meta.is_file() && files.get(key.as_str()) == Some(&meta.len()) {
                seen += 1;
            } else {
                return Err(Miss::Corrupt);
            }
        }
    }
    if seen != files.len() {
        return Err(Miss::Corrupt);
    }
    Ok(())
}

fn trees(blob: &FilesBlob, targets: usize) -> Option<Vec<Tree<'_>>> {
    let mut trees: Vec<Tree<'_>> = (0..targets).map(|_| Tree::default()).collect();
    for dir in &blob.dirs {
        let (index, rel) = payload_parts(&dir.path)?;
        trees.get_mut(index)?.dirs.push((rel, dir.mtime));
    }
    for entry in &blob.entries {
        let (index, rel) = payload_parts(&entry.path).filter(|(_, rel)| !rel.is_empty())?;
        trees.get_mut(index)?.files.push((rel, entry));
    }
    Some(trees)
}

/// The times a generation's files get. A dependency that a restored compiler output was not built with has to look
/// newer than that output, however old it is, and where possible still older than the checkout.
fn times_for(env: &Context<'_>, manifest: &manifest::Manifest) -> Times {
    if manifest.boundary.class == Class::Compiler {
        return Times::Listed;
    }
    let checkout = times::second_before(times::to_ns(env.checkout_began - times::TICK));
    let newer = || {
        let built = env.compiled.iter().filter_map(|c| c.newest).max();
        Times::At(built.map_or(checkout, |built| checkout.max(times::second_after(built))))
    };
    let mut times = Times::Listed;
    for compiled in env.compiled.iter().filter(|c| c.outcome.is_hit()) {
        times = match (compiled.basis.with(&manifest.files_digest), times) {
            (None, _) => return newer(),
            (Some(b), Times::At(at)) => Times::At(b.at.map_or(at, |own| own.max(at))),
            (Some(b), times) => b.at.map_or(times, Times::At),
        };
    }
    times
}

pub(crate) fn materialize(
    env: &Context<'_>,
    gen_dir: &Path,
    manifest: &manifest::Manifest,
    attached: &mut Attached,
) -> Result<FilesBlob, Miss> {
    let targets = &attached.targets;
    let blob = files_blob(gen_dir, manifest)?;
    let trees = trees(&blob, targets.len()).ok_or(Miss::Invalid)?;
    for (index, tree) in trees.iter().enumerate() {
        let src = gen_dir.join("payload").join(index.to_string());
        match fs::symlink_metadata(&src) {
            Ok(meta) if meta.is_dir() => check_payload_tree(&src, tree)?,
            Ok(_) => return Err(Miss::Corrupt),
            Err(e) if e.kind() == io::ErrorKind::NotFound && tree.files.is_empty() => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Miss::Corrupt),
            Err(_) => return Err(Miss::Unavailable),
        }
    }
    let times = times_for(env, manifest);
    let newest = match times {
        Times::At(at) => Some(at),
        Times::Listed => {
            let files = blob.entries.iter().map(|e| e.mtime);
            files.chain(blob.dirs.iter().map(|d| d.mtime)).max()
        }
    };
    if newest.is_some_and(|newest| times::from_ns(newest) > SystemTime::now() + CLOCK_AHEAD) {
        return Err(Miss::Unavailable);
    }
    settled::ensure(gen_dir, &blob)?;
    let mut overlays = vec![None; targets.len()];
    for (index, (tree, target)) in trees.iter().zip(targets).enumerate() {
        let src = gen_dir.join("payload").join(index.to_string());
        // The sealed tree can only be shown as it is: with other times than it carries, it has to be copied.
        if let Some(scratch) = env.overlay
            && target.mount
            && times == Times::Listed
            && let Some((_, mtime)) = tree.dirs.iter().find(|(rel, _)| rel.is_empty())
        {
            let work = scratch.join(&attached.name).join(index.to_string());
            clone::open_dirs(&src, tree)
                .and_then(|()| clone::upper(&target.dir, *mtime))
                .and_then(|()| fs::create_dir_all(&work))
                .map_err(|_| Miss::Unavailable)?;
            overlays[index] = Some(attach::Overlay { lower: src, work });
            attached.stats.files += tree.files.len() as u64;
            attached.stats.bytes += tree.files.iter().map(|(_, e)| e.size).sum::<u64>();
            continue;
        }
        match clone::tree(tree, &src, &target.dir, times, env.backend) {
            Ok(cloned) => {
                attached.stats.files += cloned.files;
                attached.stats.bytes += cloned.bytes;
                attached.stats.copied_bytes += cloned.copied_bytes;
            }
            Err(e) => {
                for target in targets {
                    let _ = clone::empty(&target.dir);
                }
                return Err(match e.kind() {
                    io::ErrorKind::NotFound => Miss::Corrupt,
                    _ => Miss::Unavailable,
                });
            }
        }
    }
    attached.at = match times {
        Times::Listed => None,
        Times::At(at) => Some(at),
    };
    attached.newest = newest;
    for (target, overlay) in attached.targets.iter_mut().zip(overlays) {
        target.overlay = overlay;
    }
    Ok(blob)
}

pub(crate) fn first_touch(blob: &FilesBlob, targets: &[Target]) -> Option<u64> {
    if blob.entries.is_empty() {
        return None;
    }
    let mut largest: Vec<Option<(u64, &str)>> = vec![None; targets.len()];
    for entry in &blob.entries {
        let Some((index, rel)) = payload_parts(&entry.path) else {
            continue;
        };
        let Some(slot) = largest.get_mut(index) else {
            continue;
        };
        match slot {
            Some((size, _)) if *size >= entry.size => {}
            _ => *slot = Some((entry.size, rel)),
        }
    }
    let started = Instant::now();
    let mut sampled = false;
    for (target, pick) in targets.iter().zip(&largest) {
        let Some((_, rel)) = pick else {
            continue;
        };
        let shown = target.overlay.as_ref().map_or(&target.dir, |o| &o.lower);
        let Ok(mut file) = fs::File::open(shown.join(rel)) else {
            continue;
        };
        sampled |= file.read(&mut [0u8; FIRST_TOUCH_BYTES]).is_ok();
    }
    if sampled { Some(ns(started)) } else { None }
}

fn target(env: &Context<'_>, name: &str, index: usize, declared: &str) -> (Target, Option<Miss>) {
    // `:` and `,` separate fields of a bind-mount spec, so such a path would fail `podman create`.
    let unmountable = declared.starts_with('/') && declared.contains([':', ',']);
    if !valid_cache_path(declared) || unmountable {
        return (
            Target {
                declared: declared.to_owned(),
                root: env.workspace.to_path_buf(),
                dir: env.workspace.to_path_buf(),
                container: declared.to_owned(),
                mount: false,
                overlay: None,
            },
            Some(Miss::Invalid),
        );
    }
    let (dir, container, mount, rel) = match declared.strip_prefix('/') {
        Some(rest) => {
            let mount_rel = env.workspace_mount.trim_start_matches('/');
            let under_mount = rest == mount_rel || rest.starts_with(&format!("{mount_rel}/"));
            let rel = Path::new(attach::PRIVATE_DIR)
                .join(name)
                .join(index.to_string());
            (
                env.workspace.join(&rel),
                declared.to_owned(),
                true,
                (rel, under_mount),
            )
        }
        None => {
            let reserved = declared.split('/').next() == Some(attach::PRIVATE_DIR);
            (
                env.workspace.join(declared),
                format!("{}/{declared}", env.workspace_mount),
                false,
                (PathBuf::from(declared), reserved),
            )
        }
    };
    let (rel, refused) = rel;
    let target = Target {
        declared: declared.to_owned(),
        root: env.workspace.to_path_buf(),
        dir,
        container,
        mount,
        overlay: None,
    };
    if refused {
        return (
            Target {
                mount: false,
                ..target
            },
            Some(Miss::Invalid),
        );
    }
    match create_under(env.workspace, &rel) {
        Ok(()) => (target, None),
        Err(miss) => (
            Target {
                mount: false,
                ..target
            },
            Some(miss),
        ),
    }
}

fn create_under(root: &Path, rel: &Path) -> Result<(), Miss> {
    let mut cur = root.to_path_buf();
    let components: Vec<_> = rel.iter().collect();
    for (i, comp) in components.iter().enumerate() {
        cur.push(comp);
        let last = i + 1 == components.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.is_dir() => {}
            Ok(meta) if meta.file_type().is_symlink() => {
                if !last {
                    // Following it would write wherever the checkout's link points.
                    return Err(Miss::Invalid);
                }
                fs::remove_file(&cur).map_err(|_| Miss::Unavailable)?;
                fs::create_dir(&cur).map_err(|_| Miss::Unavailable)?;
            }
            Ok(_) => {
                if !last {
                    return Err(Miss::Invalid);
                }
                fs::remove_file(&cur).map_err(|_| Miss::Unavailable)?;
                fs::create_dir(&cur).map_err(|_| Miss::Unavailable)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|_| Miss::Unavailable)?;
            }
            Err(_) => return Err(Miss::Unavailable),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sentinel_core::{RepoId, TenantId, UnixMillis};
    use sentinel_pipeline::expr::Template;
    use sentinel_protocol::{
        cache::{Class, Trust},
        negotiate::Arch,
    };

    use super::*;
    use crate::{
        attach,
        manifest::{Beside, DirEntry, FileEntry, Manifest},
        outcome::Hit,
        scope::{Os, Platform},
    };

    const KEY: &str = "deps-aa00bb11";
    const MOUNT: &str = "/workspace";
    const LISTED: i64 = 1_600_000_000_123_456_789;

    fn scope() -> Scope {
        Scope::new(
            TenantId::new(),
            RepoId::new(),
            Class::Dependencies,
            Trust::Protected,
            Platform {
                os: Os::Linux,
                arch: Arch::X86_64,
            },
            Scope::toolchain_digest(b"img@sha256:11"),
            "deps",
        )
        .unwrap()
    }

    fn decl(paths: &[&str]) -> Cache {
        Cache {
            name: "deps".into(),
            class: Class::Dependencies,
            key: Template::parse(KEY).unwrap(),
            paths: paths.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    struct Seal<'a> {
        entry_of: &'a Scope,
        entry_key: &'a str,
        recorded: &'a Scope,
        recorded_key: &'a str,
        decl: &'a Cache,
        sealed: bool,
        basis: Basis,
        mtime: i64,
        payloads: &'a [&'a [(&'a str, &'a [u8])]],
    }

    impl<'a> Seal<'a> {
        fn at(
            recorded: &'a Scope,
            key: &'a str,
            decl: &'a Cache,
            payloads: &'a [&'a [(&'a str, &'a [u8])]],
        ) -> Seal<'a> {
            Seal {
                entry_of: recorded,
                entry_key: key,
                recorded,
                recorded_key: key,
                decl,
                sealed: true,
                basis: Basis::default(),
                mtime: LISTED,
                payloads,
            }
        }
    }

    fn seal(cache_root: &Path, s: &Seal<'_>) -> (PathBuf, PathBuf) {
        let entry_dir = s
            .entry_of
            .entry_dir(cache_root, attach::entry_key(s.entry_of.class, s.entry_key));
        let name = scope::gen_name(1_700_000_000_000, 0x00ab_cdef);
        let gdir = entry_dir.join(&name);
        fs::create_dir_all(&gdir).unwrap();
        let mut entries = Vec::new();
        let mut total = 0u64;
        for (i, files) in s.payloads.iter().enumerate() {
            for (rel, body) in *files {
                let path = gdir.join("payload").join(i.to_string()).join(rel);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, body).unwrap();
                entries.push(FileEntry {
                    path: format!("payload/{i}/{rel}"),
                    size: body.len() as u64,
                    digest: *blake3::hash(body).as_bytes(),
                    mode: 0o644,
                    mtime: s.mtime,
                });
                total += body.len() as u64;
            }
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let dirs: std::collections::BTreeSet<&str> = entries
            .iter()
            .flat_map(|e| {
                e.path
                    .match_indices('/')
                    .skip(1)
                    .map(|(at, _)| &e.path[..at])
            })
            .collect();
        let dirs = dirs.into_iter().map(|path| DirEntry {
            path: path.to_owned(),
            mtime: s.mtime,
        });
        let blob = FilesBlob {
            dirs: dirs.collect(),
            entries,
            basis: s.basis.clone(),
        };
        fs::write(gdir.join(scope::FILES_NAME), blob.encode()).unwrap();
        let mut manifest = Manifest::writing(
            s.recorded,
            s.recorded_key,
            attach::declared_compat(s.decl, s.recorded_key, s.recorded.platform),
            attach::paths_digest(s.decl.paths.iter().map(String::as_str)),
        );
        manifest.bytes = total;
        manifest.files = s.payloads.iter().map(|p| p.len() as u32).sum();
        manifest.files_digest = blob.digest();
        if s.sealed {
            manifest.seal(UnixMillis(1_700_000_000_001));
        }
        fs::write(gdir.join(scope::MANIFEST_NAME), manifest.encode()).unwrap();
        fs::write(entry_dir.join(scope::CURRENT_NAME), format!("{name}\n")).unwrap();
        (entry_dir, gdir)
    }

    fn env<'a>(root: &'a Path, ws: &'a Path) -> Context<'a> {
        Context {
            cache_root: root,
            workspace: ws,
            workspace_mount: MOUNT,
            backend: Backend::Copy,
            checkout_began: SystemTime::now(),
            compiled: &[],
            overlay: None,
        }
    }

    fn restore_one(root: &Path, ws: &Path, decl: &Cache, want: Scope) -> Attached {
        restore(
            &env(root, ws),
            decl,
            Some(KEY.to_owned()),
            want,
            "attempt-1",
        )
    }

    fn hit(attached: &Attached) -> &Hit {
        match &attached.outcome {
            Outcome::Hit(hit) => hit,
            other => panic!("expected a hit, got {other:?}"),
        }
    }

    fn miss(attached: &Attached) -> Miss {
        match attached.outcome {
            Outcome::Miss(miss) => miss,
            _ => panic!("expected a miss, got {:?}", attached.outcome),
        }
    }

    #[test]
    fn a_hit_clones_every_payload_into_its_target() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["vendor", "cache/locked"]);
        seal(
            &root,
            &Seal::at(
                &s,
                KEY,
                &d,
                &[&[("a/lib", b"lib"), ("b", b"bb")], &[("only", b"o")]],
            ),
        );
        let a = restore_one(&root, &ws, &d, s.clone());
        assert_eq!(hit(&a).manifest.key, KEY);
        assert_eq!(a.generation.as_deref().map(|g| &g[..4]), Some("gen-"));
        assert!(a.lease.is_some(), "the pin is held for the attempt");
        assert_eq!(fs::read(ws.join("vendor/a/lib")).unwrap(), b"lib");
        assert_eq!(fs::read(ws.join("vendor/b")).unwrap(), b"bb");
        assert_eq!(fs::read(ws.join("cache/locked/only")).unwrap(), b"o");
        fs::write(ws.join("vendor/b"), b"job wrote").unwrap();
        let entry = s.entry_dir(&root, attach::entry_key(Class::Dependencies, KEY));
        let gen_dir = entry.join(a.generation.as_ref().unwrap());
        assert_eq!(fs::read(gen_dir.join("payload/0/b")).unwrap(), b"bb");
        assert!(a.stats.lookup_ns.is_some());
        assert!(a.stats.lock_wait_ns.is_some());
        assert!(a.stats.clone_ns.is_some());
        assert!(a.stats.first_touch_ns.is_some());
        assert_eq!(a.stats.files, 3);
        assert_eq!(a.stats.bytes, 6);
        assert_eq!(a.stats.copied_bytes, 6);
        assert!(!a.stats.reflink);
        let lease_file = a.lease.as_ref().unwrap().path().to_path_buf();
        assert!(lease_file.exists());
    }

    #[test]
    fn an_absent_entry_is_a_miss_but_the_targets_are_writable() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let d = decl(&["vendor"]);
        let a = restore_one(&root, &ws, &d, scope());
        assert_eq!(miss(&a), Miss::Absent);
        assert!(a.generation.is_none() && a.lease.is_none());
        fs::write(a.targets[0].dir.join("fresh"), b"x").unwrap();
        assert!(a.targets[0].dir.is_dir());
        assert!(a.stats.lookup_ns.is_some(), "the lookup ran and failed");
        assert!(a.stats.clone_ns.is_none(), "a miss never clones");
        assert!(
            a.stats.first_touch_ns.is_none(),
            "nothing materialized to touch"
        );
    }

    #[test]
    fn a_hit_without_listed_files_measures_no_first_touch() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["vendor"]);
        seal(&root, &Seal::at(&s, KEY, &d, &[&[]]));
        let a = restore_one(&root, &ws, &d, s);
        assert!(a.outcome.is_hit());
        assert_eq!(a.stats.files, 0);
        assert!(a.stats.clone_ns.is_some());
        assert!(a.stats.first_touch_ns.is_none());
    }

    #[test]
    fn unsealed_corrupt_and_overlong_states_are_explainable_misses() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["v"]);
        let (entry, _) = seal(
            &root,
            &Seal {
                sealed: false,
                ..Seal::at(&s, KEY, &d, &[&[("x", b"x")]])
            },
        );
        let a = restore_one(&root, &ws, &d, s.clone());
        assert_eq!(miss(&a), Miss::Unsealed);
        fs::write(entry.join(scope::CURRENT_NAME), b"not-a-generation\n").unwrap();
        let a = restore_one(&root, &ws, &d, s.clone());
        assert_eq!(miss(&a), Miss::Corrupt);
        fs::write(entry.join(scope::CURRENT_NAME), vec![b'g'; 200]).unwrap();
        let a = restore_one(&root, &ws, &d, s.clone());
        assert_eq!(miss(&a), Miss::Corrupt);
    }

    #[test]
    fn a_files_blob_that_lies_about_its_digest_is_corrupt() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["v"]);
        let (_, gdir) = seal(&root, &Seal::at(&s, KEY, &d, &[&[("x", b"x")]]));
        fs::write(gdir.join(scope::FILES_NAME), FilesBlob::default().encode()).unwrap();
        let a = restore_one(&root, &ws, &d, s);
        assert_eq!(miss(&a), Miss::Corrupt);
        assert!(a.lease.is_none(), "the pin is dropped with the miss");
    }

    #[test]
    fn a_listing_that_escapes_its_payload_is_invalid() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["v"]);
        let (_, gdir) = seal(&root, &Seal::at(&s, KEY, &d, &[&[("x", b"x")]]));
        let blob = FilesBlob {
            entries: vec![FileEntry {
                path: "payload/9/elsewhere".into(),
                size: 1,
                digest: *blake3::hash(b"x").as_bytes(),
                mode: 0o644,
                mtime: 0,
            }],
            ..FilesBlob::default()
        };
        fs::write(gdir.join(scope::FILES_NAME), blob.encode()).unwrap();
        let mut m = Manifest::writing(
            &s,
            KEY,
            attach::declared_compat(&d, KEY, s.platform),
            attach::paths_digest(["v"]),
        );
        m.bytes = 1;
        m.files = 1;
        m.files_digest = blob.digest();
        m.seal(UnixMillis(1_700_000_000_001));
        fs::write(gdir.join(scope::MANIFEST_NAME), m.encode()).unwrap();
        let a = restore_one(&root, &ws, &d, s);
        assert_eq!(miss(&a), Miss::Invalid);
    }

    #[test]
    fn a_lease_that_cannot_be_acquired_is_unavailable() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["v"]);
        let (entry, _) = seal(&root, &Seal::at(&s, KEY, &d, &[&[("x", b"x")]]));
        fs::write(entry.join(scope::LEASE_NAME), b"not a dir").unwrap();
        let a = restore_one(&root, &ws, &d, s);
        assert_eq!(miss(&a), Miss::Unavailable);
        assert!(a.stats.lookup_ns.is_some() && a.stats.lock_wait_ns.is_some());
        assert!(a.stats.clone_ns.is_none());
    }

    #[test]
    fn wrong_boundaries_are_named_not_confused() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["v"]);
        let mut pr = s.clone();
        pr.trust = Trust::PullRequest;
        seal(
            &root,
            &Seal {
                entry_of: &pr,
                ..Seal::at(&s, KEY, &d, &[&[("x", b"x")]])
            },
        );
        let a = restore_one(&root, &ws, &d, pr);
        assert_eq!(miss(&a), Miss::WrongTrust);
        let mut other_tool = s.clone();
        other_tool.toolchain = Scope::toolchain_digest(b"img@sha256:22");
        seal(
            &root,
            &Seal {
                entry_of: &other_tool,
                ..Seal::at(&s, KEY, &d, &[&[("x", b"x")]])
            },
        );
        let a = restore_one(&root, &ws, &d, other_tool);
        assert_eq!(miss(&a), Miss::WrongToolchain);
        seal(
            &root,
            &Seal {
                recorded_key: "deps-ff00",
                ..Seal::at(&s, KEY, &d, &[&[("x", b"x")]])
            },
        );
        let a = restore_one(&root, &ws, &d, s);
        assert_eq!(miss(&a), Miss::WrongKey);
    }

    #[test]
    fn absolute_paths_become_private_dirs_and_mounts() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["/opt/ccache"]);
        seal(&root, &Seal::at(&s, KEY, &d, &[&[("bin", b"b")]]));
        let a = restore_one(&root, &ws, &d, s);
        hit(&a);
        let t = &a.targets[0];
        assert!(t.mount);
        assert_eq!(t.container, "/opt/ccache");
        assert!(t.dir.starts_with(ws.join(attach::PRIVATE_DIR)));
        assert_eq!(fs::read(t.dir.join("bin")).unwrap(), b"b");
    }

    #[test]
    fn unusable_paths_are_refused_without_touching_the_store() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        for paths in [
            &["../up"][..],
            &["/workspace/evil"][..],
            &[".sentinel-cache/x"][..],
        ] {
            let d = decl(paths);
            let a = restore_one(&root, &ws, &d, s.clone());
            assert_eq!(miss(&a), Miss::Invalid, "{paths:?}");
            assert!(a.stats.lookup_ns.is_none(), "{paths:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_parent_is_refused_not_followed() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, ws.join("link")).unwrap();
        let a = restore_one(&root, &ws, &decl(&["link/sub"]), scope());
        assert_eq!(miss(&a), Miss::Invalid);
        symlink(&outside, ws.join("leaf")).unwrap();
        let a = restore_one(&root, &ws, &decl(&["leaf"]), scope());
        assert_eq!(miss(&a), Miss::Absent);
        assert!(a.targets[0].dir.is_dir());
        assert!(
            !fs::symlink_metadata(&a.targets[0].dir)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn a_failed_materialization_leaves_empty_targets() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["one", "two"]);
        let (_, gdir) = seal(
            &root,
            &Seal::at(&s, KEY, &d, &[&[("lib.so", &[1u8; 4096])], &[("x", b"x")]]),
        );
        fs::remove_file(gdir.join("payload/1/x")).unwrap();
        let a = restore_one(&root, &ws, &d, s);
        assert_eq!(miss(&a), Miss::Corrupt);
        assert!(a.lease.is_none(), "the pin is dropped with the miss");
        for target in &a.targets {
            assert!(target.dir.is_dir(), "the target is still writable");
            assert_eq!(
                fs::read_dir(&target.dir).unwrap().count(),
                0,
                "no partial payload in {}",
                target.declared
            );
        }
    }

    #[test]
    fn an_unmountable_absolute_path_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        for path in ["/opt/a:b", "/opt/a,b"] {
            let a = restore_one(&root, &ws, &decl(&[path]), scope());
            assert_eq!(miss(&a), Miss::Invalid, "{path}");
            assert!(!a.targets[0].mount, "{path} is never bound in");
        }
        let a = restore_one(&root, &ws, &decl(&["/workspace/evil"]), scope());
        assert_eq!(miss(&a), Miss::Invalid);
        assert!(!a.targets[0].mount);
    }

    #[test]
    fn paths_in_another_order_are_another_payload() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["one", "two"]);
        seal(
            &root,
            &Seal::at(&s, KEY, &d, &[&[("a", b"first")], &[("b", b"second")]]),
        );
        for paths in [&["two", "one"][..], &["one"][..], &["one", "three"][..]] {
            let a = restore_one(&root, &ws, &decl(paths), s.clone());
            assert_eq!(miss(&a), Miss::Incompatible, "{paths:?}");
            assert!(!ws.join(paths[0]).join("a").exists() || paths[0] == "one");
        }
        assert!(restore_one(&root, &ws, &d, s).outcome.is_hit());
        assert_eq!(fs::read(ws.join("one/a")).unwrap(), b"first");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_payload_from_another_boot_is_read_before_it_is_served() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let s = scope();
        let d = decl(&["v"]);
        let (_, gdir) = seal(&root, &Seal::at(&s, KEY, &d, &[&[("x", b"good")]]));
        let marker = gdir.join(settled::BOOT_NAME);

        fs::write(&marker, b"another boot\n").unwrap();
        assert!(restore_one(&root, &ws, &d, s.clone()).outcome.is_hit());
        assert_ne!(fs::read(&marker).unwrap(), b"another boot\n");

        fs::write(&marker, b"another boot\n").unwrap();
        fs::write(gdir.join("payload/0/x"), b"torn").unwrap();
        assert_eq!(miss(&restore_one(&root, &ws, &d, s)), Miss::Corrupt);
    }

    fn compiler() -> (Scope, Cache) {
        let mut s = scope();
        s.class = Class::Compiler;
        let mut d = decl(&["target"]);
        d.class = Class::Compiler;
        (s, d)
    }

    #[test]
    fn output_from_a_clock_that_is_far_ahead_is_not_served() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let (s, d) = compiler();
        for (ahead, served) in [(3_600_000, false), (10, true)] {
            let mtime = times::to_ns(SystemTime::now() + Duration::from_millis(ahead));
            seal(
                &root,
                &Seal {
                    mtime,
                    ..Seal::at(&s, KEY, &d, &[&[("app", b"built")]])
                },
            );
            let a = restore_one(&root, &ws, &d, s.clone());
            assert_eq!(a.outcome.is_hit(), served, "{ahead} ms ahead");
            assert_eq!(a.newest, served.then_some(mtime));
        }
    }

    #[cfg(unix)]
    #[test]
    fn dependencies_keep_their_times_only_beside_output_built_with_them() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let (cs, cd) = compiler();
        let (ds, dd) = (scope(), decl(&["vendor"]));
        let (_, gdir) = seal(&root, &Seal::at(&ds, KEY, &dd, &[&[("lib", b"lib")]]));
        let listing = manifest::read_files(&gdir).unwrap().digest();
        let time = || {
            let meta = fs::metadata(ws.join("vendor/lib")).unwrap();
            times::to_ns(meta.modified().unwrap())
        };

        let alone = restore_one(&root, &ws, &dd, ds.clone());
        assert_eq!((alone.at, time()), (None, LISTED));

        let other = Beside {
            listing: [9; 32],
            at: None,
        };
        let with = |at| Beside { listing, at };
        for (beside, expected) in [
            (vec![other], None),
            (vec![other, with(None)], Some(LISTED)),
            (vec![with(Some(LISTED + 5))], Some(LISTED + 5)),
        ] {
            seal(
                &root,
                &Seal {
                    basis: Basis {
                        sources: None,
                        beside,
                    },
                    ..Seal::at(&cs, KEY, &cd, &[&[("app", b"built")]])
                },
            );
            let built = [restore_one(&root, &ws, &cd, cs.clone())];
            let env = Context {
                compiled: &built,
                overlay: None,
                ..env(&root, &ws)
            };
            let a = restore(&env, &dd, Some(KEY.to_owned()), ds.clone(), "attempt-1");
            assert!(a.outcome.is_hit());
            match expected {
                Some(at) => assert_eq!(time(), at),
                None => {
                    assert_eq!(a.at, Some(time()));
                    assert!(time() > LISTED && time() < times::to_ns(env.checkout_began));
                }
            }
        }
    }

    #[test]
    fn an_unrenderable_key_is_an_explainable_miss() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let d = decl(&["v"]);
        let a = restore(&env(&root, &ws), &d, None, scope(), "attempt-1");
        assert_eq!(miss(&a), Miss::Invalid);
        assert!(a.targets[0].dir.is_dir());
    }
}
