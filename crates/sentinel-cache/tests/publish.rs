use std::{
    assert_matches, fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use sentinel_cache::{
    attach::{Attached, Stats, Target},
    lease::WriteLock,
    manifest::{Compat, FileEntry, FilesBlob, Manifest, read_files},
    outcome::{Miss, Outcome},
    publish::{PublishError, Published, SkipReason},
    scope::{self, Os, Platform, Scope},
};
use sentinel_core::{RepoId, TenantId, UnixMillis};
use sentinel_protocol::{cache::Class, cache::Trust, negotiate::Arch};

fn test_scope(trust: Trust) -> Scope {
    Scope::new(
        TenantId::new(),
        RepoId::new(),
        Class::Dependencies,
        trust,
        Platform {
            os: Os::Linux,
            arch: Arch::X86_64,
        },
        Scope::toolchain_digest(b"rust linux test"),
        "deps",
    )
    .unwrap()
}

fn compat() -> Compat {
    Compat::Dependencies {
        lock: *blake3::hash(b"Cargo.lock").as_bytes(),
        installer: "cargo".to_owned(),
        flags: "--locked".to_owned(),
        abi: "test".to_owned(),
    }
}

fn target(dir: PathBuf) -> Target {
    Target {
        declared: dir.to_string_lossy().into_owned(),
        root: dir.parent().unwrap().to_path_buf(),
        dir,
        container: "/workspace/cache".to_owned(),
        mount: false,
        overlay: None,
    }
}

fn attached(scope: Scope, targets: Vec<Target>) -> Attached {
    Attached {
        name: scope.name.clone(),
        scope,
        key: "deps-deadbeef".to_owned(),
        compat: compat(),
        generation: None,
        outcome: Outcome::Miss(Miss::Absent),
        refused: false,
        basis: Default::default(),
        at: None,
        keeps: false,
        newest: None,
        targets,
        finished: false,
        lease: None,
        stats: Stats::default(),
    }
}

fn never() -> impl Fn() -> bool {
    || false
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn commit(root: &Path, a: &Attached, ms: i64) -> Result<Published, PublishError> {
    commit_inner(root, a, a.scope.trust, ms)
}

fn commit_inner(
    root: &Path,
    a: &Attached,
    trust: Trust,
    ms: i64,
) -> Result<Published, PublishError> {
    sentinel_cache::publish::commit(root, a, trust, UnixMillis(ms), deadline(), &never())
}

fn entry_of(root: &Path, a: &Attached) -> PathBuf {
    a.scope.entry_dir(
        root,
        sentinel_cache::attach::entry_key(a.scope.class, &a.key),
    )
}

fn current_gen(entry: &Path) -> Option<String> {
    fs::read_to_string(entry.join(scope::CURRENT_NAME))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn sealed(entry: &Path, generation: &str) -> (Manifest, FilesBlob) {
    let dir = entry.join(generation);
    let outcome = sentinel_cache::manifest::read(&dir);
    let Outcome::Hit(hit) = outcome else {
        panic!("{generation} is not a sealed generation: {outcome:?}")
    };
    let blob = read_files(&dir).unwrap();
    assert_eq!(
        blob.digest(),
        hit.manifest.files_digest,
        "the files blob must match the manifest's pin"
    );
    assert_eq!(hit.manifest.files as usize, blob.entries.len());
    (hit.manifest, blob)
}

fn put(dir: &Path, rel: &str, bytes: &[u8]) {
    let path = dir.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_commit_seals_a_generation_and_swaps_current() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "a/lib.rlib", b"lib-bytes");
    put(&view, "b/tool", b"tool-bytes");

    let scope = test_scope(Trust::Protected);
    let a = attached(scope, vec![target(view)]);
    let out = commit(&root, &a, 1_000).unwrap();
    let Published::Sealed {
        generation,
        files,
        bytes,
        ..
    } = out
    else {
        panic!("expected a sealed generation, got {out:?}")
    };
    assert_eq!(files, 2);
    assert_eq!(bytes, 9 + 10);

    let entry = entry_of(&root, &a);
    assert_eq!(current_gen(&entry).as_deref(), Some(generation.as_str()));
    let (manifest, blob) = sealed(&entry, &generation);
    assert_eq!(manifest.key, "deps-deadbeef");
    let paths: Vec<&str> = blob.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["payload/0/a/lib.rlib", "payload/0/b/tool"]);
    for e in &blob.entries {
        let staged = fs::read(entry.join(&generation).join(&e.path)).unwrap();
        assert_eq!(*blake3::hash(&staged).as_bytes(), e.digest);
        assert_eq!(staged.len() as u64, e.size);
    }
    let writing = entry.join(scope::WRITING_NAME);
    assert!(!writing.exists() || fs::read_dir(&writing).unwrap().next().is_none());
}

#[test]
fn a_cache_past_its_time_is_noted_until_it_is_stored() {
    use sentinel_cache::publish::{commit as store, too_slow};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "f", b"v1");
    let a = attached(test_scope(Trust::Protected), vec![target(view)]);
    let entry = entry_of(&root, &a);
    let until = Instant::now() + Duration::from_secs(1);
    let asked = AtomicU32::new(0);
    // The disk is what takes the time in life.
    let slowly = || {
        if asked.fetch_add(1, Ordering::Relaxed) > 0 {
            std::thread::sleep(until.saturating_duration_since(Instant::now()));
        }
        false
    };
    let late = store(&root, &a, a.scope.trust, UnixMillis(1_000), until, &slowly);
    assert_matches!(late, Err(PublishError::TimedOut));
    assert!(too_slow(&entry));
    assert_eq!(current_gen(&entry), None);

    assert_matches!(commit(&root, &a, 2_000), Ok(Published::Sealed { .. }));
    assert!(!too_slow(&entry));
}

#[test]
fn a_second_publish_makes_a_distinct_generation_and_swaps() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "f", b"v1");

    let scope = test_scope(Trust::Protected);
    let a = attached(scope, vec![target(view.clone())]);
    let first = commit(&root, &a, 1_000).unwrap();
    let Published::Sealed {
        generation: gen_a, ..
    } = first
    else {
        panic!()
    };

    put(&view, "f", b"v2-longer");
    let mut b = attached(a.scope.clone(), vec![target(view)]);
    b.generation = Some(gen_a.clone());
    let second = commit(&root, &b, 2_000).unwrap();
    let Published::Sealed {
        generation: gen_b, ..
    } = second
    else {
        panic!()
    };

    assert_ne!(gen_a, gen_b);
    let entry = entry_of(&root, &b);
    assert_eq!(current_gen(&entry).as_deref(), Some(gen_b.as_str()));
    sealed(&entry, &gen_a);
    let (_, blob) = sealed(&entry, &gen_b);
    assert_eq!(
        fs::read(entry.join(&gen_b).join(&blob.entries[0].path)).unwrap(),
        b"v2-longer"
    );
}

#[test]
fn a_reader_never_sees_a_torn_current() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    for i in 0..64 {
        put(&view, &format!("d{i}/f"), &[i as u8; 256]);
    }
    let scope = test_scope(Trust::Protected);
    let entry = entry_of(&root, &attached(scope.clone(), vec![]));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = std::thread::spawn({
        let entry = entry.clone();
        let stop = std::sync::Arc::clone(&stop);
        move || {
            while !stop.load(Ordering::Acquire) {
                if let Some(name) = current_gen(&entry) {
                    let dir = entry.join(&name);
                    assert!(dir.is_dir(), "current named {name} but it is absent");
                    assert_matches!(
                        sentinel_cache::manifest::read(&dir),
                        Outcome::Hit(_),
                        "current named {name} before its manifest was sealed"
                    );
                }
            }
        }
    });
    for round in 0..3 {
        let mut a = attached(scope.clone(), vec![target(view.clone())]);
        a.generation = current_gen(&entry);
        put(&view, "d0/f", &[round as u8 + 100; 256]);
        commit(&root, &a, 1_000 + round).unwrap();
    }
    stop.store(true, Ordering::Release);
    reader.join().unwrap();
}

#[test]
fn a_live_writer_lock_makes_a_commit_busy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "f", b"bytes");
    let scope = test_scope(Trust::Protected);
    let a = attached(scope, vec![target(view)]);
    let entry = entry_of(&root, &a);

    let held = WriteLock::acquire(&entry).unwrap().unwrap();
    let out = commit(&root, &a, 1_000).unwrap();
    assert_eq!(out, Published::Skipped(SkipReason::Busy));
    assert!(current_gen(&entry).is_none());
    drop(held);

    let out = commit(&root, &a, 1_000).unwrap();
    assert_matches!(out, Published::Sealed { .. });
}

#[test]
fn a_writer_that_died_a_moment_ago_keeps_nobody_out_and_leaves_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "f", b"bytes");
    let scope = test_scope(Trust::Protected);
    let a = attached(scope, vec![target(view)]);
    let entry = entry_of(&root, &a);

    let writing = entry.join(scope::WRITING_NAME);
    let dead = writing.join("gen-1-00000001");
    fs::create_dir_all(dead.join("payload")).unwrap();
    fs::write(writing.join("transfer"), b"goes on").unwrap();
    // As writers of before named their end, half an hour ahead.
    let ahead = UnixMillis::now().0 + 30 * 60 * 1000;
    fs::write(
        writing.join(sentinel_cache::lease::WRITE_LOCK_NAME),
        format!("{ahead} dead"),
    )
    .unwrap();
    let out = commit(&root, &a, 1_000).unwrap();
    assert_matches!(out, Published::Sealed { .. });
    assert!(!dead.exists() && writing.join("transfer").exists());
}

#[test]
fn cancellation_mid_walk_leaves_current_untouched_and_no_staging() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    for i in 0..600 {
        put(&view, &format!("f{i:04}"), b"x");
    }
    let scope = test_scope(Trust::Protected);
    let a = attached(scope, vec![target(view)]);
    let entry = entry_of(&root, &a);

    let first = sentinel_cache::publish::commit(
        &root,
        &a,
        Trust::Protected,
        UnixMillis(500),
        deadline(),
        &never(),
    )
    .unwrap();
    let Published::Sealed {
        generation: gen_a, ..
    } = first
    else {
        panic!()
    };
    assert_eq!(current_gen(&entry).as_deref(), Some(gen_a.as_str()));

    let calls = AtomicU32::new(0);
    let canceled = || calls.fetch_add(1, Ordering::Relaxed) >= 1;
    let mut b = attached(a.scope.clone(), vec![target(a.targets[0].dir.clone())]);
    b.generation = Some(gen_a.clone());
    put(&b.targets[0].dir, "extra", b"new");
    let out = sentinel_cache::publish::commit(
        &root,
        &b,
        Trust::Protected,
        UnixMillis(600),
        deadline(),
        &canceled,
    )
    .unwrap();
    assert_eq!(out, Published::Skipped(SkipReason::Canceled));
    assert_eq!(current_gen(&entry).as_deref(), Some(gen_a.as_str()));
    let writing = entry.join(scope::WRITING_NAME);
    let staged: Vec<_> = if writing.exists() {
        fs::read_dir(&writing)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("gen-"))
            })
            .collect()
    } else {
        Vec::new()
    };
    assert!(staged.is_empty(), "staging left behind: {staged:?}");
}

#[test]
fn zero_files_across_targets_is_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let empty = tmp.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    let missing = tmp.path().join("never-made");
    let scope = test_scope(Trust::Protected);
    let a = attached(scope, vec![target(empty), target(missing)]);
    let out = commit(&root, &a, 1_000).unwrap();
    assert_eq!(out, Published::Skipped(SkipReason::Empty));
    let entry = entry_of(&root, &a);
    assert!(current_gen(&entry).is_none());
}

#[test]
fn unchanged_content_is_skipped_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "a", b"same-a");
    put(&view, "b", b"same-b");

    let scope = test_scope(Trust::Protected);
    let a = attached(scope.clone(), vec![target(view.clone())]);
    let Published::Sealed {
        generation: gen_a, ..
    } = commit(&root, &a, 1_000).unwrap()
    else {
        panic!()
    };

    let mut b = attached(scope, vec![target(view)]);
    b.generation = Some(gen_a.clone());
    let out = commit(&root, &b, 2_000).unwrap();
    assert_eq!(out, Published::Skipped(SkipReason::Unchanged));
    assert_eq!(
        current_gen(&entry_of(&root, &b)).as_deref(),
        Some(gen_a.as_str())
    );
}

#[test]
fn incremental_publish_reuses_unchanged_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "keep/a", b"keep-a-bytes");
    put(&view, "keep/b", b"keep-b-bytes");
    put(&view, "change", b"old");

    let scope = test_scope(Trust::Protected);
    let a = attached(scope.clone(), vec![target(view.clone())]);
    let Published::Sealed {
        generation: gen_a, ..
    } = commit(&root, &a, 1_000).unwrap()
    else {
        panic!()
    };
    let entry = entry_of(&root, &a);
    let (_, blob_a) = sealed(&entry, &gen_a);

    put(&view, "change", b"new-and-longer");
    let mut b = attached(scope, vec![target(view)]);
    b.generation = Some(gen_a.clone());
    let Published::Sealed {
        generation: gen_b,
        files,
        bytes,
        reused_bytes,
        ..
    } = commit(&root, &b, 2_000).unwrap()
    else {
        panic!()
    };
    let (_, blob_b) = sealed(&entry, &gen_b);
    assert_eq!(files, 3);
    assert_eq!(bytes, 12 + 12 + 14);

    fn by_path<'a>(blob: &'a FilesBlob, p: &str) -> &'a FileEntry {
        blob.entries.iter().find(|e| e.path == p).unwrap()
    }
    for p in ["payload/0/keep/a", "payload/0/keep/b"] {
        assert_eq!(by_path(&blob_a, p).digest, by_path(&blob_b, p).digest);
    }
    let changed = by_path(&blob_b, "payload/0/change");
    assert_eq!(*blake3::hash(b"new-and-longer").as_bytes(), changed.digest);
    assert_ne!(by_path(&blob_a, "payload/0/change").digest, changed.digest);

    let probe = tmp.path().join("probe-src");
    fs::write(&probe, b"p").unwrap();
    if fs::hard_link(&probe, tmp.path().join("probe-dst")).is_ok() {
        assert_eq!(reused_bytes, 24, "unchanged files should be reused");
    }
}

/// The files of a job that has ended are taken as they are, except where something of the job would stay with them.
#[cfg(target_os = "linux")]
#[test]
fn the_files_of_a_finished_job_are_taken_unless_something_of_it_stays_with_them() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let inode = |path: PathBuf| fs::metadata(path).unwrap().ino();
    for finished in [false, true] {
        let view = tmp.path().join(format!("view-{finished}"));
        for name in [
            "plain",
            "one",
            "outside",
            "marked",
            "copied-up",
            "run",
            "reserved",
        ] {
            put(&view, name, name.as_bytes());
        }
        let reserved = fs::File::options()
            .write(true)
            .open(view.join("reserved"))
            .unwrap();
        let past_the_end = rustix::fs::FallocateFlags::KEEP_SIZE;
        rustix::fs::fallocate(&reserved, past_the_end, 0, 8 << 20).unwrap();
        drop(reserved);
        fs::hard_link(view.join("one"), view.join("other")).unwrap();
        // Such as an object that a checkout shares with the mirror of its repository.
        let elsewhere = tmp.path().join(format!("elsewhere-{finished}"));
        fs::hard_link(view.join("outside"), elsewhere).unwrap();
        fs::set_permissions(view.join("run"), fs::Permissions::from_mode(0o6755)).unwrap();
        for (name, attribute) in [
            ("marked", "user.note"),
            ("copied-up", "user.overlay.origin"),
        ] {
            let flags = rustix::fs::XattrFlags::empty();
            rustix::fs::setxattr(view.join(name), attribute, b"x", flags).unwrap();
        }

        let mut a = attached(test_scope(Trust::Protected), vec![target(view.clone())]);
        a.finished = finished;
        let Published::Sealed { generation, .. } = commit(&root, &a, 1_000).unwrap() else {
            panic!()
        };
        let stored = entry_of(&root, &a).join(&generation);
        let (_, blob) = sealed(&entry_of(&root, &a), &generation);
        assert_eq!(blob.entries.len(), 8);
        for file in &blob.entries {
            let path = stored.join(&file.path);
            let name = path.file_name().unwrap().to_str().unwrap();
            let (ours, theirs) = (
                fs::metadata(&path).unwrap(),
                fs::metadata(view.join(name)).unwrap(),
            );
            assert_eq!(
                *blake3::hash(&fs::read(&path).unwrap()).as_bytes(),
                file.digest,
                "{name}"
            );
            assert_eq!(
                ours.modified().unwrap(),
                theirs.modified().unwrap(),
                "{name}"
            );
            assert_eq!(ours.permissions().mode() & 0o7000, 0, "{name}");
            assert!(ours.blocks() * 512 < 1 << 20, "{name} hides what it stores");
            let taken = finished && !["outside", "marked", "reserved"].contains(&name);
            assert_eq!(ours.ino() == theirs.ino(), taken, "{name}");
        }
        let payload = stored.join("payload/0");
        assert_eq!(inode(payload.join("one")), inode(payload.join("other")));
        let mut left = [0u8; 64];
        assert_eq!(
            rustix::fs::listxattr(payload.join("copied-up"), &mut left[..]).unwrap(),
            0
        );
    }
}

#[test]
fn a_pull_request_scope_stays_in_pull_request() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "f", b"bytes");
    let scope = test_scope(Trust::PullRequest);
    let a = attached(scope, vec![target(view)]);

    let out = commit_inner(&root, &a, Trust::PullRequest, 1_000).unwrap();
    assert_matches!(out, Published::Sealed { .. });
    let entry = entry_of(&root, &a);
    assert!(entry.exists());
    let mut protected = a.scope.clone();
    protected.trust = Trust::Protected;
    let key = sentinel_cache::attach::entry_key(protected.class, &a.key);
    assert!(!protected.entry_dir(&root, key).exists());
}

#[test]
fn a_trust_mismatch_is_a_typed_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "f", b"bytes");
    let scope = test_scope(Trust::PullRequest);
    let a = attached(scope, vec![target(view)]);
    let err = commit_inner(&root, &a, Trust::Protected, 1_000).unwrap_err();
    assert_matches!(err, PublishError::TrustMismatch);
    assert!(!entry_of(&root, &a).exists());
}

#[test]
fn unsupported_entries_are_skipped_not_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    let outside = tmp.path().join("outside");
    put(&view, "real", b"real-bytes");
    put(&outside, "secret", b"do-not-publish");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.join("secret"), view.join("linked")).unwrap();
        std::os::unix::fs::symlink(&outside, view.join("linked-dir")).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = std::os::windows::fs::symlink_file(outside.join("secret"), view.join("linked"));
        let _ = std::os::windows::fs::symlink_dir(&outside, view.join("linked-dir"));
    }
    let scope = test_scope(Trust::Protected);
    let a = attached(scope, vec![target(view)]);
    let out = commit(&root, &a, 1_000).unwrap();
    let Published::Sealed { files, .. } = out else {
        panic!("expected sealed, got {out:?}")
    };
    assert_eq!(files, 1, "only the regular file may be staged");
}

/// Staging must keep the exec bit: restore re-applies each payload file's mode, and
/// a 0666&umask copy would turn every cached tool into Permission denied.
#[test]
#[cfg(unix)]
fn sealed_payload_files_carry_the_recorded_mode() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "bin/tool", b"#!/bin/sh\n");
    fs::set_permissions(view.join("bin/tool"), fs::Permissions::from_mode(0o755)).unwrap();
    put(&view, "data.txt", b"bytes");

    let scope = test_scope(Trust::Protected);
    let a = attached(scope, vec![target(view)]);
    let out = commit(&root, &a, 1_000).unwrap();
    let Published::Sealed { generation, .. } = out else {
        panic!("expected sealed, got {out:?}")
    };
    let entry = entry_of(&root, &a);
    let (manifest, blob) = sealed(&entry, &generation);
    assert_eq!(manifest.files, 2);
    let tool = blob
        .entries
        .iter()
        .find(|e| e.path.ends_with("tool"))
        .unwrap();
    assert_eq!(tool.mode & 0o777, 0o755, "manifest records the exec bit");
    let payload = entry.join(&generation).join("payload").join("0");
    assert_eq!(
        fs::metadata(payload.join("bin/tool"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "the staged payload file itself carries the recorded mode"
    );
}

#[cfg(unix)]
fn restored(root: &Path, ws: &Path, paths: &[&str], key: &str) -> Attached {
    restored_in(test_scope(Trust::PullRequest), root, ws, paths, key)
}

#[cfg(unix)]
fn restored_in(scope: Scope, root: &Path, ws: &Path, paths: &[&str], key: &str) -> Attached {
    restored_over(None, scope, root, ws, paths, key)
}

#[cfg(unix)]
fn restored_over(
    overlay: Option<&Path>,
    scope: Scope,
    root: &Path,
    ws: &Path,
    paths: &[&str],
    key: &str,
) -> Attached {
    let decl = sentinel_pipeline::schema::Cache {
        name: "deps".into(),
        class: Class::Dependencies,
        key: sentinel_pipeline::expr::Template::parse(key).unwrap(),
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
    };
    let env = sentinel_cache::restore::Context {
        cache_root: root,
        workspace: ws,
        workspace_mount: "/workspace",
        backend: sentinel_cache::clone::Backend::Copy,
        compiled: &[],
        overlay,
        views: false,
    };
    sentinel_cache::restore::restore(&env, &decl, Some(key.to_owned()), scope, "attempt-1")
}

/// Nothing of a generation is synced, so any of its files can be empty or full of zeros after a power loss.
#[cfg(unix)]
#[test]
fn what_a_power_loss_leaves_of_a_generation_is_a_miss_and_is_replaced() {
    for damaged in [
        scope::CURRENT_NAME,
        scope::MANIFEST_NAME,
        scope::FILES_NAME,
        "payload/0/a",
    ] {
        for zeros in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
            let scope = test_scope(Trust::PullRequest);
            let job = |ms: i64| {
                let _ = fs::remove_dir_all(&ws);
                fs::create_dir(&ws).unwrap();
                let a = restored_in(scope.clone(), &root, &ws, &["deps"], "k");
                let hit = matches!(a.outcome, Outcome::Hit(_));
                put(&a.targets[0].dir, "a", b"content");
                (hit, commit(&root, &a, ms).unwrap(), entry_of(&root, &a))
            };
            let (hit, first, entry) = job(1_000);
            let Published::Sealed { generation, .. } = first else {
                panic!("{first:?}");
            };
            assert!(!hit);
            let generation = entry.join(generation);
            let path = match damaged {
                scope::CURRENT_NAME => entry.join(damaged),
                _ => generation.join(damaged),
            };
            let size = fs::metadata(&path).unwrap().len() as usize;
            fs::write(&path, vec![0; if zeros { size } else { 0 }]).unwrap();
            fs::write(generation.join("boot"), "another").unwrap();

            let (hit, second, _) = job(2_000);
            assert!(!hit, "{damaged} {zeros}");
            assert_matches!(second, Published::Sealed { .. }, "{damaged} {zeros}");
            assert!(job(3_000).0, "{damaged} {zeros}");
        }
    }
}

/// The limit on the size of a file stops a write as a full disk does. It is the whole process's, which nextest starts for this
/// test alone.
#[cfg(target_os = "linux")]
#[test]
fn a_disk_that_fills_up_while_a_cache_is_stored_leaves_the_one_before() {
    let temp = tempfile::tempdir().unwrap();
    let (root, ws) = (temp.path().join("cache"), temp.path().join("ws"));
    let scope = test_scope(Trust::PullRequest);
    let job = || {
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir(&ws).unwrap();
        restored_in(scope.clone(), &root, &ws, &["deps"], "k")
    };
    let first = job();
    put(&first.targets[0].dir, "0", b"0");
    assert_matches!(
        commit(&root, &first, 1_000).unwrap(),
        Published::Sealed { .. }
    );
    let entry = entry_of(&root, &first);
    let kept = current_gen(&entry);

    let second = job();
    // Its listing is larger than any of the files in it.
    for name in 1..100 {
        put(&second.targets[0].dir, &name.to_string(), b"new");
    }
    let limit = |bytes| {
        let limit = libc::rlimit {
            rlim_cur: bytes,
            rlim_max: libc::RLIM_INFINITY,
        };
        // SAFETY: the limit is read during the call only.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &raw const limit) },
            0
        );
    };
    // SAFETY: ignoring a signal runs no code of ours.
    unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    for bytes in [1_000, 10] {
        limit(bytes);
        let out = commit(&root, &second, 2_000);
        limit(libc::RLIM_INFINITY);
        assert_matches!(out, Err(_), "with {bytes} bytes");
        assert_eq!(current_gen(&entry), kept);
    }
    let third = job();
    assert_matches!(third.outcome, Outcome::Hit(_));
    assert_eq!(fs::read(third.targets[0].dir.join("0")).unwrap(), b"0");
}

#[cfg(unix)]
fn listed(root: &Path, a: &Attached, generation: &str) -> Vec<String> {
    let (_, blob) = sealed(&entry_of(root, a), generation);
    blob.entries.into_iter().map(|e| e.path).collect()
}

#[cfg(unix)]
#[test]
fn publish_refuses_a_symlinked_intermediate_component() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let host = tmp.path().join("host");
    put(&host, "b/worker.key", b"PRIVATE KEY MATERIAL");
    put(&host, "1/stolen", b"PRIVATE KEY MATERIAL");

    let a = restored(&root, &ws, &["a/b", "/opt/tool"], "deps-p071");
    assert_eq!(a.outcome, Outcome::Miss(Miss::Absent));
    put(&ws, "a/b/honest", b"job output");
    fs::remove_dir_all(ws.join("a")).unwrap();
    symlink(&host, ws.join("a")).unwrap();
    let private = ws.join(sentinel_cache::attach::PRIVATE_DIR).join("deps");
    fs::remove_dir_all(&private).unwrap();
    symlink(&host, &private).unwrap();

    let out = commit(&root, &a, 1_000).unwrap();
    assert_eq!(
        out,
        Published::Skipped(SkipReason::Empty),
        "nothing beneath a planted link may be walked"
    );
    assert!(current_gen(&entry_of(&root, &a)).is_none());
}

#[cfg(unix)]
#[test]
fn publish_skips_an_entry_restore_refused() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let host = tmp.path().join("host");
    put(&host, "sub/secret", b"host bytes");
    symlink(&host, ws.join("link")).unwrap();
    let a = restored(&root, &ws, &["link/sub"], "deps-p079");
    assert_eq!(a.outcome, Outcome::Miss(Miss::Invalid));
    assert_eq!(
        commit(&root, &a, 1_000).unwrap(),
        Published::Skipped(SkipReason::Refused)
    );
    assert!(!entry_of(&root, &a).exists(), "nothing was created");
}

#[test]
fn an_unrendered_key_publishes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "f", b"bytes");
    let mut a = attached(test_scope(Trust::Protected), vec![target(view)]);
    a.key = String::new();
    assert_eq!(
        commit(&root, &a, 1_000).unwrap(),
        Published::Skipped(SkipReason::Refused)
    );
    a.key = "deps-deadbeef".into();
    a.refused = true;
    assert_eq!(
        commit(&root, &a, 1_000).unwrap(),
        Published::Skipped(SkipReason::Refused)
    );
    assert_eq!(SkipReason::Refused.as_str(), "refused");
}

#[cfg(unix)]
#[test]
fn publish_opens_files_nofollow() {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::AtomicBool;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "keep", b"kept bytes");
    put(&view, "swap", b"planned bytes");
    let secret = tmp.path().join("secret");
    fs::write(&secret, b"PRIVATE KEY MATERIAL").unwrap();
    let a = attached(test_scope(Trust::Protected), vec![target(view.clone())]);
    let calls = AtomicU32::new(0);
    let swapped = AtomicBool::new(false);
    let cancel = || {
        if calls.fetch_add(1, Ordering::SeqCst) == 1 {
            fs::remove_file(view.join("swap")).unwrap();
            symlink(&secret, view.join("swap")).unwrap();
            swapped.store(true, Ordering::SeqCst);
        }
        false
    };
    let out = sentinel_cache::publish::commit(
        &root,
        &a,
        Trust::Protected,
        UnixMillis(1_000),
        deadline(),
        &cancel,
    )
    .unwrap();
    assert!(swapped.load(Ordering::SeqCst), "the swap ran mid-commit");
    let Published::Sealed {
        generation,
        skipped,
        ..
    } = out
    else {
        panic!("expected sealed, got {out:?}")
    };
    assert_eq!(skipped, 1, "the swapped entry is counted, not staged");
    assert_eq!(listed(&root, &a, &generation), ["payload/0/keep"]);
}

#[cfg(target_os = "linux")]
#[test]
fn publish_refuses_a_generation_over_a_small_configured_budget() {
    const BUDGET: u64 = 1 << 30;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    fs::create_dir_all(&view).unwrap();
    let huge = fs::File::create(view.join("huge")).unwrap();
    huge.set_len(BUDGET / 4 + 1).unwrap();
    let a = attached(test_scope(Trust::Protected), vec![target(view)]);
    let out = sentinel_cache::publish::commit_with_budget(
        &root,
        BUDGET,
        &a,
        Trust::Protected,
        UnixMillis(1_000),
        deadline(),
        &never(),
    );
    assert_matches!(
        out,
        Err(PublishError::TooLarge),
        "a generation over one quarter of the configured budget must be refused, got {out:?}"
    );
    assert!(current_gen(&entry_of(&root, &a)).is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn default_budget_refuses_a_generation_over_the_byte_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "small", b"ok");
    let huge = fs::File::create(view.join("huge")).unwrap();
    huge.set_len(sentinel_cache::publish::MAX_GENERATION_BYTES + 1)
        .unwrap();
    let a = attached(test_scope(Trust::Protected), vec![target(view)]);
    let started = Instant::now();
    let out = commit(&root, &a, 1_000);
    assert_matches!(
        out,
        Err(PublishError::TooLarge),
        "over the cap must be refused, got {out:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "refused at plan time, never after reading the file"
    );
    let entry = entry_of(&root, &a);
    assert!(current_gen(&entry).is_none());
    assert!(
        fs::read_dir(entry.join(scope::WRITING_NAME))
            .map(|d| d.count() == 0)
            .unwrap_or(true),
        "no staging survives"
    );
}

#[cfg(target_os = "linux")]
fn publish_one_sparse(budget: u64, logical: u64) -> Result<Published, PublishError> {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    fs::create_dir_all(&view).unwrap();
    fs::File::create(view.join("blob"))
        .unwrap()
        .set_len(logical)
        .unwrap();
    let a = attached(test_scope(Trust::Protected), vec![target(view)]);
    sentinel_cache::publish::commit_with_budget(
        &root,
        budget,
        &a,
        Trust::Protected,
        UnixMillis(1_000),
        deadline(),
        &never(),
    )
}

#[cfg(target_os = "linux")]
#[test]
fn the_generation_cap_is_inclusive_at_the_minimum_budget() {
    const FLOOR: u64 = 64 << 20;
    let at_cap = publish_one_sparse(FLOOR, FLOOR / 4);
    assert_matches!(
        at_cap,
        Ok(Published::Sealed { .. }),
        "a generation of exactly a quarter of the budget is published, got {at_cap:?}"
    );
    let over = publish_one_sparse(FLOOR, FLOOR / 4 + 1);
    assert_matches!(
        over,
        Err(PublishError::TooLarge),
        "one byte over is refused, got {over:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_budget_under_four_bytes_caps_a_generation_at_nothing_without_failing_oddly() {
    for budget in 0..4 {
        let out = publish_one_sparse(budget, 1);
        assert_matches!(
            out,
            Err(PublishError::TooLarge),
            "budget {budget}: a one-byte generation is over a zero cap, got {out:?}"
        );
    }
    let out = publish_one_sparse(0, 0);
    assert_matches!(
        out,
        Ok(Published::Sealed { .. }),
        "an empty file costs no bytes, so a zero cap still holds it, got {out:?}"
    );
    let out = publish_one_sparse(4, 1);
    assert_matches!(out, Ok(Published::Sealed { .. }));
}

#[test]
fn a_refused_generation_says_which_bound_it_hit() {
    let text = PublishError::TooLarge.to_string();
    assert!(text.contains("quarter of the cache budget"), "{text}");
    assert_ne!(text, PublishError::TooManyFiles.to_string());
    assert_ne!(text, PublishError::FileListTooLarge.to_string());
}

#[cfg(target_os = "linux")]
#[test]
fn sparse_file_does_not_amplify() {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    fs::create_dir_all(&view).unwrap();
    const LOGICAL: u64 = 256 << 20;
    let mut file = fs::File::create(view.join("sparse")).unwrap();
    file.write_all(b"head").unwrap();
    file.seek(SeekFrom::Start(LOGICAL - 4)).unwrap();
    file.write_all(b"tail").unwrap();
    drop(file);
    let source = fs::metadata(view.join("sparse")).unwrap();
    if source.blocks() * 512 * 2 >= LOGICAL {
        eprintln!("skipped: this filesystem does not keep holes");
        return;
    }
    let a = attached(test_scope(Trust::Protected), vec![target(view.clone())]);
    let Published::Sealed { generation, .. } = commit(&root, &a, 1_000).unwrap() else {
        panic!("expected sealed")
    };
    let staged = entry_of(&root, &a)
        .join(&generation)
        .join("payload/0/sparse");
    let meta = fs::metadata(&staged).unwrap();
    assert_eq!(meta.len(), LOGICAL);
    assert!(
        meta.blocks() * 512 < 16 << 20,
        "the staged copy allocated {} bytes for a 256 MiB mostly-hole file",
        meta.blocks() * 512
    );
    let (_, blob) = sealed(&entry_of(&root, &a), &generation);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"head");
    let zeros = vec![0u8; 1 << 20];
    let mut left = LOGICAL - 8;
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        hasher.update(&zeros[..n]);
        left -= n as u64;
    }
    hasher.update(b"tail");
    assert_eq!(blob.entries[0].digest, *hasher.finalize().as_bytes());
}

#[cfg(unix)]
fn touch(path: &Path, seconds: u64) {
    let time = std::time::UNIX_EPOCH + Duration::new(seconds, 123_456_789);
    fs::File::open(path).unwrap().set_modified(time).unwrap();
}

#[cfg(unix)]
#[test]
fn a_restored_tree_has_the_times_and_empty_directories_it_was_sealed_with() {
    let tmp = tempfile::tempdir().unwrap();
    let scope = test_scope(Trust::PullRequest);
    let root = tmp.path().join("cache");
    let (first, second) = (tmp.path().join("first"), tmp.path().join("second"));
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    let a = restored_in(scope.clone(), &root, &first, &["deps"], "deps-times");
    put(&first, "deps/pkg/index.js", b"code");
    fs::create_dir(first.join("deps/empty")).unwrap();
    let paths = ["deps/pkg/index.js", "deps/pkg", "deps/empty", "deps"];
    for (index, rel) in paths.iter().enumerate() {
        touch(&first.join(rel), 1_600_000_000 + index as u64);
    }
    commit(&root, &a, 1_000).unwrap();

    let b = restored_in(scope.clone(), &root, &second, &["deps"], "deps-times");
    assert!(b.outcome.is_hit(), "{:?}", b.outcome);
    for rel in paths {
        let time = |ws: &Path| fs::metadata(ws.join(rel)).unwrap().modified().unwrap();
        assert_eq!(time(&second), time(&first), "{rel}");
    }
}

#[cfg(unix)]
#[test]
fn a_new_time_reseals_compiler_output_and_nothing_else() {
    for (class, resealed) in [(Class::Compiler, true), (Class::Dependencies, false)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cache");
        let view = tmp.path().join("view");
        put(&view, "app.o", b"object");
        let mut scope = test_scope(Trust::Protected);
        scope.class = class;
        let mut a = attached(scope, vec![target(view.clone())]);
        let Published::Sealed { generation, .. } = commit(&root, &a, 1_000).unwrap() else {
            panic!("expected sealed")
        };
        a.generation = Some(generation);
        touch(&view.join("app.o"), 1_600_000_000);
        match commit(&root, &a, 2_000).unwrap() {
            // The time is the file's own, so the generation before cannot lend its file.
            Published::Sealed { reused_bytes, .. } => assert!(resealed && reused_bytes == 0),
            other => assert_eq!(
                (resealed, other),
                (false, Published::Skipped(SkipReason::Unchanged))
            ),
        }
    }
}

#[cfg(unix)]
#[test]
fn a_task_result_with_an_entry_the_store_cannot_hold_is_not_sealed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let view = tmp.path().join("view");
    put(&view, "lib.so.1", b"library");
    std::os::unix::fs::symlink("lib.so.1", view.join("lib.so")).unwrap();
    let mut scope = test_scope(Trust::Protected);
    let deps = attached(scope.clone(), vec![target(view.clone())]);
    let Published::Sealed { skipped, .. } = commit(&root, &deps, 1_000).unwrap() else {
        panic!("a cache is still useful without its links")
    };
    assert_eq!(skipped, 1);

    scope.class = Class::Results;
    let result = attached(scope, vec![target(view)]);
    assert_eq!(
        commit(&root, &result, 1_000).unwrap(),
        Published::Skipped(SkipReason::Incomplete)
    );
    assert!(current_gen(&entry_of(&root, &result)).is_none());
}

#[cfg(unix)]
#[test]
fn a_file_where_a_target_was_a_directory_does_not_break_the_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let scope = test_scope(Trust::PullRequest);
    let root = tmp.path().join("cache");
    let (first, second) = (tmp.path().join("first"), tmp.path().join("second"));
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    let a = restored_in(scope.clone(), &root, &first, &["one", "two"], "deps-shape");
    put(&first, "one/kept", b"kept");
    fs::remove_dir(first.join("two")).unwrap();
    fs::write(first.join("two"), b"a file now").unwrap();
    let Published::Sealed { skipped, .. } = commit(&root, &a, 1_000).unwrap() else {
        panic!("expected sealed")
    };
    assert_eq!(skipped, 1);
    let b = restored_in(scope.clone(), &root, &second, &["one", "two"], "deps-shape");
    assert!(b.outcome.is_hit(), "{:?}", b.outcome);
    assert_eq!(fs::read(second.join("one/kept")).unwrap(), b"kept");
}

#[cfg(unix)]
#[test]
fn a_generation_that_cannot_be_read_is_replaced_by_the_next_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let scope = test_scope(Trust::PullRequest);
    let root = tmp.path().join("cache");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let a = restored_in(scope.clone(), &root, &ws, &["deps"], "deps-heal");
    put(&ws, "deps/lib", b"library");
    let Published::Sealed { generation, .. } = commit(&root, &a, 1_000).unwrap() else {
        panic!("expected sealed")
    };
    let dir = entry_of(&root, &a).join(generation);
    let mut manifest = match sentinel_cache::manifest::read(&dir) {
        Outcome::Hit(hit) => hit.manifest,
        other => panic!("{other:?}"),
    };
    let mut blob = read_files(&dir).unwrap();
    blob.entries[0].path = "payload/7/lib".into();
    manifest.files_digest = blob.digest();
    fs::write(dir.join(scope::FILES_NAME), blob.encode()).unwrap();
    fs::write(dir.join(scope::MANIFEST_NAME), manifest.encode()).unwrap();

    let broken = restored_in(scope.clone(), &root, &ws, &["deps"], "deps-heal");
    assert_eq!(broken.outcome, Outcome::Miss(Miss::Invalid));
    put(&ws, "deps/lib", b"library");
    let out = commit(&root, &broken, 2_000).unwrap();
    assert_matches!(out, Published::Sealed { .. });
    let healed = restored_in(scope.clone(), &root, &ws, &["deps"], "deps-heal");
    assert!(healed.outcome.is_hit(), "{:?}", healed.outcome);
}

/// A restored entry as an overlay leaves it: nothing in `view` but what the job changed.
#[cfg(target_os = "linux")]
struct Layered {
    tmp: tempfile::TempDir,
    root: PathBuf,
    first: String,
    at: Attached,
}

#[cfg(target_os = "linux")]
impl Layered {
    fn new(files: &[&str]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cache");
        let seed = tmp.path().join("seed");
        fs::create_dir(&seed).unwrap();
        let at = restored(&root, &seed, &["/deps"], "k");
        for rel in files {
            put(&at.targets[0].dir, rel, rel.as_bytes());
            touch(&at.targets[0].dir.join(rel), 1_000);
        }
        fs::create_dir(at.targets[0].dir.join("empty")).unwrap();
        let Published::Sealed { generation, .. } = commit(&root, &at, 1).unwrap() else {
            panic!("not sealed");
        };
        let (scope, ws) = (at.scope.clone(), tmp.path().join("ws"));
        fs::create_dir(&ws).unwrap();
        let scratch = tmp.path().join("scratch");
        let at = restored_over(Some(&scratch), scope, &root, &ws, &["/deps"], "k");
        assert!(at.outcome.is_hit() && at.targets[0].overlay.is_some());
        assert_eq!(
            (at.stats.copied_bytes, at.stats.files),
            (0, files.len() as u64)
        );
        Self {
            root,
            first: generation,
            at,
            tmp,
        }
    }

    fn upper(&self) -> &Path {
        &self.at.targets[0].dir
    }

    fn remove(&self, rel: &str) {
        use std::os::unix::ffi::OsStrExt;
        let path = self.upper().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `path` is NUL-terminated; device 0:0 is a whiteout, which needs no capability.
        assert_eq!(unsafe { libc::mknod(path.as_ptr(), libc::S_IFCHR, 0) }, 0);
    }

    fn hide(&self, rel: &str) {
        use std::os::unix::ffi::OsStrExt;
        let path = self.upper().join(rel);
        fs::create_dir_all(&path).unwrap();
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let (name, value) = (c"user.overlay.opaque", b"y");
        // SAFETY: both strings are NUL-terminated and `value` is one readable byte.
        let set =
            unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), value.as_ptr().cast(), 1, 0) };
        assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
    }

    fn sealed_files(&self) -> Vec<String> {
        match commit(&self.root, &self.at, 2).unwrap() {
            Published::Sealed { generation, .. } => {
                assert_ne!(generation, self.first);
                listed(&self.root, &self.at, &generation)
            }
            other => panic!("{other:?}"),
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_overlay_the_job_did_not_change_is_not_sealed_again() {
    let l = Layered::new(&["a", "d/b"]);
    assert_eq!(
        commit(&l.root, &l.at, 2).unwrap(),
        Published::Skipped(SkipReason::Unchanged)
    );
    // Copied up and left as it was, which is what a tool that only opens a file for writing does.
    put(l.upper(), "d/b", b"d/b");
    assert_eq!(
        commit(&l.root, &l.at, 3).unwrap(),
        Published::Skipped(SkipReason::Unchanged)
    );
}

/// The umask of a worker decided the modes of the sealed directories, and an overlay shows them as they are.
#[cfg(target_os = "linux")]
#[test]
fn every_user_of_a_job_gets_into_an_overlay_over_what_a_closed_umask_sealed() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let l = Layered::new(&["a", "d/e/b"]);
    let lower = l.at.targets[0].overlay.as_ref().unwrap().lower.clone();
    let dirs = ["", "d", "d/e", "empty"].map(|rel| lower.join(rel));
    let times = || {
        dirs.each_ref()
            .map(|dir| fs::metadata(dir).unwrap().mtime())
    };
    let before = times();
    for dir in &dirs {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (scratch, ws) = (l.tmp.path().join("scratch-2"), l.tmp.path().join("ws-2"));
    fs::create_dir(&ws).unwrap();
    let scope = l.at.scope.clone();
    let at = restored_over(Some(&scratch), scope, &l.root, &ws, &["/deps"], "k");
    assert!(at.targets[0].overlay.is_some());
    for dir in &dirs {
        let mode = fs::metadata(dir).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o755, "{}", dir.display());
    }
    assert_eq!(times(), before);
}

#[cfg(target_os = "linux")]
#[test]
fn a_generation_sealed_from_an_overlay_is_what_the_job_saw() {
    let l = Layered::new(&[
        "a", "gone", "d/b", "d/c", "dir/x", "dir/y", "new/old", "file",
    ]);
    put(l.upper(), "a", b"changed");
    l.remove("gone");
    l.remove("d/b");
    l.remove("dir");
    l.hide("new");
    put(l.upper(), "new/fresh", b"fresh");
    // A directory where a file was: the kernel marks it as hiding what it replaces.
    l.hide("file");
    put(l.upper(), "file/inner", b"inner");
    assert_eq!(
        l.sealed_files(),
        ["a", "d/c", "file/inner", "new/fresh"].map(|rel| format!("payload/0/{rel}"))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn an_overlay_with_a_directory_nobody_can_read_is_not_sealed() {
    use std::os::unix::fs::PermissionsExt;
    let l = Layered::new(&["a", "shut/gone", "shut/kept"]);
    l.remove("shut/gone");
    let shut = l.upper().join("shut");
    let mode = |mode| fs::set_permissions(&shut, fs::Permissions::from_mode(mode)).unwrap();
    mode(0);
    if fs::read_dir(&shut).is_ok() {
        return; // Root reads it all the same.
    }
    // What it removed is unknown, and a generation that brought it back would not be what the job saw.
    assert!(commit(&l.root, &l.at, 2).is_err());
    mode(0o755);
    let current = fs::read_to_string(entry_of(&l.root, &l.at).join("current"));
    assert_eq!(current.unwrap().trim(), l.first);
}

#[cfg(target_os = "linux")]
#[test]
fn a_generation_sealed_from_an_overlay_shares_the_files_it_did_not_change() {
    use std::os::unix::fs::MetadataExt;
    let l = Layered::new(&["same", "changed", "d/same"]);
    put(l.upper(), "changed", b"new bytes");
    let Published::Sealed {
        generation,
        bytes,
        reused_bytes,
        ..
    } = commit(&l.root, &l.at, 2).unwrap()
    else {
        panic!("not sealed");
    };
    assert_eq!((bytes, reused_bytes), (4 + 9 + 6, 4 + 6));
    let entry = entry_of(&l.root, &l.at);
    let inode = |generation: &str, rel: &str| {
        let path = entry.join(generation).join("payload/0").join(rel);
        let meta = fs::metadata(path).unwrap();
        (meta.ino(), meta.mtime())
    };
    for rel in ["same", "d/same"] {
        assert_eq!(inode(&generation, rel), inode(&l.first, rel), "{rel}");
        assert_eq!(inode(&generation, rel).1, 1_000, "{rel}");
    }
    assert_eq!(
        fs::read(entry.join(&l.first).join("payload/0/changed")).unwrap(),
        b"changed"
    );
    assert!(entry.join(&generation).join("payload/0/empty").is_dir());
    drop(l.tmp);
}

/// Files that only happen to be equal stay apart: a job that copies one over the other would be told they are one.
#[cfg(target_os = "linux")]
#[test]
fn names_of_one_file_are_sealed_as_one_file_and_equal_files_are_not() {
    use std::os::unix::fs::MetadataExt;
    let l = Layered::new(&["same"]);
    for rel in ["deps/rg-1", "equal"] {
        put(l.upper(), rel, b"binary");
        touch(&l.upper().join(rel), 2_000);
    }
    fs::hard_link(l.upper().join("deps/rg-1"), l.upper().join("rg")).unwrap();
    let Published::Sealed {
        generation, bytes, ..
    } = commit(&l.root, &l.at, 2).unwrap()
    else {
        panic!("not sealed");
    };
    assert_eq!(bytes, 4 + 3 * 6, "every name counts");
    let sealed = entry_of(&l.root, &l.at).join(generation).join("payload/0");
    let inode = |rel: &str| fs::metadata(sealed.join(rel)).unwrap().ino();
    assert_eq!(inode("rg"), inode("deps/rg-1"));
    assert_ne!(inode("equal"), inode("rg"));
    assert_eq!(fs::read(sealed.join("rg")).unwrap(), b"binary");
    assert_eq!(fs::metadata(sealed.join("rg")).unwrap().mtime(), 2_000);
}

#[cfg(target_os = "linux")]
#[test]
fn a_target_in_the_workspace_is_copied_for_the_host_to_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cache");
    let (seed, ws) = (tmp.path().join("seed"), tmp.path().join("ws"));
    fs::create_dir(&seed).unwrap();
    fs::create_dir(&ws).unwrap();
    let at = restored(&root, &seed, &["/deps", "relative"], "k");
    for target in &at.targets {
        put(&target.dir, "f", b"bytes");
    }
    commit(&root, &at, 1).unwrap();
    let scratch = tmp.path().join("scratch");
    let paths = ["/deps", "relative"];
    let at = restored_over(Some(&scratch), at.scope.clone(), &root, &ws, &paths, "k");
    assert!(at.targets[0].overlay.is_some());
    assert!(at.targets[1].overlay.is_none());
    assert_eq!(fs::read(at.targets[1].dir.join("f")).unwrap(), b"bytes");
}
