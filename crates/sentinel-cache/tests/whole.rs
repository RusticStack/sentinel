#![cfg(target_os = "linux")]

//! A restored tree is the one that was saved, or nothing is stored: a build tool that finds a part of a tree takes the
//! rest for something that never was there.

use std::{
    fs,
    os::unix::{
        ffi::OsStringExt,
        fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use sentinel_cache::{
    attach::Attached,
    clone::Backend,
    publish::{self, Published, SkipReason},
    restore::{self, Context},
    scope::{Os, Platform, Scope},
};
use sentinel_core::{RepoId, TenantId, UnixMillis};
use sentinel_pipeline::{expr::Template, schema::Cache};
use sentinel_protocol::{
    cache::{Class, Trust},
    negotiate::Arch,
};

struct Jobs {
    temp: tempfile::TempDir,
    class: Class,
    scope: Scope,
    count: usize,
}

impl Jobs {
    fn new(class: Class) -> Self {
        let platform = Platform {
            os: Os::Linux,
            arch: Arch::X86_64,
        };
        let toolchain = Scope::toolchain_digest(b"whole");
        let (tenant, repo) = (TenantId::new(), RepoId::new());
        let trust = Trust::Protected;
        Self {
            temp: tempfile::tempdir().unwrap(),
            class,
            scope: Scope::new(tenant, repo, class, trust, platform, toolchain, "kept").unwrap(),
            count: 0,
        }
    }

    /// What the next job gets, shown to it as an overlay or as a copy of its own.
    fn restore(&mut self, overlay: bool) -> Attached {
        self.count += 1;
        let workspace = self.temp.path().join(format!("job-{}", self.count));
        fs::create_dir(&workspace).unwrap();
        let scratch = workspace.with_extension("scratch");
        let decl = Cache {
            name: "kept".into(),
            class: self.class,
            key: Template::parse("key").unwrap(),
            paths: vec!["/kept".into()],
        };
        let env = Context {
            cache_root: &self.temp.path().join("cache"),
            workspace: &workspace,
            workspace_mount: "/workspace",
            backend: Backend::Copy,
            compiled: &[],
            overlay: overlay.then_some(&*scratch),
            views: false,
        };
        restore::restore(
            &env,
            &decl,
            Some("key".into()),
            self.scope.clone(),
            "attempt",
        )
    }

    fn store(&self, attached: &Attached) -> Published {
        let root = self.temp.path().join("cache");
        let deadline = Instant::now() + Duration::from_secs(60);
        let now = UnixMillis::now();
        publish::commit(&root, attached, Trust::Protected, now, deadline, &|| false).unwrap()
    }
}

fn dir(attached: &Attached) -> PathBuf {
    attached.targets[0].dir.clone()
}

/// Everything that tools look at, by path: kind, mode, time, and the content or the target.
fn picture(tree: &Path) -> Vec<(PathBuf, String)> {
    let mut seen = Vec::new();
    let mut pending = vec![tree.to_path_buf()];
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        let what = if meta.is_dir() {
            pending.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            String::new()
        } else if meta.is_symlink() {
            fs::read_link(&path).unwrap().display().to_string()
        } else {
            fs::read_to_string(&path).unwrap()
        };
        let says = format!(
            "{:o} {}.{} {what}",
            meta.mode(),
            meta.mtime(),
            meta.mtime_nsec()
        );
        seen.push((path.strip_prefix(tree).unwrap().to_owned(), says));
    }
    seen.sort();
    seen
}

fn put(tree: &Path, rel: &str, mode: u32) {
    let path = tree.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, rel).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Gives every entry a time of its own, the directories last.
fn age(tree: &Path) {
    let mut paths: Vec<PathBuf> = picture(tree)
        .into_iter()
        .map(|(p, _)| tree.join(p))
        .collect();
    paths.reverse();
    for (index, path) in paths.iter().enumerate() {
        let at = Duration::new(1_500_000_000 + index as u64, 123_456_789);
        let times = fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + at);
        fs::set_times_nofollow(path, times).unwrap();
    }
}

#[test]
fn a_restored_tree_is_the_one_that_was_saved() {
    for class in [Class::Downloads, Class::Compiler, Class::Results] {
        let mut jobs = Jobs::new(class);
        let first = jobs.restore(false);
        let tree = dir(&first);
        put(&tree, "checkout/shared/locales/en", 0o644);
        put(&tree, "checkout/.git/objects/pack", 0o444);
        put(&tree, "checkout/Case", 0o644);
        put(&tree, "checkout/case", 0o755);
        put(
            &tree,
            &format!("{}/deep", ["long-name"; 50].join("/")),
            0o644,
        );
        fs::create_dir(tree.join("empty")).unwrap();
        fs::create_dir(tree.join("only-a-link")).unwrap();
        for (target, link) in [
            ("../shared/locales", "checkout/tool/locales"),
            ("/nowhere/at all", "only-a-link/dangling"),
            ("checkout/case", "file"),
            ("empty/", "to-a-directory"),
        ] {
            fs::create_dir_all(tree.join(link).parent().unwrap()).unwrap();
            symlink(target, tree.join(link)).unwrap();
        }
        age(&tree);
        let saved = picture(&tree);
        let stored = jobs.store(&first);
        assert!(matches!(stored, Published::Sealed { .. }), "{stored:?}");

        let copied = jobs.restore(false);
        assert_eq!(picture(&dir(&copied)), saved, "{class:?}");
        assert_eq!(
            jobs.store(&copied),
            Published::Skipped(SkipReason::Unchanged)
        );

        let shown = jobs.restore(true);
        let lower = &shown.targets[0].overlay.as_ref().unwrap().lower;
        assert_eq!(picture(lower), saved, "{class:?}");
        assert_eq!(
            jobs.store(&shown),
            Published::Skipped(SkipReason::Unchanged)
        );
    }
}

#[test]
fn a_link_that_is_all_a_job_changed_is_stored() {
    let mut jobs = Jobs::new(Class::Downloads);
    let first = jobs.restore(false);
    put(&dir(&first), "one", 0o644);
    put(&dir(&first), "two", 0o644);
    symlink("one", dir(&first).join("current")).unwrap();
    symlink("one", dir(&first).join("gone")).unwrap();
    jobs.store(&first);

    // The upper layer of an overlay: what it does not have shows through.
    let second = jobs.restore(true);
    symlink("two", dir(&second).join("current")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dir(&second).join("gone"),
        rustix::fs::FileType::CharacterDevice,
        rustix::fs::Mode::empty(),
        0,
    )
    .unwrap();
    let stored = jobs.store(&second);
    assert!(matches!(stored, Published::Sealed { .. }), "{stored:?}");

    let third = jobs.restore(false);
    let names: Vec<PathBuf> = picture(&dir(&third)).into_iter().map(|(p, _)| p).collect();
    assert_eq!(names, ["", "current", "one", "two"].map(PathBuf::from));
    assert_eq!(
        fs::read_to_string(dir(&third).join("current")).unwrap(),
        "two"
    );

    // A file took the place of the link, with the content the link led to.
    fs::remove_file(dir(&third).join("current")).unwrap();
    fs::write(dir(&third).join("current"), "two").unwrap();
    jobs.store(&third);
    let fourth = jobs.restore(false);
    assert!(
        dir(&fourth)
            .join("current")
            .symlink_metadata()
            .unwrap()
            .is_file()
    );
}

#[test]
fn a_tree_of_which_a_part_cannot_be_kept_is_not_stored() {
    type Spoil = fn(&Path);
    let nameless: Spoil = |tree| {
        let name = std::ffi::OsString::from_vec(b"caf\xe9".to_vec());
        fs::write(tree.join(name), "x").unwrap();
    };
    let deep: Spoil = |tree| fs::create_dir_all(tree.join(["d"; 70].join("/"))).unwrap();
    let pointing: Spoil = |tree| {
        let target = std::ffi::OsString::from_vec(b"caf\xe9".to_vec());
        symlink(target, tree.join("link")).unwrap();
    };
    for spoil in [nameless, deep, pointing] {
        let mut jobs = Jobs::new(Class::Dependencies);
        let first = jobs.restore(false);
        put(&dir(&first), "kept", 0o644);
        spoil(&dir(&first));
        assert_eq!(
            jobs.store(&first),
            Published::Skipped(SkipReason::Incomplete)
        );
        assert!(!jobs.restore(false).outcome.is_hit());
    }
}
