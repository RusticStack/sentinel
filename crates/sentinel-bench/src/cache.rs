//! What a job's cache costs before and after its steps, through the calls the worker makes.
//!
//! The tree is shaped like a dependency cache: many small files and a few large ones. `publish_new` seals it for the
//! first time, `restore` brings it into a fresh workspace, and the other two publish it again after the job changed
//! nothing and after it rewrote one file in a hundred. Restores copy unless the file system under the directory
//! given can clone (`backend`).

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sentinel_cache::{
    Attached, Backend, Os, Platform, Scope, clone,
    publish::{self, Phases, Published},
    restore::{self, Context},
};
use sentinel_core::{RepoId, TenantId, UnixMillis};
use sentinel_pipeline::{expr::Template, schema::Cache};
use sentinel_protocol::{
    cache::{Class, Trust},
    negotiate::Arch,
};

use crate::{err, spread};

const KEY: &str = "bench";

struct Bench {
    root: PathBuf,
    backend: Backend,
    scope: Scope,
    decl: Cache,
}

impl Bench {
    fn restore(&self, workspace: &Path, key: &str) -> Attached {
        let env = Context {
            cache_root: &self.root.join("cache"),
            workspace,
            workspace_mount: "/workspace",
            backend: self.backend,
            checkout_began: SystemTime::now(),
            compiled: &[],
            overlay: None,
        };
        restore::restore(
            &env,
            &self.decl,
            Some(key.to_owned()),
            self.scope.clone(),
            "bench",
        )
    }

    /// How long sealing took; an unchanged cache may be left as it is, and `expect_new` says that is a failure.
    fn publish(&self, at: &mut Attached, expect_new: bool) -> Result<(u64, Phases), String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(err("clock"))?;
        let mut phases = Phases::default();
        let started = Instant::now();
        let published = publish::commit_profiled(
            &self.root.join("cache"),
            at,
            Trust::Protected,
            UnixMillis(now.as_millis() as i64),
            Instant::now() + Duration::from_secs(1800),
            &|| false,
            &mut phases,
        )
        .map_err(|e| format!("publish: {e}"))?;
        let took = started.elapsed().as_nanos() as u64;
        match published {
            Published::Sealed { generation, .. } => at.generation = Some(generation),
            Published::Skipped(why) if expect_new => {
                return Err(format!("not published: {}", why.as_str()));
            }
            Published::Skipped(_) => {}
        }
        Ok((took, phases))
    }
}

/// Bytes no file system or copy can share between files.
fn fill(path: &Path, bytes: u64, seed: u64) -> Result<(), String> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut buffer = vec![0u8; bytes.min(1 << 20) as usize];
    let mut file = fs::File::create(path).map_err(err("create"))?;
    let mut left = bytes as usize;
    while left > 0 {
        for chunk in buffer.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let n = chunk.len();
            chunk.copy_from_slice(&state.to_le_bytes()[..n]);
        }
        let n = left.min(buffer.len());
        file.write_all(&buffer[..n]).map_err(err("write"))?;
        left -= n;
    }
    Ok(())
}

fn tree(dir: &Path, small: u64, large: u64) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for i in 0..small {
        let parent = dir.join(format!("p{:03}", i / 64));
        if i % 64 == 0 {
            fs::create_dir_all(&parent).map_err(err("mkdir"))?;
        }
        let path = parent.join(format!("f{i}"));
        fill(&path, 1024 * (1 + i % 32), i)?;
        files.push(path);
    }
    for i in 0..large {
        fill(&dir.join(format!("large{i}")), 64 << 20, small + i)?;
    }
    Ok(files)
}

/// Rewrites one file in a hundred the way a tool does: a new file renamed over the old one.
fn edit(files: &[PathBuf], round: u64) -> Result<(), String> {
    for (i, path) in files.iter().enumerate().step_by(100) {
        let bytes = fs::metadata(path).map_err(err("stat"))?.len();
        let new = path.with_extension("new");
        fill(&new, bytes, (round + 1) << 32 | i as u64)?;
        fs::rename(&new, path).map_err(err("rename"))?;
    }
    Ok(())
}

pub fn run(dir: &Path, quick: bool) -> Result<serde_json::Value, String> {
    let (small, large, rounds) = if quick { (200, 1, 1) } else { (20_000, 8, 10) };
    let cache = dir.join("cache");
    fs::create_dir_all(&cache).map_err(err("mkdir"))?;
    let platform = Platform {
        os: Os::Linux,
        arch: Arch::X86_64,
    };
    let bench = Bench {
        backend: clone::detect(&cache),
        scope: Scope::new(
            TenantId::new(),
            RepoId::new(),
            Class::Dependencies,
            Trust::Protected,
            platform,
            Scope::toolchain_digest(b"bench"),
            "deps",
        )
        .map_err(err("scope"))?,
        decl: Cache {
            name: "deps".into(),
            class: Class::Dependencies,
            key: Template::parse(KEY).map_err(err("key"))?,
            paths: vec!["deps".into()],
        },
        root: dir.to_path_buf(),
    };
    let mut create = Vec::new();
    for round in 0..rounds {
        let workspace = dir.join(format!("new{round}"));
        fs::create_dir_all(&workspace).map_err(err("mkdir"))?;
        let mut at = bench.restore(&workspace, &format!("{KEY}{round}"));
        tree(&at.targets[0].dir, small, large)?;
        // The kernel's own writeback of the tree must not land in the timing.
        rustix::fs::sync();
        create.push(bench.publish(&mut at, true)?.0);
        drop(at);
        fs::remove_dir_all(&workspace).map_err(err("remove"))?;
    }
    let (mut restore, mut same, mut few) = (Vec::new(), Vec::new(), Vec::new());
    let mut copied = 0;
    let mut phases = Phases::default();
    for round in 0..rounds {
        let workspace = dir.join(format!("job{round}"));
        fs::create_dir_all(&workspace).map_err(err("mkdir"))?;
        rustix::fs::sync();
        let started = Instant::now();
        let mut at = bench.restore(&workspace, &format!("{KEY}0"));
        restore.push(started.elapsed().as_nanos() as u64);
        if !at.outcome.is_hit() {
            return Err(format!("the restore was {:?}", at.outcome));
        }
        copied = at.stats.copied_bytes;
        same.push(bench.publish(&mut at, false)?.0);
        let files: Vec<PathBuf> = (0..small)
            .map(|i| at.targets[0].dir.join(format!("p{:03}/f{i}", i / 64)))
            .collect();
        edit(&files, round)?;
        rustix::fs::sync();
        let (took, last) = bench.publish(&mut at, true)?;
        few.push(took);
        phases = last;
        drop(at);
        fs::remove_dir_all(&workspace).map_err(err("remove"))?;
    }
    Ok(serde_json::json!({
        "backend": match bench.backend { Backend::Reflink => "reflink", Backend::Copy => "copy" },
        "files": small + large,
        "copied_bytes": copied,
        "publish_new_ns": spread(create),
        "restore_ns": spread(restore),
        "publish_unchanged_ns": spread(same),
        "publish_one_percent_ns": spread(few),
        "last_publish": {
            "plan_ns": phases.plan_ns,
            "materialize_ns": phases.materialize_ns,
            "seal_ns": phases.seal_ns,
        },
    }))
}
