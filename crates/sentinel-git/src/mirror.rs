//! Named after the repository's id and never its URL, so two tenants with the same remote share nothing. Objects are
//! deleted only under the writer's `<name>.lock` when no reader's lease in `<name>.leases` is live.
//!
//! After `Error::Mirror` a direct checkout may still succeed; `Preparation` and `Remote` it would only repeat.

use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::Write,
    os::fd::AsRawFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::storage::StorageKey;
use sentinel_core::{RepoId, UnixMillis};
use sentinel_pipeline::PinnedSource;
use sentinel_protocol::source::Access;

use crate::{
    Cause, Checkout, Credential, Error, Result,
    remote::{authenticate, given},
    unix::{
        EVERY_REF, Private, elapsed_ns, git, init, remote_step, step, transport, trim,
        valid_ref_name, valid_sha,
    },
};

pub const MIRRORS_DIR: &str = "mirrors";
pub const LOCK_WAIT: Duration = Duration::from_secs(120);
/// How old a lease that cannot be read has to be before it is ignored. A readable one states its own expiry.
pub const LEASE_TTL: Duration = Duration::from_secs(20 * 60);
/// Past either count the store is repacked: a reflinked workspace costs per file, not per byte.
pub const GC_MAX_PACKS: usize = 16;
pub const GC_MAX_LOOSE: usize = 4096;
const MAX_OBJECT_FILES: u64 = 2_000_000;
/// Without reflinks a store up to this size is copied whole. From a larger one it is cheaper to fetch only the commit.
const COPY_MAX_BYTES: u64 = 48 << 20;
const WAIT_POLL: Duration = Duration::from_millis(25);
/// Added to the reader's own deadline, so a lease never ends before the copy it protects.
const LEASE_MARGIN: Duration = Duration::from_secs(60);
/// Files from Git LFS under the hash of their content. Beside the objects, so nobody but the repository gets them and
/// they count and go with its mirror.
const LFS_DIR: &str = "sentinel-lfs";
const REMOTE_FILE: &str = "sentinel-remote";
/// Present in a store whose first fetch finished; until then every fetch asks for all history.
const SEEDED_FILE: &str = "sentinel-seeded";
const SEED_RETRY: Duration = Duration::from_secs(10 * 60);
const SEED_RETRY_MAX: Duration = Duration::from_secs(24 * 60 * 60);
pub const MIRRORS_BUDGET_BYTES: u64 = 50 << 30;
pub const MIRROR_IDLE: Duration = Duration::from_secs(14 * 24 * 60 * 60);
const STALE_TMP: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Debug)]
pub struct Mirrors {
    root: PathBuf,
    reflink: bool,
    gc_max_packs: usize,
    gc_max_loose: usize,
    copy_max: u64,
    names: StorageKey,
}

struct Lease(PathBuf);

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The record of a first fetch that ran out of time. A repository whose whole history does not fit a
/// checkout's share of time would otherwise cost every job that share, under the writer lock, before
/// its direct checkout starts.
struct Unseeded(PathBuf);

impl Unseeded {
    /// Failures so far and when the next attempt may start, for this remote only.
    fn read(&self, remote: &str) -> Option<(u32, i64)> {
        let text = fs::read_to_string(&self.0).ok()?;
        let (state, recorded) = text.split_once('\n')?;
        let (failures, until) = state.split_once(' ')?;
        (recorded == remote).then_some((failures.parse().ok()?, until.parse().ok()?))
    }

    fn check(&self, remote: &str) -> Result<()> {
        let Some((failures, until)) = self.read(remote) else {
            return Ok(());
        };
        let left = until - UnixMillis::now().0;
        // Longer than any wait is a clock that was set back, not a wait to honour.
        if left <= 0 || left > SEED_RETRY_MAX.as_millis() as i64 {
            return Ok(());
        }
        Err(Error::Mirror(format!(
            "the first fetch ran out of time {failures} times; next attempt in {} s",
            left / 1_000
        )))
    }

    fn record(&self, remote: &str) -> Result<()> {
        let failures = self.read(remote).map_or(0, |(n, _)| n).saturating_add(1);
        let wait = SEED_RETRY
            .saturating_mul(1 << (failures - 1).min(16))
            .min(SEED_RETRY_MAX);
        let until = UnixMillis::now().0 + wait.as_millis() as i64;
        fs::write(&self.0, format!("{failures} {until}\n{remote}"))?;
        Ok(())
    }

    fn clear(&self) {
        let _ = fs::remove_file(&self.0);
    }
}

enum Auth<'a> {
    Manual(Option<&'a Credential>),
    Bound(&'a Access),
}

struct Ctx<'a> {
    private: Option<&'a Private>,
    credential: Option<&'a Credential>,
    secrets: &'a [String],
    deadline: Instant,
}

impl Mirrors {
    pub fn open(root: &Path) -> Result<Mirrors> {
        Self::open_tuned(root, GC_MAX_PACKS, GC_MAX_LOOSE)
    }

    pub fn open_tuned(root: &Path, gc_max_packs: usize, gc_max_loose: usize) -> Result<Mirrors> {
        fs::create_dir_all(root)?;
        let reflink = reflink_supported(root)?;
        Ok(Mirrors {
            root: root.to_path_buf(),
            reflink,
            gc_max_packs,
            gc_max_loose,
            copy_max: COPY_MAX_BYTES,
            names: StorageKey::default(),
        })
    }

    #[doc(hidden)]
    pub fn fetch_materialization(mut self) -> Mirrors {
        self.reflink = false;
        self.copy_max = 0;
        self
    }

    pub fn reflink(&self) -> bool {
        self.reflink
    }

    /// The same directory, named by one tenant's key for this worker.
    pub fn named_by(&self, names: &StorageKey) -> Mirrors {
        Mirrors {
            names: names.clone(),
            ..self.clone()
        }
    }

    pub fn path(&self, repo: &RepoId) -> PathBuf {
        self.root
            .join(self.names.name(&[b"mirror", repo.as_bytes()]))
    }

    /// Where files from Git LFS of `repo` are kept, if it has a mirror. It can vanish at any time.
    pub fn lfs(&self, repo: &RepoId) -> Option<PathBuf> {
        let mirror = self.path(repo);
        Self::looks_bare(&mirror).then(|| mirror.join(LFS_DIR))
    }

    pub fn checkout(
        &self,
        workspace: &Path,
        repo: &RepoId,
        source: &PinnedSource,
        credential: Option<&Credential>,
        lease: &str,
        timeout: Duration,
    ) -> Result<Checkout> {
        self.inner(
            workspace,
            repo,
            source,
            Auth::Manual(credential),
            lease,
            timeout,
        )
    }

    pub fn checkout_authorized(
        &self,
        workspace: &Path,
        repo: &RepoId,
        source: &PinnedSource,
        access: &Access,
        lease: &str,
        timeout: Duration,
    ) -> Result<Checkout> {
        self.inner(workspace, repo, source, Auth::Bound(access), lease, timeout)
    }

    fn inner(
        &self,
        workspace: &Path,
        repo: &RepoId,
        source: &PinnedSource,
        auth: Auth<'_>,
        lease_name: &str,
        timeout: Duration,
    ) -> Result<Checkout> {
        let (access, credential) = match auth {
            Auth::Bound(access) => (Some(access), None),
            Auth::Manual(credential) => (None, credential),
        };
        if let Some(access) = access
            && (!access.validate(UnixMillis::now().0)
                || source.repo != access.binding.remote
                || source
                    .ref_name
                    .as_ref()
                    .is_some_and(|r| !access.binding.allows(r)))
        {
            return Err(Error::Preparation("source access refused".into()));
        }
        if source.repo.starts_with('-') {
            return Err(Error::Preparation("repository looks like an option".into()));
        }
        if !valid_sha(&source.sha) {
            return Err(Error::Preparation(
                "pinned revision is not a full object id".into(),
            ));
        }
        let event_ref = source.ref_name.as_deref().filter(|r| match access {
            Some(access) => access.binding.allows(r),
            None => valid_ref_name(r),
        });
        let deadline = Instant::now() + timeout;
        let dir = self.path(repo);
        let leases = dir.with_extension("leases");
        let suspect = dir.with_extension("suspect");
        // What the mirror keeps instead of the address it was filled from.
        let remote = self.names.name(&[b"remote", source.repo.as_bytes()]);

        let unseeded = Unseeded(dir.with_extension("unseeded"));
        unseeded.check(&remote)?;

        let lock_deadline = Instant::now() + LOCK_WAIT.min(timeout);
        let lock = Self::lock(&dir.with_extension("lock"), lock_deadline)?;
        // Again under the lock: the writer this one waited for may have been the seed that ran out.
        unseeded.check(&remote)?;
        let fetch_started = Instant::now();
        self.ensure(&dir, &suspect, &leases, &remote, deadline)?;
        let private = access.map(|a| Private::install(&dir, a)).transpose()?;
        let mut secrets = private.as_ref().map(|p| p.secrets()).unwrap_or_default();
        if let Some(credential) = credential
            && !credential.secret.is_empty()
        {
            secrets.push(credential.secret.clone());
        }
        let ctx = Ctx {
            private: private.as_ref(),
            credential,
            secrets: &secrets,
            deadline,
        };
        let fetched = self.fetch_and_verify(&dir, source, event_ref, &ctx, &suspect, &leases);
        drop(private);
        let seeded = dir.join(SEEDED_FILE);
        let commit = match fetched {
            Ok(commit) => {
                if !seeded.exists() {
                    File::create(&seeded)?;
                    unseeded.clear();
                }
                commit
            }
            Err(e) => {
                if matches!(e, Error::Timeout(_)) && !seeded.exists() {
                    unseeded.record(&remote)?;
                }
                return Err(e);
            }
        };
        // Garbage collection keeps only what a ref reaches, and the commit may have come without one.
        let mut pin = git(&dir);
        pin.args(["update-ref", "refs/sentinel/pin", &commit]);
        step(pin, deadline, "git update-ref", &secrets).map_err(|e| match e {
            Error::Preparation(what) => Error::Mirror(what),
            other => other,
        })?;
        let store_bytes = self.gc_if_due(&dir, &leases, deadline)?;
        // Before the lock goes, or the next writer could collect what this reader is about to copy.
        let lease = self.lease(&leases, lease_name, deadline)?;
        let fetch_ns = elapsed_ns(fetch_started);
        drop(lock);

        let materialize_started = Instant::now();
        let materialized = self.materialize(&dir, workspace, &commit, store_bytes, deadline);
        drop(lease);
        match materialized {
            Ok(()) => Ok(Checkout {
                sha: commit,
                fetch_ns,
                materialize_ns: elapsed_ns(materialize_started),
            }),
            Err(e) => {
                // Only store damage earns a rebuild; a deadline or full workspace would refetch all history for nothing.
                let damaged = !matches!(e, Error::Timeout(_) | Error::TooLarge(_))
                    && !self.healthy(&dir, Instant::now() + Duration::from_secs(30));
                let e = if damaged {
                    match fs::write(&suspect, b"materialization failed\n") {
                        Ok(()) => e,
                        Err(mark) => Error::Mirror(format!(
                            "{e}; the store could not be marked for a rebuild: {}",
                            mark.kind()
                        )),
                    }
                } else {
                    e
                };
                Err(match e {
                    Error::Mirror(_) | Error::Timeout(_) => e,
                    Error::Preparation(what) => Error::Mirror(what),
                    Error::TooLarge(what) => {
                        Error::Mirror(format!("{what} during materialization"))
                    }
                    other => Error::Mirror(format!("materialization: {other}")),
                })
            }
        }
    }

    fn lock(path: &Path, deadline: Instant) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            // Do not truncate: a waiter must not wipe the incumbent's provenance before it holds the lock.
            .truncate(false)
            .open(path)?;
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: flock on our own open fd; the kernel releases it on
            // close or process death, so there is nothing stale to take over.
            if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
                return Err(error.into());
            }
            if Instant::now() >= deadline {
                return Err(Error::Mirror("writer lock wait exceeded its bound".into()));
            }
            thread::sleep(WAIT_POLL);
        }
        let _ = file.set_len(0);
        let _ = writeln!(
            &file,
            "pid={} until_ms={}",
            std::process::id(),
            UnixMillis::now().0
                + deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as i64
        );
        Ok(file)
    }

    fn looks_bare(dir: &Path) -> bool {
        dir.join("HEAD").is_file() && dir.join("objects").is_dir() && dir.join("refs").is_dir()
    }

    /// Reads every ref's commit too: a bare repository with a truncated pack still passes for one.
    fn healthy(&self, dir: &Path, deadline: Instant) -> bool {
        let mut probe = git(dir);
        probe.args(["rev-parse", "--is-bare-repository"]);
        let bare = match step(probe, deadline, "git rev-parse", &[]) {
            Ok(output) => trim(&output.stdout) == "true",
            Err(_) => false,
        };
        let mut tips = git(dir);
        tips.args(["rev-list", "--no-walk", "--all", "--quiet"]);
        bare && step(tips, deadline, "git rev-list", &[]).is_ok()
    }

    fn ensure(
        &self,
        dir: &Path,
        suspect: &Path,
        leases: &Path,
        remote: &str,
        deadline: Instant,
    ) -> Result<()> {
        // A mirror serves only the remote that filled it: other remotes start from an empty store.
        let recorded = fs::read_to_string(dir.join(REMOTE_FILE)).ok();
        if suspect.exists() || !Self::looks_bare(dir) || recorded.as_deref() != Some(remote) {
            self.rebuild(dir, suspect, leases, deadline)?;
            fs::write(dir.join(REMOTE_FILE), remote)?;
        }
        let _ = fs::remove_dir_all(dir.with_extension("askpass"));
        Ok(())
    }

    fn rebuild(&self, dir: &Path, suspect: &Path, leases: &Path, deadline: Instant) -> Result<()> {
        while Self::leases_live(leases)? {
            if Instant::now() >= deadline {
                return Err(Error::Mirror(
                    "mirror rebuild waited on readers past its deadline".into(),
                ));
            }
            thread::sleep(WAIT_POLL);
        }
        match fs::remove_dir_all(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        fs::create_dir(dir)?;
        let mut init = git(dir);
        init.args(["init", "-q", "--bare", "--initial-branch=main", "."]);
        step(init, deadline, "git init", &[]).map_err(|e| match e {
            Error::Preparation(what) => Error::Mirror(what),
            other => other,
        })?;
        let _ = fs::remove_file(suspect);
        Ok(())
    }

    fn fetch_and_verify(
        &self,
        dir: &Path,
        source: &PinnedSource,
        event_ref: Option<&str>,
        ctx: &Ctx<'_>,
        suspect: &Path,
        leases: &Path,
    ) -> Result<String> {
        for pass in 0..2u8 {
            let outcome = self.fetch_wants(dir, source, event_ref, ctx);
            match outcome {
                Ok(commit) => return Ok(commit),
                Err(e @ (Error::Timeout(_) | Error::Io(_))) => return Err(e),
                Err(e) => {
                    if self.healthy(dir, ctx.deadline) {
                        return Err(e);
                    }
                    if pass == 1 {
                        return Err(Error::Mirror(format!(
                            "mirror unusable after a rebuild: {e}"
                        )));
                    }
                    self.rebuild(dir, suspect, leases, ctx.deadline)?;
                }
            }
        }
        unreachable!("the loop returns on its second pass at the latest")
    }

    fn fetch_wants(
        &self,
        dir: &Path,
        source: &PinnedSource,
        event_ref: Option<&str>,
        ctx: &Ctx<'_>,
    ) -> Result<String> {
        let mut wants = vec![source.sha.clone()];
        if let Some(r) = event_ref {
            wants.push(format!("+{r}:refs/sentinel/event"));
        }
        match self.fetch(dir, &source.repo, &wants, ctx) {
            Ok(()) => return self.verify(dir, &source.sha, ctx.deadline),
            Err(Error::Remote {
                cause: Cause::Unadvertised,
                ..
            }) if event_ref.is_none() => {
                self.fetch(dir, &source.repo, &EVERY_REF.map(str::to_owned), ctx)?;
                return self.verify(dir, &source.sha, ctx.deadline);
            }
            Err(e) if event_ref.is_none() => return Err(e),
            // Narrower wants help only when the server refused a want; auth or network failures would repeat.
            Err(Error::Remote {
                cause: Cause::RefMissing | Cause::ObjectMissing | Cause::Unadvertised,
                ..
            }) => {}
            Err(e) => return Err(e),
        }
        if let Some(r) = event_ref
            && self
                .fetch(
                    dir,
                    &source.repo,
                    &[format!("+{r}:refs/sentinel/event")],
                    ctx,
                )
                .is_ok()
            && let Ok(commit) = self.verify(dir, &source.sha, ctx.deadline)
        {
            return Ok(commit);
        }
        self.fetch(dir, &source.repo, std::slice::from_ref(&source.sha), ctx)?;
        self.verify(dir, &source.sha, ctx.deadline)
    }

    fn fetch(&self, dir: &Path, remote: &str, wants: &[String], ctx: &Ctx<'_>) -> Result<()> {
        let mut fetch = git(dir);
        transport(&mut fetch, remote, None, ctx.private);
        if let Some(credential) = ctx.credential {
            authenticate(&mut fetch, &credential.username, &credential.secret);
        }
        // Git knows nothing of the leases, so it must not collect on its own.
        fetch.args(["-c", "gc.auto=0", "-c", "maintenance.auto=0"]);
        // A branch that is gone would be in the way of a new one below its name.
        fetch.args(["-c", "fetch.prune=true"]);
        fetch.args(["fetch", "-q", "--no-tags", "--no-write-fetch-head", "--"]);
        fetch.arg(given(remote));
        fetch.args(wants);
        remote_step(fetch, ctx.deadline, "git fetch", ctx.secrets).map(|_| ())
    }

    /// The pinned commit or an error, never another revision in its place.
    fn verify(&self, dir: &Path, sha: &str, deadline: Instant) -> Result<String> {
        let mut verify = git(dir);
        verify.args([
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{sha}^{{commit}}"),
        ]);
        let output = step(verify, deadline, "git rev-parse", &[]).map_err(|e| match e {
            Error::Preparation(_) => Error::Remote {
                cause: Cause::ObjectMissing,
                what: format!("pinned revision {sha} is not a commit in the mirror"),
            },
            other => other,
        })?;
        let commit = trim(&output.stdout);
        if commit != sha {
            return Err(Error::Preparation(format!(
                "pinned revision {sha} verified as {commit}, not itself"
            )));
        }
        Ok(commit)
    }

    fn gc_if_due(&self, dir: &Path, leases: &Path, deadline: Instant) -> Result<u64> {
        let objects = dir.join("objects");
        let (packs, loose, bytes) = Self::object_stats(&objects)?;
        if packs <= self.gc_max_packs && loose <= self.gc_max_loose as u64 {
            return Ok(bytes);
        }
        if Self::leases_live(leases)? {
            return Ok(bytes);
        }
        let mut gc = git(dir);
        gc.args([
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=0",
            "gc",
            "--prune=now",
            "--quiet",
        ]);
        step(gc, deadline, "git gc", &[]).map_err(|e| match e {
            Error::Preparation(what) => Error::Mirror(what),
            other => other,
        })?;
        Ok(Self::object_stats(&objects)?.2)
    }

    fn object_stats(objects: &Path) -> Result<(usize, u64, u64)> {
        let mut packs = 0usize;
        let mut loose = 0u64;
        let mut bytes = 0u64;
        let pack_dir = objects.join("pack");
        if let Ok(entries) = fs::read_dir(&pack_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.as_bytes().ends_with(b".pack") || name.as_bytes().starts_with(b"tmp_") {
                    packs += 1;
                }
                if let Ok(meta) = entry.metadata() {
                    bytes = bytes.saturating_add(meta.len());
                }
            }
        }
        for entry in fs::read_dir(objects)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.len() == 2
                && name.as_bytes().iter().all(|b| b.is_ascii_hexdigit())
                && entry.file_type().is_ok_and(|t| t.is_dir())
            {
                for inner in fs::read_dir(entry.path())?.flatten() {
                    if inner.file_type().is_ok_and(|t| t.is_file()) {
                        loose += 1;
                        if bytes <= COPY_MAX_BYTES
                            && let Ok(meta) = inner.metadata()
                        {
                            bytes = bytes.saturating_add(meta.len());
                        }
                    }
                }
            }
        }
        Ok((packs, loose, bytes))
    }

    fn leases_live(leases: &Path) -> Result<bool> {
        let entries = match fs::read_dir(leases) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let now_ms = UnixMillis::now().0;
        let mut live = false;
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_name().as_bytes().starts_with(b".") {
                let _ = fs::remove_file(&path);
                continue;
            }
            let declared = fs::read_to_string(&path)
                .ok()
                .and_then(|text| text.trim().parse::<i64>().ok());
            match declared {
                Some(expiry) if now_ms >= expiry => {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                Some(_) => {
                    live = true;
                    continue;
                }
                None => {}
            }
            let stale = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > LEASE_TTL);
            if stale {
                let _ = fs::remove_file(&path);
            } else {
                live = true;
            }
        }
        Ok(live)
    }

    fn lease(&self, leases: &Path, name: &str, deadline: Instant) -> Result<Lease> {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(Error::Preparation("lease name is not usable".into()));
        }
        fs::create_dir_all(leases)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let expiry = UnixMillis::now().0 + (remaining + LEASE_MARGIN).as_millis() as i64;
        let tmp = leases.join(format!(".{name}.tmp"));
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?
            .write_all(format!("{expiry}\n").as_bytes())?;
        let path = leases.join(name);
        fs::rename(&tmp, &path)?;
        Ok(Lease(path))
    }

    /// The workspace gets object files of its own, neither hard links nor `alternates`: a job can change what is in its
    /// `.git`, and that must not reach the mirror.
    fn materialize(
        &self,
        mirror: &Path,
        workspace: &Path,
        commit: &str,
        store_bytes: u64,
        deadline: Instant,
    ) -> Result<()> {
        init(workspace, deadline)?;
        if self.reflink || store_bytes <= self.copy_max {
            let mut files = 0u64;
            Self::copy_objects(
                &mirror.join("objects"),
                &workspace.join(".git/objects"),
                self.reflink,
                &mut files,
                deadline,
            )?;
        } else {
            Self::fetch_pinned(mirror, workspace, commit, deadline)?;
        }
        let mut checkout = git(workspace);
        checkout.args([
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=0",
            "checkout",
            "-q",
            "-f",
            "--detach",
            commit,
        ]);
        step(checkout, deadline, "git checkout", &[])?;
        let mut head = git(workspace);
        head.args(["rev-parse", "HEAD"]);
        let output = step(head, deadline, "git rev-parse", &[])?;
        if trim(&output.stdout) != commit {
            return Err(Error::Preparation(
                "materialized workspace is not the pinned revision".into(),
            ));
        }
        Ok(())
    }

    fn fetch_pinned(
        mirror: &Path,
        workspace: &Path,
        commit: &str,
        deadline: Instant,
    ) -> Result<()> {
        let Some(from) = mirror.to_str() else {
            return Err(Error::Mirror("mirror path is not UTF-8".into()));
        };
        let mut fetch = git(workspace);
        fetch.args([
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.file.allow=always",
            "-c",
            "protocol.version=2",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=0",
            "fetch",
            "-q",
            "--no-tags",
            "--no-write-fetch-head",
            "--depth",
            "1",
            "--",
            from,
            commit,
        ]);
        step(fetch, deadline, "git fetch (mirror)", &[])?;
        Ok(())
    }

    fn copy_objects(
        src: &Path,
        dst: &Path,
        reflink: bool,
        files: &mut u64,
        deadline: Instant,
    ) -> Result<()> {
        let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
        while let Some((from, to)) = stack.pop() {
            for entry in fs::read_dir(&from)? {
                if Instant::now() >= deadline {
                    return Err(Error::Timeout("mirror materialization"));
                }
                let entry = entry?;
                let name = entry.file_name();
                // Left by an interrupted fetch: Git renames an object into place once it is whole.
                if name.as_bytes().starts_with(b"tmp_") {
                    continue;
                }
                let ftype = entry.file_type()?;
                let target = to.join(&name);
                if ftype.is_dir() {
                    match fs::create_dir(&target) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(e.into()),
                    }
                    stack.push((entry.path(), target));
                } else if ftype.is_file() {
                    if name == OsStr::new("alternates")
                        && from.file_name() == Some(OsStr::new("info"))
                    {
                        continue;
                    }
                    Self::copy_file(&entry.path(), &target, reflink)?;
                    *files += 1;
                    if *files > MAX_OBJECT_FILES {
                        return Err(Error::TooLarge("mirror object store"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Puts the content of `from` into the empty file `to`, sharing its blocks where the disk can.
    pub fn copy(from: &File, to: &mut File) -> std::io::Result<()> {
        if ficlone(to, from).is_err() {
            std::io::copy(&mut &*from, to)?;
        }
        Ok(())
    }

    /// The copy is for a job, whose image may have a user of its own, and Git leaves objects readable for everyone. In
    /// a store that was filled under a closed umask they are not, so the mode found there is widened.
    fn copy_file(src: &Path, dst: &Path, reflink: bool) -> Result<()> {
        let from = File::open(src)?;
        let mode = from.metadata()?.mode();
        let mut to = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dst)?;
        if !(reflink && ficlone(&to, &from).is_ok()) {
            std::io::copy(&mut &from, &mut to)?;
        }
        to.set_permissions(fs::Permissions::from_mode(mode & 0o7777 | 0o444))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MirrorSweep {
    pub mirrors: u64,
    pub bytes: u64,
    pub removed: u64,
    pub tmp_removed: u64,
    pub bytes_freed: u64,
}

impl Mirrors {
    pub fn sweep(&self, budget_bytes: u64) -> MirrorSweep {
        let mut out = MirrorSweep::default();
        let Ok(entries) = fs::read_dir(&self.root) else {
            return out;
        };
        let now = std::time::SystemTime::now();
        let mut kept: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !entry.file_type().is_ok_and(|t| t.is_dir()) || !Self::looks_bare(&path) {
                continue;
            }
            out.mirrors += 1;
            let Some(guard) = self.try_lock(&path) else {
                continue;
            };
            // Every checkout rewrites the lock file, so its time is the mirror's last use. The file stays when the
            // mirror goes: two writers could otherwise each hold a lock on a file of the same name.
            let used = guard.metadata().and_then(|m| m.modified()).unwrap_or(now);
            let leases = path.with_extension("leases");
            let idle = now.duration_since(used).is_ok_and(|age| age > MIRROR_IDLE);
            if idle && !Self::leases_live(&leases).unwrap_or(true) {
                let bytes = tree_bytes(&path);
                if fs::remove_dir_all(&path).is_ok() {
                    out.removed += 1;
                    out.bytes_freed += bytes;
                }
                continue;
            }
            out.tmp_removed += remove_stale_tmp(&path.join("objects"), now)
                + remove_stale_tmp(&path.join(LFS_DIR), now);
            kept.push((used, tree_bytes(&path), path));
        }
        let mut total: u64 = kept.iter().map(|(_, bytes, _)| bytes).sum();
        kept.sort_by_key(|(used, _, _)| *used);
        for (_, bytes, path) in kept {
            if total <= budget_bytes {
                break;
            }
            let Some(_guard) = self.try_lock(&path) else {
                continue;
            };
            if Self::leases_live(&path.with_extension("leases")).unwrap_or(true) {
                continue;
            }
            if fs::remove_dir_all(&path).is_ok() {
                out.removed += 1;
                out.bytes_freed += bytes;
                total -= bytes;
            }
        }
        out.bytes = total;
        out
    }

    fn try_lock(&self, mirror: &Path) -> Option<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(mirror.with_extension("lock"))
            .ok()?;
        // SAFETY: flock on our own open fd; released when `file` closes.
        (unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0)
            .then_some(file)
    }
}

fn tree_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(entry.path()),
                Ok(t) if t.is_file() => {
                    total += entry.metadata().map(|m| m.len()).unwrap_or(0);
                }
                _ => {}
            }
        }
    }
    total
}

fn remove_stale_tmp(objects: &Path, now: std::time::SystemTime) -> u64 {
    let mut removed = 0;
    let mut stack = vec![objects.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(entry.path());
            } else if entry.file_name().as_bytes().starts_with(b"tmp_")
                && entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| now.duration_since(t).ok())
                    .is_some_and(|age| age > STALE_TMP)
                && fs::remove_file(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

fn ficlone(to: &File, from: &File) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: a plain ioctl between two files the caller holds open;
        // FICLONE takes the source descriptor as its argument.
        if unsafe { libc::ioctl(to.as_raw_fd(), libc::FICLONE, from.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (to, from);
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

fn reflink_supported(root: &Path) -> Result<bool> {
    let src = root.join(".reflink-probe-src");
    let dst = root.join(".reflink-probe-dst");
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    let _clean = std::mem::DropGuard::new([&src, &dst], |probes| {
        for probe in probes {
            let _ = fs::remove_file(probe);
        }
    });
    let mut from = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&src)?;
    from.write_all(b"sentinel")?;
    from.sync_data()?;
    let to = OpenOptions::new().write(true).create_new(true).open(&dst)?;
    if ficlone(&to, &from).is_err() {
        return Ok(false);
    }
    Ok(to.metadata().map(|m| m.len() == 8).unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reflink_probe_agrees_with_a_real_clone() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::write(&src, b"sentinel").unwrap();
        let dst = File::create(dir.path().join("dst")).unwrap();
        let real = ficlone(&dst, &File::open(&src).unwrap()).is_ok();
        assert_eq!(reflink_supported(dir.path()).unwrap(), real);
    }
}
