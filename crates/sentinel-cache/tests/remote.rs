mod support;

use std::{
    assert_matches,
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_cache::{
    attach::{self, Attached, Stats},
    clone::Backend,
    manifest::{Compat, FileEntry, Manifest},
    outcome::{Miss, Outcome},
    remote::{self, Chunk, Grant, Need, Refusal, Remote, Sink, Upload},
    restore::{self, Context},
    scope::{self, Os, Platform, Scope},
};
use sentinel_core::{AttemptId, RepoId, TenantId, UnixMillis};
use sentinel_pipeline::{expr::Template, schema::Cache};
use sentinel_protocol::{
    cache::{Class, Trust},
    negotiate::Arch,
};

const KEY: &str = "deps-abc123";
const CHUNK: usize = 4096;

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
        Scope::toolchain_digest(b"remote hydration test"),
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

fn env<'a>(root: &'a Path, ws: &'a Path) -> Context<'a> {
    Context {
        cache_root: root,
        workspace: ws,
        workspace_mount: "/workspace",
        backend: Backend::Copy,
        compiled: &[],
        overlay: None,
        views: false,
    }
}

fn entry_of(root: &Path, scope: &Scope) -> PathBuf {
    scope.entry_dir(root, attach::entry_key(scope.class, KEY))
}

/// Where the controller keeps its copy.
fn kept_at(store: &Path, scope: &Scope) -> PathBuf {
    entry_of(&store.join(scope.repo.to_string()), scope)
}

fn seal_generation(
    root: &Path,
    scope: &Scope,
    files: &[(&str, &[u8])],
    generation: &str,
) -> String {
    let entry = entry_of(root, scope);
    let dir = entry.join(generation);
    fs::create_dir_all(&dir).unwrap();
    let mut entries = Vec::new();
    for (rel, bytes) in files {
        let path = format!("payload/0/{rel}");
        let file = dir.join(&path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, bytes).unwrap();
        entries.push(FileEntry {
            path,
            size: bytes.len() as u64,
            digest: *blake3::hash(bytes).as_bytes(),
            mode: 0o644,
            mtime: 0,
        });
    }
    let blob = support::listing(entries);
    let encoded = blob.encode();
    let mut manifest =
        Manifest::writing(scope, KEY, compat(scope), attach::paths_digest(["vendor"]));
    manifest.bytes = blob.entries.iter().map(|e| e.size).sum();
    manifest.files = blob.entries.len() as u32;
    manifest.files_digest = blob.digest();
    manifest.seal(UnixMillis(1_500_000));
    fs::write(dir.join(scope::FILES_NAME), &encoded).unwrap();
    fs::write(dir.join(scope::MANIFEST_NAME), manifest.encode()).unwrap();
    generation.to_owned()
}

fn compat(scope: &Scope) -> Compat {
    attach::declared_compat(&decl(&["vendor"]), KEY, scope.platform)
}

fn attached_for(scope: &Scope) -> Attached {
    Attached {
        name: scope.name.clone(),
        scope: scope.clone(),
        key: KEY.to_owned(),
        compat: compat(scope),
        generation: None,
        outcome: Outcome::Miss(Miss::Absent),
        refused: false,
        basis: Default::default(),
        at: None,
        keeps: false,
        newest: None,
        targets: Vec::new(),
        finished: false,
        lease: None,
        stats: Stats::default(),
    }
}

static NEVER: AtomicBool = AtomicBool::new(false);

/// Deadline far past any run, so the wall-clock restore budget never aborts these behavior tests.
fn policy<'a>(source: &'a dyn Remote) -> remote::Policy<'a> {
    remote::Policy {
        source,
        attempt: *AttemptId::new().as_bytes(),
        deadline: Instant::now() + Duration::from_secs(24 * 3600),
        cancel: &NEVER,
        budget_bytes: remote::STORE_BUDGET_BYTES,
    }
}

fn entry_id(repo: [u8; 16], name: &str, key: &str) -> String {
    let mut hex = String::with_capacity(32);
    for byte in repo {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("{hex}/{name}/{key}")
}

#[derive(Default)]
struct Fake {
    bundles: Mutex<HashMap<String, Vec<u8>>>,
    interrupt: Mutex<Option<u64>>,
    corrupt: Mutex<Option<usize>>,
    busy: Mutex<bool>,
    fetches: AtomicUsize,
    offers: AtomicUsize,
    transfers: Mutex<Vec<(u64, u64)>>,
    outlast: Mutex<bool>,
}

impl Fake {
    fn stored(&self, scope: &Scope) -> Option<Vec<u8>> {
        let id = entry_id(*scope.repo.as_bytes(), &scope.name, KEY);
        self.bundles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&id)
            .cloned()
    }

    fn truncate_bundle(&self, scope: &Scope, keep: usize) {
        let id = entry_id(*scope.repo.as_bytes(), &scope.name, KEY);
        let mut bundles = self.bundles.lock().unwrap_or_else(|p| p.into_inner());
        let stream = bundles.get_mut(&id).expect("stored bundle");
        stream.truncate(keep);
    }

    fn move_bundle(&self, from: &Scope, to: &Scope) {
        let from = entry_id(*from.repo.as_bytes(), &from.name, KEY);
        let to = entry_id(*to.repo.as_bytes(), &to.name, KEY);
        let mut bundles = self.bundles.lock().unwrap_or_else(|p| p.into_inner());
        let stream = bundles.remove(&from).expect("source bundle");
        bundles.insert(to, stream);
    }

    fn transfer(&self, offset: u64, served: u64) {
        self.transfers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((offset, served));
    }
}

impl Remote for Fake {
    fn fetch(&self, need: &Need, deadline: Instant, sink: &mut dyn Sink) -> Result<(), Refusal> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let outlast = std::mem::take(&mut *self.outlast.lock().unwrap_or_else(|p| p.into_inner()));
        if std::mem::take(&mut *self.busy.lock().unwrap_or_else(|p| p.into_inner())) {
            return Err(Refusal::Busy);
        }
        let id = entry_id(need.repo, &need.name, &need.key);
        let Some(stream) = self
            .bundles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&id)
            .cloned()
        else {
            return Err(Refusal::NoBundle);
        };
        let total = stream.len() as u64;
        let requested = need.offset.min(total);
        let prefix = *blake3::hash(&stream[..requested as usize]).as_bytes();
        let offset = if requested == 0 || prefix == need.have {
            requested
        } else {
            0
        };
        sink.plan(&Grant {
            attempt: need.attempt,
            total,
            offset,
            prefix: *blake3::hash(&stream[..offset as usize]).as_bytes(),
            digest: *blake3::hash(&stream).as_bytes(),
        })?;
        let mut pos = offset as usize;
        let mut served = 0u64;
        while pos < stream.len() {
            let end = (pos + CHUNK).min(stream.len());
            let mut bytes = stream[pos..end].to_vec();
            if let Some(at) = self
                .corrupt
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
                && at < bytes.len()
            {
                bytes[at] ^= 0xff;
            }
            let stop = {
                let guard = self.interrupt.lock().unwrap_or_else(|p| p.into_inner());
                guard.is_some_and(|limit| served + bytes.len() as u64 > limit)
            };
            if stop {
                *self.interrupt.lock().unwrap_or_else(|p| p.into_inner()) = None;
                self.transfer(offset, served);
                return Err(Refusal::Store);
            }
            if outlast && served > 0 {
                while Instant::now() < deadline {
                    std::thread::sleep(deadline - Instant::now());
                }
            }
            let outcome = sink.chunk(&Chunk {
                attempt: need.attempt,
                offset: pos as u64,
                bytes,
                prefix: *blake3::hash(&stream[..end]).as_bytes(),
            });
            if let Err(refusal) = outcome {
                self.transfer(offset, served);
                return Err(refusal);
            }
            served += (end - pos) as u64;
            pos = end;
        }
        self.transfer(offset, served);
        Ok(())
    }

    fn offer(
        &self,
        upload: &Upload,
        _deadline: Instant,
        source: &mut dyn Read,
    ) -> Result<[u8; 32], Refusal> {
        self.offers.fetch_add(1, Ordering::SeqCst);
        let mut stream = Vec::new();
        source
            .read_to_end(&mut stream)
            .map_err(|_| Refusal::Store)?;
        let digest = *blake3::hash(&stream).as_bytes();
        if stream.len() as u64 != upload.total {
            return Err(Refusal::Store);
        }
        let id = entry_id(upload.repo, &upload.name, &upload.key);
        self.bundles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, stream);
        Ok(digest)
    }
}

struct NeverCalled;

impl Remote for NeverCalled {
    fn fetch(&self, _: &Need, _: Instant, _: &mut dyn Sink) -> Result<(), Refusal> {
        panic!("a local hit must never network");
    }
    fn offer(&self, _: &Upload, _: Instant, _: &mut dyn Read) -> Result<[u8; 32], Refusal> {
        panic!("a local hit must never network");
    }
}

fn offer(fake: &Fake, root: &Path, scope: &Scope, generation: &str) -> [u8; 32] {
    offer_after(fake, root, scope, None, generation).expect("a first generation is sent")
}

fn offer_after(
    fake: &Fake,
    root: &Path,
    scope: &Scope,
    restored: Option<&str>,
    generation: &str,
) -> Option<[u8; 32]> {
    let mut attached = attached_for(scope);
    attached.generation = restored.map(str::to_owned);
    remote::offer_generation(
        root,
        &attached,
        generation,
        *AttemptId::new().as_bytes(),
        fake,
        Instant::now() + Duration::from_secs(30),
        &|| false,
    )
    .expect("offer")
}

fn staged_bytes(stage: &Path) -> u64 {
    let prefix = stage.join("prefix.part");
    if prefix.exists() {
        return fs::metadata(prefix).unwrap().len();
    }
    let len = |p: PathBuf| fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let mut total = 40 + len(stage.join(scope::MANIFEST_NAME)) + len(stage.join(scope::FILES_NAME));
    let mut stack = vec![stage.join("payload")];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            if entry.file_type().unwrap().is_dir() {
                stack.push(entry.path());
            } else {
                total += entry.metadata().unwrap().len();
            }
        }
    }
    total
}

fn hydrate(root: &Path, ws: &Path, scope: &Scope, source: &dyn Remote) -> Attached {
    fs::create_dir_all(ws).unwrap();
    restore::restore_remote(
        &env(root, ws),
        &decl(&["vendor"]),
        Some(KEY.to_owned()),
        scope.clone(),
        "attempt-1",
        Some(policy(source)),
    )
}

#[test]
fn cold_hydration_serves_the_job_and_installs_a_local_copy() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let (ws1, ws2) = (temp.path().join("ws1"), temp.path().join("ws2"));
    let scope = test_scope(Trust::Protected);
    fs::create_dir_all(&root_b).unwrap();

    let generation = seal_generation(
        &root_a,
        &scope,
        &[("lib", b"payload-one"), ("sub/tool", b"tool-bytes")],
        "gen-1500000-0000abcd",
    );
    let fake = Fake::default();
    let digest = offer(&fake, &root_a, &scope, &generation);

    let cold = hydrate(&root_b, &ws1, &scope, &fake);
    let Outcome::Hit(hit) = &cold.outcome else {
        panic!("cold hydrate must serve: {:?}", cold.outcome);
    };
    assert_eq!(hit.bytes, 21);
    let installed = cold
        .generation
        .clone()
        .expect("the served hit names a generation");
    assert!(installed.starts_with("gen-1500000-"), "{installed}");
    assert_eq!(
        cold.stats.remote_from, None,
        "a cold transfer resumes nothing"
    );
    assert!(cold.stats.remote_ns.is_some());
    assert!(cold.stats.remote_bytes > 0);
    assert!(cold.lease.is_some(), "the promoted generation stays pinned");
    assert_eq!(fake.fetches.load(Ordering::SeqCst), 1);

    assert_eq!(fs::read(ws1.join("vendor/lib")).unwrap(), b"payload-one");
    assert_eq!(
        fs::read(ws1.join("vendor/sub/tool")).unwrap(),
        b"tool-bytes"
    );

    let entry = entry_of(&root_b, &scope);
    let current = fs::read_to_string(entry.join(scope::CURRENT_NAME)).unwrap();
    assert_eq!(current.trim(), installed);
    let stored = sentinel_cache::manifest::lookup(
        &entry.join(&installed),
        &sentinel_cache::manifest::Request {
            scope: &scope,
            key: KEY,
            compat: &compat(&scope),
            paths: attach::paths_digest(["vendor"]),
        },
    );
    assert_matches!(stored, Outcome::Hit(_));

    let warm = hydrate(&root_b, &ws2, &scope, &NeverCalled);
    assert_matches!(warm.outcome, Outcome::Hit(_));
    assert_eq!(fs::read(ws2.join("vendor/lib")).unwrap(), b"payload-one");
    assert_eq!(fake.fetches.load(Ordering::SeqCst), 1);
    assert_eq!(fake.offers.load(Ordering::SeqCst), 1);

    let stream = fake.stored(&scope).unwrap();
    assert_eq!(blake3::hash(&stream).as_bytes(), &digest);
    let dir = entry_of(&root_a, &scope).join(&generation);
    let expected = 40
        + fs::read(dir.join(scope::MANIFEST_NAME)).unwrap().len() as u64
        + fs::read(dir.join(scope::FILES_NAME)).unwrap().len() as u64
        + 21;
    assert_eq!(stream.len() as u64, expected);
}

#[test]
fn a_generation_is_sent_only_when_more_than_its_times_changed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("a");
    let scope = test_scope(Trust::Protected);
    let fake = Fake::default();
    let entry = entry_of(&root, &scope);
    let names = ["gen-1-00000001", "gen-2-00000002", "gen-3-00000003"];
    let same: &[(&str, &[u8])] = &[("lib", b"one"), ("rg.d", b"deps")];
    for name in names {
        seal_generation(&root, &scope, same, name);
    }
    for (later, name) in names[1..].iter().enumerate() {
        let mut blob = sentinel_cache::manifest::read_files(&entry.join(name)).unwrap();
        blob.entries[1].mtime = later as i64 + 7;
        fs::write(entry.join(name).join(scope::FILES_NAME), blob.encode()).unwrap();
    }
    let after = |restored, name| offer_after(&fake, &root, &scope, Some(restored), name);
    // Nobody was sent the first one, so the second is.
    assert!(after(names[0], names[1]).is_some());
    assert!(after(names[1], names[2]).is_none());
    assert_eq!(fake.offers.load(Ordering::SeqCst), 1);

    // What is known of a generation passes to the one that followed it, until it is too old to rely on.
    seal_generation(&root, &scope, same, "gen-4-00000004");
    assert!(after(names[2], "gen-4-00000004").is_none());
    let sent = entry.join("gen-4-00000004/sent");
    let mut old = fs::read(&sent).unwrap();
    let day_before = UnixMillis::now().0 - 24 * 60 * 60 * 1000;
    old[32..].copy_from_slice(&day_before.to_be_bytes());
    fs::write(&sent, old).unwrap();
    seal_generation(&root, &scope, same, "gen-5-00000005");
    assert!(after("gen-4-00000004", "gen-5-00000005").is_some());

    let changed: &[(&str, &[u8])] = &[("lib", b"two"), ("rg.d", b"deps")];
    seal_generation(&root, &scope, changed, "gen-6-00000006");
    assert!(after("gen-5-00000005", "gen-6-00000006").is_some());
    let fewer: &[(&str, &[u8])] = &[("lib", b"two")];
    seal_generation(&root, &scope, fewer, "gen-7-00000007");
    assert!(after("gen-6-00000006", "gen-7-00000007").is_some());
}

#[test]
fn an_interrupted_transfer_resumes_from_its_partial() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    fs::create_dir_all(&root_b).unwrap();

    let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 251) as u8).collect();
    let generation = seal_generation(
        &root_a,
        &scope,
        &[("blob", payload.as_slice())],
        "gen-1500000-0000abce",
    );
    let fake = Fake::default();
    offer(&fake, &root_a, &scope, &generation);

    *fake.interrupt.lock().unwrap_or_else(|p| p.into_inner()) = Some(16 * 1024);
    let cut = hydrate(&root_b, &ws, &scope, &fake);
    assert_eq!(
        cut.outcome,
        Outcome::Miss(Miss::Unavailable),
        "{:?}",
        cut.outcome
    );

    let part = entry_of(&root_b, &scope)
        .join(scope::WRITING_NAME)
        .join("remote.stage");
    let partial = staged_bytes(&part);
    let total = fake.stored(&scope).unwrap().len() as u64;
    assert!(partial > 0 && partial < total, "{partial} of {total}");

    let resumed = hydrate(&root_b, &ws, &scope, &fake);
    assert_matches!(resumed.outcome, Outcome::Hit(_));
    assert_eq!(resumed.stats.remote_from, Some(partial));
    let transfers = fake
        .transfers
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(transfers.len(), 2);
    assert_eq!(transfers[0].1, partial, "the cut left exactly this prefix");
    assert_eq!(
        transfers[1].0, partial,
        "the resume starts where it stopped"
    );
    assert_eq!(
        transfers[1].1,
        total - partial,
        "the resumed transfer re-sent no prefix"
    );
    assert_eq!(fs::read(ws.join("vendor/blob")).unwrap(), payload);
    assert!(!part.exists(), "a completed hydrate removes its partial");
}

#[test]
fn a_corrupt_chunk_is_a_miss_and_never_serves() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    fs::create_dir_all(&root_b).unwrap();

    let generation = seal_generation(
        &root_a,
        &scope,
        &[("blob", &[7u8; 8 * 1024])],
        "gen-1500000-0000abcf",
    );
    let fake = Fake::default();
    offer(&fake, &root_a, &scope, &generation);

    *fake.corrupt.lock().unwrap_or_else(|p| p.into_inner()) = Some(10);
    let refused = hydrate(&root_b, &ws, &scope, &fake);
    assert_eq!(
        refused.outcome,
        Outcome::Miss(Miss::Corrupt),
        "{:?}",
        refused.outcome
    );

    assert!(!ws.join("vendor/blob").exists());
    let entry = entry_of(&root_b, &scope);
    assert!(!entry.join(scope::CURRENT_NAME).exists());
    assert!(
        !entry
            .join(scope::WRITING_NAME)
            .join("remote.stage")
            .exists()
    );
    assert!(fake.fetches.load(Ordering::SeqCst) >= 1);
}

#[test]
fn a_truncated_bundle_is_refused_whole_and_the_entry_still_takes_one() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    fs::create_dir_all(&root_b).unwrap();

    let generation = seal_generation(
        &root_a,
        &scope,
        &[("first", &[5u8; 6 * 1024]), ("second", &[9u8; 4 * 1024])],
        "gen-1500000-0000abd4",
    );
    let fake = Fake::default();
    offer(&fake, &root_a, &scope, &generation);
    let whole = fake.stored(&scope).expect("stored bundle").len();
    let entry = entry_of(&root_b, &scope);
    let stage = entry.join(scope::WRITING_NAME).join("remote.stage");

    // Cut inside the head: the stream stops before the prefix names its own length.
    fake.truncate_bundle(&scope, 20);
    let headless = hydrate(&root_b, &ws, &scope, &fake);
    assert_eq!(
        headless.outcome,
        Outcome::Miss(Miss::Corrupt),
        "{:?}",
        headless.outcome
    );
    assert!(!stage.exists(), "nothing of the transfer is kept");
    assert!(!entry.join(scope::CURRENT_NAME).exists());
    assert!(!ws.join("vendor/first").exists() && !ws.join("vendor/second").exists());

    // Cut inside the payload: the head is whole, the bytes it promised are not.
    offer(&fake, &root_a, &scope, &generation);
    fake.truncate_bundle(&scope, whole - 1);
    let short = hydrate(&root_b, &ws, &scope, &fake);
    assert_eq!(
        short.outcome,
        Outcome::Miss(Miss::Corrupt),
        "{:?}",
        short.outcome
    );
    assert!(!stage.exists(), "a refused bundle leaves no partial");
    assert!(!entry.join(scope::CURRENT_NAME).exists());
    assert!(!ws.join("vendor/first").exists() && !ws.join("vendor/second").exists());

    // The entry is not wedged by the refusals: a whole bundle hydrates and serves.
    offer(&fake, &root_a, &scope, &generation);
    let served = hydrate(&root_b, &ws, &scope, &fake);
    assert!(served.outcome.is_hit(), "{:?}", served.outcome);
    assert_eq!(
        fs::read(ws.join("vendor/second")).unwrap(),
        vec![9u8; 4 * 1024]
    );
    assert!(entry.join(scope::CURRENT_NAME).exists());
}

#[test]
fn a_bundle_sealed_for_another_tenant_never_serves() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    let mut foreign = test_scope(Trust::Protected);
    foreign.tenant = TenantId::new();
    foreign.repo = scope.repo;
    fs::create_dir_all(&root_b).unwrap();

    let foreign_generation = seal_generation(
        &root_a,
        &foreign,
        &[("blob", &[2u8; 64 * 1024])],
        "gen-1500000-0000abd6",
    );
    let fake = Fake::default();
    offer(&fake, &root_a, &foreign, &foreign_generation);
    fake.move_bundle(&foreign, &scope);

    let refused = hydrate(&root_b, &ws, &scope, &fake);
    assert_eq!(
        refused.outcome,
        Outcome::Miss(Miss::WrongTenant),
        "{:?}",
        refused.outcome
    );
    let transfers = fake.transfers.lock().unwrap().clone();
    assert_eq!(transfers.len(), 1);
    assert!(
        transfers[0].1 < CHUNK as u64,
        "only the chunk carrying the prefix was accepted, not {} bytes",
        transfers[0].1
    );
    assert!(!ws.join("vendor/blob").exists());
    let entry = entry_of(&root_b, &scope);
    assert!(!entry.join(scope::CURRENT_NAME).exists());
    assert!(
        !entry
            .join(scope::WRITING_NAME)
            .join("remote.stage")
            .exists()
    );
}

#[test]
fn a_bundle_sealed_for_another_scope_never_serves() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    let mut foreign = test_scope(Trust::PullRequest);
    foreign.tenant = scope.tenant;
    foreign.repo = scope.repo;
    fs::create_dir_all(&root_b).unwrap();

    let generation = seal_generation(
        &root_a,
        &foreign,
        &[("blob", b"pull-request bytes")],
        "gen-1500000-0000abd0",
    );
    let fake = Fake::default();
    offer(&fake, &root_a, &foreign, &generation);
    fake.move_bundle(&foreign, &scope);

    let refused = hydrate(&root_b, &ws, &scope, &fake);
    assert_eq!(
        refused.outcome,
        Outcome::Miss(Miss::WrongTrust),
        "{:?}",
        refused.outcome
    );
    assert!(!ws.join("vendor/blob").exists());
    let entry = entry_of(&root_b, &scope);
    assert!(!entry.join(scope::CURRENT_NAME).exists());
    assert!(
        !entry
            .join(scope::WRITING_NAME)
            .join("remote.stage")
            .exists()
    );
}

#[test]
fn a_foreign_head_stops_the_transfer_before_its_payload() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    let mut foreign = test_scope(Trust::PullRequest);
    foreign.tenant = scope.tenant;
    foreign.repo = scope.repo;
    fs::create_dir_all(&root_b).unwrap();
    let payload = vec![3u8; 256 * 1024];
    let generation = seal_generation(
        &root_a,
        &foreign,
        &[("blob", payload.as_slice())],
        "gen-1500000-0000abd3",
    );
    let fake = Fake::default();
    offer(&fake, &root_a, &foreign, &generation);
    fake.move_bundle(&foreign, &scope);

    let refused = hydrate(&root_b, &ws, &scope, &fake);
    assert_eq!(refused.outcome, Outcome::Miss(Miss::WrongTrust));
    let transfers = fake.transfers.lock().unwrap().clone();
    assert_eq!(transfers.len(), 1);
    assert!(
        transfers[0].1 < CHUNK as u64,
        "only the chunk carrying the head was accepted, not {} bytes",
        transfers[0].1
    );
    let entry = entry_of(&root_b, &scope);
    assert!(
        !entry
            .join(scope::WRITING_NAME)
            .join("remote.stage")
            .exists()
    );
    assert!(!ws.join("vendor/blob").exists());
}

#[test]
fn a_controller_without_the_bundle_leaves_the_local_miss() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    fs::create_dir_all(&root_b).unwrap();

    let other = test_scope(Trust::Protected);
    let generation = seal_generation(
        &root_a,
        &other,
        &[("blob", b"somewhere else")],
        "gen-1500000-0000abd1",
    );
    let fake = Fake::default();
    offer(&fake, &root_a, &other, &generation);
    let missed = hydrate(&root_b, &ws, &scope, &fake);
    assert_eq!(
        missed.outcome,
        Outcome::Miss(Miss::Absent),
        "{:?}",
        missed.outcome
    );
    assert!(
        ws.join("vendor").is_dir(),
        "the declared path stays writable"
    );
    assert!(
        !entry_of(&root_b, &scope)
            .join(scope::WRITING_NAME)
            .join("remote.stage")
            .exists()
    );
}

#[test]
fn a_busy_answer_keeps_a_valid_partial() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    fs::create_dir_all(&root_b).unwrap();
    let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 249) as u8).collect();
    let generation = seal_generation(
        &root_a,
        &scope,
        &[("blob", payload.as_slice())],
        "gen-1500000-0000abd2",
    );
    let fake = Fake::default();
    offer(&fake, &root_a, &scope, &generation);
    *fake.interrupt.lock().unwrap() = Some(16 * 1024);
    let _ = hydrate(&root_b, &ws, &scope, &fake);
    let part = entry_of(&root_b, &scope)
        .join(scope::WRITING_NAME)
        .join("remote.stage");
    let partial = staged_bytes(&part);
    assert!(partial > 0);
    *fake.busy.lock().unwrap() = true;
    let busy = hydrate(&root_b, &ws, &scope, &fake);
    assert_eq!(busy.outcome, Outcome::Miss(Miss::TooSlow));
    assert_eq!(staged_bytes(&part), partial, "kept whole");
    let resumed = hydrate(&root_b, &ws, &scope, &fake);
    assert!(resumed.outcome.is_hit(), "{:?}", resumed.outcome);
    assert_eq!(resumed.stats.remote_from, Some(partial));
}

#[test]
fn a_transfer_past_its_deadline_keeps_its_partial_for_the_next_attempt() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    fs::create_dir_all(&root_b).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 241) as u8).collect();
    let generation = seal_generation(
        &root_a,
        &scope,
        &[("blob", payload.as_slice())],
        "gen-1500000-0000abd3",
    );
    let fake = Fake::default();
    offer(&fake, &root_a, &scope, &generation);
    *fake.outlast.lock().unwrap() = true;
    let short = remote::Policy {
        source: &fake,
        attempt: *AttemptId::new().as_bytes(),
        deadline: Instant::now() + Duration::from_millis(200),
        cancel: &NEVER,
        budget_bytes: remote::STORE_BUDGET_BYTES,
    };
    let late = restore::restore_remote(
        &env(&root_b, &ws),
        &decl(&["vendor"]),
        Some(KEY.to_owned()),
        scope.clone(),
        "attempt-1",
        Some(short),
    );
    assert_eq!(late.outcome, Outcome::Miss(Miss::TooSlow));
    let part = entry_of(&root_b, &scope)
        .join(scope::WRITING_NAME)
        .join("remote.stage");
    let partial = staged_bytes(&part);
    assert!(partial > 0, "the staged prefix is kept");
    let resumed = hydrate(&root_b, &ws, &scope, &fake);
    assert!(resumed.outcome.is_hit(), "{:?}", resumed.outcome);
    assert_eq!(resumed.stats.remote_from, Some(partial));
}

#[test]
fn a_spent_job_deadline_never_networks() {
    let temp = tempfile::tempdir().unwrap();
    let ws = temp.path().join("ws");
    let scope = test_scope(Trust::Protected);
    fs::create_dir_all(&ws).unwrap();
    let spent = remote::Policy {
        source: &NeverCalled,
        attempt: *AttemptId::new().as_bytes(),
        deadline: Instant::now(),
        cancel: &NEVER,
        budget_bytes: remote::STORE_BUDGET_BYTES,
    };
    let missed = restore::restore_remote(
        &env(&temp.path().join("cache"), &ws),
        &decl(&["vendor"]),
        Some(KEY.to_owned()),
        scope,
        "attempt-1",
        Some(spent),
    );
    assert_eq!(missed.outcome, Outcome::Miss(Miss::Absent));
    assert_eq!(
        remote::Policy::budget(Duration::from_secs(8), None),
        Duration::from_secs(2)
    );
}

#[cfg(unix)]
#[test]
fn a_copy_of_another_worker_has_its_links() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    let scope = test_scope(Trust::Protected);
    let fake = Fake::default();
    let first = hydrate(&root_a, &temp.path().join("ws1"), &scope, &fake);
    let tree = &first.targets[0].dir;
    fs::create_dir_all(tree.join("shared")).unwrap();
    fs::create_dir(tree.join("tool")).unwrap();
    fs::write(tree.join("shared/en"), "text").unwrap();
    std::os::unix::fs::symlink("../shared", tree.join("tool/messages")).unwrap();
    let (trust, now) = (Trust::Protected, UnixMillis::now());
    let deadline = Instant::now() + Duration::from_secs(60);
    let stored =
        sentinel_cache::publish::commit(&root_a, &first, trust, now, deadline, &|| false).unwrap();
    let sentinel_cache::publish::Published::Sealed { generation, .. } = stored else {
        panic!("{stored:?}")
    };
    offer(&fake, &root_a, &scope, &generation);

    // From the other worker, and then from what was kept of that.
    for (ws, source) in [("ws2", &fake as &dyn Remote), ("ws3", &NeverCalled)] {
        let got = hydrate(&root_b, &temp.path().join(ws), &scope, source);
        assert!(got.outcome.is_hit(), "{:?}", got.outcome);
        let messages = got.targets[0].dir.join("tool/messages");
        assert_eq!(fs::read_link(&messages).unwrap(), Path::new("../shared"));
        assert_eq!(fs::read_to_string(messages.join("en")).unwrap(), "text");
    }
}

/// Workers refuse it, and would be given nothing else as long as the controller took it for a copy they can use.
#[test]
fn a_bundle_in_a_form_that_is_no_longer_read_counts_as_absent() {
    let temp = tempfile::tempdir().unwrap();
    let (root, store) = (temp.path().join("a"), temp.path().join("store"));
    let scope = test_scope(Trust::Protected);
    let generation = seal_generation(&root, &scope, &[("lib", b"x")], "gen-1500000-0000abcd");
    let fake = Fake::default();
    offer(&fake, &root, &scope, &generation);
    let mut stream = fake.stored(&scope).unwrap();
    let need = Need::of([9; 16], &scope, KEY, 0, [0; 32]);
    receive(&store, &scope, &stream);
    assert!(need.stored(&store).is_some() && remote::Serving::open(&store, &need).is_ok());

    // The version follows twelve bytes that name the stream.
    stream[12] = 1;
    receive(&store, &scope, &stream);
    assert!(need.stored(&store).is_none() && upload_for(&scope, &stream).stored(&store).is_none());
    assert_eq!(
        remote::Serving::open(&store, &need).err(),
        Some(Refusal::NoBundle)
    );
}

#[test]
fn a_job_waits_for_copies_as_long_as_its_usual_time_is_worth() {
    let secs = Duration::from_secs;
    let budget = |usual| remote::Policy::budget(secs(3600), usual);
    assert_eq!(budget(None), remote::BUDGET_UNKNOWN);
    assert_eq!(budget(Some(secs(20))), remote::BUDGET_MIN);
    assert_eq!(budget(Some(secs(170))), secs(17));
    assert_eq!(budget(Some(secs(3000))), remote::BUDGET_MAX);
}

fn upload_for(scope: &Scope, stream: &[u8]) -> Upload {
    Upload::of(
        *AttemptId::new().as_bytes(),
        scope,
        KEY,
        stream.len() as u64,
    )
}

fn receive(store: &Path, scope: &Scope, stream: &[u8]) {
    let upload = upload_for(scope, stream);
    let mut receiving =
        remote::Receiving::begin(store, &upload, remote::STORE_BUDGET_BYTES).unwrap();
    for (i, piece) in stream.chunks(1000).enumerate() {
        receiving.push((i * 1000) as u64, piece).unwrap();
    }
    receiving.end(*blake3::hash(stream).as_bytes()).unwrap();
}

fn bundles(entry: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(entry)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".bundle"))
        .collect();
    names.sort();
    names
}

#[test]
fn the_controller_store_keeps_one_bundle_per_entry_and_a_byte_budget() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("remote-cache");
    let scope = test_scope(Trust::Protected);
    let entry = kept_at(&store, &scope);
    receive(&store, &scope, &[1u8; 3000]);
    receive(&store, &scope, &[2u8; 3000]);
    assert_eq!(bundles(&entry).len(), 1, "the superseded bundle is gone");
    let served = remote::Serving::open(&store, &Need::of([9; 16], &scope, KEY, 0, [0; 32]))
        .unwrap()
        .plan();
    assert_eq!(served.digest, *blake3::hash(&[2u8; 3000]).as_bytes());

    let other = test_scope(Trust::Protected);
    receive(&store, &other, &[3u8; 5000]);
    let past = std::time::SystemTime::now() - Duration::from_secs(3600);
    fs::OpenOptions::new()
        .write(true)
        .open(entry.join(scope::CURRENT_NAME))
        .unwrap()
        .set_modified(past)
        .unwrap();
    fs::create_dir_all(entry.join(scope::WRITING_NAME)).unwrap();
    let stale = entry.join(scope::WRITING_NAME).join("dead.part");
    fs::write(&stale, b"half").unwrap();

    let later = UnixMillis::now().0 + remote::STALE_UPLOAD.as_millis() as i64 + 1000;
    let swept = remote::sweep_store(&store, 6000, 1000, later);
    assert_eq!(swept.parts_removed, 1);
    assert!(!stale.exists());
    assert_eq!(swept.entries_evicted, 1, "{swept:?}");
    assert!(!entry.exists(), "the least recently served entry went");
    assert!(kept_at(&store, &other).exists());
    assert_eq!(swept.bytes, 5000);
}

#[test]
fn an_abandoned_upload_leaves_nothing_behind() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("remote-cache");
    let scope = test_scope(Trust::Protected);
    let stream = vec![4u8; 4000];
    let upload = upload_for(&scope, &stream);
    let mut receiving =
        remote::Receiving::begin(&store, &upload, remote::STORE_BUDGET_BYTES).unwrap();
    receiving.push(0, &stream[..1000]).unwrap();
    let writing = kept_at(&store, &scope).join(scope::WRITING_NAME);
    assert!(fs::read_dir(&writing).unwrap().count() > 0);
    drop(receiving);
    assert!(
        fs::read_dir(&writing)
            .map(|d| d.count() == 0)
            .unwrap_or(true),
        "no staging file or lock survives"
    );
    receive(&store, &scope, &stream);
    assert_eq!(bundles(&kept_at(&store, &scope)).len(), 1);
}

#[test]
fn uploads_verify_as_they_land_and_serves_resume_only_proven_prefixes() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("remote-cache");
    let scope = test_scope(Trust::Protected);
    let stream: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    let upload = upload_for(&scope, &stream);
    let mut lying = remote::Receiving::begin(&store, &upload, remote::STORE_BUDGET_BYTES).unwrap();
    let mut forged = stream.clone();
    forged[100] ^= 1;
    lying.push(0, &forged[..100_000]).unwrap();
    lying.push(100_000, &forged[100_000..]).unwrap();
    assert_eq!(
        lying.end(*blake3::hash(&stream).as_bytes()),
        Err(Refusal::Store)
    );
    drop(lying);
    assert!(bundles(&kept_at(&store, &scope)).is_empty());

    receive(&store, &scope, &stream);
    let have = *blake3::hash(&stream[..70_000]).as_bytes();
    for (offset, have, want_from) in [(70_000, have, 70_000), (70_000, [0; 32], 0)] {
        let mut serving =
            remote::Serving::open(&store, &Need::of([9; 16], &scope, KEY, offset, have)).unwrap();
        assert_eq!(serving.plan().offset, want_from);
        let mut chunk = Chunk {
            attempt: [0; 16],
            offset: 0,
            bytes: Vec::new(),
            prefix: [0; 32],
        };
        let mut got = stream[..want_from as usize].to_vec();
        while serving.next_chunk_into(&mut chunk).unwrap() {
            assert_eq!(chunk.offset, got.len() as u64);
            got.extend_from_slice(&chunk.bytes);
            assert_eq!(chunk.prefix, *blake3::hash(&got).as_bytes());
        }
        assert_eq!(got, stream);
    }
}

#[test]
fn the_store_takes_a_digest_only_when_the_bytes_prove_it() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("remote-cache");
    let scope = test_scope(Trust::Protected);
    let stream: Vec<u8> = (0..150_000u32).map(|i| (i % 241) as u8).collect();
    let digest = *blake3::hash(&stream).as_bytes();
    let late = Upload::of(
        *AttemptId::new().as_bytes(),
        &scope,
        KEY,
        stream.len() as u64,
    );
    for wrong in [[0; 32], *blake3::hash(b"other").as_bytes()] {
        let mut receiving =
            remote::Receiving::begin(&store, &late, remote::STORE_BUDGET_BYTES).unwrap();
        receiving.push(0, &stream).unwrap();
        assert_eq!(receiving.end(wrong), Err(Refusal::Store));
        drop(receiving);
        assert!(bundles(&kept_at(&store, &scope)).is_empty());
    }
    let mut receiving =
        remote::Receiving::begin(&store, &late, remote::STORE_BUDGET_BYTES).unwrap();
    for (i, piece) in stream.chunks(40_000).enumerate() {
        receiving.push((i * 40_000) as u64, piece).unwrap();
    }
    receiving.end(digest).unwrap();
    let served = remote::Serving::open(&store, &Need::of([9; 16], &scope, KEY, 0, [0; 32]))
        .unwrap()
        .plan();
    assert_eq!(served.digest, digest);
    assert_eq!(bundles(&kept_at(&store, &scope)).len(), 1);
}

/// Grants a total and moves no byte, so only the size gate in front of the transfer is under test.
struct Granting(u64);

impl Remote for Granting {
    fn fetch(&self, need: &Need, _: Instant, sink: &mut dyn Sink) -> Result<(), Refusal> {
        sink.plan(&Grant {
            attempt: need.attempt,
            total: self.0,
            offset: 0,
            prefix: [0; 32],
            digest: [1; 32],
        })
    }
    fn offer(&self, _: &Upload, _: Instant, _: &mut dyn Read) -> Result<[u8; 32], Refusal> {
        Err(Refusal::Store)
    }
}

fn hydrate_with_budget(
    root: &Path,
    ws: &Path,
    scope: &Scope,
    source: &dyn Remote,
    budget_bytes: u64,
) -> Attached {
    fs::create_dir_all(ws).unwrap();
    restore::restore_remote(
        &env(root, ws),
        &decl(&["vendor"]),
        Some(KEY.to_owned()),
        scope.clone(),
        "attempt-1",
        Some(remote::Policy {
            budget_bytes,
            ..policy(source)
        }),
    )
}

fn nothing_staged_or_promoted(root: &Path, scope: &Scope) {
    let entry = entry_of(root, scope);
    assert!(
        !entry
            .join(scope::WRITING_NAME)
            .join("remote.stage")
            .exists(),
        "a refused bundle leaves no staging"
    );
    assert!(!entry.join(scope::CURRENT_NAME).exists());
    let promoted = fs::read_dir(&entry)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("gen-"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(promoted, 0, "a refused bundle installs no generation");
}

#[test]
fn a_grant_past_the_workers_bundle_cap_is_refused_before_anything_is_staged() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("cache");
    let scope = test_scope(Trust::Protected);
    fs::create_dir_all(&root).unwrap();
    let budget = 64 << 20;
    let cap = remote::max_bundle_bytes(budget);
    assert!(
        cap < remote::MAX_BUNDLE_BYTES,
        "a small budget caps below the wire bound"
    );

    let over = hydrate_with_budget(
        &root,
        &temp.path().join("ws"),
        &scope,
        &Granting(cap + 1),
        budget,
    );
    assert_eq!(over.outcome, Outcome::Miss(Miss::Invalid));
    nothing_staged_or_promoted(&root, &scope);

    // At the cap the size gate lets the grant through; this fake then moves nothing, so the bundle never
    // verifies, which is a different miss from a size refusal.
    let at = hydrate_with_budget(
        &root,
        &temp.path().join("ws"),
        &scope,
        &Granting(cap),
        budget,
    );
    assert_eq!(at.outcome, Outcome::Miss(Miss::Corrupt));

    // The same grant is within a worker whose budget is large enough: the cap follows the budget.
    let roomy = hydrate_with_budget(
        &root,
        &temp.path().join("ws"),
        &scope,
        &Granting(cap + 1),
        remote::STORE_BUDGET_BYTES,
    );
    assert_eq!(roomy.outcome, Outcome::Miss(Miss::Corrupt));
}

#[test]
fn the_payload_cap_is_a_quarter_of_the_budget_and_inclusive() {
    let temp = tempfile::tempdir().unwrap();
    let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
    fs::create_dir_all(&root_b).unwrap();
    let scope = test_scope(Trust::Protected);
    let fake = Fake::default();
    let generation = seal_generation(
        &root_a,
        &scope,
        &[("lib", b"payload-one"), ("sub/tool", b"tool-bytes!")],
        "gen-1500000-0000abe0",
    );
    offer(&fake, &root_a, &scope, &generation);
    // 22 payload bytes: a budget of 88 allows exactly 22, a budget of 87 allows 21.
    let refused = hydrate_with_budget(&root_b, &temp.path().join("ws1"), &scope, &fake, 87);
    assert_eq!(refused.outcome, Outcome::Miss(Miss::Invalid));
    nothing_staged_or_promoted(&root_b, &scope);
    let taken = hydrate_with_budget(&root_b, &temp.path().join("ws2"), &scope, &fake, 88);
    assert!(taken.outcome.is_hit(), "{:?}", taken.outcome);
}

fn tamper_manifest(root: &Path, scope: &Scope, generation: &str, edit: impl FnOnce(&mut Manifest)) {
    let path = entry_of(root, scope)
        .join(generation)
        .join(scope::MANIFEST_NAME);
    let mut manifest = Manifest::decode(&fs::read(&path).unwrap()).unwrap();
    edit(&mut manifest);
    fs::write(&path, manifest.encode()).unwrap();
}

#[test]
fn a_manifest_that_misstates_its_bytes_or_seal_time_never_hydrates() {
    type Edit = fn(&mut Manifest);
    let lies: [(&str, Edit, Miss); 4] = [
        ("huge bytes", |m| m.bytes = u64::MAX, Miss::Corrupt),
        ("zero bytes", |m| m.bytes = 0, Miss::Corrupt),
        ("one byte over", |m| m.bytes += 1, Miss::Corrupt),
        (
            "a seal time past i64",
            |m| m.sealed_ms = u64::MAX,
            Miss::Invalid,
        ),
    ];
    for (what, lie, miss) in lies {
        let temp = tempfile::tempdir().unwrap();
        let (root_a, root_b) = (temp.path().join("a"), temp.path().join("b"));
        fs::create_dir_all(&root_b).unwrap();
        let scope = test_scope(Trust::Protected);
        let generation = seal_generation(
            &root_a,
            &scope,
            &[("lib", b"payload-one"), ("sub/tool", b"tool-bytes")],
            "gen-1500000-0000abe1",
        );
        tamper_manifest(&root_a, &scope, &generation, lie);
        let fake = Fake::default();
        offer(&fake, &root_a, &scope, &generation);
        let served = hydrate(&root_b, &temp.path().join("ws"), &scope, &fake);
        assert_eq!(served.outcome, Outcome::Miss(miss), "{what}");
        nothing_staged_or_promoted(&root_b, &scope);
    }
}

#[test]
fn the_store_refuses_a_bundle_past_its_budget_cap_and_sweeps_an_oversize_one_first() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("remote-cache");
    let scope = test_scope(Trust::Protected);
    let budget = 64 << 20;
    let cap = remote::max_bundle_bytes(budget);

    let too_big = Upload::of(*AttemptId::new().as_bytes(), &scope, KEY, cap + 1);
    assert_eq!(
        remote::Receiving::begin(&store, &too_big, budget).err(),
        Some(Refusal::TooLarge)
    );
    let at_cap = Upload::of(*AttemptId::new().as_bytes(), &scope, KEY, cap);
    assert!(
        remote::Receiving::begin(&store, &at_cap, budget).is_ok(),
        "the cap itself is allowed"
    );
    assert!(
        remote::Receiving::begin(&store, &too_big, remote::STORE_BUDGET_BYTES).is_ok(),
        "the bound follows the store's budget"
    );

    // A bundle bigger than the whole budget is dropped before the entries that fit, whoever was served last.
    let small_a = test_scope(Trust::Protected);
    let small_b = test_scope(Trust::Protected);
    let big = test_scope(Trust::Protected);
    receive(&store, &small_a, &[1u8; 3000]);
    receive(&store, &small_b, &[2u8; 3000]);
    receive(&store, &big, &[3u8; 9000]);
    let past = std::time::SystemTime::now() - Duration::from_secs(3600);
    for older in [&small_a, &small_b] {
        fs::OpenOptions::new()
            .write(true)
            .open(kept_at(&store, older).join(scope::CURRENT_NAME))
            .unwrap()
            .set_modified(past)
            .unwrap();
    }
    let swept = remote::sweep_store(&store, 7000, 1000, UnixMillis::now().0);
    assert_eq!(swept.entries_evicted, 1, "{swept:?}");
    assert!(!kept_at(&store, &big).exists());
    assert!(kept_at(&store, &small_a).exists());
    assert!(kept_at(&store, &small_b).exists());
    assert_eq!(swept.bytes, 6000);
}

#[test]
fn a_complete_sweep_reports_what_each_repository_keeps_after_eviction() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("remote-cache");
    let (a, b, big) = (
        test_scope(Trust::Protected),
        test_scope(Trust::Protected),
        test_scope(Trust::Protected),
    );
    receive(&store, &a, &[1u8; 3000]);
    receive(&store, &b, &[2u8; 2000]);
    receive(&store, &big, &[3u8; 9000]);
    let swept = remote::sweep_store(&store, 6000, 1000, UnixMillis::now().0);
    assert!(swept.complete, "{swept:?}");
    assert_eq!(swept.entries_evicted, 1, "{swept:?}");
    let mut kept = swept.repos.clone();
    kept.sort_unstable_by_key(|(repo, _)| *repo.as_bytes());
    let mut expected = vec![(a.repo, 3000), (b.repo, 2000), (big.repo, 0)];
    expected.sort_unstable_by_key(|(repo, _)| *repo.as_bytes());
    assert_eq!(kept, expected, "the evicted bundle is not reported");
    assert_eq!(
        kept.iter().map(|(_, bytes)| bytes).sum::<u64>(),
        swept.bytes
    );

    let partial = remote::sweep_store(&store, 6000, 1, UnixMillis::now().0);
    assert!(
        !partial.complete,
        "a walk that stopped early must not pass for the whole store: {partial:?}"
    );
}

fn tenant_scope(tenant: TenantId, repo: RepoId, name: &str) -> Scope {
    Scope::new(
        tenant,
        repo,
        Class::Dependencies,
        Trust::Protected,
        Platform {
            os: Os::Linux,
            arch: Arch::X86_64,
        },
        Scope::toolchain_digest(b"tenant eviction test"),
        name,
    )
    .unwrap()
}

/// The serve order the store records: every serve touches the entry's `current`.
fn served_ago(entry: &Path, ago: Duration) {
    let at = std::time::SystemTime::now() - ago;
    fs::OpenOptions::new()
        .write(true)
        .open(entry.join(scope::CURRENT_NAME))
        .unwrap()
        .set_modified(at)
        .unwrap();
}

#[test]
fn a_tenant_eviction_takes_the_least_recently_served_first_and_only_its_own_repositories() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("remote-cache");
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let (cold, warm, hot) = (
        tenant_scope(tenant, repo, "cold"),
        tenant_scope(tenant, repo, "warm"),
        tenant_scope(tenant, repo, "hot"),
    );
    // Another repository in the same store is outside the pass's scope, whatever its age.
    let outsider = test_scope(Trust::Protected);
    for (scope, byte) in [(&cold, 1u8), (&warm, 2), (&hot, 3), (&outsider, 4)] {
        receive(&store, scope, &[byte; 3000]);
    }
    served_ago(&kept_at(&store, &cold), Duration::from_secs(3600));
    served_ago(&kept_at(&store, &warm), Duration::from_secs(600));
    served_ago(&kept_at(&store, &hot), Duration::from_secs(60));
    served_ago(&kept_at(&store, &outsider), Duration::from_secs(7200));

    // Keep one entry's worth: the two that answered longest ago go, in that order.
    let evicted = remote::evict_repos(&store, &[repo], 3000, 1000);
    assert!(evicted.complete, "{evicted:?}");
    assert_eq!(evicted.entries, 2, "{evicted:?}");
    assert_eq!(evicted.bytes, 6000);
    assert!(
        !kept_at(&store, &cold).exists(),
        "the entry served first went"
    );
    assert!(!kept_at(&store, &warm).exists());
    assert!(
        kept_at(&store, &hot).exists(),
        "the bundle served last survives a keep target that fits it"
    );
    assert!(
        kept_at(&store, &outsider).exists(),
        "another repository's bundle is not this tenant's to give up"
    );

    // Two entries remain, so a one-entry walk cannot prove the tenant's total whether the empty
    // directories the first pass left are visited before or after the second bundle.
    let extra = tenant_scope(tenant, repo, "extra");
    receive(&store, &extra, &[5u8; 3000]);
    served_ago(&kept_at(&store, &extra), Duration::from_secs(30));
    let partial = remote::evict_repos(&store, &[repo], 0, 1);
    assert!(
        !partial.complete,
        "a walk that stopped at its bound does not pass for the whole tenant: {partial:?}"
    );
    assert_eq!((partial.entries, partial.bytes), (1, 3000), "{partial:?}");
}

#[test]
fn a_tenant_eviction_never_removes_a_bundle_a_transfer_is_using() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("remote-cache");
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let (in_use, other) = (
        tenant_scope(tenant, repo, "in-use"),
        tenant_scope(tenant, repo, "other"),
    );
    receive(&store, &in_use, &[1u8; 3000]);
    receive(&store, &other, &[2u8; 3000]);
    served_ago(&kept_at(&store, &in_use), Duration::from_secs(3600));
    served_ago(&kept_at(&store, &other), Duration::from_secs(60));

    // A transfer into the oldest entry holds its writer lock: the bundle is in use and the pass must skip it,
    // even as the least recently served of the tenant's entries.
    let stream = vec![5u8; 4000];
    let upload = upload_for(&in_use, &stream);
    let mut uploading =
        remote::Receiving::begin(&store, &upload, remote::STORE_BUDGET_BYTES).unwrap();
    uploading.push(0, &stream[..1000]).unwrap();

    let evicted = remote::evict_repos(&store, &[repo], 0, 1000);
    assert_eq!(evicted.entries, 1, "{evicted:?}");
    assert!(!kept_at(&store, &other).exists());
    assert!(
        kept_at(&store, &in_use).exists(),
        "a bundle a transfer holds survives the pass"
    );
    assert_eq!(
        bundles(&kept_at(&store, &in_use)).len(),
        1,
        "its bundle is whole"
    );
    // Once the transfer has let go the entry is evictable again.
    drop(uploading);
    let evicted = remote::evict_repos(&store, &[repo], 0, 1000);
    assert_eq!(evicted.entries, 1, "{evicted:?}");
    assert!(!kept_at(&store, &in_use).exists());
}
