//! A controller of some size: `history` fills its database while it is stopped, and `workers` is a fleet that connects
//! to it over the real link and runs nothing.
//!
//! Every job of the history went through the store's own functions, from the run to the recorded outcome, so its rows are
//! those of a real one. What a real one also leaves is not there: log files, artifacts, checks on GitHub.

use std::{
    collections::HashMap,
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    sync::{Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::{Digest, Secret};
use sentinel_core::{
    AttemptId, Event, Fence, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_link::{
    identity::Identity,
    session::{Capacity, Executor, JobContext, Offer, Reporter},
    worker::{self, Handle},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    logs::Stream,
    negotiate::{Arch, Capabilities, Hello, Negotiated, Profile, ProtocolVersion, SUPPORTED_MAX},
    summary::{AttemptSummary, StepOutcome, StepRecord},
};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind},
    checks, dispatch, jobs, outcomes,
    provenance::{self, Provenance},
    retention::{self, Deployment},
    runs,
    tenancy::{self, PoolKind},
    workers::{self, Presentation},
};

use crate::err;

const TENANTS: usize = 5;
const REPOS: usize = 100;
const WORKERS: usize = 50;
/// Of one worker; each takes [`JOB_CPU`].
const JOBS_AT_ONCE: u64 = 10;
const JOB_CPU: u64 = 250;
const TESTS: usize = 8;
const JOBS_PER_RUN: usize = TESTS + 2;
/// Inside the retention of logs, so that the controller does not begin by expiring them.
const SPAN_MS: i64 = 13 * 24 * 3600 * 1000;
const RUNS_PER_COMMIT: usize = 100;
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

const CAPACITY: dispatch::Capacity = dispatch::Capacity {
    cpu_millis: (JOBS_AT_ONCE * JOB_CPU) as i64,
    memory_bytes: 64 << 30,
    disk_bytes: 256 << 30,
};

type Stored<T> = sentinel_store::Result<T>;

fn spec(sha: &str) -> Result<RunSpec, String> {
    let job = |name: &str, needs: &str| {
        format!(
            "  {name}:\n    image: alpine:3\n{needs}    resources: {{ cpu: \"0.25\", memory: 256MiB, disk: 1GiB }}\n    steps:\n      - {{ id: prepare, run: 'true' }}\n      - {{ id: run, run: 'true' }}\n"
        )
    };
    let mut yaml = format!("schema: 1\non: [push]\njobs:\n{}", job("build", ""));
    let mut tests = Vec::new();
    for i in 0..TESTS {
        tests.push(format!("test-{i}"));
        yaml += &job(&tests[i], "    needs: [build]\n");
    }
    yaml += &job("publish", &format!("    needs: [{}]\n", tests.join(", ")));
    let source = PinnedSource::new("https://github.com/o/r.git", sha, Some("refs/heads/main"))
        .map_err(err("source"))?;
    RunSpec::new(source, compile_str(&yaml).map_err(err("pipeline"))?).map_err(err("spec"))
}

fn summary(failed: bool) -> Result<Vec<u8>, String> {
    let step = |index, id: &str, outcome| StepRecord {
        index,
        id: id.to_owned(),
        outcome,
        allowed: false,
        duration_ns: Some(31_000_000_000),
    };
    let last = if failed {
        StepOutcome::Failed { code: 1 }
    } else {
        StepOutcome::Passed
    };
    AttemptSummary {
        checkout_ns: Some(180_000_000),
        image_pull_ns: Some(2_000_000),
        image_present: Some(true),
        container_start_ns: Some(140_000_000),
        steps_ns: Some(62_000_000_000),
        finalize_ns: Some(90_000_000),
        steps: vec![
            step(0, "prepare", StepOutcome::Passed),
            step(1, "run", last),
        ],
        network: Some(true),
        ..AttemptSummary::default()
    }
    .encode()
    .map_err(err("summary"))
}

#[derive(Clone)]
struct World {
    pool: PoolId,
    repos: Vec<(TenantId, RepoId)>,
    workers: Vec<WorkerId>,
}

/// The organizations, repositories and workers around what the deployment has: its administrator, one organization and
/// one repository.
fn world(store: &Store, dir: &Path) -> Result<(World, serde_json::Value), String> {
    let identities = dir.join("fleet");
    fs::create_dir_all(&identities).map_err(err("fleet"))?;
    let mut enrolled = Vec::new();
    for _ in 0..WORKERS {
        let (worker, identity) = (
            WorkerId::new(),
            Identity::generate("bench").map_err(err("identity"))?,
        );
        identity
            .save(
                &identities.join(format!("{worker}.crt")),
                &identities.join(format!("{worker}.key")),
            )
            .map_err(err("identity"))?;
        enrolled.push((worker, identity.fingerprint()));
    }
    let now = UnixMillis::now();
    store
        .writer()
        .write(move |tx| {
            let id = |sql: &str| tx.query_row(sql, [], |r| r.get::<_, [u8; 16]>(0));
            let corrupt = |_| sentinel_store::Error::Corrupt("id");
            let root =
                UserId::from_bytes(id("SELECT id FROM users WHERE super_admin = 1 LIMIT 1")?)
                    .map_err(corrupt)?;
            let first = TenantId::from_bytes(id("SELECT id FROM tenants WHERE slug = 'bench'")?)
                .map_err(corrupt)?;
            let mut tenants = vec![(first, "bench".to_owned())];
            for i in 1..TENANTS {
                let (tenant, slug) = (TenantId::new(), format!("organization-{i}"));
                auth::create_namespace(
                    tx,
                    Principal::new(root, P::ALL, None, None),
                    tenant,
                    Namespace::parse(&slug)
                        .ok_or(sentinel_store::Error::InvalidInput("namespace"))?,
                    NamespaceKind::Organization,
                    now,
                )?;
                auth::set_membership(
                    tx,
                    Principal::new(root, P::ALL, None, None),
                    tenant,
                    root,
                    Role::TenantAdmin,
                )?;
                tenants.push((tenant, slug));
            }
            let pool = PoolId::new();
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "fleet",
                PoolKind::Shared,
                now,
            )?;
            for (tenant, _) in &tenants {
                tenancy::grant_pool(tx, Authority::HostLocal, pool, *tenant, now)?;
            }
            let mut repos = Vec::new();
            let mut named = Vec::new();
            for i in 0..REPOS {
                let (tenant, slug) = &tenants[i % TENANTS];
                let repo = RepoId::new();
                jobs::insert_repo(tx, *tenant, repo, &format!("repository-{i:03}"), now)?;
                repos.push((*tenant, repo));
                named.push(serde_json::json!({ "repo": repo.to_string(), "tenant": slug }));
            }
            // As a forge names it.
            tx.execute("UPDATE repos SET default_branch = 'main'", [])?;
            let mut fleet = Vec::new();
            for (index, (worker, fingerprint)) in enrolled.into_iter().enumerate() {
                let issued =
                    workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, now)?;
                let mut text = String::new();
                issued.secret.expose(&mut text);
                workers::enroll(
                    tx,
                    &Secret::parse(&text).ok_or(sentinel_store::Error::InvalidInput("secret"))?,
                    Presentation {
                        worker,
                        fingerprint,
                        name: &format!("worker-{index:02}"),
                        negotiated: Negotiated {
                            protocol: ProtocolVersion(1),
                            capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                            arch: Arch::X86_64,
                        },
                    },
                    now,
                )?;
                dispatch::report_capacity(tx, worker, CAPACITY)?;
                fleet.push(worker);
            }
            let slugs: Vec<_> = tenants.into_iter().map(|(_, slug)| slug).collect();
            let told = serde_json::json!({ "tenants": slugs, "repos": named });
            Ok((
                World {
                    pool,
                    repos,
                    workers: fleet,
                },
                told,
            ))
        })
        .map_err(err("world"))
}

struct Work {
    spec: RunSpec,
    passed: Vec<u8>,
    failed: Vec<u8>,
}

/// One run from its commit to its last outcome. One in twelve ends with a failed test, one in five is of a pull request.
fn past_run(
    tx: &rusqlite::Transaction<'_>,
    world: &World,
    work: &Work,
    index: usize,
    began: UnixMillis,
) -> Stored<()> {
    // Some repositories are busier than others.
    let (tenant, repo) = world.repos[(index * index + index / 7) % world.repos.len()];
    let run = RunId::new();
    let pr = index.is_multiple_of(5).then_some((index / 50) as u64 + 1);
    let branch = match pr {
        Some(pr) => format!("refs/pull/{pr}/merge"),
        None if index.is_multiple_of(3) => format!("refs/heads/topic-{}", index % 400),
        None => "refs/heads/main".to_owned(),
    };
    let ids = runs::create_run(tx, tenant, repo, run, &work.spec, began)?;
    for job in &ids {
        runs::resolve_image(tx, tenant, *job, DIGEST, "linux/amd64")?;
    }
    provenance::insert(
        tx,
        &Provenance {
            tenant,
            repo,
            trigger: if pr.is_some() { "pull_request" } else { "push" }.to_owned(),
            delivery: None,
            provider: None,
            ref_name: Some(branch),
            old_sha: None,
            new_sha: None,
            head_sha: None,
            base_sha: None,
            merge_sha: None,
            pipeline_sha: format!("{index:040x}"),
            pipeline_path: None,
            pipeline_digest: [0u8; 16],
            pr_number: pr,
            group_ref: None,
        },
        run,
        began,
    )?;
    checks::record_run(tx, tenant, run, began)?;
    let fails = index.is_multiple_of(12).then(|| ids[1 + index % TESTS]);
    let mut at = began;
    let mut turn = index;
    let mut ended = Vec::new();
    while let Some(offer) = dispatch::place(
        tx,
        world.workers[turn % world.workers.len()],
        world.pool,
        dispatch::DEFAULT_LEASE_MS,
        at,
    )? {
        let worker = world.workers[turn % world.workers.len()];
        turn += 1;
        let failed = fails == Some(offer.job);
        let (attempt, fence) = (offer.attempt, offer.fence);
        dispatch::acknowledge(tx, worker, attempt, fence, at)?;
        at = UnixMillis(at.0 + 2_000);
        let (last, summary) = match failed {
            true => (
                Event::Failed(sentinel_core::FailureClass::CommandFailed),
                &work.failed,
            ),
            false => (Event::Passed, &work.passed),
        };
        dispatch::report(
            tx,
            worker,
            attempt,
            fence,
            Event::StepsStarted,
            None,
            at,
            None,
        )?;
        dispatch::report(
            tx,
            worker,
            attempt,
            fence,
            Event::FinalizationStarted,
            None,
            at,
            None,
        )?;
        dispatch::report(tx, worker, attempt, fence, last, Some(summary), at, None)?;
        checks::record_job(tx, tenant, offer.job, at)?;
        dispatch::log_ended(tx, attempt)?;
        if ids[1] == offer.job {
            let sha = format!("{index:040x}");
            let names: Vec<String> = (0..5).map(|i| format!("pkg::test_{i}")).collect();
            let seen: Vec<_> = names
                .iter()
                .map(|name| outcomes::Outcome {
                    identity: name,
                    suite: Some("pkg"),
                    name,
                    status: outcomes::Status::Passed,
                })
                .collect();
            let told = outcomes::Attempt {
                tenant,
                repo,
                attempt,
                sha: &sha,
            };
            outcomes::ingest(tx, &told, at.0, &seen)?;
        }
        ended.push(attempt);
    }
    let rows: Vec<_> = retention::unstamped(tx, ended.len() as u32)?
        .into_iter()
        .map(|row| (row, 20_480u64))
        .collect();
    retention::stamp(tx, &Deployment::default(), &rows)?;
    Ok(())
}

/// `dir` is a controller's data directory, and the controller is stopped.
fn history(dir: &Path, wanted: usize) -> Result<serde_json::Value, String> {
    let store =
        Store::open(dir.join("metadata.sqlite"), Durability::Normal).map_err(err("open"))?;
    let started = Instant::now();
    let begun = store
        .read(|conn| Ok(conn.query_row("SELECT COUNT(*) > 1 FROM tenants", [], |r| r.get(0))?))
        .map_err(err("tenants"))?;
    if begun {
        return Err("a history was begun here and never finished: remove the directory".into());
    }
    let (world, mut told) = world(&store, dir)?;
    let count = wanted.div_ceil(JOBS_PER_RUN);
    let first = UnixMillis::now().0 - SPAN_MS;
    for from in (0..count).step_by(RUNS_PER_COMMIT) {
        let world = world.clone();
        // A commit of its own for every push costs a source of its own; the pipeline changes seldom.
        let work = Work {
            spec: spec(&format!("{from:040x}"))?,
            passed: summary(false)?,
            failed: summary(true)?,
        };
        store
            .writer()
            .write(move |tx| {
                for index in from..count.min(from + RUNS_PER_COMMIT) {
                    let at = UnixMillis(first + SPAN_MS / count as i64 * index as i64);
                    past_run(tx, &world, &work, index, at)?;
                }
                Ok(())
            })
            .map_err(err("history"))?;
        if from.is_multiple_of(count.div_ceil(20 * RUNS_PER_COMMIT) * RUNS_PER_COMMIT) {
            eprintln!(
                "history: {from} of {count} runs after {:?}",
                started.elapsed()
            );
        }
    }
    let (jobs, attempts, open) = store
        .read(|conn| {
            let count = |sql| conn.query_row(sql, [], |r| r.get::<_, i64>(0));
            Ok((
                count("SELECT COUNT(*) FROM jobs WHERE terminal_ms IS NOT NULL")?,
                count("SELECT COUNT(*) FROM attempts")?,
                count("SELECT COUNT(*) FROM attempts WHERE released_ms IS NULL")?,
            ))
        })
        .map_err(err("count"))?;
    if open != 0 {
        return Err(format!("{open} attempts did not end"));
    }
    told["jobs"] = jobs.into();
    told["attempts"] = attempts.into();
    told["runs"] = count.into();
    told["seconds"] = started.elapsed().as_secs().into();
    Ok(told)
}

/// Takes what it is offered, holds it for `hold` and says that it passed.
struct StandIn {
    fences: Mutex<HashMap<AttemptId, Fence>>,
    taken: mpsc::Sender<Told>,
}

enum Told {
    Link(Option<Reporter>),
    Accepted(AttemptId),
    Spec(AttemptId),
    Gone(AttemptId),
}

impl StandIn {
    fn fences(&self) -> std::sync::MutexGuard<'_, HashMap<AttemptId, Fence>> {
        self.fences.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn tell(&self, told: Told) {
        let _ = self.taken.send(told);
    }
}

impl Executor for StandIn {
    fn offered(&self, offer: &Offer) -> bool {
        self.fences().insert(offer.attempt, offer.fence);
        true
    }
    fn accepted(&self, attempt: AttemptId) {
        self.tell(Told::Accepted(attempt));
    }
    fn stop(&self, attempt: AttemptId) {
        self.fences().remove(&attempt);
        self.tell(Told::Gone(attempt));
    }
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        self.fences().keys().copied().collect()
    }
    fn fence_of(&self, attempt: AttemptId) -> Option<Fence> {
        self.fences().get(&attempt).copied()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, reporter: Reporter) {
        self.tell(Told::Link(Some(reporter)));
    }
    fn detached(&self) {
        self.tell(Told::Link(None));
    }
    fn spec(&self, attempt: AttemptId, _: JobContext, _: Vec<u8>) {
        self.tell(Told::Spec(attempt));
    }
    fn no_spec(&self, attempt: AttemptId) {
        eprintln!("workers: no spec for {attempt}");
    }
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
}

/// The jobs of one worker: a line of log at the start and one at the end, as a short step prints.
fn act(told: &mpsc::Receiver<Told>, executor: &StandIn, hold: Duration) -> Option<()> {
    let summary = summary(false).ok()?;
    let mut link: Option<Reporter> = None;
    let mut due: Vec<(Instant, AttemptId)> = Vec::new();
    loop {
        let next = due.iter().map(|(at, _)| *at).min();
        let wait = next.map_or(Duration::from_secs(3600), |at| {
            at.saturating_duration_since(Instant::now())
        });
        match told.recv_timeout(wait) {
            Ok(Told::Link(reporter)) => link = reporter,
            Ok(Told::Accepted(attempt)) => drop(link.as_ref()?.need_spec(attempt)),
            Ok(Told::Spec(attempt)) => {
                let (link, fence) = (link.as_ref()?, executor.fence_of(attempt)?);
                link.report(attempt, fence, Event::StepsStarted).ok()?;
                link.log_frame(attempt, 1, 0, Stream::Stdout, b"started\n")
                    .ok()?;
                due.push((Instant::now() + hold, attempt));
            }
            Ok(Told::Gone(attempt)) => due.retain(|(_, held)| *held != attempt),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Some(()),
        }
        let now = Instant::now();
        for (_, attempt) in due.extract_if(.., |(at, _)| *at <= now) {
            let (link, fence) = (link.as_ref()?, executor.fence_of(attempt)?);
            link.log_frame(attempt, 2, 1, Stream::Stdout, b"done\n")
                .ok()?;
            link.log_end(attempt, 2, &[]).ok()?;
            link.report(attempt, fence, Event::FinalizationStarted)
                .ok()?;
            link.finish(attempt, fence, Event::Passed, summary.clone())
                .ok()?;
            executor.fences().remove(&attempt);
        }
    }
}

/// Connects every worker of `dir` and says `connected` once all are there. Ends with its standard input.
fn fleet(
    dir: &Path,
    controller: &str,
    fingerprint: &str,
    hold: Duration,
) -> Result<serde_json::Value, String> {
    let mut server = [0u8; 32];
    if fingerprint.len() != 64 {
        return Err("--fingerprint is not one".into());
    }
    for (byte, at) in server.iter_mut().zip((0..64).step_by(2)) {
        let text = fingerprint
            .get(at..at + 2)
            .ok_or("--fingerprint is not one")?;
        *byte = u8::from_str_radix(text, 16).map_err(err("--fingerprint"))?;
    }
    let mut identities = Vec::new();
    for entry in fs::read_dir(dir.join("fleet")).map_err(err("fleet"))? {
        let path = entry.map_err(err("fleet"))?.path();
        if path.extension().is_some_and(|e| e == "crt") {
            let id = path
                .file_stem()
                .and_then(|name| name.to_str())
                .ok_or("a worker's name")?;
            let worker: WorkerId = id.parse().map_err(err("a worker's name"))?;
            identities.push((
                worker,
                Identity::load(&path, &path.with_extension("key")).map_err(err("identity"))?,
            ));
        }
    }
    let (all, began) = (identities.len(), Instant::now());
    let (up, connected) = mpsc::channel();
    for (index, (worker, identity)) in identities.into_iter().enumerate() {
        let mut host_id = [0u8; 16];
        host_id[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
        let config = worker::Config {
            controller: controller.parse().map_err(err("--controller"))?,
            dialed: Default::default(),
            server: Digest(server),
            also_pinned: Vec::new(),
            worker,
            hello: Hello {
                protocol_min: ProtocolVersion(1),
                protocol_max: SUPPORTED_MAX,
                capabilities: Capabilities::REQUIRED
                    .union(Capabilities::OS_LINUX)
                    .union(Capabilities::ISOLATION_CONTAINER),
                arch: Arch::X86_64,
                software: "bench".into(),
            },
            capacity: Capacity {
                cpu_millis: CAPACITY.cpu_millis as u64,
                memory_bytes: CAPACITY.memory_bytes as u64,
            },
            profile: Profile {
                host_id,
                disk_bytes: CAPACITY.disk_bytes as u64,
                ..Profile::default()
            },
            remote_cache: false,
        };
        let up = up.clone();
        thread::spawn(move || {
            let (taken, told) = mpsc::channel();
            let executor = &StandIn {
                fences: Mutex::default(),
                taken,
            };
            thread::scope(|scope| {
                scope.spawn(move || {
                    if act(&told, executor, hold).is_none() {
                        eprintln!("workers: {worker} lost its place");
                        std::process::exit(1);
                    }
                });
                let ended =
                    worker::run(
                        config,
                        identity,
                        executor,
                        &Handle::new(),
                        &|event| match event {
                            worker::Event::Connected { .. } => drop(up.send(())),
                            other => eprintln!("workers: {worker}: {other:?}"),
                        },
                    );
                eprintln!("workers: {worker} ended: {ended:?}");
                std::process::exit(1);
            });
        });
    }
    for _ in 0..all {
        connected
            .recv_timeout(Duration::from_secs(120))
            .map_err(err("not all workers connected"))?;
    }
    println!("connected {all} in {} ms", began.elapsed().as_millis());
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
    Ok(serde_json::json!({ "workers": all }))
}

pub fn run(name: &str, args: impl Iterator<Item = String>) -> Result<serde_json::Value, String> {
    let usage = "usage: sentinel-bench history --dir DATA --jobs N | workers --dir DATA --controller ADDRESS --fingerprint HEX --hold-ms N";
    let mut given: HashMap<String, String> = HashMap::new();
    let mut args = args;
    while let Some(key) = args.next() {
        given.insert(key, args.next().ok_or(usage)?);
    }
    let get = |key: &str| given.get(key).map(String::as_str).ok_or(usage);
    let dir = PathBuf::from(get("--dir")?);
    if name == "history" {
        return history(&dir, get("--jobs")?.parse().map_err(err("--jobs"))?);
    }
    let hold = Duration::from_millis(get("--hold-ms")?.parse().map_err(err("--hold-ms"))?);
    fleet(&dir, get("--controller")?, get("--fingerprint")?, hold)
}
