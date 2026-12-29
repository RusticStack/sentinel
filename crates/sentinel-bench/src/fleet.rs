//! What placing a burst costs: 100 workers take 10,000 queued jobs through the store's own placement, wave by wave.
//!
//! One tenant owns 70 % of the runs, a tenth are pull requests and an eighth need a label half the workers have, so
//! the fair order, the trust order and the label match are all on the path. The run fails when a job is placed twice,
//! when placement stalls, or when a quiet tenant gets less than a tenth of the first wave.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::Instant,
};

use sentinel_auth::secret::Secret;
use sentinel_core::{
    PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion},
    summary::AttemptSummary,
};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    dispatch, jobs,
    provenance::{self, Provenance},
    runs,
    tenancy::{self, PoolKind},
    workers::{self, Presentation},
};

use crate::{err, spread};

const JOBS_PER_RUN: usize = 50;
const TENANTS: usize = 4;
const REPOS: usize = 3;
const NOW: UnixMillis = UnixMillis(1_000);
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn spec(labeled: bool) -> Result<RunSpec, String> {
    let extra = if labeled {
        "    runs_on: { labels: [ssd] }\n"
    } else {
        ""
    };
    let mut yaml = String::from("schema: 1\non: [push]\njobs:\n");
    for i in 0..JOBS_PER_RUN {
        yaml.push_str(&format!(
            "  j{i:03}:\n    image: alpine:3\n{extra}    resources: {{ cpu: \"0.25\", memory: 128MiB, disk: 1GiB }}\n    steps: [{{ id: s, run: 'true' }}]\n"
        ));
    }
    let source = PinnedSource::new("https://github.com/o/r.git", SHA, Some("refs/heads/main"))
        .map_err(err("source"))?;
    RunSpec::new(source, compile_str(&yaml).map_err(err("pipeline"))?).map_err(err("spec"))
}

struct Fleet {
    store: Store,
    pool: PoolId,
    workers: Vec<WorkerId>,
    tenants: Vec<TenantId>,
}

/// A quarter of a machine, with `shared`: each tenant has its own.
const SHARE: dispatch::Capacity = dispatch::Capacity {
    cpu_millis: 2_000,
    memory_bytes: 4 << 30,
    disk_bytes: 16 << 30,
};

fn fleet(dir: &Path, fleet: usize, queued_runs: usize, shared: bool) -> Result<Fleet, String> {
    let store =
        Store::open(dir.join("metadata.sqlite"), Durability::Normal).map_err(err("open"))?;
    let (root, pool) = (UserId::new(), PoolId::new());
    let tenants: Vec<TenantId> = (0..TENANTS).map(|_| TenantId::new()).collect();
    let owners = tenants.clone();
    let (plain, labeled) = (spec(false)?, spec(true)?);
    let workers = store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, root, "Root", true, NOW)?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "farm",
                PoolKind::Shared,
                NOW,
            )?;
            let mut repos = Vec::new();
            for (index, tenant) in owners.iter().enumerate() {
                auth::create_namespace(
                    tx,
                    Principal::new(root, P::ALL, None, None),
                    *tenant,
                    Namespace::parse(&format!("tenant-{index}"))
                        .ok_or(sentinel_store::Error::InvalidInput("namespace"))?,
                    NamespaceKind::Organization,
                    NOW,
                )?;
                let share = shared.then_some(SHARE);
                tenancy::grant_pool_share(tx, Authority::HostLocal, pool, *tenant, share, NOW)?;
                for r in 0..REPOS {
                    let repo = RepoId::new();
                    jobs::insert_repo(tx, *tenant, repo, &format!("r{r}"), NOW)?;
                    repos.push(repo);
                }
            }
            let ssd = vec!["ssd".to_owned()];
            let mut workers = Vec::with_capacity(fleet);
            for index in 0..fleet {
                let worker = WorkerId::new();
                let issued =
                    workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, NOW)?;
                let mut text = String::new();
                issued.secret.expose(&mut text);
                workers::enroll(
                    tx,
                    &Secret::parse(&text).ok_or(sentinel_store::Error::InvalidInput("secret"))?,
                    Presentation {
                        worker,
                        fingerprint: Secret::generate().digest(),
                        name: "bench",
                        negotiated: Negotiated {
                            protocol: ProtocolVersion(1),
                            capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                            arch: Arch::X86_64,
                        },
                    },
                    NOW,
                )?;
                dispatch::report_capacity(
                    tx,
                    worker,
                    dispatch::Capacity {
                        cpu_millis: 8_000,
                        memory_bytes: 16 << 30,
                        disk_bytes: 64 << 30,
                    },
                )?;
                // Two identities share each machine, as two workers on one host do.
                let mut host = [0u8; 16];
                host[..8].copy_from_slice(&(index as u64 / 2 + 1).to_be_bytes());
                dispatch::report_profile(
                    tx,
                    worker,
                    &dispatch::ReportedProfile {
                        labels: if index % 2 == 0 { &ssd } else { &[] },
                        host_id: Some(host),
                        avail_images: &[],
                        cache_bytes: None,
                        load_ns: Some((index % 7) as i64 * 10_000_000),
                    },
                )?;
                workers.push(worker);
            }
            for index in 0..queued_runs {
                let owner = if index % 10 < 7 { 0 } else { 1 + index % 3 };
                let (tenant, repo) = (owners[owner], repos[owner * REPOS + index % REPOS]);
                let run = RunId::new();
                let spec = if index % 8 == 0 { &labeled } else { &plain };
                for job in runs::create_run(tx, tenant, repo, run, spec, NOW)? {
                    runs::resolve_image(tx, tenant, job, DIGEST, "linux/amd64")?;
                }
                if index % 10 == 0 {
                    provenance::insert(tx, &pull_request(tenant, repo), run, NOW)?;
                }
            }
            Ok(workers)
        })
        .map_err(err("fleet"))?;
    Ok(Fleet {
        store,
        pool,
        workers,
        tenants,
    })
}

fn pull_request(tenant: TenantId, repo: RepoId) -> Provenance {
    Provenance {
        tenant,
        repo,
        trigger: "pull_request".to_owned(),
        delivery: None,
        provider: None,
        ref_name: Some("refs/pull/1/merge".to_owned()),
        old_sha: None,
        new_sha: None,
        head_sha: None,
        base_sha: None,
        merge_sha: None,
        pipeline_sha: SHA.to_owned(),
        pipeline_path: None,
        pipeline_digest: [0u8; 16],
        pr_number: Some(1),
        group_ref: None,
    }
}

pub fn run(dir: &Path, quick: bool) -> Result<serde_json::Value, String> {
    drain(dir, quick, false, NOW)
}

/// The same burst after everything has waited for longer than a preference lasts.
pub fn run_overdue(dir: &Path, quick: bool) -> Result<serde_json::Value, String> {
    drain(dir, quick, false, UnixMillis(NOW.0 + 10 * 60_000))
}

/// The same burst when every tenant has a share: what the busy one waits for although the others leave room.
pub fn run_shared(dir: &Path, quick: bool) -> Result<serde_json::Value, String> {
    drain(dir, quick, true, NOW)
}

fn drain(
    dir: &Path,
    quick: bool,
    shared: bool,
    now: UnixMillis,
) -> Result<serde_json::Value, String> {
    let (workers, queued_runs) = if quick { (10, 4) } else { (100, 200) };
    let total = queued_runs * JOBS_PER_RUN;
    let f = fleet(dir, workers, queued_runs, shared)?;
    let pool = f.pool;
    let mut placed = HashSet::with_capacity(total);
    let mut first_wave: HashMap<TenantId, usize> = HashMap::new();
    let (mut calls, mut waves) = (Vec::with_capacity(total), 0);
    let started = Instant::now();
    while placed.len() < total {
        waves += 1;
        let mut active = f.workers.clone();
        let mut held: Vec<(WorkerId, dispatch::Offer)> = Vec::new();
        while !active.is_empty() {
            let round = active.clone();
            let (offers, times) = f
                .store
                .writer()
                .write(move |tx| {
                    let (mut offers, mut times) = (Vec::new(), Vec::new());
                    for worker in round {
                        let begun = Instant::now();
                        let offer =
                            dispatch::place(tx, worker, pool, dispatch::DEFAULT_LEASE_MS, now)?;
                        times.push(begun.elapsed().as_nanos() as u64);
                        if let Some(offer) = &offer {
                            dispatch::acknowledge(tx, worker, offer.attempt, offer.fence, now)?;
                        }
                        offers.push((worker, offer));
                    }
                    Ok((offers, times))
                })
                .map_err(err("place"))?;
            calls.extend(times);
            for (worker, offer) in offers {
                let Some(offer) = offer else {
                    active.retain(|w| *w != worker);
                    continue;
                };
                if !placed.insert(offer.job) {
                    return Err(format!("job {:?} was placed twice", offer.job));
                }
                if waves == 1 {
                    *first_wave.entry(offer.tenant).or_default() += 1;
                }
                held.push((worker, offer));
            }
        }
        if held.is_empty() {
            return Err(format!("placement stalled at {} of {total}", placed.len()));
        }
        let summary = AttemptSummary::default().encode().map_err(err("summary"))?;
        f.store
            .writer()
            .write(move |tx| {
                for (worker, o) in held {
                    // Any other fault before the first step would put the job back in the queue.
                    dispatch::refuse(
                        tx,
                        worker,
                        o.attempt,
                        o.fence,
                        sentinel_core::FailureClass::Preparation,
                        &summary,
                        now,
                    )?;
                }
                Ok(())
            })
            .map_err(err("release"))?;
    }
    let took = started.elapsed();
    let first: usize = first_wave.values().sum();
    let least = f.tenants[1..]
        .iter()
        .map(|t| first_wave.get(t).copied().unwrap_or(0))
        .min()
        .unwrap_or(0);
    // A small fleet's first wave holds too few jobs to share out.
    if !quick && least * 10 < first {
        return Err(format!(
            "a quiet tenant got {least} of the first {first} places"
        ));
    }
    Ok(serde_json::json!({
        "workers": workers,
        "jobs": total,
        "waves": waves,
        "place_ns": spread(calls),
        "drain_ms": took.as_millis() as u64,
        "least_share_of_first_wave": least as f64 / first as f64,
    }))
}
