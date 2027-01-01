//! Why a job waits, with the facts somebody needs to end it. Worked out when it is asked for, never while placing.

use std::cmp::Reverse;

use rusqlite::Connection;
use sentinel_core::{PoolId, TenantId, UnixMillis, WorkerId};
use sentinel_protocol::negotiate::Capabilities as C;

use super::capacity::{
    Capacity, Pick, WorkerFacts, labels_subset, largest_job, runtime_fits, share_of, worker_runtime,
};
use crate::{Error, Result};

/// The label a worker has when its owner lets jobs use the network.
pub const NETWORK_LABEL: &str = "egress";
/// Workers a reason names; the rest are counted.
const NAMED: usize = 8;

/// A worker the reader may see: every member of an organization sees the workers its jobs can reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine {
    pub id: WorkerId,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machines {
    /// By name, at most `NAMED`.
    pub named: Vec<Machine>,
    pub more: usize,
}

impl Machines {
    pub(super) fn of<'a>(workers: impl Iterator<Item = &'a &'a Reachable>) -> Machines {
        let mut named: Vec<Machine> = workers.map(|w| w.machine()).collect();
        named.sort_unstable_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        let more = named.len().saturating_sub(NAMED);
        named.truncate(NAMED);
        Machines { named, more }
    }
}

/// What goes before a job that would fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum First {
    /// For as long as the job has not waited for [`PATIENCE_MS`](super::PATIENCE_MS).
    PullRequest,
    /// A job that has waited longer than that, and for which room is kept.
    Older,
    /// A job of [`LARGE_JOB_CPU`](super::LARGE_JOB_CPU) or more that came before it.
    Larger,
}

impl First {
    fn text(self) -> &'static str {
        const _: () = assert!(
            super::PATIENCE_MS == 3 * 60 * 1000,
            "the text says how long"
        );
        match self {
            Self::PullRequest => "pull requests go first, until this job has waited for 3 minutes",
            Self::Older => "room is kept for a job that has waited longer",
            Self::Larger => "room is kept for a larger job that came first",
        }
    }
}

/// What a repository, or its organization where several share a pool, may hold together of a worker and holds. The job
/// asks for more than is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    Cpu {
        organization: bool,
        held: i64,
        most: i64,
    },
    Memory {
        organization: bool,
        held: i64,
        most: i64,
    },
}

impl Bound {
    pub fn organization(self) -> bool {
        match self {
            Self::Cpu { organization, .. } | Self::Memory { organization, .. } => organization,
        }
    }

    fn whose(self) -> &'static str {
        if self.organization() {
            "this organization"
        } else {
            "this repository"
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitReason {
    Dependency,
    /// Somebody has to let it go on.
    Approval,
    Policy(&'static str),
    /// The organization's jobs reach no worker at all, through this many pools.
    NoWorker {
        pools: usize,
    },
    /// The closest is the worker that is short of the smallest share; `None` when none has stated its size.
    NoMatchingWorker {
        cpu_millis: i64,
        memory_bytes: i64,
        closest: Option<(Machine, i64, i64)>,
    },
    /// The closest is the worker with the most scratch disk; `None` when none has stated any.
    DiskShort {
        disk_bytes: i64,
        closest: Option<(Machine, i64)>,
    },
    ArchMismatch {
        arch: String,
        have: Vec<String>,
    },
    LabelMissing {
        /// The architecture the job also asks for.
        arch: Option<String>,
        labels: Vec<String>,
        /// Those no worker in reach has, whatever its architecture.
        nowhere: Vec<String>,
        /// The worker of that architecture that lacks the fewest, and what it lacks; `None` when each lacks them all.
        closest: Option<(Machine, Vec<String>)>,
    },
    /// No worker in reach runs the OS or isolation the job states: the bits it requires, and those of the workers that
    /// have its architecture and labels.
    RuntimeMissing {
        runtime: i64,
        have: Vec<i64>,
    },
    ConcurrencyLimit,
    /// A named external resource the job needs is held by another job's live attempt.
    ResourceLock {
        resource: String,
    },
    /// Every worker that could run it is offline.
    WorkerOffline(Machines),
    /// Its repository or its organization holds as much of the workers as it may.
    Bound(Bound),
    /// The organization's own jobs leave no connected worker that could run it the room.
    OwnJobs,
    /// The same as [`FairnessHold`](Self::FairnessHold), and it is a job of the organization itself that goes first.
    OwnFirst(First),
    /// Something else is ahead of it, which a reader who does not administer the platform is not told: what it is may be
    /// another organization's.
    FreeWorker,
    /// Every connected worker that could run it is draining.
    Drain(Machines),
    /// This reason and the next two compare the organization with the others, and are for platform administrators.
    Capacity,
    FairnessHold(First),
    LocalityWait,
    /// It was lost to a fault and rests before it runs again.
    RunsAgain,
    /// Every connected worker that could run it lost several jobs that others then ran.
    HeldOff(Machines),
    Ready,
}

/// The systems that capability bits stand for, each with the isolations it has there: one for what a job asks, Linux
/// unless it says Windows, and one or two for a worker.
pub fn runtime_names(runtime: i64) -> Vec<(&'static str, Vec<&'static str>)> {
    let bits = C(runtime as u64);
    let windows = bits.contains(C::OS_WINDOWS);
    let isolations = |known: &[(C, &'static str)]| {
        known
            .iter()
            .filter(|(bit, _)| bits.contains(*bit))
            .map(|(_, name)| *name)
            .collect()
    };
    let mut systems = Vec::new();
    if bits.contains(C::OS_LINUX) || !windows {
        systems.push((
            "linux",
            isolations(&[
                (C::ISOLATION_CONTAINER, "container"),
                (C::ISOLATION_MICROVM, "microvm"),
            ]),
        ));
    }
    if windows {
        systems.push((
            "windows",
            isolations(&[
                (C::ISOLATION_MICROVM, "microvm"),
                (C::ISOLATION_NATIVE, "native"),
            ]),
        ));
    }
    systems
}

impl WaitReason {
    /// How far the closest worker is from the processors and memory asked for.
    pub fn short(&self) -> (i64, i64) {
        match self {
            Self::NoMatchingWorker {
                cpu_millis,
                memory_bytes,
                closest,
            } => {
                let (cpu, memory) = closest.as_ref().map_or((0, 0), |c| (c.1, c.2));
                ((cpu_millis - cpu).max(0), (memory_bytes - memory).max(0))
            }
            _ => (0, 0),
        }
    }

    /// The reason in words, to follow "the job is waiting: ".
    pub fn text(&self) -> String {
        if let Self::Bound(bound) = self {
            // A part of a machine is seldom a whole number of cores: a tenth is close enough to read.
            let (held, most) = match *bound {
                Bound::Cpu { held, most, .. } => (tenths(held, 1000), cores(most / 100 * 100)),
                Bound::Memory { held, most, .. } => {
                    (bytes(held), format!("{} of memory", bytes(most)))
                }
            };
            return format!(
                "{} already uses {held} of its {most} on a worker",
                bound.whose()
            );
        }
        let mut text = self.public_text();
        let known = match self {
            Self::ArchMismatch { have, .. } if !have.is_empty() => {
                let have: Vec<String> =
                    have.iter().map(|arch| arch_word(arch).to_owned()).collect();
                format!("; the workers are {}", list(&have))
            }
            Self::LabelMissing {
                closest: Some((worker, lacks)),
                nowhere,
                ..
            } if lacks != nowhere => {
                format!("; the closest, {}, lacks {}", worker.name, list(lacks))
            }
            Self::RuntimeMissing { have, .. } if !have.is_empty() => {
                let mut offers = Vec::new();
                for (os, isolation) in have.iter().flat_map(|runtime| runtime_names(*runtime)) {
                    if isolation.is_empty() {
                        offers.push(runtime_words(os, None));
                    }
                    offers.extend(isolation.iter().map(|i| runtime_words(os, Some(i))));
                }
                offers.sort_unstable();
                offers.dedup();
                format!("; there is {}", list(&offers))
            }
            Self::NoMatchingWorker {
                closest: Some((worker, cpu, memory)),
                ..
            } => format!(
                "; the closest, {}, has {} and {}",
                worker.name,
                cores(*cpu),
                bytes(*memory)
            ),
            Self::DiskShort {
                closest: Some((worker, disk)),
                ..
            } => format!("; the closest, {}, has {}", worker.name, bytes(*disk)),
            Self::WorkerOffline(machines) | Self::Drain(machines) | Self::HeldOff(machines) => {
                let mut names: Vec<String> =
                    machines.named.iter().map(|m| m.name.clone()).collect();
                if machines.more > 0 {
                    names.push(format!("{} more", machines.more));
                }
                format!(": {}", list(&names))
            }
            _ => String::new(),
        };
        text.push_str(&known);
        text
    }

    /// The part of [`text`](Self::text) that names no worker and says nothing of what they are, for readers who are not
    /// members of the organization: only what the job asks for.
    pub fn public_text(&self) -> String {
        match self {
            Self::Dependency => "other jobs of the run have to end first".into(),
            Self::Approval => "somebody has to approve it".into(),
            Self::Policy("condition") => "its condition is decided when the run goes on".into(),
            Self::Policy("cancel requested") => "it is being canceled".into(),
            Self::Policy("image unresolved") => "its image is being looked up".into(),
            Self::Policy(what) => format!("held back: {what}"),
            Self::NoWorker { .. } => "its organization has no worker".into(),
            Self::NoMatchingWorker {
                cpu_millis,
                memory_bytes,
                ..
            } => format!(
                "no worker is large enough for {} and {} of memory",
                cores(*cpu_millis),
                bytes(*memory_bytes)
            ),
            Self::DiskShort { disk_bytes, .. } => {
                format!("no worker has {} of scratch disk", bytes(*disk_bytes))
            }
            Self::ArchMismatch { arch, .. } => format!("no worker is {}", arch_word(arch)),
            Self::LabelMissing {
                arch,
                labels,
                nowhere,
                ..
            } => {
                let missing = if nowhere.is_empty() { labels } else { nowhere };
                let mut text = match arch {
                    Some(arch) if nowhere.is_empty() => {
                        format!("no {} worker has the label", arch_word(arch))
                    }
                    _ => "no worker has the label".to_owned(),
                };
                if missing.len() > 1 {
                    text.push('s');
                }
                text.push(' ');
                // Several that no worker has are missing one by one; several that exist are missing only together.
                text.push_str(&joined(
                    missing,
                    if nowhere.is_empty() { "and" } else { "or" },
                ));
                if nowhere.is_empty() && missing.len() > 1 {
                    text.push_str(" together");
                }
                if nowhere.iter().any(|label| label == NETWORK_LABEL) {
                    text.push_str(" (egress gives jobs the network)");
                }
                text
            }
            Self::RuntimeMissing { runtime, .. } if C(*runtime as u64).contains(C::DOCKER) => {
                "no worker can give a job a Docker engine, which takes KVM on an amd64 machine"
                    .into()
            }
            Self::RuntimeMissing { runtime, .. } => {
                let asked = runtime_names(*runtime);
                let words = asked
                    .iter()
                    .map(|(os, isolation)| runtime_words(os, isolation.first().copied()));
                format!(
                    "no worker runs {}",
                    joined(&words.collect::<Vec<_>>(), "and")
                )
            }
            Self::ConcurrencyLimit => "its concurrency group is full".into(),
            Self::ResourceLock { resource } => {
                format!("another job is using {resource}")
            }
            Self::WorkerOffline(_) => "the workers that could run it are offline".into(),
            Self::Bound(bound) => {
                format!(
                    "{} already uses as much of the workers as it may",
                    bound.whose()
                )
            }
            Self::OwnJobs => "its organization's own jobs use the workers that could run it".into(),
            Self::FreeWorker => "waiting for a free worker".into(),
            Self::Capacity => "the workers that could run it are busy".into(),
            Self::Drain(_) => "the workers that could run it are draining".into(),
            Self::FairnessHold(first) => first.text().into(),
            Self::OwnFirst(first) => first.text().into(),
            Self::LocalityWait => "a worker that holds its caches is about to be free".into(),
            Self::RunsAgain => {
                "a fault ended its last attempt, and it runs again in a moment".into()
            }
            Self::HeldOff(_) => {
                "the workers that could run it have lost several jobs in a row and are held off"
                    .into()
            }
            Self::Ready => "it starts next".into(),
        }
    }
}

/// As a pipeline spells it.
fn arch_word(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn runtime_words(os: &str, isolation: Option<&str>) -> String {
    let os = if os == "windows" { "Windows" } else { "Linux" };
    match isolation {
        Some("container") => format!("{os} in a container"),
        Some("microvm") => format!("{os} in a microVM"),
        Some(_) => format!("{os} without isolation"),
        None => os.to_owned(),
    }
}

fn joined(words: &[String], last: &str) -> String {
    match words {
        [] => String::new(),
        [one] => one.clone(),
        [head @ .., end] => format!("{} {last} {end}", head.join(", ")),
    }
}

fn list(words: &[String]) -> String {
    joined(words, "and")
}

fn cores(millis: i64) -> String {
    let number = tenths(millis, 1000);
    format!("{number} {}", if number == "1" { "core" } else { "cores" })
}

fn bytes(bytes: i64) -> String {
    for (unit, scale) in [("TiB", 1i64 << 40), ("GiB", 1 << 30), ("MiB", 1 << 20)] {
        if bytes >= scale {
            return format!("{} {unit}", tenths(bytes, scale));
        }
    }
    format!("{} KiB", tenths(bytes, 1 << 10))
}

/// At most two decimals and never rounded up, so that a worker that is just too small does not look large enough.
fn tenths(amount: i64, unit: i64) -> String {
    let hundredths = amount.max(0) as i128 * 100 / unit as i128;
    let (whole, part) = (hundredths / 100, hundredths % 100);
    match part {
        0 => format!("{whole}"),
        p if p % 10 == 0 => format!("{whole}.{}", p / 10),
        p => format!("{whole}.{p:02}"),
    }
}

/// A worker in the reach of an organization's jobs.
pub(super) struct Reachable {
    pub(super) id: WorkerId,
    name: String,
    /// Sized as the organization has it, so no larger than its share.
    pub(super) facts: WorkerFacts,
    /// The organization has a share of it.
    pub(super) shared: bool,
    /// Its pool is the organization's own and nobody else's to use, so all that happened on it is the organization's to know.
    pub(super) alone: bool,
}

impl Reachable {
    fn machine(&self) -> Machine {
        Machine {
            id: self.id,
            name: self.name.clone(),
        }
    }
}

pub(super) fn reachable(conn: &Connection, tenant: TenantId) -> Result<Vec<Reachable>> {
    let mut stmt = conn.prepare_cached(
        "SELECT w.id, w.pool_id, w.arch, w.labels, w.drain_ms IS NOT NULL, w.disk_bytes,
                w.avail_images, w.cpu_millis, w.memory_bytes, w.capabilities, w.name,
                g.share_cpu_millis, g.share_memory_bytes, g.share_disk_bytes,
                w.held_off_until_ms,
                p.owner_tenant_id = t.id AND NOT EXISTS(
                    SELECT 1 FROM pool_grants o WHERE o.pool_id = p.id AND o.tenant_id <> t.id),
                p.owner_tenant_id IS NULL, p.hold_percent
         FROM workers w
         JOIN pools p ON p.id = w.pool_id
         JOIN tenants t ON t.id = ?1 AND t.active = 1
         LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = t.id
         WHERE w.revoked_ms IS NULL AND (p.owner_tenant_id = t.id OR g.tenant_id IS NOT NULL)",
    )?;
    let mut rows = stmt.query([tenant.as_bytes()])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let share = share_of(r.get(11)?, r.get(12)?, r.get(13)?);
        let size = Capacity {
            cpu_millis: r.get(7)?,
            memory_bytes: r.get(8)?,
            disk_bytes: r.get(5)?,
        }
        .within(share);
        out.push(Reachable {
            id: WorkerId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("worker id"))?,
            name: r.get(10)?,
            facts: WorkerFacts {
                pool: PoolId::from_bytes(r.get(1)?).map_err(|_| Error::Corrupt("pool id"))?,
                arch: r.get(2)?,
                labels: r.get(3)?,
                draining: r.get(4)?,
                held_off: r.get::<_, Option<i64>>(14)?.map(UnixMillis),
                disk_bytes: size.disk_bytes,
                avail_images: r.get(6)?,
                cpu_millis: size.cpu_millis,
                memory_bytes: size.memory_bytes,
                runtime: worker_runtime(r.get(9)?),
                pool_shared: r.get(16)?,
                pool_percent: r.get(17)?,
            },
            shared: share.is_some(),
            alone: r.get::<_, Option<bool>>(15)?.unwrap_or(false),
        });
    }
    Ok(out)
}

fn pools(conn: &Connection, tenant: TenantId) -> Result<usize> {
    let count: i64 = conn
        .prepare_cached(
            "SELECT COUNT(*) FROM pools p LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = ?1
             WHERE p.owner_tenant_id = ?1 OR g.tenant_id IS NOT NULL",
        )?
        .query_row([tenant.as_bytes()], |r| r.get(0))?;
    usize::try_from(count).map_err(|_| Error::Corrupt("pool count"))
}

fn arch_fits(pick: &Pick, w: &Reachable) -> bool {
    pick.arch
        .as_deref()
        .is_none_or(|arch| arch == w.facts.arch.as_str())
}

/// The most memory a job that runs as `pick` does may ask for there.
fn memory_for(pick: &Pick, w: &Reachable) -> i64 {
    largest_job(w.facts.memory_bytes, pick.runtime, w.facts.runtime)
}

fn size_fits(pick: &Pick, w: &Reachable) -> bool {
    w.facts.cpu_millis >= pick.cpu_millis && memory_for(pick, w) >= pick.memory_bytes
}

/// Whether the worker could run the job if it were connected and idle: what `eligible_sql` asks of it.
pub(super) fn fits(pick: &Pick, w: &Reachable) -> bool {
    arch_fits(pick, w)
        && labels_subset(&pick.labels, &w.facts.labels)
        && runtime_fits(pick.runtime, w.facts.runtime)
        && size_fits(pick, w)
        && w.facts.disk_bytes >= pick.disk_bytes
}

fn labels(encoded: &[u8]) -> impl Iterator<Item = &[u8]> {
    encoded.split(|b| *b == b'\n').filter(|l| !l.is_empty())
}

/// What stands in the way when no worker [`fits`]: the first of architecture, labels, runtime, size and disk that none
/// of the workers left by those before it meets.
pub(super) fn misfit(
    conn: &Connection,
    tenant: TenantId,
    workers: &[Reachable],
    pick: &Pick,
    connected: &[WorkerId],
) -> Result<WaitReason> {
    if workers.is_empty() {
        return Ok(WaitReason::NoWorker {
            pools: pools(conn, tenant)?,
        });
    }
    // Among equals, one that is there, then by name.
    let rank = |w: &Reachable| (Reverse(connected.contains(&w.id)), w.name.clone(), w.id);
    let mut left: Vec<&Reachable> = workers.iter().filter(|w| arch_fits(pick, w)).collect();
    if left.is_empty() {
        let mut have: Vec<String> = workers.iter().map(|w| w.facts.arch.clone()).collect();
        have.sort_unstable();
        have.dedup();
        return Ok(WaitReason::ArchMismatch {
            arch: pick.arch.clone().unwrap_or_default(),
            have,
        });
    }
    if !left
        .iter()
        .any(|w| labels_subset(&pick.labels, &w.facts.labels))
    {
        let owned = |label: &[u8]| String::from_utf8_lossy(label).into_owned();
        let lacks = |w: &Reachable| -> Vec<String> {
            labels(&pick.labels)
                .filter(|label| !labels(&w.facts.labels).any(|held| held == *label))
                .map(owned)
                .collect()
        };
        let asked: Vec<String> = labels(&pick.labels).map(owned).collect();
        let closest = left
            .iter()
            .map(|w| (lacks(w), *w))
            .filter(|(lacks, _)| lacks.len() < asked.len())
            .min_by_key(|(lacks, w)| (lacks.len(), rank(w)))
            .map(|(lacks, w)| (w.machine(), lacks));
        return Ok(WaitReason::LabelMissing {
            arch: pick.arch.clone(),
            nowhere: labels(&pick.labels)
                .filter(|label| {
                    !workers
                        .iter()
                        .any(|w| labels(&w.facts.labels).any(|held| held == *label))
                })
                .map(owned)
                .collect(),
            labels: asked,
            closest,
        });
    }
    left.retain(|w| labels_subset(&pick.labels, &w.facts.labels));
    if !left
        .iter()
        .any(|w| runtime_fits(pick.runtime, w.facts.runtime))
    {
        // A worker that states nothing offers nothing.
        let mut have: Vec<i64> = left
            .iter()
            .map(|w| w.facts.runtime)
            .filter(|runtime| *runtime != 0)
            .collect();
        have.sort_unstable();
        have.dedup();
        return Ok(WaitReason::RuntimeMissing {
            runtime: pick.runtime,
            have,
        });
    }
    left.retain(|w| runtime_fits(pick.runtime, w.facts.runtime));
    if !left.iter().any(|w| size_fits(pick, w)) {
        let share = |have: i64, asked: i64| {
            i128::from((asked - have).max(0)) * 1_000_000 / i128::from(asked.max(1))
        };
        let closest = left
            .iter()
            // Zero is a size the worker has not stated.
            .filter(|w| w.facts.cpu_millis > 0 && w.facts.memory_bytes > 0)
            .min_by_key(|w| {
                let short = (
                    share(w.facts.cpu_millis, pick.cpu_millis),
                    share(memory_for(pick, w), pick.memory_bytes),
                );
                (short.0.max(short.1), short.0 + short.1, rank(w))
            })
            .map(|w| (w.machine(), w.facts.cpu_millis, memory_for(pick, w)));
        return Ok(WaitReason::NoMatchingWorker {
            cpu_millis: pick.cpu_millis,
            memory_bytes: pick.memory_bytes,
            closest,
        });
    }
    left.retain(|w| size_fits(pick, w));
    Ok(WaitReason::DiskShort {
        disk_bytes: pick.disk_bytes,
        closest: left
            .iter()
            .filter(|w| w.facts.disk_bytes > 0)
            .min_by_key(|w| (Reverse(w.facts.disk_bytes), rank(w)))
            .map(|w| (w.machine(), w.facts.disk_bytes)),
    })
}
