//! Placing queued jobs on workers, and what happens to an attempt until its job has ended.
//!
//! The link authenticates the worker before any of this runs; nothing here authorizes a client. The attempt row is the
//! reservation: what a worker holds is the sum over its unreleased attempts.

use sentinel_protocol::limits::MAX_LIST_ITEMS;

mod attempts;
mod bound;
mod capacity;
mod context;
mod endings;
pub mod health;
mod leases;
mod placing;
mod prefetch;
mod queue;
mod release;
mod runners;
mod waiting;

pub use attempts::{
    Held, LOST_ELSEWHERE_MS, LOST_PAUSE_MS, LogState, MAX_LOST_RERUNS, SpecGate, acknowledge,
    attempt_summary, decline, finish, free_unnamed, held_by, lapse, latest_attempt, log_ended,
    refuse, report, settled, settling, spec_gate, unacknowledged, verdict,
};
pub(crate) use bound::{Verdict, judge_runner};
pub use capacity::{
    Abilities, Approved, Capacity, IMAGE_KEY_BYTES, MAX_LABEL_BYTES, MAX_LABELS, ReportedProfile,
    approved_by_worker, encode_labels, free_capacity, held_by_tenant, held_by_worker, job_runtime,
    labels_subset, report_capacity, report_profile, reserved_on_host, scope_host,
};
pub(crate) use capacity::{room_in_share, share_of};
pub use context::{
    HandoffSource, JobContext, attempt_log_scope, attempt_scope, cache_scope, handoff_source,
    is_held, job_context, spec_bytes,
};
pub(crate) use endings::run_of;
pub use endings::{
    Cancelled, Reconciled, abandon, any_queued_too_long, cancel, cancel_pending, cancel_requested,
    cancel_run, expire, expire_batch, expired, expired_scoped, lapse_due, reconcile_revoked,
    reconcile_startup, release_after, revocations, revoked_among, sweep_queue_timeouts,
};
pub use leases::{Leases, Renewed, renew};
pub(crate) use leases::{Noted as NotedLeases, note_revoked};
pub use placing::{
    HELD_COUNT_SQL, LARGE_JOB_CPU, LOCALITY_WAIT_MS, Offer, PATIENCE_MS, PR_RESERVE_DIVISOR,
    any_in_motion, any_ready, disk_wanted, place, place_in_fleet,
};
pub(crate) use placing::{OlderJobs, Runner};
pub use prefetch::{
    MAX_PREFETCH_HINTS, PREFETCH_FANOUT, PREFETCH_SCAN, prefetch_hints, prefetch_name,
};
pub use queue::{Fault, QueuePage, QueuedJob, list_queue, never_fits, wait_reason};
pub use release::release_dependents;
pub(crate) use runners::{Waiting, note_waiting};
pub use waiting::{Bound, First, Machine, Machines, NETWORK_LABEL, WaitReason, runtime_names};

/// Workers time their own lease from their heartbeat, never by comparing wall clocks.
pub const DEFAULT_LEASE_MS: i64 = sentinel_protocol::limits::LEASE_MS;
/// Without the acknowledgement no run spec was served, so nothing ran and the job can be queued again.
pub const OFFER_ACK_MS: i64 = 5_000;
pub const MAX_HELD_ATTEMPTS: usize = MAX_LIST_ITEMS;
/// Also ends a job no worker can run: a worker that fits may enroll later, so it is not refused when it is created.
pub const QUEUE_TIMEOUT_MS: i64 = 6 * 60 * 60 * 1000;
/// After the job's own timeout, for a worker that keeps renewing without enforcing it: a failure of the infrastructure.
/// The steps that run after a failure may take their own time beyond that timeout.
pub const EXECUTION_GRACE_MS: i64 =
    (10 * 60 + sentinel_pipeline::schema::AFTER_FAILURE_SECS as i64) * 1000;
pub(crate) const SWEEP_BATCH: usize = 256;

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, StatementStatus, named_params};
    use sentinel_core::{
        PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
        auth::{Namespace, Permissions as P, Principal},
    };

    use super::*;
    use super::{
        bound::{HELD_BY_REPO_SQL, OTHERS_LATELY_SQL},
        capacity::{
            FREE_CAPACITY_SQL, HELD_BY_TENANT_SQL, HELD_BY_WORKER_SQL, RESERVED_ON_HOST_SQL,
        },
        endings::QUEUED_TOO_LONG_SQL,
        placing::{
            ANY_HELD_SQL, ANY_QUEUED_SQL, CANDIDATES_SQL, DISK_WANTED_SQL, LARGE_WAITING_SQL,
            OVERDUE_SQL, PAGE, PR_CANDIDATES_SQL, PR_WAITING_SQL, READY_REPOS_SQL,
            READY_TENANTS_SQL, REPO_HELD_SQL, REPO_PR_WAITING_SQL, RUNNERS_HELD_SQL,
            TENANT_HELD_SQL,
        },
        prefetch::PREFETCH_HEAD_SQL,
        queue::{
            BLOCKED_PAGE_SQL, GROUP_HELD_SQL, LAST_FAULT_SQL, QUEUED_PAGE_SQL, WAITING_COUNT_SQL,
        },
    };
    use crate::{
        Durability, Store,
        auth::{self, Authority, NamespaceKind, provisioning},
        jobs, runs,
        tenancy::{self, PoolKind},
    };

    const STATEMENTS: &[(&str, &str, &str)] = &[
        ("candidate page", CANDIDATES_SQL, "jobs_ready_repo"),
        (
            "candidate page group check",
            CANDIDATES_SQL,
            "jobs_live_group",
        ),
        (
            "pull-request candidate page",
            PR_CANDIDATES_SQL,
            "jobs_ready_pr",
        ),
        ("large-job probe", LARGE_WAITING_SQL, "jobs_ready_large"),
        (
            "pull-request probe of a repository",
            REPO_PR_WAITING_SQL,
            "jobs_ready_pr",
        ),
        (
            "other repositories lately",
            OTHERS_LATELY_SQL,
            "runs_by_repo",
        ),
        ("pull-request probe", PR_WAITING_SQL, "jobs_ready_pr"),
        (
            "overdue probe",
            OVERDUE_SQL,
            "jobs_ready_repo (tenant_id=? AND repo_id=? AND priority=? AND queued_ms<?)",
        ),
        ("ready tenants", READY_TENANTS_SQL, "jobs_ready_repo"),
        ("ready repositories", READY_REPOS_SQL, "jobs_ready_repo"),
        (
            "the smallest job of a repository",
            READY_REPOS_SQL,
            "COVERING INDEX jobs_ready_size (tenant_id=? AND repo_id=?)",
        ),
        ("held count", HELD_COUNT_SQL, "attempts_held_by_"),
        ("tenant held", TENANT_HELD_SQL, "attempts_held_by_repo"),
        ("repository held", REPO_HELD_SQL, "attempts_held_by_repo"),
        ("runners held", RUNNERS_HELD_SQL, "runner_leases_"),
        (
            "free capacity",
            FREE_CAPACITY_SQL,
            "attempts_held_by_worker",
        ),
        (
            "held within a share",
            HELD_BY_TENANT_SQL,
            "attempts_held_by_worker",
        ),
        ("queued page", QUEUED_PAGE_SQL, "jobs_waiting"),
        ("blocked page", BLOCKED_PAGE_SQL, "jobs_waiting"),
        ("waiting count", WAITING_COUNT_SQL, "jobs_waiting"),
        ("group held", GROUP_HELD_SQL, "jobs_live_group"),
        ("prefetch head", PREFETCH_HEAD_SQL, "jobs_queued_since"),
        ("last fault", LAST_FAULT_SQL, "(job_id=?"),
        ("queued too long", QUEUED_TOO_LONG_SQL, "jobs_queued_since"),
        ("disk wanted", DISK_WANTED_SQL, "jobs_queued_since"),
        ("any held", ANY_HELD_SQL, "attempts_held_by_"),
        ("any queued", ANY_QUEUED_SQL, "jobs_"),
    ];

    fn migrated() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        crate::register_functions(&conn).unwrap();
        conn
    }

    fn explain(conn: &Connection, sql: &str) -> Vec<String> {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let values = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
        stmt.query_map(rusqlite::params_from_iter(values), |r| r.get(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    }

    #[test]
    fn placement_statements_plan_their_indexes() {
        let conn = migrated();
        for (name, sql, index) in STATEMENTS {
            let plans = explain(&conn, sql);
            assert!(
                plans.iter().any(|p| p.contains(index)),
                "{name} does not use {index}: {plans:?}"
            );
            assert!(
                plans.iter().all(|p| !p.contains("TEMP B-TREE")),
                "{name} sorts: {plans:?}"
            );
            let scans_queue = |p: &String| {
                ["SCAN j", "SCAN jobs", "SCAN attempts", "SCAN o", "SCAN a"]
                    .iter()
                    .any(|table| p == table || p.starts_with(&format!("{table} ")))
                    && !p.contains(index)
            };
            assert!(
                !plans.iter().any(scans_queue),
                "{name} scans the queue: {plans:?}"
            );
        }
    }

    /// A column that is missing in the index costs a look into the table for each attempt that is held, for each job placed.
    #[test]
    fn what_is_held_is_summed_from_an_index_alone() {
        let conn = migrated();
        for (name, sql, index) in [
            ("tenant held", TENANT_HELD_SQL, "attempts_held_by_repo"),
            (
                "held by a repository",
                HELD_BY_REPO_SQL,
                "attempts_held_by_repo",
            ),
            ("repository held", REPO_HELD_SQL, "attempts_held_by_repo"),
            ("held count", HELD_COUNT_SQL, "attempts_held_by_"),
            (
                "free capacity",
                FREE_CAPACITY_SQL,
                "attempts_held_by_worker",
            ),
            (
                "held within a share",
                HELD_BY_TENANT_SQL,
                "attempts_held_by_worker",
            ),
            (
                "held on workers",
                HELD_BY_WORKER_SQL,
                "attempts_held_by_worker",
            ),
            (
                "reserved on a host",
                RESERVED_ON_HOST_SQL,
                "attempts_held_by_worker",
            ),
        ] {
            let plans = explain(&conn, sql);
            assert!(
                plans
                    .iter()
                    .any(|p| p.contains(&format!("COVERING INDEX {index}"))),
                "{name} reads the table beside {index}: {plans:?}"
            );
        }
    }

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn seeded(runs: usize) -> (tempfile::TempDir, Store, TenantId, PoolId, WorkerId) {
        use sentinel_auth::secret::Secret;
        use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
        use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
        let (root, tenant, repo, pool, worker) = (
            UserId::new(),
            TenantId::new(),
            RepoId::new(),
            PoolId::new(),
            WorkerId::new(),
        );
        let mut yaml = String::from("schema: 1\non: [push]\njobs:\n");
        for i in 0..50 {
            yaml.push_str(&format!(
                "  j{i:03}:\n    image: alpine:3\n    resources: {{ cpu: \"0.25\", memory: 128MiB, disk: 1GiB }}\n    steps: [{{ id: s, run: 'true' }}]\n"
            ));
        }
        let spec = RunSpec::new(
            PinnedSource::new(
                "https://github.com/o/r.git",
                "0123456789abcdef0123456789abcdef01234567",
                Some("main"),
            )
            .unwrap(),
            compile_str(&yaml).unwrap(),
        )
        .unwrap();
        let now = UnixMillis(1_000);
        store
            .writer()
            .write(move |tx| {
                provisioning::insert_human(tx, root, "Root", true, now)?;
                auth::create_namespace(
                    tx,
                    Principal::new(root, P::ALL, None, None),
                    tenant,
                    Namespace::parse("acme").unwrap(),
                    NamespaceKind::Organization,
                    now,
                )?;
                auth::set_membership(
                    tx,
                    Principal::new(root, P::ALL, None, None),
                    tenant,
                    root,
                    sentinel_core::auth::Role::TenantAdmin,
                )?;
                jobs::insert_repo(tx, tenant, repo, "app", now)?;
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "farm",
                    PoolKind::Dedicated(tenant),
                    now,
                )?;
                let issued =
                    crate::workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, now)?;
                let mut text = String::new();
                issued.secret.expose(&mut text);
                crate::workers::enroll(
                    tx,
                    &Secret::parse(&text).unwrap(),
                    crate::workers::Presentation {
                        worker,
                        fingerprint: Secret::generate().digest(),
                        name: "w",
                        negotiated: Negotiated {
                            protocol: ProtocolVersion(1),
                            capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                            arch: Arch::X86_64,
                        },
                    },
                    now,
                )?;
                report_capacity(
                    tx,
                    worker,
                    Capacity {
                        cpu_millis: 8_000,
                        memory_bytes: 8 << 30,
                        disk_bytes: 64 << 30,
                    },
                )?;
                for _ in 0..runs {
                    let ids = runs::create_run(tx, tenant, repo, RunId::new(), &spec, now)?;
                    for job in ids {
                        runs::resolve_image(tx, tenant, job, DIGEST, "linux/amd64")?;
                    }
                }
                Ok(())
            })
            .unwrap();
        (dir, store, tenant, pool, worker)
    }

    #[test]
    fn placement_statements_never_scan_the_queue_at_runtime() {
        let (dir, store, tenant, pool, worker) = seeded(40);
        drop(store);
        let conn = Connection::open(dir.path().join("metadata.sqlite")).unwrap();
        crate::register_functions(&conn).unwrap();
        let repo: [u8; 16] = conn
            .query_row("SELECT id FROM repos LIMIT 1", [], |r| r.get(0))
            .unwrap();
        let job: [u8; 16] = conn
            .query_row("SELECT id FROM jobs LIMIT 1", [], |r| r.get(0))
            .unwrap();
        let user: [u8; 16] = conn
            .query_row("SELECT id FROM users LIMIT 1", [], |r| r.get(0))
            .unwrap();
        let bounds = named_params! {
            ":pool": pool.as_bytes(),
            ":arch": "x86_64",
            ":cpu": 8_000i64,
            ":memory": 8i64 << 30,
            ":disk": 64i64 << 30,
            ":labels": Vec::<u8>::new(),
            ":worker_runtime": 1024i64,
        };
        let page = named_params! {
            ":tenant": tenant.as_bytes(),
            ":repo": repo,
            ":arch": "x86_64",
            ":cpu": 8_000i64,
            ":memory": 8i64 << 30,
            ":disk": 64i64 << 30,
            ":labels": Vec::<u8>::new(),
            ":worker_runtime": 1024i64,
            ":after_priority": i64::MIN,
            ":after_queued": i64::MIN,
            ":after_seq": i64::MIN,
            ":path_since": 0i64,
            ":path_below": 0i64,
            ":path_cpu": 0i64,
            ":path_memory": 0i64,
            ":path_vm_memory": 0i64,
            ":path_disk": 0i64,
            ":overdue": 0i64,
            ":pr_reserve": 0i64,
            ":room_cpu": i64::MAX,
            ":own_since": i64::MAX,
            ":own_cpu": 0i64,
            ":own_memory": 0i64,
            ":own_vm_memory": 0i64,
            ":exclusive": 0i64,
            ":far_cpu": 0i64,
            ":far_memory": 0i64,
            ":far_disk": 0i64,
        };
        let run = |name: &str, sql: &str, params: &[(&str, &dyn rusqlite::ToSql)]| {
            let mut stmt = conn.prepare(sql).unwrap();
            let mut rows = stmt.query(params).unwrap();
            let mut n = 0;
            while rows.next().unwrap().is_some() {
                n += 1;
            }
            drop(rows);
            let (scans, sorts) = (
                stmt.get_status(StatementStatus::FullscanStep),
                stmt.get_status(StatementStatus::Sort),
            );
            assert_eq!((scans, sorts), (0, 0), "{name} ({n} rows): scans/sorts");
            n
        };
        let t = tenant.as_bytes().to_vec();
        {
            let mut stmt = conn.prepare(PREFETCH_HEAD_SQL).unwrap();
            let rows = stmt
                .query_map([PREFETCH_SCAN as i64], |_| Ok(()))
                .unwrap()
                .count();
            assert_eq!(rows, PREFETCH_SCAN);
            let (steps, sorts) = (
                stmt.get_status(StatementStatus::FullscanStep),
                stmt.get_status(StatementStatus::Sort),
            );
            assert!(steps < PREFETCH_SCAN as i32, "prefetch head: {steps} steps");
            assert_eq!(sorts, 0, "prefetch head sorts");
        }
        assert_eq!(run("candidate page", CANDIDATES_SQL, page), PAGE);
        assert_eq!(run("pull-request page", PR_CANDIDATES_SQL, page), 0);
        let large: Vec<_> = bounds
            .iter()
            .copied()
            .chain([(":overdue", &0i64 as &dyn rusqlite::ToSql)])
            .collect();
        assert_eq!(run("large-job probe", LARGE_WAITING_SQL, &large), 0);
        let overdue: Vec<_> = page
            .iter()
            .copied()
            .filter(|(name, _)| {
                !["after", "path", "pr_", "excl", "far", "room", "own"]
                    .iter()
                    .any(|part| name[1..].starts_with(part))
                    && *name != ":overdue"
            })
            .chain([
                (":priority", &runs::DEFAULT_PRIORITY as &dyn rusqlite::ToSql),
                (":overdue", &1_000i64 as &dyn rusqlite::ToSql),
            ])
            .collect();
        assert_eq!(run("overdue probe", OVERDUE_SQL, &overdue), 1);
        assert_eq!(run("pull-request probe", PR_WAITING_SQL, bounds), 0);
        let (id, lately) = (worker.as_bytes().to_vec(), 0i64);
        let held: &[(&str, &dyn rusqlite::ToSql)] = &[("?1", &id), ("?2", &t), ("?3", &repo)];
        assert_eq!(run("held by a repository", HELD_BY_REPO_SQL, held), 1);
        let others: &[(&str, &dyn rusqlite::ToSql)] = &[("?1", &t), ("?2", &repo), ("?3", &lately)];
        assert_eq!(
            run("other repositories lately", OTHERS_LATELY_SQL, others),
            1
        );
        assert_eq!(
            run(
                "ready tenants",
                READY_TENANTS_SQL,
                &[("?1", &pool.as_bytes().to_vec())]
            ),
            1
        );
        assert_eq!(run("ready repositories", READY_REPOS_SQL, &[("?1", &t)]), 1);
        run("tenant held", TENANT_HELD_SQL, &[("?1", &t)]);
        run(
            "repository held",
            REPO_HELD_SQL,
            &[("?1", &t), ("?2", &repo.to_vec())],
        );
        run(
            "free capacity",
            FREE_CAPACITY_SQL,
            &[("?1", &worker.as_bytes().to_vec())],
        );
        let (user, read, no_repo, limit) = (
            user.to_vec(),
            P::READ.bits(),
            Option::<Vec<u8>>::None,
            100i64,
        );
        let queue_params: &[(&str, &dyn rusqlite::ToSql)] = &[
            ("?1", &user),
            ("?2", &read),
            ("?3", &t),
            ("?4", &no_repo),
            ("?5", &t),
            ("?6", &limit),
        ];
        assert_eq!(run("queued page", QUEUED_PAGE_SQL, queue_params), 100);
        run("blocked page", BLOCKED_PAGE_SQL, queue_params);
        run("waiting count", WAITING_COUNT_SQL, &queue_params[..5]);
        run("group held", GROUP_HELD_SQL, &[("?1", &job.to_vec())]);
    }

    #[test]
    fn labels_are_contained_by_one_merge_walk() {
        let enc = |labels: &[&str]| {
            encode_labels(&labels.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>()).unwrap()
        };
        let worker = enc(&["gpu", "linux", "ssd"]);
        assert!(labels_subset(&enc(&[]), &worker));
        assert!(labels_subset(&enc(&[]), &enc(&[])));
        assert!(labels_subset(&enc(&["linux"]), &worker));
        assert!(labels_subset(&enc(&["ssd", "gpu"]), &worker));
        assert!(labels_subset(&worker, &worker));
        assert!(!labels_subset(&enc(&["arm"]), &worker));
        assert!(!labels_subset(&enc(&["zfs"]), &worker));
        assert!(!labels_subset(&enc(&["gpu", "tpu"]), &worker));
        assert!(!labels_subset(&enc(&["gpu"]), &enc(&[])));
        assert!(!labels_subset(&enc(&["gp"]), &worker));
        assert!(!labels_subset(&enc(&["gpus"]), &worker));
    }
}
