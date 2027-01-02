use std::collections::BTreeSet;

use rusqlite::Transaction;
use sentinel_core::{AttemptId, JobId, RunId, UnixMillis, UserId, auth::Role};

use super::*;
use crate::{Durability, Store, auth as authz, jobs};

/// Tables no list, count or overview shows.
const QUIET_TABLES: &[&str] = &[
    "external_identities",
    "local_credentials",
    "mfa_totp",
    "mfa_recovery_codes",
    "sign_in_states",
    "email_verifications",
    "setup_token",
    "bootstrap",
    "auth_audit",
    "audit_dropped",
    "membership_removals",
    "invitations",
    "invitation_repos",
    "deployment_policy",
    "instance_settings",
    "auto_join_domains",
    "auto_join_state",
    "oauth_clients",
    "oauth_client_redirects",
    "oauth_codes",
    "oauth_device_codes",
    "oauth_refresh_tokens",
    "github_apps",
    "github_app_states",
    "installations",
    "github_events",
    "github_refresh",
    "github_member_checks",
    // One that comes is seen with its first check, and one that leaves with the next news.
    "github_commits",
    "source_bindings",
    "source_intake_tokens",
    "source_audit",
    "pr_deliveries",
    "merge_deliveries",
    "runner_deliveries",
    "poll_configs",
    "poll_observations",
    "schedules",
    "schedule_occurrences",
    "run_specs",
    "run_sources",
    "approvals",
    "job_locks",
    "job_reruns",
    "resource_locks",
    "idempotency_keys",
    "operation_audit",
    "test_outcomes",
    "test_outcome_queue",
    "check_publications",
    "check_pulls",
    "worker_enrollments",
    "worker_enrollment_refusals",
    "link_known_sources",
    "runner_jobs",
    "secrets",
    "secret_versions",
    "secret_repo_allow",
    "secret_bindings",
    "secret_idempotency",
    "secret_audit",
    "job_tokens",
    "objects",
    "manifests",
    "manifest_refs",
    "object_unreferenced",
    "object_leases",
    "uploads",
    "artifact_classes",
    "artifacts",
    "tenant_usage",
    "repo_usage",
    "settings",
    "storage_defaults",
    "storage_policies",
    "storage_notices",
    "storage_class_snapshots",
    "storage_cleanups",
    "storage_free",
    "retention_changes",
    "windows_key",
    "windows_images",
    "mail_settings",
    "mail_outbox",
];

/// Columns no list, count or overview shows, that never change, or that are measured with every heartbeat.
const QUIET_COLUMNS: &[(&str, &[&str])] = &[
    (
        "webhook_deliveries",
        &[
            "id",
            "tenant_id",
            "repo_id",
            "provider",
            "external_id",
            "event",
            "ref_name",
            "old_sha",
            "new_sha",
            "reason",
            "attempts",
            "received_ms",
            "settled_ms",
            "run_id",
            "authentication",
            "subject",
            "author",
            "sender_id",
            "sender_app",
            "detail",
        ],
    ),
    (
        "actions_imports",
        &[
            "id",
            "tenant_id",
            "repo_id",
            "forge_repo_id",
            "audience",
            "branch",
            "commit_sha",
            "names",
            "environment",
            "runner",
            "replaces",
            "binds",
            "opened_by",
            "opened_ms",
            "expires_ms",
            "forge_run_id",
            "forge_run_attempt",
            "outcome",
        ],
    ),
    (
        "users",
        &[
            "id",
            "display_name",
            "kind",
            "service_tenant_id",
            "created_ms",
            "status",
            "email",
            "email_verified_ms",
            "auto_join_gen",
        ],
    ),
    (
        "sessions",
        &[
            "tenant_id",
            "token_digest",
            "user_id",
            "csrf_digest",
            "created_ms",
            "idle_deadline_ms",
            "absolute_deadline_ms",
            "id",
            "stepped_up_ms",
            "step_up_failures",
            "seen_ms",
            "address",
            "agent",
        ],
    ),
    (
        "tenants",
        &[
            "id",
            "slug",
            "created_ms",
            "kind",
            "owner_user_id",
            "authz_epoch",
            "membership_source",
            "runner_mode",
        ],
    ),
    (
        "memberships",
        &["tenant_id", "user_id", "synced_ms", "last_here_day"],
    ),
    (
        "repos",
        &[
            "id",
            "tenant_id",
            "created_ms",
            "last_run",
            "write_refs",
            "hold_percent",
            "pushed_ms",
        ],
    ),
    (
        "repo_grants",
        &["tenant_id", "repo_id", "user_id", "synced_ms"],
    ),
    (
        "api_tokens",
        &[
            "token_digest",
            "id",
            "user_id",
            "name",
            "created_ms",
            "expires_ms",
            "last_used_ms",
        ],
    ),
    (
        "oauth_grants",
        &[
            "id",
            "user_id",
            "client_id",
            "kind",
            "name",
            "created_by",
            "created_ms",
            "expires_ms",
            "last_used_ms",
            "revoked_reason",
            "resource",
            "created_session",
            "refresh_family",
        ],
    ),
    (
        "oauth_access_tokens",
        &[
            "token_digest",
            "grant_id",
            "generation",
            "scopes",
            "created_ms",
            "expires_ms",
        ],
    ),
    (
        "runs",
        &[
            "replaced_by",
            "id",
            "tenant_id",
            "repo_id",
            "source_sha",
            "created_ms",
            "reuse_fresh",
            "number",
            // Set where a job begins to ask, which is told.
            "held",
        ],
    ),
    (
        "run_provenance",
        &[
            "author",
            "run_id",
            "tenant_id",
            "repo_id",
            "trigger",
            "delivery_id",
            "provider",
            "ref_name",
            "old_sha",
            "new_sha",
            "head_sha",
            "base_sha",
            "merge_sha",
            "pipeline_sha",
            "pipeline_path",
            "pipeline_digest",
            "pr_number",
            "created_ms",
            "actor_user_id",
            "group_ref",
            "sender_id",
        ],
    ),
    (
        "jobs",
        &[
            "id",
            "tenant_id",
            "run_id",
            "name",
            "fence",
            "priority",
            "created_seq",
            "preparing_ms",
            "finalizing_ms",
            "spec_index",
            "cpu_millis",
            "memory_bytes",
            "timeout_ms",
            "disk_bytes",
            "arch",
            "labels",
            "concurrency_group",
            "repo_id",
            "pull_request",
            "image_name",
            "runtime",
            "outputs",
            "locks",
            "repeatable",
            "lost_reruns",
            "lost_worker",
            "may_fail",
        ],
    ),
    (
        "attempts",
        &[
            "id",
            "tenant_id",
            "job_id",
            "fence",
            "worker_id",
            "lease_until_ms",
            "cpu_millis",
            "memory_bytes",
            "offered_ms",
            "acked_ms",
            "summary",
            "log_state",
            "disk_bytes",
            "repo_id",
            "log_bytes",
            "log_expires_ms",
            "log_expired_ms",
            "log_cleanup",
            "failure_class",
        ],
    ),
    ("attempt_failures", &["run_id", "attempt_id", "tenant_id"]),
    ("repo_days", &["repo_id", "pipeline", "day"]),
    (
        "github_checks",
        &[
            "tenant_id",
            "repo_id",
            "head_sha",
            "suite_id",
            "name",
            "app",
            "started_ms",
            "completed_ms",
            "url",
            "seen_ms",
            "kept",
        ],
    ),
    (
        "pools",
        &[
            "id",
            "name",
            "kind",
            "owner_tenant_id",
            "created_ms",
            "hold_percent",
        ],
    ),
    (
        "pool_grants",
        &[
            "pool_id",
            "tenant_id",
            "granted_by",
            "granted_ms",
            "share_cpu_millis",
            "share_memory_bytes",
            "share_disk_bytes",
        ],
    ),
    (
        "workers",
        &[
            "id",
            "fingerprint",
            "enrolled_ms",
            "last_seen_ms",
            "disk_bytes",
            "avail_images",
            "cache_bytes",
            "load_ns",
            "reported_cpu_millis",
            "reported_memory_bytes",
            "reported_disk_bytes",
            "faults",
            "fault_ms",
            "fault_tenant",
        ],
    ),
    (
        "runner_leases",
        &[
            "id",
            "tenant_id",
            "repo_id",
            "class",
            "pool_id",
            "worker_id",
            "cpu_millis",
            "memory_bytes",
            "runner_name",
            "runner_id",
            "job_id",
            "asked_ms",
            "offered_ms",
            "ends_ms",
            "accepted_ms",
            "reason",
            "deleted_ms",
        ],
    ),
    ("updates", &["id", "etag", "number", "asked_ms", "asked_by"]),
    (
        "worker_updates",
        &["worker_id", "version", "since_ms", "drained"],
    ),
];

struct Fx {
    _dir: tempfile::TempDir,
    store: Store,
    root: UserId,
    tenant: TenantId,
    repo: RepoId,
}

fn fx() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    let (root, tenant, repo) = (UserId::new(), TenantId::new(), RepoId::new());
    let now = UnixMillis(1);
    store
        .writer()
        .write(move |tx| {
            jobs::insert_tenant(tx, tenant, "acme", now)?;
            jobs::insert_repo(tx, tenant, repo, "app", now)?;
            authz::provisioning::insert_human(tx, root, "root", true, now)?;
            tx.execute(
                "INSERT INTO memberships(tenant_id, user_id, role) VALUES (?1, ?2, ?3)",
                params![tenant.as_bytes(), root.as_bytes(), Role::TenantAdmin as u8],
            )?;
            Ok(())
        })
        .unwrap();
    let fx = Fx {
        _dir: dir,
        store,
        root,
        tenant,
        repo,
    };
    fx.marks();
    fx
}

impl Fx {
    fn marks(&self) -> Vec<(Scope, u8)> {
        let mut marks = Vec::new();
        self.store.touched().take(&mut marks);
        marks.into_iter().map(|m| (m.scope, m.kinds)).collect()
    }

    fn write<T: Send + 'static>(
        &self,
        write: impl FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
    ) -> T {
        self.store.writer().write(write).unwrap()
    }

    fn root(&self) -> Principal {
        Principal::new(self.root, Permissions::ALL, None, None)
    }
}

#[test]
fn every_column_of_the_schema_is_a_change_or_is_said_not_to_be() {
    let fx = fx();
    let schema: Vec<(String, String)> = fx
        .store
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT m.name, i.name FROM main.sqlite_schema m, pragma_table_info(m.name) i
                 WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .unwrap();
    let mut unknown: BTreeSet<(&str, &str)> = schema
        .iter()
        .map(|(table, column)| (table.as_str(), column.as_str()))
        .collect();
    let mut told = BTreeSet::new();
    for rule in RULES {
        if let On::Update(columns) = rule.on {
            for column in columns {
                assert!(
                    unknown.contains(&(rule.table, column)),
                    "{}.{column} is watched and does not exist",
                    rule.table
                );
                told.insert((rule.table, *column));
            }
        }
    }
    for (table, columns) in QUIET_COLUMNS {
        assert!(
            RULES.iter().any(|r| r.table == *table),
            "{table} has no rule: name it among the quiet tables"
        );
        for column in *columns {
            assert!(
                !told.contains(&(*table, *column)),
                "{table}.{column} is both"
            );
            assert!(
                unknown.remove(&(*table, *column)),
                "{table}.{column} does not exist"
            );
        }
    }
    for table in QUIET_TABLES {
        assert!(RULES.iter().all(|r| r.table != *table), "{table} is both");
        assert!(
            unknown.iter().any(|(t, _)| t == table),
            "{table} does not exist"
        );
        unknown.retain(|(t, _)| t != table);
    }
    unknown.retain(|column| !told.contains(column));
    assert!(
        unknown.is_empty(),
        "does a list, a count or an overview show these? Then they belong in RULES, else among the quiet: {unknown:?}"
    );
}

#[test]
fn only_what_was_committed_and_differs_is_a_change() {
    let fx = fx();
    let (tenant, repo) = (fx.tenant, fx.repo);
    let branch = move |tx: &Transaction<'_>, name: &'static str| -> Result<()> {
        tx.execute(
            "UPDATE repos SET default_branch = ?2 WHERE id = ?1",
            params![repo.as_bytes(), name],
        )?;
        Ok(())
    };
    let generation = fx.store.touched().changes().generation();
    let undone: Result<()> = fx.store.writer().write(move |tx| {
        branch(tx, "main")?;
        Err(crate::Error::NotFound)
    });
    assert!(undone.is_err());
    // What a write that failed had noted must not come with the next one either.
    fx.write(move |tx| {
        tx.execute(
            "UPDATE tenants SET authz_epoch = authz_epoch + 1 WHERE id = ?1",
            [tenant.as_bytes()],
        )?;
        Ok(())
    });
    assert_eq!(fx.marks(), []);
    fx.write(move |tx| branch(tx, "main"));
    assert_eq!(fx.marks(), [(Scope::Repo(*repo.as_bytes()), REPOSITORIES)]);
    fx.write(move |tx| branch(tx, "main"));
    assert_eq!(fx.marks(), []);
    assert_eq!(
        fx.store.touched().changes().generation(),
        generation + 1,
        "nobody is woken for nothing"
    );
}

#[test]
fn a_job_is_told_by_its_repository_and_its_lease_renewal_is_not() {
    let fx = fx();
    let (tenant, repo) = (fx.tenant, fx.repo);
    let worker = WorkerId::new();
    let here = Scope::Repo(*repo.as_bytes());
    let run = RunId::new();
    let job = JobId::new();
    fx.write(move |tx| {
        jobs::insert_run(tx, tenant, repo, run, &"1".repeat(40), UnixMillis(1))?;
        jobs::insert_job(tx, tenant, run, job, "build", 0, 1)?;
        tx.execute(
            "UPDATE jobs SET state_code = 1, image_digest = ?2, image_platform = 'linux/amd64'
             WHERE id = ?1",
            params![job.as_bytes(), format!("sha256:{}", "1".repeat(64))],
        )?;
        Ok(())
    });
    assert_eq!(fx.marks(), [(here, RUNS | QUEUE | REPOSITORIES)]);
    let (attempt, _) =
        fx.write(move |tx| jobs::lease(tx, tenant, job, worker, UnixMillis(50), UnixMillis(2)));
    let mut marks = fx.marks();
    marks.sort_by_key(|(scope, _)| *scope == Scope::Load);
    assert_eq!(marks, [(here, ALL), (Scope::Load, WORKERS)]);
    fx.write(move |tx| quiet(tx, attempt));
    assert_eq!(fx.marks(), []);
    // The job has ended, and its worker is free only once it has put away what the job left.
    for free in ["released_ms", "freed_ms"] {
        fx.write(move |tx| {
            let update = format!("UPDATE attempts SET {free} = 3 WHERE id = ?1");
            Ok(tx.execute(&update, [attempt.as_bytes()])?)
        });
        let marks = fx.marks();
        assert!(marks.contains(&(Scope::Load, WORKERS)), "{free}: {marks:?}");
    }
}

fn quiet(tx: &Transaction<'_>, attempt: AttemptId) -> Result<()> {
    tx.execute(
        "UPDATE attempts SET lease_until_ms = lease_until_ms + 5, log_bytes = 9 WHERE id = ?1",
        [attempt.as_bytes()],
    )?;
    Ok(())
}

#[test]
fn a_position_stands_until_something_its_reader_sees_changes() {
    let fx = fx();
    let (repo, touched) = (fx.repo, fx.store.touched());
    let reach = |tenant| {
        fx.store
            .read(|c| {
                Reach::of(
                    c,
                    Principal {
                        tenant,
                        ..fx.root()
                    },
                )
            })
            .unwrap()
    };
    let (all, narrow) = (reach(None), reach(Some(fx.tenant)));
    let reader = touched.print(&all);
    let position = touched.position(touched.newest(&all), reader);
    assert!(touched.is_current(&position, &all, reader));
    assert!(touched.is_current(&position, &narrow, reader));

    touched.record([(Scope::Repo([9; 16]), RUNS)].into_iter());
    assert!(touched.is_current(&position, &all, reader));
    assert_eq!(touched.position(touched.newest(&all), reader), position);

    let other = Print(reader.0 ^ 1);
    assert!(!touched.is_current(&position, &all, other), "may read more");
    touched.record([(Scope::Repo(*repo.as_bytes()), RUNS)].into_iter());
    assert!(!touched.is_current(&position, &all, reader));
    let position = touched.position(touched.newest(&all), reader);
    assert!(touched.is_current(&position, &all, reader));

    let restarted = Touched::default();
    for _ in 0..3 {
        restarted.record([(Scope::Load, QUEUE)].into_iter());
    }
    assert!(!restarted.is_current(&position, &all, restarted.print(&all)));
    for text in [
        "",
        "0",
        "1767225600000",
        "gggggggggggggggggggggggggggggggg",
        "ééééééééé",
    ] {
        assert!(!touched.is_current(text, &all, reader), "{text}");
    }
}

#[test]
fn what_a_reader_may_know_of_is_what_they_may_read() {
    let fx = fx();
    let (root, tenant, repo) = (fx.root(), fx.tenant, fx.repo);
    let (other, member, web) = (TenantId::new(), UserId::new(), RepoId::new());
    fx.write(move |tx| {
        let now = UnixMillis(1);
        jobs::insert_tenant(tx, other, "beta", now)?;
        jobs::insert_repo(tx, tenant, web, "web", now)?;
        authz::provisioning::insert_human(tx, member, "member", false, now)?;
        authz::provisioning::insert_human(tx, UserId::new(), "x", false, now)?;
        authz::set_membership(tx, root, tenant, member, Role::Operator)?;
        authz::set_repo_grant(tx, root, repo, member, Permissions::READ)
    });
    let reach = |principal: Principal, tenant| {
        fx.store
            .read(|c| {
                Reach::of(
                    c,
                    Principal {
                        tenant,
                        ..principal
                    },
                )
            })
            .unwrap()
    };
    let reader = Principal::new(member, Permissions::READ, None, None);
    let of = reach(reader, None);
    assert!(of.sees(&Scope::Repo(*repo.as_bytes())));
    assert!(!of.sees(&Scope::Repo(*web.as_bytes())));
    assert!(!of.sees(&Scope::Load));
    assert!(!of.sees(&Scope::Access));
    assert!(reach(reader, Some(other)).repos.is_empty());
    let narrowed = Principal::new(root.user, Permissions::ALL, None, Some(web));
    let of = reach(narrowed, None);
    assert_eq!(of.repos, [*web.as_bytes()]);
    assert!(!of.sees(&Scope::Load));
}
