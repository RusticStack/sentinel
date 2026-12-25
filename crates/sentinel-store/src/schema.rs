//! Global human identities are authorized through live memberships; a tenant predicate alone is not authorization.

pub const MIGRATIONS: &[(u32, &str)] = &[
    (
        1,
        "CREATE TABLE tenants(
        id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
        slug TEXT NOT NULL UNIQUE,
        created_ms INTEGER NOT NULL
    ) WITHOUT ROWID;

    CREATE TABLE repos(
        id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
        tenant_id BLOB NOT NULL REFERENCES tenants(id),
        name TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(tenant_id, name)
    ) WITHOUT ROWID;

    CREATE TABLE runs(
        id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
        tenant_id BLOB NOT NULL REFERENCES tenants(id),
        repo_id BLOB NOT NULL REFERENCES repos(id),
        source_sha TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0, 1))
    ) WITHOUT ROWID;
    CREATE INDEX runs_by_repo ON runs(tenant_id, repo_id, created_ms);

    CREATE TABLE jobs(
        id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
        tenant_id BLOB NOT NULL REFERENCES tenants(id),
        run_id BLOB NOT NULL REFERENCES runs(id),
        name TEXT NOT NULL,
        state_code INTEGER NOT NULL,
        fence INTEGER NOT NULL DEFAULT 0,
        priority INTEGER NOT NULL,
        created_seq INTEGER NOT NULL,
        cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0, 1)),
        failure_class INTEGER,
        queued_ms INTEGER, leased_ms INTEGER, preparing_ms INTEGER,
        running_ms INTEGER, finalizing_ms INTEGER, terminal_ms INTEGER,
        UNIQUE(run_id, name)
    ) WITHOUT ROWID;
    -- The dispatcher's only hot query: smallest (priority, created_seq) among ready jobs.
    CREATE INDEX jobs_ready ON jobs(priority, created_seq) WHERE state_code = 1;
    CREATE INDEX jobs_by_run ON jobs(run_id);

    CREATE TABLE attempts(
        id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
        tenant_id BLOB NOT NULL REFERENCES tenants(id),
        job_id BLOB NOT NULL REFERENCES jobs(id),
        fence INTEGER NOT NULL,
        worker_id BLOB NOT NULL CHECK(length(worker_id) = 16),
        lease_until_ms INTEGER NOT NULL,
        UNIQUE(job_id, fence)
    ) WITHOUT ROWID;
    CREATE INDEX attempts_by_lease ON attempts(lease_until_ms);",
    ),
    (
        2,
        "-- The immutable compiled specification of a run: written once with the run,
    -- never updated. `digest` is the pipeline content digest for dedup/diagnostics.
    CREATE TABLE run_specs(
        run_id BLOB PRIMARY KEY NOT NULL REFERENCES runs(id),
        tenant_id BLOB NOT NULL REFERENCES tenants(id),
        digest BLOB NOT NULL CHECK(length(digest) = 16),
        format INTEGER NOT NULL,
        spec BLOB NOT NULL
    ) WITHOUT ROWID;
    -- Position of the job in the compiled pipeline; dependencies are read from the spec.
    ALTER TABLE jobs ADD COLUMN spec_index INTEGER NOT NULL DEFAULT 0;",
    ),
    (
        3,
        "-- Mutation idempotency, scoped to (tenant, principal, route); see sentinel-protocol.
    CREATE TABLE idempotency_keys(
        tenant_id BLOB NOT NULL REFERENCES tenants(id),
        principal TEXT NOT NULL,
        route TEXT NOT NULL,
        key TEXT NOT NULL CHECK(length(key) BETWEEN 1 AND 64),
        fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 16),
        created_ms INTEGER NOT NULL,
        completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0, 1)),
        run_id BLOB REFERENCES runs(id),
        PRIMARY KEY(tenant_id, principal, route, key)
    ) WITHOUT ROWID;
    CREATE INDEX idempotency_by_age ON idempotency_keys(created_ms);",
    ),
    (4, include_str!("migrations/004_identity.sql")),
    (5, include_str!("migrations/005_local_auth.sql")),
    (6, include_str!("migrations/006_api_tokens.sql")),
    (7, include_str!("migrations/007_sign_in_state.sql")),
    (8, include_str!("migrations/008_registration.sql")),
    (9, include_str!("migrations/009_mfa.sql")),
    (10, include_str!("migrations/010_step_up_limit.sql")),
    (11, include_str!("migrations/011_tenancy.sql")),
    (12, include_str!("migrations/012_image_resolution.sql")),
    (13, include_str!("migrations/013_workers.sql")),
    (14, include_str!("migrations/014_dispatch.sql")),
    (15, include_str!("migrations/015_attempt_summary.sql")),
    (16, include_str!("migrations/016_lease_sweep.sql")),
    (17, include_str!("migrations/017_sources.sql")),
    (18, include_str!("migrations/018_intake.sql")),
    (19, include_str!("migrations/019_dispatch.sql")),
    (20, include_str!("migrations/020_checks.sql")),
    (21, include_str!("migrations/021_github_reconcile.sql")),
    (22, include_str!("migrations/022_ref_polling.sql")),
    (23, include_str!("migrations/023_objects.sql")),
    (24, include_str!("migrations/024_uploads.sql")),
    (25, include_str!("migrations/025_artifacts.sql")),
    (26, include_str!("migrations/026_log_state.sql")),
    (27, include_str!("migrations/027_storage.sql")),
    (28, include_str!("migrations/028_fleet.sql")),
    (29, include_str!("migrations/029_ready_indexes.sql")),
    (30, include_str!("migrations/030_oauth.sql")),
    (31, include_str!("migrations/031_foundation_hardening.sql")),
    (32, include_str!("migrations/032_auth_hardening.sql")),
    (33, include_str!("migrations/033_intake_hardening.sql")),
    (34, include_str!("migrations/034_storage_hardening.sql")),
    (35, include_str!("migrations/035_fleet_scheduling.sql")),
    (36, include_str!("migrations/036_image_prefetch.sql")),
    (37, include_str!("migrations/037_sign_in_return.sql")),
    (38, include_str!("migrations/038_secrets.sql")),
    (39, include_str!("migrations/039_secret_idempotency.sql")),
    (
        40,
        include_str!("migrations/040_secret_delivery_capability.sql"),
    ),
    (41, include_str!("migrations/041_mcp_audience.sql")),
    (
        42,
        include_str!("migrations/042_mcp_client_registration.sql"),
    ),
    (
        43,
        include_str!("migrations/043_oauth_client_lifecycle.sql"),
    ),
    (44, include_str!("migrations/044_secret_hardening.sql")),
    (45, include_str!("migrations/045_web_ui.sql")),
    (46, include_str!("migrations/046_retention.sql")),
    (47, include_str!("migrations/047_s3.sql")),
    (48, include_str!("migrations/048_upgrades.sql")),
    (49, include_str!("migrations/049_reapply_indexes.sql")),
    (50, include_str!("migrations/050_email_identity.sql")),
    (51, include_str!("migrations/051_github_membership.sql")),
    (52, include_str!("migrations/052_setup.sql")),
    (53, include_str!("migrations/053_auto_join.sql")),
    (54, include_str!("migrations/054_job_runtime.sql")),
    (
        55,
        include_str!("migrations/055_session_grant_provenance.sql"),
    ),
    (56, include_str!("migrations/056_github_app.sql")),
    (
        57,
        include_str!("migrations/057_minted_grants_unattributed.sql"),
    ),
    (
        58,
        include_str!("migrations/058_delivery_authentication.sql"),
    ),
    (59, include_str!("migrations/059_link_admission.sql")),
    (60, include_str!("migrations/060_removal_tombstones.sql")),
    (61, include_str!("migrations/061_auto_join_generation.sql")),
    (
        62,
        include_str!("migrations/062_worker_enrollment_policy.sql"),
    ),
    (63, include_str!("migrations/063_host_policy.sql")),
    (
        64,
        include_str!("migrations/064_provenance_actor_put_marks_and_check_head_index.sql"),
    ),
    (65, include_str!("migrations/065_storage_classes.sql")),
    (
        66,
        include_str!("migrations/066_merge_group_deliveries.sql"),
    ),
    (67, include_str!("migrations/067_ai_policy.sql")),
    (68, include_str!("migrations/068_artifact_classes.sql")),
    (69, include_str!("migrations/069_runner_mode.sql")),
    (70, include_str!("migrations/070_storage_thresholds.sql")),
    (71, include_str!("migrations/071_storage_notices.sql")),
    (72, include_str!("migrations/072_run_artifacts.sql")),
    (73, include_str!("migrations/073_oauth_scope_bits.sql")),
    (74, include_str!("migrations/074_runner_provisioning.sql")),
    (75, include_str!("migrations/075_migration_permissions.sql")),
    (76, include_str!("migrations/076_runner_fork_policy.sql")),
    (77, include_str!("migrations/077_migration_switch.sql")),
    (78, include_str!("migrations/078_ai_requests.sql")),
    (79, include_str!("migrations/079_ai_budgets.sql")),
    (80, include_str!("migrations/080_test_outcomes.sql")),
    (
        81,
        include_str!("migrations/081_default_storage_limits.sql"),
    ),
    (82, include_str!("migrations/082_schedules.sql")),
    (83, include_str!("migrations/083_ai_analysis.sql")),
    (84, include_str!("migrations/084_ai_search.sql")),
    (85, include_str!("migrations/085_named_pipelines.sql")),
    (86, include_str!("migrations/086_job_outputs.sql")),
    (87, include_str!("migrations/087_run_sources.sql")),
    (88, include_str!("migrations/088_resource_locks.sql")),
    (89, include_str!("migrations/089_task_result_reuse.sql")),
    (90, include_str!("migrations/090_worker_actions_cache.sql")),
    (91, include_str!("migrations/091_reserved.sql")),
    (92, include_str!("migrations/092_secret_destruction.sql")),
    (93, include_str!("migrations/093_run_feed.sql")),
    (94, include_str!("migrations/094_ui.sql")),
    (95, ""),
    (96, include_str!("migrations/096_sources.sql")),
];

pub const LATEST: u32 = MIGRATIONS[MIGRATIONS.len() - 1].0;

// List a migration only when an older binary can neither break it nor be broken by it.
pub const READABLE_BY: &[(u32, u32)] = &[
    (45, 44),
    (48, 47),
    (49, 48),
    (52, 51),
    (53, 51),
    (57, 56),
    (58, 57),
    (64, 63),
    (65, 64),
    (67, 66),
    (70, 69),
    (77, 76),
    (80, 79),
    (82, 81),
    (83, 82),
    (86, 85),
    // A new column with a default: an older binary reads and writes every other column of `runs` and
    // simply never sets the flag, so the only thing it loses is the ability to ask for a fresh run.
    (89, 88),
    // A new table nothing else references: an older binary never reads it, and a report written by a
    // newer worker is charged by the newer controller's fold alone, so its own totals stay untouched.
    (90, 89),
    // No statement.
    (91, 90),
    // New columns with defaults, which no older statement reads; triggers keep the run's state for an older writer.
    (93, 92),
    // New nullable columns, tables and indexes no older statement names; the triggers keep the run's times for an older writer.
    (94, 93),
    (95, 94),
];

pub fn readable_by(version: u32) -> u32 {
    READABLE_BY
        .iter()
        .find(|(v, _)| *v == version)
        .map_or(version, |(_, r)| *r)
}

pub const READABLE_BY_SINCE: u32 = 48;

// `migrate` skips entries at or below the database version, so a misnumbered entry never applies there.
pub const fn contiguous_from_one(migrations: &[(u32, &str)]) -> bool {
    let mut i = 0;
    while i < migrations.len() {
        if migrations[i].0 as usize != i + 1 {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    contiguous_from_one(MIGRATIONS),
    "MIGRATIONS must be numbered 1..=N in order"
);

#[cfg(test)]
mod tests {
    use super::*;

    /// Migrations from `READABLE_BY_SINCE` on that are deliberately absent from `READABLE_BY`, each with
    /// why an older binary cannot run on the result (docs/compatibility.md has the full entry). A new
    /// migration must be listed in one place or the other.
    const NOT_READABLE: &[(u32, &str)] = &[
        (
            50,
            "older binaries insert users and invitations without the new columns and do not maintain the new tables",
        ),
        (
            51,
            "an older controller would write manual memberships into a GitHub-backed tenant",
        ),
        (
            54,
            "an older binary would place a microVM or Windows job on any worker; it cannot see jobs.runtime",
        ),
        (
            55,
            "older issuance statements do not populate the session provenance the new revocation rules need",
        ),
        (
            56,
            "an older controller does not know the sealed GitHub App credentials, so it could not use or reseal the App registered through the manifest flow",
        ),
        (
            59,
            "an older binary is not offered to keep running on the link-admission tables: it neither maintains the known-source set nor counts refused enrollments, so its admission and audit bounds would not hold",
        ),
        (
            60,
            "an older controller removes members without writing a tombstone, so it would silently reopen the rejoin through domain auto-join, and it does not hold GitHub organization names",
        ),
        (
            61,
            "an older controller rewrites the auto-join rules without raising the generation, so a person it never re-checked would stay behind the rule change",
        ),
        (
            62,
            "an older controller would redeem enrollments without copying the approved host policy, and would report capacity without the ceilings",
        ),
        (
            63,
            "an older controller would write a capacity report without the reported-host columns",
        ),
        (
            66,
            "an older controller re-reads a queued merge-group delivery as failed:unsupported_event and completes a required check the merge queue is waiting on, and it reads no queue branch into provenance",
        ),
        (
            68,
            "an older controller writes artifacts without a class or a charge weight, so the repository quota it enforces would not count what a class weighs, and it cannot decode run spec format 8",
        ),
        (
            69,
            "an older controller re-reads a queued workflow_job delivery as failed:unsupported_event and completes a Sentinel check runner mode never publishes, and it knows neither the tenant's runner switch nor the installation's runner permissions",
        ),
        (
            71,
            "an older controller neither reads nor writes the notice latch, so no threshold crossing is told while it runs and its audit paging fails on event 99",
        ),
        (
            72,
            "an older controller reads every artifact row as a job's, so it neither lists nor serves a run-level or runner-mode artifact, it retires those rows at the sweep without being able to explain them, and its coverage check would take one for a job's declared output",
        ),
        (
            73,
            "an older binary still bounds a stored scope set at the ten bits migration 30 admitted: release 72 cannot store the artifacts:write grant or client cap it can already name, and every earlier release reads such a row as a corrupt scope set and fails the request it authorizes",
        ),
        (
            74,
            "an older controller records runner-mode demand it never places: it can neither generate a JIT configuration, deliver one, nor de-register the runners this one registered, so it leaves them registered and unaccounted while the tenant's switch still reads on, and it never counts the capacity a runner lease holds",
        ),
        (
            75,
            "an older controller records no installation snapshot's migration permissions, so a permission withdrawn on GitHub while it runs leaves the bits a newer controller's write gate reads stale, and it holds no migration switch to turn off",
        ),
        (
            76,
            "an older controller records a fork pull request's job as demand and places a runner for it on any pool the tenant can use, because it reads neither the fork provenance nor the tenant's opt-in; it also cannot see a fork pool, so it would offer that pool's capacity to trusted jobs",
        ),
        (
            78,
            "an older controller serves no AI request route and holds no AI request row, so it would leave the rows a newer controller wrote unclaimed until every one of them timed out, and it neither mints nor revokes the request-scoped delegations those rows name",
        ),
        (
            79,
            "an older controller contacts a provider without reserving anything: it reads no budget, holds no reservation and settles no ledger, so it would spend a tenant's month past the limit a newer one enforced and publish no analysis to the cache its requests read",
        ),
        (
            85,
            "an older controller derives a check's name from the job alone, so on a run of a named pipeline it publishes `sentinel / <job>` and `sentinel / ci` where this one publishes `sentinel / <name> / <job>` and `sentinel / <name>` — a required check the repository protects under the pipeline's name would stay pending while a namespace it does not protect moves; it also cannot decode run spec format 11",
        ),
        (
            81,
            "an older controller holds no sized default per tenant: its unset `tenant_quota_bytes` is 0, which it writes to `storage_defaults` at every start, so one restart of a rolled-back release lifts the limit the upgrade applied to every tenant that states none; it also refuses the explicit unlimited a newer platform administrator can store, and it keeps no default for personal namespaces",
        ),
        (
            84,
            "an older controller claims a log-search request as a failure analysis of its attempt and settles it with an answer to a question it never read: it knows neither the question nor the plan the answer must be built from",
        ),
        (
            87,
            "an older controller cannot decode run spec format 13, so it refuses to serve a run whose pipeline declares a checkout history or an additional checkout, and it holds no source manifest: it could neither say what such a run built nor resolve its recorded revisions on a rerun",
        ),
        (
            88,
            "an older controller never takes a hold on a named external resource, so two jobs it places could run against one staging database, host or device at once; it also cannot decode the failure class `resource_lock` or run spec format 14",
        ),
        (
            92,
            "an older controller revokes a secret version without destroying it, which the new triggers refuse, its key reseal stops at a destroyed one, and it rotates refresh tokens out of the family their replay is recognized by",
        ),
        (
            96,
            "an older controller opens a credential for a GitHub repository's binding, which holds none",
        ),
    ];

    #[test]
    fn every_migration_from_the_readable_by_cutover_is_declared_readable_or_exempt_with_a_reason() {
        let latest = MIGRATIONS.len() as u32;
        let mut seen = std::collections::HashSet::new();
        for &(version, reader) in READABLE_BY {
            assert!(seen.insert(version), "READABLE_BY lists {version} twice");
            assert!(
                version <= latest,
                "READABLE_BY lists unknown migration {version}"
            );
            assert!(
                reader < version,
                "{version} is declared readable by {reader}"
            );
            assert!(reader >= 1, "{version} readable by a nonexistent version");
        }
        for pair in READABLE_BY.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "READABLE_BY must ascend by migration"
            );
        }
        for &(version, reason) in NOT_READABLE {
            assert!(
                !reason.trim().is_empty(),
                "exemption for {version} needs a reason"
            );
            assert!(
                !seen.contains(&version),
                "{version} is both declared readable and exempt"
            );
        }
        for version in READABLE_BY_SINCE..=latest {
            let declared = seen.contains(&version);
            let exempt = NOT_READABLE.iter().any(|&(v, _)| v == version);
            assert!(
                declared ^ exempt,
                "migration {version} must be in READABLE_BY or NOT_READABLE (declared {declared}, exempt {exempt})"
            );
        }
        for &(version, _) in NOT_READABLE {
            assert!(
                (READABLE_BY_SINCE..=latest).contains(&version),
                "exemption {version} is outside the range that needs one"
            );
        }
        assert_eq!(readable_by(latest + 1), latest + 1);
    }

    #[test]
    fn migration_versions_are_strictly_ascending_and_contiguous_from_one() {
        assert!(!MIGRATIONS.is_empty());
        assert!(contiguous_from_one(MIGRATIONS));
        for pair in MIGRATIONS.windows(2) {
            assert_eq!(pair[1].0, pair[0].0 + 1, "after {}", pair[0].0);
        }
        assert!(contiguous_from_one(&[]));
        assert!(contiguous_from_one(&[(1, ""), (2, "")]));
        for bad in [
            &[(2, "")][..],
            &[(1, ""), (3, "")],
            &[(1, ""), (1, "")],
            &[(2, ""), (1, "")],
            &[(1, ""), (2, ""), (2, "")],
        ] {
            assert!(
                !contiguous_from_one(bad),
                "{:?}",
                bad.iter().map(|m| m.0).collect::<Vec<_>>()
            );
        }
    }
}
