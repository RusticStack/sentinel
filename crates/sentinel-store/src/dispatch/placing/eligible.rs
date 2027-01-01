//! What a job asks of a worker and of the moment, as the parts of SQL that several statements share.

use sentinel_core::JobState;

use crate::codec::TERMINAL_BASE;

/// Whether the worker runs the job in a microVM: `capacity::in_microvm` is the same rule.
macro_rules! in_microvm_sql {
    () => {
        "CASE WHEN j.runtime & 896 = 0 THEN :worker_runtime & 8192 ELSE j.runtime & 256 END <> 0"
    };
}

/// What a VM of the job is counted with beside what the job asked for: `capacity::system_bytes` is the same rule.
macro_rules! system_sql {
    () => {
        "(j.runtime & 2048 <> 0) * 872415232"
    };
}

/// What a worker must have to run a job, labels included. Filtered after the page limit instead, a page of jobs it cannot
/// run would hide one it can.
macro_rules! eligible_sql {
    () => {
        concat!(
            "j.state_code = 1 AND j.cancel_requested = 0
           AND j.image_digest IS NOT NULL AND j.image_platform IS NOT NULL
           AND (j.arch IS NULL OR j.arch = :arch)
           AND j.cpu_millis <= :cpu
           AND j.memory_bytes <= CASE WHEN ",
            in_microvm_sql!(),
            " THEN :vm_memory - ",
            system_sql!(),
            " ELSE :memory END
           AND (j.disk_bytes = 0 OR j.disk_bytes <= :disk)
           AND (j.labels = X'' OR sentinel_labels_subset(j.labels, :labels))
           AND (CASE WHEN j.runtime = 0 THEN (:worker_runtime & 1024) <> 0
                ELSE (:worker_runtime & j.runtime) = j.runtime END)"
        )
    };
}

const _: () = assert!(
    sentinel_protocol::negotiate::Capabilities::OS_LINUX.0 == 1024,
    "eligible_sql hardcodes OS_LINUX; runtime_fits is the same rule"
);
const _: () = {
    use sentinel_protocol::negotiate::Capabilities as C;
    assert!(
        C::ISOLATION_MICROVM.0 == 256
            && C::ISOLATION_CONTAINER.0 | C::ISOLATION_MICROVM.0 | C::ISOLATION_NATIVE.0 == 896
            && C::MICROVM_DEFAULT.0 == 8192,
        "eligible_sql hardcodes the isolations; capacity::in_microvm is the same rule"
    );
    assert!(
        C::OS_WINDOWS.0 == 2048 && sentinel_protocol::microvm::WINDOWS == 872_415_232,
        "system_sql hardcodes both; capacity::system_bytes is the same rule"
    );
};

/// A group is free when no other run has a job on a worker and no older run has a live one. Runs are ordered by
/// `(created_ms, id)`, a total order, so two queued runs never wait for each other. What stands behind a question nobody
/// has answered holds nothing.
macro_rules! group_free_sql {
    () => {
        "(j.concurrency_group IS NULL OR NOT EXISTS (
             SELECT 1 FROM jobs o JOIN runs ro ON ro.id = o.run_id
             WHERE o.tenant_id = j.tenant_id AND o.repo_id = j.repo_id
               AND o.concurrency_group = j.concurrency_group
               AND o.run_id <> j.run_id AND o.state_code < 16
               AND (o.state_code <> 0 OR NOT EXISTS (
                    SELECT 1 FROM jobs w WHERE w.run_id = o.run_id AND w.approval = 2))
               AND (o.state_code >= 2
                    OR (ro.created_ms, ro.id)
                       < (SELECT r.created_ms, r.id FROM runs r WHERE r.id = j.run_id))))"
    };
}

/// A job that declares an external resource needs every one of them free, and a held row is free the
/// moment the attempt that took it ends (see `crate::locks`). The guard makes a job that
/// declares none cost one integer compare instead of a probe of two tables.
macro_rules! locks_free_sql {
    () => {
        "(j.locks = 0 OR NOT EXISTS (
             SELECT 1 FROM job_locks l
             JOIN resource_locks r ON r.tenant_id = l.tenant_id AND r.name = l.name
             JOIN attempts a ON a.id = r.attempt_id
             WHERE l.job_id = j.id AND r.job_id <> j.id
               AND a.released_ms IS NULL))"
    };
}

/// A job that was lost rests, and leaves the worker that lost it to others for a while longer.
macro_rules! rested_sql {
    () => {
        "(j.lost_reruns = 0
              OR j.queued_ms + :lost_pause * j.lost_reruns * j.lost_reruns
                 + CASE WHEN j.lost_worker IS :worker THEN :lost_elsewhere ELSE 0 END <= :now)"
    };
}

macro_rules! pool_access_sql {
    () => {
        "JOIN tenants t ON t.id = j.tenant_id AND t.active = 1
         JOIN pools p ON p.id = :pool
         LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = j.tenant_id"
    };
}

const _: () = assert!(
    TERMINAL_BASE == 16,
    "group_free_sql hardcodes TERMINAL_BASE"
);
const _: () = assert!(
    crate::codec::encode_state(JobState::Leased) == 2,
    "group_free_sql hardcodes the first worker-owned state"
);

pub(in crate::dispatch) use group_free_sql;
pub(super) use {
    eligible_sql, in_microvm_sql, locks_free_sql, pool_access_sql, rested_sql, system_sql,
};
