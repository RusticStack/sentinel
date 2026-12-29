//! A job that waits until a person lets it go on. It stays blocked meanwhile: no worker, no lock and no place in its
//! concurrency group, and nothing looks at it but the sweep that ends it once its time is over.
//!
//! `jobs.approval` says how it stands, and the row in `approvals` holds the question and the last answer.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    Actor, Event, JobId, JobState, RepoId, RunId, TenantId, UnixMillis, UserId,
    auth::{Permissions, Principal},
};
use sentinel_pipeline::schema::{Approval, Approvers};

use crate::{
    Error, Result,
    auth::{repo_query, repo_scope},
    dispatch, jobs,
    sweep::{self, Swept},
};

/// The longest reason a person can give.
pub const MAX_REASON_CHARS: usize = 500;

/// How a job with a question stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Standing {
    /// Its turn has not come, or it ended before anybody answered.
    Unasked = 1,
    Waiting = 2,
    Approved = 3,
    Refused = 4,
    /// Nobody answered in time.
    Expired = 5,
}

impl Standing {
    /// `None` for a job that asks nothing.
    pub(crate) fn decode(code: i64) -> Result<Option<Self>> {
        Ok(Some(match code {
            0 => return Ok(None),
            1 => Self::Unasked,
            2 => Self::Waiting,
            3 => Self::Approved,
            4 => Self::Refused,
            5 => Self::Expired,
            _ => return Err(Error::Corrupt("jobs.approval")),
        }))
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unasked => "unasked",
            Self::Waiting => "waiting",
            Self::Approved => "approved",
            Self::Refused => "refused",
            Self::Expired => "expired",
        }
    }
}

pub(crate) fn declare(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    approval: &Approval,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO approvals(job_id, tenant_id, ask, by_admins, not_author, wait_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        job.as_bytes(),
        tenant.as_bytes(),
        approval.ask,
        approval.by == Approvers::Admins,
        approval.not_author,
        i64::try_from(approval.timeout_secs)
            .map_err(|_| Error::InvalidInput("approval timeout"))?
            .saturating_mul(1000),
    ])?;
    stand(tx, tenant, job, Standing::Unasked)
}

fn stand(tx: &Transaction<'_>, tenant: TenantId, job: JobId, standing: Standing) -> Result<()> {
    tx.prepare_cached("UPDATE jobs SET approval = ?3 WHERE id = ?1 AND tenant_id = ?2")?
        .execute(params![job.as_bytes(), tenant.as_bytes(), standing as u8])?;
    Ok(())
}

/// Lets a blocked job whose turn has come go on, or asks first. Blocked is what it stays while nobody has answered.
pub(crate) fn proceed(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    now: UnixMillis,
) -> Result<JobState> {
    let row = jobs::get_job(tx, tenant, job)?;
    match row.approval {
        Some(Standing::Waiting) => return Ok(JobState::Blocked),
        None | Some(Standing::Approved) => {
            return jobs::transition_from(
                tx,
                tenant,
                job,
                &row,
                Actor::Controller,
                Event::DependenciesSatisfied,
                now,
            );
        }
        Some(Standing::Unasked | Standing::Refused | Standing::Expired) => {}
    }
    let asked = tx
        .prepare_cached(
            "UPDATE approvals SET asked_ms = ?3, due_ms = ?3 + wait_ms,
                user_id = NULL, answered_ms = NULL, reason = NULL
             WHERE job_id = ?1 AND tenant_id = ?2",
        )?
        .execute(params![job.as_bytes(), tenant.as_bytes(), now.0])?;
    if asked != 1 {
        return Err(Error::Corrupt("approvals"));
    }
    // From here on its length is that of somebody's answer.
    tx.prepare_cached(
        "UPDATE runs SET held = 1, usual_ms = NULL
         WHERE id = (SELECT run_id FROM jobs WHERE id = ?1) AND tenant_id = ?2 AND held = 0",
    )?
    .execute(params![job.as_bytes(), tenant.as_bytes()])?;
    stand(tx, tenant, job, Standing::Waiting)?;
    crate::checks::record_job(tx, tenant, job, now)?;
    Ok(JobState::Blocked)
}

/// The job ended, or is to run again, so the question is no longer open.
pub(crate) fn withdraw(tx: &Transaction<'_>, tenant: TenantId, job: JobId) -> Result<()> {
    tx.prepare_cached("UPDATE approvals SET due_ms = NULL WHERE job_id = ?1 AND tenant_id = ?2")?
        .execute(params![job.as_bytes(), tenant.as_bytes()])?;
    stand(tx, tenant, job, Standing::Unasked)
}

/// Whether the reader is not known to have caused the run. Who cannot be told from its author counts as the author: an
/// account without a GitHub identity for a run GitHub reported, and anybody for a push that polling found. Needs `j` and
/// `u`.
macro_rules! not_the_author {
    () => {
        "EXISTS(SELECT 1 FROM run_provenance p WHERE p.run_id = j.run_id
            AND p.actor_user_id IS NOT u.id
            AND CASE
                WHEN p.sender_id IS NOT NULL THEN
                    EXISTS(SELECT 1 FROM external_identities i WHERE i.user_id = u.id AND i.provider = 'github')
                    AND NOT EXISTS(SELECT 1 FROM external_identities i WHERE i.user_id = u.id
                        AND i.provider = 'github' AND i.subject = CAST(p.sender_id AS TEXT))
                ELSE p.actor_user_id IS NOT NULL OR p.trigger = 'schedule' END)"
    };
}

const STANDING_SQL: &str = concat!(repo_query!(
    "r.tenant_id, j.approval, u.kind = 0, a.by_admins = 0 OR m.role = 3, a.not_author = 0",
    "JOIN jobs j ON j.repo_id = r.id AND j.tenant_id = r.tenant_id JOIN approvals a ON a.job_id = j.id",
    "AND j.id = ?5"
),);
const STRANGER_SQL: &str = concat!(
    "SELECT ",
    not_the_author!(),
    " FROM jobs j JOIN users u ON u.id = ?2 WHERE j.id = ?1"
);

/// Why somebody who may run the repository's jobs cannot answer this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denied {
    /// A service account is not a person.
    NotAPerson,
    NotAnAdmin,
    /// The run is their own, or it cannot be told that it is not.
    Author,
    /// Answered, ended or not asked yet.
    NotWaiting,
}

impl Denied {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAPerson => "not_a_person",
            Self::NotAnAdmin => "not_an_admin",
            Self::Author => "author",
            Self::NotWaiting => "not_waiting",
        }
    }
}

/// Whether `principal` may answer the job's question now. `NotFound` for a job that asks none, and for whoever may not
/// run the repository's jobs.
fn may_answer(
    conn: &Connection,
    principal: Principal,
    job: JobId,
) -> Result<(TenantId, std::result::Result<(), Denied>)> {
    repo_scope(principal, Permissions::RUN)?;
    let (tenant, standing, person, role, anybody): ([u8; 16], i64, bool, bool, bool) = conn
        .prepare_cached(STANDING_SQL)?
        .query_row(
            params![
                principal.user.as_bytes(),
                Permissions::RUN.bits(),
                principal.tenant.as_ref().map(TenantId::as_bytes),
                principal.repo.as_ref().map(RepoId::as_bytes),
                job.as_bytes()
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
    let stranger = || -> Result<bool> {
        Ok(conn
            .prepare_cached(STRANGER_SQL)?
            .query_row(params![job.as_bytes(), principal.user.as_bytes()], |r| {
                r.get(0)
            })?)
    };
    let denied = if !person {
        Some(Denied::NotAPerson)
    } else if !role {
        Some(Denied::NotAnAdmin)
    } else if !anybody && !stranger()? {
        Some(Denied::Author)
    } else if Standing::decode(standing)? != Some(Standing::Waiting) {
        Some(Denied::NotWaiting)
    } else {
        None
    };
    Ok((tenant, denied.map_or(Ok(()), Err)))
}

/// Records the answer of a person and what follows from it: the job is queued, or ends canceled. A refused job can be run
/// again, which asks again.
pub fn answer(
    tx: &Transaction<'_>,
    principal: Principal,
    job: JobId,
    approve: bool,
    reason: Option<&str>,
    now: UnixMillis,
) -> Result<std::result::Result<(TenantId, JobState), Denied>> {
    let reason = reason.map(str::trim).filter(|text| !text.is_empty());
    if reason.is_some_and(|text| text.chars().count() > MAX_REASON_CHARS) {
        return Err(Error::InvalidInput("reason"));
    }
    let (tenant, may) = may_answer(tx, principal, job)?;
    if let Err(denied) = may {
        return Ok(Err(denied));
    }
    close(tx, tenant, job, Some(principal.user), reason, now)?;
    let standing = if approve {
        Standing::Approved
    } else {
        Standing::Refused
    };
    stand(tx, tenant, job, standing)?;
    if !approve {
        cancel(tx, tenant, job, now)?;
    }
    // Decides again whether its turn has come: a job before it may have been run again since it asked.
    dispatch::release_after(tx, tenant, job, now)?;
    Ok(Ok((tenant, jobs::get_job(tx, tenant, job)?.state)))
}

fn close(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    by: Option<UserId>,
    reason: Option<&str>,
    now: UnixMillis,
) -> Result<()> {
    tx.prepare_cached(
        "UPDATE approvals SET due_ms = NULL, user_id = ?3, answered_ms = ?4, reason = ?5
         WHERE job_id = ?1 AND tenant_id = ?2",
    )?
    .execute(params![
        job.as_bytes(),
        tenant.as_bytes(),
        by.as_ref().map(UserId::as_bytes),
        now.0,
        reason
    ])?;
    Ok(())
}

fn cancel(tx: &Transaction<'_>, tenant: TenantId, job: JobId, now: UnixMillis) -> Result<()> {
    jobs::transition(
        tx,
        tenant,
        job,
        Actor::Controller,
        Event::CancelBeforeStart,
        now,
    )?;
    Ok(())
}

const DUE_SQL: &str =
    "SELECT tenant_id, job_id FROM approvals WHERE due_ms <= ?1 ORDER BY due_ms LIMIT ?2";

/// Whether [`sweep_due`] would find anything, so that a pass over nothing does not write.
pub fn any_due(conn: &Connection, now: UnixMillis) -> Result<bool> {
    Ok(conn
        .prepare_cached(DUE_SQL)?
        .query_row(params![now.0, 1], |_| Ok(()))
        .optional()?
        .is_some())
}

/// Ends the jobs nobody answered in time.
pub fn sweep_due(tx: &Transaction<'_>, now: UnixMillis) -> Result<Swept> {
    let rows: Vec<([u8; 16], [u8; 16])> = tx
        .prepare_cached(DUE_SQL)?
        .query_map(params![now.0, dispatch::SWEEP_BATCH as i64], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    sweep::each(tx, rows, |(tenant, job)| {
        let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
        let job = JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?;
        close(tx, tenant, job, None, None, now)?;
        stand(tx, tenant, job, Standing::Expired)?;
        cancel(tx, tenant, job, now)?;
        dispatch::release_after(tx, tenant, job, now)?;
        Ok(true)
    })
}

/// The question of a job and how it stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub ask: String,
    pub standing: Standing,
    pub by_admins: bool,
    pub not_author: bool,
    pub asked: Option<UnixMillis>,
    /// While it waits: when it ends by itself.
    pub due: Option<UnixMillis>,
    pub answered: Option<UnixMillis>,
    pub answered_by: Option<crate::provenance::RunActor>,
    pub reason: Option<String>,
}

pub(crate) fn question(
    conn: &Connection,
    tenant: TenantId,
    job: JobId,
    standing: Standing,
) -> Result<Question> {
    let (mut question, user, name): (Question, Option<[u8; 16]>, Option<String>) = conn
        .prepare_cached(
            "SELECT a.ask, a.by_admins, a.not_author, a.asked_ms, a.due_ms, a.answered_ms, a.reason,
                    a.user_id, u.display_name
             FROM approvals a
             LEFT JOIN memberships m ON m.tenant_id = a.tenant_id AND m.user_id = a.user_id
             LEFT JOIN users u ON u.id = m.user_id
             WHERE a.job_id = ?1 AND a.tenant_id = ?2",
        )?
        .query_row(params![job.as_bytes(), tenant.as_bytes()], |r| {
            let ms = |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<i64>>(i)?.map(UnixMillis));
            Ok((
                Question {
                    ask: r.get(0)?,
                    standing,
                    by_admins: r.get(1)?,
                    not_author: r.get(2)?,
                    asked: ms(3)?,
                    due: ms(4)?,
                    answered: ms(5)?,
                    answered_by: None,
                    reason: r.get(6)?,
                },
                r.get(7)?,
                r.get(8)?,
            ))
        })
        .optional()?
        .ok_or(Error::Corrupt("approvals"))?;
    question.answered_by = user
        .map(|user| {
            Ok::<_, Error>(crate::provenance::RunActor {
                user: UserId::from_bytes(user).map_err(|_| Error::Corrupt("user_id"))?,
                display_name: name,
            })
        })
        .transpose()?;
    Ok(question)
}

/// A question the reader may answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub job: JobId,
    pub job_name: String,
    pub run: RunId,
    pub number: i64,
    pub tenant: String,
    pub repository: String,
    pub ask: String,
    pub asked: UnixMillis,
    pub due: UnixMillis,
}

const OPEN_SQL: &str = concat!(
    repo_query!(
        "j.id, j.name, j.run_id, ru.number, t.slug, r.name, a.ask, a.asked_ms, a.due_ms",
        "JOIN jobs j INDEXED BY jobs_to_approve ON j.tenant_id = r.tenant_id AND j.repo_id = r.id AND j.approval = 2
         JOIN approvals a ON a.job_id = j.id
         JOIN runs ru ON ru.id = j.run_id",
        "AND u.kind = 0 AND (?6 IS NULL OR j.run_id = ?6) AND (a.by_admins = 0 OR m.role = 3) AND (a.not_author = 0 OR "
    ),
    not_the_author!(),
    ") ORDER BY a.asked_ms, j.id LIMIT ?5"
);

/// What waits for an answer the reader may give, of one run or of all, the oldest first.
pub fn open_to(
    conn: &Connection,
    principal: Principal,
    run: Option<RunId>,
    limit: u16,
) -> Result<Vec<Open>> {
    if repo_scope(principal, Permissions::RUN).is_err() {
        return Ok(Vec::new());
    }
    conn.prepare_cached(OPEN_SQL)?
        .query_map(
            params![
                principal.user.as_bytes(),
                Permissions::RUN.bits(),
                principal.tenant.as_ref().map(TenantId::as_bytes),
                principal.repo.as_ref().map(RepoId::as_bytes),
                limit,
                run.as_ref().map(RunId::as_bytes)
            ],
            |r| {
                Ok((
                    r.get::<_, [u8; 16]>(0)?,
                    r.get::<_, [u8; 16]>(2)?,
                    Open {
                        job: JobId::new(),
                        job_name: r.get(1)?,
                        run: RunId::new(),
                        number: r.get(3)?,
                        tenant: r.get(4)?,
                        repository: r.get(5)?,
                        ask: r.get(6)?,
                        asked: UnixMillis(r.get(7)?),
                        due: UnixMillis(r.get(8)?),
                    },
                ))
            },
        )?
        .map(|row| {
            let (job, run, open) = row?;
            Ok(Open {
                job: JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?,
                run: RunId::from_bytes(run).map_err(|_| Error::Corrupt("run_id"))?,
                ..open
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(sql: &str) -> Vec<String> {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let unbound = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
        stmt.query_map(rusqlite::params_from_iter(unbound), |r| r.get(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    }

    #[test]
    fn questions_are_found_without_reading_other_jobs() {
        let due = plan(DUE_SQL);
        assert!(due.iter().all(|p| p.contains("approvals_due")), "{due:?}");
        let open = plan(OPEN_SQL);
        assert!(
            open.iter().any(|p| p.contains("jobs_to_approve"))
                && !open.iter().any(|p| p.starts_with("SCAN")),
            "{open:?}"
        );
    }
}
