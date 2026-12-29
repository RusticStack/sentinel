use std::collections::HashSet;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::secret::{Digest, Secret};
use sentinel_core::{PoolId, TokenId, UnixMillis, UserId, WorkerId};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};

use crate::{
    Error, Result,
    auth::Authority,
    local_auth::{About, Event, audit, audit_about},
};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
pub const DEFAULT_ENROLLMENT_MS: i64 = 60 * 60 * 1000;
pub const MAX_ENROLLMENT_MS: i64 = DAY_MS;
pub const SEEN_RECORD_INTERVAL_MS: i64 = 60 * 1000;

/// How long after a redemption the same machine may present the same secret again and be told the
/// same answer: the response to the first call can be lost on the way back, and the machine retries
/// with the identity it already holds. Any other presentation of a spent secret is refused.
pub const REPLAY_WINDOW_MS: i64 = 10 * 60 * 1000;

/// Operator priority bounds: higher is preferred, zero is neutral.
pub const PRIORITY_MIN: i32 = -100;
pub const PRIORITY_MAX: i32 = 100;

/// What the controller approves for a host: ceilings below the host's own report and an operator
/// priority. A worker never states these; they are written at enrollment or by `set_policy`.
/// `None` means the host's report is the only limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostPolicy {
    pub cpu_millis: Option<i64>,
    pub memory_bytes: Option<i64>,
    pub disk_bytes: Option<i64>,
    pub priority: i32,
}

impl HostPolicy {
    fn validate(&self) -> Result<()> {
        let positive = |value: Option<i64>| value.is_none_or(|v| v > 0);
        if !positive(self.cpu_millis) || !positive(self.memory_bytes) || !positive(self.disk_bytes)
        {
            return Err(Error::InvalidInput("host ceiling"));
        }
        if !(PRIORITY_MIN..=PRIORITY_MAX).contains(&self.priority) {
            return Err(Error::InvalidInput("host priority"));
        }
        Ok(())
    }

    /// A reported size under the ceilings. An unreported disk (zero) becomes the disk ceiling: an
    /// approved limit is a real limit even for a worker that never measured its own.
    pub fn clamp(&self, cpu_millis: i64, memory_bytes: i64, disk_bytes: i64) -> (i64, i64, i64) {
        let cpu = self.cpu_millis.map_or(cpu_millis, |c| cpu_millis.min(c));
        let memory = self
            .memory_bytes
            .map_or(memory_bytes, |m| memory_bytes.min(m));
        let disk = match self.disk_bytes {
            None => disk_bytes,
            Some(d) if disk_bytes == 0 => d,
            Some(d) => disk_bytes.min(d),
        };
        (cpu, memory, disk)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Worker {
    pub id: WorkerId,
    pub pool: PoolId,
    pub fingerprint: Digest,
    pub name: String,
    pub negotiated: Negotiated,
    pub enrolled: UnixMillis,
    pub last_seen: Option<UnixMillis>,
    pub software: Option<String>,
    pub policy: HostPolicy,
    pub uninstall_requested: Option<UnixMillis>,
    pub exposed: bool,
}

pub struct Enrollment {
    pub id: TokenId,
    pub secret: Secret,
    pub pool: PoolId,
    pub expires: UnixMillis,
    pub policy: HostPolicy,
}

/// The terms an administrator chooses for one enrollment.
#[derive(Clone, Copy, Debug)]
pub struct EnrollmentTerms {
    pub pool: PoolId,
    pub lifetime_ms: i64,
    pub policy: HostPolicy,
    /// Other people can get root on the machine; see [`set_exposed`].
    pub exposed: bool,
}

pub fn issue_enrollment(
    tx: &Transaction<'_>,
    authority: Authority,
    pool: PoolId,
    lifetime_ms: i64,
    now: UnixMillis,
) -> Result<Enrollment> {
    issue_enrollment_with(
        tx,
        authority,
        EnrollmentTerms {
            pool,
            lifetime_ms,
            policy: HostPolicy::default(),
            exposed: false,
        },
        now,
    )
}

pub fn issue_enrollment_with(
    tx: &Transaction<'_>,
    authority: Authority,
    terms: EnrollmentTerms,
    now: UnixMillis,
) -> Result<Enrollment> {
    authority.require_platform(tx)?;
    let EnrollmentTerms {
        pool,
        lifetime_ms,
        policy,
        exposed,
    } = terms;
    if !(1..=MAX_ENROLLMENT_MS).contains(&lifetime_ms) {
        return Err(Error::InvalidInput("enrollment lifetime"));
    }
    policy.validate()?;
    let known: bool = tx
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM pools WHERE id = ?1)")?
        .query_row([pool.as_bytes()], |r| r.get(0))?;
    if !known {
        return Err(Error::NotFound);
    }
    let id = TokenId::new();
    let secret = Secret::generate();
    let expires = UnixMillis(now.0.saturating_add(lifetime_ms));
    tx.prepare_cached("INSERT INTO worker_enrollments(token_digest, id, pool_id, created_by, created_ms, expires_ms,
                cpu_ceiling_millis, memory_ceiling_bytes, disk_ceiling_bytes, priority, exposed)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)")?.execute(
        params![
            secret.digest().0,
            id.as_bytes(),
            pool.as_bytes(),
            authority.actor().as_ref().map(UserId::as_bytes),
            now.0,
            expires.0,
            policy.cpu_millis,
            policy.memory_bytes,
            policy.disk_bytes,
            policy.priority,
            exposed
        ],
    )?;
    audit_about(
        tx,
        Event::WorkerEnrollmentIssued,
        authority.actor(),
        About::Pool(pool),
        authority.host_local(),
        None,
    )?;
    Ok(Enrollment {
        id,
        secret,
        pool,
        expires,
        policy,
    })
}

pub fn revoke_enrollment(
    tx: &Transaction<'_>,
    authority: Authority,
    id: TokenId,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    let changed = tx
        .prepare_cached(
            "UPDATE worker_enrollments SET revoked_ms = ?2
         WHERE id = ?1 AND revoked_ms IS NULL AND redeemed_ms IS NULL",
        )?
        .execute(params![id.as_bytes(), now.0])?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    audit(
        tx,
        Event::WorkerEnrollmentRevoked,
        authority.actor(),
        None,
        authority.host_local(),
        Some(&id.to_string()),
    )
}

/// Where an enrollment stands. `Expired` is derived from the clock; the others are stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentState {
    Pending,
    Redeemed,
    Revoked,
    Expired,
}

/// An enrollment as an administrator sees it: the terms, never the secret (only its digest is stored).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnrollmentStatus {
    pub id: TokenId,
    pub pool: PoolId,
    pub created: UnixMillis,
    pub expires: UnixMillis,
    pub policy: HostPolicy,
    pub state: EnrollmentState,
    /// The worker that redeemed it.
    pub worker: Option<WorkerId>,
}

fn enrollment_status_of(
    conn: &Connection,
    id: TokenId,
    now: UnixMillis,
) -> Result<EnrollmentStatus> {
    let (pool, created, expires, redeemed, revoked, policy, worker) = conn
        .prepare_cached(
            "SELECT pool_id, created_ms, expires_ms, redeemed_ms, revoked_ms,
                    cpu_ceiling_millis, memory_ceiling_bytes, disk_ceiling_bytes, priority,
                    redeemed_worker
             FROM worker_enrollments WHERE id = ?1",
        )?
        .query_row([id.as_bytes()], |r| {
            Ok((
                r.get::<_, PoolBytes>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, Option<i64>>(4)?,
                HostPolicy {
                    cpu_millis: r.get(5)?,
                    memory_bytes: r.get(6)?,
                    disk_bytes: r.get(7)?,
                    priority: r.get(8)?,
                },
                r.get::<_, Option<[u8; 16]>>(9)?,
            ))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    let state = if revoked.is_some() {
        EnrollmentState::Revoked
    } else if redeemed.is_some() {
        EnrollmentState::Redeemed
    } else if expires <= now.0 {
        EnrollmentState::Expired
    } else {
        EnrollmentState::Pending
    };
    Ok(EnrollmentStatus {
        id,
        pool: PoolId::from_bytes(pool).map_err(|_| Error::Corrupt("pool id"))?,
        created: UnixMillis(created),
        expires: UnixMillis(expires),
        policy,
        state,
        worker: worker
            .map(WorkerId::from_bytes)
            .transpose()
            .map_err(|_| Error::Corrupt("worker id"))?,
    })
}

/// Read one enrollment's terms and state (platform administration only).
pub fn enrollment_status(
    conn: &Connection,
    authority: Authority,
    id: TokenId,
    now: UnixMillis,
) -> Result<EnrollmentStatus> {
    authority.require_platform(conn)?;
    enrollment_status_of(conn, id, now)
}

/// The most enrollments one listing returns.
pub const ENROLLMENT_PAGE_MAX: u16 = 200;

/// Worker enrollments newest first, optionally for one pool, with the terms and state but never the
/// secret (only its digest is stored). `before` is the `created` time of the last row of the
/// previous page (platform administration only).
pub fn list_enrollments(
    conn: &Connection,
    authority: Authority,
    pool: Option<PoolId>,
    before: Option<UnixMillis>,
    limit: u16,
    now: UnixMillis,
) -> Result<Vec<EnrollmentStatus>> {
    authority.require_platform(conn)?;
    let limit = i64::from(limit.clamp(1, ENROLLMENT_PAGE_MAX));
    let mut stmt = conn.prepare_cached(
        "SELECT id FROM worker_enrollments
         WHERE (?1 IS NULL OR pool_id = ?1) AND (?2 IS NULL OR created_ms < ?2)
         ORDER BY created_ms DESC, id DESC LIMIT ?3",
    )?;
    let ids = stmt
        .query_map(
            params![
                pool.map(|p| p.as_bytes().to_vec()),
                before.map(|t| t.0),
                limit
            ],
            |r| r.get::<_, PoolBytes>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ids.into_iter()
        .map(|bytes| {
            let id = TokenId::from_bytes(bytes).map_err(|_| Error::Corrupt("enrollment id"))?;
            enrollment_status_of(conn, id, now)
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct Presentation<'a> {
    pub worker: WorkerId,
    pub fingerprint: Digest,
    pub name: &'a str,
    pub negotiated: Negotiated,
}

pub fn enroll(
    tx: &Transaction<'_>,
    presented: &Secret,
    presentation: Presentation<'_>,
    now: UnixMillis,
) -> Result<Worker> {
    redeem(tx, presented, presentation, now, UNATTRIBUTED)?.ok_or(Error::NotFound)
}

/// Who a refused enrollment is charged to: a hash of the source key, or `UNATTRIBUTED`.
pub type Peer = [u8; 16];
pub const UNATTRIBUTED: Peer = [0; 16];

/// Refusals are counted per hour; past these caps an attempt is counted but writes no audit row.
pub const REFUSAL_WINDOW_MS: i64 = 60 * 60 * 1000;
pub const REFUSAL_ROWS_PER_PEER: i64 = 5;
pub const REFUSAL_ROWS_PER_WINDOW: i64 = 50;
pub const REFUSAL_PEERS_PER_WINDOW: i64 = 64;
const REFUSAL_KEEP_MS: i64 = 7 * DAY_MS;

/// A pending enrollment's identifier and expiry, if `presented` would redeem right now. A read that spends nothing.
pub fn redeemable(
    conn: &Connection,
    presented: &Secret,
    now: UnixMillis,
) -> Result<Option<(TokenId, UnixMillis)>> {
    let found: Option<([u8; 16], i64)> = conn
        .prepare_cached(
            "SELECT id, expires_ms FROM worker_enrollments
             WHERE token_digest = ?1 AND redeemed_ms IS NULL AND revoked_ms IS NULL
               AND expires_ms > ?2",
        )?
        .query_row(params![presented.digest().0, now.0], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    found
        .map(|(id, expires)| {
            let id = TokenId::from_bytes(id).map_err(|_| Error::Corrupt("enrollment id"))?;
            Ok((id, UnixMillis(expires)))
        })
        .transpose()
}

/// Redeems an enrollment for a machine that states its own identity: one transaction binds the TLS fingerprint to
/// the pool and spends the secret. A fingerprint or worker identifier that already belongs to a worker, revoked
/// ones included, is `Conflict` and leaves the enrollment unspent for the real machine.
///
/// A spent secret presented again within `REPLAY_WINDOW_MS` by the same worker identifier and fingerprint is
/// answered with the worker it already created and changes nothing.
///
/// Refusal is `Ok(None)`, not an error, which would roll back the audit row a committing caller must keep. It is
/// charged to `peer`, so one peer's guesses cannot use up the audit budget (see `record_refusal`).
pub fn redeem(
    tx: &Transaction<'_>,
    presented: &Secret,
    presentation: Presentation<'_>,
    now: UnixMillis,
    peer: Peer,
) -> Result<Option<Worker>> {
    if presentation.name.is_empty()
        || presentation.name.len() > 128
        || presentation.name.chars().any(char::is_control)
    {
        return Err(Error::InvalidInput("worker name"));
    }
    let digest = presented.digest();
    let terms: Option<(PoolBytes, HostPolicy, Option<i64>, bool)> = tx
        .prepare_cached(
            "SELECT pool_id, cpu_ceiling_millis, memory_ceiling_bytes, disk_ceiling_bytes,
                    priority, redeemed_ms, exposed
             FROM worker_enrollments
             WHERE token_digest = ?1 AND revoked_ms IS NULL
               AND (redeemed_ms IS NOT NULL OR expires_ms > ?2)",
        )?
        .query_row(params![digest.0, now.0], |r| {
            Ok((
                r.get(0)?,
                HostPolicy {
                    cpu_millis: r.get(1)?,
                    memory_bytes: r.get(2)?,
                    disk_bytes: r.get(3)?,
                    priority: r.get(4)?,
                },
                r.get(5)?,
                r.get(6)?,
            ))
        })
        .optional()?;
    let (pool, policy, exposed) = match terms {
        Some((pool, policy, None, exposed)) => (pool, policy, exposed),
        Some((_, _, Some(redeemed), _))
            if now.0.saturating_sub(redeemed) <= REPLAY_WINDOW_MS
                && let Ok(worker) = authenticate(tx, &presentation.fingerprint)
                && worker.id == presentation.worker
                && worker.uninstall_requested.is_none() =>
        {
            return Ok(Some(worker));
        }
        _ => {
            record_refusal(tx, peer, now)?;
            return Ok(None);
        }
    };
    let pool = PoolId::from_bytes(pool).map_err(|_| Error::Corrupt("pool id"))?;
    let inserted = tx.prepare_cached("INSERT INTO workers(id, pool_id, fingerprint, name, arch, capabilities, protocol, enrolled_ms,
                cpu_ceiling_millis, memory_ceiling_bytes, disk_ceiling_bytes, priority, exposed)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)")?.execute(
        params![
            presentation.worker.as_bytes(),
            pool.as_bytes(),
            presentation.fingerprint.0,
            presentation.name,
            arch_name(presentation.negotiated.arch),
            presentation.negotiated.capabilities.0 as i64,
            i64::from(presentation.negotiated.protocol.0),
            now.0,
            policy.cpu_millis,
            policy.memory_bytes,
            policy.disk_bytes,
            policy.priority,
            exposed
        ],
    );
    // Leave the enrollment unspent on a conflict so the real machine can still redeem it.
    if let Err(rusqlite::Error::SqliteFailure(code, _)) = &inserted
        && code.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return Err(Error::Conflict);
    }
    inserted?;
    tx.prepare_cached("UPDATE worker_enrollments SET redeemed_ms = ?2, redeemed_worker = ?3 WHERE token_digest = ?1")?.execute(
        params![digest.0, now.0, presentation.worker.as_bytes()],
    )?;
    audit_about(
        tx,
        Event::WorkerEnrolled,
        None,
        About::Worker(presentation.worker),
        false,
        Some(presentation.name),
    )?;
    Ok(Some(Worker {
        id: presentation.worker,
        pool,
        fingerprint: presentation.fingerprint,
        name: presentation.name.to_owned(),
        negotiated: presentation.negotiated,
        enrolled: now,
        last_seen: None,
        software: None,
        policy,
        uninstall_requested: None,
        exposed,
    }))
}

// Every refusal is counted; only the first few per peer and per window also write an audit row, and the
// first refusal of a later window writes one row summarising the counted-only ones before it.
pub fn record_refusal(tx: &Transaction<'_>, peer: Peer, now: UnixMillis) -> Result<()> {
    let window = now.0.div_euclid(REFUSAL_WINDOW_MS) * REFUSAL_WINDOW_MS;
    let (unsummarized, windows): (i64, i64) = tx
        .prepare_cached(
            "SELECT COALESCE(SUM(suppressed), 0), COUNT(DISTINCT window_ms)
             FROM worker_enrollment_refusals WHERE window_ms < ?1 AND suppressed > 0 AND summarized = 0",
        )?
        .query_row([window], |r| Ok((r.get(0)?, r.get(1)?)))?;
    if unsummarized > 0 {
        let detail = format!("{unsummarized} more refused over {windows} earlier hour(s)");
        audit(
            tx,
            Event::WorkerEnrollmentRefused,
            None,
            None,
            false,
            Some(&detail),
        )?;
        tx.prepare_cached(
            "UPDATE worker_enrollment_refusals SET summarized = 1
             WHERE window_ms < ?1 AND suppressed > 0 AND summarized = 0",
        )?
        .execute([window])?;
    }
    tx.prepare_cached("DELETE FROM worker_enrollment_refusals WHERE window_ms < ?1")?
        .execute([window - REFUSAL_KEEP_MS])?;

    let own: Option<i64> = tx
        .prepare_cached(
            "SELECT recorded FROM worker_enrollment_refusals WHERE window_ms = ?1 AND peer = ?2",
        )?
        .query_row(params![window, peer], |r| r.get(0))
        .optional()?;
    let (peer, own) = match own {
        Some(own) => (peer, own),
        None => {
            let tracked: i64 = tx
                .prepare_cached(
                    "SELECT COUNT(*) FROM worker_enrollment_refusals WHERE window_ms = ?1",
                )?
                .query_row([window], |r| r.get(0))?;
            if tracked < REFUSAL_PEERS_PER_WINDOW {
                (peer, 0)
            } else {
                let shared: Option<i64> = tx
                    .prepare_cached(
                        "SELECT recorded FROM worker_enrollment_refusals
                         WHERE window_ms = ?1 AND peer = ?2",
                    )?
                    .query_row(params![window, UNATTRIBUTED], |r| r.get(0))
                    .optional()?;
                (UNATTRIBUTED, shared.unwrap_or(0))
            }
        }
    };
    let total: i64 = tx
        .prepare_cached(
            "SELECT COALESCE(SUM(recorded), 0) FROM worker_enrollment_refusals WHERE window_ms = ?1",
        )?
        .query_row([window], |r| r.get(0))?;
    let written = own < REFUSAL_ROWS_PER_PEER && total < REFUSAL_ROWS_PER_WINDOW;
    tx.prepare_cached(
        "INSERT INTO worker_enrollment_refusals(window_ms, peer, recorded, suppressed)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(window_ms, peer) DO UPDATE SET
             recorded = recorded + excluded.recorded, suppressed = suppressed + excluded.suppressed",
    )?
    .execute(params![window, peer, i64::from(written), i64::from(!written)])?;
    if written {
        audit(tx, Event::WorkerEnrollmentRefused, None, None, false, None)?;
    }
    Ok(())
}

/// Refusals over the kept windows: `(with an audit row, counted only)`.
pub fn refusal_counts(conn: &Connection) -> Result<(i64, i64)> {
    Ok(conn
        .prepare_cached(
            "SELECT COALESCE(SUM(recorded), 0), COALESCE(SUM(suppressed), 0)
         FROM worker_enrollment_refusals",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?)
}

type PoolBytes = [u8; 16];

pub fn renegotiate(tx: &Transaction<'_>, worker: WorkerId, negotiated: Negotiated) -> Result<()> {
    let changed = tx
        .prepare_cached(
            "UPDATE workers SET protocol = ?2, capabilities = ?3
             WHERE id = ?1 AND revoked_ms IS NULL AND arch = ?4",
        )?
        .execute(params![
            worker.as_bytes(),
            i64::from(negotiated.protocol.0),
            negotiated.capabilities.0 as i64,
            arch_name(negotiated.arch)
        ])?;
    if changed == 0 {
        let known: bool = tx
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM workers WHERE id = ?1 AND revoked_ms IS NULL)",
            )?
            .query_row([worker.as_bytes()], |r| r.get(0))?;
        return Err(if known {
            Error::Conflict
        } else {
            Error::NotFound
        });
    }
    Ok(())
}

pub fn software_label(announced: &str) -> Option<String> {
    let label: String = announced
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(128)
        .collect();
    let label = label.trim();
    (!label.is_empty()).then(|| label.to_owned())
}

pub fn record_software(tx: &Transaction<'_>, worker: WorkerId, software: &str) -> Result<()> {
    tx.prepare_cached("UPDATE workers SET software = ?2 WHERE id = ?1")?
        .execute(params![worker.as_bytes(), software])?;
    Ok(())
}

const WORKER_COLUMNS: &str = "w.id, w.pool_id, w.fingerprint, w.name, w.arch, w.capabilities,
    w.protocol, w.enrolled_ms, w.last_seen_ms, w.software, w.cpu_ceiling_millis,
    w.memory_ceiling_bytes, w.disk_ceiling_bytes, w.priority, w.uninstall_ms, w.exposed";

// Column values as stored; `into_worker` validates them so a corrupt row is `Corrupt`, not "unknown".
struct RawWorker {
    id: [u8; 16],
    pool: [u8; 16],
    fingerprint: [u8; 32],
    name: String,
    arch: String,
    capabilities: i64,
    protocol: i64,
    enrolled: i64,
    last_seen: Option<i64>,
    software: Option<String>,
    policy: HostPolicy,
    uninstall: Option<i64>,
    exposed: bool,
}

impl RawWorker {
    fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawWorker> {
        Ok(RawWorker {
            id: r.get(0)?,
            pool: r.get(1)?,
            fingerprint: r.get(2)?,
            name: r.get(3)?,
            arch: r.get(4)?,
            capabilities: r.get(5)?,
            protocol: r.get(6)?,
            enrolled: r.get(7)?,
            last_seen: r.get(8)?,
            software: r.get(9)?,
            policy: HostPolicy {
                cpu_millis: r.get(10)?,
                memory_bytes: r.get(11)?,
                disk_bytes: r.get(12)?,
                priority: r.get(13)?,
            },
            uninstall: r.get(14)?,
            exposed: r.get(15)?,
        })
    }

    fn into_worker(self) -> Result<Worker> {
        Ok(Worker {
            id: WorkerId::from_bytes(self.id).map_err(|_| Error::Corrupt("worker id"))?,
            pool: PoolId::from_bytes(self.pool).map_err(|_| Error::Corrupt("pool id"))?,
            fingerprint: Digest(self.fingerprint),
            name: self.name,
            negotiated: Negotiated {
                protocol: ProtocolVersion(
                    u16::try_from(self.protocol).map_err(|_| Error::Corrupt("workers.protocol"))?,
                ),
                capabilities: Capabilities(
                    u64::try_from(self.capabilities)
                        .map_err(|_| Error::Corrupt("workers.capabilities"))?,
                ),
                arch: parse_arch(&self.arch).ok_or(Error::Corrupt("workers.arch"))?,
            },
            enrolled: UnixMillis(self.enrolled),
            last_seen: self.last_seen.map(UnixMillis),
            software: self.software,
            policy: self.policy,
            uninstall_requested: self.uninstall.map(UnixMillis),
            exposed: self.exposed,
        })
    }
}

pub fn authenticate(conn: &Connection, fingerprint: &Digest) -> Result<Worker> {
    conn.prepare_cached(&format!(
        "SELECT {WORKER_COLUMNS}
         FROM workers w WHERE w.fingerprint = ?1 AND w.revoked_ms IS NULL"
    ))?
    .query_row([fingerprint.0], RawWorker::read)
    .optional()?
    .ok_or(Error::NotFound)?
    .into_worker()
}

/// Replace a live worker's approved ceilings and priority (platform administration only). The
/// effective size the controller offers is recomputed from what the worker last reported, under the
/// new ceilings, in both directions: a reduction stops new oversubscription at once, and a raise or
/// removal takes effect at once as well, up to the host's own report and never beyond it. Attempts
/// the worker already holds are untouched; a reduction only drives the free room negative. A size
/// the worker has not reported yet (0) is only ever reduced, never raised. Audited.
pub fn set_policy(
    tx: &Transaction<'_>,
    authority: Authority,
    worker: WorkerId,
    policy: HostPolicy,
) -> Result<()> {
    authority.require_platform(tx)?;
    policy.validate()?;
    let changed = tx.prepare_cached("UPDATE workers SET cpu_ceiling_millis = ?2, memory_ceiling_bytes = ?3,
                disk_ceiling_bytes = ?4, priority = ?5,
                cpu_millis = CASE
                    WHEN reported_cpu_millis > 0 THEN MIN(reported_cpu_millis, COALESCE(?2, reported_cpu_millis))
                    WHEN ?2 IS NOT NULL AND cpu_millis > ?2 THEN ?2
                    ELSE cpu_millis END,
                memory_bytes = CASE
                    WHEN reported_memory_bytes > 0 THEN MIN(reported_memory_bytes, COALESCE(?3, reported_memory_bytes))
                    WHEN ?3 IS NOT NULL AND memory_bytes > ?3 THEN ?3
                    ELSE memory_bytes END,
                disk_bytes = CASE
                    WHEN reported_disk_bytes > 0 THEN MIN(reported_disk_bytes, COALESCE(?4, reported_disk_bytes))
                    WHEN ?4 IS NOT NULL THEN ?4
                    ELSE 0 END
         WHERE id = ?1 AND revoked_ms IS NULL")?.execute(
        params![
            worker.as_bytes(),
            policy.cpu_millis,
            policy.memory_bytes,
            policy.disk_bytes,
            policy.priority
        ],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    let detail = format!(
        "cpu={} memory={} disk={} priority={}",
        ceiling(policy.cpu_millis),
        ceiling(policy.memory_bytes),
        ceiling(policy.disk_bytes),
        policy.priority
    );
    audit_about(
        tx,
        Event::WorkerPolicyChanged,
        authority.actor(),
        About::Worker(worker),
        authority.host_local(),
        Some(&detail),
    )
}

/// Records whether people other than its operator can get root on the machine (platform administration only). An
/// exposed worker keeps nothing readable between jobs, which costs it time on every cached one. Audited.
pub fn set_exposed(
    tx: &Transaction<'_>,
    authority: Authority,
    worker: WorkerId,
    exposed: bool,
) -> Result<()> {
    authority.require_platform(tx)?;
    let changed = tx
        .prepare_cached("UPDATE workers SET exposed = ?2 WHERE id = ?1 AND revoked_ms IS NULL")?
        .execute(params![worker.as_bytes(), exposed])?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    audit_about(
        tx,
        Event::WorkerPolicyChanged,
        authority.actor(),
        About::Worker(worker),
        authority.host_local(),
        Some(if exposed {
            "others-have-root=yes"
        } else {
            "others-have-root=no"
        }),
    )
}

/// The live workers that are exposed, from an index of them alone.
pub fn exposed(conn: &Connection) -> Result<HashSet<WorkerId>> {
    conn.prepare_cached("SELECT id FROM workers WHERE exposed = 1 AND revoked_ms IS NULL")?
        .query_map([], |r| r.get::<_, [u8; 16]>(0))?
        .map(|row| WorkerId::from_bytes(row?).map_err(|_| Error::Corrupt("worker id")))
        .collect()
}

fn ceiling(value: Option<i64>) -> String {
    value.map_or_else(|| "none".to_owned(), |v| v.to_string())
}

/// A live worker as the controller sees its host: what the controller approved, what the worker
/// reported about itself and what the controller therefore offers. `reported_*` is 0 until the
/// worker states that size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostView {
    pub policy: HostPolicy,
    pub exposed: bool,
    pub reported_cpu_millis: i64,
    pub reported_memory_bytes: i64,
    pub reported_disk_bytes: i64,
    pub effective_cpu_millis: i64,
    pub effective_memory_bytes: i64,
    pub effective_disk_bytes: i64,
    /// What the unreleased attempts of the worker's whole machine reserve right now.
    pub reserved_cpu_millis: i64,
    pub reserved_memory_bytes: i64,
    pub reserved_disk_bytes: i64,
}

/// How far the work a machine already accepted exceeds what the controller now offers it. All zero
/// means within the cap. A ceiling lowered under running work leaves this positive until that work
/// settles: nothing new is placed on the machine meanwhile, and nothing accepted is stopped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OverCap {
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub disk_bytes: i64,
}

impl OverCap {
    pub fn is_over(&self) -> bool {
        self.cpu_millis > 0 || self.memory_bytes > 0 || self.disk_bytes > 0
    }
}

impl HostView {
    /// The amount by which the reservations exceed the effective size, per resource. A size the
    /// controller does not enforce (0: a worker that has not stated it, or a disk nobody measured)
    /// is never over.
    pub fn over_cap(&self) -> OverCap {
        let over = |reserved: i64, effective: i64| {
            if effective > 0 {
                (reserved - effective).max(0)
            } else {
                0
            }
        };
        OverCap {
            cpu_millis: over(self.reserved_cpu_millis, self.effective_cpu_millis),
            memory_bytes: over(self.reserved_memory_bytes, self.effective_memory_bytes),
            disk_bytes: over(self.reserved_disk_bytes, self.effective_disk_bytes),
        }
    }
}

/// The name of a worker that has not been removed.
pub fn name_of(conn: &Connection, authority: Authority, worker: WorkerId) -> Result<String> {
    authority.require_platform(conn)?;
    conn.prepare_cached("SELECT name FROM workers WHERE id = ?1 AND revoked_ms IS NULL")?
        .query_row([worker.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)
}

/// The policy, report and effective size of one live worker (platform administration only).
pub fn host_view(conn: &Connection, authority: Authority, worker: WorkerId) -> Result<HostView> {
    authority.require_platform(conn)?;
    let reserved = crate::dispatch::reserved_on_host(conn, worker)?;
    conn.prepare_cached(
        "SELECT cpu_ceiling_millis, memory_ceiling_bytes, disk_ceiling_bytes, priority,
                reported_cpu_millis, reported_memory_bytes, reported_disk_bytes,
                cpu_millis, memory_bytes, disk_bytes, exposed
         FROM workers WHERE id = ?1 AND revoked_ms IS NULL",
    )?
    .query_row([worker.as_bytes()], |r| {
        Ok(HostView {
            reserved_cpu_millis: reserved.cpu_millis,
            reserved_memory_bytes: reserved.memory_bytes,
            reserved_disk_bytes: reserved.disk_bytes,
            policy: HostPolicy {
                cpu_millis: r.get(0)?,
                memory_bytes: r.get(1)?,
                disk_bytes: r.get(2)?,
                priority: r.get(3)?,
            },
            reported_cpu_millis: r.get(4)?,
            reported_memory_bytes: r.get(5)?,
            reported_disk_bytes: r.get(6)?,
            effective_cpu_millis: r.get(7)?,
            effective_memory_bytes: r.get(8)?,
            effective_disk_bytes: r.get(9)?,
            exposed: r.get(10)?,
        })
    })
    .optional()?
    .ok_or(Error::NotFound)
}

/// Ask for a worker to be uninstalled: no new work is placed on it from now on (it drains), and
/// `settle_uninstalls` revokes it once the work it already
/// accepted has settled. Idempotent; the first request's time stands.
pub fn request_uninstall(
    tx: &Transaction<'_>,
    authority: Authority,
    worker: WorkerId,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    let changed = tx
        .prepare_cached(
            "UPDATE workers SET uninstall_ms = COALESCE(uninstall_ms, ?2),
                drain_ms = COALESCE(drain_ms, ?2)
         WHERE id = ?1 AND revoked_ms IS NULL",
        )?
        .execute(params![worker.as_bytes(), now.0])?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    audit_about(
        tx,
        Event::WorkerUninstallRequested,
        authority.actor(),
        About::Worker(worker),
        authority.host_local(),
        None,
    )
}

/// Whether any uninstall is waiting for its work to settle: one indexed probe, so the controller's
/// pass can skip the write when there is nothing to do.
pub fn uninstalling(conn: &Connection) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM workers
                           WHERE uninstall_ms IS NOT NULL AND revoked_ms IS NULL)",
        )?
        .query_row([], |r| r.get(0))?)
}

/// Revoke every worker whose uninstall was requested and which holds no attempt, settling ones included, and no runner.
pub fn settle_uninstalls(tx: &Transaction<'_>, now: UnixMillis) -> Result<Vec<WorkerId>> {
    let ready: Vec<WorkerId> = {
        let mut stmt = tx.prepare_cached(
            "SELECT w.id FROM workers w
             WHERE w.uninstall_ms IS NOT NULL AND w.revoked_ms IS NULL
               AND NOT EXISTS(SELECT 1 FROM attempts a
                              WHERE a.worker_id = w.id AND a.freed_ms IS NULL)
               AND NOT EXISTS(SELECT 1 FROM runner_leases r
                              WHERE r.worker_id = w.id AND r.released_ms IS NULL)",
        )?;
        stmt.query_map([], |r| r.get::<_, [u8; 16]>(0))?
            .map(|row| WorkerId::from_bytes(row?).map_err(|_| Error::Corrupt("worker id")))
            .collect::<Result<_>>()?
    };
    for worker in &ready {
        tx.prepare_cached(
            "UPDATE workers SET revoked_ms = ?2 WHERE id = ?1 AND revoked_ms IS NULL",
        )?
        .execute(params![worker.as_bytes(), now.0])?;
        crate::dispatch::note_revoked(tx, *worker)?;
        audit_about(
            tx,
            Event::WorkerUninstalled,
            None,
            About::Worker(*worker),
            false,
            None,
        )?;
    }
    Ok(ready)
}

pub fn seen_due(worker: &Worker, now: UnixMillis) -> bool {
    worker
        .last_seen
        .is_none_or(|last| now.0.saturating_sub(last.0) >= SEEN_RECORD_INTERVAL_MS)
}

pub fn seen(tx: &Transaction<'_>, worker: WorkerId, now: UnixMillis) -> Result<()> {
    tx.prepare_cached(
        "UPDATE workers SET last_seen_ms = ?2 WHERE id = ?1 AND revoked_ms IS NULL
         AND (last_seen_ms IS NULL OR last_seen_ms < ?2)",
    )?
    .execute(params![worker.as_bytes(), now.0])?;
    Ok(())
}

pub fn revoke(
    tx: &Transaction<'_>,
    authority: Authority,
    worker: WorkerId,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    let changed = tx
        .prepare_cached("UPDATE workers SET revoked_ms = ?2 WHERE id = ?1 AND revoked_ms IS NULL")?
        .execute(params![worker.as_bytes(), now.0])?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    crate::dispatch::note_revoked(tx, worker)?;
    // A revoked worker never reports its runners again.
    crate::runner_lease::release_worker(tx, worker, crate::runner_lease::REVOKED, now)?;
    audit_about(
        tx,
        Event::WorkerRevoked,
        authority.actor(),
        About::Worker(worker),
        authority.host_local(),
        None,
    )
}

pub fn drain(
    tx: &Transaction<'_>,
    authority: Authority,
    worker: WorkerId,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    let changed = tx
        .prepare_cached(
            "UPDATE workers SET drain_ms = COALESCE(drain_ms, ?2)
         WHERE id = ?1 AND revoked_ms IS NULL",
        )?
        .execute(params![worker.as_bytes(), now.0])?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    Ok(())
}

/// Also ends what held the worker off: somebody has looked at it.
pub fn undrain(tx: &Transaction<'_>, authority: Authority, worker: WorkerId) -> Result<()> {
    authority.require_platform(tx)?;
    let changed = tx.prepare_cached(
        "UPDATE workers SET drain_ms = NULL, faults = 0, fault_ms = NULL, fault_tenant = NULL, held_off_until_ms = NULL
         WHERE id = ?1 AND revoked_ms IS NULL AND (drain_ms IS NOT NULL OR faults > 0)")?.execute(
        [worker.as_bytes()],
    )?;
    let known: bool = tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM workers WHERE id = ?1 AND revoked_ms IS NULL)",
        )?
        .query_row([worker.as_bytes()], |r| r.get(0))?;
    if changed == 0 && !known {
        return Err(Error::NotFound);
    }
    Ok(())
}

pub fn in_pool(conn: &Connection, authority: Authority, pool: PoolId) -> Result<Vec<Worker>> {
    if authority.require_platform(conn).is_err() {
        let principal = authority.principal().ok_or(Error::NotFound)?;
        let admitted: bool = conn
            .prepare_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM pools p JOIN memberships m ON m.user_id = ?2
                    JOIN tenants t ON t.id = m.tenant_id AND t.active = 1
                    LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = t.id
                    WHERE p.id = ?1 AND (p.owner_tenant_id = t.id OR g.tenant_id IS NOT NULL))",
            )?
            .query_row(params![pool.as_bytes(), principal.user.as_bytes()], |r| {
                r.get(0)
            })?;
        if !admitted {
            return Err(Error::NotFound);
        }
    }
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {WORKER_COLUMNS} FROM workers w
         WHERE w.pool_id = ?1 AND w.revoked_ms IS NULL ORDER BY w.enrolled_ms, w.id"
    ))?;
    let rows = stmt.query_map([pool.as_bytes()], RawWorker::read)?;
    rows.map(|row| row?.into_worker()).collect()
}

/// Every live worker with its host policy view, oldest first, optionally for one pool (platform
/// administration only). A worker whose uninstall was requested stays listed, marked, until it settles.
pub fn hosts(
    conn: &Connection,
    authority: Authority,
    pool: Option<PoolId>,
) -> Result<Vec<(Worker, HostView)>> {
    authority.require_platform(conn)?;
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {WORKER_COLUMNS} FROM workers w
         WHERE w.revoked_ms IS NULL AND (?1 IS NULL OR w.pool_id = ?1)
         ORDER BY w.enrolled_ms, w.id"
    ))?;
    let rows = stmt.query_map(
        params![pool.map(|p| p.as_bytes().to_vec())],
        RawWorker::read,
    )?;
    let workers = rows
        .map(|row| row?.into_worker())
        .collect::<Result<Vec<_>>>()?;
    // The listing and each view are separate reads, so a worker revoked between them is no longer live: leave it out
    // rather than failing the whole listing.
    let mut live = Vec::with_capacity(workers.len());
    for worker in workers {
        match host_view(conn, authority, worker.id) {
            Ok(view) => live.push((worker, view)),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(live)
}

/// One worker like `hosts` lists them; `None` when it is not live.
pub fn host(
    conn: &Connection,
    authority: Authority,
    worker: WorkerId,
) -> Result<Option<(Worker, HostView)>> {
    authority.require_platform(conn)?;
    let Some(raw) = conn
        .prepare_cached(&format!(
            "SELECT {WORKER_COLUMNS} FROM workers w WHERE w.id = ?1 AND w.revoked_ms IS NULL"
        ))?
        .query_row([worker.as_bytes()], RawWorker::read)
        .optional()?
    else {
        return Ok(None);
    };
    Ok(Some((
        raw.into_worker()?,
        host_view(conn, authority, worker)?,
    )))
}

pub fn pool_name(conn: &Connection, pool: PoolId) -> Result<String> {
    Ok(conn
        .prepare_cached("SELECT name FROM pools WHERE id = ?1")?
        .query_row([pool.as_bytes()], |r| r.get(0))?)
}

const fn arch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x86_64",
        Arch::Aarch64 => "aarch64",
    }
}

fn parse_arch(text: &str) -> Option<Arch> {
    match text {
        "x86_64" => Some(Arch::X86_64),
        "aarch64" => Some(Arch::Aarch64),
        _ => None,
    }
}

/// Whether the worker may get another job: it is neither removed nor drained, and was here within the last day.
pub fn awaited(conn: &Connection, worker: WorkerId, now: UnixMillis) -> Result<bool> {
    const DAY_MS: i64 = 24 * 60 * 60 * 1000;
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM workers
             WHERE id = ?1 AND revoked_ms IS NULL AND drain_ms IS NULL
               AND COALESCE(last_seen_ms, enrolled_ms) > ?2)",
        )?
        .query_row(params![worker.as_bytes(), now.0 - DAY_MS], |r| r.get(0))?)
}

pub fn revoked(conn: &Connection, worker: WorkerId) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT revoked_ms IS NOT NULL FROM workers WHERE id = ?1")?
        .query_row([worker.as_bytes()], |row| row.get::<_, bool>(0))
        .optional()?
        .unwrap_or(false))
}

/// Whether the worker a certificate belongs to was revoked or uninstalled; `None` for a certificate that belongs
/// to no worker.
pub fn certificate_revoked(conn: &Connection, fingerprint: &Digest) -> Result<Option<bool>> {
    Ok(conn
        .prepare_cached("SELECT revoked_ms IS NOT NULL FROM workers WHERE fingerprint = ?1")?
        .query_row([fingerprint.0], |row| row.get(0))
        .optional()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(reserved: (i64, i64, i64), effective: (i64, i64, i64)) -> HostView {
        HostView {
            policy: HostPolicy::default(),
            exposed: false,
            reported_cpu_millis: 8_000,
            reported_memory_bytes: 8,
            reported_disk_bytes: 8,
            effective_cpu_millis: effective.0,
            effective_memory_bytes: effective.1,
            effective_disk_bytes: effective.2,
            reserved_cpu_millis: reserved.0,
            reserved_memory_bytes: reserved.1,
            reserved_disk_bytes: reserved.2,
        }
    }

    #[test]
    fn over_cap_is_the_reservation_beyond_the_offered_size_per_resource() {
        let within = view((1_000, 4, 10), (2_000, 4, 10));
        assert!(
            !within.over_cap().is_over(),
            "exactly at the cap is within it"
        );
        let over = view((2_500, 9, 10), (1_000, 4, 10)).over_cap();
        assert_eq!(
            (over.cpu_millis, over.memory_bytes, over.disk_bytes),
            (1_500, 5, 0)
        );
        assert!(over.is_over());
    }

    #[test]
    fn a_size_nobody_stated_is_never_over() {
        // A worker that has not reported (0) or a disk nobody measured (0) is not enforced, so held
        // work cannot be over it.
        let over = view((1_000, 4, 10), (0, 0, 0)).over_cap();
        assert!(!over.is_over());
    }
}
