//! Values are what the authorizing adapter supplied, never inferred from a ref, so a generic Git event cannot claim PR metadata.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{DeliveryId, RepoId, RunId, TenantId, UnixMillis, UserId};

use sentinel_pipeline::EventValues;

use crate::{Error, Result};

pub struct Provenance {
    pub tenant: TenantId,
    pub repo: RepoId,
    pub trigger: String,
    pub delivery: Option<DeliveryId>,
    pub provider: Option<String>,
    pub ref_name: Option<String>,
    pub old_sha: Option<String>,
    pub new_sha: Option<String>,
    pub head_sha: Option<String>,
    pub base_sha: Option<String>,
    pub merge_sha: Option<String>,
    pub pipeline_sha: String,
    /// `None` when whoever started the run sent the pipeline along: [`basis`] goes by it.
    pub pipeline_path: Option<String>,
    pub pipeline_digest: [u8; 16],
    pub pr_number: Option<u64>,
    /// The merge queue branch a `merge_group` run was read from: the queue's own
    /// ref, which identifies the group and proves nothing about a branch of the
    /// repository.
    pub group_ref: Option<String>,
}

impl Provenance {
    fn check(&self) -> Result<()> {
        let bounded = |value: &Option<String>, max: usize| {
            value
                .as_ref()
                .is_none_or(|v| !v.is_empty() && v.len() <= max)
        };
        if self.trigger.is_empty()
            || self.trigger.len() > 32
            || self.pipeline_sha.is_empty()
            || self.pipeline_sha.len() > 64
            || (self.delivery.is_none()) != (self.provider.is_none())
            || !bounded(&self.provider, 32)
            || !bounded(&self.ref_name, 1024)
            || !bounded(&self.group_ref, 1024)
            || !bounded(&self.pipeline_path, 1024)
            || self
                .pr_number
                .is_some_and(|n| n == 0 || n > i64::MAX as u64)
            || [
                &self.old_sha,
                &self.new_sha,
                &self.head_sha,
                &self.base_sha,
                &self.merge_sha,
            ]
            .into_iter()
            .any(|sha| !bounded(sha, 64))
        {
            return Err(Error::InvalidInput("run provenance"));
        }
        Ok(())
    }
}

pub fn insert(
    tx: &Transaction<'_>,
    provenance: &Provenance,
    run: RunId,
    now: UnixMillis,
) -> Result<()> {
    insert_with_actor(tx, provenance, run, now, None)
}

/// A manual run also records the Sentinel user (or service account) who started it. A webhook run has no
/// such principal: the provider's sender is text its author chose, so it is not stored as one.
pub fn insert_with_actor(
    tx: &Transaction<'_>,
    provenance: &Provenance,
    run: RunId,
    now: UnixMillis,
    actor: Option<UserId>,
) -> Result<()> {
    provenance.check()?;
    tx.prepare_cached("INSERT INTO run_provenance(run_id, tenant_id, repo_id, trigger, delivery_id, provider,
            ref_name, old_sha, new_sha, head_sha, base_sha, merge_sha, pipeline_sha,
            pipeline_path, pipeline_digest, pr_number, created_ms, actor_user_id, group_ref, sender_id, author)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
            (SELECT sender_id FROM webhook_deliveries WHERE id = ?5),
            (SELECT author FROM webhook_deliveries WHERE id = ?5))")?.execute(
        params![
            run.as_bytes(),
            provenance.tenant.as_bytes(),
            provenance.repo.as_bytes(),
            provenance.trigger,
            provenance.delivery.as_ref().map(DeliveryId::as_bytes),
            provenance.provider,
            provenance.ref_name,
            provenance.old_sha,
            provenance.new_sha,
            provenance.head_sha,
            provenance.base_sha,
            provenance.merge_sha,
            provenance.pipeline_sha,
            provenance.pipeline_path,
            provenance.pipeline_digest.as_slice(),
            provenance.pr_number.map(|n| n as i64),
            now.0,
            actor.as_ref().map(UserId::as_bytes),
            provenance.group_ref
        ],
    )?;
    crate::usual::fix(tx, run, &provenance.trigger)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunProvenance {
    pub run: RunId,
    pub tenant: TenantId,
    pub repo: RepoId,
    pub trigger: String,
    pub delivery: Option<DeliveryId>,
    pub provider: Option<String>,
    pub ref_name: Option<String>,
    pub old_sha: Option<String>,
    pub new_sha: Option<String>,
    pub head_sha: Option<String>,
    pub base_sha: Option<String>,
    pub merge_sha: Option<String>,
    pub pipeline_sha: String,
    pub pipeline_path: Option<String>,
    pub pipeline_digest: [u8; 16],
    pub pr_number: Option<u64>,
    pub created: UnixMillis,
    pub group_ref: Option<String>,
}

/// The columns of one run's provenance that its `event.*` values are made of.
#[derive(Default)]
struct EventRow {
    trigger: String,
    ref_name: Option<String>,
    pr_number: Option<u64>,
    group_ref: Option<String>,
    old_sha: Option<String>,
    base_sha: Option<String>,
    head_ref: Option<String>,
    actor: Option<String>,
    delivered_ref: Option<String>,
}

/// A branch and a tag may have the same name, and a run of one must not cancel the other's. Git allows no colon in a ref.
fn ref_key(full: &str) -> String {
    match full.strip_prefix("refs/tags/") {
        Some(tag) => format!("tag:{tag}"),
        None => full.trim_prefix("refs/heads/").to_owned(),
    }
}

fn event_values(row: EventRow) -> EventValues {
    let ref_name = row.ref_name.unwrap_or_default();
    let branch = ref_name.strip_prefix("refs/heads/").map(str::to_owned);
    let tag = ref_name.strip_prefix("refs/tags/").map(str::to_owned);
    let name = row.trigger;
    match name.as_str() {
        // The run was built from the queue branch, so that ref is what the pipeline sees, as a pull request sees its
        // merge ref, and the base branch is the one whose required checks it satisfies.
        "merge_group" => {
            let group = row.group_ref.unwrap_or_default();
            EventValues {
                name,
                key: group.trim_prefix("refs/heads/").to_owned(),
                ref_name: group,
                base_ref: branch,
                base_sha: row.base_sha,
                ..EventValues::default()
            }
        }
        "pull_request" => {
            let number = row.pr_number;
            EventValues {
                name,
                ref_name: number.map_or_else(
                    || "refs/pull/unknown/merge".to_owned(),
                    |n| format!("refs/pull/{n}/merge"),
                ),
                key: number.map_or_else(|| "pr".to_owned(), |n| format!("pr-{n}")),
                base_ref: branch,
                pr_number: number,
                base_sha: row.base_sha,
                head_ref: row.head_ref,
                ..EventValues::default()
            }
        }
        // Built from the default branch, about a ref that is gone. The stream is that ref's, so that the run replaces what
        // still builds it and leaves the default branch's own runs alone.
        "delete" => {
            let gone = row.delivered_ref;
            EventValues {
                key: gone.as_deref().map_or_else(|| name.clone(), ref_key),
                previous_sha: row.old_sha,
                deleted_ref: gone,
                ref_name,
                branch,
                name,
                ..EventValues::default()
            }
        }
        _ => EventValues {
            key: if branch.is_some() || tag.is_some() {
                ref_key(&ref_name)
            } else {
                name.clone()
            },
            // Git writes a branch that did not exist before as the zero id.
            previous_sha: row
                .old_sha
                .filter(|sha| branch.is_some() && !sentinel_protocol::intake::is_zero_sha(sha)),
            ref_name,
            branch,
            tag,
            actor: row.actor,
            name,
            ..EventValues::default()
        },
    }
}

/// What a run's expressions read as `event.*`, in one keyed probe of `run_provenance` and by primary key of its pull
/// request and its actor. The actor's name is given only while the account is a member of the run's tenant.
pub fn event_facts(conn: &Connection, run: RunId) -> Result<EventValues> {
    let row = conn
        .prepare_cached(
            "SELECT p.trigger, p.ref_name, p.pr_number, p.group_ref, p.old_sha, p.base_sha, q.head_ref,
                    u.display_name, d.ref_name
             FROM run_provenance p
             LEFT JOIN pr_deliveries q ON q.delivery_id = p.delivery_id
             LEFT JOIN webhook_deliveries d ON d.id = p.delivery_id AND p.trigger = 'delete'
             LEFT JOIN memberships m ON m.tenant_id = p.tenant_id AND m.user_id = p.actor_user_id
             LEFT JOIN users u ON u.id = m.user_id
             WHERE p.run_id = ?1",
        )?
        .query_row([run.as_bytes()], |r| {
            Ok(EventRow {
                trigger: r.get(0)?,
                ref_name: r.get(1)?,
                pr_number: r
                    .get::<_, Option<i64>>(2)?
                    .and_then(|n| u64::try_from(n).ok()),
                group_ref: r.get(3)?,
                old_sha: r.get(4)?,
                base_sha: r.get(5)?,
                head_ref: r.get(6)?,
                actor: r.get(7)?,
                delivered_ref: r.get(8)?,
            })
        })
        .optional()?;
    Ok(event_values(row.unwrap_or_else(|| EventRow {
        trigger: "manual".to_owned(),
        ..EventRow::default()
    })))
}

pub fn cache_trust(
    conn: &Connection,
    run: RunId,
    repo: sentinel_core::RepoId,
) -> Result<sentinel_protocol::cache::Trust> {
    use sentinel_protocol::cache::Trust;
    let row: Option<(String, bool, Option<String>)> = conn
        .prepare_cached(
            "SELECT trigger, delivery_id IS NOT NULL, ref_name FROM run_provenance
             WHERE run_id = ?1",
        )?
        .query_row([run.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((trigger, verified, ref_name)) = row else {
        return Ok(Trust::Unprotected);
    };
    let exact = match (&*trigger, verified, ref_name) {
        ("push" | "tag", true, Some(reference)) => {
            match crate::sources::load_metadata(conn, repo) {
                Ok(meta) => {
                    !meta.revoked
                        && meta
                            .binding
                            .allowed_refs
                            .iter()
                            .any(|pattern| !pattern.contains('*') && *pattern == reference)
                }
                Err(crate::Error::NotFound) => false,
                Err(e) => return Err(e),
            }
        }
        _ => false,
    };
    Ok(Trust::derive(&trigger, verified, exact))
}

/// Whose word it is that a run's commit is on its ref and its pipeline is the file of that commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    /// Whoever started the run sent the pipeline along.
    Caller,
    /// The holder of the repository's hook secret.
    HookSecret,
    /// The Git server's: it signed the event, or the controller read both from it with the repository's own access.
    Server,
}

impl Word {
    /// Whether the run's code is the repository's, which is what its jobs need to get stored secrets and a GitHub token.
    /// Nobody but whoever started the run vouches for a pipeline that came along with it.
    pub fn of_repository(self) -> bool {
        self != Word::Caller
    }
}

/// What a run was made from, as far as it decides what its jobs may do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Basis {
    pub word: Word,
    pub manual: bool,
    /// Who started a manual run.
    pub actor: Option<UserId>,
}

/// A run without a delivery has a pipeline path only when the controller read the file: a schedule's, or a manual run's
/// for which nobody sent a pipeline.
pub fn basis(conn: &Connection, run: RunId) -> Result<Basis> {
    let row = conn
        .prepare_cached(
            "SELECT p.trigger = 'manual', p.delivery_id IS NOT NULL, d.authentication,
                    p.pipeline_path IS NOT NULL, p.actor_user_id
             FROM run_provenance p LEFT JOIN webhook_deliveries d ON d.id = p.delivery_id
             WHERE p.run_id = ?1",
        )?
        .query_row([run.as_bytes()], |r| {
            let word = match (r.get(1)?, r.get::<_, Option<i64>>(2)?) {
                (true, Some(0 | 2)) => Word::Server,
                (true, Some(1)) => Word::HookSecret,
                (false, _) if r.get(3)? => Word::Server,
                _ => Word::Caller,
            };
            Ok((word, r.get(0)?, r.get::<_, Option<[u8; 16]>>(4)?))
        })
        .optional()?;
    let Some((word, manual, actor)) = row else {
        return Ok(Basis {
            word: Word::Caller,
            manual: true,
            actor: None,
        });
    };
    Ok(Basis {
        word,
        manual,
        actor: actor
            .map(UserId::from_bytes)
            .transpose()
            .map_err(|_| Error::Corrupt("actor_user_id"))?,
    })
}

pub fn of_run(conn: &Connection, run: RunId) -> Result<Option<RunProvenance>> {
    type Row = (
        [u8; 16],
        [u8; 16],
        String,
        Option<[u8; 16]>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        Option<String>,
        Vec<u8>,
        Option<i64>,
        i64,
        Option<String>,
    );
    let row: Option<Row> = conn
        .prepare_cached(
            "SELECT tenant_id, repo_id, trigger, delivery_id, provider, ref_name, old_sha,
                    new_sha, head_sha, base_sha, merge_sha, pipeline_sha, pipeline_path,
                    pipeline_digest, pr_number, created_ms, group_ref
             FROM run_provenance WHERE run_id = ?1",
        )?
        .query_row([run.as_bytes()], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
                r.get(10)?,
                r.get(11)?,
                r.get(12)?,
                r.get(13)?,
                r.get(14)?,
                r.get(15)?,
                r.get(16)?,
            ))
        })
        .optional()?;
    let Some((
        tenant,
        repo,
        trigger,
        delivery,
        provider,
        ref_name,
        old_sha,
        new_sha,
        head_sha,
        base_sha,
        merge_sha,
        pipeline_sha,
        pipeline_path,
        digest,
        pr_number,
        created,
        group_ref,
    )) = row
    else {
        return Ok(None);
    };
    let digest: [u8; 16] = digest
        .try_into()
        .map_err(|_| Error::Corrupt("pipeline_digest"))?;
    Ok(Some(RunProvenance {
        run,
        tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        trigger,
        delivery: match delivery {
            Some(bytes) => {
                Some(DeliveryId::from_bytes(bytes).map_err(|_| Error::Corrupt("delivery_id"))?)
            }
            None => None,
        },
        provider,
        ref_name,
        old_sha,
        new_sha,
        head_sha,
        base_sha,
        merge_sha,
        pipeline_sha,
        pipeline_path,
        pipeline_digest: digest,
        pr_number: pr_number.and_then(|n| u64::try_from(n).ok()),
        created: UnixMillis(created),
        group_ref,
    }))
}

/// The Sentinel user (or service account) that started a manual run. `display_name` is the account's name while it
/// is still a member of the run's tenant, and `None` once it is not, so a former member's name is not handed out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunActor {
    pub user: UserId,
    pub display_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    pub trigger: Option<String>,
    pub ref_name: Option<String>,
    /// The branch a pull request asks to merge, in whichever repository it lives.
    pub head_ref: Option<String>,
    pub pr_number: Option<u64>,
    pub subject: Option<String>,
    pub author: Option<String>,
    /// `None` for every webhook run.
    pub actor: Option<RunActor>,
}

/// What started a run, in one keyed probe of `run_provenance` (and by primary key of its delivery, and of
/// `memberships` and `users` for the actor's name). A run of another tenant is `None`, exactly as if it had no provenance.
pub fn origin(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Option<Origin>> {
    let row = conn
        .prepare_cached(
            "SELECT p.trigger, p.actor_user_id, u.display_name, p.ref_name, p.pr_number, d.subject, d.author,
                    q.head_ref
             FROM run_provenance p
             LEFT JOIN webhook_deliveries d ON d.id = p.delivery_id
             LEFT JOIN pr_deliveries q ON q.delivery_id = p.delivery_id
             LEFT JOIN memberships m ON m.tenant_id = p.tenant_id AND m.user_id = p.actor_user_id
             LEFT JOIN users u ON u.id = m.user_id
             WHERE p.run_id = ?1 AND p.tenant_id = ?2",
        )?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| {
            let origin = Origin {
                trigger: r.get(0)?,
                actor: None,
                ref_name: r.get(3)?,
                pr_number: r.get::<_, Option<i64>>(4)?.map(i64::unsigned_abs),
                subject: r.get(5)?,
                author: r.get(6)?,
                head_ref: r.get(7)?,
            };
            Ok((origin, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    row.map(
        |(origin, actor, display_name): (Origin, Option<[u8; 16]>, Option<String>)| {
            Ok(Origin {
                actor: actor
                    .map(|user| {
                        Ok::<_, Error>(RunActor {
                            user: UserId::from_bytes(user)
                                .map_err(|_| Error::Corrupt("actor_user_id"))?,
                            display_name,
                        })
                    })
                    .transpose()?,
                ..origin
            })
        },
    )
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_branch_and_a_tag_of_one_name_are_two_streams() {
        let key = |trigger: &str, full: &str| {
            let deleted = trigger == "delete";
            event_values(EventRow {
                trigger: trigger.to_owned(),
                ref_name: Some(if deleted { "refs/heads/main" } else { full }.to_owned()),
                delivered_ref: deleted.then(|| full.to_owned()),
                ..EventRow::default()
            })
            .key
        };
        let (branch, tag) = ("refs/heads/v1", "refs/tags/v1");
        assert_eq!(key("push", branch), "v1");
        assert_eq!(key("tag", tag), "tag:v1");
        // A deletion replaces what still builds the ref that is gone, and nothing else.
        assert_eq!(key("delete", branch), key("push", branch));
        assert_eq!(key("delete", tag), key("tag", tag));
    }
}
