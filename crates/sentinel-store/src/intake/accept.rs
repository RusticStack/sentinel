use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{DeliveryId, RepoId, TenantId, UnixMillis};

use super::{Delivery, get, pr_for};
use crate::{Error, Result, sources};

pub const MAX_PENDING_PER_REPO: i64 = 1024;

/// How the caller proved a delivery's origin before handing it over. The adapter that verified it names the level;
/// the store records it with the delivery and the secret gate reads it back, so a run's provenance cannot claim it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authentication {
    /// No inbound authentication: a ref transition the controller observed itself (polling).
    Observed = 0,
    /// The repository's generic hook secret was presented.
    HookToken = 1,
    /// The forge's webhook signature verified.
    SignedWebhook = 2,
}

pub struct NewDelivery<'a> {
    pub authentication: Authentication,
    pub provider: &'a str,
    pub external_id: &'a str,
    pub event: &'a str,
    pub ref_name: &'a str,
    pub old_sha: &'a str,
    pub new_sha: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    Fresh(DeliveryId),
    Duplicate(DeliveryId),
}

impl Accepted {
    pub const fn id(self) -> DeliveryId {
        match self {
            Self::Fresh(id) | Self::Duplicate(id) => id,
        }
    }
    pub const fn duplicate(self) -> bool {
        matches!(self, Self::Duplicate(_))
    }
}

fn check(delivery: &NewDelivery<'_>) -> Result<()> {
    if delivery.provider.is_empty()
        || delivery.provider.len() > 32
        || delivery.event.is_empty()
        || delivery.event.len() > 64
        || !sentinel_protocol::intake::valid_delivery_id(delivery.external_id)
        || !sentinel_protocol::intake::valid_ref(delivery.ref_name)
        || !sentinel_protocol::intake::valid_sha(delivery.old_sha)
        || !sentinel_protocol::intake::valid_sha(delivery.new_sha)
    {
        return Err(Error::InvalidInput("delivery"));
    }
    Ok(())
}

#[derive(Debug)]
pub struct PrTerms<'a> {
    pub number: u64,
    pub action: &'a str,
    pub draft: bool,
    pub head_ref: &'a str,
    pub head_sha: &'a str,
    pub head_repo: u64,
    pub base_ref: &'a str,
    pub base_sha: &'a str,
    pub merge_sha: Option<&'a str>,
    /// When it was as the event tells it, by GitHub's clock.
    pub updated: Option<UnixMillis>,
}

fn check_pr(pr: &PrTerms<'_>) -> Result<()> {
    let invalid = pr.number == 0
        || pr.number > i64::MAX as u64
        || pr.action.is_empty()
        || pr.action.len() > 32
        || !valid_branch_name(pr.head_ref)
        || !valid_branch_name(pr.base_ref)
        || !sentinel_protocol::intake::valid_sha(pr.head_sha)
        || !sentinel_protocol::intake::valid_sha(pr.base_sha)
        || pr
            .merge_sha
            .is_some_and(|s| !sentinel_protocol::intake::valid_sha(s))
        || pr.head_repo == 0
        || pr.head_repo > i64::MAX as u64;
    if invalid {
        return Err(Error::InvalidInput("pull request"));
    }
    Ok(())
}

fn valid_branch_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 512
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("//")
        && !name.contains("..")
        && !name
            .bytes()
            .any(|b| b <= 32 || b == 127 || b"~^:?*[\\".contains(&b))
}

/// A merge-queue delivery's terms: the pair of commits GitHub merged into its
/// queue branch, and the branch the required checks belong to. The queue branch
/// identifies the group — GitHub names it for the base commit it was built on —
/// so a redelivery of the same group matches on both.
#[derive(Debug)]
pub struct MergeTerms<'a> {
    pub action: &'a str,
    pub head_ref: &'a str,
    pub head_sha: &'a str,
    pub base_ref: &'a str,
    pub base_sha: &'a str,
    pub head_repo: u64,
    pub reason: Option<&'a str>,
}

fn check_merge(merge: &MergeTerms<'_>) -> Result<()> {
    let invalid = merge.action.is_empty()
        || merge.action.len() > 32
        || !merge.head_ref.starts_with("refs/heads/")
        || !valid_branch_name(merge.head_ref)
        || !valid_branch_name(merge.base_ref)
        || !sentinel_protocol::intake::valid_sha(merge.head_sha)
        || !sentinel_protocol::intake::valid_sha(merge.base_sha)
        || merge.head_repo == 0
        || merge.head_repo > i64::MAX as u64
        || merge
            .reason
            .is_some_and(|r| r.is_empty() || r.len() > 64 || r.bytes().any(|b| b < 32 || b == 127));
    if invalid {
        return Err(Error::InvalidInput("merge group"));
    }
    Ok(())
}

pub fn accept(
    tx: &Transaction<'_>,
    repo: RepoId,
    delivery: &NewDelivery<'_>,
    pr: Option<&PrTerms<'_>>,
    now: UnixMillis,
) -> Result<Accepted> {
    accept_with_terms(tx, repo, delivery, pr, None, now)
}

pub fn accept_merge_group(
    tx: &Transaction<'_>,
    repo: RepoId,
    delivery: &NewDelivery<'_>,
    merge: &MergeTerms<'_>,
    now: UnixMillis,
) -> Result<Accepted> {
    accept_with_terms(tx, repo, delivery, None, Some(merge), now)
}

/// One delivery with either its pull-request or its merge-group terms (never both).
pub fn accept_with_terms(
    tx: &Transaction<'_>,
    repo: RepoId,
    delivery: &NewDelivery<'_>,
    pr: Option<&PrTerms<'_>>,
    merge: Option<&MergeTerms<'_>>,
    now: UnixMillis,
) -> Result<Accepted> {
    check(delivery)?;
    if let Some(pr) = pr {
        check_pr(pr)?;
    }
    if let Some(merge) = merge {
        check_merge(merge)?;
    }
    let tenant = sources::repo_tenant(tx, repo)?;
    let metadata = sources::load_metadata(tx, repo).map_err(|e| match e {
        Error::NotFound => Error::Forbidden,
        other => other,
    })?;
    if metadata.revoked {
        return Err(Error::Forbidden);
    }
    if let Some(existing) = find(tx, tenant, repo, delivery.provider, delivery.external_id)? {
        if existing.ref_name.as_deref() == Some(delivery.ref_name)
            && existing.old_sha.as_deref() == Some(delivery.old_sha)
            && existing.new_sha.as_deref() == Some(delivery.new_sha)
            && existing.event == delivery.event
        {
            return Ok(Accepted::Duplicate(existing.id));
        }
        return Err(Error::Conflict);
    }
    let pending: i64 = tx
        .prepare_cached(
            "SELECT count(*) FROM webhook_deliveries WHERE repo_id = ?1 AND state IN (0, 1)",
        )?
        .query_row([repo.as_bytes()], |r| r.get(0))?;
    if pending >= MAX_PENDING_PER_REPO {
        return Err(Error::Overloaded);
    }
    let id = DeliveryId::new();
    tx.prepare_cached(
        "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider, external_id,
            event, ref_name, old_sha, new_sha, state, received_ms, authentication)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?11)",
    )?
    .execute(params![
        id.as_bytes(),
        tenant.as_bytes(),
        repo.as_bytes(),
        delivery.provider,
        delivery.external_id,
        delivery.event,
        delivery.ref_name,
        delivery.old_sha,
        delivery.new_sha,
        now.0,
        delivery.authentication as i64
    ])?;
    if let Some(pr) = pr {
        tx.prepare_cached(
            "INSERT INTO pr_deliveries(delivery_id, tenant_id, repo_id, number, action, draft,
                head_ref, head_sha, head_repo_id, base_ref, base_sha, merge_sha, updated_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?
        .execute(params![
            id.as_bytes(),
            tenant.as_bytes(),
            repo.as_bytes(),
            pr.number as i64,
            pr.action,
            pr.draft,
            pr.head_ref,
            pr.head_sha,
            pr.head_repo as i64,
            pr.base_ref,
            pr.base_sha,
            pr.merge_sha,
            pr.updated.map(|at| at.0)
        ])?;
    }
    if let Some(merge) = merge {
        tx.prepare_cached(
            "INSERT INTO merge_deliveries(delivery_id, tenant_id, repo_id, action, head_ref,
                head_sha, base_ref, base_sha, head_repo_id, reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?
        .execute(params![
            id.as_bytes(),
            tenant.as_bytes(),
            repo.as_bytes(),
            merge.action,
            merge.head_ref,
            merge.head_sha,
            merge.base_ref,
            merge.base_sha,
            merge.head_repo as i64,
            merge.reason
        ])?;
    }
    Ok(Accepted::Fresh(id))
}

/// What a signed event says of its change, its sender and its repository.
#[derive(Clone, Copy, Debug, Default)]
pub struct Said<'a> {
    pub subject: Option<&'a str>,
    pub author: Option<&'a str>,
    /// The sender's account number at the provider.
    pub sender: Option<u64>,
    /// The slug of the App whose bot the sender is.
    pub sender_app: Option<&'a str>,
    pub default_branch: Option<&'a str>,
}

/// Keeps what the event says, for display beside the runs it starts.
pub fn describe(
    tx: &Transaction<'_>,
    repo: RepoId,
    delivery: DeliveryId,
    said: &Said<'_>,
) -> Result<()> {
    if said.subject.is_some() || said.author.is_some() || said.sender.is_some() {
        tx.prepare_cached(
            "UPDATE webhook_deliveries SET subject = ?2, author = ?3, sender_id = ?4, sender_app = ?5 WHERE id = ?1",
        )?
        .execute(params![
            delivery.as_bytes(),
            said.subject,
            said.author,
            said.sender.and_then(|id| i64::try_from(id).ok()),
            said.sender_app
        ])?;
    }
    if let Some(branch) = said.default_branch {
        crate::forge_repos::set_default_branch(tx, repo, Some(branch))?;
    }
    Ok(())
}

/// Takes the event of a pull request in once more, because somebody asked for it, as one right after the first: its checks
/// come in the place of the ones the first left, and whatever happened to the pull request since is still newer, also
/// when GitHub tells of it later.
pub(crate) fn accept_again(
    tx: &Transaction<'_>,
    id: DeliveryId,
    now: UnixMillis,
) -> Result<DeliveryId> {
    let first = get(tx, id)?;
    let pr = pr_for(tx, id)?.ok_or(Error::NotFound)?;
    let text = |value: &Option<String>| value.clone().ok_or(Error::Corrupt("delivery"));
    let again = accept(
        tx,
        first.repo,
        &NewDelivery {
            authentication: Authentication::SignedWebhook,
            provider: &first.provider,
            external_id: &format!("again-{}", DeliveryId::new()),
            event: &first.event,
            ref_name: &text(&first.ref_name)?,
            old_sha: &text(&first.old_sha)?,
            new_sha: &text(&first.new_sha)?,
        },
        Some(&PrTerms {
            number: pr.number,
            action: &pr.action,
            draft: pr.draft,
            head_ref: &pr.head_ref,
            head_sha: &pr.head_sha,
            head_repo: pr.head_repo,
            base_ref: &pr.base_ref,
            base_sha: &pr.base_sha,
            merge_sha: pr.merge_sha.as_deref(),
            updated: Some(UnixMillis(
                pr.updated.unwrap_or(first.received).0.min(first.received.0) + 1,
            )),
        }),
        now,
    )?
    .id();
    tx.prepare_cached(
        "UPDATE webhook_deliveries SET (subject, author, sender_id, sender_app) =
            (SELECT subject, author, sender_id, sender_app FROM webhook_deliveries WHERE id = ?2)
         WHERE id = ?1",
    )?
    .execute(params![again.as_bytes(), id.as_bytes()])?;
    Ok(again)
}

fn find(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    provider: &str,
    external_id: &str,
) -> Result<Option<Delivery>> {
    let row = conn
        .prepare_cached(
            "SELECT id FROM webhook_deliveries
             WHERE tenant_id = ?1 AND repo_id = ?2 AND provider = ?3 AND external_id = ?4",
        )?
        .query_row(
            params![tenant.as_bytes(), repo.as_bytes(), provider, external_id],
            |r| r.get::<_, [u8; 16]>(0),
        )
        .optional()?;
    match row {
        Some(bytes) => {
            let id = DeliveryId::from_bytes(bytes).map_err(|_| Error::Corrupt("delivery id"))?;
            get(conn, id).map(Some)
        }
        None => Ok(None),
    }
}
