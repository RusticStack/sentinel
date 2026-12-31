//! Acceptance commits before the sender is acknowledged. A delivery's tenant comes from its repository row,
//! never from the caller, and every caller authenticates before reaching this module.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::secret::Secret;
use sentinel_core::{DeliveryId, GithubAppId, RepoId, TenantId, UnixMillis, UserId};

use crate::registration::Authority;
use crate::{Error, Result, sources, sweep};

pub const MAX_PENDING_PER_REPO: i64 = 1024;
pub const MAX_ATTEMPTS: u32 = 8;
const BASE_BACKOFF_MS: i64 = 1_000;
const MAX_BACKOFF_MS: i64 = 5 * 60 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Ready,
    Ignored,
    Failed,
    Dispatched,
}

impl State {
    pub const fn code(self) -> i64 {
        match self {
            Self::Pending => 0,
            Self::Ready => 1,
            Self::Ignored => 2,
            Self::Failed => 3,
            Self::Dispatched => 4,
        }
    }

    const fn decode(code: i64) -> Option<Self> {
        Some(match code {
            0 => Self::Pending,
            1 => Self::Ready,
            2 => Self::Ignored,
            3 => Self::Failed,
            4 => Self::Dispatched,
            _ => return None,
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Ignored => "ignored",
            Self::Failed => "failed",
            Self::Dispatched => "dispatched",
        }
    }

    pub const fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Ready)
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "pending" => Self::Pending,
            "ready" => Self::Ready,
            "ignored" => Self::Ignored,
            "failed" => Self::Failed,
            "dispatched" => Self::Dispatched,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Delivery {
    pub id: DeliveryId,
    pub tenant: TenantId,
    pub repo: RepoId,
    pub provider: String,
    pub external_id: String,
    pub event: String,
    pub ref_name: Option<String>,
    pub old_sha: Option<String>,
    pub new_sha: Option<String>,
    pub state: State,
    pub reason: Option<String>,
    pub attempts: u32,
    pub received: UnixMillis,
    pub settled: Option<UnixMillis>,
    pub run: Option<sentinel_core::RunId>,
}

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

/// The slug of the GitHub App whose bot caused the event.
pub fn sender_app(conn: &Connection, delivery: DeliveryId) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT sender_app FROM webhook_deliveries WHERE id = ?1")?
        .query_row([delivery.as_bytes()], |r| r.get(0))
        .optional()?
        .flatten())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrDelivery {
    pub number: u64,
    pub action: String,
    pub draft: bool,
    pub head_ref: String,
    pub head_sha: String,
    pub head_repo: u64,
    pub base_ref: String,
    pub base_sha: String,
    pub merge_sha: Option<String>,
    /// When it was as the event tells it, by GitHub's clock.
    pub updated: Option<UnixMillis>,
}

pub fn pr_for(conn: &Connection, delivery: DeliveryId) -> Result<Option<PrDelivery>> {
    type Row = (
        i64,
        String,
        bool,
        String,
        String,
        i64,
        String,
        String,
        Option<String>,
        Option<i64>,
    );
    let row: Option<Row> = conn
        .prepare_cached(
            "SELECT number, action, draft, head_ref, head_sha, head_repo_id, base_ref, base_sha,
                    merge_sha, updated_ms
             FROM pr_deliveries WHERE delivery_id = ?1",
        )?
        .query_row([delivery.as_bytes()], |r| {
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
            ))
        })
        .optional()?;
    let Some((
        number,
        action,
        draft,
        head_ref,
        head_sha,
        head_repo,
        base_ref,
        base_sha,
        merge_sha,
        updated,
    )) = row
    else {
        return Ok(None);
    };
    Ok(Some(PrDelivery {
        number: u64::try_from(number).map_err(|_| Error::Corrupt("pull request number"))?,
        action,
        draft,
        head_ref,
        head_sha,
        head_repo: u64::try_from(head_repo).map_err(|_| Error::Corrupt("head repository"))?,
        base_ref,
        base_sha,
        merge_sha,
        updated: updated.map(UnixMillis),
    }))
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeDelivery {
    pub action: String,
    pub head_ref: String,
    pub head_sha: String,
    pub base_ref: String,
    pub base_sha: String,
    pub head_repo: u64,
    pub reason: Option<String>,
}

type MergeRow = (String, String, String, String, String, i64, Option<String>);

const MERGE_COLUMNS: &str = "m.action, m.head_ref, m.head_sha, m.base_ref, m.base_sha, \
    m.head_repo_id, m.reason";

fn map_merge(r: &rusqlite::Row<'_>) -> rusqlite::Result<MergeRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn decode_merge(row: MergeRow) -> Result<MergeDelivery> {
    let (action, head_ref, head_sha, base_ref, base_sha, head_repo, reason) = row;
    Ok(MergeDelivery {
        action,
        head_ref,
        head_sha,
        base_ref,
        base_sha,
        head_repo: u64::try_from(head_repo).map_err(|_| Error::Corrupt("head repository"))?,
        reason,
    })
}

pub fn merge_for(conn: &Connection, delivery: DeliveryId) -> Result<Option<MergeDelivery>> {
    let row: Option<MergeRow> = conn
        .prepare_cached(&format!(
            "SELECT {MERGE_COLUMNS} FROM merge_deliveries m WHERE m.delivery_id = ?1"
        ))?
        .query_row([delivery.as_bytes()], map_merge)
        .optional()?;
    row.map(decode_merge).transpose()
}

/// What a merge group's recorded deliveries say about one of them. A group is its commit
/// on its queue branch: a pull request queued again on the same base gets the same branch
/// name, and only the commit differs. So a `destroyed` that arrives after the next group's
/// request still means the group it names.
///
/// It says the run the group produced (one group produces one run, so this is both the
/// answer to a redelivery and the run a destroyed action cancels), whether a delivery
/// accepted before it is still waiting (this one is its duplicate, whoever reaches the
/// lane first), and whether the group has already gone away without a run — a destroyed or merged action settles any delivery of
/// it that arrives afterwards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeGroupState {
    pub run: Option<sentinel_core::RunId>,
    pub earlier_open: bool,
    pub gone: bool,
}

pub fn merge_group_state(
    conn: &Connection,
    delivery: &Delivery,
    head_ref: &str,
    head_sha: &str,
) -> Result<MergeGroupState> {
    let (tenant, repo, id) = (delivery.tenant, delivery.repo, delivery.id);
    let run: Option<[u8; 16]> = conn
        .prepare_cached(
            "SELECT d.run_id FROM webhook_deliveries d
             JOIN merge_deliveries m ON m.delivery_id = d.id
             WHERE d.tenant_id = ?1 AND d.repo_id = ?2 AND m.head_ref = ?3 AND m.head_sha = ?4
               AND d.state = 4
             ORDER BY d.received_ms DESC, d.id DESC LIMIT 1",
        )?
        .query_row(
            params![tenant.as_bytes(), repo.as_bytes(), head_ref, head_sha],
            |r| r.get(0),
        )
        .optional()?;
    let (earlier_open, gone): (bool, bool) = conn
        .prepare_cached(
            "SELECT
               EXISTS(SELECT 1 FROM webhook_deliveries d
                      JOIN merge_deliveries m ON m.delivery_id = d.id
                      WHERE d.tenant_id = ?1 AND d.repo_id = ?2 AND m.head_ref = ?3
                        AND m.head_sha = ?4 AND d.state IN (0, 1) AND d.id <> ?5
                        AND (d.received_ms < ?6 OR (d.received_ms = ?6 AND d.id < ?5))),
               EXISTS(SELECT 1 FROM webhook_deliveries d
                      JOIN merge_deliveries m ON m.delivery_id = d.id
                      WHERE d.tenant_id = ?1 AND d.repo_id = ?2 AND m.head_ref = ?3
                        AND m.head_sha = ?4 AND d.id <> ?5 AND d.reason IN ('merge_group_destroyed',
                        'merge_group_merged'))",
        )?
        .query_row(
            params![
                tenant.as_bytes(),
                repo.as_bytes(),
                head_ref,
                head_sha,
                id.as_bytes(),
                delivery.received.0
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
    Ok(MergeGroupState {
        run: match run {
            Some(bytes) => Some(
                sentinel_core::RunId::from_bytes(bytes).map_err(|_| Error::Corrupt("run_id"))?,
            ),
            None => None,
        },
        earlier_open,
        gone,
    })
}

/// Close a merge group: cancel the run it produced, settle every delivery of it
/// still waiting and settle this one, all in the caller's transaction, so a group
/// cannot be cancelled and dispatched at the same time. Returns the reason this
/// delivery settled with — `merge_group_destroyed` when a run had to be cancelled,
/// `merge_group_merged` when the group went away before anything ran.
pub fn destroy_merge_group(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    head_ref: &str,
    head_sha: &str,
    now: UnixMillis,
) -> Result<&'static str> {
    let state = merge_group_state(tx, delivery, head_ref, head_sha)?;
    if let Some(run) = state.run {
        crate::dispatch::cancel_run(tx, delivery.tenant, run, now)?;
    }
    let mut stmt = tx.prepare_cached(
        "SELECT d.id FROM webhook_deliveries d
         JOIN merge_deliveries m ON m.delivery_id = d.id
         WHERE d.tenant_id = ?1 AND d.repo_id = ?2 AND m.head_ref = ?3 AND m.head_sha = ?4
           AND d.state IN (0, 1) AND d.id <> ?5
         ORDER BY d.received_ms, d.id LIMIT 64",
    )?;
    let open = stmt
        .query_map(
            params![
                delivery.tenant.as_bytes(),
                delivery.repo.as_bytes(),
                head_ref,
                head_sha,
                delivery.id.as_bytes()
            ],
            |r| r.get::<_, [u8; 16]>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);
    for bytes in open {
        let open = DeliveryId::from_bytes(bytes).map_err(|_| Error::Corrupt("delivery id"))?;
        match settle(tx, open, Resolution::Ignored("merge_group_merged"), now) {
            Ok(()) | Err(Error::Conflict) => {}
            Err(e) => return Err(e),
        }
    }
    let reason = if state.run.is_some() {
        "merge_group_destroyed"
    } else {
        "merge_group_merged"
    };
    settle(tx, delivery.id, Resolution::Ignored(reason), now)?;
    Ok(reason)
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

pub fn authenticate(conn: &Connection, presented: &Secret) -> Result<Option<(TenantId, RepoId)>> {
    let row = conn
        .prepare_cached(
            "SELECT t.tenant_id, t.repo_id FROM source_intake_tokens t
             JOIN tenants n ON n.id = t.tenant_id AND n.active = 1
             WHERE t.token_digest = ?1",
        )?
        .query_row([presented.digest().0], |r| {
            Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, [u8; 16]>(1)?))
        })
        .optional()?;
    let Some((tenant, repo)) = row else {
        return Ok(None);
    };
    Ok(Some((
        TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
    )))
}

pub fn hook_token_text(secret: &Secret) -> String {
    let mut text = String::with_capacity(
        sentinel_protocol::intake::HOOK_TOKEN_PREFIX.len() + Secret::TEXT_LEN,
    );
    text.push_str(sentinel_protocol::intake::HOOK_TOKEN_PREFIX);
    secret.expose(&mut text);
    text
}

pub fn hook_token_parse(text: &str) -> Option<Secret> {
    Secret::parse(text.strip_prefix(sentinel_protocol::intake::HOOK_TOKEN_PREFIX)?)
}

pub fn issue_token(
    tx: &Transaction<'_>,
    authority: Authority,
    repo: RepoId,
    now: UnixMillis,
) -> Result<Secret> {
    let tenant = tenant_admin_of(tx, authority, repo)?;
    if sources::load_metadata(tx, repo)?.revoked {
        return Err(Error::NotFound);
    }
    let secret = Secret::generate();
    tx.prepare_cached("DELETE FROM source_intake_tokens WHERE repo_id = ?1")?
        .execute([repo.as_bytes()])?;
    tx.prepare_cached(
        "INSERT INTO source_intake_tokens(token_digest, repo_id, tenant_id, created_ms)
         VALUES (?1, ?2, ?3, ?4)",
    )?
    .execute(params![
        secret.digest().0,
        repo.as_bytes(),
        tenant.as_bytes(),
        now.0
    ])?;
    audit(tx, tenant, repo, authority.actor(), "hook-token", now)?;
    Ok(secret)
}

pub fn revoke_token(
    tx: &Transaction<'_>,
    authority: Authority,
    repo: RepoId,
    now: UnixMillis,
) -> Result<()> {
    let tenant = tenant_admin_of(tx, authority, repo)?;
    let removed = tx
        .prepare_cached("DELETE FROM source_intake_tokens WHERE repo_id = ?1")?
        .execute([repo.as_bytes()])?;
    if removed == 0 {
        return Err(Error::NotFound);
    }
    audit(
        tx,
        tenant,
        repo,
        authority.actor(),
        "hook-token-revoked",
        now,
    )
}

fn tenant_admin_of(tx: &Transaction<'_>, authority: Authority, repo: RepoId) -> Result<TenantId> {
    match authority.principal() {
        Some(principal) => {
            let tenant = crate::auth::require_repo(
                tx,
                principal,
                repo,
                sentinel_core::auth::Permissions::READ,
            )?;
            crate::auth::require_tenant_admin(tx, principal, tenant)?;
            Ok(tenant)
        }
        None => sources::repo_tenant(tx, repo),
    }
}

pub fn token_issued(conn: &Connection, repo: RepoId) -> Result<Option<UnixMillis>> {
    Ok(conn
        .prepare_cached("SELECT created_ms FROM source_intake_tokens WHERE repo_id = ?1")?
        .query_row([repo.as_bytes()], |r| r.get::<_, i64>(0))
        .optional()?
        .map(UnixMillis))
}

/// `app` is the App whose secret the webhook was verified with.
pub fn github_target(
    conn: &Connection,
    app: GithubAppId,
    installation_external_id: &str,
    forge_repo_id: i64,
) -> Result<(TenantId, RepoId)> {
    let row = conn
        .prepare_cached(
            "SELECT b.tenant_id, b.repo_id FROM source_bindings b
             JOIN installations i ON i.id = b.installation_id
                AND i.tenant_id = b.tenant_id AND i.app_id = ?3
                AND i.external_id = ?1 AND i.suspended = 0
             JOIN tenants t ON t.id = b.tenant_id AND t.active = 1
             WHERE b.forge_repo_id = ?2 AND b.revoked = 0",
        )?
        .query_row(
            params![installation_external_id, forge_repo_id, app.as_bytes()],
            |r| Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, [u8; 16]>(1)?)),
        )
        .optional()?;
    let Some((tenant, repo)) = row else {
        return Err(Error::NotFound);
    };
    Ok((
        TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
    ))
}

const COLUMNS: &str = "id, tenant_id, repo_id, provider, external_id, event, ref_name, old_sha, \
    new_sha, state, reason, attempts, received_ms, settled_ms, run_id";

type Fields = (
    [u8; 16],
    [u8; 16],
    [u8; 16],
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
    Option<String>,
    i64,
    i64,
    Option<i64>,
    Option<[u8; 16]>,
);

fn map_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Fields> {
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
    ))
}

fn decode(row: Fields) -> Result<Delivery> {
    let (
        id,
        tenant,
        repo,
        provider,
        external_id,
        event,
        ref_name,
        old_sha,
        new_sha,
        state,
        reason,
        attempts,
        received,
        settled,
        run,
    ) = row;
    Ok(Delivery {
        id: DeliveryId::from_bytes(id).map_err(|_| Error::Corrupt("delivery id"))?,
        tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        provider,
        external_id,
        event,
        ref_name,
        old_sha,
        new_sha,
        state: State::decode(state).ok_or(Error::Corrupt("delivery state"))?,
        reason,
        attempts: u32::try_from(attempts).map_err(|_| Error::Corrupt("delivery attempts"))?,
        received: UnixMillis(received),
        settled: settled.map(UnixMillis),
        run: match run {
            Some(bytes) => Some(
                sentinel_core::RunId::from_bytes(bytes).map_err(|_| Error::Corrupt("run_id"))?,
            ),
            None => None,
        },
    })
}

pub fn get(conn: &Connection, id: DeliveryId) -> Result<Delivery> {
    let row = conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM webhook_deliveries WHERE id = ?1"
        ))?
        .query_row([id.as_bytes()], map_row)
        .optional()?
        .ok_or(Error::NotFound)?;
    decode(row)
}

pub fn list(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    state: Option<State>,
    limit: u16,
) -> Result<Vec<Delivery>> {
    if !(1..=100).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM webhook_deliveries
         WHERE tenant_id = ?1 AND repo_id = ?2 AND (?3 IS NULL OR state = ?3)
         ORDER BY received_ms DESC, id LIMIT ?4"
    ))?;
    let rows = stmt.query_map(
        params![
            tenant.as_bytes(),
            repo.as_bytes(),
            state.map(State::code),
            limit
        ],
        map_row,
    )?;
    rows.map(|row| decode(row?)).collect()
}

pub fn last_dispatched(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    ref_name: &str,
) -> Result<Option<Delivery>> {
    let row = conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM webhook_deliveries
             WHERE tenant_id = ?1 AND repo_id = ?2 AND ref_name = ?3 AND state = 4
             AND event != 'pull_request'
             ORDER BY settled_ms DESC, id DESC LIMIT 1"
        ))?
        .query_row(
            params![tenant.as_bytes(), repo.as_bytes(), ref_name],
            map_row,
        )
        .optional()?;
    row.map(decode).transpose()
}

pub(crate) const STARTED_BY_HAND_SQL: &str = "SELECT 1 FROM run_provenance
     WHERE tenant_id = (SELECT tenant_id FROM repos WHERE id = ?1) AND repo_id = ?1 AND ref_name = ?2
       AND created_ms BETWEEN ?4 AND ?5 AND pipeline_sha = ?3 AND trigger = 'manual'
       AND pipeline_path IS NOT NULL LIMIT 1";

/// Whether somebody started this commit of the ref by hand in that time, with the pipeline file it has.
pub fn started_by_hand(
    conn: &Connection,
    repo: RepoId,
    (ref_name, commit): (&str, &str),
    (from, to): (UnixMillis, UnixMillis),
) -> Result<bool> {
    Ok(conn.prepare_cached(STARTED_BY_HAND_SQL)?.exists(params![
        repo.as_bytes(),
        ref_name,
        commit,
        from.0,
        to.0
    ])?)
}

pub(crate) const LAST_OF_PULL_SQL: &str = "SELECT d.id FROM pr_deliveries p
     CROSS JOIN webhook_deliveries d ON d.id = p.delivery_id
     WHERE p.repo_id = ?1 AND p.number = ?2 AND p.tenant_id = ?3 AND d.state = 4
     ORDER BY d.settled_ms DESC, d.id DESC LIMIT 1";

/// The last event of a pull request that ran. Another one with the same head and base has a merge and a verdict of its
/// own.
pub fn last_dispatched_pull(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    number: u64,
) -> Result<Option<Delivery>> {
    let number = i64::try_from(number).map_err(|_| Error::InvalidInput("pull request"))?;
    let id: Option<[u8; 16]> = conn
        .prepare_cached(LAST_OF_PULL_SQL)?
        .query_row(params![repo.as_bytes(), number, tenant.as_bytes()], |r| {
            r.get(0)
        })
        .optional()?;
    id.map(|id| {
        let id = DeliveryId::from_bytes(id).map_err(|_| Error::Corrupt("delivery_id"))?;
        get(conn, id)
    })
    .transpose()
}

pub fn due(conn: &Connection, state: State, now: UnixMillis, limit: u16) -> Result<Vec<Delivery>> {
    due_where(conn, state, now, usize::from(limit), |_, _| true)
}

/// Up to `limit` due deliveries `take` accepts, oldest first. A tenant or repository it refuses costs a walk
/// over its rows, never a place in the answer, so one backlog cannot hide another tenant's work.
pub fn due_where(
    conn: &Connection,
    state: State,
    now: UnixMillis,
    limit: usize,
    mut take: impl FnMut(TenantId, RepoId) -> bool,
) -> Result<Vec<Delivery>> {
    if !state.is_open() {
        return Ok(Vec::new());
    }
    // The literal IN (0, 1) lets SQLite pick the partial deliveries_open index; a bound state alone does not.
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM webhook_deliveries
         WHERE state IN (0, 1) AND state = ?1
           AND (next_attempt_ms IS NULL OR next_attempt_ms <= ?2)
         ORDER BY received_ms, id"
    ))?;
    let rows = stmt.query(params![state.code(), now.0])?;
    sweep::decoded_where(rows, limit, "webhook_deliveries", |row| {
        let tenant = TenantId::from_bytes(row.get(1)?).map_err(|_| Error::Corrupt("tenant_id"))?;
        let repo = RepoId::from_bytes(row.get(2)?).map_err(|_| Error::Corrupt("repo_id"))?;
        if !take(tenant, repo) {
            return Ok(None);
        }
        decode(map_row(row)?).map(Some)
    })
}

pub(crate) const NEXT_DUE_SQL: &str =
    "SELECT MIN(COALESCE(next_attempt_ms, 0)) FROM webhook_deliveries WHERE state IN (0, 1)";

/// When the next open delivery is due; one that was never put off is due at once.
pub fn next_due(conn: &Connection) -> Result<Option<UnixMillis>> {
    let at: Option<i64> = conn
        .prepare_cached(NEXT_DUE_SQL)?
        .query_row([], |r| r.get(0))?;
    Ok(at.map(UnixMillis))
}

pub fn any_due(conn: &Connection, state: State, now: UnixMillis) -> Result<bool> {
    if !state.is_open() {
        return Ok(false);
    }
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM webhook_deliveries
               WHERE state IN (0, 1) AND state = ?1
                 AND (next_attempt_ms IS NULL OR next_attempt_ms <= ?2))",
        )?
        .query_row(params![state.code(), now.0], |r| r.get(0))?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    Ready,
    Ignored(&'static str),
    Failed(&'static str),
}

impl Resolution {
    pub fn describe(self) -> String {
        match self {
            Self::Ready => "ready".into(),
            Self::Ignored(reason) => format!("ignored:{reason}"),
            Self::Failed(reason) => format!("failed:{reason}"),
        }
    }
}

pub fn validate(conn: &Connection, delivery: &Delivery) -> Result<Resolution> {
    // Only NotFound is a verdict; any other error is a store fault and must not settle the delivery.
    match sources::repo_tenant(conn, delivery.repo) {
        Ok(_) => {}
        Err(Error::NotFound) => return Ok(Resolution::Failed("tenant_suspended")),
        Err(e) => return Err(e),
    }
    let metadata = match sources::load_metadata(conn, delivery.repo) {
        Ok(metadata) => metadata,
        Err(Error::NotFound) => return Ok(Resolution::Failed("binding_revoked")),
        Err(e) => return Err(e),
    };
    if metadata.revoked {
        return Ok(Resolution::Failed("binding_revoked"));
    }
    // A runner-mode job names its own commit and carries no ref, so no binding ref gates
    // it: what decides it is the tenant's switch and the installation's permissions, at
    // resolution, where a refusal is visible and never retried.
    if delivery.event == crate::runner::EVENT {
        return Ok(Resolution::Ready);
    }
    let (Some(ref_name), Some(new_sha)) = (&delivery.ref_name, &delivery.new_sha) else {
        return Ok(Resolution::Ignored("no_ref"));
    };
    // Whether a pipeline wants to hear of a deletion stands on the default branch, which only the resolver reads.
    if sentinel_protocol::intake::is_zero_sha(new_sha) {
        return Ok(
            if delivery.event != "merge_group" && metadata.binding.allows(ref_name) {
                Resolution::Ready
            } else {
                Resolution::Ignored("ref_deleted")
            },
        );
    }
    // A merge group's ref is GitHub's own queue branch, which names the group and
    // the base commit it was built on; no binding can list it, so the base branch it
    // targets is what the binding gates (checked before this, as for any delivery).
    if delivery.event != "merge_group" && !metadata.binding.allows(ref_name) {
        return Ok(Resolution::Failed("ref_not_allowed"));
    }
    Ok(Resolution::Ready)
}

pub fn settle(
    tx: &Transaction<'_>,
    id: DeliveryId,
    resolution: Resolution,
    now: UnixMillis,
) -> Result<()> {
    settle_with(tx, id, resolution, None, now)
}

/// Settle with what is wrong beyond the reason, for the check the outcome owes: text the controller
/// composed, never a copy of the pipeline file.
pub fn settle_with(
    tx: &Transaction<'_>,
    id: DeliveryId,
    resolution: Resolution,
    detail: Option<&str>,
    now: UnixMillis,
) -> Result<()> {
    let (reason, detail) = end(tx, id, resolution, detail, now)?;
    if let Some(reason) = reason {
        crate::checks::record_delivery(tx, id, reason, detail.as_deref(), now)?;
    }
    Ok(())
}

/// Settles a delivery that runs nothing because each of these pipelines was refused, at least one.
pub fn settle_refused(
    tx: &Transaction<'_>,
    id: DeliveryId,
    refused: &[Refusal],
    now: UnixMillis,
) -> Result<()> {
    let first = refused.first().ok_or(Error::Conflict)?;
    let detail = describe_refusals(refused);
    end(
        tx,
        id,
        Resolution::Ignored(first.reason),
        Some(&detail),
        now,
    )?;
    crate::checks::record_refusals(tx, id, refused, now)
}

fn end(
    tx: &Transaction<'_>,
    id: DeliveryId,
    resolution: Resolution,
    detail: Option<&str>,
    now: UnixMillis,
) -> Result<(Option<&'static str>, Option<String>)> {
    let (state, reason) = match resolution {
        Resolution::Ready => (State::Ready, None),
        Resolution::Ignored(reason) => (State::Ignored, Some(reason)),
        Resolution::Failed(reason) => (State::Failed, Some(reason)),
    };
    // Attempts that failed for a while leave what the last one met.
    let detail: Option<String> = tx
        .prepare_cached(
            "UPDATE webhook_deliveries SET state = ?2, reason = ?3, settled_ms = ?4, detail = COALESCE(?5, detail)
             WHERE id = ?1 AND state IN (0, 1) RETURNING detail",
        )?
        .query_row(
            params![
                id.as_bytes(),
                state.code(),
                reason,
                now.0,
                detail.map(bounded_detail)
            ],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Error::Conflict)?;
    Ok((reason, detail))
}

const MAX_DETAIL_CHARS: usize = 1024;

/// A detail as it is stored and shown: lines of text, nothing that moves what is shown around it.
fn bounded_detail(detail: &str) -> Option<String> {
    let text: String = detail
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .take(MAX_DETAIL_CHARS)
        .collect();
    (!text.is_empty()).then_some(text)
}

/// What an attempt that will be made again met, for whoever looks in between.
pub fn note(tx: &Transaction<'_>, id: DeliveryId, detail: &str) -> Result<()> {
    tx.prepare_cached(
        "UPDATE webhook_deliveries SET detail = ?2 WHERE id = ?1 AND state IN (0, 1)",
    )?
    .execute(params![id.as_bytes(), bounded_detail(detail)])?;
    Ok(())
}

/// A delivery as a person reads it.
#[derive(Clone, Debug)]
pub struct Record {
    pub delivery: Delivery,
    /// The commit's subject line, or the pull request's title.
    pub subject: Option<String>,
    /// Why it, or a pipeline it matched, did not run, or what it waits for.
    pub detail: Option<String>,
    /// When an open one is looked at again.
    pub next_attempt: Option<UnixMillis>,
}

pub fn records_sql() -> String {
    format!(
        "SELECT {COLUMNS}, subject, detail, CASE WHEN state IN (0, 1) THEN next_attempt_ms END
         FROM webhook_deliveries
         WHERE tenant_id = ?1 AND repo_id = ?2 ORDER BY received_ms DESC, id DESC LIMIT ?3"
    )
}

/// The repository's newest deliveries. The caller has authorized the repository.
pub fn records(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    limit: u16,
) -> Result<Vec<Record>> {
    let mut stmt = conn.prepare_cached(&records_sql())?;
    let mut rows = stmt.query(params![tenant.as_bytes(), repo.as_bytes(), limit])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        records.push(Record {
            delivery: decode(map_row(row)?)?,
            subject: row.get(15)?,
            detail: row.get(16)?,
            next_attempt: row.get::<_, Option<i64>>(17)?.map(UnixMillis),
        });
    }
    Ok(records)
}

/// Whether the controller saw the change itself, so that nobody has said who made it.
pub fn observed(conn: &Connection, id: DeliveryId) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT authentication = 0 FROM webhook_deliveries WHERE id = ?1")?
        .query_row([id.as_bytes()], |r| r.get(0))
        .optional()?
        .unwrap_or(false))
}

/// GitHub never said whether the pull request can be merged.
pub const MERGE_UNANSWERED: &str = "merge_unanswered";

/// A pipeline the delivery matched that cannot run, beside others of the same document that can.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub pipeline: Option<String>,
    pub reason: &'static str,
    pub detail: String,
}

/// The reason of a dispatched delivery whose document also has pipelines that were refused.
pub const PIPELINES_REFUSED: &str = "pipelines_refused";

/// Record the pipelines a dispatched delivery could not run, in the transaction that ran the others.
/// Each has a check of its own.
pub fn refuse_pipelines(
    tx: &Transaction<'_>,
    id: DeliveryId,
    refused: &[Refusal],
    now: UnixMillis,
) -> Result<()> {
    if refused.is_empty() {
        return Ok(());
    }
    let detail = describe_refusals(refused);
    tx.prepare_cached(
        "UPDATE webhook_deliveries SET reason = ?2, detail = ?3 WHERE id = ?1 AND state = 4",
    )?
    .execute(params![
        id.as_bytes(),
        PIPELINES_REFUSED,
        bounded_detail(&detail)
    ])?;
    crate::checks::record_refusals(tx, id, refused, now)
}

pub fn describe_refusals(refused: &[Refusal]) -> String {
    let mut out = String::new();
    for refusal in refused {
        if !out.is_empty() {
            out.push('\n');
        }
        if let Some(name) = &refusal.pipeline {
            out.push_str("pipelines.");
            out.push_str(name);
            out.push_str(": ");
        }
        out.push_str(&refusal.detail);
    }
    out
}

pub fn settle_dispatched(
    tx: &Transaction<'_>,
    id: DeliveryId,
    run: sentinel_core::RunId,
    now: UnixMillis,
) -> Result<()> {
    let changed = tx
        .prepare_cached(
            "UPDATE webhook_deliveries SET state = 4, reason = NULL, settled_ms = ?2, run_id = ?3
         WHERE id = ?1 AND state = 1",
        )?
        .execute(params![id.as_bytes(), now.0, run.as_bytes()])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// A delivery that produced a runner-mode job. GitHub orchestrates that job, so the delivery
/// dispatches no run of Sentinel's own — and `dispatched` is defined by having one, which the
/// table's check enforces — so it settles `ignored:runner_job`: nothing is owed, nothing
/// retries, and the job row is the durable record it produced.
pub fn settle_runner(tx: &Transaction<'_>, id: DeliveryId, now: UnixMillis) -> Result<()> {
    settle(tx, id, Resolution::Ignored("runner_job"), now)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    Scheduled { attempts: u32, next_attempt_ms: i64 },
    Exhausted,
}

pub fn retry(
    tx: &Transaction<'_>,
    id: DeliveryId,
    now: UnixMillis,
    exhausted: Resolution,
) -> Result<Retry> {
    let attempts: i64 = tx
        .prepare_cached(
            "SELECT attempts FROM webhook_deliveries WHERE id = ?1 AND state IN (0, 1)",
        )?
        .query_row([id.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::Conflict)?;
    let next = u32::try_from(attempts.saturating_add(1)).unwrap_or(u32::MAX);
    reschedule(tx, id, next, now, exhausted)
}

/// Record that an attempt at `delivery` is about to do work that may not come back: if the process
/// dies in it, the delivery is due again after this attempt's back-off, and one that kills the process
/// every time is settled once the budget is spent. `defer` counts the same attempt, not another.
pub fn begin(tx: &Transaction<'_>, delivery: &Delivery, now: UnixMillis) -> Result<Retry> {
    if delivery.attempts >= MAX_ATTEMPTS {
        settle(
            tx,
            delivery.id,
            Resolution::Failed("resolution_attempts"),
            now,
        )?;
        return Ok(Retry::Exhausted);
    }
    schedule_attempt(tx, delivery.id, delivery.attempts + 1, now)
}

/// How long an event waits for a server that limits requests or is down. Docker Hub counts pulls over 6 hours.
pub const WAIT_MS: i64 = 6 * 60 * 60 * 1000;
/// The longest one goes without another look, in which a newer event or a changed credential counts.
const MAX_PAUSE_MS: i64 = 15 * 60 * 1000;

/// When an event that has waited for `age_ms` is looked at again: when the server asked for it, and otherwise less and
/// less often.
pub(crate) fn pause_ms(age_ms: i64, asked: std::time::Duration) -> i64 {
    let asked = i64::try_from(asked.as_millis()).unwrap_or(i64::MAX);
    (age_ms / 2)
        .clamp(2 * BASE_BACKOFF_MS, MAX_BACKOFF_MS)
        .max(asked.saturating_add(BASE_BACKOFF_MS))
        .min(MAX_PAUSE_MS)
}

/// Puts `delivery`, as it was read, off without spending an attempt: a server asked it to come back later. The caller
/// stops waiting after [`WAIT_MS`].
pub fn wait(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    now: UnixMillis,
    asked: std::time::Duration,
) -> Result<()> {
    let at = now.0 + pause_ms(now.0 - delivery.received.0, asked);
    let changed = tx
        .prepare_cached(
            "UPDATE webhook_deliveries SET attempts = ?2, next_attempt_ms = ?3
             WHERE id = ?1 AND state IN (0, 1)",
        )?
        .execute(params![delivery.id.as_bytes(), delivery.attempts, at])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// How long, in seconds, the event of a pull request rests after each look for GitHub's test merge: about 15 minutes in
/// all, most of the looks soon, because GitHub is mostly done in seconds.
const MERGE_PAUSES_S: [i64; MAX_ATTEMPTS as usize - 1] = [2, 4, 10, 30, 90, 240, 540];

/// GitHub has no test merge for `delivery`, as it was read, and did not say that there is a conflict. `met` is what it
/// said instead, and `asked` how long it wants to be left alone.
pub fn await_merge(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    met: Option<&str>,
    asked: std::time::Duration,
    now: UnixMillis,
) -> Result<Retry> {
    note(tx, delivery.id, met.unwrap_or_default())?;
    let Some(pause) = MERGE_PAUSES_S.get(delivery.attempts as usize) else {
        settle(tx, delivery.id, Resolution::Ignored(MERGE_UNANSWERED), now)?;
        return Ok(Retry::Exhausted);
    };
    let asked = i64::try_from(asked.as_millis()).unwrap_or(i64::MAX);
    let pause = (pause * 1000).max(asked.min(MAX_PAUSE_MS));
    attempt_at(tx, delivery.id, delivery.attempts + 1, now.0 + pause)
}

/// The attempt at `delivery`, as it was read, failed in a way another one may not.
pub fn defer(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    now: UnixMillis,
    exhausted: Resolution,
) -> Result<Retry> {
    reschedule(tx, delivery.id, delivery.attempts + 1, now, exhausted)
}

fn reschedule(
    tx: &Transaction<'_>,
    id: DeliveryId,
    attempt: u32,
    now: UnixMillis,
    exhausted: Resolution,
) -> Result<Retry> {
    debug_assert!(
        !matches!(exhausted, Resolution::Ready),
        "an exhausted retry must settle"
    );
    if attempt >= MAX_ATTEMPTS {
        settle(tx, id, exhausted, now)?;
        return Ok(Retry::Exhausted);
    }
    schedule_attempt(tx, id, attempt, now)
}

fn schedule_attempt(
    tx: &Transaction<'_>,
    id: DeliveryId,
    attempt: u32,
    now: UnixMillis,
) -> Result<Retry> {
    attempt_at(tx, id, attempt, now.0.saturating_add(backoff_ms(attempt)))
}

fn attempt_at(
    tx: &Transaction<'_>,
    id: DeliveryId,
    attempt: u32,
    next_attempt_ms: i64,
) -> Result<Retry> {
    let changed = tx
        .prepare_cached(
            "UPDATE webhook_deliveries SET attempts = ?2, next_attempt_ms = ?3
         WHERE id = ?1 AND state IN (0, 1)",
        )?
        .execute(params![id.as_bytes(), attempt, next_attempt_ms])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(Retry::Scheduled {
        attempts: attempt,
        next_attempt_ms,
    })
}

pub fn backoff_ms(attempts: u32) -> i64 {
    BASE_BACKOFF_MS
        .saturating_mul(1i64 << attempts.min(20))
        .min(MAX_BACKOFF_MS)
}

pub fn resolve_due(
    tx: &Transaction<'_>,
    now: UnixMillis,
    limit: u16,
) -> Result<Vec<(DeliveryId, Resolution)>> {
    let due = due(tx, State::Pending, now, limit)?;
    let mut settled = Vec::with_capacity(due.len());
    for delivery in due {
        let attempt = sweep::isolated(tx, || {
            let resolution = validate(tx, &delivery)?;
            settle(tx, delivery.id, resolution, now)?;
            Ok(resolution)
        })?;
        if let Ok(resolution) = attempt {
            settled.push((delivery.id, resolution));
            continue;
        }
        let exhausted = Resolution::Failed("resolution_attempts");
        match sweep::isolated(tx, || retry(tx, delivery.id, now, exhausted))? {
            Ok(Retry::Exhausted) => settled.push((delivery.id, exhausted)),
            Ok(Retry::Scheduled { .. }) => {}
            Err(_) => crate::skipped::note_blob("webhook_deliveries", delivery.id.as_bytes()),
        }
    }
    Ok(settled)
}

/// One pipeline of a delivery that is about to run, with everything it needs pinned.
pub struct Part<'a> {
    pub spec: &'a sentinel_pipeline::RunSpec,
    pub images: &'a [(String, String)],
    pub provenance: &'a crate::provenance::Provenance,
    /// The jobs the change does not concern, by their place in the pipeline; empty when all of them run.
    pub left_out: &'a [bool],
}

/// Run every pipeline a delivery matched: one run each, in the document's order, and the delivery
/// settles once, in the same transaction that created them all, so a crash leaves either every run
/// or none. The run the delivery names is the first one's; every run carries the delivery id in its
/// provenance, and every publication the delivery owes is against that id.
pub fn dispatch_all(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    parts: &[Part<'_>],
    now: UnixMillis,
) -> Result<sentinel_core::RunId> {
    if delivery.state != State::Ready {
        return Err(Error::Conflict);
    }
    let mut first: Option<sentinel_core::RunId> = None;
    for part in parts {
        if part.images.len() != part.spec.pipeline.jobs.len() {
            return Err(Error::InvalidInput("resolved images"));
        }
        let run = create(tx, delivery.tenant, delivery.repo, part, now)?;
        first = first.or(Some(run));
    }
    let run = first.ok_or(Error::InvalidInput("a dispatched delivery runs a pipeline"))?;
    settle_dispatched(tx, delivery.id, run, now)?;
    Ok(run)
}

/// The run one pipeline of a delivery creates, with its images pinned and its checks recorded.
fn create(
    tx: &Transaction<'_>,
    tenant: sentinel_core::TenantId,
    repo: sentinel_core::RepoId,
    part: &Part<'_>,
    now: UnixMillis,
) -> Result<sentinel_core::RunId> {
    let run = sentinel_core::RunId::new();
    let jobs =
        crate::runs::create_run_without(tx, tenant, repo, run, part.spec, part.left_out, now)?;
    for (job, (digest, platform)) in jobs.iter().zip(part.images) {
        crate::runs::resolve_image(tx, tenant, *job, digest, platform)?;
    }
    crate::provenance::insert(tx, part.provenance, run, now)?;
    crate::runs::apply_concurrency(tx, tenant, run, now)?;
    crate::dispatch::release_dependents(tx, tenant, run, now)?;
    crate::checks::record_run(tx, tenant, run, now)?;
    Ok(run)
}

pub fn dispatch(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    spec: &sentinel_pipeline::RunSpec,
    images: &[(String, String)],
    provenance: &crate::provenance::Provenance,
    now: UnixMillis,
) -> Result<sentinel_core::RunId> {
    dispatch_all(
        tx,
        delivery,
        &[Part {
            spec,
            images,
            provenance,
            left_out: &[],
        }],
        now,
    )
}

pub fn purge_settled(tx: &Transaction<'_>, before: UnixMillis, limit: u32) -> Result<usize> {
    tx.prepare_cached(
        "DELETE FROM check_pulls WHERE closed = 1 AND (repo_id, number, event) IN (
            SELECT repo_id, number, event FROM check_pulls WHERE closed = 1 AND at_ms <= ?1 LIMIT ?2)",
    )?
    .execute(params![before.0, limit])?;
    Ok(tx
        .prepare_cached(
            "DELETE FROM webhook_deliveries WHERE id IN (
            SELECT id FROM webhook_deliveries
             WHERE state NOT IN (0, 1) AND run_id IS NULL AND settled_ms <= ?1
               AND NOT EXISTS (SELECT 1 FROM check_publications p
                               WHERE p.delivery_id = webhook_deliveries.id)
            ORDER BY settled_ms LIMIT ?2)",
        )?
        .execute(params![before.0, limit])?)
}

pub(crate) fn audit(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    actor: Option<UserId>,
    action: &str,
    now: UnixMillis,
) -> Result<()> {
    let version = sources::load_metadata(tx, repo)
        .map(|m| m.version)
        .unwrap_or(1) as i64;
    tx.prepare_cached(
        "INSERT INTO source_audit(tenant_id, repo_id, version, actor, action, at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        version,
        actor.map(|a| *a.as_bytes()),
        action,
        now.0
    ])?;
    Ok(())
}
