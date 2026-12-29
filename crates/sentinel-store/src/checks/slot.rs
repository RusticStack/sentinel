//! The checks of one name on one commit. Several events can be about a commit: the push of a branch, a tag, the pull
//! requests that offer it. Each run has a check run of its own on GitHub, and GitHub does not say which of several with
//! one name a branch rule goes by. So none may be better than the worst verdict that counts: once that is final, all of
//! them say it.

use std::borrow::Cow;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{DeliveryId, JobId, RepoId, RunId, UnixMillis};

use super::{
    AGGREGATE_SCOPE, Conclusion, MAX_SUMMARY_CHARS, Status, aggregate_of, delivery_content,
    job_content,
};
use crate::{Error, Result, runs::SkipReason};

/// Checks of one name on one commit that are looked at. A commit with more gets no verdict that lets it through.
pub(super) const MOST: usize = 256;

pub(super) const SLOT_SQL: &str =
    "SELECT c.id, c.run_id, c.delivery_id, c.scope, c.status, c.conclusion, c.state,
        COALESCE(p.pr_number, w.number), COALESCE(p.trigger, d.event) = 'merge_group',
        COALESCE(p.ref_name, d.ref_name), COALESCE(d.received_ms, p.created_ms, c.created_ms),
        COALESCE(d.id, c.run_id), d.reason, d.detail, c.title, c.summary
     FROM check_publications c
     LEFT JOIN run_provenance p ON p.run_id = c.run_id
     LEFT JOIN webhook_deliveries d ON d.id = COALESCE(c.delivery_id, p.delivery_id)
     LEFT JOIN pr_deliveries w ON w.delivery_id = d.id
     WHERE c.repo_id = ?1 AND c.head_sha = ?2 AND c.name = ?3 LIMIT 257";

pub(super) const CLOSED_SQL: &str = "SELECT w.action = 'closed' FROM pr_deliveries w
     JOIN webhook_deliveries d ON d.id = w.delivery_id
     WHERE w.repo_id = ?1 AND w.head_sha = ?2 AND w.number = ?3
     ORDER BY d.received_ms DESC, d.id DESC LIMIT 1";

/// What a check says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Content {
    pub status: Status,
    pub conclusion: Option<Conclusion>,
    pub title: Cow<'static, str>,
    pub summary: String,
}

impl Content {
    /// Lower is worse. Whatever does not satisfy a required check comes before what is not known yet, and that before
    /// whatever does.
    fn rank(&self) -> u8 {
        match self.conclusion {
            Some(Conclusion::Failure) => 0,
            Some(Conclusion::TimedOut) => 1,
            Some(Conclusion::Cancelled) => 2,
            Some(Conclusion::ActionRequired) => 3,
            None => 4,
            Some(Conclusion::Neutral) => 5,
            Some(Conclusion::Skipped) => 6,
            Some(Conclusion::Success) => 7,
        }
    }
}

/// Whose word a check is. Of each only the newest event counts.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    Pull(i64),
    Group(Option<String>),
    Ref(Option<String>),
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pull(number) => write!(f, "pull request #{number}"),
            Self::Group(_) => f.write_str("the merge group"),
            Self::Ref(Some(name)) => match name.strip_prefix("refs/tags/") {
                Some(tag) => write!(f, "the tag {tag}"),
                None => write!(f, "the push to {}", name.trim_prefix("refs/heads/")),
            },
            Self::Ref(None) => f.write_str("another event"),
        }
    }
}

#[derive(Debug)]
struct Row {
    id: [u8; 16],
    run: Option<RunId>,
    delivery: Option<DeliveryId>,
    scope: String,
    status: Status,
    conclusion: Option<Conclusion>,
    /// GitHub has what the row says.
    settled: bool,
    source: Source,
    /// Events of a source in the order they arrived: a rerun of an older run does not make it the newest.
    event: (i64, [u8; 16]),
    reference: Option<String>,
    reason: Option<String>,
    detail: Option<String>,
    title: String,
    summary: String,
}

fn load(conn: &Connection, repo: RepoId, head: &str, name: &str) -> Result<Vec<Row>> {
    let mut stmt = conn.prepare_cached(SLOT_SQL)?;
    let mut rows = stmt.query(params![repo.as_bytes(), head, name])?;
    let mut found = Vec::new();
    while let Some(r) = rows.next()? {
        // What cannot be read is as if it were never sent, and is written again. It must not keep a job from ending.
        let status = Status::parse(&r.get::<_, String>(4)?);
        let conclusion: Option<String> = r.get(5)?;
        let (number, group): (Option<i64>, Option<bool>) = (r.get(7)?, r.get(8)?);
        let reference: Option<String> = r.get(9)?;
        found.push(Row {
            id: r.get(0)?,
            run: r
                .get::<_, Option<[u8; 16]>>(1)?
                .map(|b| RunId::from_bytes(b).map_err(|_| Error::Corrupt("run_id")))
                .transpose()?,
            delivery: r
                .get::<_, Option<[u8; 16]>>(2)?
                .map(|b| DeliveryId::from_bytes(b).map_err(|_| Error::Corrupt("delivery_id")))
                .transpose()?,
            scope: r.get(3)?,
            status: status.unwrap_or(Status::Queued),
            conclusion: conclusion.as_deref().and_then(Conclusion::parse),
            settled: r.get::<_, i64>(6)? == 1,
            source: match number {
                Some(number) => Source::Pull(number),
                None if group == Some(true) => Source::Group(reference.clone()),
                None => Source::Ref(reference.clone()),
            },
            reference,
            event: (r.get(10)?, r.get(11)?),
            reason: r.get(12)?,
            detail: r.get(13)?,
            title: r.get(14)?,
            summary: r.get(15)?,
        });
    }
    Ok(found)
}

/// What the row itself has to say, whatever it says now for the sake of others.
fn own(conn: &Connection, row: &Row) -> Result<Content> {
    if let Some(run) = row.run {
        if row.scope == AGGREGATE_SCOPE {
            return aggregate_of(conn, run);
        }
        let job: JobId = row
            .scope
            .parse()
            .map_err(|_| Error::Corrupt("check scope"))?;
        type Job = (String, i64, Option<i64>, Option<i64>, bool);
        let (name, state, class, skip, lost): Job = conn
            .prepare_cached(
                "SELECT name, state_code, failure_class, skip, lost_reruns > 0 FROM jobs WHERE id = ?1",
            )?
            .query_row([job.as_bytes()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?
            .ok_or(Error::Corrupt("job"))?;
        let state = crate::codec::decode_state(state).ok_or(Error::Corrupt("state_code"))?;
        let class = class
            .map(|code| crate::codec::decode_failure(code).ok_or(Error::Corrupt("failure_class")))
            .transpose()?;
        return Ok(job_content(
            state,
            class,
            SkipReason::decode(skip)?,
            lost,
            &name,
        ));
    }
    let reason = row.reason.as_deref().unwrap_or_default();
    let conclusion = Conclusion::of_reason(reason).unwrap_or(Conclusion::Failure);
    if row.conclusion == Some(conclusion) {
        return Ok(Content {
            status: Status::Completed,
            conclusion: Some(conclusion),
            title: row.title.clone().into(),
            summary: row.summary.clone(),
        });
    }
    let (reference, detail) = (row.reference.as_deref(), row.detail.as_deref());
    Ok(delivery_content(conclusion, reason, reference, detail))
}

/// An event that says nothing about the commit where another one does: the pipeline does not want it, or it comes from a
/// fork, which must not be able to hold up what others test here.
fn yields(row: &Row) -> bool {
    row.delivery.is_some() && matches!(row.reason.as_deref(), Some("no_trigger" | "fork_pr"))
}

/// Which rows count, and which are the newest of their source. One that was closed is such a one and does not count.
struct Standing {
    newest: Vec<bool>,
    counts: Vec<bool>,
}

fn standing(conn: &Connection, repo: RepoId, head: &str, rows: &[Row]) -> Result<Standing> {
    let newest: Vec<bool> = rows
        .iter()
        .map(|row| {
            !rows
                .iter()
                .any(|other| other.source == row.source && other.event > row.event)
        })
        .collect();
    let mut open = Vec::with_capacity(rows.len());
    for (row, newest) in rows.iter().zip(&newest) {
        let closed = match row.source {
            Source::Pull(number) if *newest => conn
                .prepare_cached(CLOSED_SQL)?
                .query_row(params![repo.as_bytes(), head, number], |r| r.get(0))
                .optional()?
                .unwrap_or(false),
            _ => false,
        };
        open.push(*newest && !closed);
    }
    let speaks = rows
        .iter()
        .zip(&open)
        .any(|(row, open)| *open && !yields(row));
    let counts = rows
        .iter()
        .zip(open)
        .map(|(row, open)| open && (!speaks || !yields(row)))
        .collect();
    Ok(Standing { newest, counts })
}

/// Whether an event other than a yielding one already speaks for the name on the commit.
pub(super) fn spoken_for(conn: &Connection, repo: RepoId, head: &str, name: &str) -> Result<bool> {
    let rows = load(conn, repo, head, name)?;
    let counts = standing(conn, repo, head, &rows)?.counts;
    Ok(rows
        .iter()
        .zip(counts)
        .any(|(row, counts)| counts && !yields(row)))
}

/// The worst of what counts, and the place of the row that says it.
fn verdict(owns: &[Option<Content>], counts: &[bool]) -> Option<(usize, Content)> {
    owns.iter()
        .zip(counts)
        .enumerate()
        .filter_map(|(at, (own, counts))| own.as_ref().filter(|_| *counts).map(|own| (at, own)))
        .min_by_key(|(_, own)| own.rank())
        .map(|(at, own)| (at, own.clone()))
}

fn bounded(mut text: String) -> String {
    if let Some((end, _)) = text.char_indices().nth(MAX_SUMMARY_CHARS) {
        text.truncate(end);
    }
    text
}

/// Writes what the checks of `name` on `head` have to say now. `changed` is the row that brought news, with what it has
/// to say itself; without one, which rows count has changed.
pub(super) fn settle(
    tx: &Transaction<'_>,
    repo: RepoId,
    head: &str,
    name: &str,
    changed: Option<([u8; 16], Content)>,
    now: UnixMillis,
) -> Result<()> {
    let rows = load(tx, repo, head, name)?;
    if let ([_], Some((id, own))) = (rows.as_slice(), &changed) {
        return write(tx, *id, own, true, now);
    }
    if rows.len() > MOST {
        let Some((id, _)) = changed else {
            return Ok(());
        };
        let content = Content {
            status: Status::Completed,
            conclusion: Some(Conclusion::ActionRequired),
            title: "Too many runs of this commit".into(),
            summary: format!(
                "more than {MOST} events are about this commit, and their results can no longer be told apart; push a new commit"
            ),
        };
        return write(tx, id, &content, true, now);
    }
    let Standing { newest, counts } = standing(tx, repo, head, &rows)?;
    let is_changed = |row: &Row| changed.as_ref().is_some_and(|(id, _)| *id == row.id);
    // A row that was overtaken and is finished on GitHub is older than what overtook it, by any clock.
    let touched =
        |at: usize| newest[at] || !rows[at].settled || rows[at].status != Status::Completed;
    let mut owns = Vec::with_capacity(rows.len());
    for (at, row) in rows.iter().enumerate() {
        owns.push(match &changed {
            Some((id, own)) if *id == row.id => Some(own.clone()),
            _ if touched(at) => Some(match own(tx, row) {
                // One that cannot be read lets nothing through, and does not keep the others from ending.
                Err(Error::Corrupt(_)) => Content {
                    status: Status::Completed,
                    conclusion: Some(Conclusion::Failure),
                    title: "Not readable".into(),
                    summary: "the result of this run cannot be read".into(),
                },
                content => content?,
            }),
            _ => None,
        });
    }
    let Some((decides, said)) = verdict(&owns, &counts) else {
        // Everything that was about the commit is closed. What the other checks say stays.
        return match changed {
            Some((id, own)) => write(tx, id, &own, true, now),
            None => Ok(()),
        };
    };
    let by = |at: usize| {
        if rows[decides].source == rows[at].source {
            "Decided by another run".to_owned()
        } else {
            format!("Decided by {}", rows[decides].source)
        }
    };
    for (at, (row, own)) in rows.iter().zip(&owns).enumerate() {
        let Some(own) = own else { continue };
        let content = if own.conclusion == said.conclusion
            || (said.status != Status::Completed && own.status != Status::Completed)
        {
            own.clone()
        } else if said.status != Status::Completed {
            // The run that is not over has the newer check on GitHub: a finished one is left as it is. That does not
            // hold where a run begins to count again.
            if row.status == Status::Completed
                && row.settled
                && changed.is_some()
                && !is_changed(row)
            {
                continue;
            }
            Content {
                status: Status::InProgress,
                conclusion: None,
                title: "Waiting for another run".into(),
                summary: bounded(format!(
                    "{}, which is not over. This one: {}",
                    by(at),
                    own.title
                )),
            }
        } else {
            Content {
                status: said.status,
                conclusion: said.conclusion,
                title: said.title.clone(),
                summary: bounded(format!(
                    "{}: {}. This one: {}",
                    by(at),
                    said.title,
                    own.title
                )),
            }
        };
        write(tx, row.id, &content, is_changed(row), now)?;
    }
    Ok(())
}

/// Every name on the commit again, because an event changed which of its runs count.
pub(super) fn settle_head(
    tx: &Transaction<'_>,
    repo: RepoId,
    head: &str,
    now: UnixMillis,
) -> Result<()> {
    let names: Vec<String> = tx
        .prepare_cached(
            "SELECT DISTINCT name FROM check_publications WHERE repo_id = ?1 AND head_sha = ?2",
        )?
        .query_map(params![repo.as_bytes(), head], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for name in names {
        settle(tx, repo, head, &name, None, now)?;
    }
    Ok(())
}

/// The run whose verdict the check `check_run_id` shows, where it is another than its own.
pub(crate) fn decided_by(
    conn: &Connection,
    repo: RepoId,
    head: &str,
    check_run_id: i64,
) -> Result<Option<RunId>> {
    let name: Option<String> = conn
        .prepare_cached(
            "SELECT name FROM check_publications WHERE repo_id = ?1 AND head_sha = ?2 AND check_run_id = ?3",
        )?
        .query_row(params![repo.as_bytes(), head, check_run_id], |r| r.get(0))
        .optional()?;
    let Some(name) = name else { return Ok(None) };
    let rows = load(conn, repo, head, &name)?;
    let counts = standing(conn, repo, head, &rows)?.counts;
    let mut owns = Vec::with_capacity(rows.len());
    for (row, counts) in rows.iter().zip(&counts) {
        owns.push(if *counts { Some(own(conn, row)?) } else { None });
    }
    Ok(verdict(&owns, &counts)
        .filter(|(_, said)| said.status == Status::Completed)
        .and_then(|(at, _)| rows[at].run))
}

/// GitHub keeps a completed run completed, so a run that may have been sent as completed is never named again: the
/// generation after it drops the handle and the create mark, and the publisher creates a new run. `create_seq` equal to
/// `seq` is that evidence before the answer is recorded ([`super::completion_started`], [`super::create_started`]). A
/// completion that never left keeps its live run.
///
/// `news`: something happened to the row itself, which gives one that GitHub refused another chance.
fn write(
    tx: &Transaction<'_>,
    id: [u8; 16],
    content: &Content,
    news: bool,
    now: UnixMillis,
) -> Result<()> {
    tx.prepare_cached(
        "UPDATE check_publications SET
            status = ?2, conclusion = ?3, title = ?4, summary = ?5,
            check_run_id = CASE WHEN status = 'completed' AND seq IN (published_seq, create_seq)
                THEN NULL ELSE check_run_id END,
            create_seq = CASE WHEN status = 'completed' AND seq IN (published_seq, create_seq)
                THEN NULL ELSE create_seq END,
            seq = seq + 1, state = 0, reason = NULL, attempts = 0,
            next_attempt_ms = NULL, settled_ms = NULL, waits = NULL, updated_ms = ?6
         WHERE id = ?1 AND ((?7 AND state = 2)
            OR status IS NOT ?2 OR conclusion IS NOT ?3 OR title IS NOT ?4 OR summary IS NOT ?5)",
    )?
    .execute(params![
        id,
        content.status.as_str(),
        content.conclusion.map(Conclusion::as_str),
        content.title,
        content.summary,
        now.0,
        news
    ])?;
    Ok(())
}
