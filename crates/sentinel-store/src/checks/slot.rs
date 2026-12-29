//! The check runs of one name on one commit.
//!
//! Several events can be about one commit: its push, and each pull request with that head. All of them publish under the
//! one name a branch rule goes by. So none may be better than the worst verdict that counts: once that is final, all of
//! them say it. GitHub does not write down which of two check runs with one name a rule takes, and the order they are
//! sent in is not ours to choose.
//!
//! `check_sources` says where the newest event of each branch, tag, merge group and pull request is. Only the checks of
//! that event count, so nothing but its rows has to be read, however often a commit was built. What a check would say by
//! itself stands in the `own_` columns while it says something else.

use std::borrow::Cow;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{CheckId, RepoId, RunId, TenantId, UnixMillis};

use super::{AGGREGATE_NAME, AGGREGATE_SCOPE, Conclusion, JOB_PREFIX, MAX_SUMMARY_CHARS, Status};
use crate::Result;

/// The most branches, tags and open pull requests with one commit that are told apart. Only who may write to the
/// repository adds one: a pull request from a fork is none of them.
const MOST: usize = 32;

macro_rules! row {
    ($filter:literal) => {
        concat!(
            "SELECT id, run_id, delivery_id, status, conclusion, title, summary, state,
                own_status, own_conclusion, own_title, own_summary, yields, name
             FROM check_publications WHERE ",
            $filter
        )
    };
}
const BY_ID_SQL: &str = row!("id = ?1");
pub(super) const OF_EVENT_SQL: &str =
    row!("repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND event = ?4");
/// Those GitHub does not have in their final form. What it has is older than what comes now.
pub(super) const OPEN_SQL: &str =
    row!("repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND (state != 1 OR status != 'completed')");
const REFUSED_SQL: &str = row!("delivery_id = ?1 ORDER BY name");
const PASSED_SQL: &str = row!(
    "repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND state = 1
     AND conclusion IN ('success', 'neutral', 'skipped') ORDER BY settled_ms DESC LIMIT 1"
);
pub(super) const SOURCES_SQL: &str = "SELECT source, event, refuses FROM check_sources
     WHERE repo_id = ?1 AND head_sha = ?2 AND state = ?3 LIMIT 33";
pub(super) const LATEST_SQL: &str =
    "SELECT MAX(at_ms) FROM check_sources WHERE repo_id = ?1 AND source = ?2";
pub(super) const LEAVE_SQL: &str =
    "UPDATE check_sources INDEXED BY check_sources_here SET state = 1, at_ms = MAX(at_ms, ?5)
     WHERE repo_id = ?1 AND source = ?2 AND state = 2 AND at_ms < ?3 AND head_sha IS NOT ?4
     RETURNING head_sha";

/// The states of a row of `check_sources`.
const CLOSED: i64 = 0;
const MOVED_ON: i64 = 1;
const HERE: i64 = 2;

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

    fn passes(&self) -> bool {
        self.rank() > 4
    }
}

/// What a source is to a reader. In the database it is `pull:7`, `group:refs/heads/...` or `ref:refs/heads/main`.
fn told(source: &str) -> String {
    if let Some(number) = source.strip_prefix("pull:") {
        return format!("pull request #{number}");
    }
    let Some(name) = source.strip_prefix("ref:") else {
        return "the merge group".into();
    };
    match name.strip_prefix("refs/tags/") {
        Some(tag) => format!("the tag {}", quoted(tag)),
        None => format!("the push to {}", quoted(name.trim_prefix("refs/heads/"))),
    }
}

/// A name that others chose, in the Markdown of a summary.
pub(super) fn quoted(name: &str) -> String {
    format!("`{}`", name.replace('`', "'"))
}

/// An event that says something, or nothing, about a commit.
pub(super) struct Event<'a> {
    pub tenant: TenantId,
    pub repo: RepoId,
    pub head: &'a str,
    pub source: &'a str,
    /// The delivery, or the run where there was none.
    pub id: [u8; 16],
    /// When it happened: events arrive, and are worked on, in any order.
    pub at: i64,
    pub refuses: Refuses,
}

/// Of what an event's own check speaks besides its own name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refuses {
    Nothing = 0,
    /// The jobs of the pipelines whose checks it has.
    Pipelines = 1,
    /// Whatever the commit is tested for.
    Everything = 2,
}

/// Records where the source of an event is now, and answers the commits it left. An event that came late moves nothing.
pub(super) fn came(tx: &Transaction<'_>, event: &Event<'_>) -> Result<Vec<String>> {
    let key = params![event.repo.as_bytes(), event.source];
    let latest: Option<i64> = tx
        .prepare_cached(LATEST_SQL)?
        .query_row(key, |r| r.get(0))?;
    let late = latest.is_some_and(|latest| latest > event.at);
    let left = if late { Vec::new() } else { leave(tx, event)? };
    tx.prepare_cached(
        "INSERT INTO check_sources(tenant_id, repo_id, head_sha, source, event, at_ms, state, refuses)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(repo_id, head_sha, source) DO UPDATE SET
            refuses = CASE WHEN event = excluded.event THEN MAX(refuses, excluded.refuses)
                ELSE excluded.refuses END,
            event = excluded.event, at_ms = excluded.at_ms, state = excluded.state
         WHERE excluded.at_ms >= at_ms",
    )?
    .execute(params![
        event.tenant.as_bytes(),
        event.repo.as_bytes(),
        event.head,
        event.source,
        event.id,
        event.at,
        if late { MOVED_ON } else { HERE },
        event.refuses as i64
    ])?;
    Ok(left)
}

/// The source is at the commit again, and what it said there before is still what it says.
pub(super) fn came_back(tx: &Transaction<'_>, event: &Event<'_>) -> Result<Vec<String>> {
    let latest: Option<i64> = tx
        .prepare_cached(LATEST_SQL)?
        .query_row(params![event.repo.as_bytes(), event.source], |r| r.get(0))?;
    if latest.is_some_and(|latest| latest > event.at) {
        return Ok(Vec::new());
    }
    let known = tx
        .prepare_cached(
            "UPDATE check_sources SET state = ?4, at_ms = ?5
             WHERE repo_id = ?1 AND head_sha = ?2 AND source = ?3",
        )?
        .execute(params![
            event.repo.as_bytes(),
            event.head,
            event.source,
            HERE,
            event.at
        ])?;
    if known == 0 {
        return came(tx, event);
    }
    leave(tx, event)
}

/// Records that a pull request was closed, and answers the other commits it was at. `None`: something newer is known of it. Of two events
/// in one second it stays open.
pub(super) fn closed(tx: &Transaction<'_>, event: &Event<'_>) -> Result<Option<Vec<String>>> {
    let latest: Option<i64> = tx
        .prepare_cached(LATEST_SQL)?
        .query_row(params![event.repo.as_bytes(), event.source], |r| r.get(0))?;
    if latest.is_some_and(|latest| latest >= event.at) {
        return Ok(None);
    }
    let left = leave(tx, event)?;
    // Kept without a check too: an event from before it can still be on its way.
    tx.prepare_cached(
        "INSERT INTO check_sources(tenant_id, repo_id, head_sha, source, event, at_ms, state, refuses)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)
         ON CONFLICT(repo_id, head_sha, source) DO UPDATE SET at_ms = excluded.at_ms, state = excluded.state",
    )?
    .execute(params![
        event.tenant.as_bytes(),
        event.repo.as_bytes(),
        event.head,
        event.source,
        event.id,
        event.at,
        CLOSED
    ])?;
    Ok(Some(left))
}

/// Takes the source away from every other commit, and answers those. GitHub's times are whole seconds: of two events in
/// one second it is not known which was the last, and then both commits have it.
pub(super) fn leave(tx: &Transaction<'_>, event: &Event<'_>) -> Result<Vec<String>> {
    Ok(tx
        .prepare_cached(LEAVE_SQL)?
        .query_map(
            params![event.repo.as_bytes(), event.source, event.at, event.head, 0],
            |r| r.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?)
}

/// The branch or tag is gone. What was before that and comes late does not bring it back.
pub(super) fn gone(
    tx: &Transaction<'_>,
    repo: RepoId,
    source: &str,
    at: i64,
) -> Result<Vec<String>> {
    Ok(tx
        .prepare_cached(LEAVE_SQL)?
        .query_map(
            params![repo.as_bytes(), source, at, None::<&str>, at],
            |r| r.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?)
}

#[derive(Clone, Debug)]
struct Row {
    id: [u8; 16],
    run: Option<RunId>,
    shown: Content,
    /// What it has to say itself.
    own: Content,
    /// It says nothing where another event speaks: the pipeline does not want the event, it comes from a fork, or a newer
    /// run took the place of this one.
    yields: bool,
    /// GitHub has what the row shows.
    sent: bool,
    refused: bool,
}

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    // What cannot be read lets nothing through, and does not keep the others from ending.
    let content = |at: usize| -> rusqlite::Result<Option<Content>> {
        let Some(status) = r.get::<_, Option<String>>(at)? else {
            return Ok(None);
        };
        let conclusion: Option<String> = r.get(at + 1)?;
        let status = Status::parse(&status);
        let known = conclusion.as_deref().map(Conclusion::parse);
        Ok(Some(match (status, known) {
            (Some(Status::Completed), Some(Some(conclusion))) => Content {
                status: Status::Completed,
                conclusion: Some(conclusion),
                title: r.get::<_, String>(at + 2)?.into(),
                summary: r.get(at + 3)?,
            },
            (Some(status @ (Status::Queued | Status::InProgress)), None) => Content {
                status,
                conclusion: None,
                title: r.get::<_, String>(at + 2)?.into(),
                summary: r.get(at + 3)?,
            },
            _ => Content {
                status: Status::Completed,
                conclusion: Some(Conclusion::Failure),
                title: "Not readable".into(),
                summary: "the result of this run cannot be read".into(),
            },
        }))
    };
    let shown = content(3)?.ok_or(rusqlite::Error::InvalidQuery)?;
    let own = content(8)?;
    let state: i64 = r.get(7)?;
    Ok(Row {
        id: r.get(0)?,
        run: r
            .get::<_, Option<[u8; 16]>>(1)?
            .and_then(|id| RunId::from_bytes(id).ok()),
        own: own.unwrap_or_else(|| shown.clone()),
        shown,
        yields: r.get(12)?,
        sent: state == 1,
        refused: state == 2,
    })
}

/// One name on one commit.
#[derive(Clone, Copy)]
pub(super) struct Slot<'a> {
    pub repo: RepoId,
    pub head: &'a str,
    pub name: &'a str,
}

/// What a row has to say itself from now on.
pub(super) struct News {
    pub id: CheckId,
    pub own: Content,
    pub yields: bool,
}

/// What one source says of the name.
struct Word {
    source: String,
    run: Option<RunId>,
    said: Content,
    yields: bool,
}

struct Spoken {
    words: Vec<Word>,
    /// The checks of the sources that count.
    rows: Vec<Row>,
    /// There are more sources than can be told apart.
    too_many: bool,
    /// None of them is at the commit any more: these are those that were.
    past: bool,
}

fn sources(
    conn: &Connection,
    repo: RepoId,
    head: &str,
    state: i64,
) -> Result<Vec<(String, [u8; 16], i64)>> {
    Ok(conn
        .prepare_cached(SOURCES_SQL)?
        .query_map(params![repo.as_bytes(), head, state], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?)
}

fn spoken(conn: &Connection, slot: Slot<'_>, news: Option<&News>) -> Result<Spoken> {
    let Slot { repo, head, name } = slot;
    let mut found = sources(conn, repo, head, HERE)?;
    let past = found.is_empty();
    if past {
        found = sources(conn, repo, head, MOVED_ON)?;
    }
    let mut out = Spoken {
        words: Vec::with_capacity(found.len()),
        rows: Vec::with_capacity(found.len()),
        too_many: found.len() > MOST,
        past,
    };
    if out.too_many {
        return Ok(out);
    }
    let mut of_event = conn.prepare_cached(OF_EVENT_SQL)?;
    let mut pipeline = None;
    for (source, event, refuses) in found {
        let first = out.rows.len();
        let mut rows = of_event.query(params![repo.as_bytes(), head, name, event])?;
        while let Some(r) = rows.next()? {
            let mut row = row(r)?;
            if let Some(news) = news.filter(|news| *news.id.as_bytes() == row.id) {
                row.own = news.own.clone();
                row.yields = news.yields;
            }
            out.words.push(Word {
                source: source.clone(),
                run: row.run,
                said: row.own.clone(),
                yields: row.yields,
            });
            out.rows.push(row);
        }
        if first == out.rows.len()
            && refuses != Refuses::Nothing as i64
            && let Some(said) = refusal(conn, slot, event, refuses, &mut pipeline)?
        {
            out.words.push(Word {
                source,
                run: None,
                said,
                yields: false,
            });
        }
    }
    Ok(out)
}

/// What an event that did not run, or not all of it, says of a name it has no check for.
fn refusal(
    conn: &Connection,
    slot: Slot<'_>,
    event: [u8; 16],
    refuses: i64,
    pipeline: &mut Option<bool>,
) -> Result<Option<Content>> {
    let mut stmt = conn.prepare_cached(REFUSED_SQL)?;
    let mut rows = stmt.query([event])?;
    while let Some(r) = rows.next()? {
        let refused: String = r.get(13)?;
        let covers = refuses == Refuses::Everything as i64
            || slot
                .name
                .strip_prefix(refused.as_str())
                .is_some_and(|rest| rest.starts_with(" / "))
            || (refused == AGGREGATE_NAME
                && slot
                    .name
                    .strip_prefix(JOB_PREFIX)
                    .is_some_and(|job| !job.contains(" / "))
                && !names_a_pipeline(conn, slot, pipeline)?);
        if covers {
            return Ok(Some(row(r)?.own));
        }
    }
    Ok(None)
}

/// `sentinel / lint` can be a job of the unnamed pipeline and a pipeline.
fn names_a_pipeline(conn: &Connection, slot: Slot<'_>, known: &mut Option<bool>) -> Result<bool> {
    if let Some(known) = known {
        return Ok(*known);
    }
    let found = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM check_publications
             WHERE repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND scope = ?4)",
        )?
        .query_row(
            params![slot.repo.as_bytes(), slot.head, slot.name, AGGREGATE_SCOPE],
            |r| r.get(0),
        )?;
    *known = Some(found);
    Ok(found)
}

/// The worst of what counts, by its place.
fn verdict(words: &[Word]) -> Option<usize> {
    let speaks = words.iter().any(|word| !word.yields);
    words
        .iter()
        .enumerate()
        .filter(|(_, word)| !speaks || !word.yields)
        .min_by_key(|(_, word)| word.said.rank())
        .map(|(at, _)| at)
}

fn bounded(mut text: String) -> String {
    if let Some((end, _)) = text.char_indices().nth(MAX_SUMMARY_CHARS) {
        text.truncate(end);
    }
    text
}

/// Writes what the checks of the name have to say now. `news` is what one of them has to say itself. `again`: an event
/// that has no check of its own for the name changed what counts, so one of the others has to carry the verdict.
pub(super) fn settle(
    tx: &Transaction<'_>,
    slot: Slot<'_>,
    news: Option<&News>,
    again: bool,
    now: UnixMillis,
) -> Result<()> {
    let Slot { repo, head, name } = slot;
    let Spoken {
        words,
        mut rows,
        too_many,
        past,
    } = spoken(tx, slot, news)?;
    // The last verdict of a commit that nothing is at any more stays.
    if past && news.is_none() {
        return Ok(());
    }
    if let Some(news) = news
        && !rows.iter().any(|row| row.id == *news.id.as_bytes())
        && let Some(mut row) = tx
            .prepare_cached(BY_ID_SQL)?
            .query_row([news.id.as_bytes()], row)
            .optional()?
    {
        row.own = news.own.clone();
        row.yields = news.yields;
        rows.push(row);
    }
    let is_news = |row: &Row| news.is_some_and(|news| *news.id.as_bytes() == row.id);
    if too_many {
        let content = Content {
            status: Status::Completed,
            conclusion: Some(Conclusion::ActionRequired),
            title: "Too many events of this commit".into(),
            summary: format!(
                "more than {MOST} branches, tags and pull requests are at this commit, and their results can no longer be told apart; push a new commit"
            ),
        };
        for row in &rows {
            write(tx, row, &content, is_news(row), now)?;
        }
        return Ok(());
    }
    let Some(at) = verdict(&words) else {
        // No event of a source has a check here: each speaks for itself.
        for row in rows.iter().filter(|row| is_news(row)) {
            write(tx, row, &row.own, true, now)?;
        }
        return Ok(());
    };
    let more = |sql: &str, rows: &mut Vec<Row>| -> Result<()> {
        let mut stmt = tx.prepare_cached(sql)?;
        let mut found = stmt.query(params![repo.as_bytes(), head, name])?;
        while let Some(r) = found.next()? {
            let row = row(r)?;
            if !rows.iter().any(|known| known.id == row.id) {
                rows.push(row);
            }
        }
        Ok(())
    };
    more(OPEN_SQL, &mut rows)?;
    let Word {
        source, run, said, ..
    } = &words[at];
    if again && !said.passes() {
        more(PASSED_SQL, &mut rows)?;
    }
    let own_event: Vec<bool> = rows
        .iter()
        .map(|row| {
            row.run.is_some()
                && words
                    .iter()
                    .any(|word| word.source == *source && word.run == row.run)
        })
        .collect();
    let by = |same: bool| {
        if same && run.is_some() {
            "Decided by another run".to_owned()
        } else {
            format!("Decided by {}", told(source))
        }
    };
    for (row, same) in rows.iter().zip(own_event) {
        let own = &row.own;
        let content = if own.conclusion == said.conclusion
            || (said.status != Status::Completed && own.status != Status::Completed)
        {
            Cow::Borrowed(own)
        } else if said.status != Status::Completed {
            // The run that is not over has the newer check on GitHub: one that passed is left as it is.
            if row.shown.passes() && row.sent && !again && !is_news(row) {
                keep_own(tx, row)?;
                continue;
            }
            Cow::Owned(Content {
                status: Status::InProgress,
                conclusion: None,
                title: "Waiting for another run".into(),
                summary: bounded(format!(
                    "{}, which is not over. This one: {}",
                    by(same),
                    own.title
                )),
            })
        } else {
            Cow::Owned(Content {
                status: said.status,
                conclusion: said.conclusion,
                title: said.title.clone(),
                summary: bounded(format!(
                    "{}: {}. This one: {}",
                    by(same),
                    said.title,
                    own.title
                )),
            })
        };
        write(tx, row, &content, is_news(row), now)?;
    }
    Ok(())
}

/// Every name on the commit again, because an event changed what counts.
pub(super) fn settle_head(
    tx: &Transaction<'_>,
    repo: RepoId,
    head: &str,
    again: bool,
    now: UnixMillis,
) -> Result<()> {
    if sources(tx, repo, head, HERE)?.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = tx
        .prepare_cached(
            "SELECT DISTINCT name FROM check_publications WHERE repo_id = ?1 AND head_sha = ?2",
        )?
        .query_map(params![repo.as_bytes(), head], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for name in &names {
        settle(tx, Slot { repo, head, name }, None, again, now)?;
    }
    Ok(())
}

/// What a person who runs a check again on GitHub asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Again {
    /// The run of the check.
    Own,
    /// The failed jobs of the run whose verdict it shows.
    Decider(RunId),
    /// Another branch, a tag or an event without a run decides. Nobody asked for that one.
    Elsewhere,
}

pub(crate) fn again(
    conn: &Connection,
    repo: RepoId,
    head: &str,
    check_run_id: i64,
) -> Result<Again> {
    let found = conn
        .prepare_cached(row!("repo_id = ?1 AND head_sha = ?2 AND check_run_id = ?3"))?
        .query_row(params![repo.as_bytes(), head, check_run_id], |r| {
            Ok((row(r)?, r.get::<_, String>(13)?))
        })
        .optional()?;
    let Some((clicked, name)) = found else {
        return Ok(Again::Own);
    };
    let words = spoken(
        conn,
        Slot {
            repo,
            head,
            name: &name,
        },
        None,
    )?
    .words;
    let Some(at) = verdict(&words) else {
        return Ok(Again::Own);
    };
    let decides = &words[at];
    if decides.said.status != Status::Completed
        || decides.run == clicked.run
        || clicked.own.rank() <= decides.said.rank()
    {
        return Ok(Again::Own);
    }
    let source: Option<String> = match clicked.run {
        Some(run) => conn
            .prepare_cached(super::EVENT_OF_RUN_SQL)?
            .query_row([run.as_bytes()], |r| r.get(0))
            .optional()?,
        None => None,
    };
    let same_kind = source.is_some_and(|source| {
        source == decides.source
            || (source.starts_with("pull:") && decides.source.starts_with("pull:"))
    });
    Ok(match decides.run {
        Some(run) if same_kind => Again::Decider(run),
        // Its own run failed as well, which the person can do something about.
        _ if clicked.own.rank() < 4 => Again::Own,
        _ => Again::Elsewhere,
    })
}

const KEEP_OWN: &str =
    "UPDATE check_publications SET own_status = ?2, own_conclusion = ?3, own_title = ?4,
        own_summary = ?5, yields = ?6
     WHERE id = ?1 AND (own_status IS NOT ?2 OR own_conclusion IS NOT ?3 OR own_title IS NOT ?4
        OR own_summary IS NOT ?5 OR yields != ?6)";

fn keep_own(tx: &Transaction<'_>, row: &Row) -> Result<()> {
    // Nothing where the check says just that.
    let own = (row.own != row.shown).then_some(&row.own);
    tx.prepare_cached(KEEP_OWN)?.execute(params![
        row.id,
        own.map(|own| own.status.as_str()),
        own.and_then(|own| own.conclusion).map(Conclusion::as_str),
        own.map(|own| own.title.as_ref()),
        own.map(|own| own.summary.as_str()),
        row.yields
    ])?;
    Ok(())
}

/// GitHub keeps a completed run completed, so a run that may have been sent as completed is never named again: the
/// generation after it drops the handle and the create mark, and the publisher creates a new run. `create_seq` equal to
/// `seq` is that evidence before the answer is recorded ([`super::completion_started`], [`super::create_started`]). A
/// completion that never left keeps its live run.
///
/// `news`: something happened to the row itself, which gives one that GitHub refused another chance.
fn write(
    tx: &Transaction<'_>,
    row: &Row,
    content: &Content,
    news: bool,
    now: UnixMillis,
) -> Result<()> {
    if row.shown == *content && !(news && row.refused) {
        return keep_own(tx, row);
    }
    let own = (row.own != *content).then_some(&row.own);
    tx.prepare_cached(
        "UPDATE check_publications SET
            status = ?2, conclusion = ?3, title = ?4, summary = ?5,
            check_run_id = CASE WHEN status = 'completed' AND seq IN (published_seq, create_seq)
                THEN NULL ELSE check_run_id END,
            create_seq = CASE WHEN status = 'completed' AND seq IN (published_seq, create_seq)
                THEN NULL ELSE create_seq END,
            seq = seq + 1, state = 0, reason = NULL, attempts = 0,
            next_attempt_ms = NULL, settled_ms = NULL, waits = NULL, updated_ms = ?6,
            own_status = ?7, own_conclusion = ?8, own_title = ?9, own_summary = ?10, yields = ?11
         WHERE id = ?1",
    )?
    .execute(params![
        row.id,
        content.status.as_str(),
        content.conclusion.map(Conclusion::as_str),
        content.title,
        content.summary,
        now.0,
        own.map(|own| own.status.as_str()),
        own.and_then(|own| own.conclusion).map(Conclusion::as_str),
        own.map(|own| own.title.as_ref()),
        own.map(|own| own.summary.as_str()),
        row.yields
    ])?;
    Ok(())
}
