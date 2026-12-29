//! The check runs of one name on one commit.
//!
//! Several pull requests can have one head. All of them publish under the one name a branch rule goes by, so none may be
//! better than the worst verdict that counts: once that is final, all of them say it. GitHub does not write down which of
//! two check runs with one name a rule takes, and the order they are sent in is not ours to choose.
//!
//! `check_pulls` says at which event each open pull request is, and the merge group of a commit. Only the checks of that
//! event count, so nothing but its rows has to be read, however often a commit was built. Under the name of a push or a
//! tag the newest event of the commit is what counts, and what a fork made only where nothing else has the name. What a
//! check would say by itself stands in the `own_` columns while it says something else.

use std::borrow::Cow;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{CheckId, RepoId, RunId, TenantId, UnixMillis};

use super::{AGGREGATE_NAME, AGGREGATE_SCOPE, Conclusion, JOB_PREFIX, MAX_SUMMARY_CHARS, Status};
use crate::Result;

/// The most open pull requests with one head that are told apart. A pull request from a fork is none of them.
const MOST: usize = 32;

/// What stands for the number of a pull request where there is none. A merge group publishes under the names of pull
/// requests, and somebody can open one that has its commit.
pub(super) const GROUP: i64 = 0;
/// A pull request from a fork.
pub(super) const FORK: i64 = -1;

macro_rules! row {
    ($filter:literal) => {
        concat!(
            "SELECT id, run_id, delivery_id, status, conclusion, title, summary, state,
                own_status, own_conclusion, own_title, own_summary, name
             FROM check_publications WHERE ",
            $filter
        )
    };
}
const BY_ID_SQL: &str = row!("id = ?1");
const REFUSED_SQL: &str = row!("delivery_id = ?1 ORDER BY name");
pub(super) const OF_EVENT_SQL: &str = row!(
    "repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND pull = ?4 AND event_ms = ?5 AND event = ?6"
);
pub(super) const NEWEST_SQL: &str = row!(
    "repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND pull IS ?4
     AND event_ms = (SELECT MAX(event_ms) FROM check_publications
        WHERE repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND pull IS ?4) LIMIT 33"
);
/// Those GitHub does not have in their final form. What it has is older than what comes now.
pub(super) const OPEN_SQL: &str =
    row!("repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND (state != 1 OR status != 'completed')");
const PASSED_SQL: &str = row!(
    "repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND state = 1
     AND conclusion IN ('success', 'neutral', 'skipped') ORDER BY settled_ms DESC LIMIT 1"
);
pub(super) const OF_PULLS_SQL: &str = "SELECT 1 FROM check_publications
     WHERE repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND pull >= 0 LIMIT 1";
pub(super) const PULLS_SQL: &str =
    "SELECT number, event, event_ms, refuses FROM check_pulls INDEXED BY check_pulls_head
     WHERE repo_id = ?1 AND head_sha = ?2 AND closed = 0 LIMIT 33";
/// What a pull request last had checks for on a commit.
pub(super) const LAST_SQL: &str = "SELECT DISTINCT event, event_ms FROM check_publications
     WHERE repo_id = ?1 AND head_sha = ?2 AND pull = ?3 AND event_ms = (
        SELECT MAX(event_ms) FROM check_publications WHERE repo_id = ?1 AND head_sha = ?2 AND pull = ?3)
     LIMIT 33";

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

/// A name that others chose, in the Markdown of a summary.
pub(super) fn quoted(name: &str) -> String {
    format!("`{}`", name.replace('`', "'"))
}

/// An event of a pull request or a merge group that says something, or nothing, about its head.
pub(super) struct Event<'a> {
    pub tenant: TenantId,
    pub repo: RepoId,
    pub head: &'a str,
    /// Or [`GROUP`].
    pub number: i64,
    /// The delivery, or the run where there was none.
    pub id: [u8; 16],
    /// When it happened: events arrive, and are worked on, in any order.
    pub at: i64,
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

impl Event<'_> {
    /// Takes the pull request from the events before this one, and answers the commits they were about. `None`: something
    /// newer is known of it. GitHub's times are whole seconds: of two events in one second it is not known which was the
    /// last, and both count.
    fn overtakes(&self, tx: &Transaction<'_>) -> Result<Option<Vec<String>>> {
        if self.number == GROUP {
            // Each group is of one commit.
            let newer = tx
                .prepare_cached(
                    "SELECT 1 FROM check_pulls INDEXED BY check_pulls_head
                     WHERE repo_id = ?1 AND head_sha = ?2 AND closed = 0 AND number = 0 AND at_ms > ?3",
                )?
                .exists(params![self.repo.as_bytes(), self.head, self.at])?;
            if newer {
                return Ok(None);
            }
            tx.prepare_cached(
                "DELETE FROM check_pulls INDEXED BY check_pulls_head
                 WHERE repo_id = ?1 AND head_sha = ?2 AND closed = 0 AND number = 0 AND at_ms < ?3",
            )?
            .execute(params![self.repo.as_bytes(), self.head, self.at])?;
            return Ok(Some(Vec::new()));
        }
        let latest: Option<i64> = tx
            .prepare_cached(
                "SELECT MAX(at_ms) FROM check_pulls WHERE repo_id = ?1 AND number = ?2",
            )?
            .query_row(params![self.repo.as_bytes(), self.number], |r| r.get(0))?;
        if latest.is_some_and(|latest| latest > self.at) {
            return Ok(None);
        }
        let left = tx
            .prepare_cached(
                "DELETE FROM check_pulls WHERE repo_id = ?1 AND number = ?2 AND at_ms < ?3
                 RETURNING head_sha",
            )?
            .query_map(params![self.repo.as_bytes(), self.number, self.at], |r| {
                r.get(0)
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some(left))
    }

    fn keep(
        &self,
        tx: &Transaction<'_>,
        (event, event_ms): ([u8; 16], i64),
        refuses: i64,
        closed: bool,
    ) -> Result<()> {
        tx.prepare_cached(
            "INSERT INTO check_pulls(tenant_id, repo_id, number, event, head_sha, at_ms, event_ms, refuses, closed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(repo_id, number, event) DO UPDATE SET refuses = MAX(refuses, excluded.refuses),
                at_ms = excluded.at_ms",
        )?
        .execute(params![
            self.tenant.as_bytes(),
            self.repo.as_bytes(),
            self.number,
            event,
            self.head,
            self.at,
            event_ms,
            refuses,
            closed
        ])?;
        Ok(())
    }

    /// It has checks. Answers the commits the pull request left.
    pub fn came(&self, tx: &Transaction<'_>, refuses: Refuses) -> Result<Vec<String>> {
        let Some(left) = self.overtakes(tx)? else {
            return Ok(Vec::new());
        };
        self.keep(tx, (self.id, self.at), refuses as i64, false)?;
        Ok(left)
    }

    /// It has none, because its commit was tested before or a job made it: what the pull request had there still counts.
    pub fn came_silently(&self, tx: &Transaction<'_>) -> Result<Vec<String>> {
        let mut last: Vec<([u8; 16], i64)> = tx
            .prepare_cached(LAST_SQL)?
            .query_map(params![self.repo.as_bytes(), self.head, self.number], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let Some(left) = self.overtakes(tx)? else {
            return Ok(Vec::new());
        };
        if last.is_empty() {
            last.push((self.id, self.at));
        }
        for event in last {
            self.keep(tx, event, refused_by(tx, event.0)?, false)?;
        }
        Ok(left)
    }

    /// The pull request was closed. Kept, because an event from before it can still be on its way.
    pub fn closed(&self, tx: &Transaction<'_>) -> Result<Vec<String>> {
        let Some(left) = self.overtakes(tx)? else {
            return Ok(Vec::new());
        };
        self.keep(tx, (self.id, self.at), 0, true)?;
        Ok(left)
    }
}

/// [`Refuses`] of an event that has checks.
fn refused_by(conn: &Connection, event: [u8; 16]) -> Result<i64> {
    Ok(conn
        .prepare_cached(
            "SELECT CASE WHEN COALESCE(c.own_conclusion, c.conclusion) = 'neutral' THEN 0
                WHEN d.reason = 'pipelines_refused' THEN 1 ELSE 2 END
             FROM check_publications c JOIN webhook_deliveries d ON d.id = c.delivery_id
             WHERE c.delivery_id = ?1 LIMIT 1",
        )?
        .query_row([event], |r| r.get(0))
        .optional()?
        .unwrap_or_default())
}

#[derive(Clone, Debug)]
struct Row {
    id: [u8; 16],
    run: Option<RunId>,
    shown: Content,
    /// What it has to say itself.
    own: Content,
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
}

/// What one event says of the name.
struct Word {
    /// The pull request it is of, or [`GROUP`].
    pull: Option<i64>,
    run: Option<RunId>,
    said: Content,
    /// A run of another pull request took the place of the run, and tests the same.
    replaced: bool,
}

impl Word {
    fn by(&self) -> String {
        match self.pull {
            Some(GROUP) => "the merge group of this commit".into(),
            Some(number) => format!("pull request #{number}"),
            None => "a newer run of this commit".into(),
        }
    }
}

struct Spoken {
    words: Vec<Word>,
    /// The checks of the events that count.
    rows: Vec<Row>,
    /// There are more pull requests than can be told apart.
    too_many: bool,
}

type Pull = (i64, [u8; 16], i64, i64);

fn pulls(conn: &Connection, repo: RepoId, head: &str) -> Result<Vec<Pull>> {
    Ok(conn
        .prepare_cached(PULLS_SQL)?
        .query_map(params![repo.as_bytes(), head], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?)
}

/// The same head in another branch is another merge.
fn replaced(conn: &Connection, run: RunId) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM runs r JOIN run_provenance o ON o.run_id = r.id
                JOIN run_provenance n ON n.run_id = r.replaced_by
             WHERE r.id = ?1 AND o.trigger = 'pull_request' AND n.trigger = 'pull_request'
                AND n.head_sha = o.head_sha AND n.ref_name = o.ref_name AND n.base_sha = o.base_sha",
        )?
        .exists([run.as_bytes()])?)
}

fn spoken(conn: &Connection, slot: Slot<'_>, news: Option<&News>) -> Result<Spoken> {
    let Slot { repo, head, name } = slot;
    let mut out = Spoken {
        words: Vec::new(),
        rows: Vec::new(),
        too_many: false,
    };
    let add = |out: &mut Spoken, r: &rusqlite::Row<'_>, pull: Option<i64>| -> Result<()> {
        let mut row = row(r)?;
        if let Some(news) = news.filter(|news| *news.id.as_bytes() == row.id) {
            row.own = news.own.clone();
        }
        out.words.push(Word {
            pull,
            run: row.run,
            replaced: match (pull, row.run) {
                (Some(_), Some(run)) if row.own.conclusion == Some(Conclusion::Cancelled) => {
                    replaced(conn, run)?
                }
                _ => false,
            },
            said: row.own.clone(),
        });
        out.rows.push(row);
        Ok(())
    };
    let of_pulls =
        conn.prepare_cached(OF_PULLS_SQL)?
            .exists(params![repo.as_bytes(), head, name])?;
    if !of_pulls {
        let mut stmt = conn.prepare_cached(NEWEST_SQL)?;
        for of in [None, Some(FORK)] {
            let mut rows = stmt.query(params![repo.as_bytes(), head, name, of])?;
            while let Some(r) = rows.next()? {
                add(&mut out, r, None)?;
            }
            if !out.rows.is_empty() {
                break;
            }
        }
        return Ok(out);
    }
    let found = pulls(conn, repo, head)?;
    if found.len() > MOST {
        out.too_many = true;
        return Ok(out);
    }
    let mut of_event = conn.prepare_cached(OF_EVENT_SQL)?;
    let mut pipeline = None;
    for (number, event, event_ms, refuses) in found {
        let first = out.rows.len();
        let mut rows = of_event.query(params![
            repo.as_bytes(),
            head,
            name,
            number,
            event_ms,
            event
        ])?;
        while let Some(r) = rows.next()? {
            add(&mut out, r, Some(number))?;
        }
        if first == out.rows.len()
            && refuses != Refuses::Nothing as i64
            && let Some(said) = refusal(conn, slot, event, refuses, &mut pipeline)?
        {
            out.words.push(Word {
                pull: Some(number),
                run: None,
                said,
                replaced: false,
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
        let refused: String = r.get(12)?;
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
             WHERE repo_id = ?1 AND head_sha = ?2 AND name = ?3 AND pull >= 0 AND scope = ?4)",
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
    let speaks = words.iter().any(|word| !word.replaced);
    words
        .iter()
        .enumerate()
        .filter(|(_, word)| !speaks || !word.replaced)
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
    } = spoken(tx, slot, news)?;
    if let Some(news) = news
        && !rows.iter().any(|row| row.id == *news.id.as_bytes())
        && let Some(mut row) = tx
            .prepare_cached(BY_ID_SQL)?
            .query_row([news.id.as_bytes()], row)
            .optional()?
    {
        row.own = news.own.clone();
        rows.push(row);
    }
    let is_news = |row: &Row| news.is_some_and(|news| *news.id.as_bytes() == row.id);
    if too_many {
        let content = Content {
            status: Status::Completed,
            conclusion: Some(Conclusion::ActionRequired),
            title: "Too many pull requests of this commit".into(),
            summary: format!(
                "more than {MOST} open pull requests have this commit, and their results can no longer be told apart; push a new commit"
            ),
        };
        for row in &rows {
            write(tx, row, &content, is_news(row), now)?;
        }
        return Ok(());
    }
    let Some(at) = verdict(&words) else {
        // No open pull request has the commit any more: each speaks for itself, and what is final stays.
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
    let decides = &words[at];
    let said = &decides.said;
    if again && !said.passes() {
        more(PASSED_SQL, &mut rows)?;
    }
    for row in &rows {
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
                    "Decided by {}, which is not over. This one: {}",
                    decides.by(),
                    own.title
                )),
            })
        } else {
            Cow::Owned(Content {
                status: said.status,
                conclusion: said.conclusion,
                title: said.title.clone(),
                summary: bounded(format!(
                    "Decided by {}: {}. This one: {}",
                    decides.by(),
                    said.title,
                    own.title
                )),
            })
        };
        write(tx, row, &content, is_news(row), now)?;
    }
    Ok(())
}

/// Every name of pull requests on the commit again, because an event of one changed what counts.
pub(super) fn settle_head(
    tx: &Transaction<'_>,
    repo: RepoId,
    head: &str,
    again: bool,
    now: UnixMillis,
) -> Result<()> {
    if pulls(tx, repo, head)?.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = tx
        .prepare_cached(
            "SELECT DISTINCT name FROM check_publications WHERE repo_id = ?1 AND head_sha = ?2 AND pull >= 0",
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
    /// Another branch or an event without a run decides. Nobody asked for that one.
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
            Ok((row(r)?, r.get::<_, String>(12)?))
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
    let same_kind = match (clicked.run, decides.run) {
        (Some(one), Some(other)) => conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM run_provenance a JOIN run_provenance b ON b.run_id = ?2
                 WHERE a.run_id = ?1 AND a.trigger = b.trigger
                    AND (a.trigger = 'pull_request' OR a.ref_name IS b.ref_name))",
            )?
            .query_row([one.as_bytes(), other.as_bytes()], |r| r.get(0))?,
        _ => false,
    };
    Ok(match decides.run {
        Some(run) if same_kind => Again::Decider(run),
        // Its own run failed as well, which the person can do something about.
        _ if clicked.own.rank() < 4 => Again::Own,
        _ => Again::Elsewhere,
    })
}

const KEEP_OWN: &str =
    "UPDATE check_publications SET own_status = ?2, own_conclusion = ?3, own_title = ?4,
        own_summary = ?5
     WHERE id = ?1 AND (own_status IS NOT ?2 OR own_conclusion IS NOT ?3 OR own_title IS NOT ?4
        OR own_summary IS NOT ?5)";

fn keep_own(tx: &Transaction<'_>, row: &Row) -> Result<()> {
    // Nothing where the check says just that.
    let own = (row.own != row.shown).then_some(&row.own);
    tx.prepare_cached(KEEP_OWN)?.execute(params![
        row.id,
        own.map(|own| own.status.as_str()),
        own.and_then(|own| own.conclusion).map(Conclusion::as_str),
        own.map(|own| own.title.as_ref()),
        own.map(|own| own.summary.as_str())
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
            own_status = ?7, own_conclusion = ?8, own_title = ?9, own_summary = ?10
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
        own.map(|own| own.summary.as_str())
    ])?;
    Ok(())
}
