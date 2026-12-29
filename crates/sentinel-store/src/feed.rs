//! Run listings: the newest runs a principal may read, one page at a time, over one repository or all of them.

use std::{collections::BinaryHeap, fmt, str::FromStr};

use rusqlite::{Connection, OptionalExtension, ToSql, params};
use sentinel_core::{
    JobState, RepoId, RunId, RunState, TenantId, UnixMillis,
    auth::{Permissions, Principal},
};

use crate::{
    Error, Result,
    auth::{repo_query, repo_scope},
    codec::{decode_run_state, decode_state, encode_run_state},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub id: RunId,
    /// The runs of a repository are counted from 1.
    pub number: i64,
    pub tenant_id: TenantId,
    pub tenant: String,
    pub repository: String,
    pub sha: String,
    pub created: UnixMillis,
    /// See [`crate::status::RunStatus`] for the times.
    pub started: Option<UnixMillis>,
    pub finished: Option<UnixMillis>,
    pub queued: UnixMillis,
    pub usual_ms: Option<i64>,
    pub state: RunState,
    /// A job of it waits until somebody approves it.
    pub asks: bool,
    pub pipeline: Option<String>,
    pub trigger: Option<String>,
    pub ref_name: Option<String>,
    pub head_ref: Option<String>,
    pub pr_number: Option<u64>,
    pub subject: Option<String>,
    pub author: Option<String>,
}

/// The place after a run in a listing. It names the run's time itself, so it still holds once that run is out of the
/// reader's sight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct After {
    at: i64,
    run: RunId,
}

impl fmt::Display for After {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.at, self.run)
    }
}

impl FromStr for After {
    type Err = Error;

    fn from_str(text: &str) -> Result<After> {
        let invalid = || Error::InvalidInput("cursor");
        let (at, run) = text.split_once('.').ok_or_else(invalid)?;
        Ok(After {
            at: at.parse().map_err(|_| invalid())?,
            run: run.parse().map_err(|_| invalid())?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By<'a> {
    /// A full ref name; a pull request's runs are under its base branch.
    Ref(&'a str),
    Pr(u64),
    /// The run's own, counted in its repository.
    Number(u64),
    /// 7 to 64 lower-case hex digits a commit starts with.
    Sha(&'a str),
    /// Started by the reader, by hand or by a webhook that names the GitHub account linked to them.
    Mine,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Filter<'a> {
    pub repo: Option<RepoId>,
    pub state: Option<RunState>,
    /// What started it, as the run's provenance names it. Not together with [`By::Sha`].
    pub event: Option<&'a str>,
    /// Who made the change, exactly as the event said. Not together with [`By::Sha`].
    pub author: Option<&'a str>,
    /// The name of the pipeline it ran. A run of a pipeline without a name has none to look for.
    pub pipeline: Option<&'a str>,
    pub by: Option<By<'a>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub runs: Vec<Listed>,
    pub next: Option<After>,
}

/// A way to find the newest runs. A source is a repository, or an organization to somebody who may read all of it.
/// `heads` lists every source and when its newest run was created, and `next` reads the runs of one source behind a place,
/// newest first. A page merges the sources, so it costs one look into an index per source and per run it holds, whatever
/// the number of runs.
struct Way {
    /// ?1 to ?4 are the principal, ?5 the repository, ?6 and ?7 the cursor, ?8 the state, ?9 and ?10 what the runs are
    /// looked up by, ?11 the event, ?12 the author and ?13 the pipeline.
    heads: &'static str,
    /// ?1 and ?2 are the source, ?3 the number of rows; the others are those of `heads`.
    next: &'static str,
}

macro_rules! behind {
    ($column:literal, $table:literal, $id:literal, $index:literal, $of:literal, $where:expr, $limit:literal) => {
        concat!(
            "SELECT x.created_ms",
            $column,
            " FROM ",
            $table,
            " x INDEXED BY ",
            $index,
            " WHERE ",
            $of,
            $where,
            " AND (x.created_ms, x.",
            $id,
            ") < (?6, ?7) ORDER BY x.created_ms DESC, x.",
            $id,
            " DESC LIMIT ",
            $limit
        )
    };
}
macro_rules! by_repo {
    ($table:literal, $id:literal, $column:literal, $index:literal, $where:expr) => {
        Way {
            heads: concat!(
                "WITH visible(tenant_id, repo_id) AS MATERIALIZED (",
                repo_query!("r.tenant_id, r.id", "AND (?5 IS NULL OR r.id = ?5)"),
                ") SELECT v.tenant_id, v.repo_id, (",
                behind!(
                    "",
                    $table,
                    $id,
                    $index,
                    "x.tenant_id = v.tenant_id AND x.repo_id = v.repo_id",
                    $where,
                    "1"
                ),
                ") FROM visible v"
            ),
            next: behind!(
                $column,
                $table,
                $id,
                $index,
                "x.tenant_id = ?1 AND x.repo_id = ?2",
                $where,
                "?3"
            ),
        }
    };
}
macro_rules! by_provenance {
    ($index:literal, $where:expr) => {
        by_repo!(
            "run_provenance",
            "run_id",
            ", x.run_id",
            $index,
            concat!(
                $where,
                " AND (?8 IS NULL OR ?8 = (SELECT state FROM runs WHERE id = x.run_id))
                  AND (?13 IS NULL OR ?13 = (SELECT pipeline FROM runs WHERE id = x.run_id))
                  AND (?11 IS NULL OR x.trigger = ?11) AND (?12 IS NULL OR x.author = ?12)"
            )
        )
    };
}

/// For a principal who may read every repository of its organizations (see [`READS_ALL`]).
const NEWEST_OF_ALL: Way = Way {
    heads: concat!(
        "SELECT v.tenant_id, NULL, (",
        behind!(
            "",
            "runs",
            "id",
            "runs_by_tenant",
            "x.tenant_id = v.tenant_id",
            "",
            "1"
        ),
        ") FROM memberships v JOIN users u ON u.id = v.user_id JOIN tenants t ON t.id = v.tenant_id
         WHERE v.user_id = ?1 AND (?3 IS NULL OR v.tenant_id = ?3)
           AND v.role = 3 AND u.kind = 0 AND u.active = 1 AND t.active = 1"
    ),
    next: behind!(
        ", x.id",
        "runs",
        "id",
        "runs_by_tenant",
        "x.tenant_id = ?1",
        "",
        "?3"
    ),
};
const READS_ALL: &str = "SELECT NOT EXISTS(
    SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id
    WHERE m.user_id = ?1 AND (?2 IS NULL OR m.tenant_id = ?2) AND NOT (m.role = 3 AND u.kind = 0))";
const NEWEST: Way = by_repo!("runs", "id", ", x.id", "runs_by_repo", "");
const BY_STATE: Way = by_repo!("runs", "id", ", x.id", "runs_by_state", " AND x.state = ?8");
/// Either index alone would read every run of a common state, or of a pipeline that hardly ever ends so.
const BY_PIPELINE_STATE: Way = by_repo!(
    "runs",
    "id",
    ", x.id",
    "runs_by_pipeline_state",
    " AND x.pipeline = ?13 AND x.state = ?8"
);
const BY_PIPELINE: Way = by_repo!(
    "runs",
    "id",
    ", x.id",
    "runs_by_pipeline",
    " AND x.pipeline = ?13"
);
const BY_REF: Way = by_provenance!("provenance_by_ref", " AND x.ref_name = ?9");
const BY_PR: Way = by_provenance!("provenance_by_pr", " AND x.pr_number = ?9");
const BY_NUMBER: Way = by_repo!(
    "runs",
    "id",
    ", x.id",
    "runs_by_number",
    " AND x.number = ?9 AND (?8 IS NULL OR x.state = ?8)
      AND (?13 IS NULL OR x.pipeline = ?13)
      AND (?11 IS NULL OR ?11 = (SELECT trigger FROM run_provenance WHERE run_id = x.id))
      AND (?12 IS NULL OR ?12 = (SELECT author FROM run_provenance WHERE run_id = x.id))"
);
const STARTED: Way = by_provenance!("provenance_by_actor", " AND x.actor_user_id = ?9");
const SENT: Way = by_provenance!("provenance_by_sender", " AND x.sender_id = ?10");
const BY_AUTHOR: Way = by_provenance!("provenance_by_author", " AND x.author = ?12");
const BY_EVENT: Way = by_provenance!("provenance_by_trigger", " AND x.trigger = ?11");
// Hex digits sort below 'g', so a prefix and the prefix with a 'g' bound every commit it starts.
const BY_SHA: Way = by_repo!(
    "runs",
    "id",
    ", x.id",
    "runs_by_sha",
    " AND x.source_sha >= ?9 AND x.source_sha < ?10 AND (?8 IS NULL OR x.state = ?8)
      AND (?13 IS NULL OR x.pipeline = ?13)"
);

const LISTED_SQL: &str =
    "SELECT t.slug, o.name, r.source_sha, r.state, r.started_ms, r.finished_ms,
        COALESCE(r.rerun_ms, r.created_ms), r.usual_ms, r.pipeline,
        p.trigger, p.ref_name, p.pr_number, d.subject, d.author, q.head_ref, r.number,
        r.finished_ms IS NULL AND EXISTS(SELECT 1 FROM jobs j WHERE j.run_id = r.id AND j.approval = 2)
    FROM runs r JOIN tenants t ON t.id = r.tenant_id JOIN repos o ON o.id = r.repo_id
    LEFT JOIN run_provenance p ON p.run_id = r.id
    LEFT JOIN webhook_deliveries d ON d.id = p.delivery_id
    LEFT JOIN pr_deliveries q ON q.delivery_id = p.delivery_id
    WHERE r.id = ?1 AND r.tenant_id = ?2";

fn positive(number: u64, what: &'static str) -> Result<i64> {
    i64::try_from(number)
        .ok()
        .filter(|n| *n > 0)
        .ok_or(Error::InvalidInput(what))
}

pub fn page(
    conn: &Connection,
    principal: Principal,
    filter: &Filter<'_>,
    after: Option<After>,
    limit: u16,
) -> Result<Page> {
    if !(1..=500).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    if repo_scope(principal, Permissions::READ).is_err() {
        return Ok(Page {
            runs: Vec::new(),
            next: None,
        });
    }
    let user = principal.user.as_bytes();
    let tenant = principal.tenant.as_ref().map(TenantId::as_bytes);
    let number;
    let upper;
    let sender;
    let none = None::<i64>;
    let (ways, by, to): (&[Way], &dyn ToSql, &dyn ToSql) = match &filter.by {
        None if filter.author.is_some() => (&[BY_AUTHOR], &none, &none),
        None if filter.event.is_some() => (&[BY_EVENT], &none, &none),
        None if filter.state.is_some() && filter.pipeline.is_some() => {
            (&[BY_PIPELINE_STATE], &none, &none)
        }
        None if filter.state.is_some() => (&[BY_STATE], &none, &none),
        None if filter.pipeline.is_some() => (&[BY_PIPELINE], &none, &none),
        None => {
            let all = filter.repo.is_none()
                && principal.repo.is_none()
                && conn
                    .prepare_cached(READS_ALL)?
                    .query_row(params![user, tenant], |r| r.get(0))?;
            let ways: &[Way] = if all { &[NEWEST_OF_ALL] } else { &[NEWEST] };
            (ways, &none, &none)
        }
        Some(By::Ref(name)) => {
            if name.is_empty() || name.len() > 1024 {
                return Err(Error::InvalidInput("ref"));
            }
            (&[BY_REF], name, &none)
        }
        Some(By::Pr(n)) => {
            number = positive(*n, "pull request number")?;
            (&[BY_PR], &number, &none)
        }
        Some(By::Number(n)) => {
            number = positive(*n, "run number")?;
            (&[BY_NUMBER], &number, &none)
        }
        Some(By::Sha(prefix)) => {
            if !(7..=64).contains(&prefix.len())
                || !prefix
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(Error::InvalidInput("commit prefix"));
            }
            upper = format!("{prefix}g");
            (&[BY_SHA], prefix, &upper)
        }
        Some(By::Mine) => {
            sender = conn
                .prepare_cached(LINKED_SQL)?
                .query_row([user], |r| r.get::<_, i64>(0))
                .optional()?;
            (&[STARTED, SENT], &user, &sender)
        }
    };
    let after = after.map_or((i64::MAX, [0xff; 16]), |a| (a.at, *a.run.as_bytes()));
    let narrowed = principal.repo.as_ref().map(RepoId::as_bytes);
    let repo = filter.repo.as_ref().map(RepoId::as_bytes);
    let state = filter.state.map(encode_run_state);

    let mut next = Vec::with_capacity(ways.len());
    let mut sources = Vec::new();
    // The newest on top: a run, or below `false` a place behind which its source may hold more.
    let mut heap = BinaryHeap::new();
    for (way, sql) in ways.iter().enumerate() {
        next.push(conn.prepare_cached(sql.next)?);
        let mut heads = conn.prepare_cached(sql.heads)?;
        let params: [&dyn ToSql; 13] = [
            user,
            &Permissions::READ.bits(),
            &tenant,
            &narrowed,
            &repo,
            &after.0,
            &after.1,
            &state,
            by,
            to,
            &filter.event,
            &filter.author,
            &filter.pipeline,
        ];
        let used = heads.parameter_count();
        let mut rows = heads.query(&params[..used])?;
        while let Some(r) = rows.next()? {
            if let Some(at) = r.get::<_, Option<i64>>(2)? {
                heap.push((after.min((at, [0xff; 16])), false, sources.len()));
                let (tenant, repo): ([u8; 16], Option<[u8; 16]>) = (r.get(0)?, r.get(1)?);
                sources.push((way, tenant, repo));
            }
        }
    }

    let limit = usize::from(limit);
    let mut listed = conn.prepare_cached(LISTED_SQL)?;
    let mut page = Page {
        runs: Vec::with_capacity(limit.min(64)),
        next: None,
    };
    let mut last = None;
    while let Some((place, is_run, source)) = heap.pop() {
        let (way, tenant, repo) = &sources[source];
        if !is_run {
            // A single source is read in one go, and of many no more than they are likely to give to the page.
            let rows = (limit + 1 - page.runs.len()).div_ceil(heap.len() + 1);
            let params: [&dyn ToSql; 13] = [
                tenant,
                repo,
                &(rows as i64),
                &none,
                &none,
                &place.0,
                &place.1,
                &state,
                by,
                to,
                &filter.event,
                &filter.author,
                &filter.pipeline,
            ];
            let next = &mut next[*way];
            let used = next.parameter_count();
            let mut found = next.query(&params[..used])?;
            let (mut count, mut end) = (0, place);
            while let Some(r) = found.next()? {
                (count, end) = (count + 1, (r.get(0)?, r.get(1)?));
                heap.push((end, true, source));
            }
            if count == rows {
                heap.push((end, false, source));
            }
            continue;
        }
        // Two ways may lead to one run.
        if last == Some(place) {
            continue;
        }
        if page.runs.len() == limit {
            page.next = page.runs.last().map(|run| After {
                at: run.created.0,
                run: run.id,
            });
            break;
        }
        last = Some(place);
        let mut rows = listed.query([place.1, *tenant])?;
        let Some(r) = rows.next()? else {
            continue;
        };
        page.runs.push(Listed {
            id: RunId::from_bytes(place.1).map_err(|_| Error::Corrupt("run_id"))?,
            tenant_id: TenantId::from_bytes(*tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
            tenant: r.get(0)?,
            repository: r.get(1)?,
            sha: r.get(2)?,
            created: UnixMillis(place.0),
            state: decode_run_state(r.get(3)?).ok_or(Error::Corrupt("run state"))?,
            started: r.get::<_, Option<i64>>(4)?.map(UnixMillis),
            finished: r.get::<_, Option<i64>>(5)?.map(UnixMillis),
            queued: UnixMillis(r.get(6)?),
            usual_ms: r.get(7)?,
            pipeline: r.get(8)?,
            trigger: r.get(9)?,
            ref_name: r.get(10)?,
            pr_number: r.get::<_, Option<i64>>(11)?.map(i64::unsigned_abs),
            subject: r.get(12)?,
            author: r.get(13)?,
            head_ref: r.get(14)?,
            number: r.get(15)?,
            asks: r.get(16)?,
        });
    }
    Ok(page)
}

/// The GitHub account a person signed in with, the newest when there are several.
const LINKED_SQL: &str = "SELECT CAST(subject AS INTEGER) FROM external_identities
    WHERE user_id = ?1 AND provider = 'github' ORDER BY created_ms DESC, subject LIMIT 1";

/// One job of a run as a listing draws it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    pub name: String,
    pub state: JobState,
    /// When it could start, got a worker, began its first step and ended.
    pub times: [Option<UnixMillis>; 4],
}

pub const SHAPES_SQL: &str =
    "SELECT name, state_code, queued_ms, leased_ms, running_ms, terminal_ms
    FROM jobs WHERE run_id = ?1 AND tenant_id = ?2 ORDER BY spec_index";

/// The jobs of one run in the order of its pipeline.
pub fn shapes(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Vec<Shape>> {
    let mut stmt = conn.prepare_cached(SHAPES_SQL)?;
    let mut rows = stmt.query([run.as_bytes().as_slice(), tenant.as_bytes().as_slice()])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let ms = |i| Ok::<_, Error>(r.get::<_, Option<i64>>(i)?.map(UnixMillis));
        out.push(Shape {
            name: r.get(0)?,
            state: decode_state(r.get(1)?).ok_or(Error::Corrupt("state_code"))?,
            times: [ms(2)?, ms(3)?, ms(4)?, ms(5)?],
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use rusqlite::StatementStatus;
    use sentinel_core::{JobState, Outcome, TenantId, UserId, aggregate, auth::Role};

    use super::*;
    use crate::{auth, codec::encode_state, jobs};

    struct World {
        conn: Connection,
        admin: Principal,
        tenant: TenantId,
        repos: Vec<RepoId>,
    }

    /// One tenant of `repos` repositories, its administrator, and a stranger's repository beside it.
    fn world(repos: usize) -> World {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::register_functions(&conn).unwrap();
        crate::migrate(&mut conn).unwrap();
        let (user, tenant) = (UserId::new(), TenantId::new());
        let repos: Vec<RepoId> = (0..repos).map(|_| RepoId::new()).collect();
        let tx = conn.transaction().unwrap();
        auth::provisioning::insert_human(&tx, user, "ada", true, UnixMillis(1)).unwrap();
        let admin = Principal::new(user, Permissions::ALL, None, None);
        for (slug, id) in [("acme", tenant), ("other", TenantId::new())] {
            jobs::insert_tenant(&tx, id, slug, UnixMillis(1)).unwrap();
        }
        auth::set_membership(&tx, admin, tenant, user, Role::TenantAdmin).unwrap();
        for (i, repo) in repos.iter().enumerate() {
            jobs::insert_repo(&tx, tenant, *repo, &format!("app-{i}"), UnixMillis(1)).unwrap();
        }
        tx.commit().unwrap();
        World {
            conn,
            admin,
            tenant,
            repos,
        }
    }

    /// Ten thousand runs, ten to a millisecond, every hundredth failed and the rest passed.
    fn fill(w: &mut World) {
        let tx = w.conn.transaction().unwrap();
        for i in 0..10_000i64 {
            let (run, repo) = (RunId::new(), w.repos[i as usize % w.repos.len()]);
            tx.prepare_cached(
                "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms, state, pipeline, number)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .unwrap()
            .execute(params![
                run.as_bytes(),
                w.tenant.as_bytes(),
                repo.as_bytes(),
                format!("{i:040x}"),
                i / 10,
                if i % 100 == 0 { 21 } else { 16 },
                (i % 200 == 0).then_some("nightly"),
                i / w.repos.len() as i64 + 1
            ])
            .unwrap();
            tx.prepare_cached(
                "INSERT INTO run_provenance(run_id, tenant_id, repo_id, trigger, ref_name, pipeline_sha,
                    pipeline_digest, pr_number, created_ms, author)
                 VALUES (?1, ?2, ?3, ?7, ?4, 'x', zeroblob(16), ?5, ?6, ?8)",
            )
            .unwrap()
            .execute(params![
                run.as_bytes(),
                w.tenant.as_bytes(),
                repo.as_bytes(),
                if i % 50 == 0 { "refs/heads/rare" } else { "refs/heads/main" },
                (i % 500 == 0).then_some(7),
                i / 10,
                if i % 100 == 0 { "schedule" } else { "push" },
                if i % 40 == 0 { "bob" } else { "ada" }
            ])
            .unwrap();
        }
        tx.commit().unwrap();
    }

    /// A page of 50 runs, and what SQLite did for it.
    fn cost(w: &World, who: Principal, filter: &Filter<'_>, ways: &[Way]) -> (Page, i32) {
        let steps = || -> i32 {
            ways.iter()
                .flat_map(|way| [way.heads, way.next])
                .chain([READS_ALL, LISTED_SQL])
                .map(|sql| {
                    let stmt = w.conn.prepare_cached(sql).unwrap();
                    stmt.reset_status(StatementStatus::VmStep)
                })
                .sum()
        };
        steps();
        let page = page(&w.conn, who, filter, None, 50).unwrap();
        (page, steps())
    }

    #[test]
    fn a_page_looks_once_into_an_index_for_each_source_and_each_run_it_holds() {
        let mut w = world(20);
        fill(&mut w);
        let by = |by| Filter {
            by: Some(by),
            ..Filter::default()
        };
        let failed = Filter {
            state: Some(RunState::Terminal(Outcome::Failed)),
            ..Filter::default()
        };
        let one = Filter {
            repo: Some(w.repos[0]),
            ..Filter::default()
        };
        let sha = format!("{:036x}", 0);
        let scheduled = Filter {
            event: Some("schedule"),
            ..Filter::default()
        };
        let of_bob = Filter {
            author: Some("bob"),
            ..Filter::default()
        };
        let nightly = Filter {
            pipeline: Some("nightly"),
            ..Filter::default()
        };
        let cases: [(Filter<'_>, &[Way], &[&str]); 12] = [
            (scheduled, &[BY_EVENT], &["provenance_by_trigger"]),
            (of_bob, &[BY_AUTHOR], &["provenance_by_author"]),
            (nightly, &[BY_PIPELINE], &["runs_by_pipeline"]),
            (
                Filter {
                    pipeline: Some("nightly"),
                    ..failed
                },
                &[BY_PIPELINE_STATE],
                &["runs_by_pipeline_state"],
            ),
            (Filter::default(), &[NEWEST_OF_ALL], &["runs_by_tenant"]),
            (one, &[NEWEST], &["runs_by_repo"]),
            (failed, &[BY_STATE], &["runs_by_state"]),
            (
                by(By::Ref("refs/heads/rare")),
                &[BY_REF],
                &["provenance_by_ref"],
            ),
            (by(By::Pr(7)), &[BY_PR], &["provenance_by_pr"]),
            (by(By::Number(7)), &[BY_NUMBER], &["runs_by_number"]),
            (by(By::Sha(&sha)), &[BY_SHA], &["runs_by_sha"]),
            (
                by(By::Mine),
                &[STARTED, SENT],
                &["provenance_by_actor", "provenance_by_sender"],
            ),
        ];
        for (filter, ways, indexes) in cases {
            for (way, index) in ways.iter().zip(indexes) {
                for sql in [way.heads, way.next] {
                    let plan = plan(&w, sql);
                    assert!(
                        plan.contains(&format!("SEARCH x USING INDEX {index}"))
                            || plan.contains(&format!("SEARCH x USING COVERING INDEX {index}")),
                        "{plan}"
                    );
                    let sorted = plan.contains("TEMP B-TREE");
                    assert!(!sorted || *index == "runs_by_sha", "{plan}");
                    for scan in ["SCAN r", "SCAN x", "SCAN u", "SCAN m", "SCAN t"] {
                        assert!(!plan.contains(scan), "{plan}");
                    }
                }
            }
            let (page, steps) = cost(&w, w.admin, &filter, ways);
            assert_eq!(page.runs.is_empty(), indexes.len() == 2, "{indexes:?}");
            if indexes[0] != "runs_by_sha" {
                assert!(steps < 9_000, "{indexes:?}: {steps} steps");
            }
        }
        assert!(!plan(&w, LISTED_SQL).contains("SCAN"));
    }

    fn plan(w: &World, sql: &str) -> String {
        let mut stmt = w
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let none: &dyn ToSql = &None::<i64>;
        let params = vec![none; stmt.parameter_count()];
        let rows = stmt
            .query_map(&params[..], |r| r.get::<_, String>(3))
            .unwrap();
        rows.map(|line| line.unwrap() + "\n").collect()
    }

    #[test]
    fn pages_hold_every_run_once_and_only_what_the_reader_may_see() {
        let mut w = world(3);
        fill(&mut w);
        let all = |w: &World, who: Principal, filter: &Filter<'_>, limit: u16| {
            let (mut seen, mut after) = (Vec::new(), None);
            loop {
                let page = page(&w.conn, who, filter, after, limit).unwrap();
                seen.extend(page.runs);
                match page.next {
                    // Through its text, as a client sends it back.
                    Some(next) => after = Some(next.to_string().parse().unwrap()),
                    None => return seen,
                }
            }
        };
        let seen = all(&w, w.admin, &Filter::default(), 499);
        assert_eq!(seen.len(), 10_000);
        assert!(
            seen.windows(2).all(
                |p| (p[0].created.0, p[0].id.as_bytes()) > (p[1].created.0, p[1].id.as_bytes())
            ),
            "newest first, and no run twice"
        );
        let first = page(&w.conn, w.admin, &Filter::default(), None, 7).unwrap();
        w.conn
            .execute(
                "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms) VALUES (?1, ?2, ?3, 'a', 5000)",
                params![
                    RunId::new().as_bytes(),
                    w.tenant.as_bytes(),
                    w.repos[0].as_bytes()
                ],
            )
            .unwrap();
        let second = page(&w.conn, w.admin, &Filter::default(), first.next, 7).unwrap();
        assert_eq!(
            second.runs,
            seen[7..14],
            "a new run does not move the pages behind it"
        );
        let failed = Filter {
            state: Some(RunState::Terminal(Outcome::Failed)),
            ..Filter::default()
        };
        assert_eq!(all(&w, w.admin, &failed, 30).len(), 100);
        let rare = Filter {
            by: Some(By::Ref("refs/heads/rare")),
            ..failed
        };
        assert_eq!(all(&w, w.admin, &rare, 7).len(), 100);
        // Alone and with each of the other ways to look a run up.
        for (filter, count) in [
            (Filter::default(), 50),
            (failed, 50),
            (rare, 50),
            (
                Filter {
                    event: Some("schedule"),
                    ..Filter::default()
                },
                50,
            ),
            (
                Filter {
                    by: Some(By::Sha("0000000")),
                    ..Filter::default()
                },
                50,
            ),
            (
                Filter {
                    state: Some(RunState::Terminal(Outcome::Passed)),
                    ..Filter::default()
                },
                0,
            ),
        ] {
            let nightly = Filter {
                pipeline: Some("nightly"),
                ..filter
            };
            let runs = all(&w, w.admin, &nightly, 7);
            assert_eq!(runs.len(), count, "{nightly:?}");
            assert!(
                runs.iter()
                    .all(|run| run.pipeline.as_deref() == Some("nightly"))
            );
        }
        // One run of each repository, or the one that the rest of the filter leaves.
        let first = Filter {
            by: Some(By::Number(1)),
            ..Filter::default()
        };
        assert_eq!(all(&w, w.admin, &first, 2).len(), 3);
        let one = Filter {
            repo: Some(w.repos[0]),
            event: Some("schedule"),
            author: Some("bob"),
            pipeline: Some("nightly"),
            state: failed.state,
            ..first
        };
        let found = all(&w, w.admin, &one, 2);
        assert_eq!((found.len(), found[0].number), (1, 1));
        for none in [
            Filter {
                event: Some("push"),
                ..one
            },
            Filter {
                author: Some("ada"),
                ..one
            },
            Filter {
                by: Some(By::Number(1_000_000)),
                ..first
            },
        ] {
            assert!(all(&w, w.admin, &none, 2).is_empty(), "{none:?}");
        }
        let by_event = Filter {
            event: Some("schedule"),
            ..Filter::default()
        };
        assert_eq!(all(&w, w.admin, &by_event, 7).len(), 100);
        let both = Filter {
            author: Some("bob"),
            ..by_event
        };
        assert_eq!(all(&w, w.admin, &both, 7).len(), 50);
        let every = Filter {
            by: Some(By::Ref("refs/heads/main")),
            ..both
        };
        assert!(all(&w, w.admin, &every, 7).is_empty());
        let one = Filter {
            repo: Some(w.repos[1]),
            by: Some(By::Pr(7)),
            ..Filter::default()
        };
        let runs = all(&w, w.admin, &one, 2);
        assert!(
            !runs.is_empty()
                && runs
                    .iter()
                    .all(|r| r.repository == "app-1" && r.pr_number == Some(7))
        );

        let narrowed = Principal::new(w.admin.user, Permissions::READ, None, Some(w.repos[2]));
        assert!(
            all(&w, narrowed, &Filter::default(), 500)
                .iter()
                .all(|r| r.repository == "app-2")
        );
        let tx = w.conn.transaction().unwrap();
        let reader = UserId::new();
        auth::provisioning::insert_human(&tx, reader, "bob", false, UnixMillis(1)).unwrap();
        auth::set_membership(&tx, w.admin, w.tenant, reader, Role::Reader).unwrap();
        tx.commit().unwrap();
        let reader = Principal::new(reader, Permissions::READ, None, None);
        assert!(
            all(&w, reader, &Filter::default(), 500).is_empty(),
            "a member without a grant reads no repository"
        );
    }

    #[test]
    fn a_page_of_one_tenant_reads_its_repositories_and_no_other_run() {
        let mut w = world(20);
        fill(&mut w);
        let other: [u8; 16] = w
            .conn
            .query_row("SELECT id FROM tenants WHERE slug = 'other'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let other = TenantId::from_bytes(other).unwrap();
        let repo = RepoId::new();
        let tx = w.conn.transaction().unwrap();
        auth::set_membership(&tx, w.admin, other, w.admin.user, Role::TenantAdmin).unwrap();
        jobs::insert_repo(&tx, other, repo, "site", UnixMillis(1)).unwrap();
        for i in 0..3 {
            tx.execute(
                "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms) VALUES (?1, ?2, ?3, 'a', ?4)",
                params![RunId::new().as_bytes(), other.as_bytes(), repo.as_bytes(), i],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let of = |tenant| Principal::new(w.admin.user, Permissions::ALL, Some(tenant), None);
        let listed = page(&w.conn, of(other), &Filter::default(), None, 50).unwrap();
        assert_eq!(listed.runs.len(), 3);
        assert!(listed.runs.iter().all(|run| run.tenant_id == other));
        let listed = page(&w.conn, of(w.tenant), &Filter::default(), None, 50).unwrap();
        assert!(listed.runs.iter().all(|run| run.tenant_id == w.tenant));

        // A member goes through the repositories, and only through those of the tenant.
        let bob = member(&mut w);
        let of = |tenant| Principal {
            tenant: Some(tenant),
            ..bob
        };
        let (listed, none) = cost(&w, of(other), &Filter::default(), &[NEWEST]);
        assert!(listed.runs.is_empty());
        let (listed, all) = cost(&w, of(w.tenant), &Filter::default(), &[NEWEST]);
        assert_eq!(listed.runs.len(), 50);
        assert!(none < 1_000 && all < 9_000, "{none} and {all} steps");
    }

    /// Somebody with a grant for every repository.
    fn member(w: &mut World) -> Principal {
        let tx = w.conn.transaction().unwrap();
        let bob = UserId::new();
        auth::provisioning::insert_human(&tx, bob, "bob", false, UnixMillis(1)).unwrap();
        auth::set_membership(&tx, w.admin, w.tenant, bob, Role::Reader).unwrap();
        for repo in &w.repos {
            auth::set_repo_grant(&tx, w.admin, *repo, bob, Permissions::READ).unwrap();
        }
        tx.commit().unwrap();
        Principal::new(bob, Permissions::READ, None, None)
    }

    #[test]
    fn a_page_costs_what_it_holds_and_every_way_to_find_it_finds_the_same() {
        let mut w = world(300);
        let bob = member(&mut w);
        let newest = Filter::default();
        fill(&mut w);
        let (_, all) = cost(&w, w.admin, &newest, &[NEWEST_OF_ALL]);
        let (_, merged) = cost(&w, bob, &newest, &[NEWEST]);
        assert!(all < 6_000, "{all} steps");
        assert!(merged < 30_000, "{merged} steps for 300 repositories");
        fill(&mut w);
        let (_, twice) = cost(&w, w.admin, &newest, &[NEWEST_OF_ALL]);
        assert!(twice < all + 200, "{all}, then {twice} steps");
        let (_, twice) = cost(&w, bob, &newest, &[NEWEST]);
        assert!(twice < merged + 500, "{merged}, then {twice} steps");

        let mut after = None;
        for limit in [1, 7, 500, 50] {
            let of_all = page(&w.conn, w.admin, &Filter::default(), after, limit).unwrap();
            let merged = page(&w.conn, bob, &Filter::default(), after, limit).unwrap();
            assert_eq!(merged, of_all);
            assert_eq!(merged.runs.len(), usize::from(limit));
            after = merged.next;
        }
        // Fewer runs than the page has room for, in fewer repositories than it has rows.
        let tx = w.conn.transaction().unwrap();
        for (i, repo) in w.repos.iter().enumerate().take(5) {
            for at in [i as i64, 100 + i as i64] {
                tx.execute(
                    "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms, state)
                     VALUES (?1, ?2, ?3, 'a', ?4, 1)",
                    params![
                        RunId::new().as_bytes(),
                        w.tenant.as_bytes(),
                        repo.as_bytes(),
                        at
                    ],
                )
                .unwrap();
            }
        }
        tx.commit().unwrap();
        let active = Filter {
            state: Some(RunState::Active),
            ..Filter::default()
        };
        for (limit, rows) in [(50, 10), (3, 3)] {
            let page = page(&w.conn, w.admin, &active, None, limit).unwrap();
            assert_eq!(page.runs.len(), rows);
            assert_eq!(page.runs[0].created.0, 104);
        }
    }

    #[test]
    fn a_rare_pipeline_in_a_common_state_costs_what_the_page_holds() {
        let mut w = world(1);
        for _ in 0..3 {
            fill(&mut w);
        }
        w.conn
            .execute(
                "UPDATE runs SET state = 16, pipeline = CASE WHEN source_sha = ?1 THEN 'yearly' ELSE 'ci' END",
                [format!("{:040x}", 1)],
            )
            .unwrap();
        let yearly = Filter {
            pipeline: Some("yearly"),
            state: Some(RunState::Terminal(Outcome::Passed)),
            ..Filter::default()
        };
        let (page, steps) = cost(&w, w.admin, &yearly, &[BY_PIPELINE_STATE]);
        assert_eq!(page.runs.len(), 3);
        assert!(steps < 1_000, "{steps} steps among 30,000 runs");
    }

    #[test]
    fn the_stored_state_is_the_one_the_jobs_add_up_to() {
        let w = world(1);
        let states = [
            JobState::Blocked,
            JobState::Queued,
            JobState::Leased,
            JobState::Preparing,
            JobState::Running,
            JobState::Finalizing,
            JobState::Terminal(Outcome::Passed),
            JobState::Terminal(Outcome::Skipped),
            JobState::Terminal(Outcome::AllowedFailure),
            JobState::Terminal(Outcome::Canceled),
            JobState::Terminal(Outcome::TimedOut),
            JobState::Terminal(Outcome::Failed),
            JobState::Terminal(Outcome::InfraFailed),
        ];
        let mut random = 0x9e37_79b9_7f4a_7c15u64;
        let mut pick = |n: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random % n as u64) as usize
        };
        for size in 1..5usize {
            let run = RunId::new();
            w.conn
                .execute(
                    "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms) VALUES (?1, ?2, ?3, 'a', 1)",
                    params![run.as_bytes(), w.tenant.as_bytes(), w.repos[0].as_bytes()],
                )
                .unwrap();
            let mut jobs: Vec<([u8; 16], JobState)> = Vec::new();
            for step in 0..400 {
                if jobs.len() < size && (step == 0 || pick(20) == 0) {
                    let (job, state) = (*sentinel_core::JobId::new().as_bytes(), states[pick(13)]);
                    w.conn
                        .execute(
                            "INSERT INTO jobs(id, tenant_id, run_id, name, state_code, priority, created_seq, repo_id)
                             VALUES (?1, ?2, ?3, ?4, ?5, 5, ?6, ?7)",
                            params![job, w.tenant.as_bytes(), run.as_bytes(), format!("j{}", jobs.len()),
                                encode_state(state), jobs.len() as i64, w.repos[0].as_bytes()],
                        )
                        .unwrap();
                    jobs.push((job, state));
                } else {
                    let (at, state) = (pick(jobs.len()), states[pick(13)]);
                    w.conn
                        .execute(
                            "UPDATE jobs SET state_code = ?2 WHERE id = ?1",
                            params![jobs[at].0, encode_state(state)],
                        )
                        .unwrap();
                    jobs[at].1 = state;
                }
                let stored: i64 = w
                    .conn
                    .query_row(
                        "SELECT state FROM runs WHERE id = ?1",
                        [run.as_bytes()],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    decode_run_state(stored),
                    Some(aggregate(jobs.iter().map(|j| j.1))),
                    "{jobs:?}"
                );
            }
        }
    }
}
