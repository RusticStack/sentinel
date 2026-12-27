//! Run listings: the newest runs a principal may read, one page at a time, over one repository or all of them.

use std::{fmt, str::FromStr};

use rusqlite::{Connection, OptionalExtension, ToSql};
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
    /// 7 to 64 lower-case hex digits a commit starts with.
    Sha(&'a str),
    /// Started by the reader, by hand or by a webhook that names the GitHub account linked to them.
    Mine,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Filter<'a> {
    pub repo: Option<RepoId>,
    pub state: Option<RunState>,
    pub by: Option<By<'a>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub runs: Vec<Listed>,
    pub next: Option<After>,
}

/// One statement per way to find a repository's newest runs. Each takes at most a page from the index of every
/// repository the principal may read, so its cost is the repositories times the page, whatever the number of runs.
/// ?1 to ?4 are the principal, ?5 the repository, ?6 and ?7 the cursor, ?8 the rows, ?9 the state, ?10 and ?11 the
/// ref, pull request or commit range.
macro_rules! newest {
    ($table:literal, $id:literal, $index:literal, $where:literal) => {
        concat!(
            "SELECT x.",
            $id,
            " AS id FROM ",
            $table,
            " x INDEXED BY ",
            $index,
            "
                    WHERE x.tenant_id = v.tenant_id AND x.repo_id = v.repo_id AND ",
            $where,
            "
                    AND (x.created_ms, x.",
            $id,
            ") < (?6, ?7)
                    ORDER BY x.created_ms DESC, x.",
            $id,
            " DESC LIMIT ?8"
        )
    };
}
macro_rules! listing {
    ($table:literal, $id:literal, $index:literal, $where:literal) => {
        listing!($table, $id, newest!($table, $id, $index, $where))
    };
    ($table:literal, $id:literal, $($found:tt)+) => {
        concat!(
            "WITH visible(tenant_id, repo_id, slug, name) AS MATERIALIZED (",
            repo_query!(
                "r.tenant_id, r.id, t.slug, r.name",
                "AND (?5 IS NULL OR r.id = ?5)"
            ),
            "), page AS MATERIALIZED (
                SELECT r.",
            $id,
            " AS id, r.created_ms AS at, v.tenant_id, v.slug, v.name
                FROM visible v CROSS JOIN ",
            $table,
            " r
                WHERE r.",
            $id,
            " IN (
                    ",
            $($found)+,
            ")
                ORDER BY r.created_ms DESC, r.",
            $id,
            " DESC LIMIT ?8)
             SELECT page.id, page.at, page.slug, page.name, r.source_sha, r.created_ms, r.state,
                p.trigger, p.ref_name, p.pr_number, d.subject, d.author, page.tenant_id,
                r.started_ms, r.finished_ms, COALESCE(r.rerun_ms, r.created_ms), r.usual_ms, r.pipeline, q.head_ref
             FROM page CROSS JOIN runs r ON r.id = page.id
             LEFT JOIN run_provenance p ON p.run_id = page.id
             LEFT JOIN webhook_deliveries d ON d.id = p.delivery_id
             LEFT JOIN pr_deliveries q ON q.delivery_id = p.delivery_id
             ORDER BY page.at DESC, page.id DESC"
        )
    };
}

const NEWEST: &str = listing!("runs", "id", "runs_by_repo", "TRUE");
const BY_STATE: &str = listing!("runs", "id", "runs_by_state", "x.state = ?9");
const BY_REF: &str = listing!(
    "run_provenance",
    "run_id",
    "provenance_by_ref",
    "x.ref_name = ?10 AND (?9 IS NULL OR ?9 = (SELECT state FROM runs WHERE id = x.run_id))"
);
const BY_PR: &str = listing!(
    "run_provenance",
    "run_id",
    "provenance_by_pr",
    "x.pr_number = ?10 AND (?9 IS NULL OR ?9 = (SELECT state FROM runs WHERE id = x.run_id))"
);
// Two ways to have started a run, each with a page of its own index.
const MINE: &str = listing!(
    "run_provenance",
    "run_id",
    concat!(
        "SELECT id FROM (",
        newest!(
            "run_provenance",
            "run_id",
            "provenance_by_actor",
            "x.actor_user_id = ?1 AND (?9 IS NULL OR ?9 = (SELECT state FROM runs WHERE id = x.run_id))"
        ),
        ") UNION ALL SELECT id FROM (",
        newest!(
            "run_provenance",
            "run_id",
            "provenance_by_sender",
            "x.sender_id = ?10 AND (?9 IS NULL OR ?9 = (SELECT state FROM runs WHERE id = x.run_id))"
        ),
        ")"
    )
);
// Hex digits sort below 'g', so a prefix and the prefix with a 'g' bound every commit it starts.
const BY_SHA: &str = listing!(
    "runs",
    "id",
    "runs_by_sha",
    "x.source_sha >= ?10 AND x.source_sha < ?11 AND (?9 IS NULL OR x.state = ?9)"
);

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
    let number;
    let upper;
    let sender;
    let (sql, by, to): (&str, &dyn ToSql, &dyn ToSql) = match &filter.by {
        None if filter.state.is_some() => (BY_STATE, &None::<i64>, &None::<i64>),
        None => (NEWEST, &None::<i64>, &None::<i64>),
        Some(By::Ref(name)) => {
            if name.is_empty() || name.len() > 1024 {
                return Err(Error::InvalidInput("ref"));
            }
            (BY_REF, name, &None::<i64>)
        }
        Some(By::Pr(n)) => {
            number = i64::try_from(*n)
                .ok()
                .filter(|n| *n > 0)
                .ok_or(Error::InvalidInput("pull request number"))?;
            (BY_PR, &number, &None::<i64>)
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
            (BY_SHA, prefix, &upper)
        }
        Some(By::Mine) => {
            sender = conn
                .prepare_cached(LINKED_SQL)?
                .query_row([principal.user.as_bytes()], |r| r.get::<_, i64>(0))
                .optional()?;
            (MINE, &sender, &None::<i64>)
        }
    };
    let (at, run) = after.map_or((i64::MAX, [0xff; 16]), |a| (a.at, *a.run.as_bytes()));
    let tenant = principal.tenant.as_ref().map(TenantId::as_bytes);
    let narrowed = principal.repo.as_ref().map(RepoId::as_bytes);
    let repo = filter.repo.as_ref().map(RepoId::as_bytes);
    let state = filter.state.map(encode_run_state);
    let params: [&dyn ToSql; 11] = [
        principal.user.as_bytes(),
        &Permissions::READ.bits(),
        &tenant,
        &narrowed,
        &repo,
        &at,
        &run,
        &(i64::from(limit) + 1),
        &state,
        by,
        to,
    ];
    let mut stmt = conn.prepare_cached(sql)?;
    let used = stmt.parameter_count();
    let mut rows = stmt.query(&params[..used])?;
    let mut runs = Vec::with_capacity(usize::from(limit).min(64));
    let mut last = None;
    while let Some(r) = rows.next()? {
        if runs.len() == usize::from(limit) {
            return Ok(Page { runs, next: last });
        }
        let id = RunId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("run_id"))?;
        last = Some(After {
            at: r.get(1)?,
            run: id,
        });
        runs.push(Listed {
            id,
            tenant: r.get(2)?,
            repository: r.get(3)?,
            sha: r.get(4)?,
            created: UnixMillis(r.get(5)?),
            state: decode_run_state(r.get(6)?).ok_or(Error::Corrupt("run state"))?,
            tenant_id: TenantId::from_bytes(r.get(12)?).map_err(|_| Error::Corrupt("tenant_id"))?,
            started: r.get::<_, Option<i64>>(13)?.map(UnixMillis),
            finished: r.get::<_, Option<i64>>(14)?.map(UnixMillis),
            queued: UnixMillis(r.get(15)?),
            usual_ms: r.get(16)?,
            pipeline: r.get(17)?,
            head_ref: r.get(18)?,
            trigger: r.get(7)?,
            ref_name: r.get(8)?,
            pr_number: r.get::<_, Option<i64>>(9)?.map(i64::unsigned_abs),
            subject: r.get(10)?,
            author: r.get(11)?,
        });
    }
    Ok(Page { runs, next: None })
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
    use rusqlite::{StatementStatus, params};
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
                "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms, state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .unwrap()
            .execute(params![
                run.as_bytes(),
                w.tenant.as_bytes(),
                repo.as_bytes(),
                format!("{i:040x}"),
                i / 10,
                if i % 100 == 0 { 20 } else { 16 }
            ])
            .unwrap();
            tx.prepare_cached(
                "INSERT INTO run_provenance(run_id, tenant_id, repo_id, trigger, ref_name, pipeline_sha,
                    pipeline_digest, pr_number, created_ms)
                 VALUES (?1, ?2, ?3, 'push', ?4, 'x', zeroblob(16), ?5, ?6)",
            )
            .unwrap()
            .execute(params![
                run.as_bytes(),
                w.tenant.as_bytes(),
                repo.as_bytes(),
                if i % 50 == 0 { "refs/heads/rare" } else { "refs/heads/main" },
                (i % 500 == 0).then_some(7),
                i / 10
            ])
            .unwrap();
        }
        tx.commit().unwrap();
    }

    #[test]
    fn a_page_reads_an_index_range_per_repository_whatever_the_number_of_runs() {
        let mut w = world(20);
        let work = |w: &World, sql: &str, by: &dyn ToSql, to: &dyn ToSql| {
            let mut stmt = w.conn.prepare(sql).unwrap();
            let used = stmt.parameter_count();
            let none = None::<i64>;
            let failed = 20;
            let params: [&dyn ToSql; 11] = [
                w.admin.user.as_bytes(),
                &1,
                &none,
                &none,
                &none,
                &i64::MAX,
                &[0xffu8; 16],
                &51,
                if sql == BY_STATE { &failed } else { &none },
                by,
                to,
            ];
            let mut rows = stmt.query(&params[..used]).unwrap();
            let mut n = 0;
            while rows.next().unwrap().is_some() {
                n += 1;
            }
            drop(rows);
            (n, stmt.get_status(StatementStatus::VmStep))
        };
        let none = None::<i64>;
        let (from, to) = (format!("{:036x}", 0), format!("{:036x}g", 0));
        let cases: [(&str, &str, &dyn ToSql, &dyn ToSql, &str); 5] = [
            ("newest", NEWEST, &none, &none, "runs_by_repo"),
            ("state", BY_STATE, &none, &none, "runs_by_state"),
            (
                "ref",
                BY_REF,
                &"refs/heads/rare",
                &none,
                "provenance_by_ref",
            ),
            ("pr", BY_PR, &7, &none, "provenance_by_pr"),
            ("sha", BY_SHA, &from, &to, "runs_by_sha"),
        ];
        fill(&mut w);
        for (name, sql, by, to, index) in cases {
            let plan: Vec<String> = w
                .conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(
                    &vec![&none as &dyn ToSql; w.conn.prepare(sql).unwrap().parameter_count()][..],
                    |r| r.get(3),
                )
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            let plan = plan.join("\n");
            assert!(
                plan.contains(&format!("SEARCH x USING INDEX {index}"))
                    || plan.contains(&format!("SEARCH x USING COVERING INDEX {index}")),
                "{name}:\n{plan}"
            );
            for scan in [
                "SCAN runs",
                "SCAN r",
                "SCAN x",
                "SCAN p",
                "SCAN d",
                "SCAN u",
                "SCAN m",
            ] {
                assert!(
                    !plan
                        .lines()
                        .any(|l| l == scan || l.starts_with(&format!("{scan} "))),
                    "{name}:\n{plan}"
                );
            }
            let (rows, steps) = work(&w, sql, by, to);
            assert!(rows > 0, "{name}");
            if name != "sha" {
                // Twenty repositories of 51 runs each at most: a walk over all 10,000 would take several times this.
                assert!(steps < 60_000, "{name}: {steps} steps\n{plan}");
            }
        }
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

        let none = None::<i64>;
        let read = |tenant: TenantId, explain: &str| {
            let mut stmt = w.conn.prepare(&format!("{explain}{NEWEST}")).unwrap();
            let params: [&dyn ToSql; 8] = [
                w.admin.user.as_bytes(),
                &1,
                tenant.as_bytes(),
                &none,
                &none,
                &i64::MAX,
                &[0xffu8; 16],
                &51,
            ];
            let mut rows = stmt.query(&params[..]).unwrap();
            let mut text = String::new();
            while let Some(row) = rows.next().unwrap() {
                if !explain.is_empty() {
                    text.push_str(&row.get::<_, String>(3).unwrap());
                    text.push('\n');
                }
            }
            drop(rows);
            (text, stmt.get_status(StatementStatus::VmStep))
        };
        let (plan, _) = read(other, "EXPLAIN QUERY PLAN ");
        assert!(
            plan.contains("INDEX runs_by_repo (tenant_id=? AND repo_id=?"),
            "{plan}"
        );
        // The three runs and a look at the twenty repositories that are left out, whatever they hold.
        assert!(read(other, "").1 < 3_000, "{} steps", read(other, "").1);
        assert!(read(w.tenant, "").1 < 60_000);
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
                    let (job, state) = (*sentinel_core::JobId::new().as_bytes(), states[pick(12)]);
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
                    let (at, state) = (pick(jobs.len()), states[pick(12)]);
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
