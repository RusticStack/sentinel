use std::assert_matches;

use rusqlite::{ToSql, types::Null};
use sentinel_core::{AttemptId, DeliveryId, JobId, JobState, PoolId, UserId, WorkerId, auth::Role};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};

use super::*;
use crate::{
    auth::{self, provisioning},
    failures, feed, intake, jobs, provenance,
    provenance::Provenance,
    runs, status, usual, views,
};

const SHA: &str = "0c87e0181c794fe2bbfeb15dc34e7b6aae375d8b";
const HOUR: i64 = 60 * 60 * 1000;
/// Noon of a day, so that hours around it stay on it.
const NOON: i64 = 20_000 * DAY_MS + 12 * HOUR;

struct World {
    conn: Connection,
    tenant: TenantId,
    repo: RepoId,
    /// Another organization's repository.
    foreign: RepoId,
    admin: Principal,
    /// Administers the other organization only.
    stranger: Principal,
    worker: WorkerId,
}

fn insert_worker(tx: &Transaction<'_>, worker: WorkerId, pool: PoolId, name: &str) {
    let columns: Vec<(String, String, bool, Option<String>)> = tx
        .prepare("SELECT name, type, \"notnull\", dflt_value FROM pragma_table_info('workers')")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    let (mut names, mut values): (Vec<String>, Vec<Box<dyn ToSql>>) = Default::default();
    for (column, kind, required, default) in columns {
        let value: Box<dyn ToSql> = match column.as_str() {
            "id" => Box::new(*worker.as_bytes()),
            "pool_id" => Box::new(*pool.as_bytes()),
            "name" => Box::new(name.to_owned()),
            "arch" => Box::new("x86_64"),
            _ if !required || default.is_some() => continue,
            _ if kind == "BLOB" => {
                let mut bytes = [0u8; 32];
                bytes[..16].copy_from_slice(worker.as_bytes());
                Box::new(bytes)
            }
            _ => Box::new(1),
        };
        names.push(column);
        values.push(value);
    }
    let marks = vec!["?"; names.len()].join(", ");
    tx.execute(
        &format!("INSERT INTO workers({}) VALUES ({marks})", names.join(", ")),
        rusqlite::params_from_iter(values.iter()),
    )
    .unwrap();
}

fn world() -> World {
    let mut conn = Connection::open_in_memory().unwrap();
    crate::register_functions(&conn).unwrap();
    crate::migrate(&mut conn).unwrap();
    let (tenant, other, repo, foreign) = (
        TenantId::new(),
        TenantId::new(),
        RepoId::new(),
        RepoId::new(),
    );
    let (user, elsewhere, worker) = (UserId::new(), UserId::new(), WorkerId::new());
    let tx = conn.transaction().unwrap();
    let now = UnixMillis(1);
    provisioning::insert_human(&tx, user, "ada", true, now).unwrap();
    provisioning::insert_human(&tx, elsewhere, "bob", false, now).unwrap();
    jobs::insert_tenant(&tx, tenant, "acme", now).unwrap();
    jobs::insert_tenant(&tx, other, "other", now).unwrap();
    let admin = Principal::new(user, Permissions::ALL, None, None);
    auth::set_membership(&tx, admin, tenant, user, Role::TenantAdmin).unwrap();
    auth::set_membership(&tx, admin, other, elsewhere, Role::TenantAdmin).unwrap();
    jobs::insert_repo(&tx, tenant, repo, "app", now).unwrap();
    jobs::insert_repo(&tx, other, foreign, "app", now).unwrap();
    tx.execute("UPDATE repos SET default_branch = 'main'", [])
        .unwrap();
    // One pool for both organizations.
    let pool = PoolId::new();
    tx.execute(
        "INSERT INTO pools(id, name, kind, created_ms) VALUES (?1, 'shared', 1, 1)",
        [pool.as_bytes()],
    )
    .unwrap();
    for id in [tenant, other] {
        tx.execute(
            "INSERT INTO pool_grants(pool_id, tenant_id, granted_ms) VALUES (?1, ?2, 1)",
            params![pool.as_bytes(), id.as_bytes()],
        )
        .unwrap();
    }
    insert_worker(&tx, worker, pool, "build-1");
    tx.commit().unwrap();
    World {
        conn,
        tenant,
        repo,
        foreign,
        admin,
        stranger: Principal::new(elsewhere, Permissions::READ, None, None),
        worker,
    }
}

fn spec(sha: &str) -> RunSpec {
    let job = |name: &str, needs: &str| {
        format!(
            "  {name}:\n    image: busybox@sha256:{}\n{needs}    steps: [{{ id: s, run: 'true' }}]\n",
            "a".repeat(64)
        )
    };
    let text = format!(
        "schema: 1\non: {{ push: {{}} }}\njobs:\n{}{}{}{}",
        job("build", ""),
        job("test", "    needs: [build]\n"),
        job("deploy", "    needs: [test]\n"),
        job("lint", "")
    );
    RunSpec::new(
        PinnedSource::new("https://github.com/o/r.git", sha, Some("main")).unwrap(),
        compile_str(&text).unwrap(),
    )
    .unwrap()
}

fn provenance_of(
    tenant: TenantId,
    repo: RepoId,
    trigger: &str,
    ref_name: &str,
    sha: &str,
) -> Provenance {
    Provenance {
        tenant,
        repo,
        trigger: trigger.into(),
        delivery: None,
        provider: None,
        ref_name: Some(ref_name.into()),
        old_sha: None,
        new_sha: None,
        head_sha: None,
        base_sha: None,
        merge_sha: None,
        pipeline_sha: sha.into(),
        pipeline_path: None,
        pipeline_digest: [0; 16],
        pr_number: None,
        group_ref: None,
    }
}

/// How a run came to be.
struct Made<'a> {
    at: i64,
    sha: &'a str,
    trigger: &'a str,
    pipeline: Option<&'a str>,
    branch: &'a str,
}

const PUSH: Made<'static> = Made {
    at: NOON,
    sha: SHA,
    trigger: "push",
    pipeline: None,
    branch: "main",
};

impl World {
    fn create(&mut self, made: &Made<'_>) -> (RunId, Vec<JobId>) {
        self.create_in(self.tenant, self.repo, made, None)
    }

    fn create_in(
        &mut self,
        tenant: TenantId,
        repo: RepoId,
        made: &Made<'_>,
        actor: Option<UserId>,
    ) -> (RunId, Vec<JobId>) {
        let run = RunId::new();
        let mut spec = spec(made.sha);
        spec.pipeline.name = made.pipeline.map(str::to_owned);
        let tx = self.conn.transaction().unwrap();
        let at = UnixMillis(made.at);
        let jobs = runs::create_run(&tx, tenant, repo, run, &spec, at).unwrap();
        provenance::insert_with_actor(
            &tx,
            &provenance_of(
                tenant,
                repo,
                made.trigger,
                &format!("refs/heads/{}", made.branch),
                made.sha,
            ),
            run,
            at,
            actor,
        )
        .unwrap();
        tx.commit().unwrap();
        // As the tests name them, whatever order the pipeline has.
        let of = |name| {
            let at = spec.pipeline.jobs.iter().position(|job| job.name == name);
            jobs[at.unwrap()]
        };
        (run, ["build", "test", "deploy", "lint"].map(of).to_vec())
    }

    /// A run of a pull request from the branch `faster`, whose webhook names its sender.
    fn pull_request(&mut self, at: i64, sender: u64) -> RunId {
        let (tenant, repo) = (self.tenant, self.repo);
        let (run, delivery) = (RunId::new(), DeliveryId::new());
        let spec = spec(SHA);
        let tx = self.conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider, external_id, event, received_ms)
             VALUES (?1, ?2, ?3, 'github', ?4, 'pull_request', ?5)",
            params![
                delivery.as_bytes(),
                tenant.as_bytes(),
                repo.as_bytes(),
                delivery.to_string(),
                at
            ],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO pr_deliveries(delivery_id, tenant_id, repo_id, number, action, head_ref, head_sha,
                head_repo_id, base_ref, base_sha) VALUES (?1, ?2, ?3, 7, 'opened', 'faster', ?4, 1, 'main', ?4)",
            params![
                delivery.as_bytes(),
                tenant.as_bytes(),
                repo.as_bytes(),
                SHA
            ],
        )
        .unwrap();
        intake::describe(
            &tx,
            repo,
            delivery,
            &intake::Said {
                sender: Some(sender),
                sender_app: None,
                default_branch: Some("main"),
                ..intake::Said::default()
            },
        )
        .unwrap();
        runs::create_run(&tx, tenant, repo, run, &spec, UnixMillis(at)).unwrap();
        let provenance = Provenance {
            delivery: Some(delivery),
            provider: Some("github".into()),
            pr_number: Some(7),
            ..provenance_of(tenant, repo, "pull_request", "refs/heads/main", SHA)
        };
        provenance::insert(&tx, &provenance, run, UnixMillis(at)).unwrap();
        tx.commit().unwrap();
        run
    }

    fn job(&self, run: RunId, id: JobId) -> status::JobStatus {
        let jobs = self.status(run).jobs;
        jobs.into_iter().find(|job| job.id == id).unwrap()
    }

    /// A job gets a worker and ends, as the dispatcher's own statements write it.
    fn play(&self, job: JobId, leased: i64, ended: i64, code: i64) {
        self.conn
            .execute(
                "UPDATE jobs SET state_code = 2, leased_ms = ?2, fence = fence + 1 WHERE id = ?1",
                params![job.as_bytes(), leased],
            )
            .unwrap();
        self.conn
            .execute(
                "UPDATE jobs SET state_code = ?3, terminal_ms = ?2 WHERE id = ?1",
                params![job.as_bytes(), ended, code],
            )
            .unwrap();
    }

    /// A whole run that took length, all its jobs one after the other from the first tenth on.
    fn finished(&mut self, made: &Made<'_>, length: i64, code: i64) -> RunId {
        let (run, jobs) = self.create(made);
        for job in &jobs[..3] {
            self.play(*job, made.at + length / 10, made.at + length / 2, 16);
        }
        self.play(jobs[3], made.at + length / 10, made.at + length, code);
        run
    }

    fn status(&self, run: RunId) -> status::RunStatus {
        status::run(&self.conn, self.tenant, run).unwrap()
    }

    fn attempt(&self, job: JobId, from: i64, to: Option<i64>) -> AttemptId {
        let attempt = AttemptId::new();
        self.conn
            .execute(
                "INSERT INTO attempts(id, tenant_id, job_id, fence, worker_id, lease_until_ms, cpu_millis,
                    memory_bytes, offered_ms, released_ms, repo_id)
                 SELECT ?1, tenant_id, id, fence, ?3, 0, 2000, 1024, ?4, ?5, repo_id FROM jobs WHERE id = ?2",
                params![
                    attempt.as_bytes(),
                    job.as_bytes(),
                    self.worker.as_bytes(),
                    from,
                    to
                ],
            )
            .unwrap();
        attempt
    }
}

#[test]
fn a_run_keeps_when_it_began_and_ended_and_a_rerun_counts_anew() {
    let mut w = world();
    let (run, jobs) = w.create(&PUSH);
    let times = |w: &World| {
        let s = w.status(run);
        (
            [s.started, s.finished].map(|at| at.map(|at| at.0 - NOON)),
            s.queued.0 - NOON,
        )
    };
    assert_eq!(times(&w), ([None, None], 0));
    w.play(jobs[0], NOON + 10, NOON + 50, 16);
    w.play(jobs[3], NOON + 5, NOON + 20, 16);
    assert_eq!(times(&w), ([Some(10), None], 0), "the first lease stays");
    w.play(jobs[1], NOON + 60, NOON + 90, 21);
    w.play(jobs[2], NOON + 90, NOON + 90, 17);
    assert_eq!(times(&w), ([Some(10), Some(90)], 0));

    let tenant = w.tenant;
    let tx = w.conn.transaction().unwrap();
    let state = runs::rerun_job(
        &tx,
        tenant,
        jobs[1],
        sentinel_core::UserId::new(),
        UnixMillis(NOON + DAY_MS),
    )
    .unwrap();
    assert_eq!(state, JobState::Queued);
    tx.commit().unwrap();
    assert_eq!(times(&w), ([None, None], DAY_MS));
    // A second job run again while the run is live does not move its beginning.
    let tx = w.conn.transaction().unwrap();
    runs::rerun_job(
        &tx,
        tenant,
        jobs[3],
        sentinel_core::UserId::new(),
        UnixMillis(NOON + DAY_MS + 5),
    )
    .unwrap();
    tx.commit().unwrap();
    for (job, end) in [(jobs[1], 30), (jobs[2], 40), (jobs[3], 20)] {
        w.play(job, NOON + DAY_MS + 7, NOON + DAY_MS + end, 16);
    }
    assert_eq!(times(&w), ([Some(DAY_MS + 7), Some(DAY_MS + 40)], DAY_MS));
}

#[test]
fn an_offer_nobody_took_starts_nothing() {
    let mut w = world();
    let (run, jobs) = w.create(&PUSH);
    let set = |w: &World, code: i64, leased: Option<i64>| {
        w.conn
            .execute(
                "UPDATE jobs SET state_code = ?2, leased_ms = ?3 WHERE id = ?1",
                params![jobs[0].as_bytes(), code, leased],
            )
            .unwrap();
    };
    set(&w, 2, Some(NOON + 10));
    assert_eq!(w.status(run).started, Some(UnixMillis(NOON + 10)));
    set(&w, 1, None);
    assert_eq!(w.status(run).started, None);
}

#[test]
fn the_usual_time_is_the_median_of_comparable_passed_runs_or_nothing() {
    let mut w = world();
    let at = |i: i64| Made {
        at: NOON + i * HOUR,
        ..PUSH
    };
    let usual = |w: &World, run| {
        let s = w.status(run);
        let lint = s.jobs.iter().find(|job| job.name == "lint").unwrap();
        (s.usual_ms, lint.usual_ms)
    };
    // Two are not enough, whatever else there is.
    w.finished(&at(0), 1_000, 16);
    w.finished(&at(1), 3_000, 16);
    for made in [
        Made {
            trigger: "manual",
            ..at(2)
        },
        Made {
            pipeline: Some("nightly"),
            ..at(2)
        },
    ] {
        w.finished(&made, 9_000, 16);
    }
    w.finished(&at(2), 9_000, 21);
    let rerun = w.finished(&at(2), 9_000, 16);
    w.conn
        .execute(
            "UPDATE runs SET rerun_ms = 1 WHERE id = ?1",
            [rerun.as_bytes()],
        )
        .unwrap();
    let fresh = w.finished(&at(2), 9_000, 16);
    let (tenant, tx) = (w.tenant, w.conn.transaction().unwrap());
    runs::force_fresh(&tx, tenant, fresh).unwrap();
    tx.commit().unwrap();
    let (run, _) = w.create(&at(3));
    assert_eq!(usual(&w, run), (None, None));

    w.finished(&at(4), 2_000, 16);
    let (run, _) = w.create(&at(5));
    // Of the job lint: from its worker, a tenth into the run, to the end.
    assert_eq!(usual(&w, run), (Some(2_000), Some(1_800)));
    w.finished(&at(6), 4_000, 16);
    let (even, _) = w.create(&at(7));
    assert_eq!(usual(&w, even).0, Some(2_500));
    assert_eq!(usual(&w, run).0, Some(2_000), "fixed when it was created");
    // Only the newest twenty count.
    for i in 0..20 {
        w.finished(&at(8 + i), 50_000, 16);
    }
    let (run, _) = w.create(&at(40));
    assert_eq!(usual(&w, run).0, Some(50_000));
}

#[test]
fn a_run_that_waited_for_a_person_is_compared_with_none_and_its_jobs_still_are() {
    let mut w = world();
    let at = |i: i64| Made {
        at: NOON + i * HOUR,
        ..PUSH
    };
    for i in 0..3 {
        let run = w.finished(&at(i), DAY_MS, 16);
        w.conn
            .execute(
                "UPDATE runs SET held = 1 WHERE id = ?1",
                [run.as_bytes().as_slice()],
            )
            .unwrap();
    }
    let status = w.create(&at(3)).0;
    let status = w.status(status);
    assert_eq!(status.usual_ms, None);
    assert!(status.jobs.iter().any(|job| job.usual_ms.is_some()));
    assert_eq!(row(&w).usual_ms, None);
}

#[test]
fn failed_jobs_run_again_together_each_behind_what_it_needs() {
    let mut w = world();
    let tenant = w.tenant;
    let (run, jobs) = w.create(&PUSH);
    let states =
        |w: &World| -> Vec<JobState> { jobs.iter().map(|id| w.job(run, *id).state).collect() };
    let rerun = |w: &mut World| {
        let tx = w.conn.transaction().unwrap();
        let again = runs::rerun_failed(
            &tx,
            tenant,
            run,
            sentinel_core::UserId::new(),
            UnixMillis(NOON + 500),
        )?;
        tx.commit()?;
        Ok::<_, Error>(again)
    };
    assert!(matches!(rerun(&mut w), Err(Error::Conflict)), "none failed");
    w.play(jobs[0], NOON, NOON + 10, 21);
    w.play(jobs[1], NOON, NOON + 10, 20);
    w.play(jobs[2], NOON, NOON + 10, 17);
    w.play(jobs[3], NOON, NOON + 10, 16);
    let again = rerun(&mut w).unwrap();
    assert_eq!(
        again,
        [(jobs[0], JobState::Queued), (jobs[1], JobState::Blocked)],
        "test needs build, which runs again too"
    );
    assert_eq!(
        states(&w),
        [
            JobState::Queued,
            JobState::Blocked,
            JobState::Blocked,
            JobState::Terminal(Outcome::Passed)
        ]
    );
    // What waits is decided by what it waits for, as in a first run.
    w.play(jobs[0], NOON + 510, NOON + 520, 16);
    let tx = w.conn.transaction().unwrap();
    crate::dispatch::release_dependents(&tx, tenant, run, UnixMillis(NOON + 520)).unwrap();
    tx.commit().unwrap();
    assert_eq!(states(&w)[1..3], [JobState::Queued, JobState::Blocked]);

    let (run, jobs) = w.create(&PUSH);
    for job in &jobs {
        w.play(*job, NOON, NOON + 10, 21);
        w.conn
            .execute(
                "UPDATE jobs SET cancel_requested = 1 WHERE id = ?1",
                [job.as_bytes()],
            )
            .unwrap();
    }
    let tx = w.conn.transaction().unwrap();
    assert!(matches!(
        runs::rerun_failed(
            &tx,
            tenant,
            run,
            sentinel_core::UserId::new(),
            UnixMillis(NOON + 500)
        ),
        Err(Error::Conflict)
    ));
    drop(tx);
    let tx = w.conn.transaction().unwrap();
    assert!(
        runs::rerun_failed(
            &tx,
            TenantId::new(),
            run,
            sentinel_core::UserId::new(),
            UnixMillis(1)
        )
        .is_err(),
        "a run of another organization"
    );
}

#[test]
fn a_whole_run_goes_again_once_it_is_over_and_nobody_canceled_it() {
    let mut w = world();
    let tenant = w.tenant;
    let (run, jobs) = w.create(&PUSH);
    let rerun = |w: &mut World| {
        let tx = w.conn.transaction().unwrap();
        let again = runs::rerun_all(&tx, tenant, run, UserId::new(), UnixMillis(NOON + 500))?;
        tx.commit()?;
        Ok::<_, Error>(again)
    };
    assert_matches!(rerun(&mut w), Err(Error::Conflict), "it goes on");
    w.play(jobs[0], NOON, NOON + 10, 16);
    w.play(jobs[1], NOON, NOON + 10, 18);
    w.play(jobs[2], NOON, NOON + 10, 17);
    w.play(jobs[3], NOON, NOON + 10, 16);
    assert_eq!(rerun(&mut w).unwrap().len(), 3);
    assert_eq!(
        [0, 1, 2, 3].map(|at| w.job(run, jobs[at]).state),
        [
            JobState::Queued,
            JobState::Blocked,
            JobState::Blocked,
            JobState::Queued
        ],
        "what was skipped is decided again"
    );

    let (run, jobs) = w.create(&PUSH);
    for job in &jobs {
        w.play(*job, NOON, NOON + 10, 16);
    }
    w.conn
        .execute(
            "UPDATE jobs SET cancel_requested = 1 WHERE id = ?1",
            [jobs[3].as_bytes()],
        )
        .unwrap();
    let tx = w.conn.transaction().unwrap();
    assert_matches!(
        runs::rerun_all(&tx, tenant, run, UserId::new(), UnixMillis(NOON + 500)),
        Err(Error::Conflict)
    );
}

#[test]
fn my_runs_are_those_i_started_or_pushed_and_nobody_elses() {
    let mut w = world();
    let (tenant, repo, me) = (w.tenant, w.repo, w.admin.user);
    let mine = |w: &World, who: Principal, state| -> Vec<RunId> {
        let filter = feed::Filter {
            by: Some(feed::By::Mine),
            state,
            ..feed::Filter::default()
        };
        // Two pages, as a client reads them.
        let first = feed::page(&w.conn, who, &filter, None, 2).unwrap();
        let mut out: Vec<RunId> = first.runs.iter().map(|r| r.id).collect();
        if let Some(next) = first.next {
            let more = feed::page(&w.conn, who, &filter, Some(next), 50).unwrap();
            out.extend(more.runs.iter().map(|r| r.id));
        }
        out
    };
    let made = |at| Made {
        at,
        trigger: "manual",
        ..PUSH
    };
    let (by_hand, _) = w.create_in(tenant, repo, &made(10), Some(me));
    let (_theirs, _) = w.create_in(tenant, repo, &made(11), Some(w.stranger.user));
    let sent = |w: &mut World, at, sender| w.pull_request(at, sender);
    let pushed = sent(&mut w, 12, 4242);
    let _other = sent(&mut w, 13, 4243);
    let again = sent(&mut w, 14, 4242);
    assert_eq!(mine(&w, w.admin, None), [by_hand], "no account is linked");
    let tx = w.conn.transaction().unwrap();
    provisioning::link_verified_identity(&tx, me, "github", "4242", None, UnixMillis(2)).unwrap();
    provisioning::link_verified_identity(
        &tx,
        w.stranger.user,
        "github",
        "4243",
        None,
        UnixMillis(2),
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(mine(&w, w.admin, None), [again, pushed, by_hand]);
    let all = feed::page(&w.conn, w.admin, &feed::Filter::default(), None, 50).unwrap();
    let newest = &all.runs[0];
    assert_eq!(
        (
            newest.id,
            newest.head_ref.as_deref(),
            newest.ref_name.as_deref()
        ),
        (again, Some("faster"), Some("refs/heads/main"))
    );
    assert_eq!(w.status(again).head_ref.as_deref(), Some("faster"));
    assert_eq!(w.status(by_hand).head_ref, None);
    let passed = Some(RunState::Terminal(Outcome::Passed));
    assert!(mine(&w, w.admin, passed).is_empty());
    assert!(
        mine(&w, w.stranger, None).is_empty(),
        "their runs are in a repository they may no longer read"
    );
}

#[test]
fn a_worker_shows_what_it_ran_and_only_counts_what_the_reader_may_not_see() {
    let mut w = world();
    let (_, ours) = w.create(&PUSH);
    let other: [u8; 16] = w
        .conn
        .query_row(
            "SELECT tenant_id FROM repos WHERE id = ?1",
            [w.foreign.as_bytes()],
            |r| r.get(0),
        )
        .unwrap();
    let foreign = w.foreign;
    let (_, theirs) = w.create_in(TenantId::from_bytes(other).unwrap(), foreign, &PUSH, None);
    w.play(ours[0], NOON, NOON + 100, 16);
    let old = w.attempt(ours[0], NOON, Some(NOON + 100));
    w.play(ours[3], NOON + 50, NOON + 400, 21);
    let ended = w.attempt(ours[3], NOON + 50, Some(NOON + 400));
    w.conn
        .execute(
            "UPDATE jobs SET state_code = 4, leased_ms = ?2, fence = 1 WHERE id = ?1",
            params![ours[1].as_bytes(), NOON + 200],
        )
        .unwrap();
    let held = w.attempt(ours[1], NOON + 200, None);
    w.attempt(theirs[0], NOON + 210, None);
    w.attempt(theirs[3], NOON, Some(NOON + 390));

    let read = |who, since: i64, limit| {
        views::worker_jobs(&w.conn, who, w.worker, UnixMillis(since), limit)
    };
    let seen = read(w.admin, NOON + 300, 500).unwrap();
    assert_eq!(seen.name, "build-1");
    let ids: Vec<_> = seen.jobs.iter().map(|j| (j.attempt, j.to)).collect();
    // One began before the time asked for and ended in it.
    assert_eq!(ids, [(ended, Some(UnixMillis(NOON + 400))), (held, None)]);
    assert_eq!(
        seen.jobs[0].state,
        Some(JobState::Terminal(Outcome::Failed))
    );
    assert_eq!((seen.others, seen.truncated), ((1, 2000), false));
    let all = read(w.admin, NOON, 500).unwrap();
    assert_eq!(all.jobs[0].attempt, old);
    assert_eq!(all.jobs.len(), 3);
    let newest = read(w.admin, NOON, 1).unwrap();
    assert_eq!((newest.jobs[0].attempt, newest.truncated), (held, true));

    // The job of the ended attempt runs again: its state is not that attempt's any more.
    w.conn
        .execute(
            "UPDATE jobs SET fence = fence + 1 WHERE id = ?1",
            [ours[3].as_bytes()],
        )
        .unwrap();
    assert_eq!(read(w.admin, NOON + 300, 500).unwrap().jobs[0].state, None);

    let theirs = read(w.stranger, NOON, 500).unwrap();
    // Only a platform administrator is told of another organization's.
    assert_eq!((theirs.jobs.len(), theirs.others), (2, (0, 0)));
    w.conn
        .execute(
            "DELETE FROM pool_grants WHERE tenant_id = ?1",
            params![other],
        )
        .unwrap();
    assert!(matches!(
        views::worker_jobs(&w.conn, w.stranger, w.worker, UnixMillis(NOON), 500),
        Err(Error::NotFound)
    ));
}

fn row(w: &World) -> Summary {
    let now = UnixMillis(NOON + 5 * HOUR);
    let page = summary(&w.conn, w.admin, Asked::newest(10), now).unwrap();
    let mut rows = page.repositories;
    assert_eq!(
        (rows.len(), page.total),
        (1, 1),
        "the other organization's is not there"
    );
    rows.remove(0)
}

#[test]
fn a_branch_stands_as_its_newest_judged_commit_and_no_pull_request_counts() {
    let mut w = world();
    let made = |at, sha, pipeline| Made {
        at: NOON + at,
        sha,
        pipeline,
        ..PUSH
    };
    let (a, b, c) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
    assert_eq!(row(&w).state, None);
    assert_eq!(row(&w).last_run, None);
    w.finished(&made(1, &a, None), 100, 16);
    let passed = Some(RunState::Terminal(Outcome::Passed));
    let failed = Some(RunState::Terminal(Outcome::Failed));
    assert_eq!(row(&w).state, passed);
    // A pull request is recorded under the branch it asks to join.
    let pr = Made {
        trigger: "pull_request",
        ..made(9, &c, None)
    };
    w.finished(&pr, 100, 21);
    assert_eq!(row(&w).state, passed);
    assert_eq!(row(&w).results.len(), 1);
    assert_eq!(row(&w).last_run, Some(UnixMillis(NOON + 9)));

    // One pipeline of the next commit passed, another still runs: no verdict yet, and never a green one.
    w.finished(&made(20, &b, None), 100, 16);
    let (live, jobs) = w.create(&made(21, &b, Some("e2e")));
    assert_eq!(row(&w).state, passed, "the commit before");
    w.finished(&made(5, &a, Some("e2e")), 100, 21);
    assert_eq!(row(&w).state, failed, "of the commit before");
    for job in &jobs {
        w.play(*job, NOON + 30, NOON + 40, 16);
    }
    assert_eq!(Some(w.status(live).state), passed);
    assert_eq!(row(&w).state, passed);
    // The same pipeline again on the same commit replaces its own verdict only; canceled says nothing.
    w.finished(&made(50, &b, None), 100, 21);
    assert_eq!(row(&w).state, failed);
    w.finished(&made(60, &b, None), 100, 19);
    assert_eq!(row(&w).state, failed);
    w.finished(&made(70, &b, None), 100, 16);
    assert_eq!(row(&w).state, passed);

    // The same pipeline cleans up after a deleted branch, from the commit whose push failed.
    w.finished(&made(80, &b, None), 100, 21);
    assert_eq!(row(&w).state, failed);
    let cleanup = Made {
        trigger: "delete",
        ..made(90, &b, None)
    };
    w.finished(&cleanup, 100, 16);
    assert_eq!(row(&w).state, failed, "a deletion is no verdict");

    // While nobody has named the branch the results are those of every run.
    w.conn
        .execute("UPDATE repos SET default_branch = NULL", [])
        .unwrap();
    assert_eq!(row(&w).branch, None);
    assert_eq!(row(&w).state, failed);
    assert_eq!(row(&w).results.len(), 10 - 1);
}

#[test]
fn without_a_known_default_branch_a_pass_never_stands_for_the_repository_and_a_failure_does() {
    let mut w = world();
    w.conn
        .execute("UPDATE repos SET default_branch = NULL", [])
        .unwrap();
    let made = |at, sha, branch| Made {
        at,
        sha,
        branch,
        ..PUSH
    };
    let shas = ["a", "b", "c", "d", "e"].map(|sha| sha.repeat(40));
    let instead = |branch: &str, outcome| {
        Some(Instead {
            branch: branch.to_owned(),
            state: RunState::Terminal(outcome),
        })
    };
    let failed = Some(RunState::Terminal(Outcome::Failed));
    let standing = |w: &World| {
        let asked = Asked {
            by_standing: true,
            ..Asked::newest(10)
        };
        let now = UnixMillis(NOON + 5 * HOUR);
        let page = summary(&w.conn, w.admin, asked, now).unwrap();
        assert_eq!(page.repositories[0].state, row(w).state);
        page.counts.unwrap().0.standing
    };
    assert_eq!((row(&w).state, row(&w).instead), (None, None));
    assert_eq!(standing(&w), [0, 0, 0, 1, 0]);

    w.finished(&made(NOON - 20 * DAY_MS, &shas[0], "main"), 100, 16);
    assert_eq!(row(&w).state, None);
    assert_eq!(row(&w).instead, instead("main", Outcome::Passed));
    assert_eq!(standing(&w), [0, 0, 1, 0, 0]);

    // The trunk breaks, and then a branch beside it passes.
    w.finished(&made(NOON + 1, &shas[1], "trunk"), 100, 21);
    w.finished(&made(NOON + 2, &shas[2], "beside"), 100, 16);
    assert_eq!(row(&w).state, failed);
    assert_eq!(row(&w).instead, instead("trunk", Outcome::Failed));
    assert_eq!(standing(&w), [1, 0, 0, 0, 0]);

    w.finished(&made(NOON + 3, &shas[3], "trunk"), 100, 16);
    assert_eq!(row(&w).state, None);
    assert_eq!(row(&w).instead, instead("trunk", Outcome::Passed));

    // Named, the one branch speaks alone.
    w.finished(&made(NOON + 4, &shas[4], "beside"), 100, 21);
    let tx = w.conn.transaction().unwrap();
    crate::forge_repos::set_default_branch(&tx, w.repo, Some("trunk")).unwrap();
    tx.commit().unwrap();
    assert_eq!(row(&w).branch.as_deref(), Some("trunk"));
    assert_eq!(row(&w).state, Some(RunState::Terminal(Outcome::Passed)));
    assert_eq!(row(&w).instead, None);
}

/// The repository's schedule fires on this ref.
fn schedule_on(w: &World, ref_name: &str, enabled: bool, updated: i64) {
    w.conn
        .execute(
            "INSERT INTO schedules(repo_id, tenant_id, cron, ref_name, overlap, enabled, next_at_ms, updated_ms)
             VALUES (?1, ?2, '0 3 * * *', ?3, 0, ?4, 0, ?5)
             ON CONFLICT DO UPDATE SET ref_name = ?3, enabled = ?4, updated_ms = ?5",
            params![
                w.repo.as_bytes(),
                w.tenant.as_bytes(),
                ref_name,
                enabled,
                updated
            ],
        )
        .unwrap();
}

/// What became of one time of it: 2 started runs, 6 did not.
fn occurred(w: &World, at: i64, state: i64, reason: Option<&str>, run: Option<RunId>) {
    w.conn
        .execute(
            "INSERT INTO schedule_occurrences(schedule_id, at_ms, tenant_id, state, settled_ms, run_id, reason)
             VALUES (?1, ?2, ?3, ?4, ?2, ?5, ?6)",
            params![
                w.repo.as_bytes(),
                at,
                w.tenant.as_bytes(),
                state,
                run.as_ref().map(RunId::as_bytes),
                reason
            ],
        )
        .unwrap();
}

const MAIN: &str = "refs/heads/main";
const PASSED: Option<RunState> = Some(RunState::Terminal(Outcome::Passed));
const FAILED: Option<RunState> = Some(RunState::Terminal(Outcome::Failed));

#[test]
fn a_scheduled_run_that_passes_hides_no_failed_push_and_a_passed_push_no_failed_schedule() {
    for scheduled in [true, false] {
        let mut w = world();
        if scheduled {
            schedule_on(&w, MAIN, true, NOON);
        }
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let made = |at, sha, trigger| Made {
            at: NOON + at,
            sha,
            trigger,
            ..PUSH
        };
        w.finished(&made(1, &a, "push"), 100, 21);
        w.finished(&made(2, &a, "schedule"), 100, 16);
        assert_eq!(row(&w).state, FAILED, "of the same commit");
        w.finished(&made(3, &b, "schedule"), 100, 16);
        assert_eq!(row(&w).state, FAILED, "of an older commit");
        w.finished(&made(4, &a, "manual"), 100, 16);
        assert_eq!(row(&w).state, FAILED, "a person's own run");
        w.finished(&made(5, &b, "push"), 100, 16);
        assert_eq!(row(&w).state, PASSED);
        w.finished(&made(6, &b, "manual"), 100, 21);
        assert_eq!(row(&w).state, PASSED, "a person's own run");
        w.finished(&made(7, &b, "schedule"), 100, 21);
        w.finished(&made(8, &b, "push"), 100, 16);
        let expected = if scheduled { FAILED } else { PASSED };
        assert_eq!(row(&w).state, expected, "there is a schedule: {scheduled}");
    }
}

#[test]
fn a_failed_push_is_found_behind_many_scheduled_runs_and_a_failure_before_a_second_push_of_its_commit()
 {
    let mut w = world();
    schedule_on(&w, MAIN, true, NOON);
    let shas = ["a", "b"].map(|sha| sha.repeat(40));
    let made = |at, sha, trigger, pipeline| Made {
        at: NOON + at,
        sha,
        trigger,
        pipeline,
        ..PUSH
    };
    w.finished(&made(1, &shas[0], "push", Some("tests")), 100, 21);
    for at in 2..100 {
        w.finished(&made(at, &shas[0], "schedule", None), 100, 16);
    }
    assert_eq!(row(&w).state, FAILED);
    w.finished(&made(100, &shas[1], "push", Some("tests")), 100, 16);
    assert_eq!(row(&w).state, PASSED);
    w.finished(&made(101, &shas[0], "push", Some("lint")), 100, 16);
    assert_eq!(row(&w).state, FAILED, "the tests of that commit failed");
}

/// The newest push to main found these in its file.
fn pushes_start(w: &mut World, pipelines: &[&str]) {
    let pushed = Pushed {
        tenant: w.tenant,
        repo: w.repo,
        ref_name: MAIN.to_owned(),
        received: UnixMillis(NOON),
        pipelines: pipelines
            .iter()
            .map(|name| Some(name.to_string()))
            .collect(),
    };
    let tx = w.conn.transaction().unwrap();
    pushed.keep(&tx).unwrap();
    tx.commit().unwrap();
}

#[test]
fn a_push_that_is_resolved_behind_a_later_one_does_not_say_what_pushes_start() {
    let mut w = world();
    let (tenant, repo) = (w.tenant, w.repo);
    let keep = |w: &mut World, received: i64, name: &str| {
        let pushed = Pushed {
            tenant,
            repo,
            ref_name: MAIN.to_owned(),
            received: UnixMillis(received),
            pipelines: vec![Some(name.to_owned())],
        };
        let tx = w.conn.transaction().unwrap();
        pushed.keep(&tx).unwrap();
        tx.commit().unwrap();
        let kept: String = w
            .conn
            .query_row(
                "SELECT pushed_pipelines FROM repos WHERE id = ?1",
                [repo.as_bytes()],
                |r| r.get(0),
            )
            .unwrap();
        kept
    };
    assert_eq!(keep(&mut w, NOON + 10, "new"), r#"["new"]"#);
    assert_eq!(keep(&mut w, NOON, "old"), r#"["new"]"#);
    // One later still found "new" too and wrote nothing, but its run is there.
    let run = w.finished(&PUSH, 100, 16);
    w.conn
        .execute(
            "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider, external_id, event, ref_name, state,
               received_ms, settled_ms, run_id)
             VALUES(randomblob(16), ?1, ?2, 'generic', '1', 'ref_update', ?3, 4, ?4, ?4 + 5, ?5)",
            params![tenant.as_bytes(), repo.as_bytes(), MAIN, NOON + 30, run.as_bytes()],
        )
        .unwrap();
    assert_eq!(keep(&mut w, NOON + 20, "old"), r#"["new"]"#);
    assert_eq!(keep(&mut w, NOON + 40, "newer"), r#"["newer"]"#);
}

#[test]
fn a_pipelines_failed_push_counts_until_it_passes_or_main_no_longer_has_it() {
    let mut w = world();
    let shas = ["a", "b", "c", "d", "e", "f"].map(|sha| sha.repeat(40));
    let push = |at: usize, pipeline| Made {
        at: NOON + at as i64 * HOUR / 10,
        sha: &shas[at],
        pipeline: Some(pipeline),
        ..PUSH
    };
    w.finished(&push(0, "docs"), 100, 16);
    let failed = w.finished(&push(0, "tests"), 100, 21);
    assert_eq!(row(&w).state, FAILED);

    // The next commit starts the other one alone.
    w.finished(&push(1, "docs"), 100, 16);
    assert_eq!(
        row(&w).state,
        PASSED,
        "nothing is known of the file: the commit speaks"
    );
    pushes_start(&mut w, &["docs", "tests"]);
    assert_eq!(row(&w).state, FAILED);
    assert_eq!(row(&w).by.unwrap().run, failed);
    // Canceled, or still going.
    w.finished(&push(2, "docs"), 100, 16);
    w.finished(&push(2, "tests"), 100, 19);
    assert_eq!(row(&w).state, FAILED);
    w.finished(&push(3, "docs"), 100, 16);
    let (_, jobs) = w.create(&push(3, "tests"));
    assert_eq!(row(&w).state, FAILED);
    for job in jobs {
        w.play(job, push(3, "").at + 1, push(3, "").at + 2, 16);
    }
    assert_eq!(row(&w).state, PASSED);

    w.finished(&push(4, "tests"), 100, 21);
    assert_eq!(row(&w).state, FAILED);
    // It got another name with the next push, whose run has not ended.
    pushes_start(&mut w, &["docs", "unit"]);
    w.finished(&push(5, "docs"), 100, 16);
    let (_, jobs) = w.create(&push(5, "unit"));
    assert_eq!(
        row(&w).state,
        PASSED,
        "the commit before speaks, without the one that is gone"
    );
    w.play(jobs[0], push(5, "").at + 1, push(5, "").at + 2, 21);
    for job in &jobs[1..] {
        w.play(*job, push(5, "").at + 1, push(5, "").at + 2, 16);
    }
    assert_eq!(row(&w).state, FAILED);
    pushes_start(&mut w, &[]);
    assert_eq!(row(&w).state, None, "no push starts anything any more");

    // What is known is of the branch that was the default one then.
    pushes_start(&mut w, &["docs", "tests"]);
    w.conn
        .execute("UPDATE repos SET default_branch = 'next'", [])
        .unwrap();
    assert_eq!(row(&w).state, None);
    let next = Made {
        branch: "next",
        pipeline: None,
        ..push(5, "")
    };
    w.finished(&next, 100, 16);
    assert_eq!(row(&w).state, PASSED);
}

#[test]
fn a_pipelines_failed_push_is_found_behind_many_runs_of_others() {
    let mut w = world();
    pushes_start(&mut w, &["docs", "tests"]);
    let shas: Vec<_> = (0..90).map(|n| format!("{n:040x}")).collect();
    let push = |at: usize, pipeline| Made {
        at: NOON + at as i64 * 1000,
        sha: &shas[at],
        pipeline: Some(pipeline),
        ..PUSH
    };
    let failed = w.finished(&push(0, "tests"), 100, 21);
    for at in 1..90 {
        w.finished(&push(at, "docs"), 100, 16);
    }
    assert_eq!(row(&w).state, FAILED);
    assert_eq!(row(&w).by.unwrap().run, failed);
}

#[test]
fn a_pipeline_that_no_change_concerns_since_it_was_fine_does_not_stay_failed() {
    let mut w = world();
    pushes_start(&mut w, &["docs", "tests"]);
    let shas = ["a", "b", "c", "d"].map(|sha| sha.repeat(40));
    let push = |at: usize, pipeline| Made {
        at: NOON + at as i64 * HOUR / 10,
        sha: &shas[at],
        pipeline: Some(pipeline),
        ..PUSH
    };
    let good = w.finished(&push(0, "tests"), 100, 16);
    w.finished(&push(1, "tests"), 100, 21);
    assert_eq!(row(&w).state, FAILED);
    // Its own conditions left the jobs out: nothing was compared.
    let skipped = |w: &mut World, at| {
        let (run, jobs) = w.create(&push(at, "tests"));
        for job in jobs {
            w.play(job, push(at, "").at + 1, push(at, "").at + 2, 17);
        }
        assert_eq!(w.status(run).state, RunState::Terminal(Outcome::Skipped));
        run
    };
    skipped(&mut w, 2);
    assert_eq!(row(&w).state, FAILED);
    // The failed change was taken back, so none of its files differ from the commit that passed.
    let run = skipped(&mut w, 3);
    w.conn
        .execute(
            "UPDATE jobs SET skip = 1 WHERE run_id = ?1",
            [run.as_bytes()],
        )
        .unwrap();
    assert_eq!(row(&w).state, PASSED);
    assert_eq!(row(&w).by.unwrap().run, good);
}

#[test]
fn a_failed_schedule_counts_until_its_pipeline_passes_or_is_no_longer_scheduled() {
    let mut w = world();
    schedule_on(&w, MAIN, true, NOON);
    let shas = ["a", "b"].map(|sha| sha.repeat(40));
    let night = |at: i64, pipeline| Made {
        at: NOON + at * HOUR,
        sha: &shas[1],
        trigger: "schedule",
        pipeline: Some(pipeline),
        ..PUSH
    };
    let push = Made {
        sha: &shas[0],
        pipeline: Some("fuzz"),
        ..PUSH
    };
    w.finished(&push, 100, 16);
    let run = w.finished(&night(1, "fuzz"), 100, 21);
    w.finished(&night(1, "bench"), 100, 16);
    occurred(&w, NOON + HOUR, 2, Some("complete"), Some(run));
    assert_eq!(row(&w).state, FAILED);

    // The other pipeline passes, and this one is refused: the occurrence does not say `complete`.
    let run = w.finished(&night(2, "bench"), 100, 16);
    occurred(&w, NOON + 2 * HOUR, 2, None, Some(run));
    assert_eq!(row(&w).state, FAILED);
    // Neither a canceled run nor one that goes on, nor a time without a run.
    let run = w.finished(&night(3, "fuzz"), 100, 19);
    occurred(&w, NOON + 3 * HOUR, 2, Some("complete"), Some(run));
    assert_eq!(row(&w).state, FAILED);
    let (run, _) = w.create(&night(4, "fuzz"));
    occurred(&w, NOON + 4 * HOUR, 2, Some("complete"), Some(run));
    assert_eq!(row(&w).state, FAILED);
    for (n, (state, reason)) in [
        (3, None),
        (4, None),
        (6, Some("pipeline_invalid")),
        (6, Some("source_unreachable")),
    ]
    .into_iter()
    .enumerate()
    {
        occurred(&w, NOON + 5 * HOUR + n as i64, state, reason, None);
        assert_eq!(row(&w).state, FAILED, "{state} {reason:?}");
    }

    let first = w.finished(&night(6, "bench"), 100, 16);
    w.finished(&night(6, "fuzz"), 100, 16);
    occurred(&w, NOON + 6 * HOUR, 2, Some("complete"), Some(first));
    assert_eq!(row(&w).state, PASSED, "it passed");

    let run = w.finished(&night(7, "fuzz"), 100, 21);
    occurred(&w, NOON + 7 * HOUR, 2, Some("complete"), Some(run));
    assert_eq!(row(&w).state, FAILED);
    let run = w.finished(&night(8, "bench"), 100, 16);
    occurred(&w, NOON + 8 * HOUR, 2, Some("complete"), Some(run));
    assert_eq!(row(&w).state, PASSED, "it is no longer scheduled");

    let run = w.finished(&night(9, "bench"), 100, 21);
    occurred(&w, NOON + 9 * HOUR, 2, Some("complete"), Some(run));
    assert_eq!(row(&w).state, FAILED);
    occurred(&w, NOON + 10 * HOUR, 6, Some("no_trigger"), None);
    assert_eq!(row(&w).state, PASSED, "none is scheduled");
    // Set anew, the schedule may be for another ref than the one that time was about.
    schedule_on(&w, MAIN, true, NOON + 11 * HOUR);
    assert_eq!(row(&w).state, FAILED);
    schedule_on(&w, MAIN, false, NOON + 11 * HOUR);
    assert_eq!(row(&w).state, PASSED, "disabled");
    schedule_on(&w, "refs/heads/next", true, NOON + 11 * HOUR);
    assert_eq!(row(&w).state, PASSED, "of another branch");
}

#[test]
fn a_summary_names_the_run_that_decides_and_runs_by_hand_speak_only_alone() {
    let mut w = world();
    let made = |at, trigger| Made {
        at: NOON + at,
        trigger,
        ..PUSH
    };
    let by = |w: &World| row(w).by.map(|by| (by.kind, by.run));
    assert_eq!(by(&w), None);
    w.finished(&made(1, "manual"), 100, 16);
    let run = w.finished(&made(2, "manual"), 100, 21);
    assert_eq!((row(&w).state, by(&w)), (FAILED, Some((Kind::Manual, run))));
    schedule_on(&w, MAIN, true, NOON);
    assert_eq!((row(&w).state, by(&w)), (FAILED, Some((Kind::Manual, run))));
    // Pushed, but without a verdict yet.
    w.create(&made(3, "push"));
    assert_eq!(by(&w), Some((Kind::Manual, run)));
    let run = w.finished(&made(4, "schedule"), 100, 16);
    assert_eq!(
        (row(&w).state, by(&w)),
        (PASSED, Some((Kind::Schedule, run)))
    );
    let sha = "a".repeat(40);
    let push = Made {
        sha: &sha,
        ..made(5, "push")
    };
    let pushed = w.finished(&push, 100, 16);
    assert_eq!(
        (row(&w).state, by(&w)),
        (PASSED, Some((Kind::Push, pushed)))
    );
    let run = w.finished(&made(6, "schedule"), 100, 21);
    assert_eq!(
        (row(&w).state, by(&w)),
        (FAILED, Some((Kind::Schedule, run)))
    );
    w.conn
        .execute("UPDATE repos SET default_branch = NULL", [])
        .unwrap();
    assert_eq!(
        (row(&w).state, by(&w)),
        (FAILED, Some((Kind::Schedule, run)))
    );
}

#[test]
fn days_are_written_once_and_medians_need_three_runs() {
    let mut w = world();
    let today = NOON.div_euclid(DAY_MS);
    for day in 1..=10 {
        for i in 0..3 {
            let made = Made {
                at: NOON - day * DAY_MS + i * HOUR,
                ..PUSH
            };
            // Faster in the last week.
            let length = if day <= 7 { 1_000 } else { 3_000 } + i * 10;
            w.finished(&made, length, 16);
        }
    }
    let lone = Made {
        at: NOON - 9 * DAY_MS,
        pipeline: Some("nightly"),
        ..PUSH
    };
    w.finished(&lone, 70_000, 21);
    let allowed = Made {
        at: NOON - DAY_MS + 3 * HOUR,
        ..PUSH
    };
    w.finished(&allowed, 1_010, 18);
    let pr = Made {
        at: NOON - DAY_MS,
        trigger: "pull_request",
        ..PUSH
    };
    w.finished(&pr, 70_000, 16);

    let write = |w: &mut World, now: i64| {
        let missing: Vec<i64> = days_missing(&w.conn, UnixMillis(now)).unwrap().collect();
        for day in &missing {
            let rows = day_of_all(&w.conn, *day).unwrap();
            let tx = w.conn.transaction().unwrap();
            record_day(&tx, *day, &rows).unwrap();
            tx.commit().unwrap();
        }
        missing
    };
    let just_after_midnight = today * DAY_MS + 60_000;
    let missing = write(&mut w, just_after_midnight);
    assert_eq!(
        (missing.len() as i64, *missing.last().unwrap()),
        (DAYS, today - 2),
        "yesterday's last runs may still be going"
    );
    assert_eq!(write(&mut w, NOON), [today - 1]);
    assert!(write(&mut w, NOON).is_empty());

    let row = row(&w);
    assert_eq!(row.days.len(), 10);
    assert_eq!(
        row.days[9],
        Day {
            day: today - 1,
            median_ms: Some(1_010),
            passed: 4,
            failed: 0
        },
        "an allowed failure is not a failure"
    );
    assert_eq!(
        row.pipeline, None,
        "the lone nightly run is not the main one"
    );
    assert_eq!(row.change_ms, Some(-2_000));
    assert_eq!(row.usual_ms, Some(1_010));
    assert_eq!(change(&row.days[4..], today), None, "too little before");
    assert_eq!(
        day_of_all(&w.conn, today - 9)
            .unwrap()
            .iter()
            .map(|d| (d.pipeline.as_str(), d.day.median_ms, d.day.failed))
            .collect::<Vec<_>>(),
        [("", Some(3_010), 0), ("nightly", None, 1)]
    );
}

#[test]
fn a_histogram_counts_readable_runs_by_state() {
    let mut w = world();
    let at = |at| Made {
        at: NOON + at,
        ..PUSH
    };
    w.finished(&at(-1), 5, 16);
    w.finished(&at(0), 5, 16);
    w.finished(&at(9), 5, 21);
    w.finished(&at(9), 5, 21);
    w.create(&at(29));
    w.finished(&at(30), 5, 16);
    let read =
        |w: &World, who, repo| histogram(&w.conn, who, repo, UnixMillis(NOON), 10, 3).unwrap();
    let mut seen = read(&w, w.admin, None);
    seen[0].sort_by_key(|(_, n)| *n);
    let (passed, failed) = (
        RunState::Terminal(Outcome::Passed),
        RunState::Terminal(Outcome::Failed),
    );
    assert_eq!(
        seen,
        [
            vec![(passed, 1), (failed, 2)],
            vec![],
            // Newer than the last part, and in it all the same.
            vec![(RunState::Pending, 1), (passed, 1)]
        ]
    );
    assert_eq!(read(&w, w.admin, Some(w.repo)), read(&w, w.admin, None));
    let none = vec![Vec::new(); 3];
    assert_eq!(read(&w, w.admin, Some(w.foreign)), none);
    assert_eq!(read(&w, w.stranger, None), none);
}

#[test]
fn a_failure_is_told_of_the_newest_attempt_and_goes_with_its_log() {
    let mut w = world();
    let (tenant, other) = (w.tenant, TenantId::new());
    let (run, jobs) = w.create(&PUSH);
    w.play(jobs[0], NOON, NOON + 10, 21);
    w.play(jobs[3], NOON, NOON + 10, 21);
    let attempt = w.attempt(jobs[3], NOON, Some(NOON + 10));
    let before = status::run_version(&w.conn, tenant, run).unwrap().version;
    let tx = w.conn.transaction().unwrap();
    failures::record(&tx, tenant, run, attempt, "{\"a\":1}").unwrap();
    failures::record(&tx, tenant, run, attempt, "{\"a\":2}").unwrap();
    tx.commit().unwrap();
    assert_ne!(
        status::run_version(&w.conn, tenant, run).unwrap().version,
        before,
        "a reader of the run is told"
    );
    let read = |w: &World, tenant| -> Vec<(JobId, Option<String>)> {
        failures::of_run(&w.conn, tenant, run)
            .unwrap()
            .into_iter()
            .map(|f| (f.job, f.body))
            .collect()
    };
    assert_eq!(
        read(&w, tenant),
        [(jobs[0], None), (jobs[3], Some("{\"a\":1}".into()))]
    );
    assert!(read(&w, other).is_empty());
    assert_eq!(w.job(run, jobs[3]).failure.as_deref(), Some("{\"a\":1}"));
    assert_eq!(
        w.job(run, jobs[3]).worker,
        Some((w.worker, "build-1".into()))
    );
    // A newer attempt fails too: the old one's reason is not its reason.
    w.play(jobs[3], NOON + 20, NOON + 30, 21);
    let newer = w.attempt(jobs[3], NOON + 20, Some(NOON + 30));
    assert_eq!(read(&w, tenant)[1].1, None);
    let expire = |w: &World, attempt: AttemptId| {
        w.conn
            .execute(
                "UPDATE attempts SET log_expired_ms = 5 WHERE id = ?1",
                [attempt.as_bytes()],
            )
            .unwrap();
        w.conn
            .query_row("SELECT COUNT(*) FROM attempt_failures", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
    };
    assert_eq!(expire(&w, attempt), 0);
    assert_eq!(expire(&w, newer), 0);
    let tx = w.conn.transaction().unwrap();
    failures::record(&tx, tenant, run, newer, "{}").unwrap();
    tx.commit().unwrap();
    assert_eq!(
        read(&w, tenant)[1].1,
        None,
        "the log went while it was read"
    );
}

#[test]
fn a_list_of_many_repositories_goes_on_and_is_counted_by_how_they_stand() {
    let mut w = world();
    let now = UnixMillis(NOON + 5 * HOUR);
    let (tenant, admin, foreign) = (w.tenant, w.admin, w.foreign);
    w.finished(&PUSH, 100, 16);
    let mut names = vec!["acme/app".to_owned()];
    for i in 0..9i64 {
        let repo = RepoId::new();
        let name = format!("Part-{i}");
        w.conn
            .execute(
                "INSERT INTO repos(id, tenant_id, name, created_ms, default_branch) VALUES (?1, ?2, ?3, 1, 'main')",
                params![repo.as_bytes(), tenant.as_bytes(), name],
            )
            .unwrap();
        names.push(format!("acme/{name}"));
        // Three fail, three pass, three never ran. Two of a kind at one time.
        if i < 6 {
            let made = Made {
                at: NOON + 10 + i / 2,
                ..PUSH
            };
            let (run, _) = w.create_in(tenant, repo, &made, None);
            w.conn
                .execute(
                    "UPDATE runs SET state = ?2 WHERE id = ?1",
                    params![run.as_bytes(), if i % 2 == 0 { 21 } else { 16 }],
                )
                .unwrap();
        }
    }
    let walk = |asked: Asked<'_>| {
        let (mut after, mut seen, mut pages) = (None, Vec::new(), 0);
        loop {
            let page = summary(&w.conn, admin, Asked { after, ..asked }, now).unwrap();
            pages += 1;
            seen.extend(page.repositories.iter().map(|r| {
                let failing = r.state == Some(RunState::Terminal(Outcome::Failed));
                (format!("{}/{}", r.tenant, r.name), failing, r.last_run)
            }));
            after = page.next;
            if after.is_none() {
                return (seen, page.total, pages, page.counts);
            }
        }
    };
    let (newest, total, pages, counts) = walk(Asked::newest(3));
    assert_eq!((total, pages, counts), (10, 4, None));
    assert!(newest.is_sorted_by(|a, b| a.2 >= b.2), "{newest:?}");
    let mut found: Vec<_> = newest.iter().map(|row| row.0.clone()).collect();
    found.sort();
    names.sort();
    assert_eq!(found, names, "each once");

    let standing = Asked {
        by_standing: true,
        ..Asked::newest(4)
    };
    let (by_standing, total, pages, counts) = walk(standing);
    assert_eq!((total, pages), (10, 3));
    let failing: Vec<bool> = by_standing.iter().map(|row| row.1).collect();
    assert_eq!(failing, [&[true; 3][..], &[false; 7]].concat());
    assert!(by_standing[3..7].is_sorted_by(|a, b| a.2 >= b.2));
    assert!(by_standing[7..].iter().all(|row| row.2.is_none()));
    let (all, organizations) = counts.unwrap();
    assert_eq!(all.standing, [3, 4, 0, 3, 0]);
    assert_eq!(organizations.keys().collect::<Vec<_>>(), ["acme"]);

    let searched = Asked {
        search: "ME/PART",
        ..standing
    };
    let (seen, total, _, counts) = walk(searched);
    assert_eq!((seen.len(), total), (9, 9));
    let (found, organizations) = counts.unwrap();
    assert_eq!(found.standing, [3, 3, 0, 3, 0]);
    assert_eq!(
        organizations["acme"].standing,
        [3, 4, 0, 3, 0],
        "an organization is counted whole"
    );
    let wildcard = Asked {
        search: "part%",
        ..Asked::newest(3)
    };
    assert_eq!(walk(wildcard).1, 0);

    // The other organization's administrator has one repository and hears of no other.
    let theirs = summary(&w.conn, w.stranger, standing, now).unwrap();
    assert_eq!(
        theirs
            .repositories
            .iter()
            .map(|r| r.repo)
            .collect::<Vec<_>>(),
        [foreign]
    );
    assert_eq!(
        theirs.counts.unwrap().1.keys().collect::<Vec<_>>(),
        ["other"]
    );
    let elsewhere = Asked {
        organization: Some("acme"),
        ..standing
    };
    let none = summary(&w.conn, w.stranger, elsewhere, now).unwrap();
    assert_eq!((none.repositories.len(), none.total), (0, 0));
}

#[test]
fn every_new_read_goes_through_an_index() {
    let w = world();
    let bound: &[(&str, &str, &[&str])] = &[
        ("repositories", NEWEST_REPOS_SQL, &["runs_by_repo"]),
        ("all repositories", ALL_REPOS_SQL, &["runs_by_repo"]),
        ("branch", BRANCH_NEWEST_SQL, &["provenance_by_branch"]),
        (
            "pushes of a branch",
            standing::BRANCH_NEWEST_SQL,
            &["provenance_by_branch (tenant_id=? AND repo_id=? AND ref_name=?)"],
        ),
        (
            "runs of one kind",
            standing::KIND_NEWEST_SQL,
            &["provenance_by_trigger (tenant_id=? AND repo_id=? AND trigger=?)"],
        ),
        (
            "schedule",
            standing::SCHEDULE_SQL,
            &["schedules USING PRIMARY KEY (repo_id=?)"],
        ),
        (
            "occurrences",
            standing::OCCURRENCES_SQL,
            &[
                "o USING PRIMARY KEY (schedule_id=?)",
                "p USING PRIMARY KEY (run_id=?)",
            ],
        ),
        ("repository", REPO_NEWEST_SQL, &["runs_by_repo"]),
        (
            "every push of a branch",
            standing::BRANCH_PUSHES_SQL,
            &[
                "provenance_by_branch (tenant_id=? AND repo_id=? AND ref_name=?)",
                "r USING PRIMARY KEY (id=?)",
            ],
        ),
        (
            "pushes of a pipeline",
            standing::PIPELINE_PUSHES_SQL,
            &[
                "runs USING INDEX runs_by_pipeline (tenant_id=? AND repo_id=? AND pipeline=?)",
                "p USING",
            ],
        ),
        (
            "pipelines of a push",
            standing::KEEP_PUSHED_SQL,
            &[
                "repos USING",
                "d USING INDEX deliveries_dispatched (tenant_id=? AND repo_id=? AND ref_name=? AND settled_ms>?",
            ],
        ),
        (
            "jobs left out",
            standing::LEFT_OUT_SQL,
            &["jobs USING INDEX jobs_by_run (run_id=?"],
        ),
        (
            "commit of a branch",
            standing::BRANCH_COMMIT_SQL,
            &["runs_by_sha"],
        ),
        (
            "branches of a repository",
            RECENT_BRANCHES_SQL,
            &[
                "runs_by_repo (tenant_id=? AND repo_id=?)",
                "p USING PRIMARY KEY (run_id=?)",
            ],
        ),
        ("branch day", BRANCH_DAY_SQL, &["provenance_by_branch"]),
        ("repository day", REPO_DAY_SQL, &["runs_by_repo"]),
        (
            "histogram",
            HISTOGRAM_SQL,
            &["COVERING INDEX runs_by_state"],
        ),
        ("usual", usual::COMPARED_SQL, &["runs_usual"]),
        ("shapes", feed::SHAPES_SQL, &["jobs_by_run"]),
        ("failures", failures::OF_RUN_SQL, &["jobs_by_run"]),
        (
            "worker holds",
            views::WORKER_HOLDS_SQL,
            &["attempts_held_by_worker"],
        ),
        (
            "worker ran",
            views::WORKER_RAN_SQL,
            &["attempts_released_by_worker"],
        ),
        (
            "what could not start",
            UNSTARTED_SQL,
            &[
                "deliveries_failed (tenant_id=? AND repo_id=? AND received_ms>?)",
                "deliveries_pending_by_repo (repo_id=?)",
                "deliveries_dispatched (tenant_id=? AND repo_id=? AND ref_name=? AND settled_ms>?)",
            ],
        ),
        (
            "worker's others",
            views::WORKER_OTHERS_SQL,
            &["attempts_held_by_worker"],
        ),
    ];
    for (name, sql, indexes) in bound {
        let mut stmt = w
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let nulls = vec![&Null as &dyn ToSql; stmt.parameter_count()];
        let plan: Vec<String> = stmt
            .query_map(&nulls[..], |r| r.get(3))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        let text = plan.join("\n");
        for index in *indexes {
            assert!(text.contains(index), "{name}: {index}\n{text}");
        }
        let own = [
            "visible", "every", "v", "s", "h", "held", "states", "constant", "came", "recent", "o",
        ];
        for step in plan.iter().filter_map(|step| step.strip_prefix("SCAN ")) {
            let table = step.split(' ').next().unwrap_or_default();
            assert!(
                own.contains(&table) || table.starts_with("(subquery") || step.contains("CONSTANT"),
                "{name} walks {step}\n{text}"
            );
        }
    }
}

/// 10,000 runs of 64 jobs over 20 repositories and 40 workers, a run every ten seconds and every tenth failed.
#[test]
#[ignore = "a measurement: run it by hand, in release"]
fn what_the_reads_cost() {
    let mut w = world();
    let (tenant, admin) = (w.tenant, w.admin);
    let tx = w.conn.transaction().unwrap();
    let repos: Vec<RepoId> = (0..20).map(|_| RepoId::new()).collect();
    for (i, repo) in repos.iter().enumerate() {
        jobs::insert_repo(&tx, tenant, *repo, &format!("r{i}"), UnixMillis(1)).unwrap();
    }
    tx.execute("UPDATE repos SET default_branch = 'main'", [])
        .unwrap();
    let pool: [u8; 16] = tx
        .query_row("SELECT pool_id FROM workers", [], |r| r.get(0))
        .unwrap();
    let workers: Vec<WorkerId> = (0..40).map(|_| WorkerId::new()).collect();
    for (i, id) in workers.iter().enumerate() {
        insert_worker(
            &tx,
            *id,
            PoolId::from_bytes(pool).unwrap(),
            &format!("w{i}"),
        );
    }
    let body = format!("{{\"message\":\"{}\"}}", "x".repeat(400));
    let mut last = RunId::new();
    for i in 0..10_000i64 {
        let (run, repo, at) = (RunId::new(), repos[i as usize % 20], NOON + i * 10_000);
        let failed = i % 10 == 0;
        last = run;
        tx.prepare_cached(
            "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms, trigger, started_ms, finished_ms, state)
             VALUES (?1, ?2, ?3, ?4, ?5, 'push', ?5 + 100, ?5 + 60000, ?6)",
        )
        .unwrap()
        .execute(params![
            run.as_bytes(),
            tenant.as_bytes(),
            repo.as_bytes(),
            format!("{i:040x}"),
            at,
            if failed { 20 } else { 16 }
        ])
        .unwrap();
        tx.prepare_cached(
            "INSERT INTO run_provenance(run_id, tenant_id, repo_id, trigger, ref_name, pipeline_sha,
                pipeline_digest, created_ms, actor_user_id)
             VALUES (?1, ?2, ?3, 'push', 'refs/heads/main', 'x', zeroblob(16), ?4, ?5)",
        )
        .unwrap()
        .execute(params![
            run.as_bytes(),
            tenant.as_bytes(),
            repo.as_bytes(),
            at,
            (i % 7 == 0).then_some(*admin.user.as_bytes())
        ])
        .unwrap();
        for j in 0..64i64 {
            let (job, attempt) = (JobId::new(), AttemptId::new());
            let worker = workers[(i * 64 + j) as usize % 40];
            tx.prepare_cached(
                "INSERT INTO jobs(id, tenant_id, run_id, name, state_code, priority, created_seq, repo_id,
                    spec_index, fence, queued_ms, leased_ms, running_ms, terminal_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 5, ?6, ?7, ?6, 1, ?8, ?8 + 100, ?8 + 200, ?8 + 60000)",
            )
            .unwrap()
            .execute(params![
                job.as_bytes(),
                tenant.as_bytes(),
                run.as_bytes(),
                format!("test (shard {j})"),
                if failed && j < 3 { 20 } else { 16 },
                j,
                repo.as_bytes(),
                at
            ])
            .unwrap();
            tx.prepare_cached(
                "INSERT INTO attempts(id, tenant_id, job_id, fence, worker_id, lease_until_ms, cpu_millis,
                    offered_ms, released_ms, repo_id) VALUES (?1, ?2, ?3, 1, ?4, 0, 2000, ?5 + 100, ?5 + 60000, ?6)",
            )
            .unwrap()
            .execute(params![
                attempt.as_bytes(),
                tenant.as_bytes(),
                job.as_bytes(),
                worker.as_bytes(),
                at,
                repo.as_bytes()
            ])
            .unwrap();
            if failed && j < 3 {
                failures::record(&tx, tenant, run, attempt, &body).unwrap();
            }
        }
    }
    tx.commit().unwrap();
    let now = UnixMillis(NOON + 10_000 * 10_000);
    let measure = |name: &str, f: &dyn Fn() -> usize| {
        let mut took: Vec<_> = (0..50)
            .map(|_| {
                let at = std::time::Instant::now();
                std::hint::black_box(f());
                at.elapsed()
            })
            .collect();
        took.sort();
        println!(
            "{name}: p50 {:?}, p95 {:?}, {} rows",
            took[25],
            took[47],
            f()
        );
    };
    let c = &w.conn;
    let page = |by| {
        let filter = feed::Filter {
            by,
            ..feed::Filter::default()
        };
        feed::page(c, admin, &filter, None, 100).unwrap().runs
    };
    measure("100 runs", &|| page(None).len());
    measure("100 runs of mine", &|| page(Some(feed::By::Mine)).len());
    measure("100 runs with their jobs", &|| {
        let runs = page(None);
        runs.iter()
            .map(|r| feed::shapes(c, r.tenant_id, r.id).unwrap().len())
            .sum()
    });
    measure("100 runs with their failures", &|| {
        let runs = page(None);
        runs.iter()
            .filter(|r| r.state != RunState::Terminal(Outcome::Passed))
            .map(|r| failures::of_run(c, r.tenant_id, r.id).unwrap().len())
            .sum()
    });
    measure("one run", &|| {
        status::run(c, tenant, last).unwrap().jobs.len()
    });
    measure("version of a run", &|| {
        status::run_version(c, tenant, last).unwrap().version as usize & 1
    });
    measure("12 repositories", &|| {
        summary(c, admin, Asked::newest(12), now)
            .unwrap()
            .repositories
            .len()
    });
    measure("100 repositories by standing", &|| {
        let asked = Asked {
            by_standing: true,
            ..Asked::newest(100)
        };
        summary(c, admin, asked, now).unwrap().repositories.len()
    });
    measure("histogram of 24 h", &|| {
        let since = UnixMillis(now.0 - DAY_MS);
        histogram(c, admin, None, since, DAY_MS / 96, 96)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum()
    });
    for (name, span) in [("30 min", HOUR / 2), ("24 h", DAY_MS)] {
        measure(&format!("a worker's {name}"), &|| {
            let since = UnixMillis(now.0 - span);
            views::worker_jobs(c, admin, workers[3], since, 500)
                .unwrap()
                .jobs
                .len()
        });
    }
    measure("one day of all repositories", &|| {
        day_of_all(c, now.0.div_euclid(DAY_MS) - 1).unwrap().len()
    });
    let repo = repos[3];
    let mut fixed = Vec::new();
    for i in 0..50 {
        let run = RunId::new();
        let tx = w.conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms) VALUES (?1, ?2, ?3, 'a', ?4)",
            params![run.as_bytes(), tenant.as_bytes(), repo.as_bytes(), now.0 + i],
        )
        .unwrap();
        for j in 0..64 {
            jobs::insert_job(
                &tx,
                tenant,
                run,
                JobId::new(),
                &format!("test (shard {j})"),
                5,
                j,
            )
            .unwrap();
        }
        let at = std::time::Instant::now();
        usual::fix(&tx, run, "push").unwrap();
        fixed.push(at.elapsed());
        tx.commit().unwrap();
        assert_eq!(w.status(run).usual_ms, Some(60_000));
    }
    fixed.sort();
    println!(
        "usual times of a run of 64 jobs: p50 {:?}, p95 {:?}",
        fixed[25], fixed[47]
    );
}

/// 30,000 runs, once spread over 100 repositories and once all in one, between which its last push stands. Each without and
/// with what a push starts.
#[test]
#[ignore = "a measurement: run it by hand, in release"]
fn what_a_standing_costs() {
    /// How the runs are spread: repositories, whether they have a schedule, and trigger, branch and commit of the nth.
    type Spread = (
        &'static str,
        usize,
        bool,
        fn(i64) -> (&'static str, &'static str, i64),
    );
    let spreads: [Spread; 5] = [
        ("100 repositories, pushes", 100, false, |n| {
            ("push", "main", n)
        }),
        ("100 repositories, half scheduled", 100, true, |n| {
            if n % 2 == 0 {
                ("push", "main", n / 2)
            } else {
                ("schedule", "main", n / 2)
            }
        }),
        ("one pushed once, then scheduled", 1, true, |n| {
            (if n == 0 { "push" } else { "schedule" }, "main", 0)
        }),
        ("one pushed once, then other branches", 1, false, |n| {
            ("push", if n == 0 { "main" } else { "other" }, n)
        }),
        (
            "one scheduled, pushed once, then other branches",
            1,
            true,
            |n| ("push", if n == 0 { "main" } else { "other" }, n),
        ),
    ];
    for (name, repositories, scheduled, of) in spreads {
        let mut w = world();
        let (tenant, admin) = (w.tenant, w.admin);
        let tx = w.conn.transaction().unwrap();
        let repos: Vec<RepoId> = (0..repositories).map(|_| RepoId::new()).collect();
        for (i, repo) in repos.iter().enumerate() {
            jobs::insert_repo(&tx, tenant, *repo, &format!("r{i}"), UnixMillis(1)).unwrap();
            if scheduled {
                tx.execute(
                    "INSERT INTO schedules(repo_id, tenant_id, cron, ref_name, overlap, enabled, next_at_ms, updated_ms)
                     VALUES (?1, ?2, '0 3 * * *', 'refs/heads/main', 0, 1, 0, 0)",
                    params![repo.as_bytes(), tenant.as_bytes()],
                )
                .unwrap();
            }
        }
        tx.execute("UPDATE repos SET default_branch = 'main'", [])
            .unwrap();
        for i in 0..30_000i64 {
            let (run, repo) = (RunId::new(), repos[i as usize % repositories]);
            let at = NOON + i * 10_000;
            let (trigger, branch, commit) = of(i / repositories as i64);
            tx.prepare_cached(
                "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms, trigger, finished_ms, state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?5 + 60000, 16)",
            )
            .unwrap()
            .execute(params![
                run.as_bytes(),
                tenant.as_bytes(),
                repo.as_bytes(),
                format!("{commit:040x}"),
                at,
                trigger
            ])
            .unwrap();
            tx.prepare_cached(
                "INSERT INTO run_provenance(run_id, tenant_id, repo_id, trigger, ref_name, pipeline_sha,
                    pipeline_digest, created_ms) VALUES (?1, ?2, ?3, ?4, ?5, 'x', zeroblob(16), ?6)",
            )
            .unwrap()
            .execute(params![
                run.as_bytes(),
                tenant.as_bytes(),
                repo.as_bytes(),
                trigger,
                format!("refs/heads/{branch}"),
                at
            ])
            .unwrap();
            if trigger == "schedule" {
                tx.prepare_cached(
                    "INSERT INTO schedule_occurrences(schedule_id, at_ms, tenant_id, state, settled_ms, run_id, reason)
                     VALUES (?1, ?2, ?3, 2, ?2, ?4, 'complete')",
                )
                .unwrap()
                .execute(params![
                    repo.as_bytes(),
                    at,
                    tenant.as_bytes(),
                    run.as_bytes()
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
        let now = UnixMillis(NOON + 30_000 * 10_000);
        let asked = Asked {
            by_standing: true,
            brief: true,
            ..Asked::newest(1)
        };
        let mut took: Vec<_> = (0..200)
            .map(|_| {
                let at = std::time::Instant::now();
                std::hint::black_box(summary(&w.conn, admin, asked, now).unwrap());
                at.elapsed()
            })
            .collect();
        took.sort();
        println!("{name}: p50 {:?}, p95 {:?}", took[100], took[190]);
        for (known, names) in [("known", "[null]"), ("one never ran", r#"[null,"new"]"#)] {
            w.conn
            .execute(
                "UPDATE repos SET pushed_ref = 'refs/heads/main', pushed_ms = 1, pushed_pipelines = ?1",
                [names],
            )
            .unwrap();
            let mut took: Vec<_> = (0..200)
                .map(|_| {
                    let at = std::time::Instant::now();
                    std::hint::black_box(summary(&w.conn, admin, asked, now).unwrap());
                    at.elapsed()
                })
                .collect();
            took.sort();
            println!("{name}, {known}: p50 {:?}, p95 {:?}", took[100], took[190]);
        }
    }
}
