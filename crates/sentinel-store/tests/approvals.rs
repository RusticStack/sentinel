//! Jobs that wait until a person lets them go on: who may, what they hold meanwhile and how they end.

use std::assert_matches;

use rusqlite::{Connection, params};
use sentinel_core::{
    JobId, JobState, Outcome, RepoId, RunId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_store::{
    approvals::{self, Denied, Standing},
    auth::{self, NamespaceKind, provisioning},
    dispatch::{self, WaitReason},
    jobs, runs, status,
};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NOW: UnixMillis = UnixMillis(1_000);
const DAY_MS: i64 = 86_400_000;
const CANCELED: JobState = JobState::Terminal(Outcome::Canceled);

struct World {
    conn: Connection,
    tenant: TenantId,
    repo: RepoId,
    admin: Principal,
    /// Operator who may run the jobs of the repository.
    member: Principal,
    reader: Principal,
    /// Administrator of another organization, and of the platform.
    stranger: Principal,
}

fn world() -> World {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    sentinel_store::migrate(&mut conn).unwrap();
    let who = || Principal::new(UserId::new(), P::ALL, None, None);
    let (admin, member, reader, stranger) = (who(), who(), who(), who());
    let (tenant, repo, other) = (TenantId::new(), RepoId::new(), TenantId::new());
    let tx = conn.transaction().unwrap();
    for (person, name, root) in [
        (admin, "Ada", false),
        (member, "Ben", false),
        (reader, "Cleo", false),
        (stranger, "Dan", true),
    ] {
        provisioning::insert_human(&tx, person.user, name, root, NOW).unwrap();
    }
    for (id, name) in [(tenant, "a"), (other, "b")] {
        auth::create_namespace(
            &tx,
            stranger,
            id,
            Namespace::parse(name).unwrap(),
            NamespaceKind::Organization,
            NOW,
        )
        .unwrap();
    }
    for (tenant, person, role) in [
        (tenant, admin, Role::TenantAdmin),
        (tenant, member, Role::Operator),
        (tenant, reader, Role::Operator),
        (other, stranger, Role::TenantAdmin),
    ] {
        auth::set_membership(&tx, stranger, tenant, person.user, role).unwrap();
    }
    // Whoever creates an organization may have been made its member.
    tx.execute(
        "DELETE FROM memberships WHERE tenant_id = ?1 AND user_id = ?2",
        params![tenant.as_bytes(), stranger.user.as_bytes()],
    )
    .unwrap();
    jobs::insert_repo(&tx, tenant, repo, "app", NOW).unwrap();
    for (person, permissions) in [(member, P::READ.union(P::RUN)), (reader, P::READ)] {
        tx.execute(
            "INSERT INTO repo_grants(tenant_id, user_id, repo_id, permissions) VALUES (?1, ?2, ?3, ?4)",
            params![
                tenant.as_bytes(),
                person.user.as_bytes(),
                repo.as_bytes(),
                permissions.bits()
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    World {
        conn,
        tenant,
        repo,
        admin,
        member,
        reader,
        stranger,
    }
}

impl World {
    fn tx<T>(&mut self, act: impl FnOnce(&rusqlite::Transaction<'_>) -> T) -> T {
        let tx = self.conn.transaction().unwrap();
        let out = act(&tx);
        tx.commit().unwrap();
        out
    }

    /// A run of `jobs`, the `jobs:` of a pipeline with `head` before it.
    fn run(&mut self, head: &str, jobs: &str, now: UnixMillis) -> (RunId, Vec<JobId>) {
        let spec = RunSpec::new(
            PinnedSource::new("https://github.com/o/r.git", SHA, Some("main")).unwrap(),
            compile_str(&format!("schema: 1\non: [push]\n{head}jobs:\n{jobs}")).unwrap(),
        )
        .unwrap();
        let (tenant, repo, run) = (self.tenant, self.repo, RunId::new());
        let ids = self.tx(|tx| {
            let ids = runs::create_run(tx, tenant, repo, run, &spec, now).unwrap();
            for job in &ids {
                runs::resolve_image(tx, tenant, *job, DIGEST, "linux/amd64").unwrap();
            }
            ids
        });
        (run, ids)
    }

    /// Says who caused a run, as intake does.
    fn caused(&mut self, run: RunId, trigger: &str, actor: Option<UserId>, sender: Option<i64>) {
        self.conn
            .execute(
                "INSERT INTO run_provenance(run_id, tenant_id, repo_id, trigger, pipeline_sha, pipeline_digest,
                    created_ms, actor_user_id, sender_id)
                 VALUES (?1, ?2, ?3, ?4, 'a', zeroblob(16), 2, ?5, ?6)",
                params![
                    run.as_bytes(),
                    self.tenant.as_bytes(),
                    self.repo.as_bytes(),
                    trigger,
                    actor.as_ref().map(UserId::as_bytes),
                    sender
                ],
            )
            .unwrap();
    }

    fn link(&mut self, user: UserId, github: i64) {
        self.conn
            .execute(
                "INSERT INTO external_identities(provider, subject, user_id, created_ms)
                 VALUES ('github', CAST(?1 AS TEXT), ?2, 1)",
                params![github, user.as_bytes()],
            )
            .unwrap();
    }

    fn state(&self, job: JobId) -> (JobState, Option<Standing>) {
        let row = jobs::get_job(&self.conn, self.tenant, job).unwrap();
        (row.state, row.approval)
    }

    fn answer(
        &mut self,
        who: Principal,
        job: JobId,
        approve: bool,
        now: UnixMillis,
    ) -> sentinel_store::Result<Result<JobState, Denied>> {
        let asked = self.asked(job).unwrap_or(UnixMillis(0));
        self.answer_to(who, job, asked, approve, now)
    }

    fn asked(&self, job: JobId) -> Option<UnixMillis> {
        self.conn
            .query_row(
                "SELECT asked_ms FROM approvals WHERE job_id = ?1",
                [job.as_bytes()],
                |r| r.get::<_, Option<i64>>(0),
            )
            .ok()
            .flatten()
            .map(UnixMillis)
    }

    fn answer_to(
        &mut self,
        who: Principal,
        job: JobId,
        asked: UnixMillis,
        approve: bool,
        now: UnixMillis,
    ) -> sentinel_store::Result<Result<JobState, Denied>> {
        self.tx(|tx| {
            approvals::answer(
                tx,
                who,
                job,
                asked,
                approve,
                (!approve).then_some("not today"),
                now,
            )
            .map(|given| given.map(|(_, state)| state))
        })
    }

    fn pass(&mut self, run: RunId, job: JobId, now: UnixMillis) {
        let tenant = self.tenant;
        self.tx(|tx| {
            tx.execute(
                "UPDATE jobs SET state_code = 16, terminal_ms = ?2 WHERE id = ?1",
                params![job.as_bytes(), now.0],
            )
            .unwrap();
            dispatch::release_after(tx, tenant, job, now).unwrap();
            run
        });
    }

    fn question(&self, run: RunId, index: usize) -> approvals::Question {
        status::run(&self.conn, self.tenant, run).unwrap().jobs[index]
            .approval
            .clone()
            .unwrap()
    }

    fn open(&self, who: Principal) -> Vec<JobId> {
        approvals::open_to(&self.conn, who, None, 50)
            .unwrap()
            .into_iter()
            .map(|open| open.job)
            .collect()
    }
}

fn job(name: &str, rest: &str) -> String {
    format!("  {name}: {{ image: alpine:3, {rest} steps: [{{ id: s, run: 'true' }}] }}\n")
}

const WAITS: (JobState, Option<Standing>) = (JobState::Blocked, Some(Standing::Waiting));

#[test]
fn a_job_asks_when_its_turn_has_come_and_is_queued_once_somebody_confirmed() {
    let mut w = world();
    let (run, ids) = w.run(
        "",
        &(job("build", "") + &job("ship", "needs: [build], approval: { ask: 'Deploy?' },")),
        NOW,
    );
    assert_eq!(
        w.state(ids[1]),
        (JobState::Blocked, Some(Standing::Unasked))
    );
    assert_eq!(
        w.answer(w.admin, ids[1], true, NOW).unwrap(),
        Err(Denied::NotWaiting)
    );
    let before = status::run_version(&w.conn, w.tenant, run).unwrap().version;
    w.pass(run, ids[0], UnixMillis(2_000));
    assert_eq!(w.state(ids[1]), WAITS);
    let asked = status::run_version(&w.conn, w.tenant, run).unwrap().version;
    assert_ne!(asked, before);
    assert_eq!(
        dispatch::wait_reason(&w.conn, w.tenant, ids[1], &[]).unwrap(),
        WaitReason::Approval
    );
    let question = w.question(run, 1);
    assert_eq!(question.asked, Some(UnixMillis(2_000)));
    assert_eq!(question.due, Some(UnixMillis(2_000 + 7 * DAY_MS)));

    assert_eq!(
        w.answer(w.admin, ids[1], true, UnixMillis(3_000)).unwrap(),
        Ok(JobState::Queued)
    );
    let question = w.question(run, 1);
    assert_eq!(question.standing, Standing::Approved);
    assert_eq!(
        (question.due, question.answered),
        (None, Some(UnixMillis(3_000)))
    );
    assert_eq!(
        question.answered_by.unwrap().display_name.as_deref(),
        Some("Ada")
    );
    assert_eq!(
        w.answer(w.admin, ids[1], false, UnixMillis(3_001)).unwrap(),
        Err(Denied::NotWaiting)
    );
}

#[test]
fn a_job_without_needs_asks_at_once_and_one_with_a_false_condition_never() {
    let mut w = world();
    let (_, ids) = w.run(
        "",
        &(job("ship", "approval: { ask: 'Deploy?' },")
            + &job("zero", "if: \"1 == 2\", approval: { ask: 'Deploy?' },")),
        NOW,
    );
    assert_eq!(w.state(ids[0]), WAITS);
    let tenant = w.tenant;
    w.tx(|tx| dispatch::release_after(tx, tenant, ids[1], NOW).unwrap());
    assert_eq!(w.state(ids[0]), WAITS);
    assert_eq!(
        w.state(ids[1]),
        (
            JobState::Terminal(Outcome::Skipped),
            Some(Standing::Unasked)
        )
    );
}

#[test]
fn a_run_loses_its_usual_time_when_it_asks() {
    let mut w = world();
    let jobs = job("build", "") + &job("ship", "needs: [build], approval: { ask: 'Deploy?' },");
    let (run, ids) = w.run("", &jobs, NOW);
    w.conn
        .execute(
            "UPDATE runs SET usual_ms = 60000 WHERE id = ?1",
            [run.as_bytes().as_slice()],
        )
        .unwrap();
    let usual = |w: &World| status::run(&w.conn, w.tenant, run).unwrap().usual_ms;
    assert_eq!(usual(&w), Some(60_000));
    w.pass(run, ids[0], NOW);
    assert_eq!(w.state(ids[1]), WAITS);
    assert_eq!(usual(&w), None);
}

#[test]
fn only_who_may_confirm_can_and_nobody_else_learns_of_it() {
    let mut w = world();
    let (_, ids) = w.run(
        "",
        &(job("one", "approval: { ask: 'Deploy?' },")
            + &job("two", "approval: { ask: 'Deploy?', by: members },")),
        NOW,
    );
    let machine = Principal::new(UserId::new(), P::ALL, None, None);
    let tenant = w.tenant;
    let repo = w.repo;
    w.tx(|tx| {
        tx.execute(
            "INSERT INTO users(id, display_name, kind, service_tenant_id, created_ms) VALUES (?1, 'bot', 1, ?2, 1)",
            params![machine.user.as_bytes(), tenant.as_bytes()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO memberships(tenant_id, user_id, role) VALUES (?1, ?2, 2)",
            params![tenant.as_bytes(), machine.user.as_bytes()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO repo_grants(tenant_id, user_id, repo_id, permissions) VALUES (?1, ?2, ?3, ?4)",
            params![
                tenant.as_bytes(),
                machine.user.as_bytes(),
                repo.as_bytes(),
                P::READ.union(P::RUN).bits()
            ],
        )
        .unwrap();
    });
    assert_eq!(w.open(w.admin).len(), 2);
    assert_eq!(w.open(w.member), [ids[1]]);
    for who in [w.reader, w.stranger, machine] {
        assert_eq!(w.open(who), []);
    }
    for who in [w.reader, w.stranger] {
        for job in ids.iter().copied().chain([JobId::new()]) {
            assert_matches!(
                w.answer(who, job, true, NOW),
                Err(sentinel_store::Error::NotFound)
            );
        }
    }
    // A credential narrowed to what a reader may do is a reader's.
    let narrow = Principal::new(w.admin.user, P::READ, None, None);
    assert_matches!(
        w.answer(narrow, ids[0], true, NOW),
        Err(sentinel_store::Error::NotFound)
    );
    assert_eq!(
        w.answer(machine, ids[1], true, NOW).unwrap(),
        Err(Denied::NotAPerson)
    );
    assert_eq!(
        w.answer(w.member, ids[0], true, NOW).unwrap(),
        Err(Denied::NotAnAdmin)
    );
    assert_eq!(w.state(ids[0]), WAITS);
    assert_eq!(
        w.answer(w.member, ids[1], true, NOW).unwrap(),
        Ok(JobState::Queued)
    );
}

#[test]
fn whoever_caused_the_run_may_confirm_unless_the_pipeline_says_not() {
    let mut w = world();
    w.link(w.admin.user, 7);
    let deploy = |rule: &str| {
        job(
            "ship",
            &format!("approval: {{ ask: 'Deploy?', by: members{rule} }},"),
        )
    };
    let (run, ids) = w.run("", &deploy(""), NOW);
    w.caused(run, "push", None, Some(7));
    assert_eq!(
        w.answer(w.admin, ids[0], true, NOW).unwrap(),
        Ok(JobState::Queued)
    );

    // (trigger, actor, GitHub sender), and whether the admin, GitHub account 7, and the member may confirm.
    let member = w.member.user;
    use Denied::{Author, AuthorUnknown, NotLinked};
    for (trigger, actor, sender, admin, member) in [
        ("push", None, Some(7), Some(Author), Some(NotLinked)),
        ("push", None, Some(8), None, Some(NotLinked)),
        ("manual", Some(member), None, None, Some(Author)),
        (
            "schedule",
            None,
            None,
            Some(AuthorUnknown),
            Some(AuthorUnknown),
        ),
        ("push", None, None, Some(AuthorUnknown), Some(AuthorUnknown)),
    ] {
        for (who, denied) in [(w.admin, admin), (w.member, member)] {
            let (run, ids) = w.run("", &deploy(", not_author: true"), NOW);
            w.caused(run, trigger, actor, sender);
            let label = format!("{trigger} {sender:?}");
            assert_eq!(w.open(who).contains(&ids[0]), denied.is_none(), "{label}");
            let unknown = denied == Some(AuthorUnknown);
            assert_eq!(w.question(run, 0).author_unknown, unknown, "{label}");
            assert_eq!(
                w.answer(who, ids[0], true, NOW).unwrap(),
                denied.map_or(Ok(JobState::Queued), Err),
                "{label}"
            );
        }
    }
}

#[test]
fn a_refused_job_ends_canceled_with_who_and_why_and_a_rerun_asks_again() {
    let mut w = world();
    let (run, ids) = w.run(
        "",
        &(job("ship", "approval: { ask: 'Deploy?' },") + &job("after", "needs: [ship],")),
        NOW,
    );
    assert_eq!(w.answer(w.admin, ids[0], false, NOW).unwrap(), Ok(CANCELED));
    assert_eq!(w.state(ids[1]).0, JobState::Terminal(Outcome::Skipped));
    let question = w.question(run, 0);
    assert_eq!(question.standing, Standing::Refused);
    assert_eq!(question.reason.as_deref(), Some("not today"));
    assert_eq!(question.answered_by.unwrap().user, w.admin.user);

    let (tenant, admin) = (w.tenant, w.admin.user);
    let later = UnixMillis(9_000);
    w.tx(|tx| runs::rerun_job(tx, tenant, ids[0], admin, later).unwrap());
    assert_eq!(w.state(ids[0]), WAITS);
    let question = w.question(run, 0);
    assert_eq!(question.asked, Some(later));
    assert_eq!((question.reason, question.answered_by), (None, None));
    assert_eq!(
        w.answer(w.admin, ids[0], true, later).unwrap(),
        Ok(JobState::Queued)
    );

    w.pass(run, ids[0], later);
    w.tx(|tx| runs::rerun_job(tx, tenant, ids[0], admin, later).unwrap());
    assert_eq!(w.state(ids[0]), WAITS, "an approval is good for one start");
}

#[test]
fn an_unanswered_job_ends_by_itself_and_a_canceled_one_asks_nobody() {
    let mut w = world();
    let (run, ids) = w.run(
        "",
        &job("ship", "approval: { ask: 'Deploy?', timeout: 2d },"),
        NOW,
    );
    let (_, other) = w.run("", &job("ship", "approval: { ask: 'Deploy?' },"), NOW);
    let due = UnixMillis(NOW.0 + 2 * DAY_MS);
    assert!(!approvals::any_due(&w.conn, UnixMillis(due.0 - 1)).unwrap());
    assert!(approvals::any_due(&w.conn, due).unwrap());
    assert_eq!(approvals::next_due(&w.conn).unwrap(), Some(due));
    let swept = w.tx(|tx| approvals::sweep_due(tx, due).unwrap());
    assert_eq!((swept.done, swept.failed), (1, 0));
    assert_eq!(w.state(ids[0]), (CANCELED, Some(Standing::Expired)));
    let question = w.question(run, 0);
    assert_eq!((question.answered, question.answered_by), (Some(due), None));
    assert_eq!(w.state(other[0]), WAITS);

    let tenant = w.tenant;
    w.tx(|tx| dispatch::cancel(tx, tenant, other[0], due).unwrap());
    assert_eq!(w.state(other[0]).0, CANCELED);
    assert_eq!(w.open(w.admin), []);
    assert!(!approvals::any_due(&w.conn, UnixMillis(i64::MAX)).unwrap());
}

#[test]
fn a_waiting_job_leaves_its_concurrency_group_to_others_and_a_newer_run_can_take_its_place() {
    let mut w = world();
    let jobs = job("ship", "approval: { ask: 'Deploy?' },") + &job("after", "needs: [ship],");
    let group = "concurrency: { group: deploy, cancel_in_progress: false }\n";
    let (_, old) = w.run(group, &jobs, NOW);
    let (_, new) = w.run(group, &jobs, UnixMillis(2_000));
    assert_eq!(
        w.answer(w.admin, new[0], true, NOW).unwrap(),
        Ok(JobState::Queued)
    );
    assert_ne!(
        dispatch::wait_reason(&w.conn, w.tenant, new[0], &[]).unwrap(),
        WaitReason::ConcurrencyLimit
    );
    // Once it was let go on, the older run is first.
    assert_eq!(
        w.answer(w.admin, old[0], true, NOW).unwrap(),
        Ok(JobState::Queued)
    );
    assert_eq!(
        dispatch::wait_reason(&w.conn, w.tenant, new[0], &[]).unwrap(),
        WaitReason::ConcurrencyLimit
    );

    let group = "concurrency: { group: other, cancel_in_progress: true }\n";
    let (_, old) = w.run(group, &jobs, NOW);
    let (_, new) = w.run(group, &jobs, UnixMillis(2_000));
    assert_eq!(w.state(old[0]).0, CANCELED);
    assert_eq!(w.state(new[0]), WAITS);
}

#[test]
fn an_older_database_keeps_its_audit_and_its_jobs_ask_nobody() {
    let mut fresh = Connection::open_in_memory().unwrap();
    sentinel_store::migrate(&mut fresh).unwrap();
    let mark: i32 = fresh
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .unwrap();
    let mut conn = Connection::open_in_memory().unwrap();
    sentinel_store::register_functions(&conn).unwrap();
    conn.execute_batch(sentinel_store::schema::MIGRATIONS[0])
        .unwrap();
    conn.execute_batch(&format!(
        "PRAGMA application_id = {mark}; PRAGMA user_version = 1; PRAGMA foreign_keys = ON;
         INSERT INTO tenants(id, slug, kind, created_ms) VALUES (zeroblob(16), 'a', 0, 1);
         INSERT INTO operation_audit(tenant_id, seq, at_ms, action, target, via)
            VALUES (zeroblob(16), 1, 5, 3, zeroblob(16), 0);
         INSERT INTO secret_audit(seq, tenant_id, name, version, action, result, at_ms)
            VALUES (4, zeroblob(16), 'TOKEN', 0, 'use', 'missing', 7);"
    ))
    .unwrap();
    sentinel_store::migrate(&mut conn).unwrap();
    let kept: (i64, i64, i64) = conn
        .query_row("SELECT seq, at_ms, action FROM operation_audit", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(kept, (1, 5, 3));
    // It takes the new actions, and stays append-only.
    let add = "INSERT INTO operation_audit(tenant_id, seq, at_ms, action, target, via)
        VALUES (zeroblob(16), 2, 6, 5, zeroblob(16), 0)";
    assert_eq!(conn.execute(add, []).unwrap(), 1);
    assert!(conn.execute("DELETE FROM operation_audit", []).is_err());
    let kept: (i64, String, i64) = conn
        .query_row("SELECT seq, name, at_ms FROM secret_audit", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(kept, (4, "TOKEN".to_owned(), 7));
    assert!(conn.execute("DELETE FROM secret_audit", []).is_err());
}

#[test]
fn an_answer_after_the_time_is_over_is_none() {
    let mut w = world();
    let (_, ids) = w.run(
        "",
        &job("ship", "approval: { ask: 'Deploy?', timeout: 2d },"),
        NOW,
    );
    // The pass that ends the job comes a little later.
    let due = UnixMillis(NOW.0 + 2 * DAY_MS);
    assert_eq!(
        w.answer(w.admin, ids[0], true, due).unwrap(),
        Err(Denied::NotWaiting)
    );
    assert_eq!(
        w.answer(w.admin, ids[0], true, UnixMillis(due.0 - 1))
            .unwrap(),
        Ok(JobState::Queued)
    );
}

#[test]
fn a_job_before_it_that_runs_again_withdraws_the_question_and_an_old_answer_is_for_no_new_one() {
    let mut w = world();
    let (run, ids) = w.run(
        "",
        &(job("build", "") + &job("ship", "needs: [build], approval: { ask: 'Deploy?' },")),
        NOW,
    );
    w.pass(run, ids[0], NOW);
    assert_eq!(w.state(ids[1]), WAITS);
    assert!(!w.question(run, 1).asked_again);
    let first = w.asked(ids[1]).unwrap();
    let (tenant, member) = (w.tenant, w.member.user);
    w.tx(|tx| runs::rerun_job(tx, tenant, ids[0], member, NOW).unwrap());
    assert_eq!(
        w.state(ids[1]),
        (JobState::Blocked, Some(Standing::Unasked))
    );
    assert_eq!(w.open(w.admin), []);
    assert!(!approvals::any_due(&w.conn, UnixMillis(i64::MAX)).unwrap());
    assert_eq!(
        w.answer(w.admin, ids[1], true, NOW).unwrap(),
        Err(Denied::NotWaiting)
    );

    // Within the same millisecond it is still another question.
    w.pass(run, ids[0], NOW);
    assert_eq!(w.state(ids[1]), WAITS);
    assert!(w.question(run, 1).asked_again);
    for approve in [true, false] {
        assert_eq!(
            w.answer_to(w.admin, ids[1], first, approve, NOW).unwrap(),
            Err(Denied::AskedAgain)
        );
    }
    assert_eq!(w.state(ids[1]), WAITS);
    assert_eq!(
        w.answer(w.admin, ids[1], true, NOW).unwrap(),
        Ok(JobState::Queued)
    );
}

#[test]
fn an_account_linked_after_the_run_and_a_machine_behind_it_prove_nobody_a_stranger() {
    let mut w = world();
    let ask = job("ship", "approval: { ask: 'Deploy?', not_author: true },");
    let (run, ids) = w.run("", &ask, NOW);
    w.caused(run, "push", None, Some(7));
    let admin = w.admin.user;
    w.conn
        .execute(
            "INSERT INTO external_identities(provider, subject, user_id, created_ms)
             VALUES ('github', '8', ?1, 3)",
            [admin.as_bytes()],
        )
        .unwrap();
    assert_eq!(
        w.answer(w.admin, ids[0], true, NOW).unwrap(),
        Err(Denied::NotLinked)
    );

    let machine = UserId::new();
    w.conn
        .execute(
            "INSERT INTO users(id, display_name, kind, service_tenant_id, created_ms) VALUES (?1, 'bot', 1, ?2, 1)",
            params![machine.as_bytes(), w.tenant.as_bytes()],
        )
        .unwrap();
    let (run, ids) = w.run("", &ask, NOW);
    w.caused(run, "manual", Some(machine), None);
    assert_eq!(w.open(w.admin), []);
    assert_eq!(
        w.answer(w.admin, ids[0], true, NOW).unwrap(),
        Err(Denied::AuthorUnknown)
    );
    assert!(w.question(run, 0).author_unknown);

    // An App has an account of its own on GitHub, which nobody could link.
    let (tenant, repo) = (w.tenant, w.repo);
    let (run, ids) = w.run("", &ask, NOW);
    w.conn
        .execute(
            "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider, external_id, event, ref_name,
                old_sha, new_sha, state, received_ms, settled_ms, authentication, sender_id, sender_app)
             VALUES (?1, ?2, ?3, 'github', 'x', 'push', 'refs/heads/main', ?4, ?4, 2, 1, 1, 0, 9, 'renovate')",
            params![[9u8; 16], tenant.as_bytes(), repo.as_bytes(), SHA],
        )
        .unwrap();
    w.conn
        .execute(
            "INSERT INTO run_provenance(run_id, tenant_id, repo_id, trigger, pipeline_sha, pipeline_digest,
                created_ms, sender_id, delivery_id, provider)
             VALUES (?1, ?2, ?3, 'push', 'a', zeroblob(16), 9, 9, ?4, 'github')",
            params![run.as_bytes(), tenant.as_bytes(), repo.as_bytes(), [9u8; 16]],
        )
        .unwrap();
    assert_eq!(
        w.answer(w.admin, ids[0], true, NOW).unwrap(),
        Err(Denied::AuthorUnknown)
    );
}

#[test]
fn a_run_whose_question_was_refused_or_never_answered_is_not_green() {
    for (refuse, rest) in [
        (true, "may_fail: true,"),
        (false, "may_fail: true,"),
        (true, ""),
        (false, ""),
    ] {
        let label = format!("refuse={refuse} {rest}");
        let mut w = world();
        let ship = format!("{rest} approval: {{ ask: 'Deploy?', timeout: 1d }},");
        let (run, ids) = w.run(
            "",
            &(job("ship", &ship) + &job("last", "needs: [ship], if: always(),")),
            NOW,
        );
        let end = UnixMillis(NOW.0 + DAY_MS);
        if refuse {
            w.answer(w.admin, ids[0], false, NOW).unwrap().unwrap();
        } else {
            w.tx(|tx| approvals::sweep_due(tx, end).unwrap());
        }
        assert_eq!(w.state(ids[0]).0, CANCELED, "{label}");
        w.pass(run, ids[1], end);
        assert_eq!(
            status::run(&w.conn, w.tenant, run).unwrap().state,
            sentinel_core::RunState::Terminal(Outcome::Canceled),
            "{label}"
        );
    }
}
