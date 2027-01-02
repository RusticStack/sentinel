//! What the controller answers to the reads of the web interface, one example of each, kept in
//! `web/test/fixtures/answers.json` for the interface to hold its types and its fake controller to.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use super::*;

/// The file of `web/src/api`, its type, and the request. A name in braces stands for an identifier: here one of the
/// fixture, in the interface's test one of its fake world.
const READS: &[(&str, &str, &str)] = &[
    ("types", "Me", "/me"),
    ("types", "Tenants", "/tenants"),
    ("types", "Health", "/health"),
    ("types", "Grants", "/grants"),
    ("types", "SetupStatus", "/setup"),
    ("types", "SignInWays", "/sign-in"),
    ("types", "GithubApp", "/github/app"),
    ("types", "GithubApp", "/tenants/acme/github/app"),
    ("types", "Repositories", "/tenants/acme/repos"),
    ("types", "RunPage", "/runs?limit=50&include=jobs,failure"),
    (
        "types",
        "RunPage",
        "/tenants/acme/repos/{repository}/runs?limit=2",
    ),
    ("types", "Run", "/runs/{run}"),
    ("types", "Run", "/runs/{told_run}"),
    ("types", "Run", "/runs/{again}"),
    ("types", "RunSnapshot", "/runs/{run}/wait"),
    ("types", "Pipeline", "/runs/{run}/pipeline"),
    ("types", "Approvals", "/approvals"),
    ("types", "RunHistogram", "/runs/histogram?buckets=4"),
    (
        "types",
        "RepositoriesSummary",
        "/repositories/summary?limit=100",
    ),
    (
        "types",
        "RepositoriesBrief",
        "/repositories/summary?brief=true&order=standing",
    ),
    (
        "types",
        "RepositorySummary",
        "/repositories/{repository_id}",
    ),
    ("types", "Artifacts", "/runs/{run}/artifacts"),
    (
        "types",
        "ArtifactDetail",
        "/runs/{run}/artifacts/{artifact}",
    ),
    ("types", "Summaries", "/runs/{run}/summaries?format=html"),
    ("types", "AttemptSteps", "/attempts/{attempt}/steps"),
    ("types", "AttemptSteps", "/attempts/{live}/steps"),
    ("types", "AttemptCaches", "/attempts/{attempt}/summary"),
    ("types", "AttemptCaches", "/attempts/{live}/summary"),
    (
        "types",
        "Failure",
        "/attempts/{attempt}/failure?budget=6144&limit=10",
    ),
    ("types", "Failure", "/attempts/{offline}/failure"),
    ("types", "LogPage", "/attempts/{attempt}/logs?limit=3"),
    (
        "types",
        "LogPage",
        "/attempts/{attempt}/logs?line=9007199254740991&limit=1",
    ),
    (
        "types",
        "LogMatches",
        "/attempts/{attempt}/logs/search?q=e&limit=2",
    ),
    (
        "types",
        "LogOutline",
        "/attempts/{attempt}/logs/outline?points=16",
    ),
    ("types", "SourceExcerpt", "/attempts/{told}/source"),
    ("work", "Queue", "/queue?tenant=acme"),
    ("work", "Workers", "/workers?tenant=acme"),
    ("work", "WorkerJobs", "/workers/{worker}/jobs"),
    ("work", "Sync", "/tenants/acme/sync"),
    (
        "work",
        "Durations",
        "/tenants/acme/repos/{repository}/durations?runs=25",
    ),
    (
        "work",
        "Comparison",
        "/tenants/acme/repos/{repository}/compare?base={attempt}&head={attempt}",
    ),
    (
        "work",
        "FlakyTests",
        "/tenants/acme/repos/{repository}/flakes?days=14",
    ),
    (
        "work",
        "RepositoryMatches",
        "/tenants/acme/repos/{repository}/logs/search?q=e&limit=2",
    ),
    ("administration", "Organization", "/tenants/acme/settings"),
    ("administration", "Members", "/tenants/acme/members"),
    (
        "administration",
        "MemberAccess",
        "/tenants/acme/members/{member}/access",
    ),
    (
        "administration",
        "RepositoryGrants",
        "/tenants/acme/repos/{repository}/grants",
    ),
    ("administration", "Invitations", "/tenants/acme/invitations"),
    ("administration", "Secrets", "/tenants/acme/secrets"),
    (
        "administration",
        "Secrets",
        "/tenants/acme/secrets?repo={repository}",
    ),
    (
        "administration",
        "ActionsImports",
        "/tenants/acme/secrets/actions-imports?repo={repository}",
    ),
    (
        "administration",
        "AllowedRepositories",
        "/tenants/acme/secrets/{secret}/allow",
    ),
    (
        "administration",
        "SecretBindings",
        "/tenants/acme/secret-bindings?repo={repository}",
    ),
    ("administration", "Storage", "/tenants/acme/storage"),
    (
        "administration",
        "CleanupPreview",
        "/tenants/acme/storage/cleanups?kind=logs&older_than_days=1",
    ),
    ("administration", "RunnerMode", "/tenants/acme/runner-mode"),
    ("administration", "OrganizationAudit", "/tenants/acme/audit"),
    ("administration", "PlatformTenants", "/admin/tenants"),
    ("administration", "Applications", "/admin/registrations"),
    ("administration", "AdmissionPolicy", "/admin/policy"),
    ("administration", "Pools", "/admin/pools"),
    ("administration", "Hosts", "/admin/workers"),
    ("administration", "Enrollments", "/admin/worker-enrollments"),
    ("administration", "PlatformStorage", "/admin/storage"),
    ("administration", "StorageUsers", "/admin/storage/usage"),
    (
        "administration",
        "StorageOfRepositories",
        "/admin/storage/usage?tenant=acme",
    ),
    ("administration", "Backups", "/admin/backups"),
    ("administration", "Windows", "/admin/windows"),
    ("administration", "Updates", "/admin/updates"),
    ("administration", "PlatformAudit", "/admin/audit?limit=5"),
    ("administration", "ServiceLog", "/admin/service-log"),
    (
        "sources",
        "Source",
        "/tenants/acme/repos/{repository}/source",
    ),
    (
        "sources",
        "RepositoryBound",
        "/tenants/acme/repos/{repository}/bound",
    ),
    (
        "sources",
        "Deliveries",
        "/tenants/acme/repos/{repository}/deliveries?limit=5",
    ),
    (
        "sources",
        "OnlyOnGithub",
        "/tenants/acme/repos/{repository}/on-github",
    ),
];

/// What a type can say of a value: its fields and their kinds, not which text or number it is.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Shape {
    Plain(&'static str),
    List(BTreeSet<Shape>),
    Object(BTreeMap<String, Shape>),
}

fn shape(value: &Value) -> Shape {
    match value {
        Value::Null => Shape::Plain("null"),
        Value::Bool(_) => Shape::Plain("boolean"),
        Value::Number(_) => Shape::Plain("number"),
        Value::String(_) => Shape::Plain("string"),
        Value::Array(all) => Shape::List(all.iter().map(shape).collect()),
        Value::Object(all) => Shape::Object(
            all.iter()
                .map(|(key, value)| (key.clone(), shape(value)))
                .collect(),
        ),
    }
}

/// Keeps one entry of each shape in a list. One of plain values stays whole: its places may have a meaning each.
fn shorten(value: &mut Value) {
    match value {
        Value::Array(all) => {
            all.iter_mut().for_each(shorten);
            let mut seen = BTreeSet::new();
            all.retain(|each| !(each.is_object() || each.is_array()) || seen.insert(shape(each)));
        }
        Value::Object(all) => all.values_mut().for_each(shorten),
        _ => {}
    }
}

impl World {
    fn put(&self, path: &str, body: &Value, headers: &[(&str, &str)]) {
        let headers: Vec<_> = [("authorization", self.f.auth.as_str())]
            .into_iter()
            .chain(headers.iter().copied())
            .collect();
        let path = format!("/api/v1/tenants/acme/{path}");
        let (status, _, body) = call(&self.base, "PUT", &path, Some(body), &headers);
        assert!(status < 300, "{path}: {status} {body}");
    }

    /// Something in every list that the fixture leaves empty.
    fn furnish(&self) {
        for (at, path) in ["DEPLOY_TOKEN?repo=app", "NPM_TOKEN"].iter().enumerate() {
            let key = format!("furnish-{at}");
            self.put(
                &format!("secrets/{path}"),
                &json!("a value"),
                &[("if-match", "0"), ("idempotency-key", &key)],
            );
        }
        let dana = self.f.dana;
        self.put(
            &format!("repos/app/grants/{dana}"),
            &json!({"access": ["read", "run", "secrets"]}),
            &[],
        );
        self.put("secrets/NPM_TOKEN/allow?repo=app", &json!({}), &[]);
        self.put(
            "secret-bindings/DEPLOY_TOKEN?repo=app&job=beta",
            &json!({}),
            &[],
        );
        let invited = self.post(
            &self.f.auth,
            "/tenants/acme/invitations",
            &json!({"email": "new@example.invalid", "role": "reader"}),
        );
        assert!(invited.0 < 300, "{}", invited.1);
        let (tenant, app, web, run) = (self.f.acme, self.f.app, self.f.web, self.f.stuck_run);
        let shown = self.f.diamond;
        self.f
            .store
            .writer()
            .write(move |tx| {
                let now = UnixMillis::now().0;
                tx.execute(
                    "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider, external_id,
                        event, ref_name, old_sha, new_sha, state, received_ms)
                     VALUES (?1, ?2, ?3, 'generic', 'one', 'ref_update', 'refs/heads/main', ?4, ?5, 0, ?6)",
                    (
                        sentinel_core::DeliveryId::new().as_bytes(),
                        tenant.as_bytes(),
                        app.as_bytes(),
                        "a".repeat(40),
                        "b".repeat(40),
                        now,
                    ),
                )?;
                tx.execute(
                    "INSERT INTO check_publications(id, tenant_id, repo_id, run_id, scope, name, head_sha,
                        external_id, status, title, summary, seq, state, reason, created_ms, updated_ms,
                        settled_ms)
                     VALUES (?1, ?2, ?3, ?4, 'aggregate', 'sentinel', ?5, 'ext', 'in_progress', 't', 's',
                        1, 2, 'the App may not write checks', ?6, ?6, ?6)",
                    (
                        &[100u8; 16],
                        tenant.as_bytes(),
                        web.as_bytes(),
                        run.as_bytes(),
                        "1".repeat(40),
                        now,
                    ),
                )?;
                tx.execute(
                    "INSERT INTO github_checks(tenant_id, repo_id, head_sha, suite_id, name, check_id, app,
                        status, conclusion, started_ms, completed_ms, url, seen_ms)
                     SELECT r.tenant_id, r.repo_id, COALESCE(p.head_sha, r.source_sha), 1, 'windows', 2,
                        'GitHub Actions', 'completed', 'success', ?2 - 60000, ?2,
                        'https://github.com/account/widget/actions/runs/1/job/2', ?2
                     FROM runs r LEFT JOIN run_provenance p ON p.run_id = r.id WHERE r.id = ?1",
                    (shown.as_bytes(), now),
                )?;
                for delivered in [false, true] {
                    tx.execute(
                        "INSERT INTO actions_imports(id, tenant_id, repo_id, forge_repo_id, audience, branch, commit_sha, names,
                            environment, runner, replaces, binds, opened_by, opened_ms, expires_ms, delivered_ms,
                            forge_run_id, forge_run_attempt, outcome)
                         SELECT ?1, ?2, ?3, 74, hex(?1), 'sentinel-import-0123456789abcdef', iif(?4, ?7, NULL), '[\"A\"]',
                            iif(?4, 'production', NULL), iif(?4, 'self-hosted', NULL), 0, 1, ?5, ?6, ?6 + 3600000,
                            iif(?4, ?6, NULL), iif(?4, 9001, NULL), iif(?4, 1, NULL),
                            iif(?4, '[[\"A\",\"stored\"]]', NULL)",
                        (
                            sentinel_core::ActionsImportId::new().as_bytes(),
                            tenant.as_bytes(),
                            app.as_bytes(),
                            delivered,
                            dana.as_bytes(),
                            now,
                            "1".repeat(40),
                        ),
                    )?;
                }
                tx.execute(
                    "INSERT INTO operation_audit(tenant_id, seq, at_ms, action, target, actor_user_id, via, details)
                     SELECT ?1, COALESCE(MAX(seq), 0) + 1, ?2, 8, ?3, ?4, 4, ?5
                     FROM operation_audit WHERE tenant_id = ?1",
                    (
                        tenant.as_bytes(),
                        now,
                        sentinel_core::ActionsImportId::new().as_bytes(),
                        dana.as_bytes(),
                        r#"{"names":["A"],"repository":"app","run":"9001"}"#,
                    ),
                )?;
                tx.execute(
                    "INSERT INTO windows_key(id, edition, sealed, tail, set_by, set_ms)
                     VALUES (1, 'ServerDatacenter', x'00', 'EEE12', ?1, ?2)",
                    (dana.as_bytes(), now),
                )?;
                tx.execute(
                    "INSERT INTO windows_images(worker_id, image, said_ms)
                     SELECT id, ?1, ?2 FROM workers WHERE revoked_ms IS NULL ORDER BY name LIMIT 1",
                    (
                        serde_json::json!({
                            "name": "server",
                            "id": "sha256:1",
                            "licence": { "trial": { "ends_ms": now + 90 * 86_400_000 } },
                            "refusal": null,
                            "activating": false,
                            "failed": null,
                        })
                        .to_string(),
                        now,
                    ),
                )?;
                let version = |text: &str| text.parse::<sentinel_protocol::update::Version>().unwrap();
                let found = sentinel_store::updates::Found {
                    version: version("99.0.0"),
                    date: "2027-01-31".into(),
                    notes: "Faster.".into(),
                    published_ms: Some(now),
                    page: Some("https://github.com/account/widget/releases/tag/v99.0.0".into()),
                };
                let newest = sentinel_store::updates::Look::Newest(Some(found), None);
                sentinel_store::updates::looked(tx, newest, UnixMillis(now))?;
                let status = |request, phase| sentinel_protocol::update::Status {
                    request,
                    version: version("98.0.0"),
                    phase,
                    started_ms: now,
                    at_ms: now,
                    message: "the service did not start".into(),
                    avoid: None,
                };
                let failed = status(None, sentinel_protocol::update::Phase::Failed);
                sentinel_store::updates::said(tx, &failed)?;
                let who = sentinel_store::updates::Wants::Somebody(
                    sentinel_store::registration::Authority::HostLocal,
                );
                let (wanted, runs) = (version("99.0.0"), version("1.0.0"));
                sentinel_store::updates::ask(tx, who, &wanted, &runs, UnixMillis(now))?;
                sentinel_store::cleanup::request(
                    tx,
                    &sentinel_store::registration::Authority::HostLocal,
                    sentinel_store::cleanup::Asker {
                        user: None,
                        platform: true,
                    },
                    &sentinel_store::cleanup::Scope {
                        tenant,
                        repo: Some(web),
                        kind: sentinel_store::cleanup::Kind::Logs,
                        before: UnixMillis(now - 2 * 86_400_000),
                    },
                    UnixMillis(now),
                )?;
                tx.execute(
                    "INSERT INTO github_commits(tenant_id, repo_id, pull, head_sha, ref_name, subject, author, at_ms)
                     VALUES (?1, ?2, 7, ?3, 'signing', 'Sign the build', 'dana', ?4)",
                    (tenant.as_bytes(), app.as_bytes(), "e".repeat(40), now),
                )?;
                tx.execute(
                    "INSERT INTO github_checks(tenant_id, repo_id, head_sha, suite_id, name, check_id, app,
                        status, conclusion, started_ms, completed_ms, url, seen_ms)
                     VALUES (?1, ?2, ?3, 1, 'macos', 3, 'GitHub Actions', 'completed', 'success', ?4 - 60000, ?4,
                        'https://github.com/account/widget/actions/runs/1/job/3', ?4)",
                    (tenant.as_bytes(), app.as_bytes(), "e".repeat(40), now),
                )?;
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn the_web_interface_is_tested_with_answers_of_this_shape() {
    let w = World::new();
    w.f.seed_artifacts();
    w.f.seed_summary();
    w.furnish();
    w.forge
        .files
        .lock()
        .unwrap()
        .insert("src/retry.rs".into(), "a line\n".repeat(60).into_bytes());
    let told = w.failed(
        &[(Stream::Stdout, CARGO.as_bytes())],
        StepOutcome::Failed { code: 101 },
    );
    let (run, ids) = w.run(w.f.app, &["fetch"]);
    let offline = w.lease(run, ids[0]);
    let frames = w.write(
        &offline,
        &[(
            Stream::Stderr,
            b"curl: (6) Could not resolve host: example.com\n",
        )],
    );
    w.end_with(
        &offline,
        frames,
        StepOutcome::Failed { code: 6 },
        Some(false),
        "",
    );
    for run in [told.run, offline.run, w.f.diamond] {
        w.explained(run);
    }
    let (again, ids) = w.run(w.f.app, &["fetch"]);
    w.end(&w.lease(again, ids[0]), 0, StepOutcome::Failed { code: 1 });
    let rerun = w.post(
        &w.f.auth,
        &format!("/runs/{again}/rerun"),
        &json!({ "jobs": "failed" }),
    );
    assert_eq!(rerun.0, 200, "{}", rerun.1);
    let artifacts = w.read(&format!("/runs/{}/artifacts", w.f.diamond));
    let names = [
        ("{run}", w.f.diamond.to_string()),
        ("{attempt}", w.f.attempts["beta"].0.to_string()),
        ("{live}", w.f.live.2.to_string()),
        ("{told_run}", told.run.to_string()),
        ("{again}", again.to_string()),
        ("{told}", told.id.to_string()),
        ("{offline}", offline.id.to_string()),
        (
            "{artifact}",
            artifacts["artifacts"][0]["id"].as_str().unwrap().to_owned(),
        ),
        ("{worker}", w.f.worker.to_string()),
        ("{member}", w.f.dana.to_string()),
        ("{repository}", "app".to_owned()),
        ("{repository_id}", w.f.app.to_string()),
        ("{secret}", "NPM_TOKEN".to_owned()),
    ];

    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/test/fixtures/answers.json");
    let kept: Vec<Value> = std::fs::read(&file)
        .ok()
        .map_or_default(|bytes| serde_json::from_slice(&bytes).unwrap());
    let mut changed = Vec::new();
    let now: Vec<Value> = READS
        .iter()
        .map(|&(module, name, request)| {
            let path = names.iter().fold(request.to_owned(), |path, (name, id)| {
                path.replace(name, id)
            });
            let mut answer = w.read(&path);
            shorten(&mut answer);
            let entry =
                json!({ "module": module, "type": name, "request": request, "answer": answer });
            // An entry whose shape is the same stays, so that a new file differs only where the controller does.
            let same = kept.iter().find(|old| {
                ["module", "type", "request"]
                    .iter()
                    .all(|key| old[key] == entry[key])
                    && shape(&old["answer"]) == shape(&entry["answer"])
            });
            same.cloned().unwrap_or_else(|| {
                changed.push(request);
                entry
            })
        })
        .collect();
    if std::env::var_os("SENTINEL_WRITE_ANSWERS").is_some() {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, serde_json::to_string_pretty(&now).unwrap() + "\n").unwrap();
        return;
    }
    assert!(
        changed.is_empty() && kept.len() == now.len(),
        "web/test/fixtures/answers.json is out of date for {changed:?}; docs/development.md says how to renew it"
    );
}
