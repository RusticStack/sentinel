#[path = "support/cold.rs"]
mod cold;

#[path = "support/web_fixture.rs"]
mod fixture;

use fixture::{Fixture, PASSWORD, call};
use serde_json::{Value, json};

fn get(f: &Fixture, path: &str, auth: &str) -> (u16, Value) {
    let (status, _, body) = call(&f.base, "GET", path, None, &[("authorization", auth)]);
    (status, body)
}

fn send(f: &Fixture, method: &str, path: &str, body: Value, auth: &str) -> (u16, Value) {
    let (status, _, body) = call(
        &f.base,
        method,
        path,
        Some(&body),
        &[("authorization", auth)],
    );
    (status, body)
}

fn ids(body: &Value) -> Vec<String> {
    body["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_owned())
        .collect()
}

fn session(f: &Fixture, username: &str) -> (String, String) {
    let (status, headers, body) = call(
        &f.base,
        "POST",
        "/api/v1/login",
        Some(&json!({ "username": username, "password": PASSWORD })),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    let cookie = headers
        .iter()
        .find(|(n, _)| n == "set-cookie")
        .map(|(_, v)| v.split(';').next().unwrap().to_owned())
        .unwrap();
    (cookie, body["csrf"].as_str().unwrap().to_owned())
}

fn with_session(
    f: &Fixture,
    method: &str,
    path: &str,
    body: Option<Value>,
    session: &(String, String),
) -> (u16, Value) {
    let (status, _, body) = call(
        &f.base,
        method,
        path,
        body.as_ref(),
        &[("cookie", &session.0), ("x-sentinel-csrf", &session.1)],
    );
    (status, body)
}

#[test]
fn health_says_whether_github_sign_in_is_offered() {
    let f = Fixture::new(1);
    let (status, _, body) = call(&f.base, "GET", "/api/v1/health", None, &[]);
    assert_eq!(
        (status, body),
        (200, json!({ "ok": true, "github_sign_in": false }))
    );
}

#[test]
fn run_lists_filter_by_ref_pull_request_and_commit_prefix() {
    let f = Fixture::new(1);
    let runs = "/api/v1/tenants/acme/repos/app/runs";
    let (status, all) = get(&f, runs, &f.auth);
    assert_eq!(status, 200);
    assert_eq!(all["runs"].as_array().unwrap().len(), 4);
    let pr = all["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == f.pr_run.to_string())
        .unwrap();
    assert_eq!(
        (
            pr["trigger"].as_str(),
            pr["ref"].as_str(),
            pr["pr"].as_u64()
        ),
        (Some("pull_request"), Some("refs/heads/main"), Some(42))
    );

    let (_, main) = get(&f, &format!("{runs}?ref=main"), &f.auth);
    let main = ids(&main);
    assert_eq!(main.len(), 3);
    assert!(!main.contains(&f.push_run.to_string()));
    let (_, feature) = get(&f, &format!("{runs}?ref=refs%2Fheads%2Ffeature-x"), &f.auth);
    assert_eq!(ids(&feature), vec![f.push_run.to_string()]);
    let (_, by_pr) = get(&f, &format!("{runs}?pr=42"), &f.auth);
    assert_eq!(ids(&by_pr), vec![f.pr_run.to_string()]);
    let (_, by_sha) = get(&f, &format!("{runs}?sha=3333333"), &f.auth);
    assert_eq!(ids(&by_sha), vec![f.pr_run.to_string()]);
    let (_, none) = get(&f, &format!("{runs}?sha=abcdef0"), &f.auth);
    assert!(ids(&none).is_empty());

    let mut seen = Vec::new();
    let mut next: Option<String> = None;
    loop {
        let path = match &next {
            Some(after) => format!("{runs}?ref=main&limit=1&after={after}"),
            None => format!("{runs}?ref=main&limit=1"),
        };
        let (status, page) = get(&f, &path, &f.auth);
        assert_eq!(status, 200, "{page}");
        seen.extend(ids(&page));
        next = page["next"].as_str().map(str::to_owned);
        if next.is_none() {
            break;
        }
    }
    assert_eq!(seen, main);

    for bad in [
        "sha=333",
        "sha=zzzzzzz",
        "pr=0",
        "ref=main&pr=42",
        "pr=1&pr=2",
        "before=1",
    ] {
        let (status, body) = get(&f, &format!("{runs}?{bad}"), &f.auth);
        assert_eq!(
            (status, body["code"].as_str()),
            (400, Some("invalid_request")),
            "{bad}"
        );
    }
    let (status, _) = get(
        &f,
        "/api/v1/tenants/beta/repos/site/runs?pr=42",
        &f.member(f.dana),
    );
    assert_eq!(status, 404);
}

#[test]
fn a_caller_lists_its_own_tenants_and_a_narrowed_credential_only_its_one() {
    let f = Fixture::new(1);
    let (status, body) = get(&f, "/api/v1/tenants", &f.auth);
    assert_eq!(status, 200);
    assert_eq!(
        body["tenants"],
        json!([
            { "slug": "acme", "role": "admin", "kind": "organization", "membership": "app" },
            { "slug": "beta", "role": "admin", "kind": "organization", "membership": "app" }
        ])
    );
    assert_eq!(body["super_admin"], true);
    let dana = f.member(f.dana);
    let (_, body) = get(&f, "/api/v1/tenants", &dana);
    assert_eq!(
        body["tenants"],
        json!([{ "slug": "acme", "role": "operator", "kind": "organization", "membership": "app" }])
    );
    let (_, me) = get(&f, "/api/v1/me", &dana);
    assert_eq!(
        (me["stepped_up"].as_bool(), me["mfa"].as_bool()),
        (Some(false), Some(false))
    );
}

#[test]
fn attempt_steps_report_measured_phases_and_leave_the_unmeasured_out() {
    let f = Fixture::new(1);
    let (beta, _) = f.attempts["beta"];
    let (status, body) = get(&f, &format!("/api/v1/attempts/{beta}/steps"), &f.auth);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["present"], true);
    let steps = body["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 3);
    assert_eq!(
        (
            steps[1]["id"].as_str(),
            steps[1]["outcome"].as_str(),
            steps[1]["exit_code"].as_i64()
        ),
        (Some("unit"), Some("failed"), Some(1))
    );
    assert_eq!(steps[1]["duration_ns"], 4_000_000_000_u64);
    assert!(steps[0].get("exit_code").is_none());
    let timings = body["timings_ns"].as_object().unwrap();
    assert!(timings.contains_key("checkout") && timings.contains_key("steps"));
    assert!(
        !timings.contains_key("image_pull"),
        "never measured, never zero"
    );
    let (status, body) = get(&f, &format!("/api/v1/attempts/{}/steps", f.live.2), &f.auth);
    assert_eq!((status, body["present"].as_bool()), (200, Some(false)));
    let (_, page) = get(&f, &format!("/api/v1/attempts/{beta}/logs?step=0"), &f.auth);
    assert_eq!(page["step_done"], true);
    assert!(
        page["next"].is_string(),
        "a live page names its cursor: {page}"
    );
    let (_, page) = get(
        &f,
        &format!("/api/v1/attempts/{}/logs?step=0", f.live.2),
        &f.auth,
    );
    assert_eq!(page["step_done"], false);
}

#[test]
fn workers_report_capacity_reservations_labels_and_drain() {
    let f = Fixture::new(1);
    let (status, body) = get(&f, "/api/v1/workers?tenant=acme", &f.auth);
    assert_eq!(status, 200, "{body}");
    let worker = &body["pools"][0]["workers"][0];
    assert_eq!(worker["name"], "builder-1");
    assert_eq!(
        worker["capacity"],
        json!({ "cpu_millis": 8000, "memory_bytes": 16_u64 << 30, "disk_bytes": 100_u64 << 30 })
    );
    assert_eq!(worker["held_attempts"], 1);
    let held_cpu = worker["held"]["cpu_millis"].as_i64().unwrap();
    assert_eq!(
        worker["free"]["cpu_millis"].as_i64().unwrap(),
        8000 - held_cpu
    );
    assert_eq!(worker["labels"], json!(["linux", "ssd"]));
    assert_eq!(worker["cache_bytes"], 5_u64 << 30);
    assert_eq!(worker["host_workers"], 1);
    assert_eq!(worker["draining"], false);
    assert!(worker.get("draining_since_ms").is_none());

    let id = worker["id"].as_str().unwrap().to_owned();
    let (status, _) = send(
        &f,
        "POST",
        &format!("/api/v1/workers/{id}/drain"),
        json!({}),
        &f.auth,
    );
    assert_eq!(status, 200);
    let (_, body) = get(&f, "/api/v1/workers?tenant=acme", &f.auth);
    let worker = &body["pools"][0]["workers"][0];
    assert_eq!(worker["draining"], true);
    assert!(worker["draining_since_ms"].as_i64().is_some());
    let dana = f.member(f.dana);
    let (status, _) = get(&f, "/api/v1/workers?tenant=acme", &dana);
    assert_eq!(status, 200);
    let (status, _) = send(
        &f,
        "POST",
        &format!("/api/v1/workers/{id}/undrain"),
        json!({}),
        &dana,
    );
    assert_eq!(status, 403);
}

#[test]
fn a_worker_without_disk_says_so_and_is_counted() {
    let f = Fixture::new(1);
    f.store
        .writer()
        .write(|tx| {
            tx.execute("UPDATE workers SET disk_bytes = 0", [])?;
            Ok(())
        })
        .unwrap();
    let (_, profile) = get(&f, "/api/v1/workers?tenant=acme", &f.auth);
    let profile = &profile["pools"][0]["workers"][0];
    assert_eq!(profile["capacity"]["disk_bytes"], 0);
    assert_eq!(profile["free"]["disk_bytes"], 0);
    let (_, _, metrics) = call(
        &f.base,
        "GET",
        "/metrics",
        None,
        &[("authorization", &f.auth)],
    );
    assert!(
        metrics
            .as_str()
            .unwrap()
            .contains("sentinel_workers{state=\"no_disk\"} 1")
    );
}

#[test]
fn sync_reports_pending_check_lag_per_repository() {
    let f = Fixture::new(1);
    let (status, body) = get(&f, "/api/v1/tenants/acme/sync", &f.auth);
    assert_eq!(status, 200, "{body}");
    let repos = body["repos"].as_array().unwrap();
    let app = repos.iter().find(|r| r["name"] == "app").unwrap();
    assert_eq!(app["pending"], 1);
    let lag = body["now_ms"].as_i64().unwrap() - app["oldest_pending_ms"].as_i64().unwrap();
    assert!(lag >= 120_000, "{lag}");
    let web = repos.iter().find(|r| r["name"] == "web").unwrap();
    assert_eq!(
        (web["pending"].as_u64(), web["oldest_pending_ms"].as_i64()),
        (Some(0), None)
    );
    assert_eq!(body["refusals"], json!([]));

    // A dozen refusals in the reader's repositories, one older than a day.
    let job = *f.jobs.values().next().unwrap();
    let (tenant, app, web, run, stuck) = (f.acme, f.app, f.web, f.diamond, f.stuck_run);
    let now = body["now_ms"].as_i64().unwrap();
    f.store
        .writer()
        .write(move |tx| {
            for n in 0..12i64 {
                let (repo, run, scope) = match n {
                    0 => (app, run, job.to_string()),
                    1 => (web, stuck, "aggregate".to_owned()),
                    _ => (web, stuck, format!("check-{n}")),
                };
                let at = now - n * 1_000 - if n == 3 { 25 * 60 * 60 * 1000 } else { 0 };
                tx.execute(
                    "INSERT INTO check_publications(id, tenant_id, repo_id, run_id, scope, name, head_sha,
                        external_id, status, title, summary, seq, state, reason, created_ms, updated_ms,
                        settled_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'sentinel / ' || ?6, ?7, 'ext', 'in_progress', 't', 's',
                        1, 2, 'reason ' || ?6, ?8, ?8, ?8)",
                    (
                        [100 + n as u8; 16],
                        tenant.as_bytes(),
                        repo.as_bytes(),
                        run.as_bytes(),
                        scope,
                        n,
                        "1".repeat(40),
                        at,
                    ),
                )?;
            }
            Ok(())
        })
        .unwrap();
    let (_, body) = get(&f, "/api/v1/tenants/acme/sync", &f.auth);
    let refusals = body["refusals"].as_array().unwrap();
    let reasons: Vec<&str> = refusals
        .iter()
        .map(|r| r["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        [0, 1, 2, 4, 5, 6, 7, 8, 9, 10].map(|n| format!("reason {n}")),
        "the newest ten of a day"
    );
    assert_eq!(
        refusals[0],
        json!({
            "repository": { "id": f.app.to_string(), "name": "app" },
            "run": f.diamond.to_string(),
            "job": job.to_string(),
            "check": "sentinel / 0",
            "reason": "reason 0",
            "at_ms": now,
        })
    );
    assert_eq!(
        refusals[1]["job"],
        Value::Null,
        "the check of the whole run"
    );

    let stranger = f.member(f.dana);
    let (status, _) = get(&f, "/api/v1/tenants/beta/sync", &stranger);
    assert_eq!(status, 404);
}

#[test]
fn tenant_members_are_administered_and_the_last_admin_keeps_the_role() {
    let f = Fixture::new(1);
    let members = "/api/v1/tenants/acme/members";
    let (status, body) = get(&f, members, &f.auth);
    assert_eq!(status, 200, "{body}");
    let listed: Vec<(String, String)> = body["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["username"].as_str().unwrap().to_owned(),
                m["role"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(listed.len(), 3);
    assert!(listed.contains(&("root".into(), "admin".into())));
    assert!(listed.contains(&("dana".into(), "operator".into())));
    let dana = f.member(f.dana);
    let (status, _) = get(&f, members, &dana);
    assert_eq!(status, 403);
    let (status, _) = send(
        &f,
        "PUT",
        &format!("{members}/rui"),
        json!({ "role": "admin" }),
        &dana,
    );
    assert_eq!(status, 403);

    let (status, body) = send(
        &f,
        "PUT",
        &format!("{members}/rui"),
        json!({ "role": "operator" }),
        &f.auth,
    );
    assert_eq!((status, body["role"].as_str()), (200, Some("operator")));
    let (status, _) = send(
        &f,
        "PUT",
        &format!("{members}/nobody"),
        json!({ "role": "reader" }),
        &f.auth,
    );
    assert_eq!(status, 404);
    let (status, _) = send(
        &f,
        "PUT",
        &format!("{members}/rui"),
        json!({ "role": "owner" }),
        &f.auth,
    );
    assert_eq!(status, 400);

    let root = f.root.to_string();
    let (status, body) = send(
        &f,
        "PUT",
        &format!("{members}/{root}"),
        json!({ "role": "reader" }),
        &f.auth,
    );
    assert_eq!((status, body["code"].as_str()), (409, Some("conflict")));
    let (status, _) = send(
        &f,
        "DELETE",
        &format!("{members}/{root}"),
        json!({}),
        &f.auth,
    );
    assert_eq!(status, 409);
    let promote = Some(json!({ "role": "admin" }));
    let path = format!("{members}/dana");
    let (status, body) = send(&f, "PUT", &path, promote.clone().unwrap(), &f.auth);
    assert_eq!(
        (status, body["details"]["step_up"].as_bool()),
        (403, Some(true)),
        "a bearer credential makes no administrator: {body}"
    );
    let admin = session(&f, "root");
    cold::forget_proof(&f.store, &admin.0);
    let (status, _) = with_session(&f, "PUT", &path, promote.clone(), &admin);
    assert_eq!(status, 403);
    let (status, _) = with_session(
        &f,
        "POST",
        "/api/v1/step-up",
        Some(json!({ "method": "password", "code": PASSWORD })),
        &admin,
    );
    assert_eq!(status, 200);
    let (status, body) = with_session(&f, "PUT", &path, promote, &admin);
    assert_eq!(status, 200, "{body}");
    let (status, _) = send(
        &f,
        "PUT",
        &format!("{members}/{root}"),
        json!({ "role": "operator" }),
        &f.auth,
    );
    assert_eq!(
        status, 200,
        "a super admin still administers the tenant it no longer admins"
    );
    let rui = f.member(f.rui);
    assert_eq!(get(&f, "/api/v1/tenants/acme/repos", &rui).0, 200);
    let path = format!("{members}/rui");
    let (status, body) = send(&f, "DELETE", &path, json!({}), &f.auth);
    assert_eq!(
        (status, body["details"]["step_up"].as_bool()),
        (403, Some(true)),
        "a platform administrator who is no member proves it to remove one: {body}"
    );
    let (status, _) = with_session(&f, "DELETE", &path, Some(json!({})), &admin);
    assert_eq!(status, 400, "and says why");
    let (status, _) = with_session(
        &f,
        "DELETE",
        &path,
        Some(json!({ "reason": "left the team" })),
        &admin,
    );
    assert_eq!(status, 200);
    assert_eq!(get(&f, "/api/v1/tenants/acme/repos", &rui).0, 404);
}

#[test]
fn platform_administration_needs_the_platform_and_privileged_changes_a_step_up() {
    let f = Fixture::new(1);
    let dana = f.member(f.dana);
    for path in [
        "/api/v1/admin/tenants",
        "/api/v1/admin/registrations",
        "/api/v1/admin/pools",
        "/api/v1/admin/audit",
        "/api/v1/admin/service-log",
        "/api/v1/admin/policy",
    ] {
        assert_eq!(get(&f, path, &dana).0, 403, "{path}");
    }
    let (status, body) = get(&f, "/api/v1/admin/tenants", &f.auth);
    assert_eq!(status, 200, "{body}");
    let slugs: Vec<&str> = body["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["slug"].as_str().unwrap())
        .collect();
    assert_eq!(slugs, ["acme", "beta"]);
    assert_eq!(body["tenants"][0]["members"], 3);

    let (status, body) = send(
        &f,
        "PUT",
        "/api/v1/admin/tenants/beta/quota",
        json!({ "bytes": 1_u64 << 30 }),
        &f.auth,
    );
    assert_eq!(
        (
            status,
            body["quota_bytes"].as_u64(),
            body["quota_set"].as_bool()
        ),
        (200, Some(1 << 30), Some(true))
    );
    let (status, body) = send(
        &f,
        "DELETE",
        "/api/v1/admin/tenants/beta/quota",
        json!({}),
        &f.auth,
    );
    assert_eq!((status, body["quota_set"].as_bool()), (200, Some(false)));

    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/admin/tenants/beta/suspend",
        json!({}),
        &f.auth,
    );
    assert_eq!(
        (status, body["details"]["step_up"].as_bool()),
        (403, Some(true)),
        "{body}"
    );
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/step-up",
        json!({ "method": "password", "code": PASSWORD }),
        &f.auth,
    );
    assert_eq!(status, 400, "{body}");

    let root = session(&f, "root");
    let (status, body) = with_session(
        &f,
        "POST",
        "/api/v1/admin/tenants/beta/suspend",
        Some(json!({ "proof": { "confirm": "beta", "password": PASSWORD } })),
        &root,
    );
    assert_eq!(
        (status, body["active"].as_bool()),
        (200, Some(false)),
        "{body}"
    );
    let (_, body) = get(&f, "/api/v1/admin/tenants", &f.auth);
    assert_eq!(body["tenants"][1]["active"], false);
    cold::forget_proof(&f.store, &root.0);
    let (status, body) = with_session(
        &f,
        "POST",
        "/api/v1/admin/tenants/beta/reactivate",
        Some(json!({})),
        &root,
    );
    assert_eq!(
        (status, body["details"]["step_up"].as_bool()),
        (403, Some(true))
    );
    let (status, _) = with_session(
        &f,
        "POST",
        "/api/v1/step-up",
        Some(json!({ "method": "password", "code": "wrong" })),
        &root,
    );
    assert_eq!(status, 403);
    let (status, body) = with_session(
        &f,
        "POST",
        "/api/v1/step-up",
        Some(json!({ "method": "password", "code": PASSWORD })),
        &root,
    );
    assert_eq!(status, 200, "{body}");
    let (_, me) = with_session(&f, "GET", "/api/v1/me", None, &root);
    assert_eq!(me["stepped_up"], true);
    let (status, _) = with_session(
        &f,
        "POST",
        "/api/v1/admin/tenants/beta/reactivate",
        Some(json!({})),
        &root,
    );
    assert_eq!(status, 200);

    let (status, policy) = get(&f, "/api/v1/admin/policy", &f.auth);
    assert_eq!(
        (status, policy["registration"].as_str()),
        (200, Some("approval_required"))
    );
    let closed = json!({ "registration": "closed", "installation_binding": "super_admin_only" });
    assert_eq!(
        send(&f, "PUT", "/api/v1/admin/policy", closed.clone(), &f.auth).0,
        403
    );
    let (status, body) = with_session(&f, "PUT", "/api/v1/admin/policy", Some(closed), &root);
    assert_eq!(
        (status, body["registration"].as_str()),
        (200, Some("closed"))
    );

    let settings = "/api/v1/admin/settings";
    let (status, before) = get(&f, settings, &f.auth);
    assert_eq!(status, 200, "{before}");
    assert_eq!(before["settings"], before["defaults"]);
    let change = json!({
        "placement_order": "priority",
        "storage": { "tenant_quota_bytes": 4096 },
    });
    assert_eq!(send(&f, "PATCH", settings, change.clone(), &f.auth).0, 403);
    let (status, body) = with_session(&f, "PATCH", settings, Some(change), &root);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["settings"]["placement_order"], "priority");
    assert_eq!(body["settings"]["storage"]["tenant_quota_bytes"], 4096);
    assert_eq!(
        body["sized"], before["sized"],
        "what an empty field means does not follow what is stated"
    );
    // In force without a restart.
    let (_, storage) = get(&f, "/api/v1/admin/storage", &f.auth);
    assert_eq!(storage["tenant_quota_bytes"], 4096);
    let (_, placement) = get(&f, "/api/v1/admin/placement", &f.auth);
    assert_eq!(placement["order"], "priority", "{placement}");
    let wrong = json!({ "backup": { "keep": 0 } });
    let (status, body) = with_session(&f, "PATCH", settings, Some(wrong), &root);
    assert_eq!(status, 400);
    assert!(
        body["message"].as_str().unwrap().contains("backup.keep"),
        "{body}"
    );
    let (_, after) = get(&f, settings, &f.auth);
    assert_eq!(after["settings"]["backup"], before["settings"]["backup"]);

    let (_, body) = get(&f, "/api/v1/admin/registrations", &f.auth);
    assert_eq!(body["pending"][0]["user"], f.pat.to_string());
    let (status, _) = send(
        &f,
        "POST",
        &format!("/api/v1/admin/registrations/{}/approve", f.pat),
        json!({}),
        &f.auth,
    );
    assert_eq!(status, 200);
    let (_, body) = get(&f, "/api/v1/admin/registrations", &f.auth);
    assert!(body["pending"].as_array().unwrap().is_empty());

    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/admin/tenants",
        json!({ "slug": "gamma" }),
        &f.auth,
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(
        send(
            &f,
            "POST",
            "/api/v1/admin/tenants",
            json!({ "slug": "gamma" }),
            &f.auth
        )
        .0,
        409
    );
    assert_eq!(
        send(
            &f,
            "POST",
            "/api/v1/admin/tenants",
            json!({ "slug": "Bad Slug" }),
            &f.auth
        )
        .0,
        400
    );
    let (status, pool) = send(
        &f,
        "POST",
        "/api/v1/admin/pools",
        json!({ "name": "shared-arm", "kind": "shared" }),
        &f.auth,
    );
    assert_eq!(status, 201, "{pool}");
    let pool = pool["id"].as_str().unwrap();
    let bound = format!("/api/v1/admin/pools/{pool}/bound");
    for wrong in [0, 101] {
        let refused = send(&f, "PUT", &bound, json!({ "percent": wrong }), &f.auth);
        assert_eq!(refused.0, 400, "{}", refused.1);
    }
    let half = json!({ "percent": 50 });
    assert_eq!(send(&f, "PUT", &bound, half, &f.auth).0, 200);
    assert_eq!(
        send(
            &f,
            "PUT",
            &format!("/api/v1/admin/pools/{pool}/grants/beta"),
            json!({}),
            &f.auth
        )
        .0,
        200
    );
    let (_, pools) = get(&f, "/api/v1/admin/pools", &f.auth);
    let listed = pools["pools"].as_array().unwrap();
    let builders = listed.iter().find(|p| p["name"] == "builders").unwrap();
    assert_eq!(
        (builders["owner"].as_str(), builders["workers"].as_u64()),
        (Some("acme"), Some(1))
    );
    let shared = listed.iter().find(|p| p["name"] == "shared-arm").unwrap();
    assert_eq!(shared["grants"], json!(["beta"]));
    assert_eq!(shared["hold_percent"], 50);
    assert_eq!(builders["hold_percent"], 67);
    assert_eq!(shared["shares"], json!({}));
    let share =
        json!({ "cpu_millis": 4000, "memory_bytes": 8i64 << 30, "disk_bytes": 20i64 << 30 });
    let path = format!("/api/v1/admin/pools/{pool}/grants/beta");
    assert_eq!(send(&f, "PUT", &path, share.clone(), &f.auth).0, 200);
    let half = json!({ "cpu_millis": 4000 });
    assert_eq!(send(&f, "PUT", &path, half, &f.auth).0, 400);
    let (_, pools) = get(&f, "/api/v1/admin/pools", &f.auth);
    let listed = pools["pools"].as_array().unwrap();
    let shared = listed.iter().find(|p| p["name"] == "shared-arm").unwrap();
    assert_eq!(shared["shares"], json!({ "beta": share }));
    let all = format!("/api/v1/admin/pools/{pool}/shares");
    let none = json!({ "shares": {} });
    assert_eq!(send(&f, "PUT", &all, none, &f.auth).0, 200);
    let stranger = json!({ "shares": { "acme": share.clone() } });
    assert_eq!(send(&f, "PUT", &all, stranger, &f.auth).0, 400);
    let divided = json!({ "shares": { "beta": share.clone() } });
    assert_eq!(send(&f, "PUT", &all, divided, &f.auth).0, 200);
    assert_eq!(
        send(
            &f,
            "POST",
            "/api/v1/admin/pools",
            json!({ "name": "x", "kind": "dedicated" }),
            &f.auth
        )
        .0,
        400
    );

    let (_, first) = get(&f, "/api/v1/admin/audit?limit=3", &f.auth);
    let events = first["events"].as_array().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["event"], "pool-granted");
    // Names are the ones of now, and of a kind that fits what the event is about.
    let (_, me) = get(&f, "/api/v1/me", &f.auth);
    assert_eq!(events[0]["actor"], me["user"]);
    assert_eq!(events[0]["actor_name"], "Root Admin");
    assert_eq!(events[0]["subject"], pool);
    assert_eq!(events[0]["subject_name"], "shared-arm");
    assert_eq!(events[0]["detail"], "beta");
    let (_, all) = get(&f, "/api/v1/admin/audit?limit=100", &f.auth);
    let of = |event: &str| {
        let events = all["events"].as_array().unwrap();
        events.iter().find(|e| e["event"] == event).unwrap().clone()
    };
    let suspended = of("tenant-suspended");
    assert_eq!(suspended["subject_name"], "beta");
    assert!(
        suspended["subject"].as_str().unwrap().starts_with("tnt_"),
        "{suspended}"
    );
    let account = all["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event"] == "login-accepted")
        .unwrap();
    assert_eq!(account["subject"], account["actor"]);
    assert_eq!(account["subject_name"], account["actor_name"]);
    assert!(account["subject_name"].is_string(), "{account}");
    let before = first["next"].as_i64().unwrap();
    let (_, older) = get(
        &f,
        &format!("/api/v1/admin/audit?limit=100&before={before}"),
        &f.auth,
    );
    let names: Vec<&str> = older["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"tenant-suspended")
            && names.contains(&"stepped-up")
            && names.contains(&"account-approved"),
        "{names:?}"
    );
    assert!(
        older["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["seq"].as_i64().unwrap() < before)
    );
}

#[test]
fn repositories_are_created_and_described_without_any_credential() {
    let f = Fixture::new(1);
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/tenants/acme/repos",
        json!({ "name": "api" }),
        &f.auth,
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(
        send(
            &f,
            "POST",
            "/api/v1/tenants/acme/repos",
            json!({ "name": "api" }),
            &f.auth
        )
        .0,
        409
    );
    assert_eq!(
        send(
            &f,
            "POST",
            "/api/v1/tenants/acme/repos",
            json!({ "name": "../x" }),
            &f.auth
        )
        .0,
        400
    );
    let dana = f.member(f.dana);
    assert_eq!(
        send(
            &f,
            "POST",
            "/api/v1/tenants/acme/repos",
            json!({ "name": "other" }),
            &dana
        )
        .0,
        403
    );
    let (_, repos) = get(&f, "/api/v1/tenants/acme/repos", &f.auth);
    assert!(
        repos["repos"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "api")
    );
    let source = "/api/v1/tenants/acme/repos/app/source";
    assert_eq!(get(&f, source, &dana).0, 404);
    assert_eq!(
        send(
            &f,
            "PUT",
            "/api/v1/tenants/acme/repos/app/grants/dana",
            json!({ "access": ["read", "run"] }),
            &f.auth
        )
        .0,
        200
    );
    let (status, body) = get(&f, source, &dana);
    assert_eq!((status, body), (200, json!({ "bound": false })));
    let (status, body) = send(
        &f,
        "PUT",
        "/api/v1/tenants/acme/repos/api/grants/rui",
        json!({ "access": ["read"] }),
        &f.auth,
    );
    assert_eq!((status, body["access"].clone()), (200, json!(["read"])));
    assert_eq!(
        send(
            &f,
            "PUT",
            "/api/v1/tenants/acme/repos/api/grants/rui",
            json!({ "access": ["root"] }),
            &f.auth
        )
        .0,
        400
    );
    assert_eq!(
        send(
            &f,
            "PUT",
            "/api/v1/tenants/acme/repos/api/grants/rui",
            json!({ "access": [] }),
            &f.auth
        )
        .0,
        200
    );
}

#[test]
fn tenant_audit_pages_run_control_actions() {
    let f = Fixture::new(1);
    let (status, _) = send(
        &f,
        "POST",
        &format!("/api/v1/runs/{}/cancel", f.stuck_run),
        json!({}),
        &f.auth,
    );
    assert_eq!(status, 200);
    let (status, _) = send(
        &f,
        "POST",
        &format!("/api/v1/jobs/{}/rerun", f.jobs["beta"]),
        json!({}),
        &f.auth,
    );
    assert_eq!(status, 200);
    let (status, body) = get(&f, "/api/v1/tenants/acme/audit?limit=1", &f.auth);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["events"][0]["action"], "rerun_job");
    assert_eq!(body["events"][0]["target"], f.jobs["beta"].to_string());
    assert_eq!(body["events"][0]["via"], "credential");
    let before = body["next"].as_i64().unwrap();
    let (_, older) = get(
        &f,
        &format!("/api/v1/tenants/acme/audit?before={before}"),
        &f.auth,
    );
    assert_eq!(older["events"][0]["action"], "cancel_run");
    assert_eq!(older["events"][0]["target"], f.stuck_run.to_string());
    let dana = f.member(f.dana);
    assert_eq!(get(&f, "/api/v1/tenants/acme/audit", &dana).0, 403);
}

/// The diamond run's version once the pass behind it has written why its jobs failed, which changes the version.
fn settled_version(f: &Fixture, auth: &str) -> String {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (_, now) = get(f, &format!("/api/v1/runs/{}/wait", f.diamond), auth);
        let pending = |job: &serde_json::Value| job["failure_pending"] == true;
        if !now["run"]["jobs"].as_array().unwrap().iter().any(pending) {
            return now["version"].as_str().unwrap().to_owned();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no failure was written"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn a_parked_poll_ends_as_soon_as_its_reader_loses_the_tenant() {
    let f = Fixture::new(1);
    let grant = send(
        &f,
        "PUT",
        "/api/v1/tenants/acme/repos/app/grants/dana",
        json!({ "access": ["read"] }),
        &f.auth,
    );
    assert_eq!(grant.0, 200);
    let dana = f.member(f.dana);
    let version = settled_version(&f, &dana);
    let (_, page) = get(&f, &format!("/api/v1/attempts/{}/logs", f.live.2), &dana);
    let after = page["next_after"]
        .as_u64()
        .or_else(|| {
            page["frames"]
                .as_array()
                .unwrap()
                .last()
                .and_then(|fr| fr["seq"].as_u64())
        })
        .unwrap();
    let park = |path: String| {
        let (base, dana) = (f.base.clone(), dana.clone());
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let (status, _, body) = call(&base, "GET", &path, None, &[("authorization", &dana)]);
            (status, body, started.elapsed())
        })
    };
    let run_wait = park(format!(
        "/api/v1/runs/{}/wait?since={version}&timeout_ms=20000",
        f.diamond
    ));
    let log_wait = park(format!(
        "/api/v1/attempts/{}/logs?after={after}&wait=1",
        f.live.2
    ));
    std::thread::sleep(std::time::Duration::from_millis(600));
    let removed = send(
        &f,
        "DELETE",
        "/api/v1/tenants/acme/members/dana",
        json!({}),
        &f.auth,
    );
    assert_eq!(removed.0, 200);
    for handle in [run_wait, log_wait] {
        let (status, body, elapsed) = handle.join().unwrap();
        assert_eq!(
            (status, body["code"].as_str()),
            (404, Some("not_found")),
            "{body}"
        );
        assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
    }
}

#[test]
fn a_parked_poll_whose_client_left_frees_its_slot() {
    use std::io::Write;
    let f = Fixture::new(1);
    let version = settled_version(&f, &f.auth);
    let addr = f.base.trim_start_matches("http://").to_owned();
    let wait = format!(
        "/api/v1/runs/{}/wait?since={version}&timeout_ms=20000",
        f.diamond
    );
    let mut parked = Vec::new();
    for _ in 0..sentinel_api::SUBSCRIBERS_PER_USER {
        let mut s = std::net::TcpStream::connect(&addr).unwrap();
        write!(
            s,
            "GET {wait} HTTP/1.1\r\nhost: x\r\nauthorization: {}\r\n\r\n",
            f.auth
        )
        .unwrap();
        parked.push(s);
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    let quick = format!(
        "/api/v1/runs/{}/wait?since={version}&timeout_ms=100",
        f.diamond
    );
    let (status, _) = get(&f, &quick, &f.auth);
    assert_eq!(status, 429, "the share is held");
    drop(parked);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let (status, body) = get(
            &f,
            &format!(
                "/api/v1/runs/{}/wait?since={version}&timeout_ms=50",
                f.diamond
            ),
            &f.auth,
        );
        if status == 200 {
            assert_eq!(body["changed"], false);
            break;
        }
        assert_eq!(status, 429);
        assert!(
            std::time::Instant::now() < deadline,
            "the slots were not given back"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn parked_polls_leave_every_handler_for_work() {
    use std::io::Write;
    let f = Fixture::new(1);
    for who in ["dana", "rui"] {
        let path = format!("/api/v1/tenants/acme/repos/app/grants/{who}");
        assert_eq!(
            send(&f, "PUT", &path, json!({ "access": ["read"] }), &f.auth).0,
            200
        );
    }
    let version = settled_version(&f, &f.auth);
    let addr = f.base.trim_start_matches("http://").to_owned();
    let people = [f.auth.clone(), f.member(f.dana), f.member(f.rui)];
    assert!(people.len() * sentinel_api::SUBSCRIBERS_PER_USER > sentinel_api::WORKERS);
    let mut parked = Vec::new();
    for auth in &people {
        for _ in 0..sentinel_api::SUBSCRIBERS_PER_USER {
            let mut s = std::net::TcpStream::connect(&addr).unwrap();
            write!(
                s,
                "GET /api/v1/runs/{}/wait?since={version}&timeout_ms=20000 HTTP/1.1\r\nhost: x\r\nauthorization: {auth}\r\n\r\n",
                f.diamond
            )
            .unwrap();
            parked.push(s);
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(700));
    let quick = format!(
        "/api/v1/runs/{}/wait?since={version}&timeout_ms=100",
        f.diamond
    );
    for auth in &people {
        assert_eq!(get(&f, &quick, auth).0, 429, "the share is parked");
    }
    for _ in 0..(2 * sentinel_api::WORKERS) {
        let started = std::time::Instant::now();
        let (status, _) = get(&f, "/api/v1/me", &f.auth);
        assert_eq!(status, 200);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }
    let cancel = format!("/api/v1/runs/{}/cancel", f.stuck_run);
    assert_eq!(send(&f, "POST", &cancel, json!({}), &f.auth).0, 200);
    drop(parked);
}

#[test]
fn storage_policy_is_administered_per_level_and_an_expired_log_says_so() {
    let f = Fixture::new(1);
    let dana = f.member(f.dana);
    const DAY: u64 = 86_400;
    assert_ne!(get(&f, "/api/v1/tenants/acme/storage", &dana).0, 200);
    assert_eq!(get(&f, "/api/v1/admin/storage", &dana).0, 403);
    let (status, _) = send(
        &f,
        "PUT",
        "/api/v1/admin/tenants/acme/storage",
        json!({ "log_retention_secs": 10 * DAY }),
        &dana,
    );
    assert_eq!(status, 403);
    let (status, _) = send(
        &f,
        "PUT",
        "/api/v1/tenants/acme/repos/app/storage",
        json!({ "log_retention_secs": DAY }),
        &dana,
    );
    assert_ne!(status, 200);

    let root = session(&f, "root");
    // Shortens the time, confirmed, and lets the while pass in which it can be called off.
    let shorten = |path: &str, name: &str, mut wanted: Value| {
        let ms = wanted["log_retention_secs"].as_u64().unwrap() * 1000;
        let shorter = format!("{path}/shorter");
        let ask = format!("{shorter}?kind=logs&retention_secs={}", ms / 1000);
        let (status, preview) = with_session(&f, "GET", &ask, None, &root);
        assert_eq!(status, 200, "{preview}");
        assert!(preview["before_ms"].is_i64(), "{preview}");
        wanted["proof"] = json!({ "confirm": name, "password": PASSWORD });
        for round in 0..2 {
            let (status, body) = with_session(&f, "PUT", path, Some(wanted.clone()), &root);
            assert_eq!(status, 200, "{body}");
            assert_ne!(body["effective"]["log_retention_ms"], ms, "not yet: {body}");
            assert_eq!(body["waiting"][0]["kind"], "logs", "{body}");
            assert_eq!(body["waiting"][0]["retention_ms"], ms, "{body}");
            if round == 0 {
                let off = format!("{shorter}?kind=logs");
                let (status, body) = with_session(&f, "DELETE", &off, None, &root);
                assert_eq!(status, 200, "{body}");
                assert_eq!(with_session(&f, "DELETE", &off, None, &root).0, 404);
            }
        }
        let later = sentinel_core::UnixMillis(
            sentinel_core::UnixMillis::now().0 + sentinel_store::shorter::DELAY_MS,
        );
        sentinel_store::shorter::put_in_force(&f.store, &f.objects.deployment(), later)
            .1
            .unwrap();
        with_session(&f, "PUT", path, Some(wanted), &root).1
    };
    let body = shorten(
        "/api/v1/admin/tenants/acme/storage",
        "acme",
        json!({ "quota_bytes": 1_u64 << 30, "log_retention_secs": 10 * DAY }),
    );
    assert_eq!(body["waiting"], json!([]), "{body}");
    assert_eq!(body["effective"]["log_retention_ms"], 10 * DAY * 1000);
    assert_eq!(body["policy"]["artifact_retention_ms"], Value::Null);
    for wider in [
        json!({ "log_retention_secs": 11 * DAY }),
        json!({ "log_retention_secs": 60 }),
        json!({ "quota_bytes": 0 }),
        json!({ "unknown": 1 }),
    ] {
        let (status, body) = send(
            &f,
            "PUT",
            "/api/v1/tenants/acme/repos/app/storage",
            wider.clone(),
            &f.auth,
        );
        assert_eq!(status, 400, "{wider} {body}");
    }
    let body = shorten(
        "/api/v1/tenants/acme/repos/app/storage",
        "app",
        json!({ "log_retention_secs": 2 * DAY, "quota_bytes": 1_u64 << 20 }),
    );
    assert_eq!(body["effective"]["repo_quota_bytes"], 1_u64 << 20);

    let (status, body) = get(&f, "/api/v1/tenants/acme/storage", &f.auth);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["policy"]["quota_bytes"], 1_u64 << 30);
    let app = body["repos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "app")
        .expect("app listed");
    assert_eq!(app["effective"]["log_retention_ms"], 2 * DAY * 1000);
    assert!(app["usage"]["log_bytes"].is_u64());

    let (status, body) = get(&f, "/api/v1/admin/storage", &f.auth);
    assert_eq!(status, 200, "{body}");
    assert!(body["metadata_bytes"].as_u64().unwrap() > 0);
    assert!(body["stored_bytes"].is_u64());
    assert!(body["log_retention_ms"].is_i64() || body["log_retention_ms"].is_u64());

    let (alpha, _) = f.attempts["alpha"];
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE attempts SET log_expires_ms = 1, log_expired_ms = 2 WHERE id = ?1",
                [alpha.as_bytes().as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
    let (status, body) = get(&f, &format!("/api/v1/attempts/{alpha}/logs"), &f.auth);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["expired_ms"], 2);
    // `next` is optional in web/src/api/types.ts because this reply has none.
    assert!(body.get("next").is_none(), "{body}");
    assert_eq!(body["frames"].as_array().map(Vec::len), Some(0));
    assert_eq!(body["complete"], true);
    let (status, body) = get(
        &f,
        &format!("/api/v1/attempts/{alpha}/logs/search?q=x"),
        &f.auth,
    );
    assert_eq!((status, &body["expired_ms"]), (200, &json!(2)), "{body}");
}

/// The database records expiry before the files are deleted.
#[test]
fn the_maintenance_pass_stamps_expires_and_deletes_finished_logs() {
    let f = Fixture::new(1);
    let (alpha, _) = f.attempts["alpha"];
    let job = f.jobs["alpha"];
    let dir = f.logs.attempt_dir(f.diamond, job, alpha);
    assert!(dir.exists(), "the fixture wrote alpha's log");
    let row = || {
        f.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT log_bytes, log_expires_ms, log_expired_ms FROM attempts WHERE id = ?1",
                    [alpha.as_bytes().as_slice()],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Option<i64>>(1)?,
                            r.get::<_, Option<i64>>(2)?,
                        ))
                    },
                )?)
            })
            .unwrap()
    };
    let tenant_logs = || {
        f.store
            .read(|c| sentinel_store::retention::tenant_usage(c, f.acme))
            .unwrap()
            .log_bytes
    };
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !done() {
            assert!(
                std::time::Instant::now() < deadline,
                "{what} never happened"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    };
    f.controller
        .set_storage_policy(sentinel_link::controller::StoragePolicy { interval_ms: 50 });
    until("stamping", &|| row().1.is_some());
    let (bytes, _, expired) = row();
    assert!(bytes > 0, "the stamp measured the log's files");
    assert_eq!(expired, None);
    assert!(tenant_logs() >= bytes as u64);
    let before = tenant_logs();

    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE attempts SET log_expires_ms = 1 WHERE id = ?1",
                [alpha.as_bytes().as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
    until("expiry", &|| row().2.is_some() && !dir.exists());
    assert_eq!(row().0, 0);
    assert_eq!(tenant_logs(), before - bytes as u64);
}

#[test]
fn a_disk_below_its_watermark_is_what_the_queue_and_the_storage_report_say() {
    let f = Fixture::new(1);
    let reasons = || {
        let (status, body) = get(&f, "/api/v1/queue?tenant=acme", &f.auth);
        assert_eq!(status, 200, "{body}");
        body["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|j| j["reason"].clone())
            .collect::<Vec<_>>()
    };
    let before = reasons();
    assert!(!before.is_empty(), "the fixture has waiting jobs");
    assert!(!before.iter().any(|r| r["code"] == "storage"));
    let (_, queue) = get(&f, "/api/v1/queue?tenant=acme", &f.auth);
    assert_eq!(queue["placement_paused"], Value::Null);

    let full = sentinel_store::space::Admission::with_probe(
        sentinel_store::space::Watermarks {
            reserve: 1 << 20,
            low: 1 << 20,
            high: 2 << 20,
            floor: 1 << 17,
        },
        || Ok(1 << 20),
    )
    .unwrap();
    let dana = f.member(f.dana);
    let seen_by_dana = || {
        let (_, mut queue) = get(&f, "/api/v1/queue?tenant=acme", &dana);
        for job in queue["jobs"].as_array_mut().unwrap() {
            job["age_ms"].take();
        }
        queue
    };
    let members = seen_by_dana();
    f.objects.set_admission(std::sync::Arc::new(full));
    let during = reasons();
    for (b, d) in before.iter().zip(&during) {
        if b["code"] == "ready" || b["code"] == "capacity" {
            assert_eq!(d["code"], "storage", "{b} -> {d}");
            assert_eq!(d["detail"], "disk_below_watermark");
        } else {
            assert_eq!(b, d);
        }
    }
    let (_, queue) = get(&f, "/api/v1/queue?tenant=acme", &f.auth);
    assert_eq!(queue["placement_paused"], "disk_below_watermark");
    // The disk is everybody's, so a member is not told of it.
    assert_eq!(seen_by_dana(), members);
    let (_, body) = get(&f, "/api/v1/admin/storage", &f.auth);
    assert_eq!(body["admission_open"], false);
}

#[test]
fn metrics_readiness_and_the_diagnostic_bundle() {
    let f = Fixture::new(1);
    let dana = f.member(f.dana);
    assert_eq!(get(&f, "/api/v1/metrics", "Bearer sntl_nope").0, 401);
    assert_eq!(get(&f, "/metrics", &dana).0, 403);
    assert_eq!(get(&f, "/api/v1/admin/diagnostics", &dana).0, 403);

    for headers in [&[][..], &[("authorization", &*dana)]] {
        let (status, _, body) = call(&f.base, "GET", "/api/v1/ready", None, headers);
        assert_eq!(status, 200, "{body}");
        assert_eq!(body.get("degraded"), None, "tells of every organization");
    }
    let platform = [("authorization", &*f.auth)];
    let (status, _, body) = call(&f.base, "GET", "/api/v1/ready", None, &platform);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["ready"], true);
    assert_eq!(body["checks"]["store_commits"], true);
    let degraded: Vec<&str> = body["degraded"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(degraded.contains(&"no_workers_connected"), "{body}");

    let (status, headers, body) = call(
        &f.base,
        "GET",
        "/metrics",
        None,
        &[("authorization", &f.auth)],
    );
    assert_eq!(status, 200);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "content-type" && v.starts_with("text/plain; version=0.0.4")),
        "{headers:?}"
    );
    let text = body.as_str().expect("text exposition");
    let sample = |name: &str| -> f64 {
        text.lines()
            .find(|l| l.starts_with(name) && l[name.len()..].starts_with(' '))
            .and_then(|l| l.rsplit(' ').next()?.parse().ok())
            .unwrap_or_else(|| panic!("{name} missing:\n{text}"))
    };
    assert!(sample("sentinel_auth_refusals_total{reason=\"unauthenticated\"}") >= 1.0);
    assert!(sample("sentinel_auth_refusals_total{reason=\"forbidden\"}") >= 2.0);
    assert!(sample("sentinel_http_requests_total{class=\"2xx\"}") >= 1.0);
    assert!(sample("sentinel_http_request_duration_seconds_count") >= 4.0);
    assert!(sample("sentinel_storage_metadata_bytes") > 0.0);
    assert!(text.contains(&format!(
        "sentinel_build_info{{version=\"{}\",schema=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION"),
        sentinel_store::schema::LATEST
    )));
    let mut families = std::collections::HashSet::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            assert!(
                families.insert(rest.split(' ').next().unwrap().to_owned()),
                "{line}"
            );
        } else if !line.starts_with('#') {
            let value = line.rsplit(' ').next().unwrap();
            assert!(value.parse::<f64>().is_ok(), "{line}");
        }
    }
    assert!(!text.contains("acme") && !text.contains("beta"), "{text}");

    let (status, bundle) = get(&f, "/api/v1/admin/diagnostics?integrity=1", &f.auth);
    assert_eq!(status, 200, "{bundle}");
    assert_eq!(bundle["format"], "sentinel.diagnostics-bundle/1");
    assert_eq!(bundle["integrity"], "ok");
    assert_eq!(bundle["schema"], sentinel_store::schema::LATEST);
    assert!(bundle["counts"]["tenants"].as_i64().unwrap() >= 2);
    assert!(bundle["counts"]["repos"].as_i64().unwrap() >= 2);
    for (name, n) in bundle["counts"].as_object().unwrap() {
        if let Some(n) = n.as_i64() {
            assert!(n >= 0, "{name} = {n}");
        }
    }
    assert_eq!(bundle["workers"][0]["name"], "builder-1");
    assert_eq!(bundle["runtime"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(bundle["runtime"]["ready"]["ready"], true);
    assert!(
        bundle["runtime"]["http"]["unauthenticated"]
            .as_u64()
            .unwrap()
            >= 1
    );
    let flat = bundle.to_string();
    for name in [
        "\"acme\"", "\"beta\"", "\"app\"", "\"web\"", "Dana", "dana", "Pat", "\"pat\"",
    ] {
        assert!(!flat.contains(name), "{name} in {flat}");
    }
    let (_, without) = get(&f, "/api/v1/admin/diagnostics", &f.auth);
    assert_eq!(without["integrity"], "not checked");
}

fn wait_until(what: &str, done: &dyn Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !done() {
        assert!(
            std::time::Instant::now() < deadline,
            "{what} never happened"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

fn count(f: &Fixture, sql: &'static str) -> i64 {
    f.store
        .read(|c| Ok(c.query_row(sql, [], |r| r.get::<_, i64>(0))?))
        .unwrap()
}

/// A pass that finds a full batch of work goes on, a round at a time, instead of leaving the rest to the next interval: at 256
/// rows per five minutes a deployment finishing more than about 3,000 attempts an hour would never catch up with its own expiry.
#[test]
fn the_maintenance_pass_drains_more_than_one_batch() {
    let f = Fixture::new(1);
    let (alpha, _) = f.attempts["alpha"];
    f.store
        .writer()
        .write(move |tx| {
            // A thousand finished attempts whose logs fell due long ago.
            tx.execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
                 INSERT INTO attempts(id, tenant_id, job_id, fence, worker_id, lease_until_ms, released_ms, log_expires_ms)
                 SELECT unhex(printf('%08x000040008000%012x', n.i, n.i)), a.tenant_id, a.job_id, 10000 + n.i,
                        a.worker_id, a.lease_until_ms, a.released_ms, 1
                 FROM n, attempts a WHERE a.id = ?1",
                [alpha.as_bytes().as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
    let acme = f.acme;
    f.store
        .writer()
        .write(move |tx| {
            // Six hundred unreferenced objects that passed their grace long ago.
            tx.execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 600)
                 INSERT INTO objects(tenant_id, digest, len, created_ms)
                 SELECT ?1, randomblob(32), 1, 1 FROM n",
                [acme.as_bytes().as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        count(&f, "SELECT COUNT(*) FROM objects WHERE created_ms = 1"),
        600
    );

    // One pass only: the next is an hour away.
    f.controller
        .set_storage_policy(sentinel_link::controller::StoragePolicy {
            interval_ms: 3_600_000,
        });
    wait_until("the expiry of every due log", &|| {
        count(
            &f,
            "SELECT COUNT(*) FROM attempts WHERE log_expires_ms = 1 AND log_expired_ms IS NULL",
        ) == 0
    });
    wait_until("the reclaim of every unreferenced object", &|| {
        count(&f, "SELECT COUNT(*) FROM objects WHERE created_ms = 1") == 0
    });
}

/// A backup holds the maintenance lock for its whole run and the pass it keeps out did not happen: it is tried again at the next
/// tick, not after a full interval.
#[test]
fn a_pass_a_backup_kept_out_runs_as_soon_as_the_backup_ends() {
    let f = Fixture::new(1);
    let (alpha, _) = f.attempts["alpha"];
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE attempts SET log_expires_ms = 1 WHERE id = ?1",
                [alpha.as_bytes().as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
    let expired = || {
        f.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT log_expired_ms IS NOT NULL FROM attempts WHERE id = ?1",
                    [alpha.as_bytes().as_slice()],
                    |r| r.get::<_, bool>(0),
                )?)
            })
            .unwrap()
    };

    let backup = f.objects.hold_maintenance();
    f.controller
        .set_storage_policy(sentinel_link::controller::StoragePolicy {
            interval_ms: 3_600_000,
        });
    std::thread::sleep(std::time::Duration::from_millis(1_500));
    assert!(
        !expired(),
        "nothing is deleted while a backup holds the lock"
    );
    drop(backup);
    wait_until("the pass the backup kept out", &expired);
}

struct LostObjects(Value);

impl sentinel_store::backup::Control for LostObjects {
    fn trigger(&self) -> bool {
        false
    }
    fn status(&self) -> Value {
        self.0.clone()
    }
    fn target(&self) -> &std::path::Path {
        std::path::Path::new("backups")
    }
}

/// The process ends when it loses a thread it needs. Until it has, nobody may take it for healthy.
#[test]
fn a_controller_that_lost_a_thread_is_neither_healthy_nor_ready() {
    let f = Fixture::new(1);
    assert!(sentinel_core::vital::watch(|_| ()));
    let (status, _, body) = call(&f.base, "GET", "/api/v1/health", None, &[]);
    assert_eq!((status, &body["ok"]), (200, &json!(true)));
    let lost = sentinel_core::vital::spawn("sentinel-dispatch", || panic!("a defect")).unwrap();
    assert!(lost.join().is_err());
    let (status, _, body) = call(&f.base, "GET", "/api/v1/health", None, &[]);
    assert_eq!((status, &body["ok"]), (503, &json!(false)));
    let (status, _, body) = call(&f.base, "GET", "/api/v1/ready", None, &[]);
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["checks"]["ended_thread"], "sentinel-dispatch");
}

/// A backup that finished but recorded objects it could not copy is still a recovery point with a hole in it.
#[test]
fn a_backup_that_recorded_lost_objects_is_reported_as_incomplete() {
    let readiness = |f: &Fixture| -> Vec<String> {
        let platform = [("authorization", &*f.auth)];
        let (status, _, body) = call(&f.base, "GET", "/api/v1/ready", None, &platform);
        assert_eq!(status, 200, "{body}");
        body["degraded"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let lost_gauge = |f: &Fixture| -> Option<f64> {
        let (_, _, body) = call(
            &f.base,
            "GET",
            "/metrics",
            None,
            &[("authorization", &f.auth)],
        );
        let text = body.as_str().expect("text exposition").to_owned();
        text.lines()
            .find(|l| l.starts_with("sentinel_backup_last_objects_lost "))
            .and_then(|l| l.rsplit(' ').next()?.parse().ok())
    };
    let status = |corrupt: u64, missing: u64| {
        json!({
            "schedule": {
                "last_success_ms": 1,
                "last_failure": null,
                "last_backup": { "objects_corrupt": corrupt, "objects_missing": missing },
            },
            "by_hand": { "last_success_ms": null, "last_failure": null, "last_backup": null },
        })
    };

    let hole = Fixture::new(1);
    hole.objects
        .set_backups(std::sync::Arc::new(LostObjects(status(1, 2))));
    assert_eq!(lost_gauge(&hole), Some(3.0));
    let degraded = readiness(&hole);
    assert!(
        degraded.contains(&"backup_incomplete".to_owned()),
        "{degraded:?}"
    );
    assert!(
        !degraded.contains(&"backup_failing".to_owned()),
        "{degraded:?}"
    );

    let whole = Fixture::new(1);
    whole
        .objects
        .set_backups(std::sync::Arc::new(LostObjects(status(0, 0))));
    assert_eq!(lost_gauge(&whole), Some(0.0));
    assert!(!readiness(&whole).contains(&"backup_incomplete".to_owned()));

    // The newest one that worked is what a restore would take, whoever asked for it.
    let mut newer = status(0, 0);
    newer["by_hand"] = status(0, 1)["schedule"].take();
    newer["by_hand"]["last_success_ms"] = json!(2);
    let by_hand = Fixture::new(1);
    by_hand
        .objects
        .set_backups(std::sync::Arc::new(LostObjects(newer)));
    assert_eq!(lost_gauge(&by_hand), Some(1.0));
    assert!(readiness(&by_hand).contains(&"backup_incomplete".to_owned()));

    // Before any backup has finished there is nothing to report, and the gauge is absent rather than zero.
    let none = Fixture::new(1);
    none.objects
        .set_backups(std::sync::Arc::new(LostObjects(json!({
            "schedule": { "last_success_ms": null, "last_failure": null, "last_backup": null },
            "by_hand": { "last_success_ms": null, "last_failure": null, "last_backup": null },
        }))));
    assert_eq!(lost_gauge(&none), None);
    assert!(!readiness(&none).contains(&"backup_incomplete".to_owned()));
}

#[test]
fn a_backup_by_hand_that_works_does_not_hide_that_those_of_the_schedule_fail() {
    let whole = json!({ "objects_corrupt": 0, "objects_missing": 0 });
    let worked = json!({ "last_success_ms": 9_000, "last_failure": null, "last_backup": whole });
    let failed = json!({
        "last_success_ms": 1_000,
        "last_failure_ms": 5_000,
        "last_failure": "the disk is full",
        "last_backup": whole,
    });
    let figures = |schedule: &Value, by_hand: &Value| {
        let f = Fixture::new(1);
        let status = json!({ "schedule": schedule, "by_hand": by_hand });
        f.objects
            .set_backups(std::sync::Arc::new(LostObjects(status)));
        let platform = [("authorization", &*f.auth)];
        let (_, _, ready) = call(&f.base, "GET", "/api/v1/ready", None, &platform);
        let failing = ready["degraded"]
            .as_array()
            .unwrap()
            .contains(&json!("backup_failing"));
        let (_, _, metrics) = call(&f.base, "GET", "/metrics", None, &platform);
        let gauge = |name: &str| {
            let line = metrics.as_str().unwrap().lines().find_map(|line| {
                let (of, value) = line.split_once(' ')?;
                (of == name).then(|| value.parse::<f64>().unwrap())
            });
            line.unwrap()
        };
        (
            failing,
            gauge("sentinel_backup_last_failed"),
            gauge("sentinel_backup_last_success_seconds"),
        )
    };
    assert_eq!(figures(&failed, &worked), (true, 1.0, 1.0));
    assert_eq!(figures(&worked, &failed), (false, 0.0, 9.0));
}

#[test]
fn the_maintenance_pass_snapshots_each_tenant_once_a_day_and_the_class_metrics_name_no_tenant() {
    let f = Fixture::new(1);
    let snapshots = |tenant| {
        f.store
            .read(|c| sentinel_store::classes::snapshots(c, tenant, 10))
            .unwrap()
    };
    let beta = f.beta;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO tenant_usage(tenant_id) VALUES (?1)",
                [beta.as_bytes().as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
    f.controller
        .set_storage_policy(sentinel_link::controller::StoragePolicy { interval_ms: 20 });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while snapshots(f.acme).is_empty() || snapshots(f.beta).is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "the pass never took the day's snapshot"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    // Many more passes run before the date changes; the day is not taken again.
    std::thread::sleep(std::time::Duration::from_millis(400));
    for tenant in [f.acme, f.beta] {
        let held = snapshots(tenant);
        assert_eq!(held.len(), 1, "one row a day: {held:?}");
        assert_eq!(
            held[0].day,
            sentinel_store::classes::day_of(sentinel_core::UnixMillis(held[0].taken_ms))
        );
    }

    let (_, _, metrics) = call(
        &f.base,
        "GET",
        "/metrics",
        None,
        &[("authorization", &f.auth)],
    );
    let metrics = metrics.as_str().unwrap();
    for class in [
        "artifacts",
        "uploads",
        "logs",
        "remote_cache",
        "worker_cache",
    ] {
        assert!(
            metrics.contains(&format!(
                "sentinel_storage_class_bytes{{class=\"{class}\"}} "
            )),
            "{class} is missing: {metrics}"
        );
    }
    let family: Vec<&str> = metrics
        .lines()
        .filter(|l| l.starts_with("sentinel_storage_class_bytes"))
        .collect();
    assert_eq!(family.len(), 5, "a fixed number of series: {family:?}");
    assert!(
        family
            .iter()
            .all(|l| !l.contains("tenant") && !l.contains("acme") && !l.contains("beta")),
        "no tenant is named: {family:?}"
    );
}

/// The soft threshold is a state, not a gate: a tenant past it is reported and refused nothing; past the hard
/// one an upload is `quota_exceeded`. Neither figure names a tenant.
#[test]
fn a_tenant_between_its_thresholds_is_reported_and_refused_nothing() {
    use sentinel_core::UnixMillis;
    use std::sync::Arc;
    let f = Fixture::new(1);
    let (objects, acme) = (Arc::clone(&f.objects), f.acme);
    let deployment = sentinel_store::retention::Deployment {
        tenant_quota_bytes: 1_000_000,
        soft_percent: 50,
        hard_percent: 100,
        ..sentinel_store::retention::Deployment::default()
    };
    f.objects.set_deployment(deployment);
    // 600 000 bytes stored: past the soft threshold of 500 000, inside the hard one.
    f.store
        .writer()
        .write(move |tx| {
            objects
                .begin_upload(tx, acme, 600_000, None, 60_000, UnixMillis::now())
                .map(|_| ())
        })
        .unwrap();

    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/tenants/acme/uploads",
        json!({ "len": 1_000 }),
        &f.auth,
    );
    assert_eq!(
        status, 201,
        "nothing is refused at the soft threshold: {body}"
    );

    let (status, body) = get(&f, "/api/v1/tenants/acme/storage", &f.auth);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["thresholds"]["state"], "soft");
    assert_eq!(body["thresholds"]["soft_limit_bytes"], 500_000);
    assert_eq!(body["thresholds"]["hard_limit_bytes"], 1_000_000);
    assert_eq!(body["effective"]["soft_percent"], 50);
    assert_eq!(body["effective"]["hard_percent"], 100);
    assert_eq!(body["policy"]["soft_percent"], Value::Null);

    let (status, body) = get(&f, "/api/v1/admin/storage", &f.auth);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["soft_percent"], 50);
    assert_eq!(body["hard_percent"], 100);

    // The metric counts tenants by state and names none of them.
    let (status, _, body) = call(
        &f.base,
        "GET",
        "/metrics",
        None,
        &[("authorization", &f.auth)],
    );
    assert_eq!(status, 200);
    let text = body.as_str().expect("text exposition");
    let sample = |name: &str| -> f64 {
        text.lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.rsplit(' ').next()?.parse().ok())
            .unwrap_or_else(|| panic!("{name} missing:\n{text}"))
    };
    assert_eq!(sample("sentinel_storage_tenants{state=\"soft\"}"), 1.0);
    assert!(sample("sentinel_storage_tenants{state=\"ok\"}") >= 1.0);
    assert_eq!(sample("sentinel_storage_tenants{state=\"hard\"}"), 0.0);
    assert!(!text.contains("acme"), "the metric names no tenant");

    // A tenant may tighten the deployment's thresholds and never widen them.
    let (status, _) = send(
        &f,
        "PUT",
        "/api/v1/admin/tenants/acme/storage",
        json!({ "soft_percent": 60 }),
        &f.auth,
    );
    assert_eq!(status, 400);
    let (status, _) = send(
        &f,
        "PUT",
        "/api/v1/admin/tenants/acme/storage",
        json!({ "hard_percent": 101 }),
        &f.auth,
    );
    assert_eq!(status, 400);
    let (status, body) = send(
        &f,
        "PUT",
        "/api/v1/admin/tenants/acme/storage",
        json!({ "soft_percent": 40, "hard_percent": 60 }),
        &f.auth,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["effective"]["soft_percent"], 40);
    assert_eq!(body["effective"]["hard_percent"], 60);

    // 601 000 bytes is past a hard threshold of 600 000: the next upload is refused.
    let (status, _, body) = call(
        &f.base,
        "POST",
        "/api/v1/tenants/acme/uploads",
        Some(&json!({ "len": 1 })),
        &[("authorization", &f.auth)],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "quota_exceeded");
}
