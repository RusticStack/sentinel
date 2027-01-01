#![cfg(target_os = "linux")]

mod registry;

use std::{
    assert_matches, fs,
    io::BufRead,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

use sentinel_auth::sealed::Key;
use sentinel_core::{
    DeliveryId, RepoId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_intake::{
    Outcome, Resolver,
    resolve::{AncestryRequest, Config, Fetch, FileRequest, MergeRequest},
};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Durability, Store,
    auth::{self, NamespaceKind, provisioning},
    intake::{self, NewDelivery, PrTerms, State},
    provenance, registration, runs,
    sources::{self, Update},
    sources_forge, status,
};

const REF: &str = "refs/heads/main";
/// The branch of a merge group of pull request 7. GitHub's page "Managing a merge queue" promises only the prefix
/// `gh-readonly-queue/{base_branch}`; in practice the pull request and the base commit follow, never the group's own.
fn queue_ref(base: &str) -> String {
    format!("refs/heads/gh-readonly-queue/main/pr-7-{base}")
}
const GITHUB_REPO_ID: u64 = 91;
const GONE: &str = "0000000000000000000000000000000000000000";
const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

fn pipeline(on: &str) -> String {
    format!(
        "schema: 1\non: {on}\njobs:\n  build:\n    image: {IMAGE}\n    steps: [{{ id: s, run: 'true' }}]\n"
    )
}

struct Repo {
    git: std::path::PathBuf,
}

impl Repo {
    fn commit(&self, name: &str, files: &[(&str, &str)]) -> String {
        for (path, contents) in files {
            let full = self.git.join(path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, contents).unwrap();
        }
        run(Command::new("git")
            .args(["add", "-A"])
            .current_dir(&self.git));
        run(Command::new("git")
            .args(["commit", "-qm", name])
            .current_dir(&self.git)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com"));
        self.rev("HEAD")
    }

    fn rev(&self, spec: &str) -> String {
        let output = Command::new("git")
            .args(["rev-parse", spec])
            .current_dir(&self.git)
            .output()
            .unwrap();
        assert!(output.status.success(), "{spec}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }
}

fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Fixture {
    registry: registry::Registry,
    dir: tempfile::TempDir,
    store: Arc<Store>,
    key: Arc<Key>,
    resolver: Resolver,
    tenant: TenantId,
    repo: RepoId,
    github_repo: RepoId,
    remote: String,
    commits: Vec<String>,
    tag_object: String,
    tag_commit: String,
    server: Server,
}

fn prerequisites() {
    for tool in ["git", "python3", "openssl"] {
        let found = Command::new("sh")
            .args(["-c", &format!("command -v {tool}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert!(found, "resolution verification requires {tool}");
    }
}

fn authority(remote: &str) -> String {
    sentinel_protocol::source::remote(remote)
        .unwrap()
        .to_owned()
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Arc::new(Key::load(&key_path).unwrap());
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());

    let git = dir.path().join("repo");
    fs::create_dir(&git).unwrap();
    let repo_git = Repo { git };
    run(Command::new("git")
        .args(["init", "-q", "--initial-branch=main"])
        .current_dir(&repo_git.git));
    let first = repo_git.commit(
        "one",
        &[
            (
                ".sentinel.yml",
                &pipeline("{push: {branches: [main, \"release/*\"]}, tag: {}, pull_request: {branches: [main]}, manual: true}"),
            ),
            ("src/lib.txt", "one\n"),
        ],
    );
    run(Command::new("git")
        .args(["tag", "-a", "v1", "-m", "release one"])
        .current_dir(&repo_git.git));
    let tag_object = repo_git.rev("refs/tags/v1");
    let tag_commit = repo_git.rev("refs/tags/v1^{commit}");
    let second = repo_git.commit("two", &[("src/lib.txt", "two\n")]);
    run(Command::new("git")
        .args(["checkout", "-qb", "dev"])
        .current_dir(&repo_git.git));
    let dev = repo_git.commit("dev", &[("src/lib.txt", "dev\n")]);
    run(Command::new("git")
        .args(["checkout", "-q", "main"])
        .current_dir(&repo_git.git));
    let unpinned = repo_git.commit(
        "unpinned",
        &[(
            ".sentinel.yml",
            "schema: 1\non: [push]\njobs:\n  build:\n    image: busybox:latest\n    steps: [{ id: s, run: 'true' }]\n",
        )],
    );
    let broken = repo_git.commit("broken", &[(".sentinel.yml", "schema: 1\njobs: []\n")]);
    run(Command::new("git")
        .args(["rm", "-q", ".sentinel.yml"])
        .current_dir(&repo_git.git));
    let no_pipeline = repo_git.commit("no-pipeline", &[("src/other.txt", "other\n")]);
    run(Command::new("git")
        .args(["config", "uploadpack.allowAnySHA1InWant", "true"])
        .current_dir(&repo_git.git));

    let cert = dir.path().join("ca.pem");
    let tls_key = dir.path().join("tls.key");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
        ])
        .arg(&tls_key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(generated.success());
    let password = dir.path().join("password");
    fs::write(&password, "private-source-token").unwrap();
    let mut server = Server(
        Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/git_https.py"
            ))
            .arg(dir.path())
            .arg(&cert)
            .arg(&tls_key)
            .env("FIXTURE_PASSWORD", &password)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut port = String::new();
    BufRead::read_line(
        &mut std::io::BufReader::new(server.0.stdout.take().unwrap()),
        &mut port,
    )
    .unwrap();
    let port: u16 = port.trim().parse().unwrap();
    let remote = format!("https://127.0.0.1:{port}/repo");

    let (owner, tenant, repo, github_repo) =
        (UserId::new(), TenantId::new(), RepoId::new(), RepoId::new());
    let principal = Principal::new(owner, Permissions::ALL, None, None);
    let trust = fs::read_to_string(&cert).unwrap();
    let sealing = Arc::clone(&key);
    store
        .writer()
        .write({
            let (remote, trust) = (remote.clone(), trust.clone());
            move |tx| {
                provisioning::insert_human(tx, owner, "root", true, UnixMillis::now())?;
                auth::create_namespace(
                    tx,
                    principal,
                    tenant,
                    Namespace::parse("acme").unwrap(),
                    NamespaceKind::Organization,
                    UnixMillis::now(),
                )?;
                auth::create_repo(tx, principal, tenant, repo, "app", UnixMillis::now())?;
                auth::create_repo(
                    tx,
                    principal,
                    tenant,
                    github_repo,
                    "widget",
                    UnixMillis::now(),
                )?;
                let binding = Binding {
                    remote: remote.clone(),
                    allowed_refs: vec!["refs/heads/*".into(), "refs/tags/*".into()],
                    pipeline_path: ".sentinel.yml".into(),
                    trust,
                };
                sources::bind(
                    tx,
                    sentinel_store::registration::Authority::HostLocal,
                    Some(owner),
                    Update {
                        repo,
                        expected: 0,
                        binding: &binding,
                        credential: &Credential::Https {
                            username: "deploy".into(),
                            secret: "private-source-token".into(),
                        },
                        forge: None,
                    },
                    &[authority(&remote)],
                    &sealing,
                    UnixMillis::now(),
                )?;
                sentinel_store::github_app::stand_in(tx)?;
                let installation = sources_forge::refresh(
                    tx,
                    sources_forge::Snapshot {
                        app: sentinel_store::github_app::stand_in_id(),
                        external_id: 42,
                        account_id: 73,
                        login: "account",
                        personal: false,
                        suspended: false,
                        permissions_valid: true,
                        runner: sentinel_core::RunnerPermissions::ALL,
                        write: sentinel_core::WritePermissions::ALL,
                        expected: 0,
                    },
                    UnixMillis::now(),
                )?;
                registration::bind_installation_trusted(
                    tx,
                    installation,
                    tenant,
                    UnixMillis::now(),
                )?;
                let mut forge_binding = binding;
                forge_binding.remote = "https://github.com/account/widget.git".into();
                sources::bind(
                    tx,
                    sentinel_store::registration::Authority::HostLocal,
                    Some(owner),
                    Update {
                        repo: github_repo,
                        expected: 0,
                        binding: &forge_binding,
                        credential: &Credential::Public,
                        forge: Some((installation, GITHUB_REPO_ID)),
                    },
                    &["https://github.com".into()],
                    &sealing,
                    UnixMillis::now(),
                )?;
                Ok(())
            }
        })
        .unwrap();
    sentinel_store::settings::change(
        &store,
        sentinel_store::registration::Authority::HostLocal,
        serde_json::json!({ "source_destinations": [authority(&remote), "https://github.com"] }),
        UnixMillis::now(),
    )
    .unwrap();
    let registry = registry::Registry::start();
    let resolver = Resolver::new(
        Arc::clone(&store),
        Some(Arc::clone(&key)),
        sentinel_github::apps::Apps::default(),
        Arc::new(sentinel_intake::resolve::GitFetch),
        Arc::new(sentinel_intake::GitLister),
        dir.path().join("work"),
        Config {
            budget: Duration::from_secs(30),
            max_pipeline_bytes: 64 * 1024,
            ..Config::default()
        },
    )
    .unwrap()
    .with_images(Arc::new(sentinel_intake::Images::of_origin(
        &registry.origin,
    )));
    Fixture {
        registry,
        dir,
        store,
        key,
        resolver,
        tenant,
        repo,
        github_repo,
        remote,
        commits: vec![first, second, dev, unpinned, broken, no_pipeline],
        tag_object,
        tag_commit,
        server,
    }
}

impl Fixture {
    /// The state and the detail a person reads of a delivery.
    fn told(&self, id: &str) -> (State, Option<String>) {
        let (tenant, repo) = (self.tenant, self.repo);
        let records = self
            .store
            .read(move |c| intake::records(c, tenant, repo, 100))
            .unwrap();
        let record = records
            .into_iter()
            .find(|record| record.delivery.external_id == id)
            .unwrap();
        (record.delivery.state, record.detail)
    }

    fn accept_push(&self, id: &str, ref_name: &str, old: &str, new: &str) -> DeliveryId {
        let repo = self.repo;
        let (ref_name, old, new, id) = (
            ref_name.to_owned(),
            old.to_owned(),
            new.to_owned(),
            id.to_owned(),
        );
        self.store
            .writer()
            .write(move |tx| {
                intake::accept(
                    tx,
                    repo,
                    &NewDelivery {
                        authentication: sentinel_store::intake::Authentication::HookToken,
                        provider: "generic",
                        external_id: &id,
                        event: "ref_update",
                        ref_name: &ref_name,
                        old_sha: &old,
                        new_sha: &new,
                    },
                    None,
                    UnixMillis::now(),
                )
                .map(|accepted| accepted.id())
            })
            .unwrap()
    }

    /// A push GitHub signed, caused by the bot of the App `app` or by a person.
    fn accept_github_push(
        &self,
        id: &str,
        reference: &str,
        head: &str,
        app: Option<&str>,
    ) -> DeliveryId {
        let (id, reference) = (id.to_owned(), reference.to_owned());
        let (head, app) = (head.to_owned(), app.map(str::to_owned));
        let repo = self.github_repo;
        self.store
            .writer()
            .write(move |tx| {
                let accepted = intake::accept(
                    tx,
                    repo,
                    &NewDelivery {
                        authentication: sentinel_store::intake::Authentication::SignedWebhook,
                        provider: "github",
                        external_id: &id,
                        event: "push",
                        ref_name: &reference,
                        old_sha: &(if head == GONE { "c" } else { "0" }).repeat(40),
                        new_sha: &head,
                    },
                    None,
                    UnixMillis::now(),
                )?;
                let said = intake::Said {
                    sender: Some(7),
                    sender_app: app.as_deref(),
                    default_branch: Some("main"),
                    ..intake::Said::default()
                };
                intake::describe(tx, repo, accepted.id(), &said)?;
                Ok(accepted.id())
            })
            .unwrap()
    }

    fn accept_pr(&self, id: &str, head_repo: u64, merge: Option<&str>) -> DeliveryId {
        self.accept_pr_as(id, "opened", head_repo, merge)
    }

    fn accept_pr_as(
        &self,
        id: &str,
        action: &'static str,
        head_repo: u64,
        merge: Option<&str>,
    ) -> DeliveryId {
        let (id, merge) = (id.to_owned(), merge.map(str::to_owned));
        let head_sha = if id.contains("moved") { "f" } else { "c" }.repeat(40);
        let base_sha = "d".repeat(40);
        let (repo, head_sha, base_sha) = (self.github_repo, head_sha, base_sha);
        self.store
            .writer()
            .write(move |tx| {
                let terms = PrTerms {
                    number: if id.contains("twin") { 8 } else { 7 },
                    action,
                    draft: false,
                    head_ref: "feature",
                    head_sha: &head_sha,
                    head_repo,
                    base_ref: "main",
                    base_sha: &base_sha,
                    merge_sha: merge.as_deref(),
                    // 2026-01-01T00:00:00Z
                    updated: id
                        .contains("dated")
                        .then_some(UnixMillis(1_767_225_600_000)),
                };
                intake::accept(
                    tx,
                    repo,
                    &NewDelivery {
                        authentication: sentinel_store::intake::Authentication::SignedWebhook,
                        provider: "github",
                        external_id: &id,
                        event: "pull_request",
                        ref_name: "refs/heads/main",
                        old_sha: &base_sha,
                        new_sha: merge.as_deref().unwrap_or(&head_sha),
                    },
                    Some(&terms),
                    UnixMillis::now(),
                )
                .map(|accepted| accepted.id())
            })
            .unwrap()
    }

    fn accept_merge_group(
        &self,
        id: &str,
        action: &str,
        head_sha: &str,
        base_sha: &str,
    ) -> DeliveryId {
        let (id, action) = (id.to_owned(), action.to_owned());
        let (head_sha, base_sha) = (head_sha.to_owned(), base_sha.to_owned());
        let repo = self.github_repo;
        self.store
            .writer()
            .write(move |tx| {
                let terms = intake::MergeTerms {
                    action: &action,
                    head_ref: &queue_ref(&base_sha),
                    head_sha: &head_sha,
                    base_ref: "main",
                    base_sha: &base_sha,
                    head_repo: GITHUB_REPO_ID,
                    reason: (action == "destroyed").then_some("merged"),
                };
                intake::accept_merge_group(
                    tx,
                    repo,
                    &NewDelivery {
                        authentication: sentinel_store::intake::Authentication::SignedWebhook,
                        provider: "github",
                        external_id: &id,
                        event: "merge_group",
                        ref_name: "refs/heads/main",
                        old_sha: &base_sha,
                        new_sha: &head_sha,
                    },
                    &terms,
                    UnixMillis::now(),
                )
                .map(|accepted| accepted.id())
            })
            .unwrap()
    }

    fn checks_of(&self, run: sentinel_core::RunId) -> Vec<(String, String, String)> {
        self.store
            .read(move |c| {
                let mut stmt = c.prepare(
                    "SELECT name, head_sha, status FROM check_publications WHERE run_id = ?1
                     ORDER BY name",
                )?;
                let rows =
                    stmt.query_map([run.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
            })
            .unwrap()
    }

    fn runs(&self) -> i64 {
        self.store
            .read(|c| Ok(c.query_row("SELECT count(*) FROM runs", [], |r| r.get(0))?))
            .unwrap()
    }

    fn validate(&self, id: DeliveryId) -> intake::Delivery {
        self.store
            .writer()
            .write(|tx| intake::resolve_due(tx, UnixMillis::now(), 64))
            .unwrap();
        self.store.read(move |c| intake::get(c, id)).unwrap()
    }

    fn resolve(&self, id: DeliveryId) -> (Outcome, intake::Delivery) {
        self.resolve_with(&self.resolver, id)
    }

    fn resolve_with(&self, resolver: &Resolver, id: DeliveryId) -> (Outcome, intake::Delivery) {
        let delivery = self.store.read(move |c| intake::get(c, id)).unwrap();
        let outcome = resolver.resolve(&delivery, UnixMillis::now()).unwrap();
        let row = self.store.read(move |c| intake::get(c, id)).unwrap();
        (outcome, row)
    }

    fn spec_of(&self, run: sentinel_core::RunId) -> sentinel_pipeline::RunSpec {
        self.store
            .read(move |c| runs::get_run_spec(c, self.tenant, run))
            .unwrap()
    }

    fn provenance_of(&self, run: sentinel_core::RunId) -> provenance::RunProvenance {
        self.store
            .read(move |c| provenance::of_run(c, run))
            .unwrap()
            .unwrap()
    }
}

#[test]
fn a_push_resolves_through_the_policy_and_dispatches_with_exact_provenance() {
    prerequisites();
    let f = fixture();
    let head = f.commits[1].clone();
    let accepted = f.accept_push("push-1", REF, &f.commits[0], &head);
    let delivery = f.validate(accepted);
    assert_eq!(delivery.state, State::Ready);
    let (outcome, delivery) = f.resolve(accepted);
    let Outcome::Dispatched { run, .. } = outcome else {
        panic!("expected a dispatch, got {outcome:?}");
    };
    assert_eq!(delivery.state, State::Dispatched);
    assert_eq!(delivery.run, Some(run));
    let spec = f.spec_of(run);
    assert_eq!(spec.source.sha, head);
    assert_eq!(spec.source.repo, f.remote);
    assert_eq!(spec.source.ref_name.as_deref(), Some(REF));
    assert_eq!(spec.pipeline.jobs.len(), 1);
    let recorded = f.provenance_of(run);
    assert_eq!(recorded.trigger, "push");
    assert_eq!(recorded.provider.as_deref(), Some("generic"));
    assert_eq!(recorded.delivery, Some(accepted));
    assert_eq!(recorded.ref_name.as_deref(), Some(REF));
    assert_eq!(recorded.old_sha.as_deref(), Some(f.commits[0].as_str()));
    assert_eq!(recorded.new_sha.as_deref(), Some(head.as_str()));
    assert_eq!(recorded.pipeline_sha, head);
    assert_eq!(recorded.pipeline_path.as_deref(), Some(".sentinel.yml"));
    assert!(recorded.head_sha.is_none() && recorded.pr_number.is_none());
    let view = f
        .store
        .read(move |c| status::run(c, f.tenant, run))
        .unwrap();
    assert_eq!(view.trigger.as_deref(), Some("push"));

    let again = f.accept_push("push-2", REF, &f.commits[0], &head);
    let _ = f.validate(again);
    let (outcome, row) = f.resolve(again);
    assert_eq!(outcome, Outcome::Ignored("duplicate"));
    assert_eq!(row.reason.as_deref(), Some("duplicate"));
    let earlier = f.accept_push("push-0", REF, &"9".repeat(40), &f.commits[0]);
    let _ = f.validate(earlier);
    let (outcome, row) = f.resolve(earlier);
    assert_eq!(outcome, Outcome::Ignored("superseded"));
    assert_eq!(row.reason.as_deref(), Some("superseded"));
    let runs: i64 = f
        .store
        .read(|c| Ok(c.query_row("SELECT count(*) FROM runs", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(runs, 1);
}

#[test]
fn out_of_order_pushes_never_dispatch_behind_or_cancel_the_tip() {
    prerequisites();
    let f = fixture();
    let repo_git = Repo {
        git: f.dir.path().join("repo"),
    };
    let grouped = "schema: 1\non: [push]\nconcurrency:\n  group: \"${{ repo.id }}:${{ event.key }}\"\n  cancel_in_progress: true\njobs:\n  build:\n    image: IMAGE\n    steps: [{ id: s, run: 'true' }]\n"
        .replace("IMAGE", IMAGE);
    let a = repo_git.rev("HEAD");
    let b = repo_git.commit("b", &[(".sentinel.yml", &grouped)]);
    let c = repo_git.commit("c", &[("src/lib.txt", "c\n")]);
    let d = repo_git.commit("d", &[("src/lib.txt", "d\n")]);

    let tip = f.accept_push("push-d", REF, &c, &d);
    let _ = f.validate(tip);
    let (outcome, _) = f.resolve(tip);
    let Outcome::Dispatched { run: tip_run, .. } = outcome else {
        panic!("the tip dispatches: {outcome:?}");
    };
    let stale = f.accept_push("push-b", REF, &a, &b);
    let _ = f.validate(stale);
    let (outcome, row) = f.resolve(stale);
    assert_eq!(outcome, Outcome::Ignored("superseded"));
    assert_eq!(row.reason.as_deref(), Some("superseded"));
    let stale = f.accept_push("push-c", REF, &b, &c);
    let _ = f.validate(stale);
    let (outcome, _) = f.resolve(stale);
    assert_eq!(outcome, Outcome::Ignored("superseded"));

    let (runs, cancelled): (i64, i64) = f
        .store
        .read(move |c| {
            Ok(c.query_row(
                "SELECT count(*), coalesce(sum(cancel_requested), 0) FROM runs",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!((runs, cancelled), (1, 0), "only the tip ran, uncancelled");
    assert_eq!(f.spec_of(tip_run).source.sha, d);

    let rewind = f.accept_push("push-rewind", REF, &d, &b);
    let _ = f.validate(rewind);
    let (outcome, _) = f.resolve(rewind);
    assert_matches!(
        outcome,
        Outcome::Dispatched { .. },
        "a forced rewind runs: {outcome:?}"
    );
}

/// A webhook that is sent again says nothing about that.
#[test]
fn a_push_that_comes_after_its_branch_was_rewritten_or_deleted_runs_nothing() {
    prerequisites();
    let f = fixture();
    let git = Repo {
        git: f.dir.path().join("repo"),
    };
    let reset = |to: &str| {
        run(Command::new("git")
            .args(["reset", "-q", "--hard", to])
            .current_dir(&git.git));
    };
    let first = git.rev("HEAD");
    let on = pipeline("{push: {}, delete: {}}");
    let lost = git.commit("lost", &[(".sentinel.yml", &on)]);
    reset(&first);
    let b = git.commit("b", &[(".sentinel.yml", &on), ("src/lib.txt", "b\n")]);
    let c = git.commit("c", &[("src/lib.txt", "c\n")]);
    let push = |id: &str, reference: &str, old: &str, new: &str| {
        let accepted = f.accept_push(id, reference, old, new);
        let _ = f.validate(accepted);
        f.resolve(accepted).0
    };
    assert_matches!(push("b", REF, &lost, &b), Outcome::Dispatched { .. });
    assert_matches!(push("c", REF, &b, &c), Outcome::Dispatched { .. });
    assert_eq!(
        push("lost", REF, &first, &lost),
        Outcome::Ignored("superseded")
    );
    assert_eq!(f.runs(), 2);

    // The branch is rewritten and the push before that one never came: this is what stands there now.
    reset(&first);
    let now = git.commit("now", &[(".sentinel.yml", &on), ("src/lib.txt", "now\n")]);
    assert_matches!(
        push("now", REF, &"9".repeat(40), &now),
        Outcome::Dispatched { .. }
    );

    let topic = "refs/heads/feature/a";
    assert_matches!(push("gone", topic, &b, GONE), Outcome::Dispatched { .. });
    assert_eq!(
        push("before-gone", topic, &first, &lost),
        Outcome::Ignored("superseded")
    );
    // Its deletion is told after somebody made it again.
    run(Command::new("git")
        .args(["branch", "feature/a"])
        .current_dir(&git.git));
    assert_eq!(
        push("gone-before", topic, &lost, GONE),
        Outcome::Ignored("superseded")
    );
    assert_eq!(f.runs(), 4);
}

/// One push runs every named pipeline the document declares for it: each gets its own run, its own
/// jobs and its own check namespace, and a pipeline declared for another trigger is untouched.
#[test]
fn one_push_runs_every_named_pipeline_it_matches() {
    prerequisites();
    let f = fixture();
    let repo_git = Repo {
        git: f.dir.path().join("repo"),
    };
    let document = format!(
        "schema: 1
pipelines:
  build:
    on: [push]
    jobs:
      test:
        image: {IMAGE}
        steps: [{{ id: s, run: 'true' }}]
  docs:
    on: [push]
    jobs:
      test:
        image: {IMAGE}
        steps: [{{ id: s, run: 'true' }}]
  review:
    on: [pull_request]
    jobs:
      test:
        image: {IMAGE}
        steps: [{{ id: s, run: 'true' }}]
"
    );
    let base = repo_git.rev("HEAD");
    let head = repo_git.commit("many", &[(".sentinel.yml", &document)]);
    let delivery = f.accept_push("push-many", REF, &base, &head);
    let _ = f.validate(delivery);
    let (outcome, row) = f.resolve(delivery);
    let Outcome::Dispatched { run: named_run, .. } = outcome else {
        panic!("a push the document declares dispatches: {outcome:?}");
    };
    assert_eq!(row.state, State::Dispatched);
    assert_eq!(row.run, Some(named_run));

    let runs: Vec<(sentinel_core::RunId, Option<String>)> = f
        .store
        .read(|c| {
            Ok(
                c.prepare("SELECT id, pipeline FROM runs ORDER BY pipeline")?
                    .query_map([], |r| {
                        Ok((
                            sentinel_core::RunId::from_bytes(r.get(0)?).map_err(|_| {
                                rusqlite::Error::InvalidColumnType(
                                    0,
                                    "id".into(),
                                    rusqlite::types::Type::Blob,
                                )
                            })?,
                            r.get(1)?,
                        ))
                    })?
                    .collect::<std::result::Result<Vec<_>, rusqlite::Error>>()?,
            )
        })
        .unwrap();
    assert_eq!(
        runs.iter()
            .map(|(_, name)| name.as_deref())
            .collect::<Vec<_>>(),
        [Some("build"), Some("docs")],
        "the pull-request pipeline did not run"
    );
    for (run, _) in &runs {
        let run = *run;
        let recorded = f
            .store
            .read(move |c| provenance::of_run(c, run))
            .unwrap()
            .expect("every run carries provenance");
        assert_eq!(
            recorded.delivery,
            Some(delivery),
            "each run names the delivery that produced it"
        );
        assert_eq!(recorded.trigger, "push");
        let view = f
            .store
            .read(move |c| status::run(c, f.tenant, run))
            .unwrap();
        assert_eq!(view.jobs.len(), 1);
        assert_eq!(view.jobs[0].name, "test", "every pipeline ran its own jobs");
    }
    // The delivery names one of the runs it produced.
    assert_eq!(runs[0].0, named_run);
}

#[test]
fn a_push_to_the_default_branch_keeps_which_pipelines_it_starts() {
    prerequisites();
    let f = fixture();
    let repo_git = Repo {
        git: f.dir.path().join("repo"),
    };
    let repo = f.repo;
    let known = || {
        f.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT pushed_ref, pushed_pipelines FROM repos WHERE id = ?1",
                    [repo.as_bytes()],
                    |r| {
                        Ok((
                            r.get::<_, Option<String>>(0)?,
                            r.get::<_, Option<String>>(1)?,
                        ))
                    },
                )?)
            })
            .unwrap()
    };
    let file = |pipelines: &[(&str, &str)]| {
        let mut text = pipeline("[push]") + "pipelines:\n";
        for (name, on) in pipelines {
            text += &format!(
                "  {name}:\n    on: {on}\n    jobs:\n      j: {{ image: {IMAGE}, steps: [{{ id: s, run: 'true' }}] }}\n"
            );
        }
        text
    };
    let mut tip = repo_git.rev("HEAD");
    let mut push = |id: &str, on: &str, text: Option<&str>| {
        let new = match text {
            Some(text) => repo_git.commit(id, &[(".sentinel.yml", text)]),
            None => {
                run(Command::new("git")
                    .args(["rm", "-q", ".sentinel.yml"])
                    .current_dir(&repo_git.git));
                repo_git.commit(id, &[("src/gone.txt", "gone\n")])
            }
        };
        let accepted = f.accept_push(id, on, &tip, &new);
        let _ = f.validate(accepted);
        tip = new;
        f.resolve(accepted).0
    };
    f.store
        .writer()
        .write(move |tx| sentinel_store::forge_repos::set_default_branch(tx, repo, Some("main")))
        .unwrap();
    assert_eq!(known(), (None, None));
    let two = file(&[("tests", "[push]"), ("review", "[pull_request]")]);
    let is = |names: &str| (Some(REF.to_owned()), Some(names.to_owned()));
    push("start", REF, Some(&two));
    assert_eq!(known(), is(r#"[null,"tests"]"#));
    let renamed = file(&[("unit", "[push]")]);
    push("beside", "refs/heads/release/1", Some(&renamed));
    assert_eq!(known(), is(r#"[null,"tests"]"#), "of another branch");
    push("broken", REF, Some("schema: 1\njobs: []\n"));
    assert_eq!(known(), is(r#"[null,"tests"]"#), "nobody can read the file");
    push("renamed", REF, Some(&renamed));
    assert_eq!(known(), is(r#"[null,"unit"]"#));
    push("none", REF, None);
    assert_eq!(known(), is("[]"));
}

#[test]
fn a_pipeline_that_cannot_run_does_not_stop_the_others_of_its_document() {
    prerequisites();
    let f = fixture();
    let repo_git = Repo {
        git: f.dir.path().join("repo"),
    };
    let named = |name: &str, image: &str| {
        format!(
            "  {name}:\n    on: [push]\n    jobs:\n      work:\n        image: {image}\n        steps: [{{ id: s, run: 'true' }}]\n"
        )
    };
    let document = format!(
        "schema: 1\npipelines:\n{}{}",
        named("check", IMAGE),
        named("release", "busybox:latest"),
    );
    let base = repo_git.rev("HEAD");
    let head = repo_git.commit("partial", &[(".sentinel.yml", &document)]);
    let delivery = f.accept_push("push-partial", REF, &base, &head);
    let _ = f.validate(delivery);
    let (outcome, row) = f.resolve(delivery);
    let Outcome::Dispatched { run, refused } = outcome else {
        panic!("the pipeline that can run does: {outcome:?}");
    };
    let refused = refused.expect("the other one is named");
    assert!(
        refused.starts_with("pipelines.release: jobs.work.image: "),
        "{refused}"
    );
    assert_eq!(row.run, Some(run));
    assert_eq!(row.reason.as_deref(), Some(intake::PIPELINES_REFUSED));
    let ran: Vec<Option<String>> = f
        .store
        .read(|c| {
            Ok(c.prepare("SELECT pipeline FROM runs")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(ran, [Some("check".to_owned())]);
}

/// A wildcard-admitted push is unprotected: anyone with push rights to any branch could produce it.
#[test]
fn a_push_is_protected_only_for_a_ref_the_binding_names_exactly() {
    use sentinel_protocol::cache::Trust;
    prerequisites();
    let f = fixture();
    let accepted = f.accept_push("push-trust", REF, &f.commits[0], &f.commits[1]);
    let _ = f.validate(accepted);
    let (outcome, _) = f.resolve(accepted);
    let Outcome::Dispatched { run, .. } = outcome else {
        panic!("expected a dispatch, got {outcome:?}");
    };
    let repo = f.repo;
    let trust = |store: &Store| {
        store
            .read(move |c| provenance::cache_trust(c, run, repo))
            .unwrap()
    };
    assert_eq!(trust(&f.store), Trust::Unprotected, "wildcard-admitted");
    let exact = serde_json::to_vec(&Binding {
        remote: f.remote.clone(),
        allowed_refs: vec![REF.into(), "refs/heads/*".into()],
        pipeline_path: ".sentinel.yml".into(),
        trust: String::new(),
    })
    .unwrap();
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE source_bindings SET binding = ?1 WHERE repo_id = ?2",
                (exact, repo.as_bytes().as_slice()),
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(trust(&f.store), Trust::Protected, "named exactly");
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE source_bindings SET revoked = 1 WHERE repo_id = ?1",
                [repo.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(trust(&f.store), Trust::Unprotected, "revoked");
}

#[test]
fn the_policy_refuses_branches_it_does_not_declare() {
    prerequisites();
    let f = fixture();
    let accepted = f.accept_push("dev-1", "refs/heads/dev", &f.commits[1], &f.commits[2]);
    let _ = f.validate(accepted);
    let (outcome, row) = f.resolve(accepted);
    assert_eq!(outcome, Outcome::Ignored("no_trigger"));
    assert_eq!(row.reason.as_deref(), Some("no_trigger"));
}

/// The deleted branch's own pipeline wanted nothing to do with deletions; the default branch's is the one that counts.
#[test]
fn a_deletion_runs_the_default_branch_for_whoever_declares_it() {
    prerequisites();
    let f = fixture();
    let git = Repo {
        git: f.dir.path().join("repo"),
    };
    let topic = "refs/heads/feature/a";
    let old = f.commits[2].clone();
    let ignored = |id: &str, reference: &str| {
        let accepted = f.accept_push(id, reference, &old, GONE);
        assert_eq!(f.validate(accepted).state, State::Ready, "{id}");
        assert_eq!(
            f.resolve(accepted).0,
            Outcome::Ignored("ref_deleted"),
            "{id}"
        );
    };
    ignored("no-file", topic);
    git.commit("push only", &[(".sentinel.yml", &pipeline("[push]"))]);
    ignored("not-declared", topic);
    assert_eq!(f.runs(), 0);

    let on = "{push: {}, delete: {branches: [\"feature/*\", \"sentinel-*\"]}}";
    let tip = git.commit("cleanup", &[(".sentinel.yml", &pipeline(on))]);
    ignored("other-branch", "refs/heads/dev");
    ignored("tag", "refs/tags/v1");
    ignored("import", "refs/heads/sentinel-import-0123456789abcdef");

    let deleted = |id: &str| {
        let accepted = f.accept_push(id, topic, &old, GONE);
        let _ = f.validate(accepted);
        let (outcome, _) = f.resolve(accepted);
        let Outcome::Dispatched { run, .. } = outcome else {
            panic!("{id}: {outcome:?}");
        };
        run
    };
    let run = deleted("wanted");
    let spec = f.spec_of(run);
    assert_eq!(spec.source.sha, tip);
    assert_eq!(spec.source.ref_name.as_deref(), Some(REF));
    let recorded = f.provenance_of(run);
    assert_eq!(recorded.trigger, "delete");
    assert_eq!(recorded.ref_name.as_deref(), Some(REF));
    assert_eq!(recorded.new_sha.as_deref(), Some(&*tip));
    let facts = f
        .store
        .read(move |c| provenance::event_facts(c, run))
        .unwrap();
    assert_eq!(facts.name, "delete");
    assert_eq!(facts.deleted_ref.as_deref(), Some(topic));
    assert_eq!(facts.previous_sha.as_deref(), Some(&*old));
    assert_eq!(
        facts.key, "feature/a",
        "a group by key leaves main's runs alone"
    );
    assert_eq!(facts.branch.as_deref(), Some("main"));
    assert!(f.checks_of(run).is_empty());

    // Made again at the same commit and deleted again: that is a second deletion.
    assert_ne!(deleted("again"), run);
    assert_eq!(f.runs(), 2);

    // The branch of an import is known by its whole name.
    let own = f.accept_push("own", "refs/heads/sentinel-import-mine", &old, GONE);
    let _ = f.validate(own);
    assert!(matches!(f.resolve(own).0, Outcome::Dispatched { .. }));

    // A push that was on its way when the branch went comes too late.
    let late = f.accept_push("late", topic, &f.commits[1], &old);
    let _ = f.validate(late);
    assert_eq!(f.resolve(late).0, Outcome::Ignored("superseded"));

    // Polling tells of the same deletion.
    let (repo, before) = (f.repo, old.clone());
    let polled = f
        .store
        .writer()
        .write(move |tx| {
            let delivery = NewDelivery {
                authentication: sentinel_store::intake::Authentication::Observed,
                provider: "poll",
                external_id: "polled",
                event: "ref_update",
                ref_name: topic,
                old_sha: &before,
                new_sha: GONE,
            };
            intake::accept(tx, repo, &delivery, None, UnixMillis::now()).map(|a| a.id())
        })
        .unwrap();
    let _ = f.validate(polled);
    assert_eq!(f.resolve(polled).0, Outcome::Ignored("duplicate"));
}

/// No hook of a plain Git server names it, and without it a pass on any branch would stand for the repository.
#[test]
fn a_git_server_that_only_sends_hooks_is_asked_for_its_default_branch() {
    prerequisites();
    let f = fixture();
    let named = |repo| {
        f.store
            .read(|c| sentinel_store::forge_repos::default_branch(c, repo))
            .unwrap()
    };
    let head = |to: &[&str]| {
        run(Command::new("git")
            .args(to)
            .current_dir(f.dir.path().join("repo")));
    };
    let push = |id: &str, old: usize, new: usize| {
        let accepted = f.accept_push(id, REF, &f.commits[old], &f.commits[new]);
        let _ = f.validate(accepted);
        f.resolve(accepted).0
    };
    assert_eq!(named(f.repo), None);
    assert!(matches!(push("one", 5, 0), Outcome::Dispatched { .. }));
    assert_eq!(named(f.repo).as_deref(), Some("main"));

    // Within the day only an answer that is read anyway tells of the change.
    head(&["symbolic-ref", "HEAD", "refs/heads/dev"]);
    assert!(matches!(push("two", 0, 1), Outcome::Dispatched { .. }));
    assert_eq!(named(f.repo).as_deref(), Some("main"));
    let gone = f.accept_push("gone", "refs/heads/feature/a", &f.commits[2], GONE);
    let _ = f.validate(gone);
    assert_eq!(f.resolve(gone).0, Outcome::Ignored("ref_deleted"));
    assert_eq!(named(f.repo).as_deref(), Some("dev"));

    let binding = f.resolver.source(f.repo).unwrap().unwrap();
    let budget = Duration::from_secs(30);
    head(&["symbolic-ref", "HEAD", REF]);
    f.resolver
        .committed(&binding, "refs/heads/dev", None, budget)
        .unwrap();
    assert_eq!(named(f.repo).as_deref(), Some("main"));
    head(&["update-ref", "--no-deref", "HEAD", &f.commits[2]]);
    f.resolver.branches(&binding, budget).unwrap();
    assert_eq!(named(f.repo), None, "a detached HEAD is no branch");
    head(&["symbolic-ref", "HEAD", REF]);
    f.resolver.overview(&binding, budget).unwrap();
    assert_eq!(named(f.repo).as_deref(), Some("main"));
}

/// GitHub sends what an App's token does to that App as well, a deletion included.
#[test]
fn what_a_job_deletes_starts_no_run() {
    prerequisites();
    let f = fixture();
    for (name, app, runs) in [
        ("own", Some("shared"), false),
        ("other-app", Some("renovate"), true),
        ("person", None, true),
    ] {
        let (resolver, _stub) = app_resolver(&f, name, MergeFetch::new(pipeline("[delete]")));
        // Jobs may not write to this ref, and yet the run is one of main, where they may.
        let accepted = f.accept_github_push(name, "refs/heads/topic", GONE, app);
        let _ = f.validate(accepted);
        let (outcome, _) = f.resolve_with(&resolver, accepted);
        if runs {
            let Outcome::Dispatched { run, .. } = outcome else {
                panic!("{name}: {outcome:?}");
            };
            assert!(f.checks_of(run).is_empty(), "{name}");
        } else {
            assert_eq!(outcome, Outcome::Ignored("own_token"), "{name}");
        }
    }
    // A failure has no commit to stand on either.
    let (resolver, _stub) = app_resolver(&f, "broken", MergeFetch::new("jobs: []".into()));
    let accepted = f.accept_github_push("broken", "refs/heads/topic", GONE, None);
    let _ = f.validate(accepted);
    assert_matches!(
        f.resolve_with(&resolver, accepted).0,
        Outcome::Failed {
            reason: "pipeline_invalid",
            ..
        }
    );
    let checks: i64 = f
        .store
        .read(|c| Ok(c.query_row("SELECT count(*) FROM check_publications", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(checks, 0);
}

#[test]
fn tags_are_peeled_to_their_commit_for_checkout() {
    prerequisites();
    let f = fixture();
    let accepted = f.accept_push("tag-1", "refs/tags/v1", &"0".repeat(40), &f.tag_object);
    let _ = f.validate(accepted);
    let (outcome, _) = f.resolve(accepted);
    let Outcome::Dispatched { run, .. } = outcome else {
        panic!("expected a tag dispatch, got {outcome:?}");
    };
    let spec = f.spec_of(run);
    assert_eq!(spec.source.sha, f.tag_commit);
    assert_ne!(spec.source.sha, f.tag_object);
    assert_eq!(spec.source.ref_name.as_deref(), Some("refs/tags/v1"));
    let recorded = f.provenance_of(run);
    assert_eq!(recorded.trigger, "tag");
    assert_eq!(recorded.new_sha.as_deref(), Some(f.tag_object.as_str()));
    assert_eq!(recorded.pipeline_sha, f.tag_commit);
}

#[test]
fn missing_and_invalid_sources_and_unknown_images_settle_explicitly() {
    prerequisites();
    let f = fixture();
    for (id, commit, reason) in [
        ("broken-1", &f.commits[4], "pipeline_invalid"),
        ("unknown-1", &f.commits[3], "image_unresolved"),
    ] {
        let accepted = f.accept_push(id, REF, &f.commits[0], commit);
        let _ = f.validate(accepted);
        let (outcome, row) = f.resolve(accepted);
        assert_matches!(outcome, Outcome::Failed {
                    reason: got,
                    ..
                } if got == reason, "{id}: {outcome:?}");
        let detail = outcome.into_detail();
        let expected = match reason {
            "pipeline_invalid" => Some("on: required"),
            "image_unresolved" => {
                Some("jobs.build.image: registry-1.docker.io has no tag `latest` of it")
            }
            _ => None,
        };
        assert_eq!(detail.is_some(), expected.is_some(), "{id}: {detail:?}");
        if let (Some(detail), Some(expected)) = (&detail, expected) {
            assert!(detail.starts_with(expected), "{id}: {detail}");
        }
        assert_eq!(row.state, State::Failed);
        assert_eq!(row.reason.as_deref(), Some(reason));
        assert_eq!(f.told(id).1, detail, "{id} keeps the reason for its author");
        let runs: i64 = f
            .store
            .read(|c| Ok(c.query_row("SELECT count(*) FROM runs", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(runs, 0, "{id} must not leave a run");
    }
}

#[test]
fn a_repository_without_a_pipeline_is_no_failure() {
    prerequisites();
    let f = fixture();
    let accepted = f.accept_push("missing-1", REF, &f.commits[0], &f.commits[5]);
    let _ = f.validate(accepted);
    let (outcome, row) = f.resolve(accepted);
    assert_eq!(outcome, Outcome::Ignored("no_pipeline"));
    assert_eq!(row.state, State::Ignored);
}

#[test]
fn a_tag_becomes_the_digest_it_had_when_the_run_was_created() {
    prerequisites();
    let f = fixture();
    let digest = |c: &str| format!("sha256:{}", c.repeat(64));
    f.registry.tag("library/busybox:latest", &digest("a"));
    let accepted = f.accept_push("tagged-1", REF, &f.commits[0], &f.commits[3]);
    let _ = f.validate(accepted);
    let (outcome, _) = f.resolve(accepted);
    let Outcome::Dispatched { run, refused: None } = outcome else {
        panic!("{outcome:?}");
    };
    let image = |run| {
        let tenant = f.tenant;
        f.store
            .read(move |c| sentinel_store::runs::images(c, tenant, run))
            .unwrap()
            .remove(0)
    };
    assert_eq!(image(run).image, "busybox:latest");
    assert_eq!(image(run).digest, Some(digest("a")));
    assert_eq!(f.spec_of(run).images[0].digest, Some(digest("a")));

    // The tag moves on; the job that runs again does not.
    f.registry.tag("library/busybox:latest", &digest("b"));
    let tenant = f.tenant;
    f.store
        .writer()
        .write(move |tx| {
            let job = sentinel_store::runs::run_jobs(tx, tenant, run)?[0].0;
            tx.execute(
                "UPDATE jobs SET state_code = 19 WHERE id = ?1",
                [job.as_bytes()],
            )?;
            sentinel_store::runs::rerun_job(
                tx,
                tenant,
                job,
                sentinel_core::UserId::new(),
                UnixMillis::now(),
            )
        })
        .unwrap();
    assert_eq!(image(run).digest, Some(digest("a")));
}

/// Gives every commit the same pipeline.
struct Text(&'static str);

impl Fetch for Text {
    fn file_at(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        Ok(sentinel_git::FetchedFile {
            commit: request.sha.to_owned(),
            bytes: self.0.as_bytes().to_vec(),
        })
    }

    fn merge_at(
        &self,
        _: MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        Err(sentinel_git::Error::Merge)
    }

    fn is_ancestor(&self, _: AncestryRequest<'_>) -> Result<bool, sentinel_git::Error> {
        Ok(false)
    }
}

#[test]
fn a_services_tag_is_resolved_with_the_jobs_and_one_that_does_not_exist_is_named() {
    prerequisites();
    let f = fixture();
    let digest = format!("sha256:{}", "d".repeat(64));
    let resolver = Resolver::new(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        Arc::new(Text(
            "schema: 1\non: [push]\njobs:\n  build:\n    image: busybox\n    services: {db: {image: 'postgres:17'}}\n    steps: [{ id: s, run: 'true' }]\n",
        )),
        Arc::new(sentinel_intake::GitLister),
        f.dir.path().join("work-services"),
        Config::default(),
    )
    .unwrap()
    .with_images(Arc::new(sentinel_intake::Images::of_origin(&f.registry.origin)));
    let resolve = |id: &str, from: usize| {
        let accepted = f.accept_push(id, REF, &f.commits[from], &f.commits[from + 1]);
        let _ = f.validate(accepted);
        let delivery = f.store.read(move |c| intake::get(c, accepted)).unwrap();
        resolver.resolve(&delivery, UnixMillis::now()).unwrap()
    };
    f.registry.tag("library/busybox:latest", &digest);
    let Outcome::Failed {
        reason: "image_unresolved",
        detail: Some(detail),
    } = resolve("absent", 0)
    else {
        panic!("a run whose service has no image");
    };
    assert_eq!(
        detail,
        "jobs.build.services.db.image: registry-1.docker.io has no tag `17` of it"
    );

    f.registry.tag("library/postgres:17", &digest);
    let Outcome::Dispatched { run, refused: None } = resolve("there", 1) else {
        panic!("the service's image is there now");
    };
    assert_eq!(f.spec_of(run).services[0][0].digest, Some(digest.clone()));
    let tenant = f.tenant;
    let images = f
        .store
        .read(move |c| sentinel_store::runs::images(c, tenant, run))
        .unwrap();
    assert_eq!(images.len(), 2);
    assert_eq!(images[1].service.as_deref(), Some("db"));
    assert_eq!(images[1].digest, Some(digest));
}

#[test]
fn a_private_image_is_resolved_with_the_job_s_credential_however_the_event_came() {
    prerequisites();
    let f = fixture();
    let digest = format!("sha256:{}", "c".repeat(64));
    f.registry.tag("acme/ci:1", &digest);
    f.registry.private("acme/ci", "dTpw");
    let owner = f
        .store
        .read(|c| Ok(c.query_row("SELECT id FROM users LIMIT 1", [], |r| r.get(0))?))
        .map(|id| UserId::from_bytes(id).unwrap())
        .unwrap();
    let (tenant, repo, key) = (f.tenant, f.repo, Arc::clone(&f.key));
    f.store
        .writer()
        .write(move |tx| {
            use sentinel_store::secrets::{self, Scope};
            let principal = Principal::new(owner, Permissions::ALL, None, None);
            let admin = sentinel_core::auth::Role::TenantAdmin;
            auth::set_membership(tx, principal, tenant, owner, admin)?;
            let now = UnixMillis::now();
            let update = secrets::Update {
                scope: Scope::Repo(repo),
                name: "REGISTRY",
                expected: 0,
                value: br#"{"auths":{"ghcr.io":{"auth":"dTpw"}}}"#,
            };
            let secret = secrets::put(tx, principal, update, &key, now)?.id;
            let binding = secrets::Binding {
                repo,
                job: "build".into(),
                step: String::new(),
                name: "REGISTRY".into(),
                secret,
                override_tenant: false,
            };
            secrets::bind(tx, principal, &binding, now)
        })
        .unwrap();
    let resolver = Resolver::new(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        Arc::new(Text(
            "schema: 1\non: [push]\njobs:\n  build:\n    image: ghcr.io/acme/ci:1\n    secrets: [REGISTRY]\n    registry_auth: REGISTRY\n    steps: [{ id: s, run: 'true' }]\n",
        )),
        Arc::new(sentinel_intake::GitLister),
        f.dir.path().join("work-private"),
        Config::default(),
    )
    .unwrap()
    .with_images(Arc::new(sentinel_intake::Images::of_origin(&f.registry.origin)));
    let resolve = |id: &str, from: usize, authenticated: bool| {
        let accepted = if authenticated {
            f.accept_push(id, REF, &f.commits[from], &f.commits[from + 1])
        } else {
            let (id, old, new) = (
                id.to_owned(),
                f.commits[from].clone(),
                f.commits[from + 1].clone(),
            );
            f.store
                .writer()
                .write(move |tx| {
                    let polled = NewDelivery {
                        authentication: sentinel_store::intake::Authentication::Observed,
                        provider: "generic",
                        external_id: &id,
                        event: "ref_update",
                        ref_name: REF,
                        old_sha: &old,
                        new_sha: &new,
                    };
                    intake::accept(tx, repo, &polled, None, UnixMillis::now()).map(|a| a.id())
                })
                .unwrap()
        };
        let _ = f.validate(accepted);
        let delivery = f.store.read(move |c| intake::get(c, accepted)).unwrap();
        resolver.resolve(&delivery, UnixMillis::now()).unwrap()
    };
    let outcome = resolve("polled-1", 0, false);
    assert_matches!(outcome, Outcome::Dispatched { .. });
    let outcome = resolve("signed-1", 1, true);
    assert_matches!(outcome, Outcome::Dispatched { .. });
    let used: Vec<(String, String, bool)> = f
        .store
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT action, result, attempt_id IS NULL FROM secret_audit WHERE action = 'use'",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    let one = ("use".to_owned(), "ok".to_owned(), true);
    assert_eq!(used, [one.clone(), one]);

    f.store
        .writer()
        .write(move |tx| {
            use sentinel_store::secrets::{self, Guard, Scope};
            let principal = Principal::new(owner, Permissions::ALL, None, None);
            let (scope, now) = (Scope::Repo(repo), UnixMillis::now());
            let owner = sentinel_store::auth::Authority::credential(principal);
            secrets::require_approval(tx, &owner, scope, "REGISTRY", Guard::Admins, now)
        })
        .unwrap();
    let outcome = format!("{:?}", resolve("signed-2", 2, true));
    assert!(
        outcome.contains("REGISTRY is given only to a job that was approved"),
        "{outcome}"
    );
    let uses: i64 = f
        .store
        .read(|c| {
            let sql = "SELECT COUNT(*) FROM secret_audit WHERE action = 'use'";
            Ok(c.query_row(sql, [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(uses, 2, "it was not read");
}

#[test]
fn a_push_waits_as_long_as_the_registry_limits_requests_and_then_runs() {
    prerequisites();
    let f = fixture();
    let digest = format!("sha256:{}", "a".repeat(64));
    f.registry.tag("library/busybox:latest", &digest);
    f.registry.limited("retry-after: 2\r\n");
    let accepted = f.accept_push("limited-1", REF, &f.commits[0], &f.commits[3]);
    let _ = f.validate(accepted);
    // More often than any budget of attempts allows.
    for _ in 0..2 * intake::MAX_ATTEMPTS {
        let (outcome, row) = f.resolve(accepted);
        assert_matches!(
            outcome,
            Outcome::Retried {
                reason: "registry_unreachable",
                pause: Some(_),
                ..
            }
        );
        assert_eq!((row.state, row.attempts), (State::Ready, 0));
    }
    let (tenant, repo) = (f.tenant, f.repo);
    let told = f
        .store
        .read(move |c| intake::records(c, tenant, repo, 1))
        .unwrap()
        .remove(0);
    let why = told.detail.unwrap();
    assert!(
        why.contains("limits how often this controller's address may ask"),
        "{why}"
    );
    let next = told.next_attempt.unwrap().0 - UnixMillis::now().0;
    assert!((0..=60_000).contains(&next), "{next}");

    f.registry.down(None);
    std::thread::sleep(Duration::from_millis(2_100));
    let (outcome, _) = f.resolve(accepted);
    assert_matches!(outcome, Outcome::Dispatched { .. });
}

#[test]
fn a_registry_that_stays_silent_is_named_to_the_author_in_the_end() {
    prerequisites();
    let f = fixture();
    f.registry.down(Some(503));
    let accepted = f.accept_push("silent-1", REF, &f.commits[0], &f.commits[3]);
    let _ = f.validate(accepted);
    let (outcome, _) = f.resolve(accepted);
    assert_matches!(outcome, Outcome::Retried { .. });
    assert_eq!(
        f.told("silent-1").1.as_deref(),
        Some("registry-1.docker.io answered 503"),
        "whoever looks in between sees what it waits for"
    );
    let delivery = f.store.read(move |c| intake::get(c, accepted)).unwrap();
    let late = UnixMillis(delivery.received.0 + intake::WAIT_MS);
    let outcome = f.resolver.resolve(&delivery, late).unwrap();
    assert_matches!(
        outcome,
        Outcome::Failed {
            reason: "image_unresolved",
            ..
        }
    );
}

struct Refusing(fn() -> sentinel_git::Error);

impl Fetch for Refusing {
    fn file_at(
        &self,
        _: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        Err((self.0)())
    }

    fn merge_at(
        &self,
        _: MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        panic!("a push is a commit");
    }

    fn is_ancestor(&self, _: AncestryRequest<'_>) -> Result<bool, sentinel_git::Error> {
        Ok(false)
    }
}

fn refusing(f: &Fixture, name: &str, error: fn() -> sentinel_git::Error) -> Resolver {
    Resolver::new(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        Arc::new(Refusing(error)),
        Arc::new(sentinel_intake::GitLister),
        f.dir.path().join(format!("work-{name}")),
        Config::default(),
    )
    .unwrap()
}

#[test]
fn what_the_next_attempt_would_not_change_is_final_and_says_why() {
    prerequisites();
    let f = fixture();
    // The words of `sentinel-git`, whose tests meet both with a real sshd.
    let cases: [(_, fn() -> sentinel_git::Error, _, _); 2] = [
        (
            "forced",
            || sentinel_git::Error::Remote {
                cause: sentinel_git::Cause::NotOnRef,
                what: "the commit is no longer on refs/heads/main".into(),
            },
            "commit_not_on_ref",
            "no longer on refs/heads/main",
        ),
        (
            "large",
            || sentinel_git::Error::FetchLimit(512 << 20),
            "source_too_large",
            "512 MiB",
        ),
    ];
    for (at, (id, error, reason, words)) in cases.into_iter().enumerate() {
        let resolver = refusing(&f, id, error);
        let accepted = f.accept_push(id, REF, &f.commits[at], &f.commits[at + 1]);
        let _ = f.validate(accepted);
        let (outcome, row) = f.resolve_with(&resolver, accepted);
        assert_matches!(outcome, Outcome::Failed { reason: r, .. } if r == reason);
        assert_eq!(row.reason.as_deref(), Some(reason));
        assert!(f.told(id).1.unwrap().contains(words));
        let left = fs::read_dir(f.dir.path().join(format!("work-{id}"))).unwrap();
        assert_eq!(left.count(), 0, "what was fetched is gone");
    }
}

#[test]
fn a_disk_that_is_too_full_is_waited_for_and_nothing_is_fetched() {
    prerequisites();
    let f = fixture();
    let marks = sentinel_store::space::default_watermarks(100 << 30);
    let free = Arc::new(std::sync::atomic::AtomicU64::new(marks.reserve));
    let probed = Arc::clone(&free);
    let space = sentinel_store::space::Admission::with_probe(marks, move || {
        Ok(probed.load(std::sync::atomic::Ordering::Relaxed))
    })
    .unwrap();
    let resolver = refusing(&f, "full", || panic!("the disk has no room for a fetch"))
        .with_space(Arc::new(space));
    let accepted = f.accept_push("full", REF, &f.commits[0], &f.commits[1]);
    let _ = f.validate(accepted);
    let (outcome, row) = f.resolve_with(&resolver, accepted);
    assert_matches!(
        outcome,
        Outcome::Retried {
            reason: "storage_full",
            pause: Some(_),
            ..
        }
    );
    assert_eq!((row.state, row.attempts), (State::Ready, 0));
    assert_eq!(f.told("full").1.as_deref(), Some("storage_full"));
}

#[test]
fn an_unreachable_remote_retries_within_the_attempt_budget() {
    prerequisites();
    let mut f = fixture();
    let _ = f.server.0.kill();
    let accepted = f.accept_push("offline-1", REF, &f.commits[0], &f.commits[1]);
    let _ = f.validate(accepted);
    let (outcome, row) = f.resolve(accepted);
    assert_matches!(outcome, Outcome::Retried { .. });
    assert_eq!(row.state, State::Ready, "an open delivery is retried later");
    let mut attempts = 1;
    loop {
        let (outcome, row) = f.resolve(accepted);
        attempts += 1;
        if matches!(outcome, Outcome::Failed { .. }) {
            assert_eq!(row.reason.as_deref(), Some("resolution_attempts"));
            assert_eq!(row.state, State::Failed);
            break;
        }
        assert!(attempts <= 10, "the budget must be bounded");
    }
    assert!(attempts >= 3, "it retried rather than failing at once");
}

/// A merge group is read at the commit GitHub states, which the fake records so a
/// test can prove the run was never resolved from a branch head.
struct MergeFetch {
    pipeline: String,
    seen: std::sync::Mutex<Vec<String>>,
}

impl MergeFetch {
    fn new(pipeline: String) -> Arc<MergeFetch> {
        Arc::new(MergeFetch {
            pipeline,
            seen: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

impl Fetch for MergeFetch {
    fn overview(
        &self,
        _: FileRequest<'_>,
    ) -> Result<Option<sentinel_git::Overview>, sentinel_git::Error> {
        Ok(Some(sentinel_git::Overview {
            branch: Some("main".into()),
            commit: "d".repeat(40),
            file: Some(self.pipeline.as_bytes().to_vec()),
            root: Vec::new(),
        }))
    }

    fn file_at(
        &self,
        request: sentinel_intake::resolve::FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.seen.lock().unwrap().push(request.sha.to_owned());
        Ok(sentinel_git::FetchedFile {
            commit: request.sha.to_owned(),
            bytes: self.pipeline.as_bytes().to_vec(),
        })
    }

    fn merge_at(
        &self,
        _: sentinel_intake::resolve::MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        panic!("a merge group is a commit, not a pull request's merge ref");
    }

    fn is_ancestor(
        &self,
        _: sentinel_intake::resolve::AncestryRequest<'_>,
    ) -> Result<bool, sentinel_git::Error> {
        panic!("a merge group is its own stream, never an ancestry question");
    }
}

struct FakeFetch {
    pipeline: String,
    merge: String,
    head: String,
    /// The base the merge has to be for.
    base: Option<String>,
}

impl Fetch for FakeFetch {
    fn file_at(
        &self,
        _: sentinel_intake::resolve::FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        panic!("a pull request resolves the merge ref, not a payload sha");
    }

    fn merge_at(
        &self,
        request: sentinel_intake::resolve::MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        assert_matches!(request.merge_ref, "refs/pull/7/merge" | "refs/pull/8/merge");
        assert_eq!(request.head, self.head, "the merge's required parent");
        assert_eq!(
            request.base,
            self.base.as_deref().map(|sha| sentinel_git::Base {
                r#ref: "refs/heads/main",
                sha,
            })
        );
        Ok(sentinel_git::FetchedFile {
            commit: self.merge.clone(),
            bytes: self.pipeline.as_bytes().to_vec(),
        })
    }

    fn is_ancestor(
        &self,
        _: sentinel_intake::resolve::AncestryRequest<'_>,
    ) -> Result<bool, sentinel_git::Error> {
        panic!("pull requests are never an ancestry question");
    }
}

struct PendingMerge;

impl Fetch for PendingMerge {
    fn file_at(
        &self,
        _: sentinel_intake::resolve::FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        panic!("a pull request resolves the merge ref, not a payload sha");
    }

    fn merge_at(
        &self,
        _: sentinel_intake::resolve::MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        Err(sentinel_git::Error::Merge)
    }

    fn is_ancestor(
        &self,
        _: sentinel_intake::resolve::AncestryRequest<'_>,
    ) -> Result<bool, sentinel_git::Error> {
        panic!("pull requests are never an ancestry question");
    }
}

/// One answer of GitHub to "Get a pull request".
#[derive(Clone, Copy, Debug)]
enum Told {
    /// "If the value is `null`, then GitHub has started a background job to compute the mergeability."
    Null,
    Mergeable,
    Conflict,
    /// At another head, as of this time.
    OtherHead(&'static str),
    /// Merged into another base, as of this time.
    OtherBase(&'static str),
    Closed,
    /// With this `Retry-After`.
    Status(u16, Option<u32>),
}

/// The pull request at GitHub. From its REST documentation, "Get a pull request": "When you get, create, or edit a pull
/// request, GitHub creates a merge commit to test whether the pull request can be automatically merged into the base
/// branch." So a push makes none, and `refs/pull/N/merge` is of the head only once somebody asked.
struct Pull {
    /// The App has `pull_requests: read`.
    granted: bool,
    /// The last one is given again and again.
    answers: Vec<Told>,
    asked: usize,
    made: bool,
    head: String,
}

impl Pull {
    fn answer(&mut self, number: &str) -> (u16, Option<u32>, String) {
        let told = self.answers[self.asked.min(self.answers.len() - 1)];
        self.asked += 1;
        let (mut head, mut state, mut mergeable) = (self.head.clone(), "open", None);
        let (mut updated, mut base) = ("2026-01-01T00:00:00Z", "main");
        match told {
            Told::Null => {}
            Told::Mergeable => {
                mergeable = Some(true);
                self.made = true;
            }
            Told::Conflict => mergeable = Some(false),
            Told::OtherHead(at) => (head, updated) = ("9".repeat(40), at),
            Told::OtherBase(at) => {
                (base, updated, mergeable) = ("release", at, Some(true));
                self.made = true;
            }
            Told::Closed => state = "closed",
            Told::Status(status, retry) => {
                return (status, retry, r#"{"message":"Refused"}"#.to_owned());
            }
        }
        let body = serde_json::json!({
            "number": number.parse::<u64>().unwrap(), "state": state, "updated_at": updated,
            "head": {"ref": "feature", "sha": head},
            "base": {"ref": base, "sha": "d".repeat(40), "repo": {"id": 91}},
            "mergeable": mergeable,
            "merge_commit_sha": mergeable.unwrap_or(false).then(|| "e".repeat(40)),
        });
        (200, None, body.to_string())
    }
}

/// A repository at GitHub, where the merge of a pull request can be fetched once GitHub made it.
struct AtGithub {
    inner: Arc<dyn Fetch>,
    pull: Arc<std::sync::Mutex<Pull>>,
}

impl Fetch for AtGithub {
    fn merge_at(
        &self,
        request: sentinel_intake::resolve::MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        if !self.pull.lock().unwrap().made {
            return Err(sentinel_git::Error::Merge);
        }
        self.inner.merge_at(request)
    }

    fn file_at(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.inner.file_at(request)
    }

    fn parent_file(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.inner.parent_file(request)
    }

    fn is_ancestor(&self, request: AncestryRequest<'_>) -> Result<bool, sentinel_git::Error> {
        self.inner.is_ancestor(request)
    }

    fn changed(
        &self,
        request: sentinel_intake::resolve::ChangedRequest<'_>,
    ) -> Result<Vec<String>, sentinel_git::Error> {
        self.inner.changed(request)
    }

    fn overview(
        &self,
        request: FileRequest<'_>,
    ) -> Result<Option<sentinel_git::Overview>, sentinel_git::Error> {
        self.inner.overview(request)
    }

    fn branches(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::Branches, sentinel_git::Error> {
        self.inner.branches(request)
    }
}

struct GithubStub {
    pull: Arc<std::sync::Mutex<Pull>>,
    addr: std::net::SocketAddr,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl GithubStub {
    fn start() -> GithubStub {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pull = Arc::new(std::sync::Mutex::new(Pull {
            granted: true,
            answers: vec![Told::Mergeable],
            asked: 0,
            made: false,
            head: "c".repeat(40),
        }));
        let thread = {
            let (stop, pull) = (Arc::clone(&stop), Arc::clone(&pull));
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => serve_github(stream, &pull),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        GithubStub {
            pull,
            addr,
            stop,
            thread: Some(thread),
        }
    }

    fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn answers(&self, answers: &[Told]) {
        self.pull.lock().unwrap().answers = answers.to_vec();
    }

    /// How often it was asked for a pull request.
    fn asked(&self) -> usize {
        self.pull.lock().unwrap().asked
    }
}

impl Drop for GithubStub {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve_github(mut stream: std::net::TcpStream, pull: &std::sync::Mutex<Pull>) {
    use std::io::{Read, Write};
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
        if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break position;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = head.lines();
    let request = lines.next().unwrap_or_default().to_owned();
    let mut length = 0usize;
    let mut bearer = String::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            match key.trim().to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap_or(0),
                "authorization" => bearer = value.trim().to_owned(),
                _ => {}
            }
        }
    }
    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    if request.contains("/app/installations") {
        assert!(bearer.starts_with("Bearer ey"), "{request} {bearer}");
    } else {
        assert!(bearer.starts_with("Bearer "), "{request} {bearer}");
    }
    let expires = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
    let expires = expires
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let mut retry = None;
    let (status, body) = if request.starts_with("GET ") && request.contains("/app/installations/42")
    {
        let mut permissions = serde_json::json!({"contents": "read", "checks": "write"});
        if pull.lock().unwrap().granted {
            permissions["pull_requests"] = "read".into();
        }
        let installation = serde_json::json!({
            "id": 42, "app_id": 1234, "suspended_at": null, "permissions": permissions,
            "account": {"id": 73, "login": "account", "type": "Organization"},
        });
        (200, installation.to_string())
    } else if let Some((_, number)) = request.split_once("/repositories/91/pulls/") {
        let number = number.split(' ').next().unwrap();
        let answer = pull.lock().unwrap().answer(number);
        retry = answer.1;
        (answer.0, answer.2)
    } else if request.starts_with("POST ") && request.contains("/access_tokens") {
        let asked: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let mut permissions = asked["permissions"].clone();
        permissions["metadata"] = "read".into();
        let token = serde_json::json!({
            "token": "ghs_stub_token", "expires_at": expires, "permissions": permissions,
        });
        (201, token.to_string())
    } else if request.starts_with("GET ") && request.contains("/repositories/91/activity?") {
        assert!(
            request.contains("ref=refs%2Fheads%2Fmain"),
            "asked for something else: {request}"
        );
        let moved = |after: &str, login: &str, kind: &str| {
            serde_json::json!({
                "id": 1, "node_id": "x", "before": "0".repeat(40), "after": after.repeat(40),
                "ref": REF, "timestamp": "2026-01-01T00:00:00Z", "activity_type": "push",
                "actor": {"id": 7, "login": login, "type": kind},
            })
        };
        let list = serde_json::json!([
            moved("1", "shared[bot]", "Bot"),
            moved("2", "ada", "User"),
            moved("3", "renovate[bot]", "Bot"),
        ]);
        (200, list.to_string())
    } else if request.starts_with("GET ") && request.contains("/repositories/91") {
        (
            200,
            "{\"id\":91,\"owner\":{\"id\":73},\"clone_url\":\"https://github.com/account/widget.git\"}"
                .to_owned(),
        )
    } else {
        (404, "{}".to_owned())
    };
    let retry = retry.map_or_default(|s| format!("retry-after: {s}\r\n"));
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 {status} Ok\r\n{retry}content-length: {}\r\nconnection: close\r\ncontent-type: application/json\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
}

/// A remote without the ref that is asked for, as after its deletion.
struct NoRef;

impl sentinel_intake::poll::Lister for NoRef {
    fn refs(
        &self,
        _: &sentinel_intake::ListRequest<'_>,
    ) -> Result<Vec<sentinel_git::RefTip>, sentinel_git::Error> {
        panic!("one ref is asked for, never a listing")
    }

    fn tip(
        &self,
        _: &sentinel_intake::poll::TipRequest<'_>,
    ) -> Result<sentinel_git::Asked, sentinel_git::Error> {
        Ok(sentinel_git::Asked::default())
    }

    fn head(
        &self,
        _: &sentinel_intake::ListRequest<'_>,
    ) -> Result<Option<String>, sentinel_git::Error> {
        panic!("GitHub's events name the default branch")
    }
}

fn app_resolver(f: &Fixture, name: &str, fetch: Arc<dyn Fetch>) -> (Resolver, GithubStub) {
    let key_file = f.dir.path().join(format!("{name}.pem"));
    run(Command::new("openssl")
        .args(["genrsa", "-out"])
        .arg(&key_file));
    let pem = fs::read_to_string(&key_file).unwrap();
    let stub = GithubStub::start();
    let app = Arc::new(
        sentinel_github::app::App::new(1234, &pem)
            .unwrap()
            .with_endpoint(&stub.endpoint())
            .unwrap(),
    );
    let resolver = Resolver::new(
        Arc::clone(&f.store),
        None,
        sentinel_github::apps::Apps::only(sentinel_store::github_app::stand_in_id(), app),
        Arc::new(AtGithub {
            inner: fetch,
            pull: Arc::clone(&stub.pull),
        }),
        Arc::new(NoRef),
        f.dir.path().join(format!("work-{name}")),
        Config {
            budget: Duration::from_secs(5),
            max_pipeline_bytes: 64 * 1024,
            ..Config::default()
        },
    )
    .unwrap();
    (resolver, stub)
}

#[test]
fn a_same_repository_pull_request_dispatches_at_the_tested_merge() {
    prerequisites();
    let f = fixture();
    let merge = "e".repeat(40);
    let head = "c".repeat(40);
    let base = "d".repeat(40);
    let (resolver, _stub) = app_resolver(
        &f,
        "fake",
        Arc::new(FakeFetch {
            pipeline: pipeline("[pull_request, push]"),
            merge: merge.clone(),
            head: head.clone(),
            base: None,
        }),
    );
    let accepted = f.accept_pr("pr-1", GITHUB_REPO_ID, None);
    let _ = f.validate(accepted);
    let (outcome, _) = f.resolve_with(&resolver, accepted);
    let Outcome::Dispatched { run, .. } = outcome else {
        panic!("expected a pull-request dispatch, got {outcome:?}");
    };
    let spec = f.spec_of(run);
    assert_eq!(spec.source.sha, merge);
    assert_eq!(spec.source.ref_name.as_deref(), Some("refs/heads/main"));
    let recorded = f.provenance_of(run);
    assert_eq!(recorded.trigger, "pull_request");
    assert_eq!(recorded.provider.as_deref(), Some("github"));
    assert_eq!(recorded.head_sha.as_deref(), Some(head.as_str()));
    assert_eq!(recorded.base_sha.as_deref(), Some(base.as_str()));
    assert_eq!(recorded.merge_sha.as_deref(), Some(merge.as_str()));
    assert_eq!(recorded.pr_number, Some(7));
    let facts = f
        .store
        .read(move |c| provenance::event_facts(c, run))
        .unwrap();
    assert_eq!(facts.name, "pull_request");
    assert_eq!(facts.ref_name, "refs/pull/7/merge");
    assert_eq!(facts.base_ref.as_deref(), Some("main"));
    assert_eq!(facts.key, "pr-7");
}

/// The merge of a pull request, and the pipeline of the branch it was merged into.
struct Merged {
    merge: String,
    base: Result<String, ()>,
}

impl Fetch for Merged {
    fn file_at(
        &self,
        _: sentinel_intake::resolve::FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        panic!("a pull request resolves the merge ref, not a payload sha");
    }

    fn merge_at(
        &self,
        _: sentinel_intake::resolve::MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        Ok(sentinel_git::FetchedFile {
            commit: "e".repeat(40),
            bytes: self.merge.as_bytes().to_vec(),
        })
    }

    fn parent_file(
        &self,
        request: sentinel_intake::resolve::FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        assert_eq!(request.sha, "e".repeat(40));
        match &self.base {
            Ok(text) if text.is_empty() => Err(sentinel_git::Error::Missing),
            Ok(text) => Ok(sentinel_git::FetchedFile {
                commit: "d".repeat(40),
                bytes: text.as_bytes().to_vec(),
            }),
            Err(()) => Err(sentinel_git::Error::Preparation("no answer".into())),
        }
    }

    fn is_ancestor(
        &self,
        _: sentinel_intake::resolve::AncestryRequest<'_>,
    ) -> Result<bool, sentinel_git::Error> {
        panic!("pull requests are never an ancestry question");
    }
}

#[test]
fn a_pull_request_that_takes_itself_out_of_the_pipeline_is_not_let_through() {
    prerequisites();
    let checks = |f: &Fixture, id: DeliveryId| {
        f.store
            .read(move |c| sentinel_store::checks::of_delivery(c, id))
            .unwrap()
            .map(|check| (check.name, check.conclusion.unwrap().as_str()))
    };
    let two = |lint: &str| {
        let job =
            format!("jobs: {{ build: {{ image: '{IMAGE}', steps: [{{ id: s, run: 'true' }}] }} }}");
        format!(
            "schema: 1\npipelines:\n  ci: {{ on: [pull_request], {job} }}\n  lint: {{ on: {lint}, {job} }}\n"
        )
    };
    let named = |name: &str| Some((name.to_owned(), "action_required"));
    for (id, merge, base, expected) in [
        (
            "dropped",
            pipeline("[push]"),
            pipeline("[push, pull_request]"),
            named("sentinel / ci"),
        ),
        (
            "never-wanted",
            pipeline("[push]"),
            pipeline("[push]"),
            Some(("sentinel / ci".into(), "neutral")),
        ),
        (
            "new-pipeline",
            pipeline("[push]"),
            String::new(),
            Some(("sentinel / ci".into(), "neutral")),
        ),
        (
            "one-of-two",
            two("[push]"),
            two("[push, pull_request]"),
            named("sentinel / lint"),
        ),
        ("one-never-wanted", two("[push]"), two("[push]"), None),
        // Nothing is asked where no push could pass in its place.
        ("one-by-hand", two("[manual]"), "not read".into(), None),
    ] {
        // Each stands alone: the next one is not a second event of the same commit.
        let f = fixture();
        let fetch = Merged {
            merge,
            base: Ok(base),
        };
        let (resolver, _stub) = app_resolver(&f, id, Arc::new(fetch));
        let accepted = f.accept_pr(id, GITHUB_REPO_ID, None);
        let _ = f.validate(accepted);
        let (outcome, _) = f.resolve_with(&resolver, accepted);
        assert!(
            !matches!(outcome, Outcome::Retried { .. }),
            "{id}: {outcome:?}"
        );
        assert_eq!(checks(&f, accepted), expected, "{id}: {outcome:?}");
    }
    // Not knowing is no reason to let it through.
    let f = fixture();
    let fetch = Merged {
        merge: pipeline("[push]"),
        base: Err(()),
    };
    let (resolver, _stub) = app_resolver(&f, "unknown", Arc::new(fetch));
    let accepted = f.accept_pr("unknown", GITHUB_REPO_ID, None);
    let _ = f.validate(accepted);
    let (outcome, _) = f.resolve_with(&resolver, accepted);
    assert_matches!(
        outcome,
        Outcome::Retried {
            reason: "source_unreachable",
            ..
        }
    );
    assert_eq!(checks(&f, accepted), None);
}

#[test]
fn a_pull_request_that_gets_another_base_is_built_again_on_that_base() {
    prerequisites();
    let f = fixture();
    let fetch = |base: Option<String>| {
        Arc::new(FakeFetch {
            pipeline: pipeline("[pull_request]"),
            merge: "e".repeat(40),
            head: "c".repeat(40),
            base,
        })
    };
    // It was at this base before, so nothing in the delivery is new, but the checks on its head are about the
    // branch it had between.
    for (id, action, base) in [
        ("opened", "opened", None),
        ("back", "edited", Some("d".repeat(40))),
    ] {
        let (resolver, _stub) = app_resolver(&f, id, fetch(base));
        let accepted = f.accept_pr_as(id, action, GITHUB_REPO_ID, None);
        let _ = f.validate(accepted);
        let (outcome, _) = f.resolve_with(&resolver, accepted);
        assert!(
            matches!(outcome, Outcome::Dispatched { .. }),
            "{id}: {outcome:?}"
        );
    }
    assert_eq!(f.runs(), 2);
}

#[test]
fn a_fork_or_a_conflict_is_refused_before_any_fetch() {
    prerequisites();
    let f = fixture();
    let accepted = f.accept_pr("pr-fork", 999, Some(&"e".repeat(40)));
    let _ = f.validate(accepted);
    let (outcome, row) = f.resolve(accepted);
    assert_eq!(outcome, Outcome::Ignored("fork_pr"));
    assert_eq!(row.reason.as_deref(), Some("fork_pr"));
    let (resolver, stub) = app_resolver(&f, "conflict", Arc::new(PendingMerge));
    stub.answers(&[Told::Status(502, None), Told::Conflict]);
    let accepted = f.accept_pr("pr-unmergeable", GITHUB_REPO_ID, None);
    let _ = f.validate(accepted);
    let (outcome, _) = f.resolve_with(&resolver, accepted);
    assert_matches!(outcome, Outcome::Retried { detail: Some(met), .. } if met.contains("502"));
    let (outcome, row) = f.resolve_with(&resolver, accepted);
    assert_eq!(outcome, Outcome::Ignored("merge_unavailable"));
    assert_eq!(row.state, State::Ignored);
    let said = f.check_of(accepted);
    assert!(said.contains("resolve the conflict"), "{said}");
    assert!(!said.contains("502"), "{said}");
    assert_eq!((stub.asked(), f.runs()), (2, 0));
}

const PENDING: Outcome = Outcome::Retried {
    reason: "merge_pending",
    detail: None,
    pause: None,
};

impl Fixture {
    /// The summary of the check a delivery without a run left.
    fn check_of(&self, id: DeliveryId) -> String {
        let check = self
            .store
            .read(move |c| sentinel_store::checks::of_delivery(c, id))
            .unwrap()
            .expect("a check");
        assert_eq!(check.conclusion.unwrap().as_str(), "action_required");
        check.summary
    }

    /// In how many milliseconds a delivery is looked at again.
    fn rests(&self, id: DeliveryId) -> i64 {
        let (tenant, repo) = (self.tenant, self.github_repo);
        let records = self
            .store
            .read(move |c| intake::records(c, tenant, repo, 100))
            .unwrap();
        let record = records.iter().find(|r| r.delivery.id == id).unwrap();
        record.next_attempt.unwrap().0 - UnixMillis::now().0
    }
}

fn mergeable() -> Arc<FakeFetch> {
    Arc::new(FakeFetch {
        pipeline: pipeline("[pull_request]"),
        merge: "e".repeat(40),
        head: "c".repeat(40),
        base: None,
    })
}

#[test]
fn a_pull_request_is_asked_for_until_github_has_merged_it() {
    prerequisites();
    let gone = Outcome::Ignored("superseded");
    for (id, answers, waits, end) in [
        (
            "null-twice",
            &[Told::Null, Told::Null, Told::Mergeable][..],
            2,
            None,
        ),
        // An answer from before the push that is being looked at, and one from after it.
        (
            "dated",
            &[Told::OtherHead("2025-12-31T23:59:59Z"), Told::Mergeable],
            1,
            None,
        ),
        (
            "dated-later",
            &[Told::OtherHead("2026-01-01T00:00:01Z")],
            0,
            Some(&gone),
        ),
        (
            "dated-base",
            &[Told::OtherBase("2026-01-01T00:00:01Z")],
            0,
            Some(&gone),
        ),
        ("closed", &[Told::Closed], 0, Some(&gone)),
    ] {
        let f = fixture();
        let (resolver, stub) = app_resolver(&f, id, mergeable());
        stub.answers(answers);
        let accepted = f.accept_pr(id, GITHUB_REPO_ID, None);
        let _ = f.validate(accepted);
        for _ in 0..waits {
            assert_eq!(f.resolve_with(&resolver, accepted).0, PENDING, "{id}");
        }
        let (outcome, _) = f.resolve_with(&resolver, accepted);
        match end {
            Some(end) => assert_eq!(&outcome, end, "{id}"),
            None => assert_matches!(outcome, Outcome::Dispatched { .. }, "{id}"),
        }
        assert_eq!(stub.asked(), waits + 1, "{id}");
    }
}

#[test]
fn a_merge_that_github_never_makes_is_not_called_a_conflict() {
    prerequisites();
    for (id, granted, answer, says) in [
        ("null", true, Told::Null, "did not say in time"),
        ("down", true, Told::Status(503, None), "status 503"),
        (
            "refused",
            true,
            Told::Status(403, None),
            "Pull requests: read",
        ),
        ("lacking", false, Told::Null, "Pull requests: read"),
    ] {
        let f = fixture();
        let (resolver, stub) = app_resolver(&f, id, mergeable());
        stub.answers(&[answer]);
        stub.pull.lock().unwrap().granted = granted;
        let accepted = f.accept_pr(id, GITHUB_REPO_ID, None);
        let _ = f.validate(accepted);
        let mut rests = Vec::new();
        let row = loop {
            let (outcome, row) = f.resolve_with(&resolver, accepted);
            if outcome == Outcome::Ignored("merge_unanswered") {
                break row;
            }
            assert_matches!(
                outcome,
                Outcome::Retried {
                    reason: "merge_pending",
                    ..
                },
                "{id}"
            );
            rests.push(f.rests(accepted));
        };
        assert_eq!(row.reason.as_deref(), Some("merge_unanswered"));
        assert!(rests.is_sorted() && rests.len() == 7, "{id}: {rests:?}");
        let total: i64 = rests.iter().sum();
        assert!((14 * 60_000..17 * 60_000).contains(&total), "{id}: {total}");
        let said = f.check_of(accepted);
        assert!(said.contains(says), "{id}: {said}");
        assert!(!said.contains("conflict"), "{id}: {said}");
        assert_eq!(stub.asked(), if granted { 8 } else { 0 }, "{id}");
        assert_eq!(f.runs(), 0);
    }
}

/// GitHub's "Rate limits for the REST API": "If the `retry-after` response header is present, you should not retry your
/// request until after that many seconds has elapsed."
#[test]
fn a_rate_limit_is_waited_for_and_an_app_that_may_not_ask_still_finds_the_merge_by_git() {
    prerequisites();
    let f = fixture();
    let (resolver, stub) = app_resolver(&f, "limited", mergeable());
    stub.answers(&[Told::Status(403, Some(300)), Told::Mergeable]);
    let accepted = f.accept_pr("limited", GITHUB_REPO_ID, None);
    let _ = f.validate(accepted);
    let (outcome, _) = f.resolve_with(&resolver, accepted);
    assert_matches!(outcome, Outcome::Retried { detail: Some(met), .. } if met.contains("rate limited"));
    let rests = f.rests(accepted);
    assert!((290_000..=300_000).contains(&rests), "{rests}");
    assert_matches!(
        f.resolve_with(&resolver, accepted).0,
        Outcome::Dispatched { .. }
    );

    let f = fixture();
    let (resolver, stub) = app_resolver(&f, "lacking", mergeable());
    {
        let mut pull = stub.pull.lock().unwrap();
        // Somebody looked at the pull request.
        (pull.granted, pull.made) = (false, true);
    }
    let accepted = f.accept_pr("lacking", GITHUB_REPO_ID, None);
    let _ = f.validate(accepted);
    assert_matches!(
        f.resolve_with(&resolver, accepted).0,
        Outcome::Dispatched { .. }
    );
    assert_eq!(stub.asked(), 0);
}

#[test]
fn a_generic_binding_without_an_app_association_cannot_claim_a_pull_request() {
    prerequisites();
    let f = fixture();
    let merge = "e".repeat(40);
    let head_sha = "c".repeat(40);
    let base_sha = "d".repeat(40);
    let repo = f.repo;
    let accepted = f
        .store
        .writer()
        .write(move |tx| {
            let terms = PrTerms {
                number: 8,
                action: "opened",
                draft: false,
                head_ref: "feature",
                head_sha: &head_sha,
                head_repo: GITHUB_REPO_ID,
                base_ref: "main",
                base_sha: &base_sha,
                merge_sha: Some(&merge),
                updated: None,
            };
            intake::accept(
                tx,
                repo,
                &NewDelivery {
                    authentication: sentinel_store::intake::Authentication::SignedWebhook,
                    provider: "github",
                    external_id: "pr-generic",
                    event: "pull_request",
                    ref_name: "refs/heads/main",
                    old_sha: &base_sha,
                    new_sha: &merge,
                },
                Some(&terms),
                UnixMillis::now(),
            )
            .map(|accepted| accepted.id())
        })
        .unwrap();
    let _ = f.validate(accepted);
    let (outcome, row) = f.resolve(accepted);
    assert_eq!(
        outcome,
        Outcome::Failed {
            reason: "no_forge_association",
            detail: None
        }
    );
    assert_eq!(row.reason.as_deref(), Some("no_forge_association"));
}

#[test]
fn a_checks_requested_merge_group_dispatches_one_run_at_the_stated_commit() {
    prerequisites();
    let f = fixture();
    let head = "e".repeat(40);
    let base = "d".repeat(40);
    let fetch = MergeFetch::new(pipeline("[merge_group, push]"));
    let (resolver, stub) = app_resolver(&f, "merge", Arc::clone(&fetch) as Arc<dyn Fetch>);
    let accepted = f.accept_merge_group("mg-1", "checks_requested", &head, &base);
    let _ = f.validate(accepted);
    let (outcome, row) = f.resolve_with(&resolver, accepted);
    let Outcome::Dispatched { run, .. } = outcome else {
        panic!("expected a merge-group dispatch, got {outcome:?}");
    };
    assert_eq!(stub.asked(), 0, "the event names the commit");
    assert_eq!(
        fetch.seen(),
        vec![head.clone()],
        "read at the stated commit"
    );
    assert_eq!(row.state, State::Dispatched);
    let spec = f.spec_of(run);
    assert_eq!(spec.source.sha, head);
    assert_eq!(
        spec.source.ref_name.as_deref(),
        Some(queue_ref(&base).as_str())
    );
    let recorded = f.provenance_of(run);
    assert_eq!(recorded.trigger, "merge_group");
    assert_eq!(recorded.provider.as_deref(), Some("github"));
    assert_eq!(recorded.head_sha.as_deref(), Some(head.as_str()));
    assert_eq!(recorded.base_sha.as_deref(), Some(base.as_str()));
    assert_eq!(
        recorded.group_ref.as_deref(),
        Some(queue_ref(&base).as_str())
    );
    assert_eq!(recorded.ref_name.as_deref(), Some("refs/heads/main"));
    let facts = f
        .store
        .read(move |c| provenance::event_facts(c, run))
        .unwrap();
    assert_eq!(facts.name, "merge_group");
    assert_eq!(facts.ref_name, queue_ref(&base));
    assert_eq!(facts.base_ref.as_deref(), Some("main"));
    assert_eq!(
        facts.key,
        queue_ref(&base)
            .strip_prefix("refs/heads/")
            .unwrap()
            .to_owned()
    );
    // The required check names are the same ones a pull request publishes, on the
    // commit the queue gates on.
    let checks = f.checks_of(run);
    assert_eq!(
        checks,
        vec![
            (
                "sentinel / build".to_owned(),
                head.clone(),
                "queued".to_owned()
            ),
            (
                "sentinel / ci".to_owned(),
                head.clone(),
                "queued".to_owned()
            ),
        ]
    );
}

#[test]
fn a_redelivered_merge_group_runs_nothing_a_second_time() {
    prerequisites();
    let f = fixture();
    let head = "e".repeat(40);
    let base = "d".repeat(40);
    let fetch = MergeFetch::new(pipeline("[merge_group, push]"));
    let (resolver, _stub) = app_resolver(&f, "dup", Arc::clone(&fetch) as Arc<dyn Fetch>);
    let first = f.accept_merge_group("mg-dup-1", "checks_requested", &head, &base);
    let _ = f.validate(first);
    let (outcome, _) = f.resolve_with(&resolver, first);
    assert_matches!(outcome, Outcome::Dispatched { .. });

    // The same group delivered again under a new delivery ID — GitHub sends the
    // action again and a relay may replay it — dispatches nothing.
    let again = f.accept_merge_group("mg-dup-2", "checks_requested", &head, &base);
    let _ = f.validate(again);
    let (outcome, row) = f.resolve_with(&resolver, again);
    assert_eq!(outcome, Outcome::Ignored("merge_group_duplicate"));
    assert_eq!(row.reason.as_deref(), Some("merge_group_duplicate"));
    assert_eq!(f.runs(), 1);
    assert_eq!(fetch.calls(), 1);

    // A push to the base branch between the two deliveries changes nothing about
    // the group: its head commit is still the one GitHub stated.
    let push = f.accept_push("mg-dup-push", REF, &f.commits[1], &f.commits[2]);
    let _ = f.validate(push);
    let (outcome, _) = f.resolve(push);
    assert_matches!(
        outcome,
        Outcome::Dispatched { .. },
        "a push is its own stream: {outcome:?}"
    );
    let third = f.accept_merge_group("mg-dup-3", "checks_requested", &head, &base);
    let _ = f.validate(third);
    let (outcome, _) = f.resolve_with(&resolver, third);
    assert_eq!(outcome, Outcome::Ignored("merge_group_duplicate"));
    assert_eq!(f.runs(), 2, "the group ran once and the push ran once");
}

#[test]
fn a_destroyed_merge_group_cancels_its_run_and_nothing_else() {
    prerequisites();
    let f = fixture();
    let head = "e".repeat(40);
    let base = "d".repeat(40);
    let other_head = "f".repeat(40);
    let fetch = MergeFetch::new(pipeline("[merge_group, push]"));
    let (resolver, _stub) = app_resolver(&f, "destroy", Arc::clone(&fetch) as Arc<dyn Fetch>);
    let kept = f.accept_merge_group("mg-keep", "checks_requested", &other_head, &base);
    let _ = f.validate(kept);
    let (kept_outcome, _) = f.resolve_with(&resolver, kept);
    let Outcome::Dispatched { run: kept_run, .. } = kept_outcome else {
        panic!("{kept_outcome:?}");
    };
    let gone = f.accept_merge_group("mg-gone", "checks_requested", &head, &base);
    let _ = f.validate(gone);
    let (gone_outcome, _) = f.resolve_with(&resolver, gone);
    let Outcome::Dispatched { run: gone_run, .. } = gone_outcome else {
        panic!("{gone_outcome:?}");
    };
    // A delivery of the group still waiting when the destroy lands is closed with
    // it, so it cannot dispatch for a group that no longer exists.
    let waiting = f.accept_merge_group("mg-waiting", "checks_requested", &head, &base);
    let destroyed = f.accept_merge_group("mg-destroyed", "destroyed", &head, &base);
    let _ = f.validate(destroyed);
    let (outcome, row) = f.resolve_with(&resolver, destroyed);
    assert_eq!(outcome, Outcome::Ignored("merge_group_destroyed"));
    assert_eq!(row.reason.as_deref(), Some("merge_group_destroyed"));
    let waiting_row = f.store.read(move |c| intake::get(c, waiting)).unwrap();
    assert_eq!(waiting_row.state, State::Ignored);
    assert_eq!(waiting_row.reason.as_deref(), Some("merge_group_merged"));
    assert_eq!(f.runs(), 2, "the waiting delivery never dispatched");

    let cancelled = f
        .store
        .read(move |c| status::run(c, f.tenant, gone_run))
        .unwrap();
    assert!(cancelled.cancel_requested);
    assert!(
        cancelled
            .jobs
            .iter()
            .all(|job| job.state
                == sentinel_core::JobState::Terminal(sentinel_core::Outcome::Canceled)),
        "{:?}",
        cancelled.jobs
    );
    let kept_status = f
        .store
        .read(move |c| status::run(c, f.tenant, kept_run))
        .unwrap();
    assert!(!kept_status.cancel_requested);

    // A destroyed group whose group never ran settles without a run and without
    // publishing a second check.
    let late = f.accept_merge_group("mg-late", "destroyed", &"a".repeat(40), &base);
    let _ = f.validate(late);
    let (outcome, row) = f.resolve_with(&resolver, late);
    assert_eq!(outcome, Outcome::Ignored("merge_group_merged"));
    assert_eq!(row.state, State::Ignored);
    assert_eq!(f.runs(), 2);
}

/// GitHub's page "Webhook events and payloads", `merge_group`: `checks_requested` asks for checks "on the head SHA",
/// and `destroyed` ends those "running on the head SHA" when the group was merged, dequeued or invalidated. Nothing
/// there orders the two events of different groups.
#[test]
fn a_pull_request_queued_again_on_the_same_base_is_a_group_of_its_own() {
    prerequisites();
    let f = fixture();
    let base = "d".repeat(40);
    let [first, second, third] = ["a", "b", "c"].map(|digit| digit.repeat(40));
    let fetch = MergeFetch::new(pipeline("[merge_group, push]"));
    let (resolver, _stub) = app_resolver(&f, "again", Arc::clone(&fetch) as Arc<dyn Fetch>);
    let settle = |id| {
        let _ = f.validate(id);
        f.resolve_with(&resolver, id).0
    };
    let run_of = |outcome| match outcome {
        Outcome::Dispatched { run, .. } => run,
        other => panic!("the group did not run: {other:?}"),
    };
    let cancelled = |run| {
        f.store
            .read(move |c| status::run(c, f.tenant, run))
            .unwrap()
            .cancel_requested
    };

    let requested = f.accept_merge_group("mg-again-1", "checks_requested", &first, &base);
    let first_run = run_of(settle(requested));
    let destroyed = f.accept_merge_group("mg-again-2", "destroyed", &first, &base);
    assert_eq!(settle(destroyed), Outcome::Ignored("merge_group_destroyed"));
    assert!(cancelled(first_run));

    let requested = f.accept_merge_group("mg-again-3", "checks_requested", &second, &base);
    let second_run = run_of(settle(requested));

    // The second group's end arrives after the third was asked for, and before it was looked at.
    let requested = f.accept_merge_group("mg-again-4", "checks_requested", &third, &base);
    let late = f.accept_merge_group("mg-again-5", "destroyed", &second, &base);
    assert_eq!(settle(late), Outcome::Ignored("merge_group_destroyed"));
    assert!(cancelled(second_run));
    let third_run = run_of(settle(requested));

    // The same end once more, now that the third group runs.
    let later = f.accept_merge_group("mg-again-6", "destroyed", &second, &base);
    settle(later);
    assert!(!cancelled(third_run));
    assert_eq!(fetch.seen(), [first, second, third]);
    assert_eq!(f.runs(), 3);
}

#[test]
fn unreadable_and_unknown_merge_groups_are_refused_with_a_reason() {
    prerequisites();
    let f = fixture();
    let head = "e".repeat(40);
    let base = "d".repeat(40);
    // A head commit the repository does not have: a transient answer until the
    // bounded budget runs out, then a settled refusal — never an endless retry.
    let (resolver, _stub) = app_resolver(&f, "unreadable", Arc::new(UnreadableHead));
    let accepted = f.accept_merge_group("mg-unreadable", "checks_requested", &head, &base);
    let _ = f.validate(accepted);
    let mut attempts = 0;
    loop {
        let (outcome, row) = f.resolve_with(&resolver, accepted);
        attempts += 1;
        match outcome {
            Outcome::Retried { .. } => {
                assert_eq!(row.state, State::Ready);
                assert!(attempts <= intake::MAX_ATTEMPTS, "the budget is bounded");
            }
            Outcome::Failed { reason, .. } => {
                assert_eq!(reason, "resolution_attempts");
                assert_eq!(row.state, State::Failed);
                break;
            }
            other => panic!("expected a bounded refusal, got {other:?}"),
        }
    }
    assert!(attempts >= 2, "it retried before refusing");
    assert_eq!(f.runs(), 0);

    // A policy that does not declare merge groups is ignored, not failed.
    let fetch = MergeFetch::new(pipeline("[push]"));
    let (resolver, _stub) = app_resolver(&f, "undeclared", Arc::clone(&fetch) as Arc<dyn Fetch>);
    let accepted = f.accept_merge_group("mg-undeclared", "checks_requested", &head, &base);
    let _ = f.validate(accepted);
    let (outcome, row) = f.resolve_with(&resolver, accepted);
    assert_eq!(outcome, Outcome::Ignored("no_trigger"));
    assert_eq!(row.state, State::Ignored);
    // The group was refused by policy, so a redelivery is not a duplicate run but a
    // fresh refusal — and still runs nothing.
    let again = f.accept_merge_group("mg-undeclared-2", "checks_requested", &head, &base);
    let _ = f.validate(again);
    let (outcome, _) = f.resolve_with(&resolver, again);
    assert_eq!(outcome, Outcome::Ignored("no_trigger"));
    assert_eq!(f.runs(), 0);
}

#[test]
fn a_generic_binding_cannot_run_a_merge_group() {
    prerequisites();
    let f = fixture();
    let head = "e".repeat(40);
    let base = "d".repeat(40);
    let fetch = MergeFetch::new(pipeline("[merge_group]"));
    // The generic repository has no forge association, so a merge group cannot
    // claim it: only an App-associated binding can prove where the group came from.
    let repo = f.repo;
    let id = f
        .store
        .writer()
        .write(move |tx| {
            let queue = queue_ref(&base);
            let terms = intake::MergeTerms {
                action: "checks_requested",
                head_ref: &queue,
                head_sha: &head,
                base_ref: "main",
                base_sha: &base,
                head_repo: GITHUB_REPO_ID,
                reason: None,
            };
            intake::accept_merge_group(
                tx,
                repo,
                &NewDelivery {
                    authentication: sentinel_store::intake::Authentication::SignedWebhook,
                    provider: "github",
                    external_id: "mg-generic",
                    event: "merge_group",
                    ref_name: "refs/heads/main",
                    old_sha: &base,
                    new_sha: &head,
                },
                &terms,
                UnixMillis::now(),
            )
            .map(|accepted| accepted.id())
        })
        .unwrap();
    let _ = f.validate(id);
    let (outcome, row) = f.resolve_with(&f.resolver, id);
    assert_eq!(
        outcome,
        Outcome::Failed {
            reason: "no_forge_association",
            detail: None
        }
    );
    assert_eq!(row.reason.as_deref(), Some("no_forge_association"));
    assert_eq!(fetch.calls(), 0);
    assert_eq!(f.runs(), 0);
}

struct UnreadableHead;

impl Fetch for UnreadableHead {
    fn file_at(
        &self,
        _: sentinel_intake::resolve::FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        Err(sentinel_git::Error::Preparation(
            "the remote does not have that commit".into(),
        ))
    }

    fn merge_at(
        &self,
        _: sentinel_intake::resolve::MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        panic!("a merge group is a commit");
    }

    fn is_ancestor(
        &self,
        _: sentinel_intake::resolve::AncestryRequest<'_>,
    ) -> Result<bool, sentinel_git::Error> {
        panic!("a merge group is its own stream");
    }
}

#[test]
fn a_revoked_binding_settles_with_a_reason() {
    prerequisites();
    let f = fixture();
    let accepted = f.accept_push("gone-1", REF, &f.commits[0], &f.commits[1]);
    let _ = f.validate(accepted);
    let owner = f
        .store
        .read(|c| {
            Ok(c.query_row("SELECT id FROM users LIMIT 1", [], |r| {
                r.get::<_, [u8; 16]>(0)
            })?)
        })
        .map(|b| UserId::from_bytes(b).unwrap())
        .unwrap();
    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| {
            sources::revoke(
                tx,
                sentinel_store::registration::Authority::HostLocal,
                Some(owner),
                repo,
                1,
                UnixMillis::now(),
            )
        })
        .unwrap();
    let (outcome, row) = f.resolve(accepted);
    assert_eq!(
        outcome,
        Outcome::Failed {
            reason: "binding_revoked",
            detail: None
        }
    );
    assert_eq!(row.reason.as_deref(), Some("binding_revoked"));
}

#[test]
fn a_polled_ref_observation_becomes_a_real_dispatch() {
    prerequisites();
    let f = fixture();
    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| {
            sentinel_store::poll::configure(
                tx,
                sentinel_store::registration::Authority::HostLocal,
                None,
                repo,
                &sentinel_store::poll::Spec {
                    interval_ms: 10_000,
                    refs: vec![REF.into()],
                },
                UnixMillis::now(),
            )
        })
        .unwrap();
    let work = f.dir.path().join("poll-work");
    let poller = sentinel_intake::Poll::start(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        Arc::new(sentinel_intake::GitLister),
        work,
        sentinel_intake::poll::Config {
            idle: Duration::from_millis(10),
            ..sentinel_intake::poll::Config::default()
        },
        |_| {},
    )
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let baselined = loop {
        let done = f
            .store
            .read(|c| {
                sentinel_store::poll::of_repo(c, repo).map(|c| c.is_some_and(|c| c.baselined))
            })
            .unwrap();
        if done {
            break true;
        }
        if std::time::Instant::now() > deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(baselined, "the first poll never recorded a baseline");
    let deliveries = |f: &Fixture| {
        f.store
            .read(|c| intake::list(c, f.tenant, f.repo, None, 50))
            .unwrap()
    };
    assert!(deliveries(&f).is_empty(), "the baseline admits nothing");

    let repo_git = Repo {
        git: f.dir.path().join("repo"),
    };
    let head = repo_git.commit("three", &[(".sentinel.yml", &pipeline("[push]"))]);
    f.store
        .writer()
        .write(move |tx| sentinel_store::poll::schedule(tx, repo, 0, 0, None, UnixMillis::now()))
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let delivery = loop {
        if let Some(d) = deliveries(&f).into_iter().next() {
            break d;
        }
        assert!(std::time::Instant::now() < deadline, "no poll delivery");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(delivery.provider, "poll");
    assert!(delivery.external_id.starts_with("poll:"));
    assert_eq!(delivery.ref_name.as_deref(), Some(REF));
    assert_eq!(delivery.new_sha.as_deref(), Some(head.as_str()));

    let delivery = f.validate(delivery.id);
    assert_eq!(delivery.state, State::Ready);
    let (outcome, delivery) = f.resolve(delivery.id);
    let Outcome::Dispatched { run, .. } = outcome else {
        panic!("expected a dispatch, got {outcome:?}");
    };
    assert_eq!(delivery.state, State::Dispatched);
    let spec = f.spec_of(run);
    assert_eq!(spec.source.sha, head);
    assert_eq!(spec.source.repo, f.remote);
    let recorded = f.provenance_of(run);
    assert_eq!(recorded.provider.as_deref(), Some("poll"));
    assert_eq!(recorded.new_sha.as_deref(), Some(head.as_str()));
    drop(poller);
}

/// Jobs are stamped at creation, not with the resolution's start time, or the fetch counts as queue time.
#[test]
fn a_dispatched_job_is_ready_from_its_creation_not_from_resolution_start() {
    prerequisites();
    let f = fixture();
    let accepted = f.accept_push("push-ready", REF, &f.commits[0], &f.commits[1]);
    let delivery = f.validate(accepted);
    let before = UnixMillis::now();
    let outcome = f
        .resolver
        .resolve(&delivery, UnixMillis(before.0 - 5_000))
        .unwrap();
    let Outcome::Dispatched { run, .. } = outcome else {
        panic!("expected a dispatch, got {outcome:?}");
    };
    let (queued, created): (i64, i64) = f
        .store
        .read(move |c| {
            Ok(c.query_row(
                "SELECT j.queued_ms, r.created_ms FROM jobs j JOIN runs r ON r.id = j.run_id WHERE r.id = ?1",
                [run.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert!(
        queued >= before.0,
        "queued_ms {queued} predates the resolution's end"
    );
    assert!(
        created >= before.0,
        "created_ms {created} predates the resolution's end"
    );
}

fn declaring(access: &str) -> String {
    pipeline("[push, pull_request]").replace(
        "    steps:",
        &format!("    permissions: {{contents: {access}}}\n    steps:"),
    )
}

/// The stub answers as GitHub documents "Get an installation for the authenticated app": `permissions` holds what the
/// account's owner accepted, here `contents: read`.
#[test]
fn a_permission_the_app_lacks_refuses_the_pipeline_and_says_how_to_grant_it() {
    prerequisites();
    let f = fixture();
    let head = "e".repeat(40);
    for (name, access) in [("lacks", "write"), ("has", "read")] {
        let fetch = MergeFetch::new(declaring(access));
        let (resolver, _stub) = app_resolver(&f, name, fetch);
        let reference = format!("refs/heads/{name}");
        let accepted = f.accept_github_push(name, &reference, &head, None);
        let _ = f.validate(accepted);
        let (outcome, _) = f.resolve_with(&resolver, accepted);
        if access == "read" {
            assert_matches!(outcome, Outcome::Dispatched { .. });
            continue;
        }
        let Outcome::Failed {
            reason: "app_permission",
            detail: Some(detail),
        } = outcome
        else {
            panic!("expected a refusal, got {outcome:?}");
        };
        for part in [
            "jobs.build.permissions",
            "contents: write",
            "https://github.com/organizations/account/settings/installations/42",
        ] {
            assert!(detail.contains(part), "{detail}");
        }
        assert_eq!(f.runs(), 0);
    }
}

/// GitHub: "events triggered by the `GITHUB_TOKEN` will not create a new workflow run", and to trigger one "you can use a
/// GitHub App installation access token": what an App's token pushes does send webhooks.
#[test]
fn what_a_job_pushes_starts_no_run_where_jobs_may_write() {
    prerequisites();
    let f = fixture();
    // The App is named "shared" (`stand_in`), and the default branch is main.
    let cases = [
        ("own-main", REF, Some("shared"), false),
        ("own-tag", "refs/tags/v2", Some("shared"), false),
        ("own-topic", "refs/heads/topic", Some("shared"), true),
        ("other-app", REF, Some("renovate"), true),
        ("person", "refs/tags/v3", None, true),
    ];
    for (n, (name, reference, app, runs)) in cases.into_iter().enumerate() {
        let on = "{push: {}, tag: {}}";
        let (resolver, _stub) = app_resolver(&f, name, MergeFetch::new(pipeline(on)));
        let head = format!("{:x}", n + 1).repeat(40);
        let accepted = f.accept_github_push(name, reference, &head, app);
        let _ = f.validate(accepted);
        let (outcome, _) = f.resolve_with(&resolver, accepted);
        if runs {
            assert_matches!(outcome, Outcome::Dispatched { .. }, "{name}: {outcome:?}");
        } else {
            assert_eq!(outcome, Outcome::Ignored("own_token"), "{name}");
        }
    }
    // Neutral would count as passed where a branch requires the check.
    let checks: i64 = f
        .store
        .read(|c| {
            Ok(c.query_row(
                "SELECT count(*) FROM check_publications p JOIN webhook_deliveries d
                 ON d.id = p.delivery_id WHERE d.reason = 'own_token'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(checks, 0);
}

fn filtered(on: &str) -> String {
    let step = "steps: [{ id: s, run: 'true' }]";
    format!(
        "schema: 1\non: {on}\njobs:\n  all: {{ image: {IMAGE}, {step} }}\n  docs: {{ paths: [docs], image: {IMAGE}, {step} }}\n  server: {{ paths: [src], image: {IMAGE}, {step} }}\n  site: {{ needs: [docs], paths: [src], image: {IMAGE}, {step} }}\n  tag: {{ needs: [server], if: \"event.name == 'tag'\", image: {IMAGE}, {step} }}\n  ship: {{ needs: [server, all], image: {IMAGE}, {step} }}\n"
    )
}

impl Fixture {
    /// `(name, state, why it was skipped)` of every job, by name.
    fn jobs_of(&self, run: sentinel_core::RunId) -> Vec<(String, &'static str, &'static str)> {
        let tenant = self.tenant;
        let mut jobs: Vec<_> = self
            .store
            .read(move |c| status::run(c, tenant, run))
            .unwrap()
            .jobs
            .into_iter()
            .map(|j| {
                let why = j.skip_reason.map_or("", |why| why.as_str());
                (j.name, j.state.as_str(), why)
            })
            .collect();
        jobs.sort();
        jobs
    }

    fn push(&self, resolver: &Resolver, id: &str, old: &str, new: &str) -> sentinel_core::RunId {
        let accepted = self.accept_push(id, REF, old, new);
        let _ = self.validate(accepted);
        let (outcome, _) = self.resolve_with(resolver, accepted);
        let Outcome::Dispatched { run, .. } = outcome else {
            panic!("{id}: {outcome:?}");
        };
        run
    }

    /// Ends every job that is ready with `code`, and what then becomes ready, until the run is over.
    fn end(&self, run: sentinel_core::RunId, code: i64) {
        let tenant = self.tenant;
        self.store
            .writer()
            .write(move |tx| {
                while tx.execute(
                    "UPDATE jobs SET state_code = ?2 WHERE run_id = ?1 AND state_code = 1",
                    rusqlite::params![run.as_bytes(), code],
                )? > 0
                {
                    sentinel_store::dispatch::release_dependents(
                        tx,
                        tenant,
                        run,
                        UnixMillis::now(),
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }
}

fn left_out<'a>(jobs: &'a [(String, &'static str, &'static str)]) -> Vec<&'a str> {
    jobs.iter()
        .filter(|(_, _, why)| *why == "paths")
        .map(|(name, _, _)| name.as_str())
        .collect()
}

#[test]
fn a_push_leaves_out_what_did_not_change_since_the_last_good_run() {
    prerequisites();
    let f = fixture();
    let git = Repo {
        git: f.dir.path().join("repo"),
    };
    let text = filtered("[push]");
    let mut old = f.commits[4].clone();
    let mut commit = |name: &str, files: &[(&str, &str)]| {
        let new = git.commit(name, files);
        (std::mem::replace(&mut old, new.clone()), new)
    };
    let push = |id: &str, (old, new): (String, String)| f.push(&f.resolver, id, &old, &new);

    // Nothing was ever good on this branch, so nothing is known to be fine.
    let first = push(
        "p1",
        commit("p1", &[(".sentinel.yml", &text), ("src/a", "1")]),
    );
    assert_eq!(left_out(&f.jobs_of(first)), [""; 0]);
    f.end(first, 16);

    let docs = push("p2", commit("p2", &[("docs/a.md", "1")]));
    let of = |name: &str, state, why| (name.to_owned(), state, why);
    assert_eq!(
        f.jobs_of(docs),
        [
            of("all", "queued", ""),
            of("docs", "queued", ""),
            of("server", "skipped", "paths"),
            of("ship", "blocked", ""),
            of("site", "blocked", ""),
            of("tag", "skipped", "condition"),
        ],
        "a job that is left out waits for what it needs, and one behind it runs"
    );
    f.end(docs, 21);
    assert_eq!(
        f.jobs_of(docs)[3..5],
        [
            of("ship", "skipped", "dependency"),
            of("site", "skipped", "paths")
        ]
    );

    // The docs failed: a push that does not touch them has to say so again.
    let after_red = push("p3", commit("p3", &[("README", "1")]));
    assert_eq!(left_out(&f.jobs_of(after_red)), ["server"]);
    // That run is not over yet, so it proves nothing for the next one either.
    let behind_open = push("p4", commit("p4", &[("README", "2")]));
    assert_eq!(left_out(&f.jobs_of(behind_open)), ["server"]);
    f.end(behind_open, 16);
    let after_green = push("p5", commit("p5", &[("README", "3")]));
    assert_eq!(
        left_out(&f.jobs_of(after_green)),
        ["docs", "server", "site"]
    );
    f.end(after_green, 16);

    let allowed = push("allowed", commit("allowed", &[("docs/a.md", "2")]));
    f.end(allowed, 18);
    let after_allowed = push("p5b", commit("p5b", &[("README", "4")]));
    assert_eq!(
        left_out(&f.jobs_of(after_allowed)),
        ["server"],
        "a failure that is allowed is not hidden by leaving its job out of the next run"
    );

    let changed = text.replace("run: 'true'", "run: 'false'");
    let redefined = push("p6", commit("p6", &[(".sentinel.yml", &changed)]));
    assert_eq!(left_out(&f.jobs_of(redefined)), [""; 0]);
    f.end(redefined, 16);

    // A commit the remote no longer has, as after a force push and a clean-up.
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE runs SET source_sha = ?2 WHERE id = ?1",
                rusqlite::params![redefined.as_bytes(), "a".repeat(40)],
            )?;
            Ok(())
        })
        .unwrap();
    let unknown = push("p7", commit("p7", &[("README", "5")]));
    assert_eq!(left_out(&f.jobs_of(unknown)), [""; 0]);
}

/// An administrator can choose another file, and no commit changes with that.
#[test]
fn a_good_run_of_another_pipeline_file_leaves_nothing_out() {
    prerequisites();
    let f = fixture();
    let git = Repo {
        git: f.dir.path().join("repo"),
    };
    let text = filtered("[push]");
    let base = git.commit("p1", &[(".sentinel.yml", &text), ("ci.yml", &text)]);
    let first = f.push(&f.resolver, "p1", &f.commits[4], &base);
    f.end(first, 16);
    f.store
        .writer()
        .write(move |tx| {
            tx.execute_batch(
                "DROP TRIGGER provenance_immutable;
                 UPDATE run_provenance SET pipeline_path = 'ci.yml'",
            )?;
            Ok(())
        })
        .unwrap();
    let next = git.commit("p2", &[("README", "1")]);
    let run = f.push(&f.resolver, "p2", &base, &next);
    assert_eq!(left_out(&f.jobs_of(run)), [""; 0]);
}

#[test]
fn a_rerun_keeps_the_decision_and_a_person_can_overrule_it() {
    prerequisites();
    let f = fixture();
    let git = Repo {
        git: f.dir.path().join("repo"),
    };
    let base = git.commit("p1", &[(".sentinel.yml", &filtered("[push]"))]);
    let first = f.push(&f.resolver, "p1", &f.commits[4], &base);
    f.end(first, 16);
    let next = git.commit("p2", &[("docs/a.md", "1")]);
    let run = f.push(&f.resolver, "p2", &base, &next);
    f.end(run, 21);
    let tenant = f.tenant;
    let rerun = |name: &'static str| {
        f.store
            .writer()
            .write(move |tx| {
                let job = status::run(tx, tenant, run)?
                    .jobs
                    .into_iter()
                    .find(|j| j.name == name)
                    .unwrap()
                    .id;
                runs::rerun_job(tx, tenant, job, UserId::new(), UnixMillis::now())
            })
            .unwrap();
    };
    rerun("docs");
    f.end(run, 16);
    let jobs = f.jobs_of(run);
    assert_eq!(jobs[1], ("docs".to_owned(), "passed", ""));
    assert_eq!(jobs[4], ("site".to_owned(), "skipped", "paths"));
    rerun("server");
    assert_eq!(f.jobs_of(run)[2], ("server".to_owned(), "queued", ""));
}

struct FilteredMerge {
    inner: FakeFetch,
    changed: Option<Vec<String>>,
}

impl Fetch for FilteredMerge {
    fn file_at(
        &self,
        request: FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.inner.file_at(request)
    }

    fn merge_at(
        &self,
        request: MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.inner.merge_at(request)
    }

    fn is_ancestor(&self, request: AncestryRequest<'_>) -> Result<bool, sentinel_git::Error> {
        self.inner.is_ancestor(request)
    }

    fn changed(
        &self,
        request: sentinel_intake::resolve::ChangedRequest<'_>,
    ) -> Result<Vec<String>, sentinel_git::Error> {
        assert_eq!(request.base, None, "the first parent of GitHub's merge");
        assert_eq!(request.commit, self.inner.merge);
        self.changed.clone().ok_or(sentinel_git::Error::Missing)
    }
}

/// GitHub's "Troubleshooting required status checks" says: "Successful check statuses are `success`, `skipped`, and
/// `neutral`", while of a workflow that path filtering skips, "Associated checks stay in a \"Pending\" state and block
/// merging". So every check of a run that was left out has to be completed, and `skipped` does it without claiming that
/// something passed.
#[test]
fn a_pull_request_that_concerns_no_job_completes_its_checks_as_skipped() {
    prerequisites();
    let text = format!(
        "schema: 1\non: [pull_request]\npaths: [src]\njobs:\n  build: {{ image: {IMAGE}, steps: [{{ id: s, run: 'true' }}] }}\n  test: {{ needs: [build], image: {IMAGE}, steps: [{{ id: s, run: 'true' }}] }}\n"
    );
    let resolve = |id: &str, changed: Option<Vec<String>>| {
        let f = fixture();
        let (resolver, _stub) = app_resolver(
            &f,
            id,
            Arc::new(FilteredMerge {
                inner: FakeFetch {
                    pipeline: text.clone(),
                    merge: "e".repeat(40),
                    head: "c".repeat(40),
                    base: None,
                },
                changed,
            }),
        );
        let accepted = f.accept_pr(id, GITHUB_REPO_ID, None);
        let _ = f.validate(accepted);
        let (outcome, _) = f.resolve_with(&resolver, accepted);
        let Outcome::Dispatched { run, .. } = outcome else {
            panic!("{id}: {outcome:?}");
        };
        let tenant = f.tenant;
        let checks = f
            .store
            .read(move |c| sentinel_store::checks::of_run(c, tenant, run))
            .unwrap();
        (f.jobs_of(run), checks)
    };

    let (jobs, checks) = resolve("docs-only", Some(vec!["docs/a.md".into()]));
    let skipped = |name: &str| (name.to_owned(), "skipped", "paths");
    assert_eq!(jobs, [skipped("build"), skipped("test")]);
    assert_eq!(checks.len(), 3);
    for check in &checks {
        assert_eq!(
            check.status,
            sentinel_store::checks::Status::Completed,
            "{}",
            check.name
        );
        assert_eq!(
            check.conclusion,
            Some(sentinel_store::checks::Conclusion::Skipped),
            "{}",
            check.name
        );
        assert_eq!(check.title, "Skipped");
    }
    assert!(
        checks
            .iter()
            .any(|c| c.summary == "job build: did not run, no file changed that it is about"),
        "{checks:?}"
    );

    let (jobs, checks) = resolve("unknown", None);
    assert_eq!(left_out(&jobs), [""; 0], "unknown: it runs");
    assert!(checks.iter().all(|c| c.conclusion.is_none()));
}

/// GitHub's "List repository activities": "Lists a detailed history of changes to a repository, such as pushes, merges,
/// force pushes, and branch changes, and associates these changes with commits and users." Tags are not among them.
#[test]
fn what_a_job_pushes_starts_no_run_when_polling_finds_it() {
    prerequisites();
    let f = fixture();
    let repo = f.github_repo;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE repos SET default_branch = 'main' WHERE id = ?1",
                [repo.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    let polled = |name: &str, reference: &str, n: usize| {
        let on = "{push: {}, tag: {}, delete: {}}";
        let text = declaring("write").replace("[push, pull_request]", on);
        let (resolver, _stub) = app_resolver(&f, name, MergeFetch::new(text));
        let (id, reference) = (name.to_owned(), reference.to_owned());
        let accepted = f
            .store
            .writer()
            .write(move |tx| {
                let delivery = NewDelivery {
                    authentication: sentinel_store::intake::Authentication::Observed,
                    provider: "poll",
                    external_id: &id,
                    event: "ref_update",
                    ref_name: &reference,
                    old_sha: &(if n == 0 { "c" } else { "0" }).repeat(40),
                    new_sha: &format!("{n:x}").repeat(40),
                };
                intake::accept(tx, repo, &delivery, None, UnixMillis::now()).map(|a| a.id())
            })
            .unwrap();
        let _ = f.validate(accepted);
        f.resolve_with(&resolver, accepted).0
    };
    assert_eq!(polled("own", REF, 1), Outcome::Ignored("own_token"));
    // Whoever else pushed gets as far as what this App may do.
    for (name, n) in [("person", 2), ("other-app", 3)] {
        assert_matches!(
            polled(name, REF, n),
            Outcome::Failed {
                reason: "app_permission",
                ..
            }
        );
    }
    assert_matches!(
        polled("not-listed", REF, 4),
        Outcome::Retried {
            reason: "github_unavailable",
            ..
        }
    );
    let Outcome::Failed {
        reason: "pusher_unknown",
        detail: Some(detail),
    } = polled("tag", "refs/tags/v2", 5)
    else {
        panic!("a tag that nobody signed for ran");
    };
    assert!(detail.contains("start the run by hand"), "{detail}");
    let Outcome::Failed {
        reason: "pusher_unknown",
        detail: Some(detail),
    } = polled("gone", "refs/heads/topic", 0)
    else {
        panic!("a deletion that nobody signed for ran");
    };
    assert!(detail.contains("was deleted: refs/heads/topic"), "{detail}");
    // Jobs cannot write there, so the chain ends by itself.
    assert_matches!(
        polled("topic", "refs/heads/topic", 6),
        Outcome::Failed {
            reason: "app_permission",
            ..
        }
    );
    assert_eq!(f.runs(), 0);
}

/// From a recorded delivery: a push to a pull request, whose event still named the merge of the head before it. GitHub makes
/// the new one only after it told of the push.
#[test]
fn a_push_to_a_pull_request_is_no_duplicate_though_its_event_names_the_merge_from_before() {
    prerequisites();
    let f = fixture();
    let before = "e".repeat(40);
    for (id, action, head, runs) in [
        ("opened", "opened", "c", 1),
        ("moved", "synchronize", "f", 2),
        ("moved-reopened", "reopened", "f", 2),
    ] {
        let fetch = Arc::new(FakeFetch {
            pipeline: pipeline("[pull_request]"),
            merge: if head == "c" { "e" } else { "1" }.repeat(40),
            head: head.repeat(40),
            base: None,
        });
        let (resolver, stub) = app_resolver(&f, id, fetch);
        stub.pull.lock().unwrap().head = head.repeat(40);
        let accepted = f.accept_pr_as(id, action, GITHUB_REPO_ID, Some(&before));
        let _ = f.validate(accepted);
        let (outcome, _) = f.resolve_with(&resolver, accepted);
        assert_eq!(f.runs(), runs, "{id}: {outcome:?}");
    }
}

/// Two pull requests can have one head and one base. Each has a merge and a verdict of its own.
#[test]
fn a_second_pull_request_of_the_same_commit_and_base_is_no_duplicate() {
    prerequisites();
    let f = fixture();
    for id in ["first", "twin"] {
        let fetch = Arc::new(FakeFetch {
            pipeline: pipeline("[pull_request]"),
            merge: "e".repeat(40),
            head: "c".repeat(40),
            base: None,
        });
        let (resolver, _stub) = app_resolver(&f, id, fetch);
        let accepted = f.accept_pr_as(id, "opened", GITHUB_REPO_ID, None);
        let _ = f.validate(accepted);
        f.resolve_with(&resolver, accepted);
    }
    assert_eq!(f.runs(), 2);
}
