use std::{
    collections::HashMap,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_auth::sealed::Key;
use sentinel_core::{
    DeliveryId, InstallationId, RepoId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_intake::{
    Lane, Resolver,
    lane::Config as LaneConfig,
    poll::{self, Lister},
    resolve::{self, Fetch},
    source,
};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Durability, Store,
    auth::{self, NamespaceKind, provisioning},
    intake::{self, NewDelivery, State},
    poll::{self as store_poll, Spec},
    registration::{self, Authority},
    sources::{self, Update},
    sources_forge,
};

const MAIN: &str = "refs/heads/main";
const AUTHORITY: &str = "https://git.example:8443";
const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

#[derive(Default)]
struct CountingFetch {
    calls: AtomicUsize,
}

impl Fetch for CountingFetch {
    fn file_at(
        &self,
        request: resolve::FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(sentinel_git::FetchedFile {
            commit: request.sha.to_owned(),
            bytes: format!(
                "schema: 1\non: [push]\njobs:\n  build:\n    image: {IMAGE}\n    steps: [{{ id: s, run: 'true' }}]\n"
            )
            .into_bytes(),
        })
    }

    fn merge_at(
        &self,
        _: resolve::MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        panic!("no pull requests here")
    }

    fn is_ancestor(&self, _: resolve::AncestryRequest<'_>) -> Result<bool, sentinel_git::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(false)
    }
}

#[derive(Default)]
struct RoutedLister {
    answers: Mutex<HashMap<String, Result<Vec<sentinel_git::RefTip>, String>>>,
    calls: AtomicUsize,
}

impl RoutedLister {
    fn set(&self, remote: &str, answer: Result<Vec<sentinel_git::RefTip>, String>) {
        self.answers
            .lock()
            .unwrap()
            .insert(remote.to_owned(), answer);
    }
}

impl Lister for RoutedLister {
    fn refs(
        &self,
        request: &sentinel_intake::ListRequest<'_>,
    ) -> Result<Vec<sentinel_git::RefTip>, sentinel_git::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.answers.lock().unwrap().get(request.remote) {
            Some(Ok(tips)) => Ok(tips.clone()),
            Some(Err(why)) => Err(sentinel_git::Error::Preparation(why.clone())),
            None => Ok(Vec::new()),
        }
    }

    fn tip(
        &self,
        request: &sentinel_intake::poll::TipRequest<'_>,
    ) -> Result<sentinel_git::Asked, sentinel_git::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let tip = match self.answers.lock().unwrap().get(request.remote) {
            Some(Ok(tips)) => tips.iter().find(|t| t.name == request.ref_name).cloned(),
            Some(Err(why)) => return Err(sentinel_git::Error::Preparation(why.clone())),
            None => None,
        };
        Ok(sentinel_git::Asked { tip, default: None })
    }

    fn head(
        &self,
        _: &sentinel_intake::ListRequest<'_>,
    ) -> Result<Option<String>, sentinel_git::Error> {
        Ok(None)
    }
}

fn tip(oid: char) -> sentinel_git::RefTip {
    sentinel_git::RefTip {
        name: MAIN.into(),
        oid: oid.to_string().repeat(40),
        peeled: None,
    }
}

struct Repo {
    owner: Principal,
    tenant: TenantId,
    id: RepoId,
    remote: String,
}

struct Fixture {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    key: Arc<Key>,
    one: Repo,
    two: Repo,
    app: Repo,
    installation: InstallationId,
}

fn tenant_with_repo(
    tx: &sentinel_store::Transaction<'_>,
    key: &Key,
    slug: &str,
    name: &str,
) -> sentinel_store::Result<Repo> {
    let owner = Principal::new(UserId::new(), Permissions::ALL, None, None);
    let (tenant, id) = (TenantId::new(), RepoId::new());
    let now = UnixMillis::now();
    provisioning::insert_human(tx, owner.user, slug, true, now)?;
    auth::create_namespace(
        tx,
        owner,
        tenant,
        Namespace::parse(slug).unwrap(),
        NamespaceKind::Organization,
        now,
    )?;
    auth::create_repo(tx, owner, tenant, id, name, now)?;
    let remote = format!("{AUTHORITY}/{slug}/{name}.git");
    sources::bind(
        tx,
        Authority::HostLocal,
        None,
        Update {
            repo: id,
            expected: 0,
            binding: &Binding {
                remote: remote.clone(),
                allowed_refs: vec!["refs/heads/*".into()],
                pipeline_path: ".sentinel.yml".into(),
                trust: String::new(),
            },
            credential: &Credential::Public,
            forge: None,
        },
        &[AUTHORITY.into()],
        key,
        now,
    )?;
    Ok(Repo {
        owner,
        tenant,
        id,
        remote,
    })
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Arc::new(Key::load(&key_path).unwrap());
    let sealing = Arc::clone(&key);
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let (one, two, app, installation) = store
        .writer()
        .write(move |tx| {
            let one = tenant_with_repo(tx, &sealing, "one", "app")?;
            let two = tenant_with_repo(tx, &sealing, "two", "app")?;
            let now = UnixMillis::now();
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
                now,
            )?;
            registration::bind_installation_trusted(tx, installation, one.tenant, now)?;
            let owner = one.owner;
            let app_repo = RepoId::new();
            auth::create_repo(tx, owner, one.tenant, app_repo, "widget", now)?;
            let remote = "https://github.com/account/widget.git".to_owned();
            sources::bind(
                tx,
                Authority::HostLocal,
                None,
                Update {
                    repo: app_repo,
                    expected: 0,
                    binding: &Binding {
                        remote: remote.clone(),
                        allowed_refs: vec!["refs/heads/*".into()],
                        pipeline_path: ".sentinel.yml".into(),
                        trust: String::new(),
                    },
                    credential: &Credential::Public,
                    forge: Some((installation, 91)),
                },
                &["https://github.com".into()],
                &sealing,
                now,
            )?;
            let app = Repo {
                owner,
                tenant: one.tenant,
                id: app_repo,
                remote,
            };
            Ok((one, two, app, installation))
        })
        .unwrap();
    Fixture {
        dir,
        store,
        key,
        one,
        two,
        app,
        installation,
    }
}

fn approve(store: &Store, destinations: &[String]) {
    sentinel_store::settings::change(
        store,
        sentinel_store::registration::Authority::HostLocal,
        serde_json::json!({ "source_destinations": destinations }),
        UnixMillis::now(),
    )
    .unwrap();
}

fn everything() -> Arc<[String]> {
    vec![AUTHORITY.to_owned(), "https://github.com".to_owned()].into()
}

impl Fixture {
    fn resolver(&self, destinations: Arc<[String]>, fetch: Arc<CountingFetch>) -> Resolver {
        self.resolver_with(destinations, fetch)
    }

    fn resolver_with(&self, destinations: Arc<[String]>, fetch: Arc<dyn Fetch>) -> Resolver {
        approve(&self.store, &destinations);
        Resolver::new(
            Arc::clone(&self.store),
            Some(Arc::clone(&self.key)),
            sentinel_github::apps::Apps::default(),
            fetch,
            Arc::new(sentinel_intake::GitLister),
            self.dir.path().join(format!("work-{}", DeliveryId::new())),
            resolve::Config::default(),
        )
        .unwrap()
    }

    fn accept(&self, repo: &Repo, id: &str, old: char, new: char) -> DeliveryId {
        let (repo, id) = (repo.id, id.to_owned());
        let (old, new) = (old.to_string().repeat(40), new.to_string().repeat(40));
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
                        ref_name: MAIN,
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

    fn validate_all(&self) {
        self.store
            .writer()
            .write(|tx| intake::resolve_due(tx, UnixMillis::now(), 64))
            .unwrap();
    }

    fn delivery(&self, id: DeliveryId) -> intake::Delivery {
        self.store.read(move |c| intake::get(c, id)).unwrap()
    }

    fn sql(&self, statement: &'static str, id: [u8; 16]) {
        self.store
            .writer()
            .write(move |tx| {
                tx.execute(statement, [id])?;
                Ok(())
            })
            .unwrap();
    }
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

fn start_lane(f: &Fixture, resolver: Resolver) -> Lane {
    Lane::start(
        Arc::clone(&f.store),
        Some(Arc::new(resolver)),
        None,
        LaneConfig {
            idle: Duration::from_millis(10),
            min_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            ..LaneConfig::default()
        },
        |_| {},
    )
}

#[test]
fn an_unusable_binding_settles_its_delivery_and_never_stalls_another_tenant() {
    let f = fixture();
    let suspended = f.accept(&f.one, "one-1", 'a', 'b');
    let uninstalled = f.accept(&f.app, "app-1", 'a', 'b');
    f.validate_all();
    assert_eq!(f.delivery(suspended).state, State::Ready);
    assert_eq!(f.delivery(uninstalled).state, State::Ready);
    f.sql(
        "UPDATE installations SET suspended = 1 WHERE id = ?1",
        *f.installation.as_bytes(),
    );
    f.sql(
        "UPDATE tenants SET active = 0 WHERE id = ?1",
        *f.one.tenant.as_bytes(),
    );
    let other = f.accept(&f.two, "two-1", 'a', 'b');
    let lane = start_lane(&f, f.resolver(everything(), Arc::default()));
    wait_for("the other tenant's dispatch", || {
        f.delivery(other).state == State::Dispatched
    });
    wait_for("the suspended deliveries to settle", || {
        !f.delivery(suspended).state.is_open() && !f.delivery(uninstalled).state.is_open()
    });
    drop(lane);
    for id in [suspended, uninstalled] {
        let row = f.delivery(id);
        assert_eq!(row.state, State::Failed, "{row:?}");
        assert_eq!(row.reason.as_deref(), Some("tenant_suspended"), "{row:?}");
    }
}

#[test]
fn a_suspended_installation_and_a_revoked_app_binding_settle_with_their_reasons() {
    let f = fixture();
    let first = f.accept(&f.app, "app-1", 'a', 'b');
    f.validate_all();
    f.sql(
        "UPDATE installations SET suspended = 1 WHERE id = ?1",
        *f.installation.as_bytes(),
    );
    let resolver = f.resolver(everything(), Arc::default());
    let outcome = resolver
        .resolve(&f.delivery(first), UnixMillis::now())
        .unwrap();
    assert_eq!(
        outcome,
        sentinel_intake::Outcome::Failed {
            reason: "access_removed",
            detail: None
        }
    );
    f.sql(
        "UPDATE installations SET suspended = 0 WHERE id = ?1",
        *f.installation.as_bytes(),
    );
    let second = f.accept(&f.app, "app-2", 'b', 'c');
    f.validate_all();
    f.sql(
        "UPDATE source_bindings SET revoked = 1, credential = x'', version = version + 1
         WHERE repo_id = ?1",
        *f.app.id.as_bytes(),
    );
    let outcome = resolver
        .resolve(&f.delivery(second), UnixMillis::now())
        .unwrap();
    assert_eq!(
        outcome,
        sentinel_intake::Outcome::Failed {
            reason: "binding_revoked",
            detail: None
        }
    );
}

#[test]
fn a_store_fault_on_one_delivery_parks_it_and_the_pass_continues() {
    let f = fixture();
    let broken = f.accept(&f.one, "one-1", 'a', 'b');
    f.validate_all();
    f.sql(
        "UPDATE source_bindings SET binding = x'00' WHERE repo_id = ?1",
        *f.one.id.as_bytes(),
    );
    let other = f.accept(&f.two, "two-1", 'a', 'b');
    let lane = start_lane(&f, f.resolver(everything(), Arc::default()));
    wait_for("the other tenant's dispatch", || {
        f.delivery(other).state == State::Dispatched
    });
    wait_for("the broken delivery to be parked", || {
        f.delivery(broken).attempts > 0
    });
    drop(lane);
    let row = f.delivery(broken);
    assert!(row.state.is_open(), "a fault is not a verdict: {row:?}");
    let next: Option<i64> = f
        .store
        .read(move |c| {
            Ok(c.query_row(
                "SELECT next_attempt_ms FROM webhook_deliveries WHERE id = ?1",
                [broken.as_bytes()],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert!(next.is_some_and(|at| at > UnixMillis::now().0 - 60_000));
}

#[test]
fn a_binding_outside_the_destination_policy_is_refused_before_any_fetch() {
    let f = fixture();
    let delivery = f.accept(&f.one, "one-1", 'a', 'b');
    f.validate_all();
    let fetch = Arc::new(CountingFetch::default());
    let only_github: Arc<[String]> = vec!["https://github.com".to_owned()].into();
    let resolver = f.resolver(only_github, Arc::clone(&fetch));
    let outcome = resolver
        .resolve(&f.delivery(delivery), UnixMillis::now())
        .unwrap();
    assert_eq!(
        outcome,
        sentinel_intake::Outcome::Failed {
            reason: "destination_refused",
            detail: None
        }
    );
    assert_eq!(
        f.delivery(delivery).reason.as_deref(),
        Some("destination_refused")
    );
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 0, "nothing was fetched");
}

#[test]
fn a_rotation_racing_issuance_is_transient() {
    let f = fixture();
    let source::Lookup::Bound(stale) = source::classify(&f.store, f.one.id).unwrap() else {
        panic!("a live binding");
    };
    let (repo, remote, key) = (f.one.id, f.one.remote.clone(), Arc::clone(&f.key));
    f.store
        .writer()
        .write(move |tx| {
            sources::bind(
                tx,
                Authority::HostLocal,
                None,
                Update {
                    repo,
                    expected: 1,
                    binding: &Binding {
                        remote,
                        allowed_refs: vec!["refs/heads/*".into()],
                        pipeline_path: ".sentinel.yml".into(),
                        trust: String::new(),
                    },
                    credential: &Credential::Https {
                        username: "deploy".into(),
                        secret: "rotated".into(),
                    },
                    forge: None,
                },
                &[AUTHORITY.into()],
                &key,
                UnixMillis::now(),
            )
        })
        .unwrap();
    assert_eq!(
        source::issue(
            &f.store,
            Some(&f.key),
            &sentinel_github::apps::Apps::default(),
            &stale,
            UnixMillis::now()
        )
        .err(),
        Some(source::Error::Unavailable("source_changed"))
    );
    let source::Lookup::Bound(fresh) = source::classify(&f.store, f.one.id).unwrap() else {
        panic!("a live binding");
    };
    let access = source::issue(
        &f.store,
        Some(&f.key),
        &sentinel_github::apps::Apps::default(),
        &fresh,
        UnixMillis::now(),
    )
    .unwrap();
    assert_eq!(access.version, 2);
    assert_eq!(
        access.credential,
        Credential::Https {
            username: "deploy".into(),
            secret: "rotated".into()
        }
    );
}

/// Every commit wakes each run-watch long poll, so an idle pass must not commit.
#[test]
fn an_idle_lane_takes_no_writes() {
    let f = fixture();
    let lane = start_lane(&f, f.resolver(everything(), Arc::default()));
    std::thread::sleep(Duration::from_millis(100));
    let before = f.store.changes().generation();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        f.store.changes().generation(),
        before,
        "an idle tick committed"
    );
    let delivery = f.accept(&f.two, "two-1", 'a', 'b');
    lane.waker().wake();
    wait_for("the dispatch", || {
        f.delivery(delivery).state == State::Dispatched
    });
    drop(lane);
}

fn configure(f: &Fixture, repo: &Repo) {
    let id = repo.id;
    f.store
        .writer()
        .write(move |tx| {
            store_poll::configure(
                tx,
                Authority::HostLocal,
                None,
                id,
                &Spec {
                    interval_ms: 10_000,
                    refs: vec![MAIN.into()],
                },
                UnixMillis::now(),
            )
        })
        .unwrap();
}

fn poll_config(f: &Fixture, repo: &Repo) -> Option<store_poll::Config> {
    let id = repo.id;
    f.store.read(move |c| store_poll::of_repo(c, id)).unwrap()
}

fn due_now(f: &Fixture, repo: &Repo) {
    let id = repo.id;
    f.store
        .writer()
        .write(move |tx| store_poll::schedule(tx, id, 0, 0, None, UnixMillis::now()))
        .unwrap();
}

fn start_poll(f: &Fixture, destinations: Arc<[String]>, lister: &Arc<RoutedLister>) -> poll::Poll {
    start_poll_with(f, destinations, Arc::clone(lister) as Arc<dyn Lister>)
}

fn start_poll_with(
    f: &Fixture,
    destinations: Arc<[String]>,
    lister: Arc<dyn Lister>,
) -> poll::Poll {
    approve(&f.store, &destinations);
    sentinel_intake::Poll::start(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        lister,
        f.dir.path().join(format!("poll-{}", DeliveryId::new())),
        poll::Config {
            idle: Duration::from_millis(10),
            min_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            ..poll::Config::default()
        },
        |_| {},
    )
    .unwrap()
}

#[test]
fn a_suspended_tenants_poll_backs_off_without_blocking_others() {
    let f = fixture();
    let lister = Arc::new(RoutedLister::default());
    lister.set(&f.one.remote, Ok(vec![tip('a')]));
    lister.set(&f.two.remote, Ok(vec![tip('a')]));
    configure(&f, &f.one);
    f.sql(
        "UPDATE tenants SET active = 0 WHERE id = ?1",
        *f.one.tenant.as_bytes(),
    );
    configure(&f, &f.two);
    let poller = start_poll(&f, everything(), &lister);
    wait_for("the other repository's baseline", || {
        poll_config(&f, &f.two).is_some_and(|c| c.baselined)
    });
    wait_for("the suspended repository's back-off", || {
        poll_config(&f, &f.one).is_some_and(|c| c.failures > 0)
    });
    drop(poller);
    let suspended = poll_config(&f, &f.one).expect("the configuration is kept");
    assert_eq!(suspended.last_error.as_deref(), Some("tenant_suspended"));
    assert!(!suspended.baselined);
}

#[test]
fn a_poll_outside_the_destination_policy_is_refused_without_listing() {
    let f = fixture();
    let lister = Arc::new(RoutedLister::default());
    configure(&f, &f.one);
    let poller = start_poll(&f, vec!["https://github.com".to_owned()].into(), &lister);
    wait_for("the refusal", || {
        poll_config(&f, &f.one).is_some_and(|c| c.failures > 0)
    });
    drop(poller);
    assert_eq!(
        poll_config(&f, &f.one).unwrap().last_error.as_deref(),
        Some("destination_refused")
    );
    assert_eq!(lister.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_multibyte_failure_reason_is_bounded_and_the_lane_survives() {
    let f = fixture();
    let lister = Arc::new(RoutedLister::default());
    let reason = format!("git ls-remote failed: {}", "é".repeat(200));
    let shown = sentinel_git::Error::Preparation(reason.clone()).to_string();
    assert!(!shown.is_char_boundary(256));
    lister.set(&f.one.remote, Err(reason));
    lister.set(&f.two.remote, Ok(vec![tip('a')]));
    configure(&f, &f.one);
    let poller = start_poll(&f, everything(), &lister);
    wait_for("the failure to be recorded", || {
        poll_config(&f, &f.one).is_some_and(|c| c.failures > 0)
    });
    let stored = poll_config(&f, &f.one).unwrap().last_error.unwrap();
    assert!(stored.len() <= 256, "{}", stored.len());
    configure(&f, &f.two);
    wait_for("the next repository's baseline", || {
        poll_config(&f, &f.two).is_some_and(|c| c.baselined)
    });
    lister.set(&f.two.remote, Ok(vec![tip('b')]));
    due_now(&f, &f.two);
    let (tenant, repo) = (f.two.tenant, f.two.id);
    wait_for("the next repository's delivery", || {
        !f.store
            .read(move |c| intake::list(c, tenant, repo, None, 10))
            .unwrap()
            .is_empty()
    });
    drop(poller);
}

/// A remote that accepts the connection and never answers, until the test lets go of it.
#[derive(Default)]
struct Silence {
    released: Mutex<bool>,
    changed: Condvar,
}

impl Silence {
    fn wait(&self) {
        let released = self.released.lock().unwrap();
        let _ = self
            .changed
            .wait_timeout_while(released, Duration::from_secs(30), |released| !*released)
            .unwrap();
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }
}

/// Runs `before` for tenant one's remotes and answers like any other for the rest.
struct Troubled<F> {
    before: F,
    others: CountingFetch,
    lists: RoutedLister,
}

impl<F: Fn()> Troubled<F> {
    fn new(before: F) -> Arc<Self> {
        Arc::new(Self {
            before,
            others: CountingFetch::default(),
            lists: RoutedLister::default(),
        })
    }

    fn meet(&self, remote: &str) {
        if remote.contains("/one/") {
            (self.before)();
        }
    }
}

impl<F: Fn() + Send + Sync> Fetch for Troubled<F> {
    fn file_at(
        &self,
        request: resolve::FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.meet(request.remote);
        self.others.file_at(request)
    }

    fn merge_at(
        &self,
        request: resolve::MergeRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
        self.others.merge_at(request)
    }

    fn is_ancestor(
        &self,
        request: resolve::AncestryRequest<'_>,
    ) -> Result<bool, sentinel_git::Error> {
        self.others.is_ancestor(request)
    }
}

impl<F: Fn() + Send + Sync> Lister for Troubled<F> {
    fn refs(
        &self,
        request: &sentinel_intake::ListRequest<'_>,
    ) -> Result<Vec<sentinel_git::RefTip>, sentinel_git::Error> {
        self.meet(request.remote);
        self.lists.refs(request)
    }

    fn tip(
        &self,
        request: &sentinel_intake::poll::TipRequest<'_>,
    ) -> Result<sentinel_git::Asked, sentinel_git::Error> {
        self.lists.tip(request)
    }

    fn head(
        &self,
        request: &sentinel_intake::ListRequest<'_>,
    ) -> Result<Option<String>, sentinel_git::Error> {
        self.lists.head(request)
    }
}

#[test]
fn a_remote_that_never_answers_holds_only_its_own_tenant() {
    let f = fixture();
    let silence = Arc::new(Silence::default());
    let held = Arc::clone(&silence);
    let fetch = Troubled::new(move || held.wait());
    let waiting = f.accept(&f.one, "one-1", 'a', 'b');
    f.validate_all();
    let other = f.accept(&f.two, "two-1", 'a', 'b');
    let lane = start_lane(&f, f.resolver_with(everything(), fetch));
    wait_for("the other tenant's dispatch", || {
        f.delivery(other).state == State::Dispatched
    });
    assert_eq!(f.delivery(waiting).state, State::Ready);
    silence.release();
    wait_for("the slow tenant's own dispatch", || {
        f.delivery(waiting).state == State::Dispatched
    });
    drop(lane);
}

#[test]
fn a_panic_in_one_resolution_parks_that_delivery_and_nothing_else() {
    let f = fixture();
    let fetch = Troubled::new(|| panic!("a file the resolver cannot survive"));
    let poison = f.accept(&f.one, "one-1", 'a', 'b');
    f.validate_all();
    let lane = start_lane(&f, f.resolver_with(everything(), fetch));
    wait_for("the poison delivery's attempt", || {
        f.delivery(poison).attempts > 0
    });
    let other = f.accept(&f.two, "two-1", 'a', 'b');
    lane.waker().wake();
    wait_for("the other tenant's dispatch", || {
        f.delivery(other).state == State::Dispatched
    });
    drop(lane);
    let row = f.delivery(poison);
    assert!(row.state.is_open(), "{row:?}");
    assert_eq!(row.attempts, 1, "one try is one attempt: {row:?}");
}

#[test]
fn an_attempt_is_on_record_before_the_remote_is_asked() {
    let f = fixture();
    let delivery = f.accept(&f.one, "one-1", 'a', 'b');
    f.validate_all();
    let (store, seen) = (Arc::clone(&f.store), Arc::new(AtomicUsize::new(usize::MAX)));
    let during = Arc::clone(&seen);
    let fetch = Troubled::new(move || {
        let row = store.read(move |c| intake::get(c, delivery)).unwrap();
        during.store(row.attempts as usize, Ordering::SeqCst);
    });
    let outcome = f
        .resolver_with(everything(), fetch)
        .resolve(&f.delivery(delivery), UnixMillis::now())
        .unwrap();
    assert!(
        matches!(outcome, sentinel_intake::Outcome::Dispatched { .. }),
        "{outcome:?}"
    );
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

#[test]
fn a_delivery_whose_attempts_never_end_is_settled_without_another() {
    let f = fixture();
    let delivery = f.accept(&f.one, "one-1", 'a', 'b');
    f.validate_all();
    for attempt in 1..=intake::MAX_ATTEMPTS {
        // An attempt that takes the process with it records that it began and nothing after.
        let row = f.delivery(delivery);
        let began = f
            .store
            .writer()
            .write(move |tx| intake::begin(tx, &row, UnixMillis::now()))
            .unwrap();
        assert!(
            matches!(began, intake::Retry::Scheduled { attempts, .. } if attempts == attempt),
            "{began:?}"
        );
    }
    let fetch = Arc::new(CountingFetch::default());
    let outcome = f
        .resolver(everything(), Arc::clone(&fetch))
        .resolve(&f.delivery(delivery), UnixMillis::now())
        .unwrap();
    assert!(
        matches!(
            outcome,
            sentinel_intake::Outcome::Failed {
                reason: "resolution_attempts",
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(f.delivery(delivery).state, State::Failed);
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_poll_that_never_answers_or_panics_holds_only_its_own_tenant() {
    for panics in [false, true] {
        let f = fixture();
        let silence = Arc::new(Silence::default());
        let held = Arc::clone(&silence);
        let lister = Troubled::new(move || {
            assert!(!panics, "an advertisement the poll cannot survive");
            held.wait();
        });
        lister.lists.set(&f.two.remote, Ok(vec![tip('a')]));
        configure(&f, &f.one);
        due_now(&f, &f.one);
        configure(&f, &f.two);
        let poller = start_poll_with(&f, everything(), lister);
        wait_for("the other repository's baseline", || {
            poll_config(&f, &f.two).is_some_and(|c| c.baselined)
        });
        if panics {
            wait_for("the panicking poll's back-off", || {
                poll_config(&f, &f.one).is_some_and(|c| c.failures > 0)
            });
        }
        silence.release();
        drop(poller);
    }
}
