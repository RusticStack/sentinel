use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use sentinel_auth::sealed::Key;
use sentinel_core::{
    RepoId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_intake::{
    Resolver, lane,
    poll::{self, Lister},
    resolve::{self, Fetch},
};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Durability, Store,
    auth::{self, NamespaceKind, provisioning},
    intake,
    poll::{self as store_poll, Spec},
    registration::Authority,
    sources::{self, Update},
};

const NOW: UnixMillis = UnixMillis(1_000);
const MAIN: &str = "refs/heads/main";
const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

struct FakeLister {
    answer: Mutex<Result<Vec<sentinel_git::RefTip>, String>>,
    /// The default branch, and how often it was asked for alone.
    head: Mutex<(Option<String>, u32)>,
}

impl FakeLister {
    fn set(&self, tips: Vec<sentinel_git::RefTip>) {
        *self.answer.lock().unwrap() = Ok(tips);
    }
}

impl Lister for FakeLister {
    fn refs(
        &self,
        _: &sentinel_intake::ListRequest<'_>,
    ) -> Result<Vec<sentinel_git::RefTip>, sentinel_git::Error> {
        match &*self.answer.lock().unwrap() {
            Ok(tips) => Ok(tips.clone()),
            Err(why) => Err(sentinel_git::Error::Preparation(why.clone())),
        }
    }

    fn tip(
        &self,
        request: &sentinel_intake::poll::TipRequest<'_>,
    ) -> Result<sentinel_git::Asked, sentinel_git::Error> {
        let tip = self
            .refs(&sentinel_intake::ListRequest {
                dir: request.dir,
                remote: request.remote,
                access: request.access,
                max_refs: sentinel_store::poll::MAX_REFS,
                budget: request.budget,
            })?
            .into_iter()
            .find(|t| t.name == request.ref_name);
        let default = self.head.lock().unwrap().0.clone();
        Ok(sentinel_git::Asked { tip, default })
    }

    fn head(
        &self,
        _: &sentinel_intake::ListRequest<'_>,
    ) -> Result<Option<String>, sentinel_git::Error> {
        let mut head = self.head.lock().unwrap();
        head.1 += 1;
        Ok(head.0.clone())
    }
}

fn tip(name: &str, oid: &str) -> sentinel_git::RefTip {
    sentinel_git::RefTip {
        name: name.into(),
        oid: oid.into(),
        peeled: None,
    }
}

struct FakeFetch;

impl Fetch for FakeFetch {
    fn file_at(
        &self,
        request: resolve::FileRequest<'_>,
    ) -> Result<sentinel_git::FetchedFile, sentinel_git::Error> {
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
        panic!("poll deliveries are pushes, not pull requests")
    }
    fn is_ancestor(&self, _: resolve::AncestryRequest<'_>) -> Result<bool, sentinel_git::Error> {
        Ok(false)
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    key: Arc<Key>,
    tenant: TenantId,
    repo: RepoId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Arc::new(Key::load(&key_path).unwrap());
    let bind_key = Key::load(&key_path).unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    sentinel_store::settings::change(
        &store,
        sentinel_store::registration::Authority::HostLocal,
        serde_json::json!({ "source_destinations": ["https://git.example:8443"] }),
        UnixMillis::now(),
    )
    .unwrap();
    let alice = Principal::new(UserId::new(), Permissions::ALL, None, None);
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let binding = Binding {
        remote: "https://git.example:8443/team/repo.git".into(),
        allowed_refs: vec!["refs/heads/*".into(), "refs/tags/*".into()],
        pipeline_path: ".sentinel.yml".into(),
        trust: String::new(),
    };
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, alice.user, "alice", true, NOW)?;
            auth::create_namespace(
                tx,
                alice,
                tenant,
                Namespace::parse("alice").unwrap(),
                NamespaceKind::Personal(alice.user),
                NOW,
            )?;
            auth::create_repo(tx, alice, tenant, repo, "project", NOW)?;
            sources::bind(
                tx,
                Authority::HostLocal,
                None,
                Update {
                    repo,
                    expected: 0,
                    binding: &binding,
                    credential: &Credential::Public,
                    forge: None,
                },
                &["https://git.example:8443".into()],
                &bind_key,
                NOW,
            )?;
            Ok(())
        })
        .unwrap();
    Fixture {
        dir,
        store,
        key,
        tenant,
        repo,
    }
}

fn configure(f: &Fixture, refs: &[&str]) {
    let spec = Spec {
        interval_ms: 10_000,
        refs: refs.iter().map(|r| r.to_string()).collect(),
    };
    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| store_poll::configure(tx, Authority::HostLocal, None, repo, &spec, NOW))
        .unwrap();
}

fn due_now(f: &Fixture) {
    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| store_poll::schedule(tx, repo, 0, 0, None, UnixMillis::now()))
        .unwrap();
}

/// Longer than the interval of [`configure`]: a poll that is on its way while `due_now` is written puts its own next time
/// over it.
fn wait_for(mut cond: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

fn deliveries(f: &Fixture) -> Vec<intake::Delivery> {
    f.store
        .read(|c| intake::list(c, f.tenant, f.repo, None, 50))
        .unwrap()
}

fn config(f: &Fixture) -> Option<store_poll::Config> {
    f.store.read(|c| store_poll::of_repo(c, f.repo)).unwrap()
}

fn lane_config() -> poll::Config {
    poll::Config {
        idle: Duration::from_millis(10),
        ..poll::Config::default()
    }
}

#[test]
fn an_observed_push_becomes_a_delivery_and_dispatches_a_run() {
    let f = fixture();
    let lister = Arc::new(FakeLister {
        answer: Mutex::new(Ok(vec![tip(MAIN, &"a".repeat(40))])),
        head: Mutex::default(),
    });
    let work = f.dir.path().join("poll-work");
    let poller = sentinel_intake::Poll::start(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        Arc::clone(&lister) as Arc<dyn Lister>,
        work,
        lane_config(),
        |_| {},
    )
    .unwrap();
    configure(&f, &[MAIN]);
    assert!(wait_for(|| config(&f).is_some_and(|c| c.baselined)));
    assert!(deliveries(&f).is_empty());
    lister.set(vec![tip(MAIN, &"b".repeat(40))]);
    due_now(&f);
    assert!(wait_for(|| !deliveries(&f).is_empty()));
    let d = &deliveries(&f)[0];
    assert_eq!(d.provider, "poll");
    assert!(d.external_id.starts_with("poll:"));
    assert_eq!(d.ref_name.as_deref(), Some(MAIN));
    assert_eq!(
        (d.old_sha.as_deref(), d.new_sha.as_deref()),
        (Some("a".repeat(40).as_str()), Some("b".repeat(40).as_str()))
    );
    let resolver = Resolver::new(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        Arc::new(FakeFetch),
        Arc::new(FakeLister {
            answer: std::sync::Mutex::new(Ok(Vec::new())),
            head: Mutex::default(),
        }),
        f.dir.path().join("intake-work"),
        resolve::Config::default(),
    )
    .unwrap();
    let intake_lane = lane::Lane::start(
        Arc::clone(&f.store),
        Some(Arc::new(resolver)),
        None,
        lane::Config {
            idle: Duration::from_millis(10),
            ..lane::Config::default()
        },
        |_| {},
    );
    assert!(wait_for(|| {
        deliveries(&f)
            .first()
            .is_some_and(|d| d.state == intake::State::Dispatched && d.run.is_some())
    }));
    drop(intake_lane);
    drop(poller);
}

#[test]
fn remote_failures_back_the_schedule_off_and_revocation_retires_it() {
    let f = fixture();
    let lister = Arc::new(FakeLister {
        answer: Mutex::new(Err("git ls-remote failed: unreachable".to_owned())),
        head: Mutex::default(),
    });
    let poller = sentinel_intake::Poll::start(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        Arc::clone(&lister) as Arc<dyn Lister>,
        f.dir.path().join("poll-work"),
        lane_config(),
        |_| {},
    )
    .unwrap();
    configure(&f, &[MAIN]);
    assert!(wait_for(|| {
        config(&f).is_some_and(|c| c.failures > 0 && c.last_error.is_some())
    }));
    let first = config(&f).unwrap();
    assert!(first.next_poll_ms > 0);
    lister.set(vec![tip(MAIN, &"a".repeat(40))]);
    due_now(&f);
    assert!(wait_for(|| {
        config(&f).is_some_and(|c| c.failures == 0 && c.baselined)
    }));
    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| sources::revoke(tx, Authority::HostLocal, None, repo, 1, NOW))
        .unwrap();
    assert!(
        config(&f).is_none(),
        "revoke removes the poll configuration"
    );
    due_now(&f);
    std::thread::sleep(Duration::from_millis(50));
    assert!(deliveries(&f).is_empty());
    drop(poller);
}

#[test]
fn a_binding_that_vanished_mid_schedule_drops_the_configuration() {
    let f = fixture();
    let lister = Arc::new(FakeLister {
        answer: Mutex::new(Ok(vec![tip(MAIN, &"a".repeat(40))])),
        head: Mutex::default(),
    });
    let poller = sentinel_intake::Poll::start(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        Arc::clone(&lister) as Arc<dyn Lister>,
        f.dir.path().join("poll-work"),
        lane_config(),
        |_| {},
    )
    .unwrap();
    configure(&f, &[MAIN]);
    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "DELETE FROM source_bindings WHERE repo_id=?1",
                [repo.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    // A poll that began before the binding went sets the next time itself when it ends.
    assert!(wait_for(|| {
        due_now(&f);
        config(&f).is_none()
    }));
    assert!(deliveries(&f).is_empty());
    drop(poller);
}

#[test]
fn polling_learns_the_default_branch_once_a_day_and_at_once_when_it_is_renamed() {
    let f = fixture();
    let oid = "a".repeat(40);
    let lister = Arc::new(FakeLister {
        answer: Mutex::new(Ok(vec![tip(MAIN, &oid)])),
        head: Mutex::new((Some("main".into()), 0)),
    });
    let _poller = sentinel_intake::Poll::start(
        Arc::clone(&f.store),
        Some(Arc::clone(&f.key)),
        sentinel_github::apps::Apps::default(),
        Arc::clone(&lister) as Arc<dyn Lister>,
        f.dir.path().join("poll-work"),
        lane_config(),
        |_| {},
    )
    .unwrap();
    configure(&f, &["refs/heads/*"]);
    let named = || {
        f.store
            .read(|c| sentinel_store::forge_repos::default_branch(c, f.repo))
            .unwrap()
    };
    assert!(wait_for(|| named().as_deref() == Some("main")));

    // Another branch is no news of the default one.
    lister.set(vec![tip(MAIN, &oid), tip("refs/heads/beside", &oid)]);
    due_now(&f);
    assert!(wait_for(|| deliveries(&f).len() == 1));
    assert_eq!(lister.head.lock().unwrap().1, 1);

    lister.head.lock().unwrap().0 = Some("trunk".into());
    lister.set(vec![tip("refs/heads/trunk", &oid)]);
    due_now(&f);
    assert!(wait_for(|| named().as_deref() == Some("trunk")));

    // Its HEAD is no branch any more: nobody knows, and the old name is not kept.
    lister.head.lock().unwrap().0 = None;
    lister.set(vec![tip(MAIN, &oid)]);
    due_now(&f);
    assert!(wait_for(|| named().is_none()));
}
