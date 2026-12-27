//! A controller in this process that can enroll workers: the real API and the real link, on loopback.

use std::{fs, path::Path, sync::Arc};

use sentinel_api::{WorkerSetup, WorkerSetupSettings, archive_name};
use sentinel_core::{PoolId, UnixMillis, WorkerId};
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_store::{
    Durability, Store,
    auth::Authority,
    local_auth,
    logs::LogStore,
    objects::Objects,
    tenancy::{self, PoolKind},
    workers,
};

pub struct Deployment {
    pub store: Arc<Store>,
    pub controller: Controller,
    pub url: String,
    pool: PoolId,
    setup: Arc<WorkerSetup>,
    _api: sentinel_api::Server,
}

pub fn sha256(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `archive` is what the controller serves as the worker release for this architecture; `address` is where it sends
/// workers instead of to its own link.
pub fn deploy(dir: &Path, archive: &[u8], address: Option<&str>) -> Deployment {
    let data = dir.join("controller");
    fs::create_dir_all(&data).unwrap();
    let store = Arc::new(Store::open(data.join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(LogStore::open(data.join("logs")).unwrap());
    let objects = Arc::new(Objects::open(&data).unwrap());
    let pool = PoolId::new();
    store
        .writer()
        .write(move |tx| {
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Shared,
                UnixMillis::now(),
            )
        })
        .unwrap();
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let releases = dir.join("workers");
    fs::create_dir_all(&releases).unwrap();
    let name = archive_name(std::env::consts::ARCH);
    fs::write(releases.join(&name), archive).unwrap();
    fs::write(
        releases.join("SHA256SUMS"),
        format!("{}  {name}\n", sha256(archive)),
    )
    .unwrap();
    // The API's address goes into the script it serves, so it is chosen before the API starts.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = free.local_addr().unwrap();
    drop(free);
    let url = format!("http://{listen}");
    let setup = WorkerSetup::new(WorkerSetupSettings {
        public_url: Some(url.clone()),
        address: address.map(|text| text.parse().unwrap()),
        listen: controller.local_addr(),
        fingerprint: controller.fingerprint(),
        releases,
        mirror: None,
    });
    let setup = Arc::new(setup);
    assert!(setup.problems().is_empty(), "{:?}", setup.problems());
    let api = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen,
            store: Arc::clone(&store),
            logs,
            objects,
            controller: controller.handle(),
            secret_key: None,
            sessions: local_auth::Policy::default(),
            github_webhook_secret: None,
            intake: None,
            public_url: None,
            github_sign_in: None,
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
        },
        sentinel_api::Options {
            worker_setup: Some(Arc::clone(&setup)),
            ..sentinel_api::Options::default()
        },
    )
    .unwrap();
    Deployment {
        store,
        controller,
        url,
        pool,
        setup,
        _api: api,
    }
}

impl Deployment {
    /// A new enrollment secret, as the page shows it.
    pub fn secret(&self) -> String {
        let pool = self.pool;
        let issued = self
            .store
            .writer()
            .write(move |tx| {
                workers::issue_enrollment(
                    tx,
                    Authority::HostLocal,
                    pool,
                    600_000,
                    UnixMillis::now(),
                )
            })
            .unwrap();
        sentinel_auth::token::format(&issued.secret)
    }

    /// The command the page shows for `secret`.
    pub fn command(&self, secret: &str) -> String {
        self.setup
            .script()
            .unwrap()
            .command(secret, Some("box"), None)
    }

    /// Whether `secret` can still be redeemed.
    pub fn unspent(&self, secret: &str) -> bool {
        let secret = sentinel_auth::token::parse(secret).unwrap();
        self.store
            .read(|c| workers::redeemable(c, &secret, UnixMillis::now()))
            .unwrap()
            .is_some()
    }

    pub fn workers(&self) -> Vec<(WorkerId, String)> {
        self.store
            .read(|c| workers::in_pool(c, Authority::HostLocal, self.pool))
            .unwrap()
            .into_iter()
            .map(|worker| (worker.id, worker.name))
            .collect()
    }
}
