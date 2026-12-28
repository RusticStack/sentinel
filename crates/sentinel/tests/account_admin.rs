//! Host-local account administration: the only way to suspend an account, to have a second platform
//! administrator, and to release a GitHub App installation from its tenant.

#![cfg(all(target_os = "linux", feature = "server"))]

use std::{
    path::Path,
    process::{Command, Output},
};

use sentinel_core::{
    TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_store::{
    Durability, METADATA_FILE, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    local_auth::{self, Login, Policy},
    registration,
};

const PASSWORD: &[u8] = b"correct horse battery staple";

fn sentinel(args: &[&str], data: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(args)
        .arg("--data-dir")
        .arg(data)
        .output()
        .unwrap()
}

fn account(data: &Path, action: &str, user: &str) -> Result<(), String> {
    let out = sentinel(&["admin", "account", action, "--user", user], data);
    if out.status.success() {
        return Ok(());
    }
    assert_eq!(out.status.code(), Some(2));
    Err(String::from_utf8_lossy(&out.stderr).into_owned())
}

/// One process owns the store at a time, so each use closes it before the command runs.
fn open(data: &Path) -> Store {
    Store::open(data.join(METADATA_FILE), Durability::Normal).unwrap()
}

/// A deployment with the platform administrator `root` and the ordinary account `dev`.
fn deployment() -> (tempfile::TempDir, UserId, UserId) {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let now = UnixMillis::now();
    let root = local_auth::bootstrap(&store, "root", "Root", PASSWORD, now).unwrap();
    let dev = UserId::new();
    let phc = sentinel_auth::password::hash(PASSWORD).unwrap();
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, dev, "Dev", false, now)?;
            local_auth::provision_credential(tx, Authority::HostLocal, dev, "dev", &phc, now)
        })
        .unwrap();
    (dir, root, dev)
}

fn signs_in(data: &Path, name: &str) -> bool {
    let store = open(data);
    matches!(
        local_auth::login(&store, name, PASSWORD, Policy::default(), UnixMillis::now()).unwrap(),
        Login::Accepted(_)
    )
}

#[test]
fn an_operator_suspends_and_reactivates_an_account() {
    let (dir, _, _) = deployment();
    let data = dir.path();
    assert!(signs_in(data, "dev"));
    account(data, "suspend", "dev").unwrap();
    assert!(!signs_in(data, "dev"));
    assert!(
        account(data, "suspend", "dev").is_err(),
        "already suspended"
    );
    account(data, "reactivate", "dev").unwrap();
    assert!(signs_in(data, "dev"));
    let refused = account(data, "suspend", "root").unwrap_err();
    assert!(refused.contains("super admin"), "{refused}");
    assert!(signs_in(data, "root"));
}

#[test]
fn an_operator_makes_a_second_platform_administrator_and_retires_the_first() {
    let (dir, _, dev) = deployment();
    let data = dir.path();
    assert!(account(data, "demote", "root").is_err(), "the last one");
    account(data, "suspend", "dev").unwrap();
    assert!(
        account(data, "promote", "dev").is_err(),
        "a suspended account"
    );
    account(data, "reactivate", "dev").unwrap();
    account(data, "promote", "dev").unwrap();
    account(data, "demote", "root").unwrap();
    let platform = |user: UserId| {
        open(data)
            .read(move |c| {
                let mut row = c.prepare("SELECT super_admin FROM users WHERE id = ?1")?;
                Ok(row.query_row([user.as_bytes()], |r| r.get::<_, bool>(0))?)
            })
            .unwrap()
    };
    assert!(platform(dev));
}

#[test]
fn an_operator_releases_an_installation_so_another_tenant_can_bind_it() {
    let (dir, root, _) = deployment();
    let now = UnixMillis::now();
    let (first, second) = (TenantId::new(), TenantId::new());
    let installation = open(dir.path())
        .writer()
        .write(move |tx| {
            let admin = Principal::new(root, Permissions::ALL, None, None);
            for (tenant, slug) in [(first, "acme"), (second, "globex")] {
                auth::create_namespace(
                    tx,
                    admin,
                    tenant,
                    Namespace::parse(slug).unwrap(),
                    NamespaceKind::Organization,
                    now,
                )?;
            }
            sentinel_store::github_app::stand_in(tx)?;
            let id = registration::record_installation(
                tx,
                sentinel_store::github_app::stand_in_id(),
                "12345",
                "octo-org",
                now,
            )?;
            registration::bind_installation_trusted(tx, id, first, now)?;
            Ok(id)
        })
        .unwrap();
    let (actor, installation) = (root.to_string(), installation.to_string());
    let source = |rest: &[&str]| {
        let mut args = vec!["admin", "source", "--actor", &actor];
        args.extend_from_slice(rest);
        let data = dir.path().to_str().unwrap();
        args.splice(2..2, ["--data-dir", data]);
        Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args(args)
            .output()
            .unwrap()
    };
    let to = second.to_string();
    let bind = [
        "bind-installation",
        "--installation",
        &installation,
        "--tenant",
        &to,
    ];
    let unbind = ["unbind-installation", "--installation", &installation];
    assert!(!source(&bind).status.success(), "bound elsewhere");
    assert!(source(&unbind).status.success());
    assert!(!source(&unbind).status.success(), "nothing left to release");
    assert!(source(&bind).status.success());
}
