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
    Err(String::from_utf8_lossy_owned(out.stderr))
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

#[test]
fn a_clean_up_from_the_command_line_shows_first_and_wants_the_name() {
    let (dir, root, _) = deployment();
    let data = dir.path();
    let old = UnixMillis(UnixMillis::now().0 - 3 * 86_400_000);
    open(data)
        .writer()
        .write(move |tx| {
            let (tenant, repo) = (TenantId::new(), sentinel_core::RepoId::new());
            let run = sentinel_core::RunId::new();
            let platform = Principal::new(root, Permissions::ALL, None, None);
            let acme = Namespace::parse("acme").unwrap();
            auth::create_namespace(tx, platform, tenant, acme, NamespaceKind::Organization, old)?;
            sentinel_store::jobs::insert_repo(tx, tenant, repo, "app", old)?;
            let spec = sentinel_pipeline::RunSpec::new(
                sentinel_pipeline::PinnedSource::new(
                    "https://github.com/o/r.git",
                    &"a".repeat(40),
                    Some("main"),
                )
                .unwrap(),
                sentinel_pipeline::compile_str(
                    "schema: 1\non: [push]\njobs:\n  build:\n    image: alpine:3\n    steps: [{ id: s, run: 'true' }]\n",
                )
                .unwrap(),
            )
            .unwrap();
            sentinel_store::runs::create_run(tx, tenant, repo, run, &spec, old)?;
            tx.execute("UPDATE runs SET state = 16", [])?;
            tx.execute(
                "INSERT INTO artifacts(id, tenant_id, origin_code, run_id, uploader_id, name, state_code,
                    manifest_version, entries, bytes, retain_until_ms, created_ms)
                 VALUES (randomblob(16), ?1, 1, ?2, ?3, 'dist', 0, 1, 1, 1048576, ?4 * 2, ?4)",
                (tenant.as_bytes(), run.as_bytes(), root.as_bytes(), old.0),
            )?;
            Ok(())
        })
        .unwrap();
    let clean = |more: &[&str]| {
        let mut args = vec![
            "admin",
            "storage",
            "clean",
            "--tenant",
            "acme",
            "--kind",
            "artifacts",
        ];
        args.extend(more);
        let out = sentinel(&args, data);
        let said = |bytes| String::from_utf8_lossy_owned(bytes);
        (out.status.code(), said(out.stdout), said(out.stderr))
    };
    let (code, shown, why) = clean(&["--older-than", "2d"]);
    assert_eq!(code, Some(2), "{shown}{why}");
    assert!(
        shown.contains("1 artifacts of 1 runs, up to 1.0 MiB"),
        "{shown}"
    );
    assert!(shown.contains("app: 1, 1.0 MiB"), "{shown}");
    assert!(why.contains("--confirm acme"), "{why}");
    let (code, _, why) = clean(&["--older-than", "2d", "--repo", "app", "--confirm", "acme"]);
    assert_eq!(code, Some(2));
    assert!(why.contains("--confirm app"), "{why}");
    assert_eq!(
        clean(&["--older-than", "2h"]).0,
        Some(2),
        "younger than a day"
    );
    assert!(clean(&["--older-than", "4d"]).1.contains("0 artifacts"));

    let (code, shown, why) = clean(&["--older-than", "2d", "--confirm", "acme"]);
    assert_eq!(code, Some(0), "{shown}{why}");
    let id = shown.lines().last().unwrap().to_owned();
    let call_off = || {
        sentinel(
            &["admin", "storage", "call-off", "--tenant", "acme", &id],
            data,
        )
    };
    assert!(call_off().status.success());
    assert_eq!(call_off().status.code(), Some(2), "it has ended");
    let usage = sentinel(&["admin", "storage", "usage"], data);
    assert!(usage.status.success());
    assert!(String::from_utf8_lossy(&usage.stdout).contains("database: "));
}

#[test]
fn an_invitation_to_an_organization_says_who_cannot_use_it() {
    let (dir, root, _) = deployment();
    let data = dir.path();
    open(data)
        .writer()
        .write(move |tx| {
            let platform = Principal::new(root, Permissions::ALL, None, None);
            let acme = Namespace::parse("acme").unwrap();
            let kind = NamespaceKind::Organization;
            auth::create_namespace(tx, platform, TenantId::new(), acme, kind, UnixMillis::now())
        })
        .unwrap();
    let warned = |more: &[&str]| {
        let made = sentinel(&[&["admin", "invite", "create"], more].concat(), data);
        let said = String::from_utf8_lossy(&made.stderr).into_owned();
        assert!(made.status.success(), "{said}");
        said.contains("platform administrators cannot use it")
    };
    let acme = ["--tenant", "acme", "--role", "admin"];
    assert!(warned(&acme));
    assert!(warned(
        &[&acme[..], &["--email", "dev@example.com"]].concat()
    ));
    assert!(!warned(&[]), "an account alone joins nothing");
}
