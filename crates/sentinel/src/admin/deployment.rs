//! The deployment's organizations, pools, workers, policy and settings.

use sentinel_core::{TenantId, UnixMillis, WorkerId};
use sentinel_store::{
    lookup, oauth,
    registration::{self, Authority, DeploymentPolicy, InstallationBinding, Registration},
    settings,
    tenancy::{self, PoolKind},
    tokens, workers,
};
use serde_json::{Value, json};

use super::{Error, Host, duration_ms, fail, note, out, resolve_target};
use crate::cli::{
    Answer, PolicyArgs, PolicyCommand, PoolArgs, PoolCommand, SettingsArgs, SettingsCommand,
    TenantArgs, TenantCommand, WorkerArgs, WorkerCommand,
};

pub fn settings(host: &Host, args: &SettingsArgs, now: UnixMillis) -> Result<(), Error> {
    let (name, value) = match &args.command {
        SettingsCommand::Show => {
            out!(host, "{:#}", json!(*host.store.settings()));
            return Ok(());
        }
        // A bare word is a string, so that nobody has to quote it twice in a shell.
        SettingsCommand::Set { name, value } => (
            name,
            serde_json::from_str(value).unwrap_or_else(|_| Value::from(value.as_str())),
        ),
        SettingsCommand::Reset { name } => (name, Value::Null),
    };
    let patch = name
        .rsplit('.')
        .fold(value, |inner, part| json!({ part: inner }));
    let limits = settings::change(&host.store, Authority::HostLocal, patch, now).map_err(
        |error| match error {
            sentinel_store::Error::InvalidInput(what) => fail(what),
            other => fail(format!("cannot change the setting: {other}")),
        },
    )?;
    host.objects.set_deployment(limits);
    note!(host, "{name} is in force");
    Ok(())
}

pub fn policy(host: &Host, args: &PolicyArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        PolicyCommand::Show => {
            let store = &host.store;
            let policy = store
                .read(registration::policy)
                .map_err(|error| fail(format!("cannot read the policy: {error}")))?;
            out!(
                host,
                "registration: {}",
                registration_name(policy.registration)
            );
            out!(
                host,
                "installation binding: {}",
                installation_binding_name(policy.installation_binding)
            );
            let clients = store
                .read(oauth::client_registration)
                .map_err(|error| fail(format!("cannot read the policy: {error}")))?;
            out!(host, "oauth client registration: {}", clients.as_str());
        }
        PolicyCommand::Set {
            registration: wanted,
            installation_binding,
            oauth_client_registration,
        } => {
            let store = &host.store;
            let clients = oauth_client_registration
                .as_deref()
                .map(|mode| {
                    oauth::ClientRegistration::parse(mode).ok_or_else(|| {
                        fail(format!(
                            "unknown OAuth client registration mode {mode}; use off, metadata or open"
                        ))
                    })
                })
                .transpose()?;
            let current = store
                .read(registration::policy)
                .map_err(|error| fail(format!("cannot read the policy: {error}")))?;
            let policy = DeploymentPolicy {
                registration: match wanted.as_deref() {
                    None => current.registration,
                    Some("closed") => Registration::Closed,
                    Some("invite-only") => Registration::InviteOnly,
                    Some("approval-required") => Registration::ApprovalRequired,
                    Some(other) => {
                        return Err(fail(format!(
                            "unknown registration mode {other}; use closed, invite-only or approval-required"
                        )));
                    }
                },
                installation_binding: match installation_binding.as_deref() {
                    None => current.installation_binding,
                    Some("super-admin-only") => InstallationBinding::SuperAdminOnly,
                    Some("tenant-admins") => InstallationBinding::TenantAdmins,
                    Some(other) => {
                        return Err(fail(format!(
                            "unknown installation binding mode {other}; use super-admin-only or tenant-admins"
                        )));
                    }
                },
            };
            store
                .writer()
                .write(move |tx| {
                    registration::set_policy(tx, Authority::HostLocal, policy, now)?;
                    match clients {
                        Some(mode) => {
                            oauth::set_client_registration(tx, Authority::HostLocal, mode, now)
                        }
                        None => Ok(()),
                    }
                })
                .map_err(|error| fail(format!("cannot change the policy: {error}")))?;
            if let Some(mode) = clients {
                note!(host, "oauth_client_registration={}", mode.as_str());
            }
            note!(
                host,
                "registration={} installations={}",
                registration_name(policy.registration),
                installation_binding_name(policy.installation_binding)
            );
        }
    }
    Ok(())
}

const fn registration_name(value: Registration) -> &'static str {
    match value {
        Registration::Closed => "closed",
        Registration::InviteOnly => "invite-only",
        Registration::ApprovalRequired => "approval-required",
    }
}

const fn installation_binding_name(value: InstallationBinding) -> &'static str {
    match value {
        InstallationBinding::SuperAdminOnly => "super-admin-only",
        InstallationBinding::TenantAdmins => "tenant-admins",
    }
}

pub fn tenant(host: &Host, args: &TenantArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        TenantCommand::Create { slug } => {
            let store = &host.store;
            let id = TenantId::new();
            let owned = slug.clone();
            store
                .writer()
                .write(move |tx| {
                    let slug = sentinel_core::auth::Namespace::parse(&owned)
                        .ok_or(sentinel_store::Error::InvalidInput("namespace slug"))?;
                    tenancy::create_organization(tx, Authority::HostLocal, id, slug, now)
                })
                .map_err(|error| match error {
                    sentinel_store::Error::InvalidInput(what) => fail(format!("invalid {what}")),
                    other => fail(format!("cannot create the namespace: {other}")),
                })?;
            out!(host, "{id}");
        }
    }
    Ok(())
}

pub fn pool(host: &Host, args: &PoolArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        PoolCommand::Create { name, tenant } => {
            let store = &host.store;
            let (owner, _) = resolve_target(store, tenant.as_ref(), None)?;
            let kind = owner.map_or(PoolKind::Shared, PoolKind::Dedicated);
            let id = sentinel_core::PoolId::new();
            let name = name.clone();
            store
                .writer()
                .write(move |tx| {
                    tenancy::create_pool(tx, Authority::HostLocal, id, &name, kind, now)
                })
                .map_err(|error| match error {
                    sentinel_store::Error::InvalidInput(what) => fail(format!("invalid {what}")),
                    other => fail(format!("cannot create the pool: {other}")),
                })?;
            out!(host, "{id}");
        }
        PoolCommand::Bound { name, percent } => {
            let (owned, percent) = (name.clone(), *percent);
            host.store
                .writer()
                .write(move |tx| {
                    let pool = lookup::pool_by_name(tx, &owned)?;
                    tenancy::bound_pool(tx, Authority::HostLocal, pool, percent)
                })
                .map_err(|error| match error {
                    sentinel_store::Error::NotFound => fail("no such pool"),
                    other => fail(format!("cannot bound the pool: {other}")),
                })?;
        }
    }
    Ok(())
}

pub fn worker(host: &Host, args: &WorkerArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        WorkerCommand::Enroll {
            pool,
            expires_in,
            cpu_millis,
            memory_bytes,
            disk_bytes,
            priority,
            others_have_root,
        } => {
            let store = &host.store;
            let lifetime_ms = duration_ms(expires_in, tokens::MAX_LIFETIME_MS)?;
            if lifetime_ms > workers::MAX_ENROLLMENT_MS {
                return Err(fail("enrollment lifetime is at most 1d"));
            }
            let owned = pool.clone();
            let pool = store
                .read(move |conn| lookup::pool_by_name(conn, &owned))
                .map_err(|_| fail("no pool with that name"))?;
            let terms = workers::EnrollmentTerms {
                pool,
                lifetime_ms,
                policy: workers::HostPolicy {
                    cpu_millis: *cpu_millis,
                    memory_bytes: *memory_bytes,
                    disk_bytes: *disk_bytes,
                    priority: *priority,
                },
                exposed: *others_have_root,
            };
            let enrollment = store
                .writer()
                .write(move |tx| {
                    workers::issue_enrollment_with(tx, Authority::HostLocal, terms, now)
                })
                .map_err(|error| match error {
                    sentinel_store::Error::NotFound => fail("that pool is not active"),
                    sentinel_store::Error::InvalidInput(what) => fail(format!("invalid {what}")),
                    other => fail(format!("cannot issue the enrollment: {other}")),
                })?;
            out!(host, "{}", sentinel_auth::token::format(&enrollment.secret));
            note!(
                host,
                "issued {} for pool {} expiring at {} (shown once)",
                enrollment.id,
                enrollment.pool,
                enrollment.expires.0
            );
        }
        WorkerCommand::OthersHaveRoot { id, answer } => {
            let id: WorkerId = id
                .parse()
                .map_err(|_| fail("expected a wrk_ worker identifier"))?;
            let exposed = *answer == Answer::Yes;
            host.store
                .writer()
                .write(move |tx| workers::set_exposed(tx, Authority::HostLocal, id, exposed))
                .map_err(|error| match error {
                    sentinel_store::Error::NotFound => fail("no live worker with that identifier"),
                    other => fail(format!("cannot change the worker: {other}")),
                })?;
            note!(
                host,
                "{id}: other people {} root; the machine follows as soon as it is connected",
                if exposed { "can get" } else { "cannot get" }
            );
        }
        WorkerCommand::Revoke { id } => {
            let store = &host.store;
            let id: WorkerId = id
                .parse()
                .map_err(|_| fail("expected a wrk_ worker identifier"))?;
            store
                .writer()
                .write(move |tx| workers::revoke(tx, Authority::HostLocal, id, now))
                .map_err(|error| match error {
                    sentinel_store::Error::NotFound => fail("no live worker with that identifier"),
                    other => fail(format!("revocation failed: {other}")),
                })?;
            note!(host, "revoked {id}");
        }
    }
    Ok(())
}
