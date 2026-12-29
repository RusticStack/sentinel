//! Who may use the deployment, and with what.

use sentinel_core::{
    InvitationId, SessionId, TenantId, TokenId, UnixMillis, UserId,
    auth::{Permissions, Role},
};
use sentinel_store::{
    Transaction, email,
    local_auth::{self, Event},
    mfa, oauth,
    registration::{self, Authority, Terms},
    sign_in,
    tokens::{self, Grant},
};

use super::{
    Error, Host, duration_ms, fail, note, out, resolve_target, resolve_user, role, role_name,
};
use crate::cli::{
    AccountArgs, AccountCommand, IdentityArgs, IdentityCommand, InviteArgs, InviteCommand, MfaArgs,
    MfaCommand, OauthClientArgs, OauthClientCommand, SessionArgs, SessionCommand, TokenArgs,
    TokenCommand,
};

pub fn bootstrap(
    host: &Host,
    username: &str,
    display_name: &str,
    now: UnixMillis,
) -> Result<(), Error> {
    let store = &host.store;
    let user = local_auth::bootstrap(store, username, display_name, &host.input, now)
                .map_err(|error| match error {
                    sentinel_store::Error::Forbidden => fail(
                        "bootstrap is already complete; use `sentinel admin recover` for a locked-out administrator",
                    ),
                    sentinel_store::Error::InvalidInput("password") => fail(format!(
                        "the password must be {}-{} bytes and not only spacing",
                        sentinel_auth::password::MIN_LEN,
                        sentinel_auth::password::MAX_LEN
                    )),
                    other => fail(format!("bootstrap failed: {other}")),
                })?;
    out!(host, "super admin {username} created as {user}");
    Ok(())
}

pub fn recover(host: &Host, username: &str, now: UnixMillis) -> Result<(), Error> {
    let store = &host.store;
    let user =
        local_auth::recover(store, username, &host.input, now).map_err(|error| match error {
            sentinel_store::Error::NotFound => fail("no local account with that username"),
            sentinel_store::Error::InvalidInput(what) => fail(format!("invalid {what}")),
            other => fail(format!("recovery failed: {other}")),
        })?;
    out!(host, "password reset and sessions revoked for {user}");
    Ok(())
}

pub fn status(host: &Host, now: UnixMillis) -> Result<(), Error> {
    let store = &host.store;
    let (available, admins, sessions, recent) = store
        .read(|conn| {
            Ok((
                local_auth::bootstrap_available(conn)?,
                conn.query_row(
                    "SELECT COUNT(*) FROM users WHERE kind = 0 AND super_admin = 1 AND active = 1",
                    [],
                    |r| r.get::<_, i64>(0),
                )?,
                conn.query_row(
                    "SELECT COUNT(*) FROM sessions WHERE revoked_ms IS NULL
                             AND idle_deadline_ms > ?1 AND absolute_deadline_ms > ?1",
                    [now.0],
                    |r| r.get::<_, i64>(0),
                )?,
                local_auth::recent_audit(conn, 10)?,
            ))
        })
        .map_err(|error| fail(format!("cannot read authentication state: {error}")))?;
    out!(host, "bootstrap available: {available}");
    out!(host, "active super admins: {admins}");
    out!(host, "live sessions: {sessions}");
    for record in recent {
        let scope = if record.host_local {
            "host-local"
        } else {
            "remote"
        };
        out!(
            host,
            "  {} {} {scope}{}",
            record.at.0,
            Event::name(record.event),
            record
                .subject
                .map(|id| format!(" subject={id}"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

fn scope(text: &str) -> Result<Permissions, Error> {
    let mut permissions = Permissions::NONE;
    for name in text.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        permissions = permissions.union(match name {
            "read" => Permissions::READ,
            "run" => Permissions::RUN,
            "publish" => Permissions::PUBLISH,
            "secrets" => Permissions::WRITE_SECRETS,
            "tenant-admin" => Permissions::TENANT_ADMIN,
            "platform-admin" => Permissions::PLATFORM_ADMIN,
            other => {
                return Err(fail(format!(
                    "unknown scope {other}; use read, run, publish, secrets, tenant-admin or platform-admin"
                )));
            }
        });
    }
    if permissions == Permissions::NONE {
        return Err(fail("a credential needs at least one scope"));
    }
    Ok(permissions)
}

fn scope_names(permissions: Permissions) -> String {
    let mut names = Vec::with_capacity(6);
    for (bit, name) in [
        (Permissions::READ, "read"),
        (Permissions::RUN, "run"),
        (Permissions::PUBLISH, "publish"),
        (Permissions::WRITE_SECRETS, "secrets"),
        (Permissions::TENANT_ADMIN, "tenant-admin"),
        (Permissions::PLATFORM_ADMIN, "platform-admin"),
    ] {
        if permissions.contains(bit) {
            names.push(name);
        }
    }
    names.join(",")
}

fn lifetime_ms(text: &str) -> Result<i64, Error> {
    duration_ms(text, tokens::MAX_LIFETIME_MS)
}

pub fn token(host: &Host, args: &TokenArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        TokenCommand::Issue {
            user,
            name,
            scope: requested,
            tenant,
            repo,
            expires_in,
        } => {
            let store = &host.store;
            let permissions = scope(requested)?;
            let lifetime_ms = lifetime_ms(expires_in)?;
            let user = resolve_user(store, user)?;
            let (tenant, repo) = resolve_target(store, tenant.as_ref(), repo.as_ref())?;
            let granted = tokens::provision(
                store,
                Grant {
                    user,
                    name,
                    permissions,
                    tenant,
                    repo,
                    lifetime_ms,
                },
                now,
            )
            .map_err(|error| match error {
                sentinel_store::Error::InvalidInput(what) => fail(format!("invalid {what}")),
                other => fail(format!("the account cannot hold that credential: {other}")),
            })?;
            out!(host, "{}", sentinel_auth::token::format(&granted.secret));
            note!(
                host,
                "issued {} for {user}, scope {}, expires at {} (shown once)",
                granted.id,
                scope_names(permissions),
                granted.expires.0
            );
        }
        TokenCommand::List { user } => {
            let store = &host.store;
            let user = resolve_user(store, user)?;
            let records = store
                .read(|conn| tokens::list(conn, Authority::HostLocal, user, 100))
                .map_err(|error| fail(format!("cannot list credentials: {error}")))?;
            for record in records {
                out!(
                    host,
                    "{} scope={} expires={}{}{} {}",
                    record.id,
                    scope_names(record.permissions),
                    record.expires.0,
                    record
                        .last_used
                        .map(|at| format!(" last_used={}", at.0))
                        .unwrap_or_default(),
                    if record.revoked { " revoked" } else { "" },
                    record.name
                );
            }
        }
        TokenCommand::Revoke { id } => {
            let store = &host.store;
            let id: TokenId = id
                .parse()
                .map_err(|_| fail("expected a tok_ credential identifier"))?;
            tokens::revoke_host_local(store, id, now).map_err(|error| match error {
                sentinel_store::Error::NotFound => fail("no credential with that identifier"),
                other => fail(format!("revocation failed: {other}")),
            })?;
            note!(host, "revoked {id}");
        }
    }
    Ok(())
}

pub fn identity(host: &Host, args: &IdentityArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        IdentityCommand::List { user } => {
            let store = &host.store;
            let user = resolve_user(store, user)?;
            let identities = store
                .read(|conn| sign_in::identities(conn, Authority::HostLocal, user))
                .map_err(|error| fail(format!("cannot list identities: {error}")))?;
            for identity in identities {
                out!(
                    host,
                    "{} subject={} organization={} linked={}",
                    identity.provider,
                    identity.subject,
                    identity.organization.as_deref().unwrap_or("-"),
                    identity.linked.0
                );
            }
        }
        IdentityCommand::Unlink { user, provider } => {
            let store = &host.store;
            let user = resolve_user(store, user)?;
            sign_in::unlink_host_local(store, user, provider, now).map_err(
                |error| match error {
                    sentinel_store::Error::NotFound => {
                        fail("that account has no link with that provider")
                    }
                    other => fail(format!("unlink failed: {other}")),
                },
            )?;
            note!(host, "unlinked {provider} from {user}");
        }
    }
    Ok(())
}

pub fn oauth_client(host: &Host, args: &OauthClientArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        OauthClientCommand::List => {
            let store = &host.store;
            let clients = store
                .read(|conn| oauth::registered_clients(conn, now))
                .map_err(|error| fail(format!("cannot list OAuth clients: {error}")))?;
            for client in clients {
                out!(
                    host,
                    "{} kind={} created={} grants={}{} name={:?}{}",
                    client.id,
                    match client.kind {
                        oauth::McpRegistrationKind::Dynamic => "dcr",
                        oauth::McpRegistrationKind::Metadata => "cimd",
                    },
                    client.created.0,
                    client.live_grants,
                    client
                        .disabled
                        .map(|at| format!(" disabled={}", at.0))
                        .unwrap_or_default(),
                    client.name,
                    client
                        .metadata_url
                        .map(|url| format!(" url={url}"))
                        .unwrap_or_default(),
                );
            }
        }
        OauthClientCommand::Disable { client } | OauthClientCommand::Enable { client } => {
            let disable = matches!(args.command, OauthClientCommand::Disable { .. });
            let store = &host.store;
            let id = client.clone();
            let revoked = store
                .writer()
                .write(move |tx| {
                    oauth::set_client_disabled(tx, Authority::HostLocal, &id, disable, now)
                })
                .map_err(|error| match error {
                    sentinel_store::Error::NotFound => fail("no registered OAuth client by that identifier or URL"),
                    sentinel_store::Error::Conflict => fail(
                        "the deployment already holds its limit of enabled registrations; disable another first",
                    ),
                    other => fail(format!("cannot change the client: {other}")),
                })?;
            if disable {
                note!(host, "disabled {client}; revoked {revoked} grant(s)");
            } else {
                note!(host, "enabled {client}");
            }
        }
    }
    Ok(())
}

const NOT_FOR_PLATFORM_ADMINS: &str =
    "platform administrators cannot use it: they join on the page of the organization";

fn invite_email(
    host: &Host,
    (tenant, wanted): (TenantId, Role),
    address: &str,
    lifetime_ms: i64,
    print_link: bool,
    now: UnixMillis,
) -> Result<(), Error> {
    let key = if print_link { None } else { host.key().ok() };
    let address = address.to_owned();
    let invited = host
        .store
        .writer()
        .write(move |tx| {
            registration::invite_by_email(
                tx,
                Authority::HostLocal,
                Terms {
                    tenant: Some(tenant),
                    role: Some(wanted),
                    identity: None,
                    lifetime_ms,
                },
                &address,
                key.as_deref(),
                now,
            )
        })
        .map_err(|error| match error {
            sentinel_store::Error::InvalidInput("organization backed by GitHub") => {
                fail("this organization's members come from GitHub; email invitations do not apply")
            }
            sentinel_store::Error::InvalidInput(what) => fail(format!("invalid {what}")),
            sentinel_store::Error::Overloaded => {
                fail("too many email invitations for this organization this hour")
            }
            other => fail(format!("cannot create the invitation: {other}")),
        })?;
    let invitation = invited.invitation;
    note!(host, "{NOT_FOR_PLATFORM_ADMINS}");
    if invited.queued {
        note!(
            host,
            "issued {} expiring at {}; the message is queued for delivery",
            invitation.id,
            invitation.expires.0
        );
    } else {
        out!(host, "{}", sentinel_auth::token::format(&invitation.secret));
        note!(
            host,
            "issued {} expiring at {} (shown once); no message was queued, so pass the secret on",
            invitation.id,
            invitation.expires.0
        );
    }
    Ok(())
}

pub fn invite(host: &Host, args: &InviteArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        InviteCommand::Create {
            tenant,
            role: wanted,
            identity,
            expires_in,
            email,
            print_link,
        } => {
            let store = &host.store;
            let lifetime_ms = lifetime_ms(expires_in)?;
            let (tenant, _) = resolve_target(store, tenant.as_ref(), None)?;
            let wanted = wanted.as_deref().map(role).transpose()?;
            if tenant.is_some() != wanted.is_some() {
                return Err(fail("--tenant and --role are given together or not at all"));
            }
            if let Some(address) = email {
                let (Some(tenant), Some(wanted)) = (tenant, wanted) else {
                    return Err(fail("--email needs --tenant and --role"));
                };
                return invite_email(
                    host,
                    (tenant, wanted),
                    address,
                    lifetime_ms,
                    *print_link,
                    now,
                );
            }
            let bound: Option<(String, String)> = match identity.as_deref() {
                None => None,
                Some(value) => {
                    let (provider, subject) = value.split_once(':').ok_or_else(|| {
                        fail("--identity is <provider>:<subject>, such as github:4242")
                    })?;
                    Some((provider.to_owned(), subject.to_owned()))
                }
            };
            let invitation = store
                .writer()
                .write(move |tx| {
                    registration::invite(
                        tx,
                        Authority::HostLocal,
                        Terms {
                            tenant,
                            role: wanted,
                            identity: bound
                                .as_ref()
                                .map(|(provider, subject)| (provider.as_str(), subject.as_str())),
                            lifetime_ms,
                        },
                        now,
                    )
                })
                .map_err(|error| match error {
                    sentinel_store::Error::InvalidInput(what) => fail(format!("invalid {what}")),
                    other => fail(format!("cannot create the invitation: {other}")),
                })?;
            out!(host, "{}", sentinel_auth::token::format(&invitation.secret));
            note!(
                host,
                "issued {} expiring at {} (shown once)",
                invitation.id,
                invitation.expires.0
            );
            if tenant.is_some() {
                note!(host, "{NOT_FOR_PLATFORM_ADMINS}");
            }
        }
        InviteCommand::List { tenant } => {
            let store = &host.store;
            let (tenant, _) = resolve_target(store, tenant.as_ref(), None)?;
            let records = store
                .read(|conn| registration::invitations(conn, Authority::HostLocal, tenant, 100))
                .map_err(|error| fail(format!("cannot list invitations: {error}")))?;
            for record in records {
                out!(
                    host,
                    "{} expires={}{}{}{}{}",
                    record.id,
                    record.expires.0,
                    record
                        .role
                        .map(|role| format!(" role={}", role_name(role)))
                        .unwrap_or_default(),
                    record
                        .identity
                        .map(|(provider, subject)| format!(" identity={provider}:{subject}"))
                        .unwrap_or_default(),
                    if record.redeemed { " redeemed" } else { "" },
                    if record.revoked { " revoked" } else { "" }
                );
            }
        }
        InviteCommand::Revoke { id } => {
            let store = &host.store;
            let id: InvitationId = id
                .parse()
                .map_err(|_| fail("expected an inv_ invitation identifier"))?;
            store
                .writer()
                .write(move |tx| registration::revoke_invitation(tx, Authority::HostLocal, id, now))
                .map_err(|error| match error {
                    sentinel_store::Error::NotFound => fail("no invitation with that identifier"),
                    other => fail(format!("revocation failed: {other}")),
                })?;
            note!(host, "revoked {id}");
        }
    }
    Ok(())
}

fn decide(
    host: &Host,
    user: &str,
    missing: &'static str,
    change: impl FnOnce(&Transaction<'_>, UserId) -> sentinel_store::Result<()> + Send + 'static,
) -> Result<UserId, Error> {
    let store = &host.store;
    let user = resolve_user(store, user)?;
    store
        .writer()
        .write(move |tx| change(tx, user))
        .map_err(|error| match error {
            sentinel_store::Error::NotFound => fail(missing),
            other => fail(format!("the change failed: {other}")),
        })?;
    Ok(user)
}

pub fn account(host: &Host, args: &AccountArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        AccountCommand::Suspend { user } => {
            let user = decide(
                host,
                user,
                "no active account with that identifier",
                move |tx, user| local_auth::set_active(tx, Authority::HostLocal, user, false, now),
            )?;
            note!(host, "suspended {user}");
        }
        AccountCommand::Reactivate { user } => {
            let user = decide(
                host,
                user,
                "no suspended account with that identifier",
                move |tx, user| local_auth::set_active(tx, Authority::HostLocal, user, true, now),
            )?;
            note!(host, "reactivated {user}");
        }
        AccountCommand::Promote { user } => {
            let user = decide(
                host,
                user,
                "no active account with that identifier that is not a platform administrator",
                move |tx, user| {
                    local_auth::set_super_admin(tx, Authority::HostLocal, user, true, now)
                },
            )?;
            note!(host, "promoted {user} to platform administrator");
        }
        AccountCommand::Demote { user } => {
            let user = decide(
                host,
                user,
                "no platform administrator with that identifier",
                move |tx, user| {
                    local_auth::set_super_admin(tx, Authority::HostLocal, user, false, now)
                },
            )?;
            note!(host, "demoted {user}");
        }
        AccountCommand::EmailLink {
            user,
            email: address,
            public_url,
        } => {
            let store = &host.store;
            let user = resolve_user(store, user)?;
            let address = address.clone();
            let issued = store
                .writer()
                .write(move |tx| {
                    email::issue_link(tx, Authority::HostLocal, user, address.as_deref(), now)
                })
                .map_err(|error| match error {
                    sentinel_store::Error::NotFound => {
                        fail("nothing to verify: the account claims no address (give --email)")
                    }
                    sentinel_store::Error::Conflict => {
                        fail("another account already verified that address")
                    }
                    sentinel_store::Error::InvalidInput(what) => fail(format!("invalid {what}")),
                    other => fail(format!("cannot issue the link: {other}")),
                })?;
            let base = match public_url {
                Some(url) => Some(url.trim_end_matches('/').to_owned()),
                None => store.read(email::public_url).ok().flatten(),
            };
            let mut secret = String::new();
            issued.secret.expose(&mut secret);
            match &base {
                Some(base) => out!(host, "{base}/verify-email#token={secret}"),
                None => out!(host, "{secret}"),
            }
            sentinel_auth::secret::wipe_string(&mut secret);
            note!(
                host,
                "issued for {user} expiring at {} (shown once; earlier links no longer work){}",
                issued.expires.0,
                if base.is_none() {
                    "; append the secret to <public_url>/verify-email#token="
                } else {
                    ""
                }
            );
        }
        AccountCommand::EmailVerify { user } => {
            let store = &host.store;
            let user = resolve_user(store, user)?;
            store
                .writer()
                .write(move |tx| email::verify_host_local(tx, Authority::HostLocal, user, now))
                .map_err(|error| match error {
                    sentinel_store::Error::NotFound => {
                        fail("the account has no unverified address to vouch for")
                    }
                    sentinel_store::Error::Conflict => {
                        fail("another account already verified that address")
                    }
                    other => fail(format!("cannot verify the address: {other}")),
                })?;
            note!(host, "verified the address of {user}");
        }
    }
    Ok(())
}

pub fn second_factor(host: &Host, args: &MfaArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        MfaCommand::Disable { user } => {
            let store = &host.store;
            let user = resolve_user(store, user)?;
            mfa::disable_host_local(store, user, now).map_err(|error| match error {
                sentinel_store::Error::NotFound => fail("that account has no second factor"),
                other => fail(format!("cannot remove the second factor: {other}")),
            })?;
            note!(
                host,
                "second factor removed and sessions revoked for {user}"
            );
        }
    }
    Ok(())
}

pub fn session(host: &Host, args: &SessionArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        SessionCommand::List { user } => {
            let store = &host.store;
            let user = resolve_user(store, user)?;
            let records = store
                .read(|conn| local_auth::sessions(conn, Authority::HostLocal, user, 100))
                .map_err(|error| fail(format!("cannot list sessions: {error}")))?;
            for record in records {
                out!(
                    host,
                    "{} created={} idle_until={} until={}{}{}",
                    record.id,
                    record.created.0,
                    record.idle_deadline.0,
                    record.absolute_deadline.0,
                    record
                        .stepped_up
                        .map(|at| format!(" stepped_up={}", at.0))
                        .unwrap_or_default(),
                    if record.revoked { " revoked" } else { "" }
                );
            }
        }
        SessionCommand::Revoke { user, id } => {
            let store = &host.store;
            let user = resolve_user(store, user)?;
            let id: SessionId = id
                .parse()
                .map_err(|_| fail("expected a ses_ session identifier"))?;
            store
                .writer()
                .write(move |tx| {
                    local_auth::revoke_session(tx, Authority::HostLocal, user, id, now)
                })
                .map_err(|error| match error {
                    sentinel_store::Error::NotFound => fail("no live session with that identifier"),
                    other => fail(format!("revocation failed: {other}")),
                })?;
            note!(host, "revoked {id}");
        }
        SessionCommand::LogoutAll { user } => {
            let store = &host.store;
            let user = resolve_user(store, user)?;
            let revoked = local_auth::revoke_all_host_local(store, user, now)
                .map_err(|error| fail(format!("logout-all failed: {error}")))?;
            note!(host, "revoked {revoked} session(s) for {user}");
        }
    }
    Ok(())
}
