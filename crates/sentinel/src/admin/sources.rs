//! Repositories: what they are bound to, when they run by themselves, and what arrived for them.

use sentinel_core::{InstallationId, RepoId, TenantId, UnixMillis, UserId};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    auth, intake, lookup, poll,
    registration::{self, Authority},
    schedule::{self, Overlap, Spec},
    sources, sources_forge, tenancy,
};
use serde::Deserialize;
use serde_json::json;

use super::{Error, Host, duration_ms, fail, out};
use crate::cli::{
    IntakeArgs, IntakeCommand, ScheduleArgs, ScheduleCommand, SourceArgs, SourceCommand,
};

fn actor(id: Option<&str>) -> Result<Option<UserId>, Error> {
    id.map(|id| id.parse().map_err(|_| fail("invalid actor ID")))
        .transpose()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    binding: Binding,
    credential: Credential,
    forge: Option<Forge>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Forge {
    installation: String,
    repository_id: u64,
}

pub fn source(host: &Host, args: &SourceArgs, now: UnixMillis) -> Result<(), Error> {
    let store = &host.store;
    let actor = actor(args.actor.as_deref())?;
    let local = Authority::HostLocal;
    let repo = |s: &str| {
        s.parse::<RepoId>()
            .map_err(|_| fail("invalid repository ID"))
    };
    let tenant = |s: &str| s.parse::<TenantId>().map_err(|_| fail("invalid tenant ID"));
    let installation = |s: &str| {
        s.parse::<InstallationId>()
            .map_err(|_| fail("invalid installation ID"))
    };
    let denied = |_: sentinel_store::Error| {
        fail("source operation refused; check authority, expected version and binding")
    };
    match &args.command {
        SourceCommand::Create { tenant: t, name } => {
            let tenant = tenant(t)?;
            let id = RepoId::new();
            let name = name.clone();
            store
                .writer()
                .write(move |tx| auth::create_repo_trusted(tx, tenant, id, &name, now))
                .map_err(denied)?;
            out!(host, "{}", serde_json::json!({"repo":id.to_string()}));
        }
        SourceCommand::Bind { repo: r, expected } => {
            let repo = repo(r)?;
            let expected = *expected;
            let input: Input = serde_json::from_slice(&host.input)
                .map_err(|_| fail("invalid source binding input"))?;
            let settings = store.settings();
            let key = host.key()?;
            let forge = input
                .forge
                .map(|f| Ok((installation(&f.installation)?, f.repository_id)))
                .transpose()?;
            let version = store
                .writer()
                .write(move |tx| {
                    sources::bind(
                        tx,
                        local,
                        actor,
                        sources::Update {
                            repo,
                            expected,
                            binding: &input.binding,
                            credential: &input.credential,
                            forge,
                        },
                        &settings.source_destinations,
                        &key,
                        now,
                    )
                })
                .map_err(|e| fail(format!("source bind refused: {e}")))?;
            out!(
                host,
                "{}",
                serde_json::json!({"repo":repo.to_string(),"version":version})
            );
        }
        SourceCommand::Show { repo: r } => {
            let repo = repo(r)?;
            let (m, hook_token, polling) = store
                .read(|c| {
                    Ok((
                        sources::metadata_trusted(c, repo)?,
                        intake::token_issued(c, repo)?,
                        poll::of_repo(c, repo)?,
                    ))
                })
                .map_err(denied)?;
            let polling = polling.map(|p| {
                serde_json::json!({"interval_ms":p.interval_ms,"refs":p.refs,"next_poll_ms":p.next_poll_ms,"failures":p.failures,"last_error":p.last_error,"baselined":p.baselined})
            });
            out!(
                host,
                "{}",
                serde_json::json!({"repo":repo.to_string(),"binding":m.binding,"version":m.version,"revoked":m.revoked,"hook_token_ms":hook_token.map(|t|t.0),"poll":polling,"forge":m.forge.map(|(i,r)|serde_json::json!({"installation":i.to_string(),"repository_id":r}))})
            );
        }
        SourceCommand::Revoke { repo: r, expected } => {
            let repo = repo(r)?;
            let expected = *expected;
            store
                .writer()
                .write(move |tx| sources::revoke(tx, local, actor, repo, expected, now))
                .map_err(denied)?;
            out!(
                host,
                "{}",
                serde_json::json!({"revoked":true,"version":expected+1})
            );
        }
        SourceCommand::Bound { repo: r, percent } => {
            let (repo, percent) = (repo(r)?, *percent);
            store
                .writer()
                .write(move |tx| tenancy::bound_repository(tx, local, repo, percent, now))
                .map_err(denied)?;
        }
        SourceCommand::HookToken { repo: r, revoke } => {
            let repo = repo(r)?;
            if *revoke {
                store
                    .writer()
                    .write(move |tx| intake::revoke_token(tx, local, repo, now))
                    .map_err(denied)?;
                out!(
                    host,
                    "{}",
                    serde_json::json!({"repo":repo.to_string(),"revoked":true})
                );
            } else {
                let secret = store
                    .writer()
                    .write(move |tx| intake::issue_token(tx, local, repo, now))
                    .map_err(denied)?;
                // Stdout carries only the secret, so a shell can redirect it without a parser.
                out!(host, "{}", intake::hook_token_text(&secret));
            }
        }
        SourceCommand::Poll {
            repo: r,
            interval,
            refs,
            disable,
        } => {
            let repo = repo(r)?;
            if *disable {
                store
                    .writer()
                    .write(move |tx| poll::disable(tx, local, actor, repo, now))
                    .map_err(denied)?;
                out!(
                    host,
                    "{}",
                    serde_json::json!({"repo":repo.to_string(),"polling":false})
                );
            } else {
                let interval = interval
                    .as_deref()
                    .ok_or_else(|| fail("--interval is required to enable polling"))?;
                let interval_ms = duration_ms(interval, poll::MAX_INTERVAL_MS)?;
                let refs: Vec<String> = refs
                    .as_deref()
                    .ok_or_else(|| fail("--refs is required to enable polling"))?
                    .split(',')
                    .map(str::trim)
                    .filter(|r| !r.is_empty())
                    .map(String::from)
                    .collect();
                let spec = poll::Spec {
                    interval_ms,
                    refs: refs.clone(),
                };
                store
                    .writer()
                    .write(move |tx| poll::configure(tx, local, actor, repo, &spec, now))
                    .map_err(|e| fail(format!("poll configuration refused: {e}")))?;
                out!(
                    host,
                    "{}",
                    serde_json::json!({"repo":repo.to_string(),"polling":true,"interval_ms":interval_ms,"refs":refs})
                );
            }
        }
        SourceCommand::RefreshInstallation {
            app,
            external_id,
            expected,
        } => {
            let (app_id, app) = super::github::open(host, app)?;
            let snapshot = app
                .installation(*external_id, now.0)
                .map_err(|_| fail("GitHub installation refresh failed"))?;
            let expected = *expected;
            let id = store
                .writer()
                .write(move |tx| {
                    sources_forge::refresh(
                        tx,
                        sources_forge::Snapshot {
                            app: app_id,
                            external_id: snapshot.id,
                            account_id: snapshot.account_id,
                            login: &snapshot.login,
                            personal: snapshot.personal,
                            suspended: snapshot.suspended,
                            permissions_valid: snapshot.permissions_valid,
                            runner: sentinel_core::RunnerPermissions::grants(
                                snapshot.actions_read,
                                snapshot.registers_runners,
                            ),
                            write: sentinel_core::WritePermissions::grants(
                                snapshot.contents_write,
                                snapshot.pull_requests_write,
                                snapshot.workflows_write,
                            ),
                            expected,
                        },
                        now,
                    )
                })
                .map_err(denied)?;
            out!(
                host,
                "{}",
                serde_json::json!({"installation":id.to_string(),"version":expected+1})
            );
        }
        SourceCommand::BindInstallation {
            installation: i,
            tenant: t,
        } => {
            let id = installation(i)?;
            let tenant = tenant(t)?;
            store
                .writer()
                .write(move |tx| registration::bind_installation_trusted(tx, id, tenant, now))
                .map_err(denied)?;
            out!(host, "{}", serde_json::json!({"bound":true}));
        }
        SourceCommand::UnbindInstallation { installation: i } => {
            let id = installation(i)?;
            store
                .writer()
                .write(move |tx| registration::unbind_installation_trusted(tx, id, now))
                .map_err(denied)?;
            out!(host, "{}", serde_json::json!({"bound":false}));
        }
        SourceCommand::GithubBacking { tenant: t, off } => {
            let tenant = tenant(t)?;
            let github = !*off;
            store
                .writer()
                .write(move |tx| {
                    sentinel_store::github_members::set_backing_trusted(tx, tenant, github, now)
                })
                .map_err(denied)?;
            out!(host, "{}", serde_json::json!({"github_backed":github}));
        }
        SourceCommand::RemoveInstallation { installation: i } => {
            let id = installation(i)?;
            store
                .writer()
                .write(move |tx| sources_forge::remove(tx, id))
                .map_err(denied)?;
            out!(host, "{}", serde_json::json!({"disabled":true}));
        }
    }
    Ok(())
}

pub fn schedule(host: &Host, args: &ScheduleArgs, now: UnixMillis) -> Result<(), Error> {
    let store = &host.store;
    let actor = actor(args.actor.as_deref())?;
    let local = Authority::HostLocal;
    let repo = |s: &str| {
        s.parse::<RepoId>()
            .map_err(|_| fail("invalid repository ID"))
    };
    let refused = |_: sentinel_store::Error| {
        fail("schedule operation refused; check authority, the repository binding and the cron")
    };
    match &args.command {
        ScheduleCommand::Set {
            repo: r,
            cron,
            ref_name,
            overlap,
        } => {
            let repo = repo(r)?;
            let overlap = Overlap::parse(overlap)
                .ok_or_else(|| fail("overlap must be `skip` or `cancel`"))?;
            let spec = Spec {
                cron: cron.clone(),
                ref_name: ref_name.clone(),
                overlap,
            };
            let next = store
                .writer()
                .write(move |tx| schedule::configure(tx, local, actor, repo, &spec, now))
                .map_err(refused)?;
            out!(
                host,
                "{}",
                serde_json::json!({
                    "repo": repo.to_string(),
                    "cron": cron,
                    "ref": ref_name,
                    "overlap": overlap.as_str(),
                    "next_at_ms": next
                })
            );
        }
        ScheduleCommand::Disable { repo: r } => {
            let repo = repo(r)?;
            store
                .writer()
                .write(move |tx| schedule::disable(tx, local, actor, repo, now))
                .map_err(refused)?;
            out!(
                host,
                "{}",
                serde_json::json!({"repo": repo.to_string(), "enabled": false})
            );
        }
        ScheduleCommand::Show { repo: r, all } => {
            if *all {
                let rows = store.read(schedule::all).map_err(refused)?;
                let rows: Vec<_> = rows.iter().map(schedule_json).collect();
                out!(host, "{}", serde_json::json!({"schedules": rows}));
            } else {
                let r = r
                    .as_deref()
                    .ok_or_else(|| fail("--repo or --all is required"))?;
                let repo = repo(r)?;
                let row = store
                    .read(move |c| schedule::of_repo(c, repo))
                    .map_err(refused)?;
                match row {
                    Some(row) => out!(host, "{}", schedule_json(&row)),
                    None => out!(
                        host,
                        "{}",
                        serde_json::json!({"repo": repo.to_string(), "schedule": null})
                    ),
                }
            }
        }
    }
    Ok(())
}

fn schedule_json(schedule: &schedule::Schedule) -> serde_json::Value {
    serde_json::json!({
        "repo": schedule.repo.to_string(),
        "tenant": schedule.tenant.to_string(),
        "cron": schedule.cron,
        "ref": schedule.ref_name,
        "overlap": schedule.overlap.as_str(),
        "enabled": schedule.enabled,
        "next_at_ms": schedule.next_at_ms,
        "last_at_ms": schedule.last_at_ms,
        "last_run": schedule.last_run_id.map(|r| r.to_string()),
        "updated_ms": schedule.updated_ms
    })
}

pub fn intake(host: &Host, args: &IntakeArgs) -> Result<(), Error> {
    let store = &host.store;
    match &args.command {
        IntakeCommand::List { repo, state, limit } => {
            let repo: RepoId = repo.parse().map_err(|_| fail("invalid repository ID"))?;
            let state = state
                .as_deref()
                .map(|text| intake::State::parse(text).ok_or_else(|| fail("unknown state")))
                .transpose()?;
            let limit = *limit;
            let deliveries = store
                .read(move |conn| {
                    let tenant = lookup::repo_tenant(conn, repo)?;
                    intake::list(conn, tenant, repo, state, limit)
                })
                .map_err(|error| fail(format!("cannot list deliveries: {error}")))?;
            let deliveries: Vec<_> = deliveries
                .iter()
                .map(|d| {
                    json!({
                        "id": d.id.to_string(),
                        "provider": d.provider,
                        "external_id": d.external_id,
                        "event": d.event,
                        "ref": d.ref_name,
                        "old_sha": d.old_sha,
                        "new_sha": d.new_sha,
                        "state": d.state.as_str(),
                        "reason": d.reason,
                        "attempts": d.attempts,
                        "received_ms": d.received.0,
                        "settled_ms": d.settled.map(|t| t.0),
                        "run": d.run.map(|run| run.to_string()),
                    })
                })
                .collect();
            out!(
                host,
                "{}",
                json!({ "repo": repo.to_string(), "deliveries": deliveries })
            );
        }
    }
    Ok(())
}
