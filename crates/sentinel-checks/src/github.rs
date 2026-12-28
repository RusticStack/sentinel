use std::collections::HashMap;
use std::sync::Arc;

use sentinel_core::{GithubAppId, InstallationId, RepoId, UnixMillis};
use sentinel_github::{
    app::App,
    apps::Apps,
    checks::{self as api, Check, Lookup, Refusal},
    http::Client,
};
use sentinel_store::{Error as StoreError, Store, checks, sources, sources_forge};

use crate::details::Details;
use crate::lane::Publish;

const TOKEN_MARGIN_MS: i64 = 120_000;
const MAX_CACHED_TOKENS: usize = 1024;
const MAX_PAUSE_MS: i64 = 60 * 60 * 1000;
/// The first pause after a rate limit that names no time; it doubles while the limit lasts, as GitHub asks.
const UNTIMED_PAUSE_MS: i64 = 60 * 1000;

/// How long the checks of an App wait whose key does not open: until somebody gives it another.
const KEYLESS_PAUSE_MS: i64 = 5 * 60 * 1000;

struct CachedToken {
    installation: InstallationId,
    secret: String,
    expires_ms: i64,
}

impl Drop for CachedToken {
    fn drop(&mut self) {
        sentinel_auth::secret::wipe_string(&mut self.secret);
    }
}

/// The installation token a publish holds for the length of its requests: it derefs to the secret text and
/// is wiped when released, like the cache entry it was copied from.
struct Secret(String);

impl Secret {
    fn wipe(&mut self) {
        sentinel_auth::secret::wipe_string(&mut self.0);
    }
}

impl std::ops::Deref for Secret {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.wipe();
    }
}

pub struct GithubChecks {
    store: Arc<Store>,
    apps: Apps,
    client: Client,
    details: Details,
    tokens: HashMap<RepoId, CachedToken>,
    // GitHub rate-limits per installation, which is the lane's throttle scope.
    installations: HashMap<RepoId, InstallationId>,
    /// Rate limits in a row that named no time, per installation.
    untimed: HashMap<InstallationId, u32>,
}

impl GithubChecks {
    pub fn new(store: Arc<Store>, apps: Apps, public_url: Option<String>) -> GithubChecks {
        GithubChecks {
            store,
            apps,
            client: Client::new(),
            details: Details::new(public_url),
            tokens: HashMap::new(),
            installations: HashMap::new(),
            untimed: HashMap::new(),
        }
    }

    fn throttled(&mut self, installation: InstallationId, retry_after_ms: Option<i64>) -> Publish {
        let pause = retry_after_ms.unwrap_or_else(|| {
            if self.untimed.len() >= MAX_CACHED_TOKENS && !self.untimed.contains_key(&installation)
            {
                self.untimed.clear();
            }
            let seen = self.untimed.entry(installation).or_default();
            let pause = UNTIMED_PAUSE_MS << (*seen).min(6);
            *seen = seen.saturating_add(1);
            pause
        });
        Publish::Throttled {
            until_ms: UnixMillis::now().0 + pause.clamp(1_000, MAX_PAUSE_MS),
            scope: scope_of(installation),
        }
    }

    fn remember_installation(&mut self, repo: RepoId, installation: InstallationId) {
        if self.installations.len() >= MAX_CACHED_TOKENS && !self.installations.contains_key(&repo)
        {
            self.installations.clear();
        }
        self.installations.insert(repo, installation);
    }

    fn token(
        &mut self,
        app: &App,
        repo: RepoId,
        source: &Source,
        now: UnixMillis,
    ) -> Result<Secret, Publish> {
        let installation = source.id;
        if let Some(cached) = self.tokens.get(&repo)
            && cached.installation == installation
            && cached.expires_ms > now.0 + TOKEN_MARGIN_MS
        {
            return Ok(Secret(cached.secret.clone()));
        }
        let mut token = app
            .checks_token(
                source.installation,
                source.account,
                source.forge_repo,
                &source.remote,
                now.0,
            )
            .map_err(|error| match error {
                sentinel_github::Error::Config(_) => Publish::Refused {
                    reason: "app_config".into(),
                },
                sentinel_github::Error::RateLimited { retry_after_ms } => {
                    self.throttled(installation, retry_after_ms)
                }
                other => Publish::Retry {
                    after_ms: 0,
                    detail: format!("token: {other}"),
                },
            })?;
        self.tokens.retain(|_, cached| cached.expires_ms > now.0);
        if self.tokens.len() >= MAX_CACHED_TOKENS
            && !self.tokens.contains_key(&repo)
            && let Some(oldest) = self
                .tokens
                .iter()
                .min_by_key(|(_, cached)| cached.expires_ms)
                .map(|(repo, _)| *repo)
        {
            self.tokens.remove(&oldest);
        }
        self.tokens.insert(
            repo,
            CachedToken {
                installation,
                expires_ms: token.expires_ms,
                secret: token.secret.clone(),
            },
        );
        Ok(Secret(std::mem::take(&mut token.secret)))
    }

    fn check(&self, publication: &checks::Publication, now: UnixMillis) -> Result<Check, Publish> {
        let status =
            api::Status::parse(publication.status.as_str()).ok_or_else(|| Publish::Refused {
                reason: "check status".into(),
            })?;
        let conclusion = match publication.conclusion {
            None => None,
            Some(text) => {
                Some(
                    api::Conclusion::parse(text.as_str()).ok_or_else(|| Publish::Refused {
                        reason: "check conclusion".into(),
                    })?,
                )
            }
        };
        Ok(Check {
            name: publication.name.clone(),
            head_sha: publication.head_sha.clone(),
            status,
            conclusion,
            title: publication.title.clone(),
            summary: publication.summary.clone(),
            external_id: publication.forge_identity(),
            details_url: self.details.of(publication),
            completed_at: (status == api::Status::Completed).then(|| api::timestamp(now.0)),
        })
    }
}

struct Source {
    app: GithubAppId,
    id: InstallationId,
    remote: String,
    installation: u64,
    account: u64,
    forge_repo: u64,
}

fn load_source(store: &Store, publication: &checks::Publication) -> Result<Source, Publish> {
    let (tenant, repo) = (publication.tenant, publication.repo);
    let loaded = store
        .read(move |c| {
            let metadata = sources::load_metadata(c, repo)?;
            let grant = match metadata.forge {
                Some(_) => Some(sources_forge::grant(c, tenant, repo)?),
                None => None,
            };
            Ok((metadata.revoked, metadata.binding.remote, grant))
        })
        .map_err(|error| match error {
            StoreError::NotFound => Publish::Refused {
                reason: "binding_revoked".into(),
            },
            _ => Publish::Retry {
                after_ms: 0,
                detail: "store".into(),
            },
        })?;
    let (revoked, remote, grant) = loaded;
    let Some(grant) = grant else {
        return Err(Publish::Refused {
            reason: "binding_revoked".into(),
        });
    };
    if revoked {
        return Err(Publish::Refused {
            reason: "binding_revoked".into(),
        });
    }
    Ok(Source {
        app: grant.app,
        id: grant.id,
        remote,
        installation: grant.installation,
        account: grant.account,
        forge_repo: grant.repo,
    })
}

const UNKNOWN_SCOPE: u128 = u128::MAX;

fn scope_of(installation: InstallationId) -> u128 {
    u128::from_be_bytes(*installation.as_bytes())
}

impl crate::lane::Publisher for GithubChecks {
    fn scope(&self, publication: &checks::Publication) -> u128 {
        self.installations
            .get(&publication.repo)
            .map_or(UNKNOWN_SCOPE, |installation| scope_of(*installation))
    }

    fn publish(&mut self, publication: &checks::Publication) -> Publish {
        let now = UnixMillis::now();
        let source = match load_source(&self.store, publication) {
            Ok(source) => source,
            Err(outcome) => return outcome,
        };
        self.remember_installation(publication.repo, source.id);
        let Some(app) = self.apps.app(source.app) else {
            return Publish::Throttled {
                until_ms: now.0 + KEYLESS_PAUSE_MS,
                scope: scope_of(source.id),
            };
        };
        let Some((owner, name)) = api::repository_path(&source.remote) else {
            return Publish::Refused {
                reason: "repository path".into(),
            };
        };
        let token = match self.token(&app, publication.repo, &source, now) {
            Ok(token) => token,
            Err(outcome) => return outcome,
        };
        let mut check = match self.check(publication, now) {
            Ok(check) => check,
            Err(outcome) => return outcome,
        };
        // A create may have landed before its answer was recorded, so the lookup
        // is owed only when the durable `create_seq` says one may exist.
        let existing = match publication.check_run_id {
            Some(id) => Some(id),
            None if publication.create_seq.is_some() => match api::find(
                &self.client,
                app.endpoint(),
                &token,
                &Lookup {
                    owner: &owner,
                    repo: &name,
                    head_sha: &publication.head_sha,
                    name: &publication.name,
                    external_id: &check.external_id,
                },
            ) {
                Ok(found) => found.map(|found| found.check_run_id),
                Err(refusal) => {
                    return self.refusal(publication.repo, source.id, refusal, true);
                }
            },
            None => None,
        };
        // A create, and an update that completes the run, are marked before they are sent: whatever happens to the
        // answer, the store knows the run may exist, or may be completed and thus closed to a later generation.
        let mark = existing.is_none()
            || (check.status == api::Status::Completed
                && publication.create_seq != Some(publication.seq));
        if mark {
            let (id, seq) = (publication.id, publication.seq);
            let marked = self.store.writer().write(move |tx| {
                let now = UnixMillis::now();
                match existing {
                    Some(run) => checks::completion_started(tx, id, seq, run, now),
                    None => checks::create_started(tx, id, seq, now),
                }
            });
            if let Err(error) = marked {
                let detail = match error {
                    StoreError::Conflict => "generation moved",
                    _ => "store",
                };
                return Publish::Retry {
                    after_ms: 0,
                    detail: detail.into(),
                };
            }
            check.external_id = checks::create_identity(&publication.external_id, seq);
        }
        let endpoint = app.endpoint();
        let outcome = match existing {
            Some(id) => api::update(&self.client, endpoint, &token, &owner, &name, id, &check),
            None => api::create(&self.client, endpoint, &token, &owner, &name, &check),
        };
        match outcome {
            Ok(published) => {
                self.untimed.remove(&source.id);
                Publish::Published {
                    check_run_id: published.check_run_id,
                    check_suite_id: published.check_suite_id,
                }
            }
            Err(refusal) => self.refusal(publication.repo, source.id, refusal, false),
        }
    }
}

impl GithubChecks {
    fn refusal(
        &mut self,
        repo: RepoId,
        installation: InstallationId,
        refusal: Refusal,
        during_find: bool,
    ) -> Publish {
        match refusal {
            Refusal::RateLimited { retry_after_ms } => self.throttled(installation, retry_after_ms),
            Refusal::Unauthorized => {
                self.tokens.remove(&repo);
                Publish::Retry {
                    after_ms: 0,
                    detail: "token refused".into(),
                }
            }
            Refusal::Unavailable { reason } => Publish::Retry {
                after_ms: 0,
                detail: format!("github: {reason}"),
            },
            Refusal::Refused { reason } => {
                let reason = if during_find {
                    format!("lookup: {reason}")
                } else {
                    reason
                };
                Publish::Refused { reason }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_token_is_wiped_and_never_printed() {
        let mut secret = Secret("ghs_canary_token_value".to_owned());
        assert_eq!(&*secret, "ghs_canary_token_value");
        assert!(!format!("{secret:?}").contains("canary"));
        secret.wipe();
        assert!(
            secret.is_empty(),
            "the buffer is cleared before it is freed"
        );
    }
}
