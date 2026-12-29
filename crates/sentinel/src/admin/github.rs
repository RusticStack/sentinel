//! The GitHub Apps from the host: for an App somebody registered by hand, for GitHub Enterprise Server, and to give an App
//! new credentials.

use sentinel_core::{GithubAppId, UnixMillis};
use sentinel_github::{app::App, oauth::Endpoints};
use sentinel_store::{Error as StoreError, github_app as stored, registration};
use serde::Deserialize;
use serde_json::json;

use super::{Error, Host, fail, out, resolve_target};
use crate::cli::{GithubArgs, GithubCommand};

/// The App's private key, its two secrets and a few names.
pub const MAX_INPUT_BYTES: u64 = 32 << 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    app_id: u64,
    private_key: String,
    #[serde(default)]
    webhook_secret: Option<String>,
    /// Without both nobody signs in through the App.
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default = "github_web")]
    web_url: String,
    #[serde(default = "github_api")]
    api_url: String,
}

fn github_web() -> String {
    "https://github.com".into()
}

fn github_api() -> String {
    "https://api.github.com".into()
}

impl Drop for Input {
    fn drop(&mut self) {
        sentinel_auth::secret::wipe_string(&mut self.private_key);
        [&mut self.webhook_secret, &mut self.client_secret]
            .into_iter()
            .flatten()
            .for_each(sentinel_auth::secret::wipe_string);
    }
}

fn app_id(text: &str) -> Result<GithubAppId, Error> {
    text.parse()
        .map_err(|_| fail("an App is named by the gha_ identifier that list shows"))
}

pub fn github(host: &Host, args: &GithubArgs, now: UnixMillis) -> Result<(), Error> {
    match &args.command {
        GithubCommand::Add { tenant } => add(host, tenant.as_ref(), now),
        GithubCommand::List => list(host),
        GithubCommand::Remove { app } => {
            let id = app_id(app)?;
            host.store
                .writer()
                .write(move |tx| stored::remove(tx, id, None, now))
                .map_err(|error| match error {
                    StoreError::NotFound => fail("no such GitHub App"),
                    other => fail(format!("cannot remove the GitHub App: {other}")),
                })?;
            if let Some((apps, _)) = &host.apps {
                apps.remove(id);
            }
            out!(host, "{}", json!({ "removed": id.to_string() }));
            Ok(())
        }
    }
}

fn add(host: &Host, tenant: Option<&String>, now: UnixMillis) -> Result<(), Error> {
    let input: Input = serde_json::from_slice(&host.input)
        .map_err(|_| fail("standard input does not hold a GitHub App; see the GitHub App page"))?;
    if input.client_id.is_some() != input.client_secret.is_some() {
        return Err(fail("client_id and client_secret go together"));
    }
    if let Some(secret) = &input.webhook_secret
        && !((16..=256).contains(&secret.len())
            && secret.bytes().all(|b| (0x20..0x7f).contains(&b)))
    {
        return Err(fail(
            "webhook_secret must be 16-256 printable ASCII characters",
        ));
    }
    let web_url = input.web_url.trim_end_matches('/').to_owned();
    let app = App::new(input.app_id, &input.private_key)
        .map_err(|_| fail("private_key is not the PEM private key of a GitHub App"))?
        .with_endpoint(&input.api_url)
        .map_err(|_| fail("api_url is not a GitHub API"))?;
    Endpoints::of(&web_url, app.endpoint())
        .map_err(|_| fail("web_url and api_url must be https"))?;
    let (tenant, _) = resolve_target(&host.store, tenant, None)?;
    let key = host.key()?;
    let described = app
        .describe(now.0)
        .map_err(|_| fail("GitHub does not accept this App id and private key"))?;
    let public = stored::Public {
        web_url,
        api_url: app.endpoint().to_owned(),
        app_id: described.id,
        slug: described.slug,
        name: described.name,
        owner: described.owner,
        owner_id: described.owner_id,
        html_url: described.html_url,
        client_id: input.client_id.clone(),
    };
    let held = host
        .store
        .read(|c| stored::owned(c, tenant))
        .map_err(|error| fail(format!("cannot read the GitHub Apps: {error}")))?
        .filter(|held| held.app_id == public.app_id && held.api_url == public.api_url);
    let id = held.as_ref().map_or_else(GithubAppId::new, |held| held.id);
    let sealed = stored::seal(
        &key,
        id,
        public.app_id,
        &input.private_key,
        input.client_secret.as_deref(),
        input.webhook_secret.as_deref(),
    );
    let facts = host
        .store
        .writer()
        .write(move |tx| {
            if held.is_some() {
                stored::replace(tx, id, &public, &sealed, None)?;
            } else {
                stored::store(tx, id, tenant, &public, &sealed, None, now)?;
            }
            stored::facts(tx, id)?.ok_or(StoreError::NotFound)
        })
        .map_err(|error| match error {
            StoreError::Conflict => fail(
                "another GitHub App has this place, or this one is registered for another organization; remove it first",
            ),
            StoreError::InvalidInput(_) => {
                fail("a deployment works with one GitHub server, and there is an App of another")
            }
            other => fail(format!("cannot store the GitHub App: {other}")),
        })?;
    if let Some((apps, on_activate)) = &host.apps {
        sentinel_api::put_in_force(&host.store, &key, apps, facts.clone())
            .map_err(|error| fail(format!("cannot use the GitHub App: {error}")))?;
        on_activate(&facts);
    }
    out!(
        host,
        "{}",
        json!({
            "app": id.to_string(),
            "slug": facts.slug,
            "webhook_path": sentinel_github::manifest::webhook_path(id),
        })
    );
    Ok(())
}

fn list(host: &Host) -> Result<(), Error> {
    let found = host
        .store
        .read(|c| {
            stored::all(c)?
                .into_iter()
                .map(|facts| {
                    let slug = match facts.tenant {
                        Some(tenant) => registration::tenant_slug(c, tenant)?,
                        None => None,
                    };
                    Ok((facts, slug))
                })
                .collect::<Result<Vec<_>, StoreError>>()
        })
        .map_err(|error| fail(format!("cannot read the GitHub Apps: {error}")))?;
    for (facts, slug) in found {
        out!(
            host,
            "{}",
            json!({
                "app": facts.id.to_string(),
                "github_id": facts.app_id,
                "slug": facts.slug,
                "owner": facts.owner,
                "organization": slug,
                "shared": facts.tenant.is_none(),
                "webhook_path": sentinel_github::manifest::webhook_path(facts.id),
                "sign_in_path": facts.sign_in_code.as_deref().map(stored::sign_in_path),
            })
        );
    }
    Ok(())
}

/// The App with its key, to act as it from the host.
pub fn open(host: &Host, id: &str) -> Result<(GithubAppId, App), Error> {
    let id = app_id(id)?;
    let key = host.key()?;
    let opened = host
        .store
        .read(|c| {
            let facts = stored::facts(c, id)?.ok_or(StoreError::NotFound)?;
            stored::load(c, &key, facts)
        })
        .map_err(|_| fail("no such GitHub App"))?;
    let app = opened
        .pem
        .as_deref()
        .and_then(|pem| App::new(opened.facts.app_id, pem).ok())
        .and_then(|app| app.with_endpoint(&opened.facts.api_url).ok())
        .ok_or_else(|| fail("master.key does not open the private key of this GitHub App"))?;
    Ok((id, app))
}
