//! The GitHub App as files in the data directory, for GitHub Enterprise Server and for deployments that manage their
//! credentials that way. One-click setup keeps the App in the database instead; files win over it.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use sentinel_api::{AppSource, GithubSignIn};
use sentinel_github::{
    app::{App, Current},
    oauth::{self, Endpoints},
};
use serde::Deserialize;

fn file(path: &Path) -> Result<Vec<u8>, String> {
    sentinel::bounded::file(path, 4096)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

/// Judged on the opened handle, not the path, so a link or a swapped file cannot pass. Errors name `what` and the rule
/// broken, never the path or any content.
fn secret_input(path: &Path, limit: usize, what: &str) -> Result<Vec<u8>, String> {
    use sentinel_auth::secret_file::{self, Refusal};
    let mut input = secret_file::open(path).map_err(|refusal| match refusal {
        Refusal::GroupOrOtherAccess => format!("{what} must be owner-only"),
        Refusal::WrongOwner => format!("{what} must be owned by this user"),
        Refusal::NotRegular => format!("{what} must be a regular file, not a link"),
        Refusal::Unreadable => format!("cannot read {what}"),
    })?;
    secret_file::read(&mut input, limit)
        .map_err(|_| format!("cannot read {what}"))?
        .ok_or_else(|| format!("{what} exceeds its limit"))
}

/// What the three files hold.
#[derive(Default)]
pub struct Files {
    app: Option<Arc<App>>,
    webhook_secret: Option<Arc<[u8]>>,
    sign_in: Option<GithubSignIn>,
}

pub fn load(root: &Path) -> Result<Files, String> {
    Ok(Files {
        app: load_app(root)?,
        webhook_secret: load_webhook_secret(root)?,
        sign_in: load_sign_in(root)?,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    app_id: u64,
    private_key_file: PathBuf,
    /// Another API than github.com's: GitHub Enterprise Server.
    api_url: Option<String>,
}

pub fn load_app(root: &Path) -> Result<Option<Arc<App>>, String> {
    let path = root.join("github-app.json");
    if !path.exists() {
        return Ok(None);
    }
    let config: AppConfig = serde_json::from_slice(&file(&path)?)
        .map_err(|_| "github-app.json is not a GitHub App configuration")?;
    if !config.private_key_file.is_absolute() {
        return Err("github-app.json: private_key_file must be absolute".into());
    }
    let mut bytes = secret_input(&config.private_key_file, 16 * 1024, "the GitHub App key")?;
    let app = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|pem| App::new(config.app_id, pem).ok());
    sentinel_auth::secret::wipe(&mut bytes);
    let mut app = app.ok_or("the GitHub App key is not a private key")?;
    if let Some(api_url) = &config.api_url {
        app = app
            .with_endpoint(api_url)
            .map_err(|_| "github-app.json: api_url is not a GitHub API")?;
    }
    Ok(Some(Arc::new(app)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookConfig {
    secret: String,
}

fn load_webhook_secret(root: &Path) -> Result<Option<Arc<[u8]>>, String> {
    let path = root.join("github-webhook.json");
    if !path.exists() {
        return Ok(None);
    }
    let mut bytes = secret_input(&path, 4096, "github-webhook.json")?;
    let parsed = serde_json::from_slice::<WebhookConfig>(&bytes);
    sentinel_auth::secret::wipe(&mut bytes);
    let mut config = parsed.map_err(|_| "github-webhook.json is not {\"secret\": \"...\"}")?;
    let secret = config.secret.as_bytes();
    let valid =
        (16..=256).contains(&secret.len()) && secret.iter().all(|b| (0x20..0x7f).contains(b));
    let secret: Option<Arc<[u8]>> = valid.then(|| Arc::from(secret));
    sentinel_auth::secret::wipe_string(&mut config.secret);
    secret
        .map(Some)
        .ok_or_else(|| "the GitHub webhook secret must be 16-256 printable ASCII bytes".into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignInConfig {
    client_id: String,
    client_secret_file: PathBuf,
    web_url: Option<String>,
    api_url: Option<String>,
}

fn load_sign_in(root: &Path) -> Result<Option<GithubSignIn>, String> {
    let path = root.join("github-sign-in.json");
    if !path.exists() {
        return Ok(None);
    }
    let config: SignInConfig = serde_json::from_slice(&file(&path)?)
        .map_err(|_| "github-sign-in.json is not a GitHub sign-in configuration")?;
    if !config.client_secret_file.is_absolute() {
        return Err("github-sign-in.json: client_secret_file must be absolute".into());
    }
    let client_secret = oauth::read_secret(&config.client_secret_file).map_err(|_| {
        "cannot read the GitHub sign-in client secret file (it must be an owner-only regular file owned by this user, not a link)"
    })?;
    let endpoints = match (&config.web_url, &config.api_url) {
        (None, None) => Endpoints::github(),
        (Some(web), Some(api)) => Endpoints::enterprise(web, api)
            .map_err(|_| "github-sign-in.json: web_url and api_url must be https")?,
        _ => {
            return Err(
                "github-sign-in.json: web_url and api_url go together (GitHub Enterprise Server)"
                    .into(),
            );
        }
    };
    Ok(Some(GithubSignIn {
        client_id: config.client_id,
        client_secret,
        endpoints,
    }))
}

/// The GitHub App in force at a start.
pub struct Github {
    pub current: Current,
    pub source: Option<AppSource>,
    pub webhook_secret: Option<Arc<[u8]>>,
    pub sign_in: Option<GithubSignIn>,
    /// An App made with one-click setup is stored and not used, because there are files.
    pub stored_ignored: bool,
}

pub fn in_force(
    files: Files,
    store: &sentinel_store::Store,
    key: &sentinel_auth::sealed::Key,
) -> Result<Github, String> {
    let stored = store
        .read(sentinel_store::github_app::facts)
        .map_err(|error| format!("cannot read the stored GitHub App: {error}"))?
        .is_some();
    if files.app.is_some() || files.webhook_secret.is_some() || files.sign_in.is_some() {
        return Ok(Github {
            current: files.app.into(),
            source: Some(AppSource::Files),
            webhook_secret: files.webhook_secret,
            sign_in: files.sign_in,
            stored_ignored: stored,
        });
    }
    let mut github = Github {
        current: Current::default(),
        source: None,
        webhook_secret: None,
        sign_in: None,
        stored_ignored: false,
    };
    if !stored {
        return Ok(github);
    }
    let credentials = store
        .read(|c| sentinel_store::github_app::load(c, key))
        .map_err(|_| "master.key does not open the stored GitHub App")?
        .ok_or("the stored GitHub App disappeared")?;
    let app = App::new(credentials.facts.app_id, &credentials.pem)
        .map_err(|_| "the stored GitHub App key is unusable")?;
    github.current.set(Arc::new(app));
    github.webhook_secret = credentials
        .webhook_secret
        .as_deref()
        .map(|secret| Arc::from(secret.as_bytes()));
    github.sign_in = Some(GithubSignIn {
        client_id: credentials.facts.client_id.clone(),
        client_secret: credentials.client_secret.clone(),
        endpoints: Endpoints::github(),
    });
    github.source = Some(AppSource::Manifest);
    Ok(github)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn loaded(root: &Path) -> Option<sentinel_api::GithubSignIn> {
        load_sign_in(root).unwrap()
    }

    fn write(path: &Path, text: &str, mode: u32) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn github_sign_in_reads_an_owner_only_secret_file_and_never_echoes_it() {
        let dir = tempfile::tempdir().unwrap();
        assert!(loaded(dir.path()).is_none(), "absent is off");
        let secret = dir.path().join("client-secret");
        let config = dir.path().join("github-sign-in.json");
        write(&secret, "s3cret-client-value\n", 0o600);
        let body = |extra: &str| {
            format!(
                r#"{{"client_id":"Iv1.abc","client_secret_file":"{}"{extra}}}"#,
                secret.display()
            )
        };
        write(&config, &body(""), 0o600);
        let sign_in = loaded(dir.path()).unwrap();
        assert_eq!(sign_in.client_secret, "s3cret-client-value");
        assert!(!format!("{sign_in:?}").contains("s3cret"));

        write(
            &config,
            &body(r#","web_url":"https://gh.corp","api_url":"https://gh.corp/api/v3""#),
            0o600,
        );
        assert!(loaded(dir.path()).is_some());
        for (extra, mode) in [
            (r#","web_url":"https://gh.corp""#, 0o600),
            (
                r#","web_url":"http://gh.corp","api_url":"https://gh.corp/api/v3""#,
                0o600,
            ),
            (r#","client_secret":"inline""#, 0o600),
            ("", 0o644),
        ] {
            write(&secret, "s3cret-client-value\n", mode);
            write(&config, &body(extra), 0o600);
            let error = load_sign_in(dir.path()).expect_err(extra);
            assert!(!error.contains("s3cret"), "{}", error);
            assert!(!error.contains("inline"), "{}", error);
        }
        write(&secret, "s3cret-client-value\n", 0o600);
        write(
            &config,
            r#"{"client_id":"Iv1.abc","client_secret_file":"relative"}"#,
            0o600,
        );
        assert!(load_sign_in(dir.path()).is_err());

        let link = dir.path().join("client-secret-link");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        write(
            &config,
            &format!(
                r#"{{"client_id":"Iv1.abc","client_secret_file":"{}"}}"#,
                link.display()
            ),
            0o600,
        );
        let error = load_sign_in(dir.path()).unwrap_err();
        assert!(!error.contains("s3cret"), "{}", error);
    }

    #[test]
    fn the_webhook_secret_file_is_judged_on_its_open_handle() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_webhook_secret(dir.path()).unwrap().is_none());
        let path = dir.path().join("github-webhook.json");
        let body = r#"{"secret":"a-webhook-secret-value"}"#;
        write(&path, body, 0o600);
        let secret = load_webhook_secret(dir.path()).unwrap().unwrap();
        assert_eq!(&*secret, b"a-webhook-secret-value");
        write(&path, body, 0o640);
        let error = load_webhook_secret(dir.path()).err().unwrap();
        assert!(!error.contains("a-webhook"), "{}", error);
        let real = dir.path().join("real.json");
        write(&real, body, 0o600);
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert!(load_webhook_secret(dir.path()).is_err());
        std::fs::remove_file(&path).unwrap();
        write(&path, r#"{"secret":"short"}"#, 0o600);
        assert!(load_webhook_secret(dir.path()).is_err());
    }
}
