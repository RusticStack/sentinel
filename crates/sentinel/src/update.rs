//! Updating an installed Sentinel to a release its makers signed.
//!
//! The controller and the worker run without rights, and the controller is reachable from the internet. Either can leave a
//! request ([`ask`]) that names a version and nothing else. A unit of root's then runs `server update --asked` or
//! `worker upgrade --asked`, which takes the release's manifest only with a signature of a key this program knows
//! ([`manifest`]), only if it is newer than what is installed, and its package only with the digest the manifest says
//! ([`package`]). The installer of the new release does the rest, as it does by hand.

pub mod ask;
#[cfg(feature = "server")]
pub mod github;
pub mod manifest;
pub mod package;

use std::{borrow::Cow, io, path::Path};

use sentinel_protocol::update::Version;
use serde::Deserialize;

use crate::host::{Failure, Result};

/// The public halves of the keys that sign releases, one per line.
const KEYS: &str = include_str!("update/keys.txt");
/// Of whom this program is.
#[cfg(feature = "server")]
const REPOSITORY: &str = "RusticStack/sentinel";
#[cfg(feature = "server")]
const API: &str = "https://api.github.com";
/// In the directory of the configuration. Who can write there is root.
pub const CONFIG: &str = "update.toml";
const MAX_CONFIG_BYTES: u64 = 4 << 10;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Written {
    repository: Option<String>,
    key: Option<String>,
    api: Option<String>,
}

/// Where releases come from and who signs them: what is built in, unless the machine's owner has another origin.
pub struct Origin {
    #[cfg(feature = "server")]
    pub repository: String,
    #[cfg(feature = "server")]
    pub api: String,
    pub keys: Cow<'static, str>,
}

impl Origin {
    pub fn read(conf: &Path) -> std::result::Result<Origin, String> {
        let path = conf.join(CONFIG);
        let wrong = |why: &str| format!("{}: {why}", path.display());
        let written: Written = match sentinel::bounded::text(&path, MAX_CONFIG_BYTES) {
            Ok(text) => toml::from_str(&text)
                .map_err(|_| wrong("it may have repository, key and api, each a text in quotes"))?,
            Err(sentinel::bounded::ReadError::Io(error))
                if error.kind() == io::ErrorKind::NotFound =>
            {
                Written::default()
            }
            Err(error) => return Err(wrong(&error.to_string())),
        };
        if let Some(key) = &written.key
            && (!sentinel_auth::release::is_key_list(key) || key.trim().is_empty())
        {
            return Err(wrong("key is not the public half of an Ed25519 key"));
        }
        let plain = |name: &str| {
            !name.is_empty()
                && !name.starts_with('.')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        if let Some(repository) = &written.repository
            && !repository
                .split_once('/')
                .is_some_and(|(owner, name)| plain(owner) && plain(name))
        {
            return Err(wrong("repository looks like owner/name"));
        }
        if let Some(api) = &written.api
            && !api.starts_with("https://")
            && !api.starts_with("http://")
        {
            return Err(wrong("api is an address such as https://api.github.com"));
        }
        Ok(Origin {
            #[cfg(feature = "server")]
            repository: written.repository.unwrap_or_else(|| REPOSITORY.to_owned()),
            #[cfg(feature = "server")]
            api: written.api.map_or_else(
                || API.to_owned(),
                |api| api.trim_end_matches('/').to_owned(),
            ),
            keys: written.key.map_or(Cow::Borrowed(KEYS), Cow::Owned),
        })
    }
}

/// The version in the name of a release directory, `VERSION-HASH`.
pub fn version_of(release: &str) -> Option<Version> {
    release.rsplit_once('-')?.0.parse().ok()
}

/// Refuses everything but a step forward, and a candidate nobody on this machine asked for by name.
pub fn forward(installed: &Version, wanted: &Version, asked: bool) -> Result<()> {
    if wanted == installed {
        return Err(Failure::refused(format!(
            "{installed} is installed already"
        )));
    }
    if wanted < installed {
        return Err(Failure::refused(format!(
            "{wanted} is older than {installed}, which is installed"
        )));
    }
    if asked && wanted.is_candidate() && !installed.is_candidate() {
        return Err(Failure::refused(format!(
            "{wanted} is a candidate; only an administrator of this machine can install it, by its name"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn version(text: &str) -> Version {
        text.parse().unwrap()
    }

    #[test]
    fn the_built_in_keys_are_keys_and_there_is_one() {
        use sentinel_auth::release::{Unsigned, encoded, is_key_list, verify};

        assert!(is_key_list(KEYS));
        // Without a key it would be refused for that.
        let forged = encoded(&[0; 64]);
        assert_eq!(
            verify(KEYS, b"", forged.as_bytes()),
            Err(Unsigned::Mismatch)
        );
    }

    #[test]
    fn nothing_older_and_no_candidate_that_was_not_named() {
        let code = |installed: &str, wanted: &str, asked| {
            forward(&version(installed), &version(wanted), asked).map_err(|f| f.message)
        };
        assert_eq!(code("1.2.3", "1.2.4", true), Ok(()));
        assert_eq!(code("1.2.3-dev", "1.2.3", true), Ok(()));
        assert_eq!(code("1.2.3-rc.1", "1.2.3-rc.2", true), Ok(()));
        assert_eq!(code("1.2.3", "1.3.0-rc.1", false), Ok(()));
        for (installed, wanted, why) in [
            ("1.2.3", "1.2.3", "already"),
            ("1.2.3", "1.2.2", "older"),
            ("1.2.3", "1.2.3-rc.1", "older"),
            ("1.2.3", "1.3.0-rc.1", "candidate"),
            ("1.2.3-dev", "1.2.3-rc.1", "candidate"),
        ] {
            let refused = code(installed, wanted, true).unwrap_err();
            assert!(refused.contains(why), "{installed} {wanted}: {refused}");
        }
    }

    #[test]
    fn the_origin_is_the_built_in_one_unless_the_machine_says_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let read = |text: Option<&str>| {
            let path = dir.path().join(CONFIG);
            let _ = fs::remove_file(&path);
            if let Some(text) = text {
                fs::write(&path, text).unwrap();
            }
            Origin::read(dir.path())
        };
        assert_eq!(read(None).unwrap_or_else(|e| panic!("{e}")).keys, KEYS);
        let key = "fc51".repeat(10);
        for wrong in [
            "key = ''",
            "key = 'AAAA'",
            "repository = 'https://example.com'",
            "repository = '../x'",
            "repository = 'a/b/c'",
            "api = 'file:///etc'",
            "address = 'x'",
            "key = 1",
            &format!("key = '{key}'"),
            &"# long\n".repeat(1000),
        ] {
            assert!(read(Some(wrong)).is_err(), "{wrong}");
        }
        let own = read(Some(
            "repository = 'acme/fork'\napi = 'http://127.0.0.1:1/'\nkey = '/FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU='",
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(own.keys.starts_with("/FHN"));
        #[cfg(feature = "server")]
        assert_eq!(
            (&*own.repository, &*own.api),
            ("acme/fork", "http://127.0.0.1:1")
        );
    }
}
