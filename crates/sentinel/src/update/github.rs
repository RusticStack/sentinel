//! Which releases there are, as GitHub's REST API tells everybody: without a token, and without a word about who asks.

use std::time::Duration;

use sentinel_protocol::update::Version;
use serde::Deserialize;
use ureq::{Agent, Body, http::Response};

use super::{
    Origin,
    manifest::{self, Manifest},
};
use crate::host::{Failure, Result};

/// The controller asks too, and has to be able to stop.
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER_BYTES: u64 = 4 << 20;
/// What is kept of the text of a release.
const MAX_NOTES_BYTES: usize = 16 << 10;
/// Candidates come between releases, so the newest is among the last few.
const LISTED: u32 = 20;

/// The fields of a release that are used here (docs.github.com/en/rest/releases/releases).
#[derive(Debug, Deserialize)]
struct Answer {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<Asset>,
}

#[derive(Debug, Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug)]
pub struct Found {
    pub version: Version,
    pub notes: String,
    /// When it was published, if GitHub says so.
    pub published_ms: Option<i64>,
    pub page: Option<String>,
    assets: Vec<Asset>,
}

#[derive(Debug)]
pub enum Newest {
    /// Nothing is different since the answer with this tag.
    Unchanged,
    None,
    Found(Found, Option<String>),
}

pub struct Github<'a> {
    origin: &'a Origin,
    agent: Agent,
}

impl Found {
    fn of(answer: Answer) -> Option<Found> {
        if answer.draft {
            return None;
        }
        let mut notes = answer.body.unwrap_or_default();
        notes.truncate(notes.floor_char_boundary(MAX_NOTES_BYTES));
        notes.retain(|c| c == '\n' || c == '\t' || !c.is_control());
        Some(Found {
            version: answer.tag_name.strip_prefix('v')?.parse().ok()?,
            notes,
            published_ms: answer
                .published_at
                .as_deref()
                .and_then(sentinel_github::app::unix_ms),
            page: Some(answer.html_url).filter(|url| {
                url.starts_with("https://")
                    && url.len() <= 512
                    && !url.contains(char::is_whitespace)
            }),
            assets: answer.assets,
        })
    }

    /// Where a file of the release is.
    pub fn asset(&self, name: &str) -> Result<&str> {
        self.assets
            .iter()
            .find(|asset| asset.name == name)
            .map(|asset| &*asset.browser_download_url)
            .ok_or_else(|| Failure::refused(format!("release {} has no {name}", self.version)))
    }
}

impl<'a> Github<'a> {
    pub fn new(origin: &'a Origin) -> Github<'a> {
        let agent = Agent::new_with_config(
            sentinel::client::agent_config()
                .https_only(!plain(origin))
                .http_status_as_error(false)
                .max_redirects(3)
                .timeout_global(Some(TIMEOUT))
                // GitHub wants one. It says no more than what everybody who updates would.
                .user_agent("sentinel")
                .build(),
        );
        Github { origin, agent }
    }

    fn get(&self, url: &str, etag: Option<&str>) -> Result<Response<Body>> {
        let mut request = self
            .agent
            .get(url)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28");
        if let Some(etag) = etag {
            request = request.header("if-none-match", etag);
        }
        request.call().map_err(|error| {
            Failure::failed(format!(
                "cannot ask {} for releases: {error}",
                self.origin.api
            ))
        })
    }

    fn read<T: serde::de::DeserializeOwned>(&self, mut answer: Response<Body>) -> Result<T> {
        let unusable = || {
            Failure::failed(format!(
                "{} gave no usable answer about releases",
                self.origin.api
            ))
        };
        let bytes = sentinel::bounded::read(answer.body_mut().as_reader(), MAX_ANSWER_BYTES)
            .map_err(|_| unusable())?;
        serde_json::from_slice(&bytes).map_err(|_| unusable())
    }

    fn refused(&self, status: u16) -> Failure {
        let api = &self.origin.api;
        Failure::failed(match status {
            403 | 429 => {
                format!("{api} takes no more questions from this address for now (HTTP {status})")
            }
            _ => format!("{api} did not answer about releases (HTTP {status})"),
        })
    }

    /// The newest release, or with `candidates` the newest of all. `etag` is from the answer before, to the same question.
    pub fn newest(&self, candidates: bool, etag: Option<&str>) -> Result<Newest> {
        let base = format!(
            "{}/repos/{}/releases",
            self.origin.api, self.origin.repository
        );
        // "The most recent non-prerelease, non-draft release", which a fix for an older version would be too. That is then
        // not newer than what most run, and offered to nobody.
        let answer = if candidates {
            self.get(&format!("{base}?per_page={LISTED}"), etag)?
        } else {
            self.get(&format!("{base}/latest"), etag)?
        };
        let status = answer.status().as_u16();
        let tag = answer
            .headers()
            .get("etag")
            .and_then(|tag| tag.to_str().ok())
            .filter(|tag| tag.len() <= 256)
            .map(str::to_owned);
        let found = match status {
            304 => return Ok(Newest::Unchanged),
            404 if !candidates => return Ok(Newest::None),
            200 if candidates => {
                let all: Vec<Answer> = self.read(answer)?;
                all.into_iter()
                    .filter_map(Found::of)
                    .max_by(|a, b| a.version.cmp(&b.version))
            }
            200 => Found::of(self.read(answer)?),
            _ => return Err(self.refused(status)),
        };
        Ok(found.map_or(Newest::None, |found| Newest::Found(found, tag)))
    }

    pub fn release(&self, version: &Version) -> Result<Found> {
        let url = format!(
            "{}/repos/{}/releases/tags/v{version}",
            self.origin.api, self.origin.repository
        );
        let answer = self.get(&url, None)?;
        match answer.status().as_u16() {
            200 => Found::of(self.read(answer)?)
                .filter(|found| found.version == *version)
                .ok_or_else(|| {
                    Failure::failed(format!(
                        "{} gave no usable answer about releases",
                        self.origin.api
                    ))
                }),
            404 => Err(Failure::refused(format!("there is no release {version}"))),
            status => Err(self.refused(status)),
        }
    }

    /// The manifest of a release, with the bytes that were signed and their signature.
    pub fn manifest(&self, found: &Found) -> Result<(Manifest, Vec<u8>, Vec<u8>)> {
        let file = |name: &str, limit: u64| {
            let mut answer = self.get(found.asset(name)?, None)?;
            let status = answer.status().as_u16();
            if status != 200 {
                return Err(Failure::failed(format!(
                    "cannot download {name} (HTTP {status})"
                )));
            }
            sentinel::bounded::read(answer.body_mut().as_reader(), limit)
                .map_err(|error| Failure::failed(format!("cannot download {name}: {error}")))
        };
        let bytes = file(manifest::FILE, manifest::MAX_BYTES)?;
        let signature = file(
            manifest::SIGNATURE,
            sentinel_auth::release::MAX_SIGNATURE_BYTES as u64,
        )?;
        let manifest = Manifest::verified(&self.origin.keys, &bytes, &signature)?;
        // A signed manifest of an older release under a new name is still the older release.
        if manifest.version != found.version {
            return Err(Failure::refused(format!(
                "release {} brings the manifest of {}",
                found.version, manifest.version
            )));
        }
        Ok((manifest, bytes, signature))
    }
}

/// Only an address the machine's owner wrote down themselves may be without TLS.
pub fn plain(origin: &Origin) -> bool {
    origin.api.starts_with("http://")
}
