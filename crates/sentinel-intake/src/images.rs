//! Which image a tag names now, asked of its registry once, when a run is created. The run records the digest, so all its
//! jobs, attempts and reruns use one image, and placement knows which workers hold it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use sentinel_core::hex;
use sentinel_pipeline::ImageRef;
use sentinel_protocol::source::public_dns_name;
use sentinel_store::Store;
use ureq::{http::Response, unversioned::transport::DefaultConnector};

use crate::outbound::{self, PublicResolver};

/// How long an answer stands. Someone who pushes an image and then the commit that needs it must get the new one.
const FRESH: Duration = Duration::from_secs(60);
/// How long the last answer stands in for a registry that gives none.
const STALE: Duration = Duration::from_secs(24 * 3600);
const MAX_KNOWN: usize = 1024;
/// How long a registry that limits requests is left alone when it does not say until when.
const LIMITED: Duration = Duration::from_secs(60);
/// The longest a registry is left alone because it said so.
const MAX_LIMITED: Duration = Duration::from_secs(3600);
/// One registry's answer, with its token exchange.
const TIMEOUT: Duration = Duration::from_secs(10);
const AT_ONCE: usize = 8;
/// The distribution specification lets a registry limit a manifest to this.
const MAX_MANIFEST: u64 = 4 << 20;
const MAX_TOKEN: u64 = 64 << 10;
const MAX_HEADERS: usize = 32 << 10;

const MANIFESTS: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The answer would be the same again.
    Refused(String),
    /// The registry did not answer, and nothing recent is known.
    Unavailable {
        why: String,
        /// How long it is not asked again: zero unless it limits requests or named a time.
        pause: Duration,
    },
}

impl Error {
    fn unavailable(why: String) -> Self {
        Self::Unavailable {
            why,
            pause: Duration::ZERO,
        }
    }
}

pub struct Images {
    agent: ureq::Agent,
    /// The settings that approve registries inside the network, and what those are asked with. No other registry is: it
    /// names the servers of its redirects and its sign-in itself.
    inside: Option<(Arc<Store>, ureq::Agent)>,
    /// Stands for every registry, in tests.
    origin: Option<String>,
    known: Mutex<HashMap<Key, (String, Instant)>>,
    /// Registries that are not asked for now, for whom, why and until when. Limits count an address or an account, so
    /// one answer speaks for every image.
    paused: Mutex<HashMap<Account, (String, Instant)>>,
    /// Held while a tag is asked for, so that whoever wants the same one meanwhile gets that answer.
    asking: Mutex<HashMap<Key, Turn>>,
}

type Turn = Arc<Mutex<Option<Result<String, Error>>>>;

/// A registry's host, and the credential it is asked with.
type Account = (String, Option<String>);

/// What a credential may see is known to that credential alone.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    reference: String,
    credential: Option<String>,
}

/// An image and the content of the registry credential file its job names.
pub struct Wanted {
    pub image: ImageRef,
    pub auth: Option<Vec<u8>>,
}

impl Drop for Wanted {
    fn drop(&mut self) {
        if let Some(auth) = &mut self.auth {
            sentinel_auth::secret::wipe(auth);
        }
    }
}

impl Images {
    pub fn of_store(store: Arc<Store>) -> Self {
        let inside = Self::with(PublicResolver::approving(Arc::clone(&store)), None).agent;
        Self {
            inside: Some((store, inside)),
            ..Self::with(PublicResolver::default(), None)
        }
    }

    fn with(resolver: impl ureq::unversioned::resolver::Resolver, origin: Option<String>) -> Self {
        let config = ureq::Agent::config_builder()
            .tls_config(sentinel_core::trust::machine())
            .https_only(origin.is_none())
            // A proxy would resolve the name itself, past the check of its addresses.
            .proxy(None)
            // Some registries answer for another host; each hop is checked, and none is sent the credential.
            .max_redirects(4)
            .max_response_header_size(MAX_HEADERS)
            .timeout_global(Some(TIMEOUT))
            .timeout_resolve(Some(Duration::from_secs(4)))
            .http_status_as_error(false)
            .user_agent(concat!("sentinel/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: ureq::Agent::with_parts(config, DefaultConnector::default(), resolver),
            inside: None,
            origin,
            known: Mutex::default(),
            paused: Mutex::default(),
            asking: Mutex::default(),
        }
    }

    /// Asks `origin` for the images of every registry.
    #[doc(hidden)]
    pub fn of_origin(origin: &str) -> Self {
        Self::with(
            ureq::unversioned::resolver::DefaultResolver::default(),
            Some(origin.to_owned()),
        )
    }

    /// The digests, in order, asked for side by side.
    pub fn digests(&self, wanted: &[Wanted]) -> Vec<Result<String, Error>> {
        let mut answers = Vec::with_capacity(wanted.len());
        for some in wanted.chunks(AT_ONCE) {
            if let [only] = some {
                answers.push(self.digest(only));
                continue;
            }
            thread::scope(|scope| {
                let asked: Vec<_> = some
                    .iter()
                    .map(|wanted| scope.spawn(|| self.digest(wanted)))
                    .collect();
                answers.extend(asked.into_iter().map(|asked| {
                    asked
                        .join()
                        .unwrap_or_else(|_| Err(Error::unavailable("no answer".to_owned())))
                }));
            });
        }
        answers
    }

    pub fn digest(&self, wanted: &Wanted) -> Result<String, Error> {
        if let Some(digest) = &wanted.image.digest {
            return Ok(digest.clone());
        }
        let place = Place::of(&wanted.image)?;
        if self.origin.is_none() && !self.reachable(&place.host) {
            return Err(internal(&place.host));
        }
        let credential = wanted
            .auth
            .as_deref()
            .and_then(|auth| credential_for(auth, &place));
        let key = Key {
            reference: format!("{}/{}:{}", place.host, place.repository, place.tag),
            credential,
        };
        if let Some(digest) = self.fresh(&key) {
            return Ok(digest);
        }
        let turn = {
            let mut asking = self.asking.lock().unwrap_or_else(|p| p.into_inner());
            Arc::clone(asking.entry(key.clone()).or_default())
        };
        let mut turn = turn.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(answer) = &*turn {
            return answer.clone();
        }
        let _last = std::mem::DropGuard::new(key.clone(), |key| {
            let mut asking = self.asking.lock().unwrap_or_else(|p| p.into_inner());
            asking.remove(&key);
        });
        let answer = match self.fresh(&key) {
            Some(digest) => Ok(digest),
            None => self.look_up(&place, key),
        };
        turn.insert(answer).clone()
    }

    fn look_up(&self, place: &Place, key: Key) -> Result<String, Error> {
        let registry = (place.host.clone(), key.credential.clone());
        let answer = match self.pause_of(&registry) {
            Some(paused) => Err(paused),
            None => self.ask(place, key.credential.as_deref()),
        };
        match answer {
            Ok(digest) => {
                self.remember(key, digest.clone());
                Ok(digest)
            }
            Err(Error::Unavailable { why, pause }) => {
                if !pause.is_zero() {
                    self.pause(registry, &why, pause);
                }
                let known = self.known().get(&key).cloned();
                match known {
                    Some((digest, at)) if at.elapsed() < STALE => Ok(digest),
                    _ => Err(Error::Unavailable { why, pause }),
                }
            }
            Err(error) => Err(error),
        }
    }

    fn fresh(&self, key: &Key) -> Option<String> {
        let known = self.known();
        let (digest, at) = known.get(key)?;
        (at.elapsed() < FRESH).then(|| digest.clone())
    }

    fn pause_of(&self, registry: &Account) -> Option<Error> {
        let paused = self.paused.lock().unwrap_or_else(|p| p.into_inner());
        let (why, until) = paused.get(registry)?;
        let pause = until.checked_duration_since(Instant::now())?;
        Some(Error::Unavailable {
            why: why.clone(),
            pause,
        })
    }

    fn pause(&self, registry: Account, why: &str, pause: Duration) {
        let now = Instant::now();
        let mut paused = self.paused.lock().unwrap_or_else(|p| p.into_inner());
        if paused.len() >= MAX_KNOWN {
            paused.retain(|_, (_, until)| *until > now);
        }
        if paused.len() < MAX_KNOWN {
            paused.insert(registry, (why.to_owned(), now + pause));
        }
    }

    fn reachable(&self, host: &str) -> bool {
        public_dns_name(host.split(':').next().unwrap_or_default()) || self.inside(host).is_some()
    }

    /// What an approved registry is asked with.
    fn inside(&self, host: &str) -> Option<&ureq::Agent> {
        let (store, agent) = self.inside.as_ref()?;
        outbound::approved(store, host).then_some(agent)
    }

    fn known(&self) -> std::sync::MutexGuard<'_, HashMap<Key, (String, Instant)>> {
        self.known.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn remember(&self, key: Key, digest: String) {
        let mut known = self.known();
        if known.len() >= MAX_KNOWN && !known.contains_key(&key) {
            known.retain(|_, (_, at)| at.elapsed() < STALE);
            if known.len() >= MAX_KNOWN
                && let Some(oldest) = known
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(key, _)| key.clone())
            {
                known.remove(&oldest);
            }
        }
        known.insert(key, (digest, Instant::now()));
    }

    /// The exchange of the distribution specification: ask, prove what the registry wants proved, ask again.
    fn ask(&self, place: &Place, credential: Option<&str>) -> Result<String, Error> {
        let origin = match &self.origin {
            Some(origin) => origin.clone(),
            None => format!("https://{}", place.host),
        };
        let url = format!("{origin}/v2/{}/manifests/{}", place.repository, place.tag);
        let mut authorization = None;
        let mut answer = self.send(place, "HEAD", &url, None)?;
        if answer.status() == 401 {
            authorization = Some(self.authorize(&answer, place, credential)?);
            answer = self.send(place, "HEAD", &url, authorization.as_deref())?;
        }
        if answer.status() == 200
            && let Some(digest) = header(&answer, "docker-content-digest")
        {
            return digest_of(digest);
        }
        if matches!(answer.status().as_u16(), 200 | 405) {
            // The digest is that of the manifest's bytes, whether the registry states it or not.
            let mut answer = self.send(place, "GET", &url, authorization.as_deref())?;
            if answer.status() != 200 {
                return Err(place.answered(&answer, credential.is_some()));
            }
            let body = answer
                .body_mut()
                .with_config()
                .limit(MAX_MANIFEST)
                .read_to_vec()
                .map_err(|error| place.unreachable(&error))?;
            let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body);
            return Ok(format!("sha256:{}", hex::encode(hash.as_ref())));
        }
        Err(place.answered(&answer, credential.is_some()))
    }

    fn authorize(
        &self,
        answer: &Response<ureq::Body>,
        place: &Place,
        credential: Option<&str>,
    ) -> Result<String, Error> {
        let challenge = header(answer, "www-authenticate").unwrap_or_default();
        let basic = credential.map(|credential| format!("Basic {credential}"));
        let (scheme, terms) = challenge.split_once(' ').unwrap_or((challenge, ""));
        if scheme.eq_ignore_ascii_case("basic") {
            return basic.ok_or_else(|| place.failure(401, false));
        }
        let terms = challenge_terms(terms);
        let term = |name: &str| terms.iter().find(|(key, _)| key == name).map(|(_, v)| v);
        let realm = term("realm").filter(|realm| {
            realm.starts_with("https://")
                || self
                    .origin
                    .as_ref()
                    .is_some_and(|origin| realm.starts_with(origin))
        });
        let (true, Some(realm)) = (scheme.eq_ignore_ascii_case("bearer"), realm) else {
            return Err(Error::Refused(format!(
                "{} asks for a sign-in this controller does not know",
                place.host
            )));
        };
        // A registry that answered for another names its own path here.
        let scope = term("scope")
            .filter(|scope| scope.starts_with("repository:") && scope.ends_with(":pull"))
            .cloned()
            .unwrap_or_else(|| format!("repository:{}:pull", place.repository));
        let mut url = format!(
            "{realm}{}scope={}",
            if realm.contains('?') { '&' } else { '?' },
            escape(&scope)
        );
        if let Some(service) = term("service") {
            url.push_str("&service=");
            url.push_str(&escape(service));
        }
        let mut answer = self.send(place, "GET", &url, basic.as_deref())?;
        if answer.status() != 200 {
            return Err(place.answered(&answer, credential.is_some()));
        }
        let body = answer
            .body_mut()
            .with_config()
            .limit(MAX_TOKEN)
            .read_to_vec()
            .map_err(|error| place.unreachable(&error))?;
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let token = body["token"].as_str().or(body["access_token"].as_str());
        token
            .map(|token| format!("Bearer {token}"))
            .ok_or_else(|| place.failure(401, credential.is_some()))
    }

    fn send(
        &self,
        place: &Place,
        method: &str,
        url: &str,
        authorization: Option<&str>,
    ) -> Result<Response<ureq::Body>, Error> {
        let mut request = ureq::http::Request::builder()
            .method(method)
            .uri(url)
            .header("accept", MANIFESTS);
        if let Some(authorization) = authorization {
            let mut value = ureq::http::HeaderValue::from_str(authorization)
                .map_err(|_| Error::Refused("the registry credential is not usable".to_owned()))?;
            value.set_sensitive(true);
            request = request.header("authorization", value);
        }
        let host = url.split('/').nth(2).unwrap_or_default();
        let request = request
            .body(())
            .map_err(|_| Error::Refused(format!("{host} is not a registry")))?;
        self.inside(&place.host)
            .unwrap_or(&self.agent)
            .run(request)
            .map_err(|error| unreachable_host(host, &error))
    }
}

/// Where an image is, in the terms of the registry's API.
struct Place {
    host: String,
    repository: String,
    tag: String,
}

impl Place {
    fn of(image: &ImageRef) -> Result<Place, Error> {
        let name = image.repository();
        let (host, repository) = name.split_once('/').unwrap_or(("", &name));
        let valid = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
            && repository.len() <= 255
            && repository.split('/').all(|part| {
                !part.is_empty()
                    && part.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)
                    })
                    && part.bytes().any(|b| b.is_ascii_alphanumeric())
            });
        if !valid {
            return Err(Error::Refused("not the name of an image".to_owned()));
        }
        Ok(Place {
            // Docker Hub's API is at another name than its images.
            host: match host {
                "docker.io" | "index.docker.io" => "registry-1.docker.io".to_owned(),
                host => host.to_owned(),
            },
            repository: repository.to_owned(),
            tag: image.tag.clone().unwrap_or_else(|| "latest".to_owned()),
        })
    }

    fn answered(&self, answer: &Response<ureq::Body>, signed_in: bool) -> Error {
        let status = answer.status().as_u16();
        let mut error = self.failure(status, signed_in);
        if let Error::Unavailable { pause, .. } = &mut error {
            let now = time::OffsetDateTime::now_utc();
            let asked = pause_asked(|name| header(answer, name), now);
            *pause = match asked {
                Some(asked) => asked.min(MAX_LIMITED),
                None if status == 429 => LIMITED,
                None => Duration::ZERO,
            };
        }
        error
    }

    fn failure(&self, status: u16, signed_in: bool) -> Error {
        let host = &self.host;
        match status {
            404 => Error::Refused(format!("{host} has no tag `{}` of it", self.tag)),
            401 | 403 if signed_in => Error::Refused(format!(
                "{host} does not give it to the credential in `registry_auth`"
            )),
            401 | 403 => Error::Refused(format!(
                "{host} has no such public image; a private one needs `registry_auth`"
            )),
            429 if signed_in => Error::unavailable(format!(
                "{host} limits how often the account in `registry_auth` may ask"
            )),
            429 => Error::unavailable(format!(
                "{host} limits how often this controller's address may ask; a login in `registry_auth` has a limit of its own"
            )),
            408 | 500.. => Error::unavailable(format!("{host} answered {status}")),
            _ => Error::Refused(format!("{host} answered {status}")),
        }
    }

    fn unreachable(&self, error: &ureq::Error) -> Error {
        unreachable_host(&self.host, error)
    }
}

fn internal(host: &str) -> Error {
    Error::Refused(format!(
        "{host} is not a public address; a platform administrator can approve https://{host} in the settings, or pin the image by digest"
    ))
}

/// ureq's own messages can hold the URL.
fn unreachable_host(host: &str, error: &ureq::Error) -> Error {
    if outbound::refused(error) {
        return internal(host);
    }
    let why = match error {
        ureq::Error::Timeout(_) => "did not answer in time",
        ureq::Error::HostNotFound => "was not found",
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "has no valid certificate",
        ureq::Error::BodyExceedsLimit(_) => "answered too much",
        _ => "could not be reached",
    };
    Error::unavailable(format!("{host} {why}"))
}

/// When a registry wants to be asked again: `Retry-After` in seconds or as a date, else the time at which Docker's
/// `X-RateLimit-Reset` says the limit starts over. Docker Hub's limit on pulls comes with neither.
fn pause_asked<'a>(
    header: impl Fn(&str) -> Option<&'a str>,
    now: time::OffsetDateTime,
) -> Option<Duration> {
    let until = |at: time::OffsetDateTime| Duration::try_from(at - now).unwrap_or_default();
    if let Some(after) = header("retry-after").map(str::trim) {
        return match after.parse() {
            Ok(seconds) => Some(Duration::from_secs(seconds)),
            Err(_) => {
                let rfc = time::format_description::well_known::Rfc2822;
                time::OffsetDateTime::parse(after, &rfc).ok().map(until)
            }
        };
    }
    let reset = header("x-ratelimit-reset")?.trim().parse().ok()?;
    time::OffsetDateTime::from_unix_timestamp(reset)
        .ok()
        .map(until)
}

fn header<'a>(answer: &'a Response<ureq::Body>, name: &str) -> Option<&'a str> {
    answer.headers().get(name)?.to_str().ok()
}

fn digest_of(text: &str) -> Result<String, Error> {
    ImageRef::parse(&format!("x@{}", text.trim()))
        .ok()
        .and_then(|image| image.digest)
        .ok_or_else(|| Error::Refused("the registry names it by no SHA-256 digest".to_owned()))
}

/// `key="value"` pairs; a value may hold commas.
fn challenge_terms(mut text: &str) -> Vec<(String, String)> {
    let mut terms = Vec::new();
    while let Some((key, rest)) = text.split_once('=') {
        let key = key.trim_matches([' ', ',']).to_ascii_lowercase();
        let (value, rest) = match rest.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
            None => rest.split_once(',').unwrap_or((rest, "")),
        };
        terms.push((key, value.to_owned()));
        text = rest;
    }
    terms
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The credential of a `{"auths":{…}}` file for this image, as Basic authentication sends it: of several entries, the one
/// that names most of the path.
fn credential_for(auth: &[u8], place: &Place) -> Option<String> {
    let file: serde_json::Value = serde_json::from_slice(auth).ok()?;
    let image = format!("{}/{}", place.host, place.repository);
    let (_, entry) = file["auths"]
        .as_object()?
        .iter()
        .filter_map(|(name, entry)| {
            let name = name
                .trim_prefix("https://")
                .trim_prefix("http://")
                .trim_suffix("/")
                .trim_suffix("/v1")
                .trim_suffix("/v2");
            let name = match name.split_once('/') {
                Some(("docker.io" | "index.docker.io", path)) => {
                    format!("registry-1.docker.io/{path}")
                }
                None if matches!(name, "docker.io" | "index.docker.io") => {
                    "registry-1.docker.io".to_owned()
                }
                _ => name.to_owned(),
            };
            let rest = image.strip_prefix(name.as_str())?;
            (rest.is_empty() || rest.starts_with('/')).then_some((name.len(), entry))
        })
        .max_by_key(|(length, _)| *length)?;
    if let Some(encoded) = entry["auth"].as_str().filter(|auth| !auth.is_empty()) {
        return Some(encoded.to_owned());
    }
    let (user, password) = (entry["username"].as_str()?, entry["password"].as_str()?);
    Some(STANDARD.encode(format!("{user}:{password}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(text: &str) -> ImageRef {
        ImageRef::parse(text).unwrap()
    }

    #[test]
    fn a_name_is_read_as_docker_reads_it() {
        for (text, host, repository, tag) in [
            ("rust", "registry-1.docker.io", "library/rust", "latest"),
            (
                "rust:1-bookworm",
                "registry-1.docker.io",
                "library/rust",
                "1-bookworm",
            ),
            (
                "docker.io/rust:1",
                "registry-1.docker.io",
                "library/rust",
                "1",
            ),
            ("oven/bun:1", "registry-1.docker.io", "oven/bun", "1"),
            ("ghcr.io/acme/ci:v2", "ghcr.io", "acme/ci", "v2"),
            (
                "registry.example:5000/a/b/c",
                "registry.example:5000",
                "a/b/c",
                "latest",
            ),
        ] {
            let place = Place::of(&image(text)).unwrap();
            assert_eq!(
                (
                    place.host.as_str(),
                    place.repository.as_str(),
                    place.tag.as_str()
                ),
                (host, repository, tag),
                "{text}"
            );
        }
        for bad in [
            "ghcr.io/../../x",
            "ghcr.io/a//b",
            "ghcr.io/a?b",
            "ghcr.io/Upper",
            "a b/c.d",
        ] {
            assert!(Place::of(&image(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_time_a_registry_asks_for_is_read_in_every_form() {
        let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let asked = |name: &'static str, value: &'static str| {
            pause_asked(|asked| (asked == name).then_some(value), now)
        };
        let seconds = |n| Some(Duration::from_secs(n));
        assert_eq!(asked("retry-after", "120"), seconds(120));
        assert_eq!(
            asked("retry-after", "Fri, 15 Jan 2027 08:01:00 GMT"),
            seconds(60)
        );
        assert_eq!(asked("x-ratelimit-reset", "1800000090"), seconds(90));
        assert_eq!(asked("x-ratelimit-reset", "1700000000"), seconds(0));
        for bad in ["", "-1", "soon"] {
            assert_eq!(asked("retry-after", bad), None, "{bad}");
        }
    }

    #[test]
    fn a_registry_inside_the_network_is_refused_without_a_request() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            dir.path().join("metadata.sqlite"),
            sentinel_store::Durability::Normal,
        );
        let store = Arc::new(store.unwrap());
        let images = Images::of_store(Arc::clone(&store));
        for name in [
            "localhost/x",
            "localhost:5000/x",
            "10.0.0.7:5000/x",
            "metadata.internal/x",
        ] {
            let wanted = Wanted {
                image: image(name),
                auth: None,
            };
            let Err(Error::Refused(why)) = images.digest(&wanted) else {
                panic!("{name}");
            };
            assert!(why.contains("not a public address"), "{why}");
        }

        // Port 1 answers nobody: what changes is that the registry is asked at all.
        sentinel_store::settings::change(
            &store,
            sentinel_store::registration::Authority::HostLocal,
            serde_json::json!({ "source_destinations": ["https://localhost:1"] }),
            sentinel_core::UnixMillis::now(),
        )
        .unwrap();
        let wanted = Wanted {
            image: image("localhost:1/x"),
            auth: None,
        };
        let answer = images.digest(&wanted);
        assert!(
            matches!(answer, Err(Error::Unavailable { .. })),
            "{answer:?}"
        );
    }

    #[test]
    fn a_public_registry_cannot_send_the_controller_to_an_approved_internal_server() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            dir.path().join("metadata.sqlite"),
            sentinel_store::Durability::Normal,
        );
        let store = Arc::new(store.unwrap());
        sentinel_store::settings::change(
            &store,
            sentinel_store::registration::Authority::HostLocal,
            serde_json::json!({ "source_destinations": ["https://localhost:1"] }),
            sentinel_core::UnixMillis::now(),
        )
        .unwrap();
        let images = Images::of_store(store);
        let sent_to_localhost = |registry: &str| {
            let answer = Response::builder()
                .status(401)
                .header(
                    "www-authenticate",
                    r#"Bearer realm="https://localhost:1/token""#,
                )
                .body(ureq::Body::builder().data(""))
                .unwrap();
            let place = Place::of(&image(registry)).unwrap();
            images.authorize(&answer, &place, None)
        };
        let answer = sent_to_localhost("registry.example.com/x");
        assert!(matches!(answer, Err(Error::Refused(_))), "{answer:?}");
        // Port 1 answers nobody: the approved registry's own sign-in is asked.
        let answer = sent_to_localhost("localhost:1/x");
        assert!(
            matches!(answer, Err(Error::Unavailable { .. })),
            "{answer:?}"
        );
    }

    #[test]
    fn a_credential_goes_to_the_registry_it_names_and_no_other() {
        let auth = br#"{"auths":{
            "https://index.docker.io/v1/":{"auth":"aHVi"},
            "ghcr.io":{"auth":"Z2hjcg=="},
            "ghcr.io/acme":{"username":"u","password":"p"}}}"#;
        let of = |text: &str| credential_for(auth, &Place::of(&image(text)).unwrap());
        assert_eq!(of("rust:1").as_deref(), Some("aHVi"));
        assert_eq!(of("ghcr.io/other/ci").as_deref(), Some("Z2hjcg=="));
        assert_eq!(of("ghcr.io/acme/ci"), Some(STANDARD.encode("u:p")));
        assert_eq!(of("ghcr.io/acme2/ci").as_deref(), Some("Z2hjcg=="));
        assert_eq!(of("evil.example/acme/ci"), None);
        assert_eq!(of("ghcr.io.evil.example/acme/ci"), None);
    }

    #[test]
    fn a_challenge_value_may_hold_a_comma() {
        let terms = challenge_terms(
            r#"realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:a:pull,push""#,
        );
        assert_eq!(
            terms,
            [
                (
                    "realm".to_owned(),
                    "https://auth.docker.io/token".to_owned()
                ),
                ("service".to_owned(), "registry.docker.io".to_owned()),
                ("scope".to_owned(), "repository:a:pull,push".to_owned()),
            ]
        );
    }
}
