//! The content of files a repository keeps in Git LFS, over the basic transfer of its batch API
//! (git-lfs/docs/api/batch.md and basic-transfers.md).
//!
//! The server is always the one of the repository's source: a `.lfsconfig` is not read. The source's credential goes to
//! that server and to no other, whatever address the server gives for a file. A file counts as fetched when it has the
//! size and the SHA-256 its pointer names.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use aws_lc_rs::digest;
use base64::{Engine, engine::general_purpose::STANDARD};
use sentinel_git::mirror::Mirrors;
use sentinel_protocol::source::{
    self, Access, Credential, manual_destination_listed, public_dns_name, public_ip,
};
use serde_json::{Value, json};
use ureq::{
    http::{HeaderName, HeaderValue, Uri},
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};

use super::map;
use crate::{Error, Result};

const MAX_FILES: usize = 20_000;
const MAX_BYTES: u64 = 16 << 30;
/// What git-lfs asks for in one request.
const BATCH: usize = 100;
const MAX_ANSWER: u64 = 4 << 20;
/// A pointer is smaller than this by its specification.
const MAX_POINTER: u64 = 1024;
const AT_ONCE: usize = 8;
const TRIES: u32 = 3;
const IDLE: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 3;
const MAX_HEADERS: usize = 16;
const JSON: &str = "application/vnd.git-lfs+json";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Pointer {
    oid: String,
    size: u64,
}

/// Puts the content of every file in Git LFS in place of its pointer. `store` keeps the files for later checkouts of the
/// same repository.
pub fn fetch(
    workspace: &Path,
    remote: &str,
    access: Option<&Access>,
    store: Option<&Path>,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    let left = || deadline.saturating_duration_since(Instant::now());
    let paths = sentinel_git::lfs_files(workspace, left()).map_err(map)?;
    let mut wanted: BTreeMap<Pointer, Vec<String>> = BTreeMap::new();
    let mut pointers = 0;
    for path in paths {
        if let Some(pointer) = read_pointer(&workspace.join(&path))? {
            pointers += 1;
            wanted.entry(pointer).or_default().push(path);
        }
    }
    if wanted.is_empty() {
        return Ok(());
    }
    let bytes = wanted
        .iter()
        .try_fold(0u64, |sum, (pointer, at)| {
            sum.checked_add(pointer.size.checked_mul(at.len() as u64)?)
        })
        .filter(|bytes| *bytes <= MAX_BYTES);
    if pointers > MAX_FILES || bytes.is_none() {
        return Err(refused(format!(
            "at most {MAX_FILES} files with together {} GiB are fetched",
            MAX_BYTES >> 30
        )));
    }
    let own = workspace.join(".git/sentinel-lfs");
    let store = store.unwrap_or(&own);
    fs::create_dir_all(store)?;
    let missing: Vec<&Pointer> = wanted
        .keys()
        .filter(|pointer| kept(store, pointer).is_none())
        .collect();
    if !missing.is_empty() {
        let server = Server::new(remote, access)?;
        let run = Run {
            server: &server,
            store,
            cancel,
            deadline,
        };
        for batch in missing.chunks(BATCH) {
            let transfers = run.again(|| server.batch(batch))?;
            run.download(&transfers)?;
        }
    }
    let mut replaced = Vec::with_capacity(pointers);
    for (pointer, paths) in wanted {
        let from = kept(store, &pointer)
            .ok_or_else(|| refused(format!("{} was removed again", pointer.oid)))?;
        for path in paths {
            if cancel.load(Ordering::Acquire) {
                return Err(Error::Preparation("canceled".into()));
            }
            put(&from, &workspace.join(&path))?;
            replaced.push(path);
        }
    }
    if store == own {
        fs::remove_dir_all(&own)?;
    }
    sentinel_git::assume_unchanged(workspace, &replaced, left()).map_err(map)
}

fn refused(why: impl std::fmt::Display) -> Error {
    Error::Preparation(format!("Git LFS: {why}"))
}

/// The pointer at `path`. A file of another kind was committed as it is and stays.
fn read_pointer(path: &Path) -> Result<Option<Pointer>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let file = match file {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() >= MAX_POINTER {
        return Ok(None);
    }
    let mut text = String::new();
    match file.take(MAX_POINTER).read_to_string(&mut text) {
        Ok(_) => Ok(pointer(&text)),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn pointer(text: &str) -> Option<Pointer> {
    let mut lines = text.lines();
    if lines.next()? != "version https://git-lfs.github.com/spec/v1" {
        return None;
    }
    let (mut oid, mut size) = (None, None);
    for line in lines {
        match line.split_once(' ')? {
            ("oid", value) => oid = value.strip_prefix("sha256:"),
            ("size", value) => size = value.parse().ok(),
            _ => {}
        }
    }
    let oid = oid.filter(|oid| {
        oid.len() == 64
            && oid
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })?;
    Some(Pointer {
        oid: oid.to_owned(),
        size: size?,
    })
}

fn kept(store: &Path, pointer: &Pointer) -> Option<File> {
    let file = File::open(store.join(&pointer.oid)).ok()?;
    file.metadata()
        .is_ok_and(|meta| meta.len() == pointer.size)
        .then_some(file)
}

/// A new file takes the place of the pointer, with its mode.
fn put(from: &File, path: &Path) -> Result<()> {
    let mode = fs::symlink_metadata(path)?.mode() & 0o777;
    fs::remove_file(path)?;
    let mut to = OpenOptions::new().write(true).create_new(true).open(path)?;
    // Another path may have read the same open file before.
    io::Seek::rewind(&mut &*from)?;
    Mirrors::copy(from, &mut to)?;
    to.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

struct Run<'a> {
    server: &'a Server,
    store: &'a Path,
    cancel: &'a AtomicBool,
    deadline: Instant,
}

/// Whether asking again can help.
enum Failure {
    Final(String),
    Passing(String),
}

impl Failure {
    fn of(status: u16) -> Self {
        let why = match status {
            401 | 403 => "the server refuses the credential of the source".to_owned(),
            404 => {
                "the server does not have it, or hides it from the credential of the source".into()
            }
            status => format!("the server answered {status}"),
        };
        match status {
            408 | 429 | 500.. => Self::Passing(why),
            _ => Self::Final(why),
        }
    }

    fn from(error: ureq::Error) -> Self {
        match error {
            ureq::Error::Io(ref error) if error.kind() == io::ErrorKind::PermissionDenied => {
                Self::Final("the server names an address that is not public".into())
            }
            // The text of an error can hold the address, and an address can hold a signature.
            ureq::Error::Io(error) => {
                Self::Passing(format!("the connection failed: {}", error.kind()))
            }
            ureq::Error::Timeout(_) => Self::Passing("the server did not answer in time".into()),
            ureq::Error::BodyExceedsLimit(_) => Self::Final("the answer is too large".into()),
            _ => Self::Passing("the connection failed".into()),
        }
    }
}

impl Run<'_> {
    fn stopped(&self) -> Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(Error::Preparation("canceled".into()));
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Timeout("Git LFS"));
        }
        Ok(())
    }

    fn again<T>(&self, ask: impl Fn() -> std::result::Result<T, Failure>) -> Result<T> {
        for attempt in 1.. {
            self.stopped()?;
            match ask() {
                Ok(answer) => return Ok(answer),
                Err(Failure::Passing(_)) if attempt < TRIES => {
                    thread::sleep(Duration::from_millis(500) * attempt);
                }
                Err(Failure::Passing(why) | Failure::Final(why)) => return Err(refused(why)),
            }
        }
        unreachable!("the last try returns")
    }

    fn download(&self, transfers: &[Transfer]) -> Result<()> {
        let next = AtomicUsize::new(0);
        let failed: Mutex<Option<Error>> = Mutex::new(None);
        let one_after_the_other = || {
            while failed.lock().is_ok_and(|failed| failed.is_none())
                && let Some(transfer) = transfers.get(next.fetch_add(1, Ordering::Relaxed))
            {
                if let Err(error) = self.again(|| self.one(transfer))
                    && let Ok(mut failed) = failed.lock()
                {
                    failed.get_or_insert(error);
                }
            }
        };
        thread::scope(|scope| {
            for _ in 1..transfers.len().min(AT_ONCE) {
                scope.spawn(one_after_the_other);
            }
            one_after_the_other();
        });
        match failed.into_inner() {
            Ok(None) => Ok(()),
            Ok(Some(error)) => Err(error),
            Err(_) => Err(refused("the files were not fetched")),
        }
    }

    fn one(&self, transfer: &Transfer) -> std::result::Result<(), Failure> {
        // The sweep of the mirrors removes files with this start that a killed worker left.
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "tmp_{}_{}",
            std::process::id(),
            NUMBER.fetch_add(1, Ordering::Relaxed)
        );
        let path = self.store.join(name);
        let done = self.receive(transfer, &path);
        if done.is_err() {
            let _ = fs::remove_file(&path);
        }
        done
    }

    fn receive(&self, transfer: &Transfer, path: &Path) -> std::result::Result<(), Failure> {
        let disk =
            |error: io::Error| Failure::Final(format!("it cannot be stored: {}", error.kind()));
        let pointer = &transfer.pointer;
        let mut body = self.server.get(transfer)?;
        let mut file = File::create_new(path).map_err(disk)?;
        let mut hash = digest::Context::new(&digest::SHA256);
        let mut buffer = vec![0; 128 << 10];
        let mut size = 0;
        loop {
            if self.stopped().is_err() {
                return Err(Failure::Final(
                    "the checkout ended before it was complete".into(),
                ));
            }
            let read = match body.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(_) => return Err(Failure::Passing("the connection broke off".into())),
            };
            size += read as u64;
            if size > pointer.size {
                break;
            }
            hash.update(&buffer[..read]);
            file.write_all(&buffer[..read]).map_err(disk)?;
        }
        if size != pointer.size || hex(hash.finish().as_ref()) != pointer.oid {
            return Err(Failure::Passing(format!(
                "the server sent something else than {}",
                pointer.oid
            )));
        }
        // Its name vouches for the content also after the machine lost power.
        file.sync_all().map_err(disk)?;
        fs::rename(path, self.store.join(&pointer.oid)).map_err(disk)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Where one file is, and what the server wants to see in the request.
struct Transfer {
    pointer: Pointer,
    href: String,
    headers: Vec<(HeaderName, HeaderValue)>,
}

struct Server {
    /// `https://host[:port]`, the only place the credential goes to.
    authority: String,
    batch: String,
    credential: Option<HeaderValue>,
    own: ureq::Agent,
    other: ureq::Agent,
}

impl Server {
    fn new(remote: &str, access: Option<&Access>) -> Result<Self> {
        let authority = source::remote(remote)
            .filter(|authority| authority.starts_with("https://"))
            .ok_or_else(|| refused("the repository's source has to be an https address"))?;
        let credential = match access.map(|access| &access.credential) {
            Some(Credential::Https { username, secret }) => {
                let text = format!("Basic {}", STANDARD.encode(format!("{username}:{secret}")));
                let mut value = HeaderValue::from_str(&text)
                    .map_err(|_| refused("the credential of the source"))?;
                value.set_sensitive(true);
                Some(value)
            }
            _ => None,
        };
        let trust = access.map_or("", |access| access.binding.trust.as_str());
        Ok(Self {
            authority: https(remote).ok_or_else(|| refused(authority))?,
            batch: format!(
                "{}.git/info/lfs/objects/batch",
                remote.strip_suffix(".git").unwrap_or(remote)
            ),
            credential,
            // An administrator approved the server of a source, wherever it is.
            own: agent(trust, access.is_none())?,
            other: agent("", true)?,
        })
    }

    fn batch(&self, wanted: &[&Pointer]) -> std::result::Result<Vec<Transfer>, Failure> {
        let objects: Vec<Value> = wanted
            .iter()
            .map(|p| json!({"oid": p.oid, "size": p.size}))
            .collect();
        let ask = json!({
            "operation": "download",
            "transfers": ["basic"],
            "hash_algo": "sha256",
            "objects": objects,
        });
        let mut request = self
            .own
            .post(&self.batch)
            .header("accept", JSON)
            .header("content-type", JSON);
        if let Some(credential) = &self.credential {
            request = request.header("authorization", credential.clone());
        }
        let mut answer = request.send(ask.to_string()).map_err(Failure::from)?;
        if answer.status() != 200 {
            return Err(Failure::of(answer.status().as_u16()));
        }
        let body = answer
            .body_mut()
            .with_config()
            .limit(MAX_ANSWER)
            .read_to_vec()
            .map_err(Failure::from)?;
        let answer: Value = serde_json::from_slice(&body)
            .map_err(|_| Failure::Final("the server's answer cannot be read".into()))?;
        wanted
            .iter()
            .map(|pointer| self.transfer(pointer, &answer))
            .collect()
    }

    fn transfer(
        &self,
        pointer: &Pointer,
        answer: &Value,
    ) -> std::result::Result<Transfer, Failure> {
        let object = answer["objects"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|object| object["oid"] == pointer.oid.as_str())
            .ok_or_else(|| {
                Failure::Final(format!("the server does not answer for {}", pointer.oid))
            })?;
        if let Some(code) = object["error"]["code"].as_u64() {
            return Err(Failure::Final(format!(
                "the server has no file {} (code {code})",
                pointer.oid
            )));
        }
        let action = &object["actions"]["download"];
        let href = action["href"]
            .as_str()
            .and_then(|href| https(href).map(|_| href.to_owned()))
            .ok_or_else(|| Failure::Final("the server names no https address for a file".into()))?;
        let mut headers = Vec::new();
        for (name, value) in action["header"].as_object().into_iter().flatten() {
            let parsed = name
                .parse::<HeaderName>()
                .ok()
                .zip(value.as_str().and_then(|value| value.parse().ok()));
            let Some((name, value)) = parsed.filter(|_| headers.len() < MAX_HEADERS) else {
                return Err(Failure::Final("the server names an unusable header".into()));
            };
            // What frames the request is not the server's to say.
            if !["host", "content-length", "transfer-encoding", "connection"]
                .contains(&name.as_str())
            {
                headers.push((name, value));
            }
        }
        let given = headers.iter().any(|(name, _)| name == "authorization");
        if !given
            && object["authenticated"] != true
            && https(&href).as_deref() == Some(&self.authority)
            && let Some(credential) = &self.credential
        {
            headers.push((HeaderName::from_static("authorization"), credential.clone()));
        }
        Ok(Transfer {
            pointer: pointer.clone(),
            href,
            headers,
        })
    }

    fn get(&self, transfer: &Transfer) -> std::result::Result<impl Read + use<>, Failure> {
        let mut href = transfer.href.clone();
        let mut headers = transfer.headers.as_slice();
        for _ in 0..=MAX_REDIRECTS {
            let authority = https(&href)
                .ok_or_else(|| Failure::Final("the server leads to an unusable address".into()))?;
            let agent = if authority == self.authority {
                &self.own
            } else {
                &self.other
            };
            let mut request = agent.get(&href);
            for (name, value) in headers {
                request = request.header(name, value);
            }
            let answer = request.call().map_err(Failure::from)?;
            match answer.status().as_u16() {
                200 => {
                    return Ok(answer
                        .into_body()
                        .into_with_config()
                        .limit(u64::MAX)
                        .reader());
                }
                301 | 302 | 303 | 307 | 308 => {
                    let location = answer.headers().get("location");
                    let to = location.and_then(|to| to.to_str().ok()).unwrap_or_default();
                    // What the server gave for one place is not for another.
                    if https(to).as_deref() != Some(&authority) {
                        headers = &[];
                    }
                    to.clone_into(&mut href);
                }
                status => return Err(Failure::of(status)),
            }
        }
        Err(Failure::Final("the server redirects too often".into()))
    }
}

/// The `https://host[:port]` of an address without a user.
fn https(address: &str) -> Option<String> {
    let uri: Uri = address.parse().ok()?;
    let authority = uri.authority()?.as_str();
    if uri.scheme_str() != Some("https") || authority.contains('@') {
        return None;
    }
    let authority = authority.to_ascii_lowercase();
    Some(format!(
        "https://{}",
        authority.strip_suffix(":443").unwrap_or(&authority)
    ))
}

fn agent(trust: &str, public: bool) -> Result<ureq::Agent> {
    let tls = if trust.is_empty() {
        sentinel_core::trust::machine()
    } else {
        let certificates: Vec<_> = ureq::tls::parse_pem(trust.as_bytes())
            .filter_map(|item| match item {
                Ok(ureq::tls::PemItem::Certificate(certificate)) => Some(certificate),
                _ => None,
            })
            .collect();
        if certificates.is_empty() {
            return Err(refused("the source's certificate cannot be read"));
        }
        ureq::tls::TlsConfig::builder()
            .root_certs(certificates.into())
            .build()
    };
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(true)
        .http_status_as_error(false)
        .max_redirects(0)
        .proxy(None)
        .timeout_connect(Some(IDLE))
        .timeout_recv_response(Some(IDLE))
        .timeout_per_read(Some(IDLE))
        .timeout_per_write(Some(IDLE))
        .build();
    Ok(ureq::Agent::with_parts(
        config,
        DefaultConnector::default(),
        Reachable {
            system: DefaultResolver::default(),
            public,
        },
    ))
}

/// Resolves a name for the connection that follows. With `public`, only to addresses of the public internet, or for a
/// server the worker's own configuration lists.
#[derive(Debug)]
struct Reachable {
    system: DefaultResolver,
    public: bool,
}

impl Resolver for Reachable {
    fn resolve(
        &self,
        uri: &Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().unwrap_or_default();
        let listed = https(&uri.to_string())
            .is_some_and(|authority| manual_destination_listed(&format!("{authority}/r")));
        let refusal = || ureq::Error::Io(io::ErrorKind::PermissionDenied.into());
        let checked = self.public && !listed;
        if checked && !public_dns_name(host) {
            return Err(refusal());
        }
        let addresses = self.system.resolve(uri, config, timeout)?;
        if checked && !addresses.iter().all(|address| public_ip(address.ip())) {
            return Err(refusal());
        }
        Ok(addresses)
    }
}

#[cfg(test)]
mod tests;
