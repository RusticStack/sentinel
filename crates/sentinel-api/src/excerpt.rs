//! The lines of the repository around the place an attempt's failure names, at the commit it ran. Nobody chooses the
//! place: reading a log is not permission to read every file. The text is the repository's: it is cut to size and handed
//! on, never run, and only to a reader of that repository, who is judged again on every request.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use sentinel_core::{AttemptId, RepoId, TenantId, auth::Scopes};
use sentinel_git::{Cause, Error as GitError};
use sentinel_protocol::{
    diagnostics::display_text,
    error::{ApiError, ErrorCode},
};
use sentinel_store::overview;
use serde::Deserialize;
use serde_json::json;

use crate::{
    Outbound, Sources, State, auth,
    http::Request,
    routes::{Route, err, id, identify, ok, store_error},
};

const MAX_FILE_BYTES: usize = 256 << 10;
const MAX_CACHED_BYTES: usize = 8 << 20;
const MAX_CACHED_FILES: usize = 256;
const FETCH_BUDGET: Duration = Duration::from_secs(5);
const MAX_PATH_BYTES: usize = 1024;
/// Lines on either side of the one the failure names.
const AROUND: usize = 5;
const MAX_LINE_CHARS: usize = 512;

/// One file of one repository at one commit. The tenant is part of it, so no organization is ever answered from what
/// another one fetched, and the binding's version, so a changed source is read again.
#[derive(Clone, PartialEq, Eq)]
struct Key {
    tenant: TenantId,
    repo: RepoId,
    version: u64,
    sha: String,
    path: String,
}

/// `None`: the commit has no such file.
type File = Option<Arc<[u8]>>;

pub(crate) struct Excerpts {
    sources: Option<Sources>,
    fetches: Outbound,
    /// Newest last.
    files: Mutex<VecDeque<(Key, File)>>,
}

impl Excerpts {
    pub(crate) fn new(sources: Option<Sources>) -> Self {
        Self {
            sources,
            fetches: Outbound::default(),
            files: Mutex::default(),
        }
    }

    fn held(&self, key: &Key) -> Option<File> {
        let mut files = self.files.lock().unwrap_or_else(|p| p.into_inner());
        let at = files.iter().position(|(k, _)| k == key)?;
        let entry = files.remove(at)?;
        let file = entry.1.clone();
        files.push_back(entry);
        Some(file)
    }

    fn keep(&self, key: Key, file: File) {
        let mut files = self.files.lock().unwrap_or_else(|p| p.into_inner());
        files.retain(|(k, _)| *k != key);
        files.push_back((key, file));
        let size = |file: &File| file.as_ref().map_or(0, |bytes| bytes.len());
        let mut total: usize = files.iter().map(|(_, file)| size(file)).sum();
        while files.len() > MAX_CACHED_FILES || total > MAX_CACHED_BYTES {
            let Some((_, oldest)) = files.pop_front() else {
                break;
            };
            total -= size(&oldest);
        }
    }
}

fn conflict(reason: &'static str, message: &'static str) -> ApiError {
    err(ErrorCode::Conflict, message).with_detail("reason", reason)
}

fn missing() -> ApiError {
    err(
        ErrorCode::NotFound,
        "the attempt's failure names no file and line of its commit",
    )
}

/// The place a stored failure names.
#[derive(Deserialize)]
struct Place {
    path: Option<String>,
    line: Option<usize>,
}

/// What a failure says came from a log, so a job can make it name anything.
fn place(failure: Option<&str>) -> Option<(String, usize)> {
    let place: Place = serde_json::from_str(failure?).ok()?;
    let line = place.line.filter(|line| *line > 0)?;
    Some((place.path.filter(|path| plain_path(path))?, line))
}

/// `GET /api/v1/attempts/{id}/source`
pub(crate) fn read(state: &State, request: &Request, attempt: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::LOGS_READ)?;
    let attempt: AttemptId = id(attempt, "attempt")?;
    let allowed = || {
        state
            .store
            .read(|c| overview::source_of(c, who.principal, attempt))
            .map_err(store_error)
    };
    let of = allowed()?;
    let (path, line) = place(of.failure.as_deref()).ok_or_else(missing)?;
    let none = || conflict("no_source", "this repository's source cannot be read");
    let resolver = &state.excerpts.sources.as_ref().ok_or_else(none)?.0;
    let binding = resolver
        .source(of.repo)
        .map_err(store_error)?
        .filter(|binding| binding.tenant == of.tenant)
        .ok_or_else(none)?;
    let key = Key {
        tenant: of.tenant,
        repo: of.repo,
        version: binding.metadata.version,
        sha: of.sha,
        path,
    };
    let file = match state.excerpts.held(&key) {
        Some(file) => file,
        None => {
            let slot = state.excerpts.fetches.take().ok_or_else(|| {
                err(ErrorCode::RateLimited, "another file is being read; retry")
                    .with_detail("retry_after_ms", 1000)
            })?;
            request.yield_handler();
            let fetched =
                resolver.source_file(&binding, &key.sha, &key.path, MAX_FILE_BYTES, FETCH_BUDGET);
            drop(slot);
            request.resume_handler();
            let file: File = match fetched {
                Ok(bytes) => Some(bytes.into()),
                Err(
                    GitError::Missing
                    | GitError::Remote {
                        cause: Cause::RefMissing | Cause::ObjectMissing,
                        ..
                    },
                ) => None,
                Err(GitError::TooLarge(_)) => {
                    return Err(conflict("too_large", "the file is too large to show"));
                }
                Err(GitError::UnsupportedPlatform) => return Err(none()),
                Err(_) => {
                    return Err(err(
                        ErrorCode::UpstreamFailed,
                        "the repository did not answer in time",
                    ));
                }
            };
            state.excerpts.keep(key.clone(), file.clone());
            // Access may have ended while the file was on its way.
            allowed()?;
            file
        }
    };
    let bytes = file.ok_or_else(missing)?;
    if bytes.contains(&0) {
        return Err(conflict("binary", "the file is not text"));
    }
    let text = String::from_utf8_lossy(&bytes);
    let total = text.lines().count();
    if line > total {
        return Err(missing());
    }
    let first = line.saturating_sub(AROUND).max(1);
    let lines: Vec<String> = text
        .lines()
        .skip(first - 1)
        .take(line + AROUND + 1 - first)
        .map(|line| display_text(line).chars().take(MAX_LINE_CHARS).collect())
        .collect();
    ok(json!({
        "attempt": attempt.to_string(),
        "sha": key.sha,
        "path": key.path,
        "line": line,
        "first_line": first,
        "lines": lines,
        "total_lines": total,
    }))
}

fn plain_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && !path.starts_with(['/', '-', ':'])
        && !path.contains('\\')
        && !path.bytes().any(|b| b.is_ascii_control())
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_kept_is_bounded_and_belongs_to_one_organization() {
        let excerpts = Excerpts::new(None);
        let key = |tenant, n: usize| Key {
            tenant,
            repo: RepoId::new(),
            version: 1,
            sha: "a".repeat(40),
            path: format!("src/{n}.rs"),
        };
        let first = key(TenantId::new(), 0);
        excerpts.keep(first.clone(), Some(vec![0; 1024].into()));
        assert!(excerpts.held(&first).is_some());
        let other = Key {
            tenant: TenantId::new(),
            ..first.clone()
        };
        assert!(excerpts.held(&other).is_none());
        for n in 0..40 {
            excerpts.keep(key(first.tenant, n), Some(vec![0; MAX_FILE_BYTES].into()));
        }
        let files = excerpts.files.lock().unwrap();
        let held: usize = files
            .iter()
            .filter_map(|(_, f)| f.as_ref())
            .map(|f| f.len())
            .sum();
        assert!(
            held <= MAX_CACHED_BYTES && files.len() >= 30,
            "{held} bytes"
        );
        drop(files);
        assert!(excerpts.held(&first).is_none(), "the oldest goes first");
    }

    #[test]
    fn only_a_recorded_place_inside_the_repository_is_asked_for() {
        let of = |body| place(Some(body));
        assert_eq!(
            of(r#"{"path":"src/a.rs","line":3,"kind":"message"}"#),
            Some(("src/a.rs".into(), 3))
        );
        for body in [
            "{}",
            r#"{"path":"src/a.rs","line":null}"#,
            r#"{"path":null,"line":3}"#,
            r#"{"path":"src/a.rs","line":0}"#,
            r#"{"path":"../a.rs","line":3}"#,
        ] {
            assert_eq!(of(body), None, "{body}");
        }
        assert_eq!(place(None), None);
        assert!(plain_path("src/a b.rs") && plain_path(".github/x.yml"));
        for path in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a//b",
            "./a",
            "-x",
            ":(top)x",
            "a\\b",
            "a\nb",
        ] {
            assert!(!plain_path(path), "{path:?}");
        }
    }
}
