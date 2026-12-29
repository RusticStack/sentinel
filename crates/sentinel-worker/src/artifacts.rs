use std::{io::Read, path::Path, time::Duration};

use sentinel_core::{AttemptId, FailureClass};
use sentinel_link::session::{ArtifactCode, Offered};
use sentinel_pipeline::{
    expr::HashFilesError,
    schema::{Artifact, ArtifactWhen},
};
use sentinel_protocol::limits::{
    MAX_ARTIFACT_CHUNK_BYTES, MAX_ARTIFACT_ENTRIES, MAX_ARTIFACT_OFFER_ENTRIES,
};

pub const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// [`StepPublications`] tracks the started declarations in one `u16`.
const _: () = assert!(sentinel_pipeline::schema::MAX_ARTIFACTS <= 16);

pub trait Sink: Send + Sync {
    fn capable(&self) -> bool;
    fn begin(&self, attempt: AttemptId, name: &str) -> Option<ArtifactCode>;
    fn offer(&self, attempt: AttemptId, name: &str, entries: &[Offered], last: bool) -> bool;
    /// The entries of the closed offer the tenant already holds. An error settles the artifact: the code it was
    /// refused with, or `Store` when the answer never came.
    fn held(&self, attempt: AttemptId, name: &str) -> Result<Vec<u32>, ArtifactCode>;
    fn file(&self, attempt: AttemptId, path: &str, len: u64, mode: u32) -> bool;
    fn data(&self, attempt: AttemptId, seq: u32, bytes: &[u8]) -> bool;
    fn end(&self, attempt: AttemptId, name: &str) -> ArtifactCode;
    fn absent(&self, attempt: AttemptId, name: &str, reason: u8) -> ArtifactCode;
    fn settle(&self, attempt: AttemptId, name: &str) -> ArtifactCode;
    /// After [`ArtifactCode::Interrupted`]: waits for the next session. False once the attempt is over.
    fn resume(&self, _attempt: AttemptId) -> bool {
        false
    }
}

/// How often one artifact is begun again after its session ended. A link that never lasts for a whole upload must not keep
/// the attempt for ever.
const MAX_RESUMES: usize = 5;

/// The session ended before the controller had answered for the artifact.
struct Interrupted;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Published,
    Absent,
    /// What the job left cannot be an artifact: a link, a special file, a file that changed while it was read.
    Unfit,
    Failed,
    /// The controller refused the publication at the tenant's hard storage threshold, after evicting its caches;
    /// the artifact's row records used, limit and the largest classes.
    QuotaExceeded,
}

pub struct NoSink;
impl Sink for NoSink {
    fn capable(&self) -> bool {
        false
    }
    fn begin(&self, _: AttemptId, _: &str) -> Option<ArtifactCode> {
        Some(ArtifactCode::Store)
    }
    fn offer(&self, _: AttemptId, _: &str, _: &[Offered], _: bool) -> bool {
        false
    }
    fn held(&self, _: AttemptId, _: &str) -> Result<Vec<u32>, ArtifactCode> {
        Err(ArtifactCode::Store)
    }
    fn file(&self, _: AttemptId, _: &str, _: u64, _: u32) -> bool {
        false
    }
    fn data(&self, _: AttemptId, _: u32, _: &[u8]) -> bool {
        false
    }
    fn end(&self, _: AttemptId, _: &str) -> ArtifactCode {
        ArtifactCode::Store
    }
    fn absent(&self, _: AttemptId, _: &str, _: u8) -> ArtifactCode {
        ArtifactCode::Store
    }
    fn settle(&self, _: AttemptId, _: &str) -> ArtifactCode {
        ArtifactCode::Store
    }
}

/// Whether the job's verdict decides this declaration at finalization. A step trigger does not: it published, or
/// did not, when its step ended, and only its required coverage is judged here.
pub fn due(decl: &Artifact, passed: bool) -> bool {
    match decl.when {
        ArtifactWhen::Success => passed,
        ArtifactWhen::Failure => !passed,
        ArtifactWhen::Always => true,
        ArtifactWhen::Step(_) => false,
    }
}

/// What a job is reported with when a required declaration did not publish.
pub type Missing = (FailureClass, String);

/// The first patterns of a declaration: a verdict has room for a few.
fn listed(paths: &[String]) -> String {
    const NAMED: usize = 3;
    let mut text = String::new();
    for path in paths.iter().take(NAMED) {
        if !text.is_empty() {
            text.push_str(" or ");
        }
        text.push('`');
        text.push_str(path);
        text.push('`');
    }
    if paths.len() > NAMED {
        text.push_str(&format!(" or {} more", paths.len() - NAMED));
    }
    text
}

/// The job failed when it made no such file or left something else in its place; whatever else kept one from being stored is
/// not its doing.
pub fn required_missing(decl: &Artifact, outcome: Outcome) -> Missing {
    let class = match outcome {
        Outcome::Absent | Outcome::Unfit => FailureClass::ArtifactMissing,
        _ => FailureClass::Publication,
    };
    let why = match outcome {
        Outcome::Absent => format!(
            "required artifact `{}` was not published: no file matches {}",
            decl.name,
            listed(&decl.paths)
        ),
        Outcome::Unfit => format!(
            "required artifact `{}` was not published: what the job left at {} must be readable regular files, not links, that nothing changes any more",
            decl.name,
            listed(&decl.paths)
        ),
        Outcome::QuotaExceeded => format!(
            "required artifact `{}` was refused at the tenant's storage limit; its record names the bytes stored, the threshold and the largest classes",
            decl.name
        ),
        _ => format!("required artifact `{}` was not published", decl.name),
    };
    (class, why)
}

/// One attempt's step-triggered publications. At most one uploads at a time — the controller admits one
/// publication per attempt — and each is joined before the attempt reports, so no upload outlives the workspace it
/// reads or the lease that fences it.
#[derive(Default)]
pub struct StepPublications {
    running: Option<std::thread::JoinHandle<(Outcome, Artifact)>>,
    /// The declarations whose step reached its end, by declaration index.
    started: u16,
    failure: Option<Missing>,
}

impl StepPublications {
    /// Starts `decl`'s publication now, on its own thread, so the steps after `step` run while it uploads. The
    /// workspace must already hold the files: a microVM's are pulled out before this is called.
    pub fn publish(
        &mut self,
        index: usize,
        decl: &Artifact,
        workspace: &Path,
        sink: &std::sync::Arc<dyn Sink>,
        attempt: AttemptId,
    ) {
        self.join();
        self.started |= 1 << index;
        let owned = decl.clone();
        let dir = workspace.to_path_buf();
        let moved = std::sync::Arc::clone(sink);
        let spawned = std::thread::Builder::new()
            .name(format!("sentinel-publish-{attempt}"))
            .spawn(move || {
                let outcome = capture(&dir, &owned, &*moved, attempt);
                (outcome, owned)
            });
        match spawned {
            Ok(handle) => self.running = Some(handle),
            // No thread: the publication still happens, on this one. The attempt pays for it, not the data.
            Err(_) => {
                let outcome = capture(workspace, decl, &**sink, attempt);
                self.record(decl, outcome);
            }
        }
    }

    /// Records `decl` as failed: its step completed, but the files could not be brought out of the sandbox.
    pub fn withhold(&mut self, index: usize, decl: &Artifact, sink: &dyn Sink, attempt: AttemptId) {
        self.join();
        self.started |= 1 << index;
        let outcome = withhold(decl, sink, attempt);
        self.record(decl, outcome);
    }

    /// Joins the publication still running and answers what the attempt must report: a required step-triggered
    /// artifact that failed to publish, or one whose step never reached its end. `passed` gates the second — a job
    /// already failing on a step is not failed again for the artifact that step never reached.
    pub fn settle(
        &mut self,
        declared: &[Artifact],
        steps: &[sentinel_pipeline::schema::Step],
        passed: bool,
    ) -> Option<Missing> {
        self.join();
        if passed {
            for (index, decl) in declared.iter().enumerate() {
                let Some(step) = decl.when.step() else {
                    continue;
                };
                if self.started & (1 << index) == 0 && decl.required {
                    let id = steps.get(usize::from(step)).map_or("", |s| s.id.as_str());
                    self.failure.get_or_insert_with(|| {
                        (
                            FailureClass::ArtifactMissing,
                            format!(
                                "required artifact `{}` was not published: step `{id}` did not complete",
                                decl.name
                            ),
                        )
                    });
                }
            }
        }
        self.failure.take()
    }

    fn join(&mut self) {
        let Some(handle) = self.running.take() else {
            return;
        };
        if let Ok((outcome, decl)) = handle.join() {
            self.record(&decl, outcome);
        }
    }

    fn record(&mut self, decl: &Artifact, outcome: Outcome) {
        if decl.required && outcome != Outcome::Published {
            self.failure
                .get_or_insert_with(|| required_missing(decl, outcome));
        }
    }
}

/// Whose doing it is that a file could not be found or opened.
fn blame(error: &HashFilesError) -> Outcome {
    match error {
        HashFilesError::Io(_)
        | HashFilesError::InvalidPattern(_)
        | HashFilesError::UnsupportedPlatform => Outcome::Failed,
        _ => Outcome::Unfit,
    }
}

/// Has exactly `len` bytes and proves the file did not grow: one byte of lookahead, as the send pass does.
fn hash_file(file: &mut std::fs::File, len: u64, buf: &mut [u8]) -> Result<[u8; 32], Outcome> {
    let mut hasher = blake3::Hasher::new();
    let mut left = len;
    while left > 0 {
        let take = left.min(buf.len() as u64) as usize;
        let read = match file.read(&mut buf[..take]) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(0) => return Err(Outcome::Unfit),
            Err(_) => return Err(Outcome::Failed),
            Ok(n) => n,
        };
        hasher.update(&buf[..read]);
        left -= read as u64;
    }
    let mut extra = [0u8; 1];
    loop {
        match file.read(&mut extra) {
            Ok(0) => return Ok(*hasher.finalize().as_bytes()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(_) => return Err(Outcome::Unfit),
            Err(_) => return Err(Outcome::Failed),
        }
    }
}

/// Publishes nothing for `decl` and says so: the workspace does not hold what the job left, so what it does hold
/// must not pass for the job's result.
pub fn withhold(decl: &Artifact, sink: &dyn Sink, attempt: AttemptId) -> Outcome {
    if sink.capable() {
        let _ = sink.absent(attempt, &decl.name, 1);
    }
    Outcome::Failed
}

/// Publishes `decl`, from its beginning again in the next session when one ends under it: a controller that restarts must not
/// cost a job that still holds its lease the result.
pub fn capture(workspace: &Path, decl: &Artifact, sink: &dyn Sink, attempt: AttemptId) -> Outcome {
    for _ in 0..=MAX_RESUMES {
        match publish(workspace, decl, sink, attempt) {
            Ok(outcome) => return outcome,
            Err(Interrupted) if sink.resume(attempt) => {}
            Err(Interrupted) => break,
        }
    }
    Outcome::Failed
}

fn publish(
    workspace: &Path,
    decl: &Artifact,
    sink: &dyn Sink,
    attempt: AttemptId,
) -> Result<Outcome, Interrupted> {
    use std::os::unix::fs::MetadataExt;

    if !sink.capable() {
        return Err(Interrupted);
    }
    let refuse = |outcome| {
        let _ = sink.absent(attempt, &decl.name, 1);
        Ok(outcome)
    };
    let patterns: Vec<&str> = decl.paths.iter().map(String::as_str).collect();
    let resolved = match sentinel_pipeline::hash_files::resolve_paths(
        workspace,
        &patterns,
        MAX_ARTIFACT_ENTRIES,
    ) {
        Ok(resolved) => resolved,
        Err(HashFilesError::NoMatch) => {
            return match sink.absent(attempt, &decl.name, 0) {
                ArtifactCode::Absent => Ok(Outcome::Absent),
                code => refused(code),
            };
        }
        Err(e) => return refuse(blame(&e)),
    };
    if let Some(code) = sink.begin(attempt, &decl.name) {
        return answered(code);
    }
    let mut buf = vec![0u8; MAX_ARTIFACT_CHUNK_BYTES];
    let mut offered: Vec<Offered> = Vec::with_capacity(resolved.paths.len());
    for path in &resolved.paths {
        // Pin under the resolved root first: a rename after resolve must not smuggle in a symlink.
        let (pinned, meta) = match resolved.pin(path) {
            Ok(pair) => pair,
            Err(e) => return refuse(blame(&e)),
        };
        if !meta.is_file() {
            return refuse(Outcome::Unfit);
        }
        let len = meta.len();
        let hashed = resolved
            .readable(&pinned)
            .map_err(|e| blame(&e))
            .and_then(|mut file| hash_file(&mut file, len, &mut buf));
        let digest = match hashed {
            Ok(digest) => digest,
            Err(outcome) => return refuse(outcome),
        };
        offered.push(Offered {
            path: path.clone(),
            digest,
            len,
            mode: meta.mode() & 0o777,
        });
    }
    // One batch is always sent, so an artifact with no entries still closes its offer and gets its answer.
    let batches = offered.len().div_ceil(MAX_ARTIFACT_OFFER_ENTRIES).max(1);
    for batch in 0..batches {
        let from = batch * MAX_ARTIFACT_OFFER_ENTRIES;
        let to = (from + MAX_ARTIFACT_OFFER_ENTRIES).min(offered.len());
        if !sink.offer(
            attempt,
            &decl.name,
            &offered[from..to],
            batch + 1 == batches,
        ) {
            return refused(sink.settle(attempt, &decl.name));
        }
    }
    // The answer arrives once, for the whole offer, and holds indexes in path order.
    let mut held = match sink.held(attempt, &decl.name) {
        Ok(held) => held,
        Err(code) => return refused(code),
    };
    held.sort_unstable();
    held.dedup();
    held.retain(|index| (*index as usize) < resolved.paths.len());
    for (index, path) in resolved.paths.iter().enumerate() {
        if held.binary_search(&(index as u32)).is_ok() {
            continue;
        }
        let (pinned, meta) = match resolved.pin(path) {
            Ok(pair) => pair,
            Err(e) => return refuse(blame(&e)),
        };
        if !meta.is_file() {
            return refuse(Outcome::Unfit);
        }
        let len = meta.len();
        let mode = meta.mode() & 0o777;
        if !sink.file(attempt, path, len, mode) {
            return refused(sink.settle(attempt, &decl.name));
        }
        let mut file = match resolved.readable(&pinned) {
            Ok(file) => file,
            Err(e) => return refuse(blame(&e)),
        };
        let mut left = len;
        let mut seq = 0u32;
        while left > 0 {
            let take = left.min(buf.len() as u64) as usize;
            let read = match file.read(&mut buf[..take]) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(0) => return refuse(Outcome::Unfit),
                Err(_) => return refuse(Outcome::Failed),
                Ok(n) => n,
            };
            if !sink.data(attempt, seq, &buf[..read]) {
                return refused(sink.settle(attempt, &decl.name));
            }
            seq += 1;
            left -= read as u64;
        }
        // One byte of lookahead: a file that grew mid-stream must not pass the length check.
        loop {
            let mut extra = [0u8; 1];
            match file.read(&mut extra) {
                Ok(0) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(_) => return refuse(Outcome::Unfit),
                Err(_) => return refuse(Outcome::Failed),
            }
        }
    }
    answered(sink.end(attempt, &decl.name))
}

/// The controller's word on a whole artifact. `Stored` can also answer the beginning: it was complete when the session that
/// should have said so ended.
fn answered(code: ArtifactCode) -> Result<Outcome, Interrupted> {
    match code {
        ArtifactCode::Stored => Ok(Outcome::Published),
        code => refused(code),
    }
}

/// Its word on one that was not sent to the end, so whatever it says, nothing was published.
fn refused(code: ArtifactCode) -> Result<Outcome, Interrupted> {
    match code {
        ArtifactCode::QuotaExceeded => Ok(Outcome::QuotaExceeded),
        // The files are not the ones offered, or one has a name no artifact may hold.
        ArtifactCode::Invalid => Ok(Outcome::Unfit),
        ArtifactCode::Interrupted => Err(Interrupted),
        _ => Ok(Outcome::Failed),
    }
}
