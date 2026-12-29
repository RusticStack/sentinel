//! The Markdown a job's steps wrote about themselves: read once after the last step, masked like the log, and published
//! as an artifact of its own. It never decides a verdict.

use std::{
    ffi::CString,
    fs::{self, File, Permissions},
    io,
    os::unix::fs::PermissionsExt,
    path::Path,
};

use sentinel_core::AttemptId;
use sentinel_pipeline::schema::Artifact;
use sentinel_protocol::{
    limits::{MAX_JOB_SUMMARY_BYTES, MAX_STEP_SUMMARY_BYTES},
    step_summary,
    summary::{StepOutcome, StepRecord},
};

use super::{Output, create_mounted_dir, output_exchange};
use crate::{
    Error, Result, artifacts,
    outputs::{Unread, Violation},
    podman::Mount,
    sandbox::Sandbox,
    workspace::outputs_beside,
};

const TOO_LARGE: &str =
    "*This summary is larger than the 256 KiB a step may write, so it was not kept.*";
const TOO_MUCH: &str =
    "*The summaries of this job are larger than the 512 KiB they may take together, so this one was not kept.*";
const NOT_A_FILE: &str = "*This summary is not a file that can be read, so it was not kept.*";
const _: () = assert!(MAX_STEP_SUMMARY_BYTES == 256 << 10 && MAX_JOB_SUMMARY_BYTES == 512 << 10);

/// The host's directory a container's steps write into. A microVM's agent makes one in the guest.
pub(super) struct SummaryDirectory(File);

impl SummaryDirectory {
    pub(super) fn create(workspace: &Path) -> Result<(Self, Mount)> {
        let base = outputs_beside(workspace);
        ensure_dir(&base)?;
        let path = base.join("summary");
        create_mounted_dir(&path)?;
        // A step may run as the image's own user, who owns nothing here.
        fs::set_permissions(&path, Permissions::from_mode(0o1777))?;
        let held = output_exchange::hold(&path)?;
        let mount = Mount {
            host: path,
            container: step_summary::MOUNT.into(),
            read_only: false,
            overlay: None,
        };
        Ok((Self(held), mount))
    }
}

/// The directory of an attempt's exchanges, which declared outputs may have made already.
fn ensure_dir(base: &Path) -> Result<()> {
    match create_mounted_dir(base) {
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

/// One step's masked text, under the name of its artifact entry.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Written {
    entry: String,
    text: String,
}

/// What the steps in `records` left. `directory` is absent for a microVM, whose files are asked for in one exchange.
pub(super) fn collect(
    sandbox: &Sandbox,
    directory: Option<&SummaryDirectory>,
    records: &[StepRecord],
    output: &dyn Output,
) -> Result<Vec<Written>> {
    let ran: Vec<&StepRecord> = records
        .iter()
        .filter(|record| !matches!(record.outcome, StepOutcome::NotRun | StepOutcome::Skipped))
        .collect();
    if ran.is_empty() {
        return Ok(Vec::new());
    }
    let left = match (directory, sandbox) {
        (Some(directory), _) => from_directory(directory, &ran)?,
        (None, Sandbox::Vm(vm)) => {
            let names = ran
                .iter()
                .map(|record| step_summary::file(record.index as usize))
                .collect();
            let mut files = vm.take_files(step_summary::MOUNT, names, MAX_STEP_SUMMARY_BYTES)?;
            ran.iter()
                .map(|record| {
                    let name = step_summary::file(record.index as usize);
                    files
                        .iter()
                        .position(|(file, _)| *file == name)
                        .map_or(Ok(Vec::new()), |at| files.swap_remove(at).1)
                })
                .collect()
        }
        (None, Sandbox::Container(_)) => return Ok(Vec::new()),
    };
    Ok(keep(&ran, left, output))
}

type Left = std::result::Result<Vec<u8>, Violation>;

fn from_directory(directory: &SummaryDirectory, ran: &[&StepRecord]) -> Result<Vec<Left>> {
    ran.iter()
        .map(|record| {
            let name = CString::new(step_summary::file(record.index as usize))
                .map_err(|_| Error::Runtime("summary name".into()))?;
            match output_exchange::read_left(&directory.0, &name, MAX_STEP_SUMMARY_BYTES) {
                Ok(bytes) => Ok(Ok(bytes)),
                Err(Unread::Violation(violation)) => Ok(Err(violation)),
                Err(Unread::Runtime(error)) => Err(error),
            }
        })
        .collect()
}

/// Masks the texts and holds them to their bounds. One that is not kept says so in its place.
fn keep(ran: &[&StepRecord], left: Vec<Left>, output: &dyn Output) -> Vec<Written> {
    let mut total = 0;
    let mut kept = Vec::new();
    for (record, left) in ran.iter().zip(left) {
        let text = match left {
            Ok(bytes) if bytes.trim_ascii().is_empty() => continue,
            // Masked whole, before anything is measured or cut: part of a secret would not be recognised.
            Ok(bytes) => output.redact(String::from_utf8_lossy_owned(bytes)),
            Err(Violation::FileTooLarge) => TOO_LARGE.to_owned(),
            Err(_) => NOT_A_FILE.to_owned(),
        };
        let text = if text.len() > MAX_STEP_SUMMARY_BYTES {
            TOO_LARGE.to_owned()
        } else if total + text.len() > MAX_JOB_SUMMARY_BYTES {
            TOO_MUCH.to_owned()
        } else {
            total += text.len();
            text
        };
        kept.push(Written {
            entry: step_summary::entry(record.index, &record.id),
            text,
        });
    }
    kept
}

/// Hands the texts to the controller. Nothing of the job runs any more, and it never saw this directory.
pub(super) fn publish(
    workspace: &Path,
    written: &[Written],
    sink: &dyn artifacts::Sink,
    attempt: AttemptId,
) -> Result<artifacts::Outcome> {
    let base = outputs_beside(workspace);
    ensure_dir(&base)?;
    let kept = base.join("kept");
    create_mounted_dir(&kept)?;
    for Written { entry, text } in written {
        fs::write(kept.join(entry), text)?;
    }
    Ok(artifacts::capture(
        &kept,
        &Artifact::step_summaries(),
        sink,
        attempt,
    ))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use sentinel_protocol::logs::Stream;

    use super::*;

    struct Masking;
    impl Output for Masking {
        fn write(&self, _: u32, _: Stream, _: &[u8]) {}
        fn complete(&self) -> bool {
            true
        }
        fn redact(&self, text: String) -> String {
            text.replace("hunter2hunter2", "***")
        }
        fn excerpt(&self, _: &[u8]) -> String {
            String::new()
        }
    }

    fn record(index: u32) -> StepRecord {
        StepRecord {
            index,
            id: format!("step{index}"),
            outcome: StepOutcome::Passed,
            duration_ns: None,
        }
    }

    #[test]
    fn what_a_step_left_in_its_place_is_masked_or_replaced_and_never_followed() {
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("attempt");
        let (directory, mount) = SummaryDirectory::create(&workspace).unwrap();
        fs::write(temp.path().join("host"), "of the host").unwrap();
        fs::write(mount.host.join("0.md"), "token hunter2hunter2 done").unwrap();
        symlink(temp.path().join("host"), mount.host.join("1.md")).unwrap();
        fs::write(
            mount.host.join("2.md"),
            vec![b'a'; MAX_STEP_SUMMARY_BYTES + 1],
        )
        .unwrap();
        fs::create_dir(mount.host.join("3.md")).unwrap();
        fs::write(mount.host.join("4.md"), "\n \n").unwrap();
        for full in ["6.md", "7.md", "8.md"] {
            fs::write(mount.host.join(full), vec![b'b'; 250 << 10]).unwrap();
        }
        let records: Vec<_> = (0..9).map(record).collect();
        let ran: Vec<_> = records.iter().collect();
        let left = from_directory(&directory, &ran).unwrap();
        let kept = keep(&ran, left, &Masking);
        let texts: Vec<(&str, &str)> = kept
            .iter()
            .map(|w| (w.entry.as_str(), &w.text[..w.text.len().min(120)]))
            .collect();
        let b = "b".repeat(120);
        assert_eq!(
            texts,
            [
                ("000-step0.md", "token *** done"),
                ("001-step1.md", NOT_A_FILE),
                ("002-step2.md", TOO_LARGE),
                ("003-step3.md", NOT_A_FILE),
                ("006-step6.md", b.as_str()),
                ("007-step7.md", b.as_str()),
                ("008-step8.md", TOO_MUCH),
            ]
        );
    }

    #[test]
    fn a_directory_the_job_replaced_is_still_the_one_that_was_made() {
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("attempt");
        let (directory, mount) = SummaryDirectory::create(&workspace).unwrap();
        fs::remove_dir(&mount.host).unwrap();
        let elsewhere = temp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("0.md"), "of the host").unwrap();
        symlink(&elsewhere, &mount.host).unwrap();
        let record = record(0);
        let left = from_directory(&directory, &[&record]).unwrap();
        assert!(keep(&[&record], left, &Masking).is_empty());
    }
}
