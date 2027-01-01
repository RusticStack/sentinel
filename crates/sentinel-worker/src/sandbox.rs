//! Where an attempt's steps run: a rootless container or a microVM, behind the calls the attempt makes.

use std::{
    io,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use sentinel_core::AttemptId;
use sentinel_pipeline::run::StepCommand;
use sentinel_protocol::agent::Tools;

use crate::{
    Result, microvm,
    podman::{self, Container, Exit, Footprint, Store, Terminated},
    process,
};

/// The caches of a job that are stored: directories of its workspace, and host directories of its writable mounts.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Caches {
    pub views: Vec<String>,
    pub mounts: Vec<PathBuf>,
}

/// What came of copying caches out of a microVM, in their order.
#[derive(Debug, PartialEq, Eq)]
pub struct Brought {
    /// How many are there whole.
    pub whole: usize,
    /// Why the one after them did not come. Those behind it were not tried.
    pub stopped: Option<NotCopied>,
}

/// Why a cache did not come out of a microVM. In words of ours only: the error can quote the guest, and it is said where
/// nothing redacts. A number is the system's error number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCopied {
    Late,
    Canceled,
    /// The worker's disk is full.
    NoSpace,
    /// The guest streamed more than fits on its disk.
    TooLarge,
    /// The guest could not read what is to be copied.
    Unread(Option<i32>),
    /// The worker could not make this kind of entry.
    Refused(&'static str, io::ErrorKind),
    /// What the guest sent is no archive.
    Garbled,
    /// The machine, or the agent in it, is gone.
    Lost,
    /// A sealed cache that the job was shown is not what it was.
    Changed,
    /// One before it did not come.
    Behind,
}

impl NotCopied {
    /// For the job's record.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Late => "too_slow",
            Self::Canceled => "canceled",
            Self::NoSpace => "no_space",
            Self::TooLarge => "too_large",
            Self::Unread(_) => "unreadable",
            Self::Refused(..) => "not_copied",
            Self::Garbled | Self::Lost => "vm_lost",
            Self::Changed => "cache_changed",
            Self::Behind => "behind_another",
        }
    }
}

impl std::fmt::Display for NotCopied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not copied out of the microVM: ")?;
        let number = match self {
            Self::Late => return f.write_str("it took too long"),
            Self::Canceled => return f.write_str("canceled"),
            Self::NoSpace => return f.write_str("the worker's disk is full"),
            Self::TooLarge => return f.write_str("it is larger than the job's disk"),
            Self::Garbled => return f.write_str("what the microVM sent cannot be read"),
            Self::Lost => return f.write_str("the microVM stopped answering"),
            Self::Changed => return f.write_str("a cache changed on the worker"),
            Self::Behind => return f.write_str("another cache before it failed"),
            Self::Unread(number) => {
                f.write_str("the microVM could not read it")?;
                number
            }
            Self::Refused(entry, kind) => {
                return write!(f, "the worker could not make {entry} ({kind})");
            }
        };
        match number {
            Some(number) => write!(f, " (os error {number})"),
            None => Ok(()),
        }
    }
}

#[derive(Debug)]
pub enum Sandbox {
    Container(Box<Container>),
    Vm(Box<microvm::Vm>),
}

impl Sandbox {
    pub fn exec_streaming(
        &self,
        step: &StepCommand,
        extra: &[(String, String)],
        tools: &Tools,
        sink: Option<process::Sink>,
    ) -> Result<Exit> {
        match self {
            Sandbox::Container(c) => c.exec_streaming(step, extra, tools, sink),
            Sandbox::Vm(vm) => vm.exec_streaming(step, extra, tools, sink),
        }
    }

    pub fn exec(&self, step: &StepCommand, extra: &[(String, String)]) -> Result<Exit> {
        self.exec_streaming(step, extra, &Tools::default(), None)
    }

    /// Why the virtual machine around the steps is gone, when neither they nor this worker ended it.
    pub fn lost(&self) -> Option<&'static str> {
        match self {
            Sandbox::Container(_) => None,
            Sandbox::Vm(vm) => vm.lost(),
        }
    }

    pub fn oom_kills(&self) -> Result<u64> {
        match self {
            Sandbox::Container(c) => c.oom_kills(),
            Sandbox::Vm(vm) => vm.oom_kills(),
        }
    }

    pub fn clear_strays(&self) -> Result<usize> {
        match self {
            Sandbox::Container(c) => c.clear_strays(),
            Sandbox::Vm(vm) => vm.clear_strays(),
        }
    }

    /// Makes what the verdict needs current on the host: a container shares the host's directories already; a VM
    /// ends the job's processes, copies the artifact paths and answers whether all those processes have ended.
    pub fn sync_out(&self, workspace: &Path, artifact_paths: &[String]) -> Result<bool> {
        match self {
            Sandbox::Container(_) => Ok(true),
            Sandbox::Vm(vm) => vm.sync_out(workspace, artifact_paths),
        }
    }

    /// Whether the sealed caches the job was shown are still what they were. A container is shown the files themselves.
    pub fn caches_are_sound(&self) -> bool {
        match self {
            Sandbox::Container(_) => true,
            Sandbox::Vm(vm) => vm.caches_are_sound(),
        }
    }

    /// Whether `caches` are still in the sandbox alone after [`Sandbox::sync_out`], so that it has to stay up for
    /// [`Sandbox::bring_caches`].
    pub fn keeps(&self, caches: &Caches) -> bool {
        matches!(self, Sandbox::Vm(_)) && *caches != Caches::default()
    }

    /// Hands `each` what the job wrote in its copy of the workspace, as [`microvm::Vm::touched_sources`] does; `None` for a
    /// container, which has the workspace itself.
    pub fn touched_sources(&self, each: &mut dyn FnMut(&[u8])) -> Option<Result<()>> {
        match self {
            Sandbox::Container(_) => None,
            Sandbox::Vm(vm) => Some(vm.touched_sources(each)),
        }
    }

    /// What the sandbox still does leaves the processor to running jobs from here on.
    pub fn yield_cpu(&self) {
        match self {
            Sandbox::Container(_) => {}
            Sandbox::Vm(vm) => vm.yield_cpu(),
        }
    }

    /// Copies `caches` to the host, one after the other until one fails or `until` has come, which can take minutes.
    pub fn bring_caches(
        &self,
        workspace: &Path,
        caches: &[Caches],
        cancel: &AtomicBool,
        until: Instant,
    ) -> Brought {
        match self {
            Sandbox::Container(_) => Brought {
                whole: caches.len(),
                stopped: None,
            },
            Sandbox::Vm(vm) => vm.bring_caches(workspace, caches, cancel, until),
        }
    }

    /// Puts directories of the host (a step's secret files and environment file) into the guest at their
    /// container paths; a container has them bind-mounted already.
    pub fn deliver_secrets(&self, dirs: &[(&Path, &str)]) -> Result<()> {
        match self {
            Sandbox::Container(_) => Ok(()),
            Sandbox::Vm(vm) => vm.deliver_secrets(dirs),
        }
    }

    /// Takes what [`Sandbox::deliver_secrets`] put into the guest out of it again.
    pub fn retract_secrets(&self) -> Result<()> {
        match self {
            Sandbox::Container(_) => Ok(()),
            Sandbox::Vm(vm) => vm.retract_secrets(),
        }
    }

    /// Brings the workspace files matching `patterns` current on the host (a VM's workspace is a copy; a
    /// container shares the host's directory already): what a step `if:` reads after earlier steps ran.
    pub fn pull_workspace(&self, workspace: &Path, patterns: &[&str]) -> Result<()> {
        match self {
            Sandbox::Container(_) => Ok(()),
            Sandbox::Vm(vm) => vm.pull_workspace(workspace, patterns),
        }
    }

    /// Ends every process of the job at once. What they left stays readable on the host; [`Sandbox::destroy`]
    /// removes the sandbox itself, which takes far longer.
    pub fn halt(&self) -> Result<()> {
        match self {
            Sandbox::Container(c) => c.halt(),
            // A guest ends with its machine.
            Sandbox::Vm(vm) => vm.halt(),
        }
    }

    pub fn destroy(self) -> Result<()> {
        self.remove()
    }

    /// The same for a caller that tries again after an error.
    pub(crate) fn remove(&self) -> Result<()> {
        match self {
            // The verdict stands and nothing of the job runs any more.
            Sandbox::Container(c) => c.remove_known(crate::podman::PATIENT_REMOVE_TIMEOUT),
            Sandbox::Vm(vm) => vm.remove(),
        }
    }

    /// What of a container takes memory, for who has to end it without this handle.
    pub(crate) fn footprint(&self) -> Option<&Footprint> {
        match self {
            Sandbox::Container(c) => c.footprint(),
            Sandbox::Vm(_) => None,
        }
    }

    /// Ends what still runs, the services of the job too, and answers whether nothing takes memory any more. What is
    /// not known counts as taken.
    pub(crate) fn spent(&self) -> bool {
        match self {
            Sandbox::Container(c) => c.footprint().is_some_and(Footprint::spent),
            Sandbox::Vm(vm) => vm.halt().is_ok(),
        }
    }

    /// Watches the attempt's workspace, its job `/tmp` and what it changes in its system together against `limit` bytes
    /// while its steps run, when the sandbox has no size bound of its own. Rootless Podman can bound none of them, so the
    /// guard measures them ([`crate::quota`]); a Linux microVM's disk is a scratch image of exactly the declared size.
    pub fn guard_storage(&self, workspace: &Path, limit: u64) -> Option<crate::quota::Guard> {
        self.guard_storage_with(workspace, limit, None)
    }

    /// The same guard, also measuring the directory of the steps' outputs and summaries: it is on the host's disk
    /// beside the workspace, so it is charged to the same declared disk.
    pub(crate) fn guard_storage_with(
        &self,
        workspace: &Path,
        limit: u64,
        outputs: Option<std::path::PathBuf>,
    ) -> Option<crate::quota::Guard> {
        match self {
            Sandbox::Container(c) => {
                let paths = self.storage(workspace, outputs);
                Some(crate::quota::Guard::start(paths, limit, c.stopper()))
            }
            Sandbox::Vm(vm) => vm.guard_storage(limit),
        }
    }

    pub fn is_windows(&self) -> bool {
        matches!(self, Sandbox::Vm(vm) if vm.is_windows())
    }

    /// The directories on the worker's disk that a container's steps write to.
    pub(crate) fn storage(
        &self,
        workspace: &Path,
        outputs: Option<std::path::PathBuf>,
    ) -> Vec<std::path::PathBuf> {
        let mut paths = vec![
            workspace.to_path_buf(),
            crate::workspace::tmp_beside(workspace),
        ];
        paths.extend(outputs);
        if let Sandbox::Container(container) = self {
            paths.extend(container.layer().map(Path::to_owned));
        }
        paths
    }

    pub fn attempt(&self) -> AttemptId {
        match self {
            Sandbox::Container(c) => c.attempt(),
            Sandbox::Vm(vm) => vm.attempt(),
        }
    }
}

/// [`Sandbox::spent`] by attempt, from another thread.
pub(crate) fn spent(root: &Path, attempt: AttemptId, footprint: Option<&Footprint>) -> bool {
    if microvm::exists(root, attempt) {
        microvm::stop_named(root, attempt).is_ok()
    } else {
        footprint.is_some_and(Footprint::spent)
    }
}

/// A cancel by attempt, from another thread: the VM if one exists for it, else the container.
pub fn terminate(
    root: &Path,
    attempt: AttemptId,
    store: &Store,
    grace: Duration,
) -> Result<Terminated> {
    if microvm::exists(root, attempt) {
        microvm::terminate_named(root, attempt, grace)
    } else {
        podman::terminate_named(&format!("sentinel-{attempt}"), store, grace)
    }
}

/// Removes an attempt's sandbox by name. Podman gets its time, because its removals wait for each other.
/// With `pod`, its services go too.
pub fn remove(root: &Path, attempt: AttemptId, store: &Store, pod: bool) -> Result<()> {
    if microvm::exists(root, attempt) {
        microvm::remove_named(root, attempt)
    } else if pod {
        podman::remove_pod(&podman::pod_name(attempt), store)
    } else {
        let name = format!("sentinel-{attempt}");
        podman::remove_named_within(&name, store, podman::PATIENT_REMOVE_TIMEOUT)
    }
}
