//! Running `sentinel server` and `sentinel worker` as services.
//!
//! A role starts in two steps. The first reads and checks everything the role needs and changes nothing, so that a
//! mistake costs nothing; `--check` is that step alone. The second starts its parts, and from then on the
//! [`supervisor`] decides when the process ends.

mod config;
#[cfg(feature = "server")]
mod lanes;
#[cfg(feature = "server")]
mod maintenance;
#[cfg(feature = "server")]
mod server;
mod supervisor;
#[cfg(feature = "server")]
mod updates;
#[cfg(feature = "worker")]
mod worker;

use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

#[cfg(feature = "server")]
use sentinel_core::UnixMillis;
use sentinel_core::service_log::ServiceLog;

use crate::cli::ServiceArgs;
use config::Common;
use sentinel::diagnostics::Diagnostics;
use supervisor::Supervisor;

#[cfg(feature = "server")]
pub use updates::installed;
#[cfg(feature = "worker")]
pub use worker::CONNECTED;

pub struct Error {
    pub code: u8,
    pub message: String,
    /// The log has it already.
    pub reported: bool,
}

impl Error {
    fn config(message: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: message.into(),
            reported: false,
        }
    }

    fn runtime(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
            reported: false,
        }
    }
}

#[cfg(feature = "server")]
pub fn server(args: &ServiceArgs) -> Result<(), Error> {
    let config = config::server(args)?;
    if args.check {
        let checked = server::check(config)?;
        checked
            .common()
            .announce_valid("server", &checked.describe());
        return Ok(());
    }
    let common = config.common.clone();
    let log = Arc::new(ServiceLog::new(UnixMillis::now()));
    process("server", &common, Some(Arc::clone(&log)), |supervisor| {
        server::run(server::check(config)?, supervisor, log)
    })
}

#[cfg(feature = "worker")]
pub fn worker(args: &ServiceArgs) -> Result<(), Error> {
    let config = config::worker(args)?;
    if args.check {
        config
            .common
            .announce_valid("worker", &worker::describe(&config)?);
        return Ok(());
    }
    let common = config.common.clone();
    process("worker", &common, None, |supervisor| {
        worker::run(&config, supervisor)
    })
}

/// Builds or changes an image for this worker's Windows jobs, as the worker's account.
#[cfg(feature = "worker")]
pub fn windows_image(
    args: &crate::cli::WindowsImageArgs,
    interrupted: &std::sync::atomic::AtomicBool,
) -> Result<(), Error> {
    let config = config::worker(&ServiceArgs {
        config: Some(args.config.clone()),
        data_dir: None,
        check: false,
        log_format: None,
        log_level: None,
    })?;
    worker::windows_image(&config, args, interrupted)
}

/// What both roles are as a process: a log, a supervisor and a data directory, and an end that says how it went.
fn process(
    role: &'static str,
    common: &Common,
    kept: Option<Arc<ServiceLog>>,
    run: impl FnOnce(&Supervisor) -> Result<(), Error>,
) -> Result<(), Error> {
    keep_memory_out_of_dumps();
    let started = Instant::now();
    let mut diagnostics = Diagnostics::stderr(common.log_format, common.log_level, kept)
        .map_err(|error| Error::runtime(format!("cannot initialize diagnostics: {error}")))?;
    tracing::dispatcher::set_global_default(diagnostics.dispatch().clone())
        .map_err(|error| Error::runtime(format!("cannot initialize diagnostics: {error}")))?;
    tracing::info!(
        event = "service_starting",
        role,
        version = env!("CARGO_PKG_VERSION"),
        data_dir = %common.data_dir.display(),
    );
    let mut result = Supervisor::install(role, started).and_then(|supervisor| {
        create_data_dir(&common.data_dir, role)
            .map_err(|error| Error::runtime(format!("cannot initialize data_dir: {error}")))?;
        run(&supervisor)
    });
    if let Err(error) = &result {
        tracing::error!(event = "service_failed", role, error = %error.message);
    }
    let loss = diagnostics.losses();
    if loss.full + loss.oversized + loss.closed + loss.io_errors > 0 {
        tracing::warn!(
            event = "diagnostic_loss",
            queue_full = loss.full,
            oversized = loss.oversized,
            closed = loss.closed,
            io_errors = loss.io_errors
        );
    }
    tracing::info!(event = "service_stopped", role, "{role} stopped");
    diagnostics.shutdown(Duration::from_millis(500));
    if let Err(error) = &mut result {
        error.reported = true;
    }
    result
}

fn keep_memory_out_of_dumps() {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain syscalls on this process with a valid, owned argument;
    // lowering a limit and clearing the dumpable flag need no privilege.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

fn create_data_dir(path: &Path, role: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    // The executor of a worker closes it itself, or refuses to start.
    if role != "worker" && fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        tracing::warn!(
            event = "data_dir_permissive",
            "the data directory is open to other accounts; restrict it to its owner (chmod 700)"
        );
    }
    Ok(())
}

fn identity(data_dir: &Path, stem: &str) -> Result<sentinel_link::identity::Identity, Error> {
    let (cert, key) = (
        data_dir.join(format!("{stem}.crt")),
        data_dir.join(format!("{stem}.key")),
    );
    use sentinel_link::identity::Origin;
    let (identity, origin) = sentinel_link::identity::Identity::load_or_generate(stem, &cert, &key)
        .map_err(|error| Error::runtime(format!("cannot load {stem} identity: {error}")))?;
    match origin {
        Origin::Loaded => {}
        Origin::Generated => tracing::info!(
            event = "identity_generated",
            stem,
            "{stem} identity generated"
        ),
        Origin::Recovered => tracing::warn!(
            event = "identity_recovered",
            stem,
            "a {stem} private key was found without its certificate, so a new identity was generated; enroll its new fingerprint"
        ),
    }
    Ok(identity)
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod hardening_tests {
    #[test]
    fn a_service_process_keeps_its_memory_out_of_dumps() {
        // SAFETY: the child only makes raw syscalls (setrlimit, prctl,
        // getrlimit) and `_exit`s; nothing that could need a lock another
        // thread held at fork.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            super::keep_memory_out_of_dumps();
            let mut limit = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            // SAFETY: as above; `limit` is a valid out-pointer.
            let ok = unsafe {
                libc::getrlimit(libc::RLIMIT_CORE, &mut limit) == 0
                    && limit.rlim_cur == 0
                    && limit.rlim_max == 0
                    && libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) == 0
            };
            // SAFETY: ends the forked child without running the parent's
            // destructors or atexit handlers.
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    }
}
