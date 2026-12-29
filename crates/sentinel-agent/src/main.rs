//! The first process of every sandbox: it starts a job's steps for the worker and reports how they end.
//!
//! In a microVM it is the guest's `/init`. Boot: mount the job image (`/dev/vda`, read-only ext4) under a writable overlay
//! on the attempt's scratch disk (`/dev/vdb`), give it `/proc`, `/sys`, `/dev` and a `/tmp` sized to the scratch disk as a
//! container has, then serve the worker on vsock port [`agent::PORT`]. Steps run as root chrooted into that overlay, each in
//! its own session; the VM is the boundary. As PID 1 the agent reaps every orphan, and one reaper thread reports a step's
//! end so an orphan reap can never swallow it.
//!
//! In a container ([`container`]) the runtime has set everything up. Podman may start it once more, as the process that
//! keeps the network of a job with services ([`container::pause`]).
//!
//! [`agent::PORT`]: sentinel_protocol::agent::PORT

#[cfg(target_os = "linux")]
mod container;
#[cfg(target_os = "linux")]
mod linux;

/// How a step that could not start ends: with the exit code a shell gives and a line that says why. The line holds paths
/// of the job's, so its length is bounded.
#[cfg(target_os = "linux")]
fn not_started(error: &std::io::Error) -> (i32, String) {
    const MAX_REASON_CHARS: usize = 500;
    let code = match error.kind() {
        std::io::ErrorKind::NotFound => 127,
        _ => 126,
    };
    let why: String = error.to_string().chars().take(MAX_REASON_CHARS).collect();
    (code, format!("sentinel: the step could not start: {why}\n"))
}

fn main() {
    #[cfg(target_os = "linux")]
    if std::env::args()
        .skip(1)
        .eq(sentinel_protocol::agent::container_args())
    {
        container::main();
    } else if std::env::args().skip(1).eq(["-P"]) {
        container::pause();
    } else {
        linux::main();
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("sentinel-agent runs only as the first process of a Linux sandbox");
        std::process::exit(2);
    }
}
