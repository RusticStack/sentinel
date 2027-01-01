//! The first process of every sandbox: it starts a job's steps for the worker and reports how they end.
//!
//! In a microVM it is the guest's `/init`. Boot: mount the job image (`/dev/vda`, read-only ext4) under a writable overlay
//! on the attempt's scratch disk (`/dev/vdb`), give it `/proc`, `/sys`, `/dev` and a `/tmp` sized to the scratch disk as a
//! container has, then serve the worker on vsock port [`agent::PORT`]. Steps run as the image's user, chrooted into that
//! overlay, each in its own session; the VM is the boundary. As PID 1 the agent reaps every orphan, and one reaper thread
//! reports a step's end so an orphan reap can never swallow it.
//!
//! In a container ([`container`]) the runtime has set everything up. Podman may start it once more, as the process that
//! keeps the network of a job with services ([`container::pause`]).
//!
//! In a Windows machine ([`windows`]) it is a service that listens on TCP and has each connection prove itself.
//! The worker reaches it through this program again ([`relay`]), which runs in the machine's network namespace on the host.
//!
//! [`agent::PORT`]: sentinel_protocol::agent::PORT

#[cfg(target_os = "linux")]
mod container;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", windows))]
mod pump;
#[cfg(target_os = "linux")]
mod relay;
#[cfg(any(target_os = "linux", windows))]
mod stream;
#[cfg(any(target_os = "linux", windows))]
mod touched;
#[cfg(windows)]
mod windows;

/// How a step that could not start ends: with the exit code a shell gives and a line that says why. The line holds paths
/// of the job's, so its length is bounded.
#[cfg(any(target_os = "linux", windows))]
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
    {
        let mut args = std::env::args().skip(1);
        if args.next().as_deref() == Some(sentinel_protocol::agent::RELAY_ARG) {
            relay::main(args);
        }
        if std::env::args()
            .skip(1)
            .eq(sentinel_protocol::agent::container_args())
        {
            container::main();
        }
        if std::env::args().skip(1).eq(["-P"]) {
            container::pause();
        }
        linux::main();
    }
    #[cfg(windows)]
    windows::main();
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        eprintln!("sentinel-agent runs only in a sandbox on Linux or Windows");
        std::process::exit(2);
    }
}
