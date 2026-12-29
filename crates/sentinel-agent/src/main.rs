//! The first process of every sandbox: it starts a job's steps for the worker and reports how they end.
//!
//! In a microVM it is the guest's `/init`. Boot: mount the job image (`/dev/vda`, read-only ext4) under a writable overlay
//! on the attempt's scratch disk (`/dev/vdb`), give it `/proc`, `/sys`, `/dev` and a `/tmp` sized to the scratch disk as a
//! container has, then serve the worker on vsock port [`agent::PORT`]. Steps run as root chrooted into that overlay, each in
//! its own session; the VM is the boundary. As PID 1 the agent reaps every orphan, and one reaper thread reports a step's
//! end so an orphan reap can never swallow it.
//!
//! In a container ([`container`]) the runtime has set everything up.
//!
//! [`agent::PORT`]: sentinel_protocol::agent::PORT

#[cfg(target_os = "linux")]
mod container;
#[cfg(target_os = "linux")]
mod linux;

fn main() {
    #[cfg(target_os = "linux")]
    if std::env::args()
        .skip(1)
        .eq(sentinel_protocol::agent::container_args())
    {
        container::main();
    } else {
        linux::main();
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("sentinel-agent runs only as the first process of a Linux sandbox");
        std::process::exit(2);
    }
}
