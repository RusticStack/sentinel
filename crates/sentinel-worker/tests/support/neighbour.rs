//! A machine on two private networks beside a sandbox, without touching the host: another container, joined to the
//! sandbox's network namespace by a pair of virtual interfaces. Both networks answer; the sandbox's rules decide.

use std::{path::Path, process::Command, sync::Arc, time::Duration};

use sentinel_core::{AttemptId, WorkerId};
use sentinel_pipeline::run::StepCommand;
use sentinel_worker::podman::{Container, Limits, Network, Store};

/// The network a test names to the operator's grant, and the neighbour's address in it.
pub const NAMED: &str = "10.77.0.0/24";
pub const IN_NAMED: &str = "10.77.0.2";
/// Its address in a network nobody named.
pub const IN_OTHER: &str = "10.78.0.2";
pub const PORT: u16 = 8080;

/// By its name, to remove it.
pub struct Neighbour(String);

impl Neighbour {
    /// Joins a listening container of `image` to the network namespace of `pid`.
    pub fn of(root: &Path, image: &str, pid: u32) -> Neighbour {
        let attempt = AttemptId::new();
        let workspace = sentinel_worker::workspace::Workspace::create(root, attempt).unwrap();
        let container = Container::start(
            root,
            WorkerId::new(),
            attempt,
            image,
            Limits {
                cpu_millis: 500,
                memory_bytes: 64 << 20,
                pids: 32,
                disk_bytes: 0,
                lifetime_secs: 0,
            },
            workspace.path(),
            &[],
            &Store::Shared,
            Network::None,
        )
        .unwrap();
        let container = Arc::new(container);
        let its_pid = pid_of(container.name());
        let script = r#"
            sandbox=$1 neighbour=$2
            PATH=$PATH:/usr/sbin:/sbin
            nsenter --net=/proc/$sandbox/ns/net ip link add beside type veth peer name beside netns "$neighbour"
            nsenter --net=/proc/$sandbox/ns/net ip addr add 10.77.0.1/24 dev beside
            nsenter --net=/proc/$sandbox/ns/net ip addr add 10.78.0.1/24 dev beside
            nsenter --net=/proc/$sandbox/ns/net ip link set beside up
            nsenter --net=/proc/$neighbour/ns/net ip addr add 10.77.0.2/24 dev beside
            nsenter --net=/proc/$neighbour/ns/net ip addr add 10.78.0.2/24 dev beside
            nsenter --net=/proc/$neighbour/ns/net ip link set beside up
        "#;
        let joined = Command::new("podman")
            .args(["unshare", "sh", "-euc", script, "join"])
            .args([pid.to_string(), its_pid.to_string()])
            .output()
            .unwrap();
        assert!(
            joined.status.success(),
            "{}",
            String::from_utf8_lossy(&joined.stderr)
        );
        let serving = Arc::clone(&container);
        std::thread::spawn(move || {
            let step = StepCommand {
                argv: ["httpd", "-f", "-p", &PORT.to_string(), "-h", "/tmp"]
                    .map(str::to_owned)
                    .into(),
                env: Vec::new(),
                values: Vec::new(),
                secrets: Vec::new(),
                secret_files: Vec::new(),
                script: None,
                workdir: None,
                timeout_secs: 600,
            };
            // Ends with the container.
            let _ = serving.exec(&step, &[]);
        });
        std::thread::sleep(Duration::from_millis(500));
        Neighbour(container.name().to_owned())
    }
}

impl Drop for Neighbour {
    fn drop(&mut self) {
        let _ = Command::new("podman")
            .args(["rm", "--force", "--time", "0", "--", &self.0])
            .output();
    }
}

/// The first process of a container.
pub fn pid_of(name: &str) -> u32 {
    let out = Command::new("podman")
        .args(["inspect", "--format", "{{.State.Pid}}", "--", name])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}
