//! The network of a microVM job.
//!
//! A job has no network unless the worker's operator sets `job_network = "egress"`, as for containers. Then
//! the VM gets one virtio-net interface backed by a tap device, all of it inside the VM's own network
//! namespace (created rootless by `podman unshare` + `unshare --mount --net`, so no host interface, bridge or rule is
//! touched and the tap goes away with the VM):
//!
//! ```text
//! guest eth0 10.211.0.2 --- vmtap 10.211.0.1 [ netns: nftables forward + masquerade ] --- pasta tap --- host
//! ```
//!
//! `pasta` (the same helper `--network pasta:--no-map-gw` uses for containers) is attached to the namespace
//! from outside and forwards the namespace's outbound connections through the worker account's sockets. The
//! namespace's nftables rules ([`Policy::guest_rules`]) refuse the guest what [`Policy::container_rules`] refuse a
//! container: the host's own addresses, loopback, link-local and metadata addresses, private networks the operator
//! did not name, and the controller's link endpoint. Neither can speak IPv6, and a guest cannot reach the namespace
//! itself.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fmt::Write as _,
    fs, io,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use sentinel_link::address::Dialed;

/// The tap device inside the VM's network namespace.
pub const TAP: &str = "vmtap";
/// The namespace's side of the tap: the guest's gateway.
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 211, 0, 1);
/// The guest's address. The same in every VM: each VM has a network namespace of its own.
pub const GUEST: Ipv4Addr = Ipv4Addr::new(10, 211, 0, 2);
pub const PREFIX: u8 = 30;
/// The resolver address the guest is given. `pasta --dns-forward` answers it with the host's resolver, so the
/// guest needs no route to the host's resolver address itself. TEST-NET-1 never names a real host.
pub const DNS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
pub const GUEST_MAC: &str = "06:00:0a:d3:00:02";

/// What a sandbox granted egress may never reach, whatever the operator grants: the unspecified, loopback,
/// link-local (which holds the cloud metadata endpoints 169.254.169.254 and 169.254.170.2), Alibaba Cloud's
/// metadata address, the IETF protocol block (192.0.0.192 is a metadata address on some clouds), the networks for
/// measurements and examples, which only a local network can answer for, multicast, reserved and broadcast ranges.
/// The third network for examples, 192.0.2.0/24, holds [`DNS`], which a container asks through the same rules.
const ALWAYS_DENIED: [Net; 10] = [
    Net(Ipv4Addr::new(0, 0, 0, 0), 8),
    Net(Ipv4Addr::new(127, 0, 0, 0), 8),
    Net(Ipv4Addr::new(169, 254, 0, 0), 16),
    Net(Ipv4Addr::new(100, 100, 100, 200), 32),
    Net(Ipv4Addr::new(192, 0, 0, 0), 24),
    Net(Ipv4Addr::new(198, 18, 0, 0), 15),
    Net(Ipv4Addr::new(198, 51, 100, 0), 24),
    Net(Ipv4Addr::new(203, 0, 113, 0), 24),
    Net(Ipv4Addr::new(224, 0, 0, 0), 4),
    Net(Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// Private networks, which hold what nobody meant to show to a job: the machines beside the worker, and the databases in
/// the container networks of the worker itself. Closed but for what the operator names ([`Guard::private`]).
const PRIVATE: [Net; 4] = [
    Net(Ipv4Addr::new(10, 0, 0, 0), 8),
    Net(Ipv4Addr::new(100, 64, 0, 0), 10),
    Net(Ipv4Addr::new(172, 16, 0, 0), 12),
    Net(Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// How many private networks an operator can name.
pub const MAX_PRIVATE: usize = 16;

/// An IPv4 network, by its first address and the length of its prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Net(Ipv4Addr, u8);

impl Net {
    /// A private network as an operator writes it: `10.20.0.0/16`. `None` for anything that is not the whole of a
    /// network inside a private range.
    pub fn private(text: &str) -> Option<Net> {
        let (addr, prefix) = text.split_once('/')?;
        let net = Net(
            addr.parse().ok()?,
            prefix.parse().ok().filter(|p| *p <= 32)?,
        );
        let whole = u32::from(net.0) & !mask(net.1) == 0;
        (whole && PRIVATE.iter().any(|range| range.holds(net))).then_some(net)
    }

    fn holds(self, other: Net) -> bool {
        self.1 <= other.1 && u32::from(self.0) == u32::from(other.0) & mask(self.1)
    }
}

/// `nets` without those that another one holds, because an nftables set refuses overlapping intervals.
fn disjoint(nets: impl IntoIterator<Item = Net>) -> BTreeSet<Net> {
    let mut nets: BTreeSet<Net> = nets.into_iter().collect();
    let all: Vec<Net> = nets.iter().copied().collect();
    nets.retain(|net| !all.iter().any(|other| other != net && other.holds(*net)));
    nets
}

/// The tap's own network: the guest shares it with nothing, and it is refused inside that VM only.
const VM_NET: Net = Net(Ipv4Addr::new(10, 211, 0, 0), 30);

/// What the operator's grant leaves closed or opens, beyond the built-in refusals.
#[derive(Clone, Debug, Default)]
pub struct Guard {
    /// Where the worker found the controller when it last dialled. The IPv4 addresses are refused by address and
    /// port; an IPv6 one needs no rule because no sandbox has IPv6.
    pub link: Dialed,
    /// The private networks jobs may reach. They never open an address of the host itself.
    pub private: Arc<[Net]>,
}

/// What of the guest's the namespace itself takes. Nothing the guest begins is among it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answers {
    None,
    /// Those of the agent, which the worker reaches over this network and not over vsock.
    Agent,
    All,
}

/// The destinations a sandbox granted egress is refused, as nftables rules for its own network namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    nets: BTreeSet<Net>,
    private: BTreeSet<Net>,
    endpoints: BTreeSet<(Ipv4Addr, u16)>,
    answers: Answers,
    /// Whether the guest gets out at all.
    egress: bool,
}

impl Policy {
    /// The built-in refusals, every address the host itself holds (a sandbox reaching one would reach a service of the
    /// host through the worker account's sockets) and what `guard` says.
    pub fn new(host_addresses: &[Ipv4Addr], guard: &Guard) -> Policy {
        let host = host_addresses.iter().map(|addr| Net(*addr, 32));
        Policy {
            nets: disjoint(ALWAYS_DENIED.into_iter().chain(host)),
            private: disjoint(guard.private.iter().copied()),
            endpoints: guard
                .link
                .get()
                .into_iter()
                .filter_map(|endpoint| match endpoint {
                    SocketAddr::V4(v4) => Some((*v4.ip(), v4.port())),
                    SocketAddr::V6(_) => None,
                })
                .collect(),
            answers: Answers::None,
            egress: true,
        }
    }

    /// Lets the answers of the guest's agent in, and still nothing that the guest begins.
    pub fn with_agent(self) -> Policy {
        Policy {
            answers: Answers::Agent,
            ..self
        }
    }

    /// A network that leads nowhere: for a guest without egress whose agent is on it.
    pub fn without_egress(self) -> Policy {
        Policy {
            egress: false,
            ..self
        }
    }

    /// The sets the refusals name.
    fn sets(&self, out: &mut String) {
        let mut set = |name: &str, kind: &str, elements: &mut dyn Iterator<Item = String>| {
            let _ = writeln!(out, "\tset {name} {{\n\t\ttype {kind}");
            if !kind.contains(" . ") {
                let _ = writeln!(out, "\t\tflags interval");
            }
            let elements = elements.collect::<Vec<_>>().join(", ");
            // nft takes a set without the line, and none with an empty one.
            if !elements.is_empty() {
                let _ = writeln!(out, "\t\telements = {{ {elements} }}");
            }
            let _ = writeln!(out, "\t}}");
        };
        let net = |net: &Net| format!("{}/{}", net.0, net.1);
        set("denied_nets", "ipv4_addr", &mut self.nets.iter().map(net));
        set("private_nets", "ipv4_addr", &mut PRIVATE.iter().map(net));
        set(
            "granted_nets",
            "ipv4_addr",
            &mut self.private.iter().map(net),
        );
        set(
            "denied_endpoints",
            "ipv4_addr . inet_service",
            &mut self
                .endpoints
                .iter()
                .map(|(addr, port)| format!("{addr} . {port}")),
        );
    }

    /// The refusals of traffic that `from` matches.
    fn refusals(out: &mut String, from: &str) {
        for refused in [
            "ip daddr @denied_nets",
            "ip daddr @private_nets ip daddr != @granted_nets",
            "ip daddr . th dport @denied_endpoints",
        ] {
            let _ = writeln!(out, "\t\t{from} {refused} drop");
        }
    }

    /// The script a container's namespace loads before anything of the job runs in it. The container's own sockets are
    /// where its traffic is made, so the refusals are on output; loopback stays usable, for a job's tools and its
    /// services listen there.
    pub fn container_rules(&self) -> String {
        const OUTPUT: &str =
            "\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n";
        const OUTWARD: &str = "oifname != \"lo\"";
        let mut out = String::with_capacity(1536);
        out.push_str("table ip sentinel_job {\n");
        self.sets(&mut out);
        out.push_str(OUTPUT);
        Policy::refusals(&mut out, OUTWARD);
        // The container has no IPv6 route of its own: nothing leaves except through loopback.
        let _ = write!(
            out,
            "\t}}\n}}\ntable ip6 sentinel_job6 {{\n{OUTPUT}\t\t{OUTWARD} drop\n\t}}\n}}\n"
        );
        out
    }

    /// The nftables script the VM's namespace loads before the VMM starts: the guest's connections go outward
    /// through the namespace (masqueraded behind the namespace's own address) unless they are refused.
    pub fn guest_rules(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "table ip sentinel_vm {{");
        self.sets(&mut out);
        // The namespace itself offers the guest nothing.
        let _ = writeln!(out, "\tchain input {{");
        let _ = writeln!(
            out,
            "\t\ttype filter hook input priority filter; policy accept;"
        );
        let from = match self.answers {
            Answers::None => None,
            Answers::Agent => Some(format!(" tcp sport {}", sentinel_protocol::agent::PORT)),
            Answers::All => Some(String::new()),
        };
        if let Some(from) = from {
            let _ = writeln!(
                out,
                "\t\tiifname \"{TAP}\" ip saddr {GUEST}{from} ct state established ct direction reply accept"
            );
        }
        let _ = writeln!(out, "\t\tiifname \"{TAP}\" drop");
        let _ = writeln!(out, "\t}}");
        // Forwarding is closed unless a rule below opens it, and the guest speaks only as its own address.
        let _ = writeln!(out, "\tchain forward {{");
        let _ = writeln!(
            out,
            "\t\ttype filter hook forward priority filter; policy drop;"
        );
        if self.egress {
            let _ = writeln!(out, "\t\tct state established,related accept");
            let _ = writeln!(
                out,
                "\t\tiifname \"{TAP}\" ip saddr {GUEST} ip daddr {DNS} meta l4proto {{ udp, tcp }} th dport 53 accept"
            );
            let _ = writeln!(
                out,
                "\t\tiifname \"{TAP}\" ip daddr {}/{} drop",
                VM_NET.0, VM_NET.1
            );
            // The first verdict ends the chain, so the refusals have to come before the accept that lets the rest out.
            Policy::refusals(&mut out, &format!("iifname \"{TAP}\""));
            let _ = writeln!(
                out,
                "\t\tiifname \"{TAP}\" oifname != \"{TAP}\" ip saddr {GUEST} accept"
            );
        }
        let _ = writeln!(out, "\t}}");
        let _ = writeln!(out, "\tchain postrouting {{");
        let _ = writeln!(
            out,
            "\t\ttype nat hook postrouting priority srcnat; policy accept;"
        );
        let _ = writeln!(
            out,
            "\t\tiifname \"{TAP}\" oifname != \"{TAP}\" ip saddr {GUEST} masquerade"
        );
        let _ = writeln!(out, "\t}}");
        let _ = writeln!(out, "}}");
        // A guest has no IPv6: nothing is forwarded and the namespace answers nothing.
        let _ = writeln!(out, "table ip6 sentinel_vm6 {{");
        let _ = writeln!(out, "\tchain input {{");
        let _ = writeln!(
            out,
            "\t\ttype filter hook input priority filter; policy accept;"
        );
        let _ = writeln!(out, "\t\tiifname \"{TAP}\" drop");
        let _ = writeln!(out, "\t}}");
        let _ = writeln!(out, "\tchain forward {{");
        let _ = writeln!(
            out,
            "\t\ttype filter hook forward priority filter; policy drop;"
        );
        let _ = writeln!(out, "\t}}");
        let _ = writeln!(out, "}}");
        out
    }
}

/// The rules of the namespace in which the image of a guest is built. Programs in it fetch the parts and speak to the guest,
/// so they are refused what a container is, and the guest what every guest is.
pub(super) fn build_rules(host_addresses: &[Ipv4Addr], guard: &Guard) -> String {
    let policy = Policy::new(host_addresses, guard);
    let mut beside = policy.clone();
    beside.private = disjoint(beside.private.into_iter().chain([VM_NET]));
    let guest = Policy {
        answers: Answers::All,
        ..policy
    };
    beside.container_rules() + &guest.guest_rules()
}

fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

/// The IPv4 addresses of the host's interfaces, loopback included.
pub fn host_addresses() -> io::Result<Vec<Ipv4Addr>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` with a linked list that freeifaddrs releases below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut at = list;
    while !at.is_null() {
        // SAFETY: `at` is a node of the list getifaddrs returned, valid until freeifaddrs.
        let entry = unsafe { &*at };
        if !entry.ifa_addr.is_null() {
            // SAFETY: ifa_addr points at a sockaddr whose family says how to read the rest of it.
            let family = unsafe { (*entry.ifa_addr).sa_family };
            if i32::from(family) == libc::AF_INET {
                // SAFETY: an AF_INET sockaddr is a sockaddr_in.
                let sin = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                out.push(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
            }
        }
        at = entry.ifa_next;
    }
    // SAFETY: `list` came from getifaddrs and is not used after this.
    unsafe { libc::freeifaddrs(list) };
    out.sort();
    out.dedup();
    Ok(out)
}

/// What nft says of rules it does not take. It quotes the lines it means, and those have the addresses of the machine, of
/// the controller and of the operator's networks, while whoever owns the job reads why it did not start.
pub(crate) fn complaint(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let said: Vec<&str> = text
        .lines()
        .filter_map(|line| line.split_once("Error: "))
        .map(|(_, what)| what)
        .take(3)
        .collect();
    if said.is_empty() {
        "nft refused them".to_owned()
    } else {
        said.join("; ")
    }
}

/// The tools a VM with a network needs.
const TOOLS: [&str; 3] = ["ip", "nft", "pasta"];

/// The tools of `tools` that no directory of `dirs` holds as an executable file.
fn missing_in(dirs: &[PathBuf], tools: &[&str]) -> Vec<String> {
    tools
        .iter()
        .filter(|tool| {
            !dirs.iter().any(|dir| {
                fs::metadata(dir.join(tool))
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
        })
        .map(|tool| (*tool).to_owned())
        .collect()
}

/// What a VM with a network needs that this host lacks (`ip`, `nft`, `pasta` on the worker's `PATH` or in the
/// system directories the launch script adds, and `/dev/net/tun`), for a start-up warning: a VM that cannot set
/// its network up fails its start with the script's error.
pub fn missing_prerequisites() -> Vec<String> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
    dirs.extend(["/usr/sbin", "/sbin"].map(PathBuf::from));
    let mut missing = missing_in(&dirs, &TOOLS);
    if !Path::new("/dev/net/tun").exists() {
        missing.push("/dev/net/tun".to_owned());
    }
    missing
}

/// The kernel command line additions that give the guest agent its address, gateway and resolver.
pub fn boot_args() -> String {
    format!(" sentinel.ip={GUEST}/{PREFIX} sentinel.gw={GATEWAY} sentinel.dns={DNS}")
}

/// The Firecracker `network-interfaces` entry.
pub fn interface() -> serde_json::Value {
    serde_json::json!([{ "iface_id": "eth0", "host_dev_name": TAP, "guest_mac": GUEST_MAC }])
}

/// Runs as the root of the VM's own mount and network namespaces (inside the user namespace `podman unshare`
/// joins; that user namespace's mount namespace is shared by every `podman unshare` of the account, so the VMM
/// takes a mount namespace of its own or its bind mounts would be every other VM's): builds the tap and loads the
/// rules when the VM has a network, then puts the VMM in a chroot that is the VM's directory and becomes it.
/// The chroot holds exactly what the VMM opens, as bind mounts made in this mount namespace ([`Bind`]); the VM's own
/// files (scratch disk, sockets, configuration) are the directory itself. Every path a snapshot saves is therefore the
/// same in every VM and independent of where the worker's data directory is.
///
/// A guest without vsock is reached over its network, from a [`RELAY`] that runs in the same chroot.
/// Arguments: the VM directory, the binds as three words each, `--`, then the arguments of the VMM.
const NETNS_SCRIPT: &str = r#"#!/bin/sh
set -eu
dir=$1
shift
PATH="$PATH:/usr/sbin:/sbin"
if [ -f "$dir/egress.nft" ]; then
	echo "$$" > "$dir/netns.pid.tmp"
	mv "$dir/netns.pid.tmp" "$dir/netns.pid"
	ip link set lo up
	ip tuntap add dev vmtap mode tap
	ip addr add 10.211.0.1/30 dev vmtap
	ip link set vmtap up
	echo 1 > /proc/sys/net/ipv4/ip_forward
	# SELinux has a domain for nft that may not read the worker's files.
	rules=$(cat "$dir/egress.nft")
	# Without the lines of the rules that nft quotes, see `complaint`.
	if ! said=$(printf '%s\n' "$rules" | nft -f - 2>&1); then
		printf '%s\n' "$said" | sed -n 's/^.*Error: /sentinel: the rules of the job'"'"'s network: /p' >&2
		exit 1
	fi
	# It succeeds with no rules when SELinux gives it /dev/null for what it may not read. It loads all or nothing, so the
	# last table stands for the rest.
	if ! nft list table ip6 sentinel_vm6 >/dev/null 2>&1; then
		echo "sentinel: the rules of the job's network: nft did not read them" >&2
		exit 1
	fi
fi
# Plain mkdir: a VM directory removed under this script (a worker killed during the start, then recovered) must
# stay removed, and mkdir -p would make it again.
mkdir "$dir/dev" "$dir/dev/net"
while [ "$1" != -- ]; do
	case $1 in
	directory | sealed) mkdir "$dir/$3" ;;
	*) : > "$dir/$3" ;;
	esac
	mount --bind "$2" "$dir/$3"
	case $1 in
	file) ;;
	sealed)
		# What is linked there is the sealed cache itself, which later jobs get, so there is no going on without this.
		mount -o remount,bind,ro "$dir/$3"
		# The VMM holds every cached file open.
		ulimit -n "$(ulimit -Hn)"
		;;
	*) mount -o remount,bind,ro "$dir/$3" 2>/dev/null || true ;;
	esac
	shift 3
done
shift
if [ -f "$dir/relay" ]; then
	chroot "$dir" /relay relay /vsock.sock 10.211.0.2 &
fi
# When the kernel kills something in this scope for memory, systemd ends the rest of it with SIGTERM, and then nobody would
# say how the VMM ended. With a handler the shell waits for the VMM and goes on; what it starts has none.
trap : TERM
code=0
chroot "$dir" /vmm "$@" || code=$?
# How the VMM ended, and whether the kernel killed something in this scope for memory: the scope is gone with this shell.
killed=$(sed -n 's/^oom_kill //p' "/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)/memory.events") || killed=0
echo "$code ${killed:-0}" > "$dir/ended.tmp"
mv "$dir/ended.tmp" "$dir/ended"
exit "$code"
"#;

/// The names of the VMM and of the way to the agent of a guest without vsock, in the chroot.
pub(super) const VMM: &str = "vmm";
pub(super) const RELAY: &str = "relay";

/// One thing of the host that the VMM finds in its chroot.
pub(super) struct Bind<'a> {
    kind: &'static str,
    from: &'a Path,
    name: &'static str,
}

impl<'a> Bind<'a> {
    pub(super) fn file(from: &'a Path, name: &'static str) -> Self {
        let kind = "file";
        Bind { kind, from, name }
    }

    pub(super) fn read_only(from: &'a Path, name: &'static str) -> Self {
        let kind = "read-only";
        Bind { kind, from, name }
    }

    /// A directory, read-only.
    pub(super) fn directory(from: &'a Path, name: &'static str) -> Self {
        let kind = "directory";
        Bind { kind, from, name }
    }

    /// A directory with files that others use as well: it is read-only, or the VMM does not start.
    pub(super) fn sealed(from: &'a Path, name: &'static str) -> Self {
        let kind = "sealed";
        Bind { kind, from, name }
    }

    pub(super) fn device(path: &'static str) -> Bind<'static> {
        Bind::file(Path::new(path), path.trim_prefix("/"))
    }

    /// As the launch script takes it.
    pub(super) fn words(&self) -> [&'a OsStr; 3] {
        [self.kind.as_ref(), self.from.as_ref(), self.name.as_ref()]
    }
}

/// Runs in the VM's systemd scope as the worker account: starts the namespaces and the VMM, and when the VM
/// has an uplink attaches `pasta` to the new network namespace once its first process has said its pid.
/// Everything it starts is in the scope, so stopping the scope ends the VMM and `pasta` together.
///
/// What the machine unmounts goes from the VM's copy of the mounts too (`slave`), or every running VM would keep the disk.
///
/// Its input is locked while the VM is on its way into the scope; it lets go first, before anything it starts could
/// keep the lock.
const LAUNCH_SCRIPT: &str = r#"#!/bin/sh
exec </dev/null
dir=$1
shift
if [ ! -f "$dir/uplink" ]; then
	exec podman --transient-store unshare unshare --mount --propagation slave --net --fork -- /bin/sh "$dir/netns.sh" "$dir" "$@"
fi
podman --transient-store unshare unshare --mount --propagation slave --net --fork -- /bin/sh "$dir/netns.sh" "$dir" "$@" &
inner=$!
until [ -s "$dir/netns.pid" ]; do
	if ! kill -0 "$inner" 2>/dev/null; then
		wait "$inner"
		exit $?
	fi
	sleep 0.005
done
# AppArmor and SELinux let the pasta of a distribution write to the runtime directory and not to the VM's.
pid=$XDG_RUNTIME_DIR/sentinel-pasta.$$
if ! pasta --quiet --config-net --ipv4-only --no-map-gw --no-dhcp --no-ndp --no-ra --no-dhcpv6 \
	-t none -u none -T none -U none --dns-forward 192.0.2.53 --pid "$pid" "$(cat "$dir/netns.pid")"; then
	echo "sentinel: pasta could not attach to the VM's network namespace" >&2
	kill "$inner" 2>/dev/null
	wait "$inner"
	rm -f "$pid"
	exit 1
fi
pasta=$(cat "$pid")
rm -f "$pid"
wait "$inner"
rc=$?
kill "$pasta" 2>/dev/null
exit "$rc"
"#;

pub fn launch_script(dir: &Path) -> std::path::PathBuf {
    dir.join("launch.sh")
}

/// Writes the launch scripts into the VM's directory and, for a VM with a network, its rules; `uplink` marks
/// a VM that reaches out (a snapshot template has a tap but no uplink).
pub fn install(dir: &Path, rules: Option<&str>, uplink: bool) -> io::Result<()> {
    let script = |name: &str, text: &str| -> io::Result<()> {
        let path = dir.join(name);
        fs::write(&path, text)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
    };
    script("netns.sh", NETNS_SCRIPT)?;
    script("launch.sh", LAUNCH_SCRIPT)?;
    if let Some(rules) = rules {
        fs::write(dir.join("egress.nft"), rules)?;
    }
    if uplink {
        fs::write(dir.join("uplink"), b"")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy::new(
            &[
                Ipv4Addr::new(127, 0, 0, 1),
                Ipv4Addr::new(192, 168, 7, 20),
                Ipv4Addr::new(172, 17, 0, 1),
            ],
            &Guard {
                link: vec![
                    "198.51.100.9:7443".parse().unwrap(),
                    "[2001:db8::1]:7443".parse().unwrap(),
                    "127.0.0.1:9001".parse().unwrap(),
                ]
                .into(),
                private: [Net::private("10.20.0.0/16").unwrap()].into(),
            },
        )
    }

    #[test]
    fn a_refused_rule_set_is_told_without_the_networks_in_it() {
        // As nft 1.0.9 prints it.
        let said = b"/dev/stdin:5:16-28: Error: conflicting intervals specified\n\t\telements = { 10.20.0.0/16, 10.20.1.0/24 }\n\t\t             ^^^^^^^^^^^^\n";
        assert_eq!(complaint(said), "conflicting intervals specified");
        assert_eq!(complaint(b"10.20.0.0/16\n"), "nft refused them");
        assert!(NETNS_SCRIPT.contains("sed -n 's/^.*Error: /"));
    }

    #[test]
    fn a_vm_does_not_start_when_nft_loaded_nothing_and_said_nothing() {
        let rules = Policy::new(&[], &Guard::default()).guest_rules();
        let last = rules.rsplit("\ntable ").next().unwrap();
        assert!(last.starts_with("ip6 sentinel_vm6 {"), "{last}");
        let (_, load) = NETNS_SCRIPT.split_once("\trules=$(").unwrap();
        let (load, _) = load.split_once("\nfi\n").unwrap();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("egress.nft"), rules).unwrap();
        // Real nft exits with 0 for `-f - </dev/null` too, and with 1 for `list` of a table that is not there.
        for (listed, starts) in [(1, false), (0, true)] {
            let script = format!(
                "set -eu\ndir=$1\nnft() {{ if [ \"$1\" = list ]; then return {listed}; fi; cat >/dev/null; }}\nrules=$({load}\n"
            );
            let run = std::process::Command::new("sh")
                .args(["-c", &script, "sh"])
                .arg(dir.path())
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&run.stderr);
            assert_eq!(run.status.success(), starts, "{said}");
            assert_eq!(said.contains("nft did not read them"), !starts, "{said}");
        }
    }

    /// systemd ends the rest of a scope with SIGTERM once the kernel killed something in it for memory.
    #[test]
    fn a_scope_that_systemd_ends_still_says_how_its_vmm_ended() {
        let (_, end) = NETNS_SCRIPT.split_once("2>/dev/null || true ;;").unwrap();
        let (_, end) = end.split_once("\nfi\n").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let vmm = dir.path().join("chroot");
        fs::write(&vmm, "#!/bin/sh\n: > \"$1/up\"\nsleep 0.5\nkill -9 $$\n").unwrap();
        fs::set_permissions(&vmm, fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths(
            std::iter::once(dir.path().to_owned())
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        );
        let mut scope = std::process::Command::new("sh")
            .args(["-c", &format!("set -eu\ndir=$1\nshift\n{end}"), "sh"])
            .arg(dir.path())
            .env("PATH", path.unwrap())
            .spawn()
            .unwrap();
        while !dir.path().join("up").exists() {
            assert!(scope.try_wait().unwrap().is_none(), "it did not start");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // SAFETY: a signal to the child this test started and has not waited for.
        unsafe { libc::kill(i32::try_from(scope.id()).unwrap(), libc::SIGTERM) };
        scope.wait().unwrap();
        let ended = fs::read_to_string(dir.path().join("ended")).unwrap();
        assert_eq!(ended, "137 0\n");
    }

    #[test]
    fn the_launcher_calls_podman_as_the_worker_does() {
        let calls = LAUNCH_SCRIPT
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .filter(|words| words[0] == "podman")
            .map(|words| words[1].to_owned())
            .collect::<Vec<_>>();
        assert_eq!(calls, ["--transient-store"; 2]);
        assert!(crate::podman::GLOBAL.contains(&"--transient-store"));
    }

    #[test]
    fn the_built_in_refusals_cover_loopback_link_local_and_metadata() {
        let rules = policy().guest_rules();
        for net in [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "100.100.100.200/32",
            "192.0.0.0/24",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "10.211.0.0/30",
        ] {
            assert!(rules.contains(net), "{net} is not refused:\n{rules}");
        }
    }

    #[test]
    fn every_address_of_the_host_is_refused() {
        let rules = policy().guest_rules();
        assert!(rules.contains("192.168.7.20/32"), "{rules}");
        assert!(rules.contains("172.17.0.1/32"), "{rules}");
        // Loopback is refused as a whole, and an interval set takes no overlapping entries.
        assert!(
            rules.contains("127.0.0.0/8") && !rules.contains("127.0.0.1/32"),
            "{rules}"
        );
    }

    #[test]
    fn a_network_inside_a_wider_refusal_is_not_listed_twice() {
        let rules = Policy::new(&[Ipv4Addr::new(169, 254, 1, 1)], &Guard::default()).guest_rules();
        assert!(!rules.contains("169.254.1.1/32"), "{rules}");
        assert!(rules.contains("169.254.0.0/16"));
    }

    #[test]
    fn a_private_network_is_named_whole_and_inside_a_private_range() {
        for text in [
            "10.20.0.0/16",
            "172.16.0.0/12",
            "192.168.7.20/32",
            "100.64.0.0/10",
        ] {
            assert!(Net::private(text).is_some(), "{text}");
        }
        for text in [
            "10.20.0.1/16",
            "10.0.0.0/7",
            "0.0.0.0/0",
            "8.8.8.0/24",
            "169.254.169.254/32",
            "127.0.0.0/8",
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.0/",
            "fd00::/8",
        ] {
            assert!(Net::private(text).is_none(), "{text}");
        }
    }

    #[test]
    fn private_networks_are_refused_but_for_the_ones_that_were_named() {
        for rules in [policy().guest_rules(), policy().container_rules()] {
            let set = |name: &str| {
                let set = rules.split(&format!("set {name} {{")).nth(1).unwrap();
                set.split("\t}\n").next().unwrap().to_owned()
            };
            for net in [
                "10.0.0.0/8",
                "100.64.0.0/10",
                "172.16.0.0/12",
                "192.168.0.0/16",
            ] {
                assert!(set("private_nets").contains(net), "{rules}");
            }
            assert!(set("granted_nets").contains("{ 10.20.0.0/16 }"), "{rules}");
            // What is named opens nothing of the host itself: its addresses are refused by a rule of their own.
            assert!(set("denied_nets").contains("192.168.7.20/32"), "{rules}");
            assert!(
                rules.contains("ip daddr @private_nets ip daddr != @granted_nets drop"),
                "{rules}"
            );
        }
    }

    #[test]
    fn a_container_is_refused_what_a_guest_is_and_keeps_its_own_loopback() {
        let (container, guest) = (policy().container_rules(), policy().guest_rules());
        let sets = |rules: &str| {
            let from = rules.find("\tset ").unwrap();
            rules[from..rules.find("\tchain ").unwrap()].to_owned()
        };
        assert_eq!(sets(&container), sets(&guest));
        let refusals = |rules: &str, from: &str| {
            let lines = rules.lines().filter(|line| line.contains(" @"));
            let lines = lines.map(|line| line.trim().strip_prefix(from).unwrap().to_owned());
            lines.collect::<Vec<_>>()
        };
        let refused = refusals(&container, "oifname != \"lo\" ");
        assert_eq!(refused, refusals(&guest, "iifname \"vmtap\" "));
        assert_eq!(refused.len(), 3);
        assert!(!container.contains(" accept\n"), "{container}");
        let v6 = container.split("table ip6").nth(1).unwrap();
        assert!(v6.contains("\t\toifname != \"lo\" drop\n"), "{container}");
        // The tap's network is a container's business only as far as every private one is.
        assert!(!container.contains("10.211.0.0"), "{container}");
    }

    #[test]
    fn the_controller_link_is_refused_by_address_and_port() {
        let rules = policy().guest_rules();
        assert!(rules.contains("198.51.100.9 . 7443"), "{rules}");
        assert!(rules.contains("127.0.0.1 . 9001"), "{rules}");
        // A guest has no IPv6, so an IPv6 endpoint needs no entry (and none that nft could not parse).
        assert!(!rules.contains("2001:db8"), "{rules}");
        assert!(
            rules.contains("ip daddr . th dport @denied_endpoints drop"),
            "{rules}"
        );
    }

    #[test]
    fn a_guest_forwards_outward_only_as_its_own_address_after_the_refusals() {
        let rules = policy().guest_rules();
        let line = |needle: &str| {
            rules
                .lines()
                .position(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("no rule {needle}:\n{rules}"))
        };
        let dns = line("th dport 53 accept");
        let nets = line("@denied_nets drop");
        let endpoints = line("@denied_endpoints drop");
        let out = line("oifname != \"vmtap\" ip saddr 10.211.0.2 accept");
        assert!(
            nets < out && endpoints < out,
            "refusals must precede the accept:\n{rules}"
        );
        assert!(dns < out);
        assert!(rules.contains("policy drop;"));
        // Replies are matched by connection state, nothing else is accepted from outside.
        assert!(rules.contains("ct state established,related accept"));
        assert!(rules.contains("masquerade"));
    }

    #[test]
    fn the_namespace_and_ipv6_are_closed_to_the_guest() {
        let rules = policy().guest_rules();
        assert_eq!(
            rules.matches("iifname \"vmtap\" drop").count(),
            2,
            "{rules}"
        );
        let v6 = rules.split("table ip6 sentinel_vm6").nth(1).unwrap();
        assert!(v6.contains("hook forward priority filter; policy drop;"));
        assert!(!v6.contains("accept\n\t\tiifname"));
    }

    #[test]
    fn an_agent_on_the_network_may_answer_and_not_begin() {
        let closed = policy().guest_rules();
        assert!(!closed.contains("sport"));
        let open = policy().with_agent().guest_rules();
        let input = open.split("chain input").nth(1).unwrap();
        let answers = input.find("sport 1024 ct state established ct direction reply accept");
        assert!(answers.unwrap() < input.find("iifname \"vmtap\" drop").unwrap());
        assert_eq!(open.lines().count(), closed.lines().count() + 1);
    }

    #[test]
    fn the_build_of_an_image_reaches_nothing_a_job_does_not() {
        let guard = Guard {
            private: [Net::private("10.20.0.0/16").unwrap()].into(),
            ..Guard::default()
        };
        let host = [Ipv4Addr::new(8, 8, 4, 4), Ipv4Addr::new(192, 168, 7, 20)];
        let rules = build_rules(&host, &guard);
        let (beside, guest) = rules.split_once("table ip sentinel_vm {").unwrap();
        let job = Policy::new(&host, &guard);
        assert!(job.guest_rules().contains("8.8.4.4/32"));
        // The programs beside the guest speak to it too, and the namespace takes its answers. Nothing else differs.
        assert_eq!(
            beside.replace("10.20.0.0/16, 10.211.0.0/30", "10.20.0.0/16"),
            job.container_rules()
        );
        let answers = "\t\tiifname \"vmtap\" ip saddr 10.211.0.2 ct state established ct direction reply accept\n";
        assert_eq!(guest.matches(answers).count(), 1, "{guest}");
        assert_eq!(
            format!("table ip sentinel_vm {{{}", guest.replace(answers, "")),
            job.guest_rules()
        );
    }

    /// In a namespace like the one of a build, with a guest beside it and a way out that only counts what takes it.
    #[test]
    #[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
    fn nothing_of_a_build_gets_to_the_addresses_of_its_machine() {
        const SCRIPT: &str = r#"
PATH=$PATH:/usr/sbin:/sbin
ip link set lo up
ip link add out type dummy
ip addr add 192.0.2.1/24 dev out
ip link set out up
ip route add default dev out
ip link add vmtap type veth peer name eth0
ip addr add 10.211.0.1/30 dev vmtap
ip link set vmtap up
echo 1 >/proc/sys/net/ipv4/ip_forward
unshare --net sleep 60 &
guest=$!
trap 'kill $guest' EXIT
until [ "$(readlink /proc/$guest/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do sleep 0.02; done
in_guest() { nsenter --target $guest --net "$@"; }
ip link set eth0 netns $guest
in_guest ip addr add 10.211.0.2/30 dev eth0
in_guest ip link set eth0 up
in_guest ip route add default via 10.211.0.1
printf '%s' "$1" | nft -f -
sent() { ip -j -s link show out | sed 's/.*"tx":{"bytes":[0-9]*,"packets":\([0-9]*\).*/\1/'; }
for address in 8.8.8.8 8.8.4.4 10.9.9.9 10.20.1.1; do
	for who in beside guest; do
		before=$(sent)
		if [ $who = guest ]; then
			in_guest bash -c "echo x >/dev/udp/$address/9"
		else
			(echo x >/dev/udp/$address/9) 2>/dev/null || true
		fi
		sleep 0.2
		[ "$(sent)" = "$before" ] || echo "$who $address"
	done
done
refused() { { timeout 2 "$@" 2>&1 || true; } | grep refused >/dev/null; }
! refused bash -c '</dev/tcp/10.211.0.2/22' || echo "guest answers"
! refused nsenter --target $guest --net bash -c '</dev/tcp/10.211.0.1/22' || echo "guest begins"
"#;
        let guard = Guard {
            private: [Net::private("10.20.0.0/16").unwrap()].into(),
            ..Guard::default()
        };
        let run = crate::podman::command()
            .args(["--transient-store", "unshare", "unshare", "--net", "bash"])
            .args(["-euo", "pipefail", "-c", SCRIPT, "bash"])
            .arg(build_rules(&[Ipv4Addr::new(8, 8, 4, 4)], &guard))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        assert_eq!(
            said.lines().collect::<Vec<_>>(),
            [
                "beside 8.8.8.8",
                "guest 8.8.8.8",
                "beside 10.20.1.1",
                "guest 10.20.1.1",
                "guest answers"
            ],
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
    }

    #[test]
    fn a_network_without_egress_forwards_nothing() {
        let rules = policy().with_agent().without_egress().guest_rules();
        let forward = rules.split("chain forward").nth(1).unwrap();
        let forward = forward.split("chain postrouting").next().unwrap();
        assert!(forward.contains("policy drop;"));
        assert!(!forward.contains("accept"), "{forward}");
    }

    #[test]
    fn the_rules_do_not_depend_on_the_order_the_addresses_arrive() {
        let a = Policy::new(
            &[Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1)],
            &Guard::default(),
        );
        let b = Policy::new(
            &[
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
                Ipv4Addr::new(10, 0, 0, 1),
            ],
            &Guard::default(),
        );
        assert_eq!(a.guest_rules(), b.guest_rules());
    }

    #[test]
    fn a_policy_without_endpoints_has_an_empty_set_nft_accepts() {
        let rules = Policy::new(&[], &Guard::default()).guest_rules();
        let set = rules.split("set denied_endpoints").nth(1).unwrap();
        let set = set.split("chain input").next().unwrap();
        assert!(!set.contains("elements"), "{set}");
    }

    #[test]
    fn the_guest_is_told_its_address_gateway_and_resolver() {
        assert_eq!(
            boot_args(),
            " sentinel.ip=10.211.0.2/30 sentinel.gw=10.211.0.1 sentinel.dns=192.0.2.53"
        );
        let nic = interface();
        assert_eq!(nic[0]["host_dev_name"], TAP);
        assert_eq!(nic.as_array().unwrap().len(), 1);
    }

    #[test]
    fn the_scripts_and_rules_are_installed_with_the_uplink_marker_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        install(dir.path(), Some("table ip x {}\n"), false).unwrap();
        assert!(dir.path().join("netns.sh").is_file());
        assert!(dir.path().join("egress.nft").is_file());
        assert!(!dir.path().join("uplink").exists());
        let mode = fs::metadata(dir.path().join("launch.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        let none = tempfile::tempdir().unwrap();
        install(none.path(), None, false).unwrap();
        assert!(!none.path().join("egress.nft").exists());
        install(none.path(), Some("x"), true).unwrap();
        assert!(none.path().join("uplink").exists());
    }

    #[test]
    fn missing_tools_are_named() {
        let dir = tempfile::tempdir().unwrap();
        let exe = |name: &str, mode: u32| {
            let path = dir.path().join(name);
            fs::write(
                &path,
                b"#!/bin/sh
",
            )
            .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        exe("ip", 0o755);
        exe("nft", 0o644);
        let dirs = [dir.path().to_path_buf(), PathBuf::from("/nonexistent")];
        assert_eq!(missing_in(&dirs, &TOOLS), ["nft", "pasta"]);
        assert!(missing_in(&dirs, &["ip"]).is_empty());
    }

    #[test]
    fn the_host_reports_at_least_its_loopback() {
        let addresses = host_addresses().unwrap();
        assert!(addresses.contains(&Ipv4Addr::LOCALHOST), "{addresses:?}");
    }
}
