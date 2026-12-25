//! The addresses of the controller's own network interfaces, so that an administrator can pick a private one for the
//! worker link.

use std::net::IpAddr;

use sentinel_link::address::is_private;

/// What kind of network an address belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Network {
    Tailscale,
    Wireguard,
    /// Any other private range: a LAN, a provider's private network, another VPN.
    Private,
    Public,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Tailscale => "tailscale",
            Network::Wireguard => "wireguard",
            Network::Private => "private",
            Network::Public => "public",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub interface: String,
    pub network: Network,
}

/// Interfaces of containers and virtual machines on this host: no other machine is on those networks.
const LOCAL_ONLY: [&str; 9] = [
    "docker", "podman", "br-", "veth", "cni", "virbr", "vmtap", "lxc", "flannel",
];

fn classify(interface: &str, ip: IpAddr, wireguard: bool) -> Option<Network> {
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    if ip.is_loopback()
        || ip.is_unspecified()
        || link_local
        || LOCAL_ONLY
            .iter()
            .any(|prefix| interface.starts_with(prefix))
    {
        return None;
    }
    Some(if interface.starts_with("tailscale") {
        Network::Tailscale
    } else if wireguard {
        Network::Wireguard
    } else if is_private(ip) {
        Network::Private
    } else {
        Network::Public
    })
}

/// Every address another machine could reach, private networks first.
#[cfg(target_os = "linux")]
pub fn addresses() -> std::io::Result<Vec<Address>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` with a linked list that freeifaddrs releases below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut found = Vec::new();
    let mut at = list;
    while !at.is_null() {
        // SAFETY: `at` is a node of the list getifaddrs returned, valid until freeifaddrs.
        let entry = unsafe { &*at };
        at = entry.ifa_next;
        if entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: ifa_addr points at a sockaddr whose family says how to read the rest of it.
        let family = i32::from(unsafe { (*entry.ifa_addr).sa_family });
        let ip: IpAddr = match family {
            libc::AF_INET => {
                // SAFETY: an AF_INET sockaddr is a sockaddr_in.
                let sin = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                u32::from_be(sin.sin_addr.s_addr).to_be_bytes().into()
            }
            libc::AF_INET6 => {
                // SAFETY: an AF_INET6 sockaddr is a sockaddr_in6.
                let sin6 = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
                sin6.sin6_addr.s6_addr.into()
            }
            _ => continue,
        };
        // SAFETY: ifa_name is a NUL-terminated string that lives as long as the list.
        let interface = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let wireguard = std::fs::read_to_string(format!("/sys/class/net/{interface}/uevent"))
            .is_ok_and(|text| text.lines().any(|line| line == "DEVTYPE=wireguard"));
        if let Some(network) = classify(&interface, ip, wireguard) {
            found.push(Address {
                ip,
                interface,
                network,
            });
        }
    }
    // SAFETY: `list` came from getifaddrs and is not used after this.
    unsafe { libc::freeifaddrs(list) };
    found.sort_by(|a, b| (a.network, &a.interface, a.ip).cmp(&(b.network, &b.interface, b.ip)));
    found.dedup();
    Ok(found)
}

#[cfg(not(target_os = "linux"))]
pub fn addresses() -> std::io::Result<Vec<Address>> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_other_machines_cannot_reach_are_left_out_and_the_rest_are_named() {
        let of = |interface, ip: &str, wireguard| {
            classify(interface, ip.parse().unwrap(), wireguard).map(Network::as_str)
        };
        assert_eq!(of("tailscale0", "100.101.1.2", false), Some("tailscale"));
        assert_eq!(of("wg0", "10.8.0.1", true), Some("wireguard"));
        assert_eq!(of("eth1", "10.0.0.5", false), Some("private"));
        assert_eq!(of("eth0", "203.0.113.4", false), Some("public"));
        assert_eq!(of("eth0", "2001:db8::4", false), Some("public"));
        for (interface, ip) in [
            ("lo", "127.0.0.1"),
            ("lo", "::1"),
            ("eth0", "fe80::1"),
            ("eth0", "169.254.1.1"),
            ("docker0", "172.17.0.1"),
            ("br-1a2b", "172.18.0.1"),
        ] {
            assert_eq!(of(interface, ip, false), None, "{interface} {ip}");
        }
    }
}
