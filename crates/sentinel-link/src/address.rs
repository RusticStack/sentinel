//! Where a worker dials its controller: a host name or an IP address, and a port.
//!
//! A name is resolved at every dial and every address it has is tried, so moving the controller to another
//! machine is a DNS change and one dead address costs a bounded wait, not the connection.

use std::{
    fmt, io,
    net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs},
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};

/// The port the controller's link listens on unless the operator chooses another.
pub const DEFAULT_PORT: u16 = 7443;
/// How long one address gets to answer the TCP handshake before the next one is tried.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The most addresses of a name one dial tries.
const MAX_ADDRESSES: usize = 8;
/// Leaves room for the knock's label within the 253 bytes a DNS name may have.
const MAX_NAME: usize = 220;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Ip(IpAddr),
    /// A lower-case DNS name.
    Name(String),
}

/// `host:port`, `192.0.2.1:7443` or `[2001:db8::1]:7443`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: Host,
    pub port: u16,
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Endpoint {
            host: Host::Ip(canonical(addr.ip())),
            port: addr.port(),
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
            Host::Ip(v4) => write!(f, "{v4}"),
            Host::Name(name) => f.write_str(name),
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// Neither `host:port` nor `address:port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl FromStr for Endpoint {
    type Err = Malformed;

    fn from_str(text: &str) -> Result<Self, Malformed> {
        if let Ok(addr) = text.parse::<SocketAddr>() {
            return match addr.port() {
                0 => Err(Malformed),
                _ => Ok(addr.into()),
            };
        }
        let (name, port) = text.rsplit_once(':').ok_or(Malformed)?;
        let port = port
            .parse()
            .ok()
            .filter(|p| *p != 0 && port.bytes().all(|b| b.is_ascii_digit()))
            .ok_or(Malformed)?;
        Ok(Endpoint {
            host: Host::name(name)?,
            port,
        })
    }
}

impl Host {
    /// A DNS name as an operator writes it. A last label of digits only is a mistyped IPv4 address, not a name.
    pub fn name(text: &str) -> Result<Host, Malformed> {
        let label = |label: &str| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        let numeric = text
            .rsplit('.')
            .next()
            .is_none_or(|last| last.bytes().all(|b| b.is_ascii_digit()));
        if text.len() > MAX_NAME || numeric || !text.split('.').all(label) {
            return Err(Malformed);
        }
        Ok(Host::Name(text.to_ascii_lowercase()))
    }
}

/// The addresses the last dial resolved, shared with whatever has to keep other traffic away from them.
#[derive(Clone, Debug, Default)]
pub struct Dialed(Arc<Mutex<Vec<SocketAddr>>>);

impl Dialed {
    pub fn get(&self) -> Vec<SocketAddr> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn set(&self, addresses: &[SocketAddr]) {
        let mut held = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if *held != addresses {
            addresses.clone_into(&mut held);
        }
    }
}

impl From<Vec<SocketAddr>> for Dialed {
    fn from(addresses: Vec<SocketAddr>) -> Self {
        Dialed(Arc::new(Mutex::new(addresses)))
    }
}

impl Endpoint {
    /// The addresses to dial now, in the resolver's order without repeats.
    pub fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        let name = match &self.host {
            Host::Ip(ip) => return Ok(vec![SocketAddr::new(*ip, self.port)]),
            Host::Name(name) => name,
        };
        let mut found: Vec<SocketAddr> = Vec::new();
        for addr in (name.as_str(), self.port).to_socket_addrs()? {
            if found.len() < MAX_ADDRESSES && !found.contains(&addr) {
                found.push(addr);
            }
        }
        if found.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the name has no address",
            ));
        }
        Ok(found)
    }

    /// Connects to the first address that answers. `dialed` keeps what was resolved and, first in its list, the
    /// address that answered last, which this dial then tries first.
    pub fn dial(&self, dialed: &Dialed) -> io::Result<TcpStream> {
        let mut addresses = self.resolve()?;
        if let Some(at) = dialed
            .get()
            .first()
            .and_then(|last| addresses.iter().position(|a| a == last))
        {
            addresses[..=at].rotate_right(1);
        }
        dialed.set(&addresses);
        let mut failed = None;
        for at in 0..addresses.len() {
            match TcpStream::connect_timeout(&addresses[at], CONNECT_TIMEOUT) {
                Ok(socket) => {
                    if at > 0 {
                        addresses[..=at].rotate_right(1);
                        dialed.set(&addresses);
                    }
                    return Ok(socket);
                }
                Err(error) => {
                    failed.get_or_insert(error);
                }
            }
        }
        Err(failed.unwrap_or_else(|| io::ErrorKind::NotFound.into()))
    }
}

/// The IPv4 address an IPv4-mapped IPv6 one stands for, and any other address as it is.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Whether `ip` is reachable only from a network the operator runs: the private ranges, the shared range that
/// Tailscale and Headscale use, and IPv6 unique-local addresses.
pub fn is_private(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => is_unique_local(v6),
    }
}

fn is_unique_local(v6: Ipv6Addr) -> bool {
    v6.octets()[0] & 0xfe == 0xfc
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn endpoints_are_names_or_addresses_with_a_port() {
        for text in [
            "192.0.2.1:7443",
            "[2001:db8::1]:7443",
            "ci.example.com:7443",
            "localhost:1",
            "my_host:65535",
        ] {
            assert_eq!(text.parse::<Endpoint>().unwrap().to_string(), text);
        }
        assert_eq!(
            "CI.Example.COM:7443".parse::<Endpoint>().unwrap().host,
            Host::Name("ci.example.com".into())
        );
        for text in [
            "",
            "ci.example.com",
            "ci.example.com:",
            "ci.example.com:0",
            "192.0.2.1:0",
            "ci.example.com:+1",
            "ci.example.com:65536",
            "https://ci.example.com:7443",
            "ci..example.com:7443",
            "-ci.example.com:7443",
            "ci example:7443",
            "192.0.2.300:7443",
            "2001:db8::1:7443x",
            "ci.example.com/x:7443",
            "ci\n.example.com:7443",
        ] {
            assert_eq!(text.parse::<Endpoint>(), Err(Malformed), "{text}");
        }
        let long = format!("{}:7443", vec!["a".repeat(60); 4].join("."));
        assert_eq!(long.parse::<Endpoint>(), Err(Malformed));
    }

    #[test]
    fn private_networks_are_told_from_public_ones() {
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.1",
            "fd7a:115c:a1e0::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "100.63.0.1",
            "100.128.0.1",
            "172.32.0.1",
            "203.0.113.9",
            "2001:db8::1",
            "127.0.0.1",
        ] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn the_address_that_answered_is_tried_first_next_time() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = Endpoint {
            host: Host::Name("localhost".into()),
            port,
        };
        let dialed = Dialed::default();
        let socket = endpoint.dial(&dialed).unwrap();
        assert_eq!(dialed.get().first(), Some(&socket.peer_addr().unwrap()));
        drop(listener);
        assert!(endpoint.dial(&dialed).is_err(), "nothing listens any more");
        assert!(!dialed.get().is_empty(), "what was resolved stays known");
    }
}
