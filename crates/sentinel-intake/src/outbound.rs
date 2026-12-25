//! Requests to a host that a tenant named: only to addresses of the public internet, whatever the name resolves to at the
//! moment of the connection.

use std::io;

use sentinel_protocol::source::{manual_destination_listed, public_dns_name, public_ip};
use ureq::unversioned::{
    resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
    transport::NextTimeout,
};

/// Resolves a name for the connection that follows, so that no second answer can lead elsewhere, and refuses it unless
/// every address is public.
#[derive(Debug, Default)]
pub struct PublicResolver {
    system: DefaultResolver,
    listed: bool,
}

impl PublicResolver {
    /// Also reaches the internal servers the deployment lists in `manual_destinations`.
    pub fn with_listed() -> Self {
        Self {
            listed: true,
            ..Self::default()
        }
    }
}

/// Whether the resolver, not the network, ended the request.
pub fn refused(error: &ureq::Error) -> bool {
    matches!(error, ureq::Error::Io(error) if error.kind() == io::ErrorKind::PermissionDenied)
}

impl Resolver for PublicResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let refusal = || ureq::Error::Io(io::ErrorKind::PermissionDenied.into());
        let authority = uri.authority().ok_or_else(refusal)?;
        if self.listed && manual_destination_listed(&format!("https://{authority}/any")) {
            return self.system.resolve(uri, config, timeout);
        }
        if !public_dns_name(authority.host()) {
            return Err(refusal());
        }
        let addresses = self.system.resolve(uri, config, timeout)?;
        if addresses.is_empty() || addresses.iter().any(|address| !public_ip(address.ip())) {
            return Err(refusal());
        }
        Ok(addresses)
    }
}
