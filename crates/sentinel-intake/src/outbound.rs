//! Requests to a host that a tenant named: only to addresses of the public internet, whatever the name resolves to at the
//! moment of the connection.

use std::{io, sync::Arc};

use sentinel_protocol::source::{public_dns_name, public_ip};
use sentinel_store::Store;
use ureq::unversioned::{
    resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
    transport::NextTimeout,
};

/// Resolves a name for the connection that follows, so that no second answer can lead elsewhere, and refuses it unless
/// every address is public.
#[derive(Default)]
pub struct PublicResolver {
    system: DefaultResolver,
    approving: Option<Arc<Store>>,
}

impl std::fmt::Debug for PublicResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicResolver").finish_non_exhaustive()
    }
}

/// Whether the deployment's settings approve the `host[:port]`, public or not.
pub fn approved(store: &Store, authority: &str) -> bool {
    let settings = store.settings();
    let mut known = settings.source_destinations.iter();
    known.any(|server| server.strip_prefix("https://") == Some(authority))
}

impl PublicResolver {
    /// Also reaches the internal servers the settings of `store` approve.
    pub fn approving(store: Arc<Store>) -> Self {
        Self {
            approving: Some(store),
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
        if let Some(store) = &self.approving
            && approved(store, authority.as_str())
        {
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
