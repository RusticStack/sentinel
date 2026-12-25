//! TLS 1.3 with both ends pinned by certificate fingerprint. No root store is consulted on either side: a
//! compromised public CA must not be able to add itself as a trusted peer.
//!
//! The controller's port is quiet. A peer proves it knows the controller's fingerprint before the controller
//! writes a byte: the server name of its ClientHello starts with a label derived from it (the [`Knock`]).
//! Anything else is closed without an answer. The knock is a noise filter, not authentication, since whoever
//! watches the path can repeat it: the pins are the security.
//!
//! A client certificate is then judged inside the handshake, by its [`Membership`]. An unknown one gets the alert
//! `unknown_ca` and a revoked one `certificate_revoked`, so only enrolled workers reach message parsing.
//!
//! No session tickets are issued. A resumed session would carry the client certificate over from the ticket
//! without asking for its standing again, so a revoked worker would get past the handshake.

use std::{
    io::Read,
    net::TcpStream,
    sync::{Arc, LazyLock},
    time::Instant,
};

use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, PeerIncompatible,
    ServerConfig, ServerConnection, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::{
        Acceptor, NoServerSessionStorage,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};
use sentinel_auth::secret::{Digest, digest_eq};

use crate::{
    Error, Result,
    address::Host,
    identity::{Identity, fingerprint_of},
    session::Rejection,
};

/// Both ends are ours, so there is one key exchange and nothing to negotiate down to: X25519 with ML-KEM-768, whose
/// recorded sessions a later quantum computer cannot open.
static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
});

fn provider() -> Arc<CryptoProvider> {
    Arc::clone(&PROVIDER)
}

/// Unreachable: both ends offer TLS 1.3 alone.
fn no_tls12() -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
    Err(PeerIncompatible::Tls12NotOffered.into())
}

/// What the controller knows about a client certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    Enrolled,
    Revoked,
    Unknown,
}

/// The controller's record of worker certificates; `None` when it cannot be read right now.
pub trait Roster: Send + Sync {
    fn membership(&self, fingerprint: &Digest) -> Option<Membership>;
}

impl<F: Fn(&Digest) -> Option<Membership> + Send + Sync> Roster for F {
    fn membership(&self, fingerprint: &Digest) -> Option<Membership> {
        self(fingerprint)
    }
}

struct EnrolledClient(Arc<dyn Roster>);

impl std::fmt::Debug for EnrolledClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnrolledClient")
    }
}

impl ClientCertVerifier for EnrolledClient {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        match self.0.membership(&fingerprint_of(end_entity)) {
            Some(Membership::Enrolled) => Ok(ClientCertVerified::assertion()),
            Some(Membership::Revoked) => Err(CertificateError::Revoked.into()),
            Some(Membership::Unknown) => Err(CertificateError::UnknownIssuer.into()),
            None => Err(rustls::Error::General(
                "the worker list is unreadable".into(),
            )),
        }
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &PROVIDER.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        PROVIDER
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub const MAX_PINS: usize = 4;

#[derive(Debug)]
struct PinnedServer(Digest);

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if digest_eq(&fingerprint_of(end_entity), &self.0) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &PROVIDER.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        PROVIDER
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The first label of the server name a worker sends: 16 bytes derived from the controller's fingerprint, in hex.
#[derive(Clone, PartialEq, Eq)]
pub struct Knock(String);

impl Knock {
    pub fn of(controller: &Digest) -> Knock {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let key = blake3::derive_key("sentinel worker link 2026-12 knock", &controller.0);
        let mut label = String::with_capacity(32);
        for byte in &key[..16] {
            label.push(char::from(HEX[usize::from(byte >> 4)]));
            label.push(char::from(HEX[usize::from(byte & 15)]));
        }
        Knock(label)
    }

    pub fn label(&self) -> &str {
        &self.0
    }

    /// The name to send when dialling `host`. It ends in the host's own name, so a layer-4 proxy that shares the
    /// port can route by it; an address has no name to route by.
    pub fn server_name(&self, host: &Host) -> ServerName<'static> {
        let name = match host {
            Host::Name(name) => format!("{}.{name}", self.0),
            Host::Ip(_) => format!("{}.internal", self.0),
        };
        ServerName::try_from(name).expect("a hex label and a checked host name")
    }

    fn heard_in(&self, server_name: Option<&str>) -> bool {
        server_name
            .and_then(|name| name.split('.').next())
            .is_some_and(|label| label == self.0)
    }
}

/// The controller's end of the link.
#[derive(Clone)]
pub struct Server {
    knock: Knock,
    config: Arc<ServerConfig>,
}

pub fn server(identity: Identity, roster: Arc<dyn Roster>) -> Result<Server> {
    let knock = Knock::of(&identity.fingerprint());
    let (cert, key) = identity.into_parts();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(e.to_string()))?
        .with_client_cert_verifier(Arc::new(EnrolledClient(roster)))
        .with_single_cert(vec![cert], key)
        .map_err(|e| Error::Tls(e.to_string()))?;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Server {
        knock,
        config: Arc::new(config),
    })
}

/// The most a peer may send before its ClientHello is complete. The key share is 1,216 bytes of a worker's.
const MAX_CLIENT_HELLO: usize = 4096;

impl Server {
    /// Reads the ClientHello and nothing after it. An error means nothing was written to the peer and nothing
    /// may be: it did not knock, or not by `deadline`.
    pub(crate) fn greet(&self, socket: &TcpStream, deadline: Instant) -> Result<ServerConnection> {
        let silent = || Error::Protocol("the peer did not knock");
        let mut acceptor = Acceptor::default();
        let mut buf = [0u8; 2048];
        let mut total = 0;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || total >= MAX_CLIENT_HELLO {
                return Err(silent());
            }
            socket.set_read_timeout(Some(left))?;
            let want = buf.len().min(MAX_CLIENT_HELLO - total);
            let n = (&*socket).read(&mut buf[..want]).map_err(|_| silent())?;
            if n == 0 {
                return Err(silent());
            }
            total += n;
            acceptor.read_tls(&mut &buf[..n]).map_err(|_| silent())?;
            // The alert a failure carries is dropped: writing it would be an answer.
            let Some(accepted) = acceptor.accept().map_err(|_| silent())? else {
                continue;
            };
            if !self.knock.heard_in(accepted.client_hello().server_name()) {
                return Err(silent());
            }
            return accepted
                .into_connection(Arc::clone(&self.config))
                .map_err(|(error, _)| Error::Tls(error.to_string()));
        }
    }
}

/// The worker's end: one configuration and knock per pinned controller certificate.
#[derive(Clone)]
pub struct Client(Vec<(Knock, Arc<ClientConfig>)>);

pub fn client(identity: Identity, controller: Digest) -> Result<Client> {
    client_pinned(identity, &[controller])
}

/// `controllers` in the order they are tried: the certificate in force first, then the one a rotation brings.
pub fn client_pinned(identity: Identity, controllers: &[Digest]) -> Result<Client> {
    if controllers.is_empty() || controllers.len() > MAX_PINS {
        return Err(Error::Tls("controller pins".into()));
    }
    let (cert, key) = identity.into_parts();
    controllers
        .iter()
        .map(|pin| {
            let mut config = ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| Error::Tls(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedServer(*pin)))
                .with_client_auth_cert(vec![cert.clone()], key.clone_key())
                .map_err(|e| Error::Tls(e.to_string()))?;
            config.resumption = rustls::client::Resumption::disabled();
            Ok((Knock::of(pin), Arc::new(config)))
        })
        .collect::<Result<_>>()
        .map(Client)
}

impl Client {
    /// The pin for the `attempt`th dial since one last worked: a controller whose certificate was replaced does
    /// not answer the old knock, so the pins take turns.
    pub(crate) fn pick(&self, attempt: usize) -> Client {
        Client(vec![self.0[attempt % self.0.len()].clone()])
    }

    pub(crate) fn connection(&self, host: &Host) -> Result<rustls::Connection> {
        let (knock, config) = &self.0[0];
        rustls::ClientConnection::new(Arc::clone(config), knock.server_name(host))
            .map(rustls::Connection::Client)
            .map_err(|e| Error::Tls(e.to_string()))
    }
}

/// A TLS failure in the link's terms: the controller's two refusals of a certificate, as the controller decides them
/// and as the worker reads their alerts, are the rejections they stand for.
pub(crate) fn failure(error: &rustls::Error) -> Error {
    match error {
        rustls::Error::AlertReceived(AlertDescription::UnknownCA) => {
            Error::Rejected(Rejection::NotEnrolled)
        }
        rustls::Error::AlertReceived(AlertDescription::CertificateRevoked) => {
            Error::Rejected(Rejection::Revoked)
        }
        rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            Error::Rejected(Rejection::NotEnrolled)
        }
        rustls::Error::InvalidCertificate(CertificateError::Revoked) => {
            Error::Rejected(Rejection::Revoked)
        }
        rustls::Error::InvalidCertificate(_) => Error::WrongController,
        other => Error::Tls(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_knock_is_its_controllers_alone_and_a_valid_name_for_every_host() {
        let (a, b) = (Knock::of(&Digest([1; 32])), Knock::of(&Digest([2; 32])));
        assert_eq!(a.label().len(), 32);
        assert!(a != b);
        for host in [
            Host::Name("ci.example.com".into()),
            Host::Ip("192.0.2.1".parse().unwrap()),
            Host::Ip("2001:db8::1".parse().unwrap()),
        ] {
            let ServerName::DnsName(name) = a.server_name(&host) else {
                panic!("a DNS name");
            };
            assert!(a.heard_in(Some(name.as_ref())));
            assert!(!b.heard_in(Some(name.as_ref())));
        }
        assert!(!a.heard_in(None));
        assert!(!a.heard_in(Some("")));
        assert!(!a.heard_in(Some("sentinel")));
        assert!(!a.heard_in(Some(&format!("x.{}", a.label()))));
    }
}
