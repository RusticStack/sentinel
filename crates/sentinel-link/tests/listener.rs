//! The controller's port as a peer sees it: silent to whoever does not knock, and closed inside the handshake to a
//! certificate that is not enrolled.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use rustls::{
    AlertDescription, ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme,
    client::{
        ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use sentinel_core::{PoolId, UnixMillis, UserId, WorkerId};
use sentinel_link::{
    Error,
    address::{Dialed, Host},
    controller::Controller,
    identity::Identity,
    session::{self, Capacity, Rejection},
    tls::{self, Knock},
};
use sentinel_protocol::negotiate::{Arch, Capabilities, Hello, ProtocolVersion};
use sentinel_store::{
    Durability, Store,
    auth::{Authority, provisioning},
    logs::LogStore,
    objects::Objects,
    tenancy::{self, PoolKind},
    workers,
};

struct Deployment {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    pool: PoolId,
    controller: Controller,
}

/// The time a peer has to finish its hello.
const HANDSHAKE: Duration = Duration::from_millis(700);

fn deployment() -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let pool = PoolId::new();
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, UserId::new(), "Root", true, UnixMillis(1))?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Shared,
                UnixMillis(1),
            )
        })
        .unwrap();
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::new(LogStore::open(dir.path().join("logs")).unwrap()),
        Arc::new(Objects::open(dir.path().join("objects")).unwrap()),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    controller.set_admission_limits(64, HANDSHAKE);
    Deployment {
        dir,
        store,
        pool,
        controller,
    }
}

struct Machine {
    id: WorkerId,
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
}

impl Machine {
    fn identity(&self) -> Identity {
        Identity::load(&self.cert, &self.key).unwrap()
    }
}

impl Deployment {
    fn machine(&self, name: &str) -> Machine {
        let (cert, key) = (
            self.dir.path().join(format!("{name}.crt")),
            self.dir.path().join(format!("{name}.key")),
        );
        Identity::generate(name).unwrap().save(&cert, &key).unwrap();
        Machine {
            id: WorkerId::new(),
            cert,
            key,
        }
    }

    fn enrolled(&self, name: &str) -> Machine {
        let machine = self.machine(name);
        let pool = self.pool;
        let secret = self
            .store
            .writer()
            .write(move |tx| {
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
            })
            .unwrap()
            .secret;
        sentinel_link::testing::enroll(&self.store, &secret, machine.id, &machine.identity())
            .unwrap();
        machine
    }

    fn connect(&self, machine: &Machine) -> Result<session::Link, Error> {
        session::connect(
            &self.controller.local_addr().into(),
            &Dialed::default(),
            &tls::client(machine.identity(), self.controller.fingerprint()).unwrap(),
            machine.id,
            Hello {
                protocol_min: ProtocolVersion(1),
                protocol_max: sentinel_protocol::negotiate::SUPPORTED_MAX,
                capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                arch: Arch::X86_64,
                software: "test".into(),
            },
            Capacity {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
            },
        )
    }

    fn knock(&self) -> ServerName<'static> {
        Knock::of(&self.controller.fingerprint()).server_name(&Host::Ip([127, 0, 0, 1].into()))
    }
}

/// A TLS client that trusts any certificate, as a scanner does.
#[derive(Debug)]
struct Anyone;

impl ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn scanner(machine: Option<&Machine>) -> ClientConfig {
    offering(machine, aws_lc_rs::default_provider().kx_groups)
}

fn offering(
    machine: Option<&Machine>,
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
) -> ClientConfig {
    let provider = CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    };
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone));
    match machine {
        Some(machine) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_file(&machine.cert).unwrap()],
                PrivateKeyDer::from_pem_file(&machine.key).unwrap(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    }
}

/// Everything the controller sends before it closes the connection, and how long that took.
fn answer_to(addr: SocketAddr, bytes: &[u8]) -> (Vec<u8>, Duration) {
    let mut socket = TcpStream::connect(addr).unwrap();
    let started = Instant::now();
    let _ = socket.write_all(bytes);
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut heard = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match socket.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => heard.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(e) => panic!("the connection stayed open: {e}"),
        }
    }
    (heard, started.elapsed())
}

fn client_hello(name: ServerName<'static>) -> Vec<u8> {
    let mut conn = ClientConnection::new(Arc::new(scanner(None)), name).unwrap();
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).unwrap();
    }
    out
}

#[test]
fn a_peer_that_does_not_knock_hears_nothing() {
    let d = deployment();
    let addr = d.controller.local_addr();
    let other = Knock::of(&Identity::generate("other").unwrap().fingerprint());
    let name = |text: &str| ServerName::try_from(text.to_owned()).unwrap();

    let mut oversized = vec![0x16, 3, 1, 0x40, 0x00, 1, 0x00, 0xff, 0xf0, 3, 3];
    oversized.resize(12 << 10, 0);
    for (what, bytes) in [
        ("another name", client_hello(name("ci.example.com"))),
        ("the product's name", client_hello(name("sentinel"))),
        (
            "no name at all",
            client_hello(ServerName::IpAddress(
                std::net::IpAddr::from([127, 0, 0, 1]).into(),
            )),
        ),
        (
            "another controller's knock",
            client_hello(other.server_name(&Host::Name("ci.example.com".into()))),
        ),
        ("an oversized hello", oversized),
        (
            "an HTTP request",
            b"GET / HTTP/1.1\r\nhost: x\r\n\r\n".to_vec(),
        ),
        ("noise", vec![0xff; 600]),
    ] {
        let (heard, took) = answer_to(addr, &bytes);
        assert!(heard.is_empty(), "{what}: heard {heard:?}");
        assert!(
            took < HANDSHAKE + Duration::from_secs(1),
            "{what}: held for {took:?}"
        );
    }

    let (heard, _) = answer_to(addr, &client_hello(d.knock()));
    assert_eq!(heard.first(), Some(&0x16), "a knock starts a handshake");
}

/// A half-open peer and one that drips a valid hello byte by byte are both cut at the deadline, silently, and
/// give their slots back.
#[test]
fn slow_and_silent_peers_are_cut_at_the_deadline() {
    let d = deployment();
    let addr = d.controller.local_addr();
    let hello = client_hello(d.knock());
    let started = Instant::now();
    let silent = thread::spawn(move || answer_to(addr, b""));
    let mut dripping = TcpStream::connect(addr).unwrap();
    for byte in hello {
        if dripping.write_all(&[byte]).is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
        if started.elapsed() > Duration::from_secs(8) {
            panic!("the dripping peer was never cut");
        }
    }
    let (heard, took) = silent.join().unwrap();
    assert!(heard.is_empty());
    assert!(took < HANDSHAKE + Duration::from_secs(1), "{took:?}");
    let machine = d.enrolled("w");
    d.connect(&machine).expect("a worker still gets in");
}

/// Drives a handshake to the controller's verdict on the client certificate.
fn verdict(d: &Deployment, config: ClientConfig) -> rustls::Error {
    let mut conn = ClientConnection::new(Arc::new(config), d.knock()).unwrap();
    let mut socket = TcpStream::connect(d.controller.local_addr()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // Written with the last handshake message: a well-formed frame the controller must never parse.
    conn.writer().write_all(&[0, 0, 0, 1, 0xff]).unwrap();
    loop {
        match conn.complete_io(&mut socket) {
            Ok((0, 0)) => panic!("closed without an alert"),
            Ok(_) => {}
            Err(e) => {
                return e
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>())
                    .unwrap_or_else(|| panic!("no alert: {e}"))
                    .clone();
            }
        }
    }
}

#[test]
fn unknown_and_revoked_certificates_are_refused_in_the_handshake_with_their_own_alerts() {
    let d = deployment();
    let stranger = d.machine("stranger");
    assert_eq!(
        verdict(&d, scanner(Some(&stranger))),
        rustls::Error::AlertReceived(AlertDescription::UnknownCA)
    );
    assert_eq!(
        verdict(&d, scanner(None)),
        rustls::Error::AlertReceived(AlertDescription::CertificateRequired)
    );
    let refused = d.connect(&stranger).unwrap_err();
    assert!(
        matches!(refused, Error::Rejected(Rejection::NotEnrolled)),
        "{refused}"
    );

    let worker = d.enrolled("worker");
    let link = d.connect(&worker).unwrap();
    let id = worker.id;
    d.store
        .writer()
        .write(move |tx| workers::revoke(tx, Authority::HostLocal, id, UnixMillis::now()))
        .unwrap();
    // The commit alone decides: nothing told the controller to look again.
    assert_eq!(
        verdict(&d, scanner(Some(&worker))),
        rustls::Error::AlertReceived(AlertDescription::CertificateRevoked)
    );
    let refused = d.connect(&worker).unwrap_err();
    assert!(
        matches!(refused, Error::Rejected(Rejection::Revoked)),
        "{refused}"
    );
    drop(link);
}

#[test]
fn an_enrolled_certificate_gets_no_session_without_the_post_quantum_key_exchange() {
    let d = deployment();
    let worker = d.enrolled("worker");
    let handshake = |config: ClientConfig| {
        let mut conn = ClientConnection::new(Arc::new(config), d.knock()).unwrap();
        let mut socket = TcpStream::connect(d.controller.local_addr()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        while conn.is_handshaking() && conn.complete_io(&mut socket).is_ok() {}
        conn.negotiated_key_exchange_group()
            .map(|group| group.name())
    };
    let classical = vec![
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ];
    assert_eq!(handshake(offering(Some(&worker), classical)), None);
    assert_eq!(
        handshake(scanner(Some(&worker))),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
}

#[derive(Debug, Default)]
struct Tickets(AtomicUsize);

impl ClientSessionStore for Tickets {
    fn set_kx_hint(&self, _: ServerName<'static>, _: rustls::NamedGroup) {}
    fn kx_hint(&self, _: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        None
    }
    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}
    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _: &ServerName<'static>) {}
    fn insert_tls13_ticket(&self, _: ServerName<'static>, _: Tls13ClientSessionValue) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        None
    }
}

/// A resumed session would skip the certificate's check, so there must be nothing to resume from.
#[test]
fn an_enrolled_worker_is_given_no_session_ticket() {
    let d = deployment();
    let worker = d.enrolled("worker");
    let tickets = Arc::new(Tickets::default());
    let mut config = scanner(Some(&worker));
    config.resumption = Resumption::store(Arc::clone(&tickets) as Arc<dyn ClientSessionStore>);
    let mut conn = ClientConnection::new(Arc::new(config), d.knock()).unwrap();
    let mut socket = TcpStream::connect(d.controller.local_addr()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut socket).unwrap();
    }
    // Tickets would follow the handshake; the controller waits for a hello until its deadline.
    while conn
        .complete_io(&mut socket)
        .is_ok_and(|moved| moved != (0, 0))
    {}
    assert_eq!(tickets.0.load(Ordering::SeqCst), 0);
}

#[test]
fn a_probe_from_a_machine_that_is_not_enrolled_proves_the_controller() {
    let d = deployment();
    let client = |pin| tls::client(Identity::generate("probe").unwrap(), pin).unwrap();
    let endpoint = d.controller.local_addr().into();
    session::probe(&endpoint, &client(d.controller.fingerprint())).unwrap();
    let wrong = Identity::generate("other").unwrap().fingerprint();
    let failure = session::probe(&endpoint, &client(wrong)).unwrap_err();
    assert!(matches!(failure, Error::NoAnswer), "{failure}");
}
