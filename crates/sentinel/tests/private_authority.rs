//! A controller whose certificate comes from an authority only the machine's owner knows.

use std::{
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::Command,
    sync::Arc,
    thread,
};

use sentinel_link::identity::Identity;

/// Answers every connection it can agree a session with, and none of the others.
fn controller(dir: &Path) -> String {
    let identity = Identity::generate("localhost").unwrap();
    let (cert, key) = (dir.join("controller.pem"), dir.join("controller.key"));
    identity.save(&cert, &key).unwrap();
    use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![identity.certificate().clone()], key)
    .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("localhost:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for socket in listener.incoming() {
            let session = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut stream = rustls::StreamOwned::new(session, socket.unwrap());
            if stream.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {
                let body = r#"{"code":"unauthenticated","message":"sign in"}"#;
                let _ = write!(
                    stream,
                    "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        }
    });
    format!("https://localhost:{port}")
}

#[test]
fn a_controller_is_trusted_through_the_machines_authorities_and_not_without_them() {
    let dir = tempfile::tempdir().unwrap();
    let base = controller(dir.path());
    let ask = |trusted: &str| {
        let run = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .env("SENTINEL_TOKEN", format!("sntl_{}", "ab".repeat(32)))
            .env("SENTINEL_SERVER", &base)
            .env("SENTINEL_CONFIG_DIR", dir.path().join("no-profiles"))
            .env("SSL_CERT_FILE", dir.path().join(trusted))
            .args(["run", "list", "--tenant", "acme", "--repo", "app"])
            .output()
            .unwrap();
        String::from_utf8(run.stderr).unwrap()
    };
    let known = ask("controller.pem");
    assert!(known.contains("answered HTTP 401"), "{known}");
    let unknown = ask("missing.pem");
    assert!(unknown.contains("UnknownIssuer"), "{unknown}");
}

/// What the machine trusts is read once per process, so the test runs itself again for each answer.
#[test]
fn github_and_registries_are_trusted_through_the_machines_authorities_too() {
    const ORIGIN: &str = "PRIVATE_AUTHORITY_ORIGIN";
    if let Ok(origin) = std::env::var(ORIGIN) {
        let github = sentinel_github::http::Client::new().get_authenticated(&origin, "token");
        println!("github: {github:?}");
        let images = sentinel_intake::Images::of_origin(&origin);
        let image = sentinel_pipeline::ImageRef::parse("registry.example.com/app:1").unwrap();
        let answer = images.digest(&sentinel_intake::images::Wanted { image, auth: None });
        println!("registry: {answer:?}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let origin = controller(dir.path());
    let ask = |trusted: &str| {
        let run = Command::new(std::env::current_exe().unwrap())
            .args([
                "github_and_registries_are_trusted_through_the_machines_authorities_too",
                "--exact",
                "--nocapture",
            ])
            .env(ORIGIN, &origin)
            .env("SSL_CERT_FILE", dir.path().join(trusted))
            .output()
            .unwrap();
        String::from_utf8(run.stdout).unwrap()
    };
    let known = ask("controller.pem");
    for answer in ["status 401", "asks for a sign-in"] {
        assert!(known.contains(answer), "{known}");
    }
    let unknown = ask("missing.pem");
    for answer in ["github: Err(Transport(\"io\"))", "could not be reached"] {
        assert!(unknown.contains(answer), "{unknown}");
    }
}
