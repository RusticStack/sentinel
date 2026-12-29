//! Whose certificates the machine trusts. Everything Sentinel fetches over HTTPS is checked against these, as with curl
//! and Git, so a forge or a proxy behind a company's own authority is reachable once the machine knows it.

use std::sync::OnceLock;

use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};

/// Where a machine keeps the authorities it trusts, as one PEM file.
const FILES: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The authorities in the file `SSL_CERT_FILE` names, or the machine's own; Mozilla's list stands in where there is
/// neither. Read once, so a change counts from the next start.
pub fn machine() -> TlsConfig {
    static ROOTS: OnceLock<RootCerts> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| {
        let named = std::env::var_os("SSL_CERT_FILE").filter(|path| !path.is_empty());
        let pem = match named {
            // An unreadable file trusts nobody: falling back would trust more than was asked for.
            Some(path) => Some(std::fs::read(path).unwrap_or_default()),
            None => FILES
                .iter()
                .find_map(|path| std::fs::read(path).ok().filter(|pem| !pem.is_empty())),
        };
        pem.map_or(RootCerts::WebPki, |pem| authorities(&pem))
    });
    TlsConfig::builder().root_certs(roots.clone()).build()
}

fn authorities(pem: &[u8]) -> RootCerts {
    parse_pem(pem)
        .filter_map(|item| match item {
            Ok(PemItem::Certificate(authority)) => Some(authority),
            _ => None,
        })
        .into()
}
