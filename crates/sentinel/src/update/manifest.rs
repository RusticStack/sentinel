//! What a release consists of, once its signature stands for it.

use sentinel_auth::release::{self, Unsigned};
use sentinel_protocol::update::Version;
use serde::Deserialize;

use crate::host::{Failure, Result};

pub const FILE: &str = "release-manifest.json";
pub const SIGNATURE: &str = "release-manifest.json.sig";
pub const MAX_BYTES: u64 = 32 << 10;
const SCHEMA: &str = "sentinel.release/1";
/// No package is larger.
pub const MAX_ARCHIVE_BYTES: u64 = 512 << 20;

#[derive(Debug, Deserialize)]
struct Head {
    schema: String,
}

#[derive(Debug, Deserialize)]
pub struct Manifest {
    pub version: Version,
    /// The day it was made on, as `2027-01-31`.
    pub date: String,
    artifacts: Vec<Artifact>,
}

#[derive(Debug, Deserialize)]
pub struct Artifact {
    pub file: String,
    kind: String,
    os: String,
    arch: String,
    pub sha256: String,
    pub bytes: u64,
}

impl Manifest {
    /// Reads a manifest that one of `keys` has signed. Nothing in it is looked at before that.
    pub fn verified(keys: &str, bytes: &[u8], signature: &[u8]) -> Result<Manifest> {
        release::verify(keys, bytes, signature).map_err(|unsigned| {
            Failure::refused(match unsigned {
                Unsigned::NoKey => {
                    "this build knows no key that signs releases, so it installs none by itself. Upgrade with the package by hand".to_owned()
                }
                Unsigned::Malformed => format!("{SIGNATURE} is no signature"),
                Unsigned::Mismatch => format!(
                    "the signature of {FILE} is from no key that this version knows. If the key has changed, a release in between brings the new one (docs/upgrades.md)"
                ),
            })
        })?;
        let unreadable = || Failure::refused(format!("{FILE} cannot be read by this version"));
        let head: Head = serde_json::from_slice(bytes).map_err(|_| unreadable())?;
        if head.schema != SCHEMA {
            return Err(Failure::refused(format!(
                "{FILE} is of a format that this version does not know. Upgrade by hand, or through a release in between"
            )));
        }
        let manifest: Manifest = serde_json::from_slice(bytes).map_err(|_| unreadable())?;
        let is_day = manifest.date.len() == 10
            && manifest.date.bytes().enumerate().all(|(at, b)| match at {
                4 | 7 => b == b'-',
                _ => b.is_ascii_digit(),
            });
        is_day.then_some(manifest).ok_or_else(unreadable)
    }

    /// The Linux package of `kind` for `arch`.
    pub fn package(&self, kind: &str, arch: &str) -> Result<&Artifact> {
        let name = format!("sentinel-{}-{arch}-linux-{kind}.tar.gz", self.version);
        let found = self
            .artifacts
            .iter()
            .find(|a| a.kind == kind && a.os == "linux" && a.arch == arch)
            .ok_or_else(|| {
                Failure::refused(format!("release {} has no {kind} for {arch}", self.version))
            })?;
        let digest = |text: &str| {
            text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        if found.file != name || !digest(&found.sha256) || found.bytes > MAX_ARCHIVE_BYTES {
            return Err(Failure::refused(format!(
                "{FILE} says something of {name} that cannot be"
            )));
        }
        Ok(found)
    }
}

#[cfg(test)]
pub mod testing {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    /// A key for this test alone.
    pub struct Signer(Ed25519KeyPair);

    impl Signer {
        pub fn new() -> Signer {
            Signer(Ed25519KeyPair::generate().unwrap())
        }

        pub fn key(&self) -> String {
            sentinel_auth::release::encoded(self.0.public_key().as_ref())
        }

        pub fn sign(&self, bytes: &[u8]) -> String {
            sentinel_auth::release::encoded(self.0.sign(bytes).as_ref()) + "\n"
        }
    }

    /// A server of files for this machine, which `files` makes once the address is known.
    pub type Files = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

    pub fn serve(files: impl FnOnce(&str) -> Vec<(String, Vec<u8>)>) -> (String, Files) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let files = Files::new(std::sync::Mutex::new(files(&address)));
        let served = Files::clone(&files);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let request: Vec<String> = lines
                    .map_while(Result::ok)
                    .take_while(|line| !line.is_empty())
                    .collect();
                let path = request.first().and_then(|line| line.split(' ').nth(1));
                let files = served.lock().unwrap();
                let body = files.iter().find(|(name, _)| Some(&**name) == path);
                let (status, body) = body.map_or((404, &[][..]), |(_, body)| (200, body));
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(body);
            }
        });
        (address, files)
    }

    /// A package whose program is this script.
    pub fn package(script: &str) -> Vec<u8> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("sentinel/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let program = bin.join("sentinel");
        std::fs::write(&program, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&program, PermissionsExt::from_mode(0o755)).unwrap();
        let packed = std::process::Command::new("tar")
            .args(["-czf", "-", "-C"])
            .arg(dir.path())
            .arg("sentinel")
            .output()
            .unwrap();
        assert!(packed.status.success());
        packed.stdout
    }

    pub fn manifest(version: &str, packages: &[(&str, &str, &[u8])]) -> String {
        let artifacts: Vec<_> = packages
            .iter()
            .map(|(kind, arch, bytes)| {
                serde_json::json!({
                    "file": format!("sentinel-{version}-{arch}-linux-{kind}.tar.gz"),
                    "kind": kind, "os": "linux", "arch": arch,
                    "sha256": crate::update::package::hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref()),
                    "bytes": bytes.len(),
                })
            })
            .collect();
        serde_json::json!({
            "schema": "sentinel.release/1", "version": version, "date": "2013-02-27", "commit": "0".repeat(40), "artifacts": artifacts, "helpers": [],
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        testing::{Signer, manifest},
        *,
    };

    fn refused(keys: &str, text: &str, signature: &str) -> String {
        Manifest::verified(keys, text.as_bytes(), signature.as_bytes())
            .unwrap_err()
            .message
    }

    #[test]
    fn a_manifest_counts_with_the_signature_of_a_known_key_alone() {
        let (ours, other) = (Signer::new(), Signer::new());
        let text = manifest("1.2.3", &[("server", "x86_64", b"package")]);
        let signature = ours.sign(text.as_bytes());
        let read = Manifest::verified(&ours.key(), text.as_bytes(), signature.as_bytes()).unwrap();
        assert_eq!(read.version.to_string(), "1.2.3");
        let package = read.package("server", "x86_64").unwrap();
        assert_eq!((package.bytes, package.sha256.len()), (7, 64));
        assert!(refused(&other.key(), &text, &signature).contains("from no key"));
        assert!(refused(&ours.key(), &text, &other.sign(text.as_bytes())).contains("from no key"));
        let changed = text.replace("1.2.3", "1.2.4");
        assert!(refused(&ours.key(), &changed, &signature).contains("from no key"));
        assert!(refused(&ours.key(), &text, "no signature").contains("no signature"));
        assert!(refused("# none\n", &text, &signature).contains("knows no key"));
    }

    #[test]
    fn a_signed_manifest_of_another_format_or_without_this_machine_is_refused() {
        let ours = Signer::new();
        let signed = |text: &str| {
            Manifest::verified(
                &ours.key(),
                text.as_bytes(),
                ours.sign(text.as_bytes()).as_bytes(),
            )
        };
        let later = signed(r#"{"schema":"sentinel.release/2","version":["1"]}"#);
        assert!(later.unwrap_err().message.contains("format"));
        assert!(signed("{}").is_err() && signed("[]").is_err());
        let text = manifest("1.2.3", &[("server", "x86_64", b"package")]);
        assert!(signed(&text.replace("\"version\":\"1.2.3\"", "\"version\":\"latest\"")).is_err());
        let read = signed(&text).unwrap();
        for (kind, arch) in [("server", "aarch64"), ("worker", "x86_64")] {
            assert!(
                read.package(kind, arch)
                    .unwrap_err()
                    .message
                    .contains("has no")
            );
        }
        for (what, instead) in [
            ("linux-server.tar.gz", "../../etc/passwd"),
            ("\"bytes\":7", "\"bytes\":99999999999"),
            ("\"sha256\":\"", "\"sha256\":\"A"),
        ] {
            let text = text.replace(what, instead);
            let read = signed(&text).unwrap();
            assert!(
                read.package("server", "x86_64")
                    .unwrap_err()
                    .message
                    .contains("cannot be"),
                "{what}"
            );
        }
    }
}
