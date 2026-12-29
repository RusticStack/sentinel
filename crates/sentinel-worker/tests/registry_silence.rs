//! Real pulls from a registry that stops in the middle of a layer. The answers have the paths and media types of the OCI
//! distribution and image specifications; only how fast they come is made up.

#![cfg(target_os = "linux")]

#[path = "support/insecure_loopback.rs"]
mod insecure_loopback;

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use insecure_loopback::InsecureLoopback;
use sentinel_worker::{
    images::{Images, prepare_anonymous_authfile},
    podman::{self, Store},
};

fn sha256(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

#[derive(Clone, Copy)]
enum Pace {
    /// Half of the layer, and then nothing on a connection that stays open.
    Stops,
    /// All of it, in small pieces with a second between them.
    Slow,
}

struct Registry {
    port: u16,
    digest: String,
    layers_asked: Arc<Mutex<Vec<Instant>>>,
}

impl Registry {
    fn start(pace: Pace, layer_bytes: usize) -> Registry {
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_size(layer_bytes as u64);
        header.set_mode(0o644);
        // The port of this process's registry makes the layer one that no earlier run left in the store.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let content: Vec<u8> = format!("{port} {} ", std::process::id())
            .into_bytes()
            .into_iter()
            .cycle()
            .take(layer_bytes)
            .collect();
        archive
            .append_data(&mut header, "file", content.as_slice())
            .unwrap();
        let layer = archive.into_inner().unwrap();
        let layer_digest = sha256(&layer);
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        };
        let config = format!(
            r#"{{"architecture":"{arch}","os":"linux","config":{{}},"rootfs":{{"type":"layers","diff_ids":["{layer_digest}"]}}}}"#
        );
        let config_digest = sha256(config.as_bytes());
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer_digest}","size":{}}}]}}"#,
            config.len(),
            layer.len()
        );
        let digest = sha256(manifest.as_bytes());
        let layers_asked = Arc::new(Mutex::new(Vec::new()));
        let asked = Arc::clone(&layers_asked);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (config, manifest, layer) = (config.clone(), manifest.clone(), layer.clone());
                let asked = Arc::clone(&asked);
                thread::spawn(move || {
                    let mut stream = stream.unwrap();
                    let Some(path) = request(&mut stream) else {
                        return;
                    };
                    let json = "application/json";
                    if path == "/v2/" {
                        answer(&mut stream, "200 OK", json, 2);
                        let _ = stream.write_all(b"{}");
                    } else if path.contains("/manifests/") {
                        answer(
                            &mut stream,
                            "200 OK",
                            "application/vnd.oci.image.manifest.v1+json",
                            manifest.len(),
                        );
                        let _ = stream.write_all(manifest.as_bytes());
                    } else if path.ends_with(&sha256(&layer)) {
                        asked.lock().unwrap().push(Instant::now());
                        answer(
                            &mut stream,
                            "200 OK",
                            "application/octet-stream",
                            layer.len(),
                        );
                        match pace {
                            Pace::Stops => {
                                let _ = stream.write_all(&layer[..layer.len() / 2]);
                                // Until the client gives up.
                                let _ = stream.read(&mut [0]);
                            }
                            Pace::Slow => {
                                for piece in layer.chunks(2048) {
                                    if stream.write_all(piece).is_err() {
                                        return;
                                    }
                                    thread::sleep(Duration::from_secs(1));
                                }
                            }
                        }
                    } else if path.contains("/blobs/") {
                        answer(
                            &mut stream,
                            "200 OK",
                            "application/octet-stream",
                            config.len(),
                        );
                        let _ = stream.write_all(config.as_bytes());
                    } else {
                        answer(&mut stream, "404 Not Found", json, 0);
                    }
                });
            }
        });
        Registry {
            port,
            digest,
            layers_asked,
        }
    }

    fn image(&self) -> String {
        format!("127.0.0.1:{}/some/image@{}", self.port, self.digest)
    }
}

fn request(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
        stream.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    Some(head.split(' ').nth(1)?.to_owned())
}

fn answer(stream: &mut TcpStream, status: &str, kind: &str, length: usize) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    );
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_registry_that_stops_ends_the_pull_for_every_job_and_a_slow_one_does_not() {
    assert_eq!(std::env::var("SENTINEL_PODMAN_TESTS").as_deref(), Ok("1"));
    let root = tempfile::tempdir().unwrap();
    let authfile = prepare_anonymous_authfile(root.path()).unwrap();
    let images = Images::new(authfile.clone());
    let stops = Registry::start(Pace::Stops, 1 << 20);
    // Longer on its way than a silent registry gets.
    let slow = Registry::start(
        Pace::Slow,
        (podman::PULL_SILENCE.as_secs() as usize + 15) * 2048,
    );
    let _trust = InsecureLoopback::new(&[stops.port, slow.port]);
    let pull = |image: &str, tenant: u8| {
        images.pull_for_tenant(
            image,
            [tenant; 16],
            [0; 32],
            &authfile,
            &Store::Shared,
            podman::IMAGE_PULL_TIMEOUT,
            &Default::default(),
        )
    };
    let started = Instant::now();
    thread::scope(|scope| {
        let jobs: Vec<_> = (1..=3)
            .map(|tenant| {
                let (pull, image) = (&pull, stops.image());
                scope.spawn(move || pull(&image, tenant))
            })
            .collect();
        let whole = scope.spawn(|| pull(&slow.image(), 4));
        for job in jobs {
            let error = job.join().unwrap().unwrap_err().to_string();
            assert_eq!(
                error,
                format!(
                    "preparation: image pull: 127.0.0.1:{} sent nothing for 60 seconds",
                    stops.port
                )
            );
        }
        // On a busy machine Podman itself may start late.
        let asked = stops.layers_asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 1, "one pull for three jobs");
        let took = asked[0].elapsed();
        println!("the silent pull ended after {took:?}");
        assert!(
            took < podman::PULL_SILENCE + Duration::from_secs(30),
            "{took:?}"
        );
        assert!(
            !whole.join().unwrap().unwrap(),
            "a slow pull is not a silent one"
        );
        assert!(started.elapsed() > podman::PULL_SILENCE);
    });
    assert!(
        Command::new("podman")
            .args(["rmi", &slow.image()])
            .status()
            .unwrap()
            .success()
    );
}
