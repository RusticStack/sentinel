//! The server answers as git-lfs/docs/api/batch.md and basic-transfers.md describe it.

use std::{
    io::{BufRead, BufReader},
    net::TcpListener,
    process::Command,
    sync::{Arc, Mutex},
};

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sentinel_protocol::source::Binding;

use super::*;

const LINE: &str = "version https://git-lfs.github.com/spec/v1";

fn sha(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn pointer_to(bytes: &[u8]) -> String {
    format!("{LINE}\noid sha256:{}\nsize {}\n", sha(bytes), bytes.len())
}

type Answer = Box<dyn Fn(&str, &str) -> (u16, String, Vec<u8>) + Send>;

/// A server for `https://localhost:port` that notes the first line and the credential of every request.
struct Fake {
    port: u16,
    trust: String,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    /// `answer` gets the first line of a request and its body and gives a status, a `Location` and a body.
    fn start(answer: impl FnOnce(u16) -> Answer) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answer = answer(port);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let noted = Arc::clone(&seen);
        let config = Arc::new(config);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let session = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                let mut stream = rustls::StreamOwned::new(session, stream.unwrap());
                let mut reader = BufReader::new(&mut stream);
                let (mut first, mut length, mut credential) = (String::new(), 0, String::new());
                if reader.read_line(&mut first).is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) < 3 {
                        break;
                    }
                    let (name, value) = line.trim().split_once(':').unwrap();
                    match name.to_ascii_lowercase().as_str() {
                        "content-length" => length = value.trim().parse().unwrap(),
                        "authorization" => value.trim().clone_into(&mut credential),
                        _ => {}
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let first = first.trim().trim_suffix(" HTTP/1.1").to_owned();
                let (status, location, sent) = answer(&first, str::from_utf8(&body).unwrap());
                noted
                    .lock()
                    .unwrap()
                    .push(format!("{first} [{credential}]"));
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nlocation: {location}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
                    sent.len()
                );
                let _ = stream.write_all(&sent);
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        });
        Self {
            port,
            trust: format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                STANDARD.encode(cert.der())
            ),
            seen,
        }
    }

    fn access(&self) -> Access {
        Access {
            binding: Binding {
                remote: format!("https://localhost:{}/team/app.git", self.port),
                allowed_refs: vec!["refs/heads/main".into()],
                pipeline_path: ".sentinel.yml".into(),
                trust: self.trust.clone(),
            },
            version: 1,
            expires_ms: i64::MAX,
            credential: Credential::Https {
                username: "x-access-token".into(),
                secret: "s3cret".into(),
            },
        }
    }

    fn fetch(&self, ws: &Path, store: Option<&Path>) -> Result<()> {
        let access = self.access();
        let deadline = Instant::now() + Duration::from_secs(30);
        let cancel = AtomicBool::new(false);
        fetch(
            ws,
            &access.binding.remote,
            Some(&access),
            store,
            &cancel,
            deadline,
        )
    }

    fn seen(&self) -> Vec<String> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}

fn checkout(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join(".gitattributes"),
        "*.bin filter=lfs -text\n",
    )
    .unwrap();
    for (path, text) in files {
        fs::write(dir.path().join(path), text).unwrap();
    }
    git(dir.path(), &["init", "-q", "."]);
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-q", "-m", "x"]);
    dir
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// Answers a batch with one address for each file and nothing else about it.
fn batch(body: &str, href: impl Fn(&str) -> String) -> (u16, String, Vec<u8>) {
    let ask: Value = serde_json::from_str(body).unwrap();
    assert_eq!(ask["operation"], "download");
    let objects: Vec<Value> = ask["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            json!({"oid": o["oid"], "size": o["size"],
            "actions": {"download": {"href": href(o["oid"].as_str().unwrap())}}})
        })
        .collect();
    let answer = json!({"transfer": "basic", "objects": objects});
    (200, String::new(), answer.to_string().into_bytes())
}

const CREDENTIAL: &str = "[Basic eC1hY2Nlc3MtdG9rZW46czNjcmV0]";

#[test]
fn files_get_their_content_and_come_from_the_store_the_next_time() {
    let server = Fake::start(|port| {
        Box::new(move |first, body| match first {
            "POST /team/app.git/info/lfs/objects/batch" => {
                batch(body, |oid| format!("https://localhost:{port}/o/{oid}"))
            }
            _ => (200, String::new(), b"the content".to_vec()),
        })
    });
    let store = tempfile::tempdir().unwrap();
    let files = [
        ("a.bin", pointer_to(b"the content")),
        ("a copy.bin", pointer_to(b"the content")),
        ("plain.bin", "committed as it is".to_owned()),
        ("not-lfs.txt", pointer_to(b"the content")),
    ];
    let files: Vec<_> = files.iter().map(|(p, t)| (*p, t.as_str())).collect();
    let ws = checkout(&files);
    server.fetch(ws.path(), Some(store.path())).unwrap();
    let read = |ws: &Path, path: &str| fs::read_to_string(ws.join(path)).unwrap();
    assert_eq!(read(ws.path(), "a.bin"), "the content");
    assert_eq!(read(ws.path(), "a copy.bin"), "the content");
    assert_eq!(read(ws.path(), "plain.bin"), "committed as it is");
    assert_eq!(read(ws.path(), "not-lfs.txt"), pointer_to(b"the content"));
    assert_eq!(git(ws.path(), &["status", "--porcelain"]), "");
    assert_eq!(
        server.seen(),
        [
            format!("POST /team/app.git/info/lfs/objects/batch {CREDENTIAL}"),
            format!("GET /o/{} {CREDENTIAL}", sha(b"the content")),
        ]
    );

    let again = checkout(&files);
    server.fetch(again.path(), Some(store.path())).unwrap();
    assert_eq!(read(again.path(), "a.bin"), "the content");
    assert_eq!(server.seen(), [""; 0]);

    // Without a store nothing of it stays behind.
    let alone = checkout(&files);
    server.fetch(alone.path(), None).unwrap();
    assert_eq!(read(alone.path(), "a.bin"), "the content");
    assert!(!alone.path().join(".git/sentinel-lfs").exists());
}

#[test]
fn other_content_than_the_pointer_names_fails_and_is_not_kept() {
    for sent in ["the c0ntent", "the content and more", "the"] {
        let server = Fake::start(|port| {
            Box::new(move |first, body| {
                if first.starts_with("POST") {
                    batch(body, |oid| format!("https://localhost:{port}/{oid}"))
                } else {
                    (200, String::new(), sent.as_bytes().to_vec())
                }
            })
        });
        let store = tempfile::tempdir().unwrap();
        let ws = checkout(&[("a.bin", &pointer_to(b"the content"))]);
        let error = server.fetch(ws.path(), Some(store.path())).unwrap_err();
        assert!(error.to_string().contains("something else"), "{error}");
        assert!(store.path().read_dir().unwrap().next().is_none());
        let left = fs::read_to_string(ws.path().join("a.bin")).unwrap();
        assert_eq!(left, pointer_to(b"the content"));
    }
}

#[test]
fn the_credential_stays_with_the_server_and_no_answer_leads_into_the_network() {
    let other = Fake::start(|_| Box::new(|_, _| (200, String::new(), b"the content".to_vec())));
    let port = other.port;
    let leads: [(&str, String); 4] = [
        (
            "an address of this machine",
            format!("https://127.0.0.1:{port}/x"),
        ),
        ("another port", format!("https://localhost:{port}/x")),
        ("no TLS", format!("http://localhost:{port}/x")),
        ("a user", format!("https://u:p@localhost:{port}/x")),
    ];
    for (what, href) in leads {
        for redirected in [false, true] {
            let href = href.clone();
            let server = Fake::start(move |port| {
                Box::new(move |first, body| {
                    if first.starts_with("POST") {
                        let own = format!("https://localhost:{port}/own");
                        batch(body, |_| {
                            if redirected {
                                own.clone()
                            } else {
                                href.clone()
                            }
                        })
                    } else {
                        (302, href.clone(), Vec::new())
                    }
                })
            });
            let ws = checkout(&[("a.bin", &pointer_to(b"the content"))]);
            assert!(
                server.fetch(ws.path(), None).is_err(),
                "{what}, {redirected}"
            );
            assert_eq!(other.seen(), [""; 0], "{what}, {redirected}");
        }
    }
}

#[test]
fn a_header_the_server_gives_replaces_the_credential() {
    let source = Fake::start(|_| Box::new(|_, _| (404, String::new(), Vec::new())));
    let server = Server::new(&source.access().binding.remote, Some(&source.access())).unwrap();
    let file = pointer(&pointer_to(b"x")).unwrap();
    let transfer = |href: &str, header: Value, authenticated: bool| {
        let answer = json!({"objects": [{"oid": file.oid, "authenticated": authenticated,
            "actions": {"download": {"href": href, "header": header}}}]});
        server.transfer(&file, &answer).map(|transfer| {
            let headers = transfer.headers.iter();
            headers
                .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap()))
                .collect::<Vec<_>>()
        })
    };
    let own = format!("https://localhost:{}/x", source.port);
    let away = "https://storage.example/x";
    assert_eq!(transfer(&own, json!({}), false).ok().unwrap().len(), 1);
    assert_eq!(transfer(&own, json!({}), true).ok().unwrap(), [""; 0]);
    assert_eq!(transfer(away, json!({}), false).ok().unwrap(), [""; 0]);
    let given = json!({"Authorization": "RemoteAuth t", "Host": "evil.example"});
    assert_eq!(
        transfer(&own, given, false).ok().unwrap(),
        ["authorization: RemoteAuth t"]
    );
    assert!(transfer(&own, json!({"a b": "c"}), false).is_err());
    assert!(transfer(&own, json!({"x": "a\r\nb: c"}), false).is_err());
    let missing = json!({"objects": [{"oid": file.oid, "error": {"code": 404, "message": "?"}}]});
    assert!(matches!(
        server.transfer(&file, &missing),
        Err(Failure::Final(_))
    ));
}

#[test]
fn a_pointer_is_read_strictly_and_too_much_is_refused_before_anything_is_asked() {
    let whole = pointer_to(b"x");
    assert_eq!(pointer(&whole).unwrap().size, 1);
    for text in [
        "",
        "x",
        LINE,
        &whole.replace("sha256:", "sha1:"),
        &whole.replace("oid sha256:", "oid sha256:../../"),
        &whole.replace("size 1", "size -1"),
        &whole.replace("size 1", "size 99999999999999999999"),
    ] {
        assert_eq!(pointer(text), None, "{text:?}");
    }
    let server = Fake::start(|_| Box::new(|_, _| (500, String::new(), Vec::new())));
    let huge = whole.replace("size 1", &format!("size {}", MAX_BYTES + 1));
    let ws = checkout(&[("a.bin", &huge)]);
    let error = server.fetch(ws.path(), None).unwrap_err().to_string();
    assert!(error.contains("at most"), "{error}");
    assert_eq!(server.seen(), [""; 0]);
}
