//! DeleteObjects against a scripted loopback server; the ignored measurement prices one round trip per key against one per batch.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_s3::{Client, Config, Credentials, Error};

struct Server {
    port: u16,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn read_head(stream: &mut TcpStream) -> Option<(String, String, usize, bool)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).ok()? == 0 || head.len() > 64 * 1024 {
            return None;
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.lines();
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_owned();
    let target = first.next()?.to_owned();
    let headers: Vec<String> = lines.map(|line| line.to_ascii_lowercase()).collect();
    let len = headers
        .iter()
        .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())
        .unwrap_or(0);
    let chunked = headers.iter().any(|line| {
        line.strip_prefix("transfer-encoding:")
            .is_some_and(|v| v.contains("chunked"))
    });
    Some((method, target, len, chunked))
}

fn serve(latency: Duration, fail_key: Option<String>) -> Server {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicUsize::new(0));
    let thread = {
        let stop = Arc::clone(&stop);
        let requests = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                let Ok(mut stream) = stream else { continue };
                let Some((method, target, len, chunked)) = read_head(&mut stream) else {
                    continue;
                };
                let mut body = Vec::new();
                if chunked {
                    loop {
                        let mut line = Vec::new();
                        let mut byte = [0u8; 1];
                        while !line.ends_with(b"\r\n") {
                            if stream.read(&mut byte).unwrap_or(0) == 0 || line.len() > 128 {
                                break;
                            }
                            line.push(byte[0]);
                        }
                        let Ok(text) = std::str::from_utf8(&line) else {
                            break;
                        };
                        let Some(size) = text
                            .trim()
                            .split(';')
                            .next()
                            .and_then(|v| usize::from_str_radix(v, 16).ok())
                        else {
                            break;
                        };
                        if size == 0 {
                            let mut end = [0u8; 2];
                            let _ = stream.read_exact(&mut end);
                            break;
                        }
                        let at = body.len();
                        body.resize(at + size, 0);
                        if stream.read_exact(&mut body[at..]).is_err() {
                            break;
                        }
                        let mut crlf = [0u8; 2];
                        let _ = stream.read_exact(&mut crlf);
                    }
                } else {
                    body.resize(len, 0);
                    if stream.read_exact(&mut body).is_err() {
                        continue;
                    }
                }
                requests.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "request {method} {target} len={len} chunked={chunked} body={}",
                    String::from_utf8_lossy(&body)
                );
                std::thread::sleep(latency);
                let (status, answer) = if method == "POST" && target.contains("delete") {
                    let text = String::from_utf8_lossy(&body);
                    let mut out = String::from(
                        r#"<?xml version="1.0"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
                    );
                    for part in text.split("<Key>").skip(1) {
                        let Some((key, _)) = part.split_once("</Key>") else {
                            continue;
                        };
                        if fail_key.as_deref() == Some(key) {
                            out.push_str(&format!(
                                "<Error><Key>{key}</Key><Code>AccessDenied</Code></Error>"
                            ));
                        } else {
                            out.push_str(&format!("<Deleted><Key>{key}</Key></Deleted>"));
                        }
                    }
                    out.push_str("</DeleteResult>");
                    (200, out)
                } else {
                    (204, String::new())
                };
                let head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    answer.len()
                );
                if stream
                    .write_all(head.as_bytes())
                    .and_then(|()| stream.write_all(answer.as_bytes()))
                    .is_err()
                {
                    continue;
                }
            }
        })
    };
    Server {
        port,
        stop,
        requests,
        thread: Some(thread),
    }
}

fn client(port: u16) -> Client {
    Client::new(Config {
        endpoint: format!("http://127.0.0.1:{port}"),
        region: "us-east-1".into(),
        bucket: "bucket-one".into(),
        prefix: String::new(),
        path_style: true,
        ca_file: None,
        credentials: Credentials::new("AKIDEXAMPLE".into(), b"secret".to_vec(), None).unwrap(),
        connect_timeout: Duration::from_secs(2),
        read_timeout: Duration::from_secs(2),
    })
    .unwrap()
}

fn keys(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("objects/{i:04}")).collect()
}

#[test]
fn delete_objects_reports_per_key_errors_in_order() {
    let server = serve(Duration::ZERO, Some("objects/0001".into()));
    let client = client(server.port);
    let out = client.delete_objects(&keys(3)).unwrap();
    assert_eq!(out.len(), 3);
    assert!(out[0].is_ok());
    assert!(
        matches!(out[1], Err(Error::Refused { status: 200, .. })),
        "unexpected per-key outcomes: {out:?}"
    );
    assert!(out[2].is_ok());
    assert_eq!(server.requests.load(Ordering::Relaxed), 1);
    assert!(client.delete_objects(&[]).is_err());
    assert!(client.delete_objects(&keys(1001)).is_err());
}

fn shuffled_round(seed: &str, round: usize) -> Vec<&'static str> {
    let mut modes = ["single", "batch"];
    let n = u64::from_str_radix(&seed[..8], 16)
        .unwrap()
        .wrapping_add(round as u64);
    if n % 2 == 1 {
        modes.swap(0, 1);
    }
    modes.to_vec()
}

#[test]
#[ignore = "loopback latency measurement; run through bench/micro-run.sh"]
fn delete_batch_cost_compares_single_and_batched() {
    let count: usize = std::env::var("SENTINEL_S3_DELETE_BATCH_KEYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    let rounds: usize = std::env::var("SENTINEL_S3_DELETE_BATCH_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let latency_ms: u64 = std::env::var("SENTINEL_S3_DELETE_BATCH_LATENCY_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let seed = std::env::var("SENTINEL_S3_DELETE_BATCH_SEED").unwrap_or_else(|_| "01".repeat(8));
    assert!((1..=1000).contains(&count) && rounds > 0 && latency_ms <= 1000);
    assert!(seed.len() <= 64 && seed.bytes().all(|b| b.is_ascii_hexdigit()) && seed.len() >= 8);
    let server = serve(Duration::from_millis(latency_ms), None);
    let client = client(server.port);
    let keys = keys(count);
    for round in 0..rounds {
        for mode in shuffled_round(&seed, round) {
            let before = server.requests.load(Ordering::Relaxed);
            let started = Instant::now();
            match mode {
                "single" => {
                    for key in &keys {
                        client.delete_object(key).unwrap();
                    }
                }
                "batch" => {
                    let out = client.delete_objects(&keys).unwrap();
                    assert!(out.iter().all(Result::is_ok));
                }
                _ => unreachable!(),
            }
            let wall_ns = started.elapsed().as_nanos();
            let requests = server.requests.load(Ordering::Relaxed) - before;
            println!(
                "{{\"test\":\"sentinel-s3/tests/delete_batch.rs::delete_batch_cost\",\"round\":{round},\"mode\":\"{mode}\",\"keys\":{count},\"latency_ms\":{latency_ms},\"requests\":{requests},\"shuffle_seed\":\"{seed}\",\"wall_ns\":{wall_ns}}}"
            );
        }
    }
}
