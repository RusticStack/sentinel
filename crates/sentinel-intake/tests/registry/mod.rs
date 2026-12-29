//! A registry on loopback that answers as the distribution specification says and as Docker Hub, GHCR, GitLab and
//! registry.k8s.io were seen to on 2026-12-25: a `401` with a Bearer challenge for `HEAD`, the token at the named realm,
//! then the digest in `Docker-Content-Digest`; or a redirect to another path first. Docker documents a `429` over the
//! limit on pulls, for `HEAD` too, and `Retry-After` in seconds with that of its other API.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct Data {
    /// `repository:tag` to digest.
    tags: HashMap<String, String>,
    /// Repositories only this Basic credential may read.
    private: HashMap<String, String>,
    moved: HashMap<String, String>,
    /// Answers every request with this status and these headers.
    down: Option<(u16, String)>,
    /// Says the digest only through the manifest's bytes.
    silent: bool,
    requests: Vec<(String, Option<String>)>,
}

#[derive(Clone)]
pub struct Registry {
    pub origin: String,
    data: Arc<Mutex<Data>>,
}

pub const MANIFEST: &str = r#"{"schemaVersion":2}"#;

impl Registry {
    pub fn start() -> Registry {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let registry = Registry {
            origin,
            data: Arc::default(),
        };
        let serving = registry.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let serving = serving.clone();
                std::thread::spawn(move || serving.serve(stream));
            }
        });
        registry
    }

    pub fn tag(&self, image: &str, digest: &str) {
        let mut data = self.data.lock().unwrap();
        data.tags.insert(image.into(), digest.into());
    }

    pub fn private(&self, repository: &str, credential: &str) {
        let mut data = self.data.lock().unwrap();
        data.private.insert(repository.into(), credential.into());
    }

    pub fn moved(&self, from: &str, to: &str) {
        let mut data = self.data.lock().unwrap();
        data.moved.insert(from.into(), to.into());
    }

    pub fn down(&self, status: Option<u16>) {
        self.data.lock().unwrap().down = status.map(|status| (status, String::new()));
    }

    /// Answers everybody that they ask too often.
    pub fn limited(&self, headers: &str) {
        self.data.lock().unwrap().down = Some((429, headers.to_owned()));
    }

    pub fn silent(&self) {
        self.data.lock().unwrap().silent = true;
    }

    /// Request lines with the authorization each carried, oldest first; asking forgets them.
    pub fn requests(&self) -> Vec<(String, Option<String>)> {
        std::mem::take(&mut self.data.lock().unwrap().requests)
    }

    fn serve(&self, mut stream: TcpStream) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let line = line.trim_end().trim_end_matches(" HTTP/1.1").to_owned();
            let mut authorization = None;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 {
                    return;
                }
                let header = header.trim_end();
                if header.is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(": ")
                    && name.eq_ignore_ascii_case("authorization")
                {
                    authorization = Some(value.to_owned());
                }
            }
            let answer = self.answer(&line, authorization.as_deref());
            let mut data = self.data.lock().unwrap();
            data.requests.push((line, authorization));
            drop(data);
            if stream.write_all(answer.as_bytes()).is_err() {
                return;
            }
        }
    }

    fn answer(&self, line: &str, authorization: Option<&str>) -> String {
        let reply = |status: u16, headers: &str, body: &str| {
            let body = if line.starts_with("HEAD") { "" } else { body };
            let length = if line.starts_with("HEAD") {
                String::new()
            } else {
                format!("content-length: {}\r\n", body.len())
            };
            format!("HTTP/1.1 {status} X\r\n{headers}{length}\r\n{body}")
        };
        let data = self.data.lock().unwrap();
        if let Some((status, headers)) = &data.down {
            return reply(*status, headers, "");
        }
        let (_, target) = line.split_once(' ').unwrap();
        if let Some(query) = target.strip_prefix("/token?") {
            let scope = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("scope="))
                .unwrap()
                .replace("%3A", ":")
                .replace("%2F", "/");
            let repository = scope
                .trim_start_matches("repository:")
                .trim_end_matches(":pull");
            let token = match (data.private.get(repository), authorization) {
                (None, _) => format!("open-{repository}"),
                (Some(wanted), Some(given)) if given == format!("Basic {wanted}") => {
                    format!("open-{repository}")
                }
                (Some(_), Some(_)) => return reply(401, "", "{}"),
                (Some(_), None) => "nothing".to_owned(),
            };
            return reply(200, "", &format!(r#"{{"token":"{token}"}}"#));
        }
        let (repository, tag) = target
            .strip_prefix("/v2/")
            .and_then(|rest| rest.split_once("/manifests/"))
            .unwrap();
        if let Some(to) = data.moved.get(repository) {
            let location = format!("location: /v2/{to}/manifests/{tag}\r\n");
            return reply(307, &location, "");
        }
        if authorization != Some(&format!("Bearer open-{repository}")) {
            let challenge = format!(
                "www-authenticate: Bearer realm=\"{}/token\",service=\"fake\",scope=\"repository:{repository}:pull\"\r\n",
                self.origin
            );
            return reply(401, &challenge, r#"{"errors":[]}"#);
        }
        match data.tags.get(&format!("{repository}:{tag}")) {
            None => reply(404, "", r#"{"errors":[{"code":"MANIFEST_UNKNOWN"}]}"#),
            Some(_) if data.silent => reply(200, "", MANIFEST),
            Some(digest) => reply(
                200,
                &format!("docker-content-digest: {digest}\r\n"),
                MANIFEST,
            ),
        }
    }
}
