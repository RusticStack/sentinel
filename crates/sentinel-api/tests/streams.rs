//! The event streams of a run and of a log over real connections: resuming, waiting, refusing, idling and ending.

#[path = "support/web_fixture.rs"]
mod fixture;

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use fixture::{Fixture, PASSWORD, call};
use sentinel_core::{
    Actor, AttemptId, Event as JobEvent, JobId, RunId, UnixMillis, UserId,
    auth::{Permissions as P, Principal, Role},
};
use sentinel_protocol::logs::{Frame, Stream};
use sentinel_store::{auth as authz, dispatch, jobs};
use serde_json::{Value, json};

#[derive(Debug)]
struct Event {
    name: String,
    id: Option<String>,
    data: Value,
}

/// One connection to a stream, read the way a browser reads it.
struct Sse {
    reader: BufReader<TcpStream>,
    status: u16,
    head: String,
    /// Bytes of whole chunks not yet split into events.
    text: String,
    /// The terminating chunk came: the end was meant.
    ended: bool,
    heartbeats: usize,
}

impl Sse {
    fn open(f: &Fixture, path: &str, headers: &[(&str, &str)]) -> Sse {
        let mut socket = TcpStream::connect(f.base.trim_start_matches("http://")).unwrap();
        // Shorter than the heartbeat: an event that needs one to get out is a failure.
        socket
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let mut request = format!("GET {path} HTTP/1.1\r\nhost: x\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        socket.write_all(request.as_bytes()).unwrap();
        let mut reader = BufReader::with_capacity(1 << 10, socket);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0, "{head}");
        }
        Sse {
            status: head[9..12].parse().unwrap(),
            reader,
            head: head.to_ascii_lowercase(),
            text: String::new(),
            ended: false,
            heartbeats: 0,
        }
    }

    /// The next event, or `None` at the end of the stream.
    fn next(&mut self) -> Option<Event> {
        loop {
            while let Some(end) = self.text.find("\n\n") {
                let block: String = self.text.drain(..end + 2).collect();
                let (mut name, mut id, mut data) = (String::new(), None, None);
                for line in block.trim_end().lines() {
                    match line.split_once(": ") {
                        Some(("event", v)) => name = v.to_owned(),
                        Some(("id", v)) => id = Some(v.to_owned()),
                        Some(("data", v)) => data = Some(serde_json::from_str(v).unwrap()),
                        _ => assert_eq!(line, ":", "{block}"),
                    }
                }
                match data {
                    Some(data) => return Some(Event { name, id, data }),
                    None => self.heartbeats += 1,
                }
            }
            if self.ended {
                return None;
            }
            let mut size = String::new();
            if self.reader.read_line(&mut size).unwrap() == 0 {
                return None;
            }
            let size = usize::from_str_radix(size.trim_end(), 16).unwrap();
            let mut chunk = vec![0; size + 2];
            self.reader.read_exact(&mut chunk).unwrap();
            assert!(chunk.ends_with(b"\r\n"));
            self.ended = size == 0;
            self.text
                .push_str(std::str::from_utf8(&chunk[..size]).unwrap());
        }
    }

    fn expect(&mut self, name: &str) -> Event {
        let event = self
            .next()
            .unwrap_or_else(|| panic!("the stream ended before {name}"));
        assert_eq!(event.name, name, "{event:?}");
        event
    }

    fn expect_state(&mut self, state: &str) {
        assert_eq!(self.expect("status").data, json!({ "state": state }));
    }

    fn expect_end(&mut self) {
        assert!(self.next().is_none());
        assert!(self.ended, "cut, not ended");
    }
}

fn open<'a>(f: &Fixture, path: &str, auth: &'a str, more: &[(&'a str, &'a str)]) -> Sse {
    let mut headers = vec![("authorization", auth)];
    headers.extend_from_slice(more);
    let sse = Sse::open(f, path, &headers);
    assert_eq!(sse.status, 200, "{}", sse.head);
    sse
}

fn get(f: &Fixture, path: &str, auth: &str) -> (u16, Value) {
    let (status, _, body) = call(&f.base, "GET", path, None, &[("authorization", auth)]);
    (status, body)
}

fn cancel(f: &Fixture, run: RunId) {
    let path = format!("/api/v1/runs/{run}/cancel");
    let (status, _, body) = call(
        &f.base,
        "POST",
        &path,
        Some(&json!({})),
        &[("authorization", &f.auth)],
    );
    assert_eq!(status, 200, "{body}");
}

/// A leased attempt of the run no worker takes, without a log.
fn begin(f: &Fixture) -> (JobId, AttemptId) {
    let (tenant, run, worker) = (f.acme, f.stuck_run, f.worker);
    let view = f
        .store
        .read(|c| sentinel_store::status::run(c, tenant, run))
        .unwrap();
    let job = view.jobs[0].id;
    f.store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::steady();
            let (attempt, fence) =
                jobs::lease(tx, tenant, job, worker, UnixMillis(i64::MAX / 2), now)?;
            dispatch::acknowledge(tx, worker, attempt, fence, now)?;
            Ok((job, attempt))
        })
        .unwrap()
}

fn append(f: &Fixture, run: RunId, job: JobId, attempt: AttemptId, seq: u64) {
    let frame = Frame {
        seq,
        step: 0,
        stream: Stream::Stdout,
        bytes: format!("line {seq}\n").into_bytes(),
    };
    f.logs.append_deferred(run, job, attempt, &frame).unwrap();
}

/// A member of acme that may read everything there.
fn reader(f: &Fixture, name: String) -> UserId {
    let (root, tenant, user) = (f.root, f.acme, UserId::new());
    f.store
        .writer()
        .write(move |tx| {
            authz::provisioning::insert_human(tx, user, &name, false, UnixMillis::now())?;
            let admin = Principal::new(root, P::ALL, None, None);
            authz::set_membership(tx, admin, tenant, user, Role::TenantAdmin)
        })
        .unwrap();
    user
}

#[test]
fn a_run_stream_tells_each_change_at_once_and_ends_with_the_finished_run() {
    let f = Fixture::new(1);
    let path = format!("/api/v1/runs/{}/events", f.stuck_run);
    let mut sse = open(&f, &path, &f.auth, &[]);
    for header in ["content-type: text/event-stream", "cache-control: no-store"] {
        assert!(sse.head.contains(header), "{}", sse.head);
    }
    sse.expect_state("live");
    let first = sse.expect("run");
    let (_, waited) = get(&f, &format!("/api/v1/runs/{}/wait", f.stuck_run), &f.auth);
    assert_eq!(
        first.data["run"], waited["run"],
        "the document every read gives"
    );
    assert_eq!(first.id.as_deref(), waited["version"].as_str());
    assert_eq!(first.data["finished"], false);

    // The browser's own resume header wins over the address, and what it has is not sent again.
    let version = first.id.unwrap();
    let stale = format!("{path}?since=0000000000000000");
    let mut resumed = open(&f, &stale, &f.auth, &[("last-event-id", &version)]);
    resumed.expect_state("live");

    let changed = Instant::now();
    cancel(&f, f.stuck_run);
    let last = resumed.expect("finished");
    assert!(
        changed.elapsed() < Duration::from_secs(1),
        "{:?}",
        changed.elapsed()
    );
    assert_eq!(last.data["run"]["state"], "canceled");
    assert_ne!(last.id.as_deref(), Some(version.as_str()));
    resumed.expect_end();
    assert_eq!(sse.expect("finished").data, last.data);
    sse.expect_end();

    // Finished before the stream opens, also for a client that has seen the end.
    for resume in [None, last.id.as_deref()] {
        let headers: Vec<_> = resume.map(|id| ("last-event-id", id)).into_iter().collect();
        let mut late = open(&f, &path, &f.auth, &headers);
        late.expect_state("live");
        assert_eq!(late.expect("finished").data, last.data);
        late.expect_end();
    }
}

#[test]
fn a_log_stream_resumes_after_every_cut_without_loss_or_repetition() {
    const FRAMES: u64 = 3_000;
    let f = Fixture::new(1);
    let (job, attempt) = begin(&f);
    let run = f.stuck_run;
    append(&f, run, job, attempt, 1);
    let path = format!("/api/v1/attempts/{attempt}/logs/stream");
    let (mut seen, mut cuts, mut last) = (0u64, 0, None::<String>);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for seq in 2..=FRAMES {
                append(&f, run, job, attempt, seq);
                if seq % 10 == 0 {
                    std::thread::sleep(Duration::from_millis(3));
                }
            }
            f.logs.finish(run, job, attempt, FRAMES, &[]).unwrap();
        });
        'all: loop {
            let headers: Vec<_> = last
                .iter()
                .map(|id| ("last-event-id", id.as_str()))
                .collect();
            let mut sse = open(&f, &path, &f.auth, &headers);
            sse.expect_state("live");
            // Cut after a few events, sometimes with one half read.
            for _ in 0..1 + cuts % 4 {
                let event = sse.next().expect("no end before the log's");
                if event.name == "complete" {
                    assert_eq!(event.data["gaps"], json!([]));
                    sse.expect_end();
                    break 'all;
                }
                assert_eq!(event.name, "frames");
                assert_eq!(event.data["first_line"], seen + 1);
                for frame in event.data["frames"].as_array().unwrap() {
                    seen += 1;
                    assert_eq!(frame["seq"], seen);
                    assert_eq!(frame["text"], format!("line {seen}\n"));
                }
                assert_eq!(event.id, Some(seen.to_string()));
                last = event.id;
            }
            cuts += 1;
        }
    });
    assert_eq!(seen, FRAMES);
    assert!(cuts > 10, "only {cuts} cuts");

    // The same place named by the address, and pages that number their lines the same way.
    let mut sse = open(&f, &format!("{path}?after={}", FRAMES - 2), &f.auth, &[]);
    sse.expect_state("live");
    let tail = sse.expect("frames");
    assert_eq!(tail.data["first_line"], FRAMES - 1);
    let pages = format!("/api/v1/attempts/{attempt}/logs?after={}", FRAMES - 2);
    let (_, page) = get(&f, &pages, &f.auth);
    assert_eq!(page["first_line"], FRAMES - 1);
    assert_eq!(page["frames"], tail.data["frames"]);
}

#[test]
fn a_log_that_has_not_begun_is_waited_for_until_its_attempt_is_over() {
    let f = Fixture::new(1);
    let (job, attempt) = begin(&f);
    let pages = format!("/api/v1/attempts/{attempt}/logs");
    let path = format!("{pages}/stream");
    assert_eq!(get(&f, &pages, &f.auth).0, 404, "nothing to read yet");
    let mut sse = open(&f, &path, &f.auth, &[]);
    sse.expect_state("waiting");
    std::thread::scope(|scope| {
        let poll = scope.spawn(|| get(&f, &format!("{pages}?wait=1"), &f.auth));
        std::thread::sleep(Duration::from_millis(400));
        assert!(!poll.is_finished(), "the poll waits too");
        append(&f, f.stuck_run, job, attempt, 1);
        let (status, page) = poll.join().unwrap();
        assert_eq!((status, page["frames"][0]["seq"].as_u64()), (200, Some(1)));
    });
    sse.expect_state("live");
    assert_eq!(sse.expect("frames").data["frames"][0]["text"], "line 1\n");

    // An attempt that ended without a word has no log to wait for.
    f.logs.remove(f.stuck_run, job, attempt).unwrap();
    f.store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::steady();
            dispatch::finish(
                tx,
                attempt,
                Actor::Controller,
                JobEvent::WorkerLost,
                now,
                None,
            )
        })
        .unwrap();
    for path in [&path, &format!("{pages}?wait=1")] {
        let (status, body) = get(&f, path, &f.auth);
        assert_eq!(
            (status, body["code"].as_str()),
            (404, Some("not_found")),
            "{path}"
        );
    }
}

fn own(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|l| {
            l.strip_prefix(field)?
                .split_ascii_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

#[test]
fn two_hundred_idle_streams_cost_no_thread_and_leave_the_server_prompt() {
    const USERS: usize = 8;
    const EACH: usize = 25;
    let f = Fixture::new(1);
    let readers: Vec<String> = (0..USERS)
        .map(|n| f.bearer(reader(&f, format!("reader {n}")), P::READ))
        .collect();
    let run = format!("/api/v1/runs/{}/events", f.stuck_run);
    let log = format!("/api/v1/attempts/{}/logs/stream?after=1000000", f.live.2);
    // One of each first, so that what is opened once is not counted as the cost of a stream.
    let mut warm = [open(&f, &run, &f.auth, &[]), open(&f, &log, &f.auth, &[])];
    warm[0].expect_state("live");
    warm[0].expect("run");
    warm[1].expect_state("live");
    let (threads, memory) = (own("Threads:"), own("VmRSS:"));
    let mut streams = Vec::with_capacity(USERS * EACH);
    for n in 0..USERS * EACH {
        let mut sse = open(
            &f,
            if n % 2 == 0 { &run } else { &log },
            &readers[n % USERS],
            &[],
        );
        sse.expect_state("live");
        if n % 2 == 0 {
            sse.expect("run");
        }
        streams.push(sse);
    }
    std::thread::sleep(Duration::from_millis(500));
    let (more, grown) = (
        own("Threads:").saturating_sub(threads),
        own("VmRSS:").saturating_sub(memory),
    );
    println!(
        "{} idle streams: {more} more threads, {grown} KiB more resident",
        streams.len()
    );
    assert!(more <= 2, "{more} threads for idle streams");

    for _ in 0..20 {
        let asked = Instant::now();
        let (status, _, _) = call(&f.base, "GET", "/api/v1/health", None, &[]);
        assert_eq!(status, 200);
        assert!(
            asked.elapsed() < Duration::from_millis(500),
            "{:?}",
            asked.elapsed()
        );
    }
    let asked = Instant::now();
    let login = json!({ "username": "root", "password": PASSWORD });
    let (status, _, _) = call(&f.base, "POST", "/api/v1/login", Some(&login), &[]);
    assert_eq!(status, 200);
    assert!(
        asked.elapsed() < Duration::from_secs(3),
        "{:?}",
        asked.elapsed()
    );

    let changed = Instant::now();
    cancel(&f, f.stuck_run);
    f.live_line(1, "one more line");
    for (n, sse) in streams.iter_mut().enumerate() {
        if n % 2 == 0 {
            sse.expect("finished");
            sse.expect_end();
        }
    }
    println!("told 100 readers of a change in {:?}", changed.elapsed());
    assert!(
        changed.elapsed() < Duration::from_secs(2),
        "{:?}",
        changed.elapsed()
    );
}

#[test]
fn one_user_cannot_take_every_stream_and_a_closed_one_is_given_back() {
    let f = Fixture::new(1);
    let path = format!("/api/v1/runs/{}/events", f.stuck_run);
    let mut held: Vec<Sse> = (0..sentinel_api::STREAMS_PER_USER)
        .map(|_| open(&f, &path, &f.auth, &[]))
        .collect();
    let auth = [("authorization", f.auth.as_str())];
    let refused = Sse::open(&f, &path, &auth);
    assert_eq!(refused.status, 429);
    let other = f.bearer(reader(&f, "another".into()), P::READ);
    open(&f, &path, &other, &[]).expect_state("live");
    held.pop();
    // Off Linux only the next heartbeat finds a client gone.
    let patience = if cfg!(target_os = "linux") { 2 } else { 40 };
    let deadline = Instant::now() + Duration::from_secs(patience);
    while Sse::open(&f, &path, &auth).status != 200 {
        assert!(Instant::now() < deadline, "the place was never given back");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_stream_ends_when_its_reader_signs_out_or_loses_access() {
    let f = Fixture::new(1);
    let run = format!("/api/v1/runs/{}/events", f.stuck_run);
    let log = format!("/api/v1/attempts/{}/logs/stream", f.live.2);
    let login = json!({ "username": "root", "password": PASSWORD });
    let (_, headers, body) = call(&f.base, "POST", "/api/v1/login", Some(&login), &[]);
    let cookie = headers
        .iter()
        .find(|(n, _)| n == "set-cookie")
        .map(|(_, v)| v.split(';').next().unwrap().to_owned())
        .unwrap();
    let csrf = body["csrf"].as_str().unwrap();

    let watch = |headers: &[(&str, &str)]| {
        [&run, &log].map(|path| {
            let mut sse = Sse::open(&f, path, headers);
            assert_eq!(sse.status, 200);
            sse.expect_state("live");
            sse.next().unwrap();
            sse
        })
    };
    let refused = |streams: [Sse; 2], code: &str| {
        let since = Instant::now();
        for mut sse in streams {
            // What was already on its way may still come; after the refusal nothing does.
            let refusal = std::iter::from_fn(|| sse.next())
                .find(|e| e.name == "refused")
                .expect("a refusal");
            assert_eq!(refusal.data["code"], code);
            sse.expect_end();
        }
        assert!(
            since.elapsed() < Duration::from_secs(3),
            "{:?}",
            since.elapsed()
        );
    };

    let streams = watch(&[("cookie", &cookie)]);
    let session = [("cookie", cookie.as_str()), ("x-sentinel-csrf", csrf)];
    let (status, _, _) = call(
        &f.base,
        "POST",
        "/api/v1/logout",
        Some(&json!({})),
        &session,
    );
    assert_eq!(status, 200);
    refused(streams, "unauthenticated");

    let user = reader(&f, "leaver".into());
    let bearer = f.bearer(user, P::READ);
    let streams = watch(&[("authorization", &bearer)]);
    let (root, tenant) = (f.root, f.acme);
    f.store
        .writer()
        .write(move |tx| {
            let admin = Principal::new(root, P::ALL, None, None);
            authz::remove_membership(tx, admin, tenant, user, UnixMillis::now())
        })
        .unwrap();
    refused(streams, "not_found");
    for path in [&run, &log] {
        assert_eq!(get(&f, path, &bearer).0, 404);
    }
}

#[test]
fn a_stopping_controller_says_goodbye_and_does_not_wait_for_readers() {
    let f = Fixture::new(1);
    let run = format!("/api/v1/runs/{}/events", f.stuck_run);
    let log = format!("/api/v1/attempts/{}/logs/stream?after=1000000", f.live.2);
    let mut streams: Vec<Sse> = (0..20)
        .map(|n| open(&f, if n % 2 == 0 { &run } else { &log }, &f.auth, &[]))
        .collect();
    for (n, sse) in streams.iter_mut().enumerate() {
        sse.expect_state("live");
        if n % 2 == 0 {
            sse.expect("run");
        }
    }
    let stopping = Instant::now();
    drop(f);
    assert!(
        stopping.elapsed() < Duration::from_secs(5),
        "{:?}",
        stopping.elapsed()
    );
    for sse in &mut streams {
        sse.expect_state("stopping");
        sse.expect_end();
    }
}

#[test]
fn a_run_document_is_revalidated_by_its_version() {
    let f = Fixture::new(1);
    let path = format!("/api/v1/runs/{}", f.pr_run);
    let auth = ("authorization", f.auth.as_str());
    let (status, headers, body) = call(&f.base, "GET", &path, None, &[auth]);
    assert_eq!(status, 200);
    assert_eq!(
        body["repository"],
        json!({ "tenant": "acme", "name": "app" })
    );
    assert_eq!(
        (body["ref"].as_str(), body["pr"].as_u64()),
        (Some("refs/heads/main"), Some(42))
    );
    let tag = &headers.iter().find(|(n, _)| n == "etag").unwrap().1;
    let (status, _, body) = call(&f.base, "GET", &path, None, &[auth, ("if-none-match", tag)]);
    assert_eq!((status, body), (304, Value::String(String::new())));
    cancel(&f, f.pr_run);
    let (status, headers, _) = call(&f.base, "GET", &path, None, &[auth, ("if-none-match", tag)]);
    assert_eq!(status, 200);
    assert_ne!(&headers.iter().find(|(n, _)| n == "etag").unwrap().1, tag);
}

#[test]
fn the_feed_lists_the_runs_of_every_readable_repository() {
    let f = Fixture::new(1);
    let ids = |query: &str, auth: &str| -> Vec<String> {
        let (status, page) = get(&f, &format!("/api/v1/runs?{query}"), auth);
        assert_eq!(status, 200, "{page}");
        let runs = page["runs"].as_array().unwrap().iter();
        runs.map(|r| r["id"].as_str().unwrap().to_owned()).collect()
    };
    let all = ids("", &f.auth);
    assert!(all.len() >= 5, "{all:?}");
    let (mut paged, mut after) = (Vec::new(), String::new());
    loop {
        let (_, page) = get(&f, &format!("/api/v1/runs?limit=2{after}"), &f.auth);
        let runs = page["runs"].as_array().unwrap().iter();
        paged.extend(runs.map(|r| r["id"].as_str().unwrap().to_owned()));
        match page["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => break,
        }
    }
    assert_eq!(paged, all);

    let (_, page) = get(&f, "/api/v1/runs?branch=feature-x", &f.auth);
    assert_eq!(page["runs"].as_array().unwrap().len(), 1);
    let (_, one) = get(&f, &format!("/api/v1/runs/{}", f.push_run), &f.auth);
    for field in [
        "id",
        "repository",
        "sha",
        "ref",
        "pr",
        "subject",
        "author",
        "created_ms",
        "state",
        "trigger",
    ] {
        assert_eq!(page["runs"][0][field], one[field], "{field}");
    }
    assert_eq!(ids("state=pending&repository=acme/app", &f.auth).len(), {
        let states = all.iter().filter(|id| {
            let (_, run) = get(&f, &format!("/api/v1/runs/{id}"), &f.auth);
            run["state"] == "pending" && run["repository"]["name"] == "app"
        });
        states.count()
    });
    let stranger = f.member(f.dana);
    assert!(ids("", &stranger).is_empty(), "no grant, no run");
    for (query, status) in [
        ("state=broken", 400),
        ("repository=acme", 400),
        ("after=nope", 400),
        ("before=1", 400),
        ("repository=acme/none", 404),
        ("repository=nobody/app", 404),
    ] {
        assert_eq!(
            get(&f, &format!("/api/v1/runs?{query}"), &f.auth).0,
            status,
            "{query}"
        );
    }
}
