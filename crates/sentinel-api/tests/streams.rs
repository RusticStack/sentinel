//! The event streams of a run, of a log and of the lists over real connections: resuming, waiting, refusing, idling and ending.

#[path = "support/web_fixture.rs"]
mod fixture;

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use fixture::{Fixture, PASSWORD, STUCK, call, create_run};
use sentinel_core::{
    Actor, AttemptId, Event as JobEvent, JobId, RepoId, RunId, TenantId, UnixMillis, UserId,
    WorkerId,
    auth::{Permissions as P, Principal, Role},
};
use sentinel_protocol::logs::{Frame, Stream};
use sentinel_store::{auth as authz, dispatch, jobs, space, tenancy, workers};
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
    let attempt = f
        .store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::steady();
            let (attempt, fence) =
                jobs::lease(tx, tenant, job, worker, UnixMillis(i64::MAX / 2), now)?;
            dispatch::acknowledge(tx, worker, attempt, fence, now)?;
            Ok(attempt)
        })
        .unwrap();
    fixture::hold::hold(&f.store, worker, attempt);
    (job, attempt)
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

/// An organization makes as many accounts as it wants, and each may hold its share of the streams.
#[test]
fn an_organizations_accounts_leave_streams_to_the_others() {
    let f = Fixture::new(1);
    let path = format!("/api/v1/runs/{}/events", f.stuck_run);
    let mut held = Vec::new();
    'all: for n in 0..=sentinel_api::STREAMS / sentinel_api::STREAMS_PER_USER {
        let auth = f.bearer(reader(&f, format!("account-{n}")), P::READ);
        for _ in 0..sentinel_api::STREAMS_PER_USER {
            let sse = Sse::open(&f, &path, &[("authorization", auth.as_str())]);
            if sse.status == 429 {
                break 'all;
            }
            assert_eq!(sse.status, 200);
            held.push(sse);
        }
    }
    let (root, beta, user) = (f.root, f.beta, UserId::new());
    f.store
        .writer()
        .write(move |tx| {
            authz::provisioning::insert_human(tx, user, "elsewhere", false, UnixMillis::now())?;
            let admin = Principal::new(root, P::ALL, None, None);
            authz::set_membership(tx, admin, beta, user, Role::TenantAdmin)
        })
        .unwrap();
    let other = f.bearer(user, P::READ);
    open(&f, "/api/v1/events", &other, &[]).expect_state("live");
    assert_eq!(
        held.len(),
        sentinel_api::STREAMS - sentinel_api::STREAMS_PER_USER
    );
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

const LISTS: &str = "/api/v1/events";
const ALL: &[&str] = &["runs", "queue", "workers", "repositories"];

/// A stream of the lists that has said it is live.
fn lists(f: &Fixture, path: &str, auth: &str, last: Option<&str>) -> Sse {
    let resume: Vec<_> = last.map(|id| ("last-event-id", id)).into_iter().collect();
    let mut sse = open(f, path, auth, &resume);
    sse.expect_state("live");
    sse
}

fn expect_changed(sse: &mut Sse, of: &[&str], what: &str) -> String {
    let event = sse
        .next()
        .unwrap_or_else(|| panic!("the end before: {what}"));
    assert_eq!(event.name, "changed", "{what}: {event:?}");
    assert_eq!(event.data, json!({ "of": of }), "{what}");
    event.id.expect("a position")
}

/// One commit.
macro_rules! write {
    ($f:expr, $commit:expr) => {
        $f.store.writer().write($commit).unwrap()
    };
}

/// One statement about one row.
fn set(f: &Fixture, sql: &'static str, id: [u8; 16]) {
    write!(f, move |tx| {
        assert_eq!(tx.execute(sql, [id])?, 1, "{sql}");
        Ok(())
    });
}

fn admin(f: &Fixture) -> Principal {
    Principal::new(f.root, P::ALL, None, None)
}

/// Waits until the controller has read every failed log: a reason that becomes known is a change of its own.
fn calm(f: &Fixture) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let waiting = |c: &sentinel_store::Connection| {
        let sql = "SELECT EXISTS(SELECT 1 FROM test_outcome_queue)";
        Ok(c.query_row(sql, [], |r| r.get::<_, bool>(0))?)
    };
    while f.store.read(waiting).unwrap() {
        assert!(Instant::now() < deadline, "logs are still being read");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A run of beta, which only beta's members may know of.
fn beta_run(f: &Fixture) {
    let site = f
        .store
        .read(|c| Ok(authz::list_repos(c, admin(f), f.beta, None, 10)?[0].id))
        .unwrap();
    started(f, f.beta, site);
}

fn started(f: &Fixture, tenant: TenantId, repo: RepoId) -> (RunId, Vec<JobId>) {
    let sha = "4444444444444444444444444444444444444444";
    let main = "refs/heads/main";
    create_run(
        &f.store, f.root, tenant, repo, STUCK, sha, main, "push", None,
    )
}

/// Dana may read app and nothing else.
fn dana(f: &Fixture) -> String {
    let (root, app, dana) = (admin(f), f.app, f.dana);
    write!(f, move |tx| {
        authz::set_repo_grant(tx, root, app, dana, P::READ)
    });
    f.bearer(f.dana, P::READ)
}

/// Every kind of change with what it is told as, one commit each. A new kind of change gets its row here.
#[test]
fn each_kind_of_change_is_told_to_those_who_may_read_it_and_to_nobody_else() {
    type Change = Box<dyn Fn(&Fixture)>;
    let f = Fixture::new(1);
    calm(&f);
    let dana = dana(&f);
    let (_, jobs) = started(&f, f.acme, f.web);
    let job = jobs[0];
    let run = f.stuck_run;
    let worker = f.worker;
    let (tenant, web) = (f.acme, f.web);
    // The third column: whether dana, who may read another repository of the organization, hears of it.
    let table: Vec<(&str, &[&str], bool, Change)> = vec![
        (
            "a run began",
            &["runs", "queue", "repositories"],
            false,
            Box::new(move |f| drop(started(f, tenant, web))),
        ),
        (
            "a job waits for another reason",
            &["queue"],
            false,
            Box::new(move |f| {
                set(
                    f,
                    "UPDATE jobs SET lock_wait = 'deploy' WHERE id = ?1",
                    *job.as_bytes(),
                );
            }),
        ),
        ("a job was placed", ALL, false, Box::new(|f| _ = begin(f))),
        (
            "a job is over",
            ALL,
            false,
            Box::new(move |f| {
                write!(f, move |tx| {
                    let attempt: [u8; 16] = tx.query_row(
                        "SELECT a.id FROM attempts a JOIN jobs j ON j.id = a.job_id WHERE j.run_id = ?1",
                        [run.as_bytes()],
                        |r| r.get(0),
                    )?;
                    let attempt = AttemptId::from_bytes(attempt).unwrap();
                    let now = UnixMillis::steady();
                    let lost = JobEvent::WorkerLost;
                    dispatch::finish(tx, attempt, Actor::Controller, lost, now, None)?;
                    Ok(())
                });
            }),
        ),
        (
            "the reason of a failure became known",
            &["runs"],
            false,
            Box::new(move |f| {
                write!(f, move |tx| {
                    tx.execute(
                        "INSERT INTO attempt_failures(run_id, attempt_id, tenant_id, body)
                         VALUES (?1, ?1, ?2, '{}')",
                        [run.as_bytes(), tenant.as_bytes()],
                    )?;
                    Ok(())
                });
            }),
        ),
        (
            "a run was canceled",
            &["runs", "queue", "repositories"],
            false,
            Box::new(move |f| {
                let of: [u8; 16] = f
                    .store
                    .read(|c| {
                        let sql = "SELECT run_id FROM jobs WHERE id = ?1";
                        Ok(c.query_row(sql, [job.as_bytes()], |r| r.get(0))?)
                    })
                    .unwrap();
                cancel(f, RunId::from_bytes(of).unwrap());
            }),
        ),
        (
            "a worker came or left",
            &["queue", "workers"],
            true,
            Box::new(move |f| f.store.touched().worker(worker)),
        ),
        (
            "a worker drains",
            &["queue", "workers"],
            true,
            Box::new(move |f| {
                write!(f, move |tx| {
                    let platform = authz::Authority::HostLocal;
                    workers::drain(tx, platform, worker, UnixMillis::now())
                });
            }),
        ),
        (
            "a worker offers another amount",
            &["queue", "workers"],
            true,
            Box::new(move |f| {
                write!(f, move |tx| dispatch::report_capacity(
                    tx,
                    worker,
                    capacity(4_000, 100 << 30)
                ))
            }),
        ),
        (
            "the default branch changed",
            &["repositories"],
            false,
            Box::new(move |f| {
                let sql = "UPDATE repos SET default_branch = 'trunk' WHERE id = ?1";
                set(f, sql, *web.as_bytes());
            }),
        ),
        (
            "the numbers of a day were counted",
            &["repositories"],
            false,
            Box::new(move |f| {
                let sql = "INSERT INTO repo_days(repo_id, pipeline, day, passed, failed)
                           VALUES (?1, 'other', 1, 1, 0)";
                set(f, sql, *web.as_bytes());
            }),
        ),
        (
            "a repository was added",
            ALL,
            false,
            Box::new(move |f| {
                let root = admin(f);
                write!(f, move |tx| {
                    authz::create_repo(tx, root, tenant, RepoId::new(), "new", UnixMillis::now())
                });
            }),
        ),
        (
            "a pool is shared",
            &["queue", "workers"],
            true,
            Box::new(move |f| {
                write!(f, move |tx| {
                    let (platform, now) = (authz::Authority::HostLocal, UnixMillis::now());
                    let pool = sentinel_core::PoolId::new();
                    let kind = tenancy::PoolKind::Shared;
                    tenancy::create_pool(tx, platform, pool, "shared", kind, now)?;
                    tenancy::grant_pool(tx, platform, pool, tenant, now)
                });
            }),
        ),
        (
            "a worker was removed",
            &["queue", "workers"],
            true,
            Box::new(move |f| {
                write!(f, move |tx| {
                    let platform = authz::Authority::HostLocal;
                    workers::revoke(tx, platform, worker, UnixMillis::now())
                });
            }),
        ),
    ];
    let member = f.bearer(reader(&f, "member".into()), P::READ);
    let mut outsider = lists(&f, "/api/v1/events?tenant=beta", &f.auth, None);
    for (what, of, dana_too, change) in &table {
        calm(&f);
        let mut everything = lists(&f, "/api/v1/events?tenant=acme", &member, None);
        let mut one = lists(&f, LISTS, &dana, None);
        let since = Instant::now();
        change(&f);
        expect_changed(&mut everything, of, what);
        let took = since.elapsed();
        assert!(took < Duration::from_millis(700), "{what}: {took:?}");
        if *dana_too {
            expect_changed(&mut one, of, what);
        } else {
            // The next thing dana hears is a change of the repository that may be read, and only that.
            let sql = "UPDATE repos SET default_branch = COALESCE(default_branch, '') || 'x' WHERE id = ?1";
            set(&f, sql, *f.app.as_bytes());
            expect_changed(&mut one, &["repositories"], what);
        }
    }
    // Beta heard of nothing; whoever administers acme and beta alike still hears only beta in a stream of beta.
    beta_run(&f);
    expect_changed(
        &mut outsider,
        &["runs", "queue", "repositories"],
        "beta's own run",
    );
}

/// The disk is everybody's, so what happens to it would tell a member of the others.
#[test]
fn a_pause_of_placement_is_told_to_platform_administrators_only() {
    let f = Fixture::new(1);
    calm(&f);
    let mut platform = lists(&f, LISTS, &f.auth, None);
    let member = f.bearer(reader(&f, "member".into()), P::READ);
    let mut member = lists(&f, LISTS, &member, None);
    let full = space::Watermarks {
        reserve: 1 << 20,
        low: 1 << 20,
        high: 2 << 20,
        floor: 1 << 17,
    };
    let full = space::Admission::with_probe(full, || Ok(1 << 20)).unwrap();
    f.objects.set_admission(std::sync::Arc::new(full));
    // Room is measured, not told: any change makes the thread look, or else its heartbeat.
    f.store.touched().worker(WorkerId::new());
    expect_changed(&mut platform, &["queue"], "placement was paused");
    let sql = "UPDATE repos SET default_branch = 'z' WHERE id = ?1";
    set(&f, sql, *f.web.as_bytes());
    expect_changed(&mut member, &["repositories"], "the first it hears");
}

fn capacity(cpu_millis: i64, disk_bytes: i64) -> dispatch::Capacity {
    dispatch::Capacity {
        cpu_millis,
        memory_bytes: 16 << 30,
        disk_bytes,
    }
}

#[test]
fn what_repeats_without_a_change_is_told_to_nobody() {
    let f = Fixture::new(1);
    calm(&f);
    let mut sse = lists(&f, LISTS, &f.auth, None);
    let (worker, attempt) = (f.worker, f.live.2);
    write!(f, move |tx| workers::seen(tx, worker, UnixMillis::now()));
    write!(f, move |tx| dispatch::report_capacity(
        tx,
        worker,
        capacity(8_000, 90 << 30)
    ));
    write!(f, move |tx| {
        let labels = ["linux".to_owned(), "ssd".to_owned()];
        let profile = dispatch::ReportedProfile {
            labels: &labels,
            host_id: Some([7; 16]),
            avail_images: &[],
            cache_bytes: Some(6 << 30),
            load_ns: Some(5),
        };
        dispatch::report_profile(tx, worker, &profile)
    });
    let none = Default::default();
    dispatch::renew(
        &f.store,
        worker,
        &[attempt],
        &none,
        60_000,
        UnixMillis::steady(),
    )
    .unwrap();
    f.live_line(1, "one more line");
    get(&f, "/api/v1/me", &f.auth);
    std::thread::sleep(Duration::from_millis(300));
    set(
        &f,
        "UPDATE repos SET default_branch = 'z' WHERE id = ?1",
        *f.web.as_bytes(),
    );
    expect_changed(&mut sse, &["repositories"], "the first real change");
}

#[test]
fn changes_are_told_at_once_and_then_joined_to_one_a_second() {
    let f = Fixture::new(1);
    calm(&f);
    let mut sse = lists(&f, LISTS, &f.auth, None);
    let begun = Instant::now();
    let mut told = vec![];
    std::thread::scope(|scope| {
        let burst = scope.spawn(|| {
            while begun.elapsed() < Duration::from_millis(2_500) {
                let sql = "UPDATE repos SET default_branch = COALESCE(default_branch, '') || 'x' WHERE id = ?1";
                set(&f, sql, *f.web.as_bytes());
                std::thread::sleep(Duration::from_millis(15));
            }
            // The last change of a burst must not be the one that is lost.
            f.store.touched().worker(f.worker);
        });
        loop {
            let event = sse.expect("changed");
            told.push(begun.elapsed());
            if event.data["of"]
                .as_array()
                .unwrap()
                .contains(&json!("workers"))
            {
                break;
            }
        }
        burst.join().unwrap();
    });
    assert!(told[0] < Duration::from_millis(300), "{told:?}");
    assert_eq!(told.len(), 4, "{told:?}");
    for pair in told.windows(2) {
        // What the client's own clock saw may be off by how long an event travelled.
        assert!(pair[1] - pair[0] > Duration::from_millis(900), "{told:?}");
    }
}

#[test]
fn a_client_that_comes_back_reads_again_only_if_something_changed() {
    let f = Fixture::new(1);
    calm(&f);
    let dana = dana(&f);
    let place = |f: &Fixture, auth: &str| {
        let (_, me) = get(f, "/api/v1/me", auth);
        me["changes"].as_str().expect("a position").to_owned()
    };
    let me = |auth: &str| place(&f, auth);
    let rename = |repo: RepoId, sql| set(&f, sql, *repo.as_bytes());
    let mut sse = lists(&f, LISTS, &dana, None);
    rename(f.app, "UPDATE repos SET default_branch = 'a' WHERE id = ?1");
    let last = expect_changed(&mut sse, &["repositories"], "app");
    assert_eq!(me(&dana), last, "the page and the stream name one place");

    // Another repository's change neither moves that place nor shows in it.
    rename(f.web, "UPDATE repos SET default_branch = 'a' WHERE id = ?1");
    assert_eq!(me(&dana), last);
    for path in [LISTS, "/api/v1/events?tenant=acme"] {
        let last = me(&dana);
        let mut current = lists(&f, path, &dana, Some(&last));
        rename(
            f.app,
            "UPDATE repos SET default_branch = default_branch || 'b' WHERE id = ?1",
        );
        // One event of its own, not the four of a client that has to read everything.
        expect_changed(&mut current, &["repositories"], path);
        drop(current);
        let mut late = lists(&f, path, &dana, Some(&last));
        expect_changed(&mut late, ALL, "missed a change");
    }
    let restarted = Fixture::new(1);
    for unknown in [
        "0",
        "not a position",
        place(&restarted, &restarted.auth).as_str(),
    ] {
        let mut sse = lists(&f, LISTS, &dana, Some(unknown));
        expect_changed(&mut sse, ALL, unknown);
    }
}

#[test]
fn a_change_of_access_holds_for_an_open_stream() {
    let f = Fixture::new(1);
    calm(&f);
    let dana_auth = dana(&f);
    let (root, web, app, user) = (admin(&f), f.web, f.app, f.dana);
    let grant = |repo, permissions| {
        write!(f, move |tx| {
            authz::set_repo_grant(tx, root, repo, user, permissions)
        });
    };
    let mut sse = lists(&f, LISTS, &dana_auth, None);
    grant(web, P::READ);
    expect_changed(&mut sse, ALL, "web may be read");
    let web_sql =
        "UPDATE repos SET default_branch = COALESCE(default_branch, '') || 'x' WHERE id = ?1";
    set(&f, web_sql, *web.as_bytes());
    expect_changed(&mut sse, &["repositories"], "web is told");
    std::thread::sleep(Duration::from_millis(1_100));
    write!(f, move |tx| {
        tx.execute(
            "DELETE FROM repo_grants WHERE repo_id = ?1 AND user_id = ?2",
            [web.as_bytes(), user.as_bytes()],
        )?;
        // In the commit that takes the access away: what it changes is no longer dana's to know.
        tx.execute(
            "UPDATE repos SET name = 'secret' WHERE id = ?1",
            [web.as_bytes()],
        )?;
        Ok(())
    });
    expect_changed(&mut sse, ALL, "web is gone");
    set(&f, web_sql, *web.as_bytes());
    std::thread::sleep(Duration::from_millis(1_300));
    set(&f, web_sql, *app.as_bytes());
    let last = expect_changed(&mut sse, &["repositories"], "app is told, web was not");
    let mut again = lists(&f, LISTS, &dana_auth, Some(&last));
    drop(sse);

    let refused = |sse: &mut Sse, code: &str| {
        let since = Instant::now();
        let refusal = std::iter::from_fn(|| sse.next())
            .find(|e| e.name == "refused")
            .expect("a refusal");
        assert_eq!(refusal.data["code"], code);
        sse.expect_end();
        assert!(since.elapsed() < Duration::from_secs(3));
    };
    let mut acme = lists(&f, "/api/v1/events?tenant=acme", &dana_auth, None);
    let tenant = f.acme;
    write!(f, move |tx| {
        authz::remove_membership(tx, root, tenant, user, UnixMillis::now())
    });
    refused(&mut acme, "not_found");
    expect_changed(&mut again, ALL, "nothing is left to read");
    set(
        &f,
        "UPDATE api_tokens SET revoked_ms = 1 WHERE user_id = ?1",
        *user.as_bytes(),
    );
    refused(&mut again, "unauthenticated");
}

#[test]
fn an_organization_that_may_not_be_read_is_not_there() {
    let f = Fixture::new(1);
    let dana = dana(&f);
    for path in ["?tenant=beta", "?tenant=nobody", "?tenant=", "?tenant=%00"] {
        let (status, body) = get(&f, &format!("{LISTS}{path}"), &dana);
        assert_eq!(
            (status, body["code"].as_str()),
            (404, Some("not_found")),
            "{path}"
        );
    }
    for query in [
        "?tennant=acme",
        "?tenant=acme&since=1",
        "?tenant=acme&tenant=beta",
    ] {
        assert_eq!(get(&f, &format!("{LISTS}{query}"), &dana).0, 400, "{query}");
    }
    let bearer = f.bearer(f.root, P::TENANT_ADMIN);
    assert_eq!(get(&f, LISTS, &bearer).0, 403);
}

/// The kernel keeps 15 bytes of a thread's name.
const HUB: &str = "sentinel-api-st";

/// CPU time of the process and of the thread that serves the streams, in clock ticks of 10 ms, and how often that thread
/// went to sleep.
fn cpu() -> [u64; 3] {
    let ticks = |of: &std::path::Path| -> u64 {
        let stat = std::fs::read_to_string(of.join("stat")).unwrap_or_default();
        let (_, after) = stat.rsplit_once(')').unwrap_or_default();
        let fields: Vec<&str> = after.split_ascii_whitespace().collect();
        let used = |n: usize| fields.get(n)?.parse::<u64>().ok();
        used(11).unwrap_or(0) + used(12).unwrap_or(0)
    };
    let all = ticks(std::path::Path::new("/proc/self"));
    // The kernel cuts the name, so another thread of the server may share it: that one is counted too.
    let (mut found, mut hub, mut sleeps) = (false, 0, 0);
    for thread in std::fs::read_dir("/proc/self/task").into_iter().flatten() {
        let of = thread.unwrap().path();
        if !std::fs::read_to_string(of.join("comm")).is_ok_and(|name| name.trim_end() == HUB) {
            continue;
        }
        let status = std::fs::read_to_string(of.join("status")).unwrap_or_default();
        let slept = status.lines().find_map(|l| {
            l.strip_prefix("voluntary_ctxt_switches:")?
                .trim()
                .parse::<u64>()
                .ok()
        });
        (found, hub, sleeps) = (true, hub + ticks(&of), sleeps + slept.unwrap_or(0));
    }
    if cfg!(target_os = "linux") && !found {
        panic!("no thread is called {HUB}");
    }
    [all, hub, sleeps]
}

#[test]
fn two_hundred_streams_of_lists_cost_no_thread_and_a_burst_one_look_a_second() {
    const COMMITS: usize = 10_000;
    let f = Fixture::new(1);
    calm(&f);
    let readers: Vec<String> = (0..8)
        .map(|n| f.bearer(reader(&f, format!("reader {n}")), P::READ))
        .collect();
    let burst = |what: &str| {
        let (before, begun) = (cpu(), Instant::now());
        for _ in 0..COMMITS {
            let sql = "UPDATE runs SET usual_ms = COALESCE(usual_ms, 0) + 1 WHERE id = ?1";
            set(&f, sql, *f.stuck_run.as_bytes());
        }
        let (took, after) = (begun.elapsed(), cpu());
        let [all, hub, sleeps] = std::array::from_fn(|n| after[n] - before[n]);
        println!(
            "{what}: {COMMITS} commits in {took:?}, {} ms of CPU, {} ms of them and {sleeps} sleeps in the streams' thread",
            all * 10,
            hub * 10
        );
        (took, sleeps)
    };
    burst("warm-up");
    burst("no stream");
    let mut streams = vec![lists(&f, LISTS, &readers[0], None)];
    let threads = own("Threads:");
    streams.extend((1..200).map(|n| lists(&f, LISTS, &readers[n % 8], None)));
    let (took, sleeps) = burst("200 streams");
    if cfg!(target_os = "linux") {
        let most = 10 * (took.as_secs() + 2);
        assert!(sleeps <= most, "woken {sleeps} times in {took:?}");
    }
    for sse in &mut streams {
        expect_changed(sse, &["runs", "repositories"], "the burst");
    }
    let threads = own("Threads:").saturating_sub(threads);
    // What was joined goes out a second later, and later still on a busy machine; from then on there is nothing to do.
    let mut looks = 0;
    let (idle, [_, hub, sleeps]) = loop {
        std::thread::sleep(Duration::from_millis(1_500));
        let before = cpu();
        std::thread::sleep(Duration::from_secs(4));
        let after = cpu();
        looks += 1;
        if after[2] - before[2] <= 2 || looks == 5 {
            break (before, after);
        }
    };
    println!(
        "200 idle streams: {threads} more threads; {} ms of CPU and {} sleeps in 4 s",
        (hub - idle[1]) * 10,
        sleeps - idle[2]
    );
    assert!(threads <= 2, "{threads} threads for idle streams");
    assert!(sleeps - idle[2] <= 2, "an idle stream wakes nobody");
}
