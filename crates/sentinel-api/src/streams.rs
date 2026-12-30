//! Server-sent events, on connections that have left the request threads.
//!
//! A stream is admitted on its connection's thread like any other request. Then its socket moves here and that thread
//! ends. One thread serves every stream: it sleeps until a commit, stored log output, a socket or a timer needs it,
//! reads the store once for all of them, and sends each what it lacks. Between events a stream is a socket and one
//! `Stream`: no thread, no buffer, no handler permit, no database reader and no open file.
//!
//! What changed for the streams of lists is not read at all: the store's writer notes it ([`sentinel_store::touched`]),
//! and what each of their readers may know of is kept until somebody's access changes.

mod poll;

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    fmt::Display,
    io::{self, Write},
    net::{Shutdown, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use sentinel_core::{
    AttemptId, JobId, RepoId, RunId, TenantId, UnixMillis, UserId,
    auth::{Permissions, Principal, Scopes},
};
use sentinel_protocol::{
    error::{ApiError, ErrorCode},
    logs::Frame,
};
use sentinel_store::{
    Changes, Connection, Error as StoreError, Store, Wake, auth as authz,
    logs::{Followed, LogStore, Position},
    objects::Objects,
    retention, status,
    touched::{self, Mark, Print, Reach, Scope},
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    STREAMS, STREAMS_PER_USER, Seat, SeatRefusal, Seats,
    auth::Presented,
    http::{Detached, Pace},
    routes::{self, err, run_json, store_error, stream_name},
};

#[derive(Clone, Copy)]
pub(crate) struct Tune {
    /// The longest a stream says nothing.
    pub heartbeat: Duration,
    /// The rate floor of a plain response, applied to a stream while it has bytes to send.
    pub stall: Duration,
    pub rate: u64,
    /// The shortest rest between two looks at the store. A look that took longer is followed by a rest as long.
    pub rest: Duration,
    /// How soon after a commit every stream's access is asked again. Without commits it is asked at the heartbeat,
    /// because a credential can also run out.
    pub recheck: Duration,
    /// How long after its attempt ended a log may still arrive without a word about it.
    pub grace: Duration,
    /// The shortest time between two `changed` events of one stream.
    pub join: Duration,
}

impl Tune {
    pub(crate) const DEFAULT: Tune = Tune {
        heartbeat: Duration::from_secs(15),
        stall: crate::http::Tune::DEFAULT.write_stall,
        rate: crate::http::Tune::DEFAULT.write_rate,
        rest: Duration::from_millis(20),
        recheck: Duration::from_secs(1),
        grace: Duration::from_secs(10),
        join: Duration::from_secs(1),
    };
}

/// What the kernel may hold for one stream (it doubles the figure).
const SEND_BUFFER: usize = 128 << 10;
/// Log payload read for one stream at a time, while little is waiting to be sent and when much is.
const READ_BYTES: u64 = 1 << 20;
const READ_BYTES_SCARCE: u64 = 64 << 10;
/// Bytes waiting to be sent, over all streams: past the first figure reads shrink, past the second they stop.
const BUFFERED_SCARCE: usize = 16 << 20;
const BUFFERED_MAX: usize = 64 << 20;
/// One `frames` event. A cut connection resumes after the last whole event, so an event stays small.
const EVENT_BYTES: usize = 64 << 10;
const EVENT_FRAMES: usize = 500;
const STORE_RETRY: Duration = Duration::from_millis(250);

/// A stream admitted by its route.
pub(crate) struct Opening {
    /// Held for as long as the stream is.
    pub _seat: Seat,
    pub who: Presented,
    pub scope: Scopes,
    pub subject: Subject,
}

pub(crate) enum Subject {
    Run {
        place: Place,
        run: RunId,
        /// The version the client has.
        version: Option<u64>,
        /// The reader may read logs, so the document says why a job failed.
        logs: bool,
    },
    Log(LogTail),
    /// A log that was deleted.
    Expired {
        attempt: AttemptId,
        gone: retention::Gone,
    },
    Lists(Lists),
}

impl Subject {
    /// The organization whose run or log is shown.
    pub(crate) fn tenant(&self) -> Option<TenantId> {
        match self {
            Subject::Run { place, .. } => Some(place.0),
            Subject::Log(log) => Some(log.place.0),
            // They may be of several, and an expired log is told at once.
            Subject::Lists(_) | Subject::Expired { .. } => None,
        }
    }
}

/// Where the run of a stream is.
pub(crate) type Place = (TenantId, RepoId);

/// Everything the reader sees of an organization, or of all of theirs, told by its kinds of change.
pub(crate) struct Lists {
    tenant: Option<String>,
    principal: Principal,
    reach: Arc<Reach>,
    /// Of everything the principal may read, whatever the stream was narrowed to.
    reader: Print,
    /// The id the client had last.
    resume: Option<String>,
    /// Changes up to here are not told: they are older than the stream.
    since: u64,
    /// Kinds that changed and were not told yet, and the place of the newest change.
    owed: u8,
    at: u64,
    /// When the next event may go out.
    next: Instant,
}

impl Lists {
    pub(crate) fn open(
        store: &Store,
        principal: Principal,
        tenant: Option<String>,
        resume: Option<String>,
    ) -> Result<Lists, StoreError> {
        // Before the reach is read, so that a change of it is not missed.
        let since = store.touched().now();
        let mut read = Reaches::new();
        let (reach, reader) =
            store.read(|c| reaches(c, store, principal, tenant.as_deref(), &mut read))?;
        Ok(Lists {
            tenant,
            principal,
            reach,
            reader,
            resume,
            since,
            owed: 0,
            at: 0,
            next: Instant::now(),
        })
    }
}

/// The reaches read in one pass: tabs of one person share theirs.
type Reaches = HashMap<(Principal, Option<String>), (Arc<Reach>, Print)>;

/// What the principal may read of that organization, and the print of all they may read.
fn reaches(
    conn: &Connection,
    store: &Store,
    principal: Principal,
    slug: Option<&str>,
    read: &mut Reaches,
) -> Result<(Arc<Reach>, Print), StoreError> {
    let key = (principal, slug.map(str::to_owned));
    if let Some(known) = read.get(&key) {
        return Ok(known.clone());
    }
    let found = match slug {
        None => {
            let all = Reach::of(conn, principal)?;
            let print = store.touched().print(&all);
            (Arc::new(all), print)
        }
        Some(slug) => {
            let tenant = Some(authz::member_tenant_by_slug(conn, principal, slug)?);
            let (_, print) = reaches(conn, store, principal, None, read)?;
            (
                Arc::new(Reach::of(
                    conn,
                    Principal {
                        tenant,
                        ..principal
                    },
                )?),
                print,
            )
        }
    };
    read.insert(key, found.clone());
    Ok(found)
}

/// Where the principal's lists stand now, for the `Last-Event-ID` of a stream opened after they were read.
pub(crate) fn position(store: &Store, principal: Principal) -> Result<String, StoreError> {
    let touched = store.touched();
    let reach = store.read(|c| Reach::of(c, principal))?;
    Ok(touched.position(touched.newest(&reach), touched.print(&reach)))
}

fn kinds(bits: u8) -> Vec<&'static str> {
    let names = [
        (touched::RUNS, "runs"),
        (touched::QUEUE, "queue"),
        (touched::WORKERS, "workers"),
        (touched::REPOSITORIES, "repositories"),
    ];
    let of = names.into_iter().filter(|(kind, _)| bits & kind != 0);
    of.map(|(_, name)| name).collect()
}

pub(crate) struct LogTail {
    place: Place,
    run: RunId,
    job: JobId,
    attempt: AttemptId,
    after: u64,
    /// `None` until the log holds anything.
    at: Option<Position>,
    /// The writer's place and the store's generation at the last read: unchanged, there is nothing to read.
    frontier: Option<(u64, bool)>,
    appends: Option<u64>,
    /// The last read stopped at its bound.
    more: bool,
    overdue: bool,
}

impl LogTail {
    /// `at` is where the log stood at admission, `None` when it held nothing yet.
    pub(crate) fn new(
        place: Place,
        (run, job, attempt): (RunId, JobId, AttemptId),
        after: u64,
        at: Option<Position>,
    ) -> LogTail {
        LogTail {
            place,
            run,
            job,
            attempt,
            after,
            at,
            frontier: None,
            appends: None,
            more: false,
            overdue: false,
        }
    }

    /// What was stored since the last look; `None` when that is nothing.
    fn read(
        &mut self,
        logs: &LogStore,
        appends: u64,
        bytes: u64,
    ) -> Result<Option<Followed>, StoreError> {
        if !self.more && self.appends == Some(appends) {
            return Ok(None);
        }
        let frontier = logs.frontier(self.attempt);
        // Without an open writer the log may have begun and ended since: only its files know.
        if !self.more && self.appends.is_some() && frontier.is_some() && frontier == self.frontier {
            self.appends = Some(appends);
            return Ok(None);
        }
        let mut at = match self.at {
            Some(at) => at,
            None => match logs.position(self.run, self.job, self.attempt, self.after) {
                Ok(at) => at,
                Err(StoreError::NotFound) => {
                    (self.frontier, self.appends) = (frontier, Some(appends));
                    return Ok(None);
                }
                Err(e) => return Err(e),
            },
        };
        let read = logs.follow(self.run, self.job, self.attempt, &mut at, bytes)?;
        self.at = Some(at);
        self.more = read.more;
        (self.frontier, self.appends) = (frontier, Some(appends));
        Ok(Some(read))
    }
}

/// Events on their way out: one HTTP chunk, or plain bytes for a client that does not know chunks.
struct Batch {
    bytes: Vec<u8>,
    /// Where the chunk's size goes once it is known.
    size_at: Option<usize>,
}

const SIZE_LINE: &[u8; 10] = b"00000000\r\n";

impl Batch {
    fn new(chunked: bool) -> Batch {
        Batch::behind(Vec::new(), chunked)
    }

    fn behind(mut bytes: Vec<u8>, chunked: bool) -> Batch {
        let size_at = chunked.then_some(bytes.len());
        if chunked {
            bytes.extend_from_slice(SIZE_LINE);
        }
        Batch { bytes, size_at }
    }

    fn event(&mut self, name: &str, id: Option<&dyn Display>, data: &impl Serialize) {
        let _ = writeln!(self.bytes, "event: {name}");
        if let Some(id) = id {
            let _ = writeln!(self.bytes, "id: {id}");
        }
        self.bytes.extend_from_slice(b"data: ");
        // JSON text holds no raw line break, so one `data` line carries it whole.
        let _ = serde_json::to_writer(&mut self.bytes, data);
        self.bytes.extend_from_slice(b"\n\n");
    }

    fn status(&mut self, state: &str) {
        self.event("status", None, &json!({ "state": state }));
    }

    fn is_empty(&self) -> bool {
        self.bytes.len() == self.size_at.map_or(0, |at| at + SIZE_LINE.len())
    }

    fn finish(mut self, last: bool) -> Arc<Vec<u8>> {
        if let Some(at) = self.size_at {
            let size = self.bytes.len() - at - SIZE_LINE.len();
            if size == 0 {
                self.bytes.truncate(at);
            } else {
                self.bytes[at..at + 8].copy_from_slice(format!("{size:08x}").as_bytes());
                self.bytes.extend_from_slice(b"\r\n");
            }
            if last {
                self.bytes.extend_from_slice(b"0\r\n\r\n");
            }
        }
        Arc::new(self.bytes)
    }
}

#[derive(Serialize)]
struct Frames<'a> {
    first_line: u64,
    frames: Vec<Line<'a>>,
    gaps: &'a [(u64, u64)],
}

#[derive(Serialize)]
struct Line<'a> {
    seq: u64,
    step: u32,
    stream: &'static str,
    text: Cow<'a, str>,
}

/// Appends what was read as `frames` events of bounded size. `seen` is the highest sequence sent before.
fn frames(batch: &mut Batch, read: &Followed, mut seen: u64) {
    let (mut rest, mut gaps, mut line): (&[Frame], &[_], _) =
        (&read.frames, &read.gaps, read.first_line);
    while !rest.is_empty() {
        let mut bytes = 0;
        let count = rest
            .iter()
            .take(EVENT_FRAMES)
            .take_while(|f| {
                bytes += f.bytes.len();
                bytes <= EVENT_BYTES
            })
            .count()
            .max(1);
        let (now, later) = rest.split_at(count);
        let highest = now.iter().map(|f| f.seq).max().unwrap_or(0).max(seen);
        let (before, after) = gaps.split_at(gaps.partition_point(|gap| gap.1 < highest));
        batch.event(
            "frames",
            Some(&highest),
            &Frames {
                first_line: line,
                frames: now
                    .iter()
                    .map(|f| Line {
                        seq: f.seq,
                        step: f.step,
                        stream: stream_name(f.stream),
                        text: String::from_utf8_lossy(&f.bytes),
                    })
                    .collect(),
                gaps: before,
            },
        );
        line += now
            .iter()
            .flat_map(|f| &f.bytes)
            .filter(|b| **b == b'\n')
            .count() as u64;
        (seen, rest, gaps) = (highest, later, after);
    }
}

struct Stream {
    socket: TcpStream,
    chunked: bool,
    open: Opening,
    out: Option<Arc<Vec<u8>>>,
    sent: usize,
    /// The stream is over once `out` is sent.
    ending: bool,
    pace: Pace,
    /// Since when the client has not taken a byte that was offered.
    blocked: Option<Instant>,
    /// A look passed this stream over because it still had something to send.
    passed: bool,
    spoke: Instant,
}

enum Sent {
    All,
    Part,
    Over,
}

impl Stream {
    fn idle(&self) -> bool {
        self.out.is_none() && !self.ending
    }

    fn queue(&mut self, bytes: Arc<Vec<u8>>, last: bool, now: Instant) {
        debug_assert!(self.idle());
        self.out = Some(bytes);
        self.sent = 0;
        self.ending = last;
        self.spoke = now;
    }

    fn refuse(&mut self, error: &ApiError, now: Instant) {
        let mut batch = Batch::new(self.chunked);
        batch.event("refused", None, error);
        self.queue(batch.finish(true), true, now);
    }

    fn send(&mut self, now: Instant, tune: &Tune) -> Sent {
        let Some(out) = &self.out else {
            return Sent::All;
        };
        while self.sent < out.len() {
            match (&self.socket).write(&out[self.sent..]) {
                Ok(0) => return Sent::Over,
                Ok(n) => {
                    if let Some(since) = self.blocked.take() {
                        self.pace.waited += now.duration_since(since);
                    }
                    self.pace.written += n as u64;
                    self.sent += n;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let since = *self.blocked.get_or_insert(now);
                    let allowed = self.pace.allowed(tune.stall, tune.rate);
                    return if now.duration_since(since) >= allowed {
                        Sent::Over
                    } else {
                        Sent::Part
                    };
                }
                Err(_) => return Sent::Over,
            }
        }
        self.out = None;
        if self.ending {
            let _ = self.socket.shutdown(Shutdown::Write);
            return Sent::Over;
        }
        Sent::All
    }

    /// When this stream next needs the thread, if nothing happens before.
    fn due(&self, tune: &Tune) -> Instant {
        match self.blocked {
            Some(since) => since + self.pace.allowed(tune.stall, tune.rate),
            None => self.spoke + tune.heartbeat,
        }
    }

    fn wants(&self, run: RunId, logs: bool, now: status::RunVersion) -> bool {
        self.idle()
            && matches!(self.open.subject, Subject::Run { run: r, version, logs: l, .. }
                if r == run && l == logs && (now.finished || version != Some(now.version)))
    }
}

struct Shared {
    closing: AtomicBool,
    inbox: Mutex<Vec<Stream>>,
    seats: Arc<Seats>,
    waker: poll::Waker,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

pub(crate) struct Streams {
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Streams {
    pub(crate) fn start(
        store: Arc<Store>,
        logs: Arc<LogStore>,
        objects: Arc<Objects>,
        tune: Tune,
    ) -> io::Result<Streams> {
        let (poller, waker) = poll::Poller::new()?;
        let shared = Arc::new(Shared {
            closing: AtomicBool::new(false),
            inbox: Mutex::new(Vec::new()),
            seats: Seats::new(STREAMS, STREAMS_PER_USER),
            waker: waker.clone(),
        });
        let wake: Arc<Wake> = Arc::new(move || waker.wake());
        store.changes().watch(&wake);
        logs.changes().watch(&wake);
        store.touched().changes().watch(&wake);
        let now = Instant::now();
        let mut server = Server {
            store,
            logs,
            objects,
            tune,
            shared: Arc::clone(&shared),
            poller,
            _wake: wake,
            streams: BTreeMap::new(),
            last_id: 0,
            again: false,
            commits: 0,
            next_look: now,
            vetted: now,
            vetted_commits: 0,
            readers_vetted: now,
            access: false,
            marks: Vec::new(),
            touches: 0,
            paused: false,
        };
        let thread = sentinel_core::vital::spawn("sentinel-api-streams", move || {
            // Whatever ends the thread, nobody is admitted to a stream it would not serve.
            let _closed = Closed(Arc::clone(&server.shared));
            server.run();
        })?;
        Ok(Streams {
            shared,
            thread: Mutex::new(Some(thread)),
        })
    }

    pub(crate) fn held(&self) -> usize {
        self.shared.seats.held()
    }

    pub(crate) fn refused(&self, limit: SeatRefusal) -> u64 {
        self.shared.seats.refused(limit)
    }

    pub(crate) fn admit(
        &self,
        user: UserId,
        tenant: Option<TenantId>,
    ) -> Result<Seat, SeatRefusal> {
        if self.shared.closing.load(Ordering::Acquire) {
            return Err(SeatRefusal::Full);
        }
        self.shared.seats.take(user, tenant)
    }

    /// Takes the connection over; its first bytes are the response head and one `status` event.
    pub(crate) fn adopt(&self, open: Opening, connection: Detached) {
        let Detached {
            socket,
            head,
            chunked,
        } = connection;
        poll::bound_send_buffer(&socket, SEND_BUFFER);
        if socket.set_nonblocking(true).is_err() {
            return;
        }
        let mut batch = Batch::behind(head, chunked);
        let last = match &open.subject {
            Subject::Expired { attempt, gone } => {
                batch.event("complete", None, &log_gone(*attempt, gone));
                true
            }
            Subject::Log(log) if log.at.is_none() => {
                batch.status("waiting");
                false
            }
            _ => {
                batch.status("live");
                false
            }
        };
        let now = Instant::now();
        let mut stream = Stream {
            socket,
            chunked,
            out: None,
            sent: 0,
            ending: false,
            pace: Pace::default(),
            blocked: None,
            // Its run is looked up once the head is out.
            passed: matches!(open.subject, Subject::Run { .. }),
            spoke: now,
            open,
        };
        stream.queue(batch.finish(last), last, now);
        let mut inbox = lock(&self.shared.inbox);
        // Looked at under the lock the thread empties the inbox under when it ends.
        if self.shared.closing.load(Ordering::Acquire) {
            return;
        }
        inbox.push(stream);
        drop(inbox);
        self.shared.waker.wake();
    }

    /// Says goodbye on every stream and ends the thread.
    pub(crate) fn close(&self) {
        self.shared.closing.store(true, Ordering::Release);
        self.shared.waker.wake();
        if let Some(thread) = lock(&self.thread).take() {
            let _ = thread.join();
        }
    }
}

struct Closed(Arc<Shared>);

impl Drop for Closed {
    fn drop(&mut self) {
        self.0.closing.store(true, Ordering::Release);
        let left = std::mem::take(&mut *lock(&self.0.inbox));
        drop(left);
    }
}

fn log_gone(attempt: AttemptId, gone: &retention::Gone) -> Value {
    json!({
        "attempt": attempt.to_string(),
        "gaps": [],
        "expired_ms": gone.at.0,
        "deleted_by": routes::cleanup::deleted_by(gone),
    })
}

enum Verdict {
    Keep,
    /// The reader of lists stands, and may read this.
    Reach(Principal, Arc<Reach>, Print),
    Refuse(ApiError),
    /// The attempt is over and its log has no end yet.
    Overdue,
    Expired(AttemptId, retention::Gone),
}

struct Server {
    store: Arc<Store>,
    logs: Arc<LogStore>,
    objects: Arc<Objects>,
    tune: Tune,
    shared: Arc<Shared>,
    poller: poll::Poller,
    /// Kept: the notifiers hold it weakly.
    _wake: Arc<Wake>,
    streams: BTreeMap<u64, Stream>,
    last_id: u64,
    /// The runs have to be looked at although no commit asks for it: a stream was passed over, or the store was busy.
    again: bool,
    /// The store's generation at the last look at the runs.
    commits: u64,
    next_look: Instant,
    /// When every stream's access was last confirmed, and the store's generation then.
    vetted: Instant,
    vetted_commits: u64,
    /// The same for the streams of lists. What ends one of them is itself told as a change, so they are asked again when
    /// that happens and at the heartbeat, not after every commit.
    readers_vetted: Instant,
    /// Somebody's access changed since: nothing is told to a list before everybody's was asked again.
    access: bool,
    /// What changed and was not told yet.
    marks: Vec<Mark>,
    /// The generation of `Store::touched` at the last look.
    touches: u64,
    /// Placement stood still for want of room at the last look.
    paused: bool,
}

impl Server {
    fn run(&mut self) {
        let mut gone = Vec::new();
        loop {
            let (timeout, blocked) = self.rest();
            self.poller.wait(timeout, blocked, &mut gone);
            for id in gone.drain(..) {
                self.streams.remove(&id);
            }
            self.adopt();
            if self.shared.closing.load(Ordering::Acquire) {
                return self.part();
            }
            let now = Instant::now();
            if now >= self.next_look && !self.streams.is_empty() {
                self.look(now);
                self.next_look = self
                    .next_look
                    .max(Instant::now() + self.tune.rest.max(now.elapsed()));
            } else {
                self.gather();
                if !self.access {
                    self.tell(now);
                }
            }
            self.send(now);
        }
    }

    /// How long to sleep, and whether a socket is waited for. Forever without a stream: nothing is armed then, and the
    /// writers of the store pay nothing for this thread.
    fn rest(&self) -> (Option<Duration>, bool) {
        if self.streams.is_empty() {
            return (None, false);
        }
        let mut until = self.vet_due().max(self.next_look);
        let (mut pending, mut tails, mut blocked) = (self.again || self.access, false, false);
        let (mut listening, mut untold) = (false, false);
        let now = Instant::now();
        for stream in self.streams.values() {
            until = until.min(stream.due(&self.tune));
            blocked |= stream.blocked.is_some();
            match &stream.open.subject {
                Subject::Log(log) => {
                    tails = true;
                    pending |= log.more && stream.idle();
                }
                // Until its next event may go out a stream need not hear of changes: a burst wakes this thread once a
                // second when everybody who may know of it was just told.
                Subject::Lists(lists) if lists.next > now => {
                    until = until.min(if self.access {
                        lists.next.max(self.next_look)
                    } else {
                        lists.next
                    });
                }
                Subject::Lists(lists) => {
                    listening = true;
                    untold |= lists.owed != 0 && stream.idle();
                }
                Subject::Run { .. } | Subject::Expired { .. } => {}
            }
        }
        // Armed before the generation is compared: a change from here on ends the sleep. While a look is due anyway
        // nothing is armed, so a burst of commits makes one wake and one look.
        pending = pending
            || (self.follows() && moved(self.store.changes(), self.commits))
            || (tails && {
                let appends = self.logs.changes().arm();
                self.streams.values().any(|s| {
                    s.idle()
                        && matches!(&s.open.subject, Subject::Log(l) if l.appends != Some(appends))
                })
            });
        if pending {
            until = until.min(self.next_look);
        }
        // Not put off until the next look: somebody else's change began that rest, and a reader could tell by the delay of
        // their own that others are at work.
        if !self.access
            && (untold || (listening && moved(self.store.touched().changes(), self.touches)))
        {
            until = now;
        }
        let left = until.saturating_duration_since(Instant::now());
        (Some(nap(left)), blocked)
    }

    /// Some stream is of a run or a log, which every commit may concern.
    fn follows(&self) -> bool {
        self.streams
            .values()
            .any(|s| !matches!(s.open.subject, Subject::Lists(_)))
    }

    fn vet_due(&self) -> Instant {
        self.vetted
            + if self.commits == self.vetted_commits || !self.follows() {
                self.tune.heartbeat
            } else {
                self.tune.recheck
            }
    }

    fn adopt(&mut self) {
        let new = std::mem::take(&mut *lock(&self.shared.inbox));
        if self.streams.is_empty() {
            // Access was confirmed at admission.
            self.vetted = Instant::now();
            self.readers_vetted = self.vetted;
        }
        for mut stream in new {
            if let Subject::Lists(lists) = &mut stream.open.subject {
                let touched = self.store.touched();
                lists.at = touched.newest(&lists.reach);
                let known = lists
                    .resume
                    .take()
                    .is_none_or(|id| touched.is_current(&id, &lists.reach, lists.reader));
                // A change since the request came is told, although the client may read what it changed only later.
                if !known || lists.at > lists.since {
                    lists.owed = touched::ALL;
                }
                // It may have been taken off the store's hands before this stream was here.
                self.access |= touched.access_changed_since(lists.since);
                lists.since = lists.since.max(lists.at);
            }
            self.last_id += 1;
            if self.poller.watch(&stream.socket, self.last_id).is_ok() {
                self.streams.insert(self.last_id, stream);
            }
        }
    }

    fn look(&mut self, now: Instant) {
        let commits = self.store.changes().generation();
        if self.again || commits != self.commits {
            self.again = false;
            self.commits = commits;
            if self.runs(now).is_err() {
                self.again = true;
                self.next_look = now + STORE_RETRY;
            }
        }
        self.gather();
        if self.access || now >= self.vet_due() {
            self.vet(now);
        }
        if !self.access {
            self.tell(now);
        }
        self.tail(now);
    }

    /// Takes what changed. Without a stream of lists it stays with the store, joined.
    fn gather(&mut self) {
        let lists = |s: &Stream| matches!(s.open.subject, Subject::Lists(_));
        if !self.streams.values().any(lists) {
            self.marks.clear();
            self.access = false;
            return;
        }
        // Nothing tells when the room comes or goes: it is measured, here at least once in a heartbeat.
        let paused = self.objects.admission().is_some_and(|a| !a.is_open());
        if std::mem::replace(&mut self.paused, paused) != paused {
            self.store.touched().placement();
        }
        // What a failed look left is told first: its access was not asked again yet, and it must not pile up.
        if self.marks.is_empty() {
            self.touches = self.store.touched().changes().generation();
            self.store.touched().take(&mut self.marks);
        }
        self.access |= self.marks.iter().any(|mark| mark.scope == Scope::Access);
    }

    /// Tells every stream of lists the kinds of change its reader may know of.
    fn tell(&mut self, now: Instant) {
        for stream in self.streams.values_mut() {
            let idle = stream.idle();
            let Subject::Lists(lists) = &mut stream.open.subject else {
                continue;
            };
            for mark in &self.marks {
                if mark.at > lists.since && lists.reach.sees(&mark.scope) {
                    lists.owed |= mark.kinds;
                    lists.at = lists.at.max(mark.at);
                }
            }
            if lists.owed == 0 || lists.next > now {
                continue;
            }
            if !idle {
                stream.passed = true;
                continue;
            }
            let of = kinds(std::mem::take(&mut lists.owed));
            lists.next = now + self.tune.join;
            let id = self.store.touched().position(lists.at, lists.reader);
            let mut batch = Batch::new(stream.chunked);
            batch.event("changed", Some(&id), &json!({ "of": of }));
            stream.queue(batch.finish(false), false, now);
        }
        self.marks.clear();
    }

    /// Sends every run stream the newest version of its run. A client that has not taken the last one is passed over:
    /// it gets the version that stands once it has.
    fn runs(&mut self, now: Instant) -> Result<(), StoreError> {
        struct Found {
            run: RunId,
            logs: bool,
            /// `None`: there is no such run any more.
            version: Option<status::RunVersion>,
            document: Option<Value>,
            /// The event as one chunk, shared by the streams that show this run.
            chunk: Option<Arc<Vec<u8>>>,
        }
        let mut asked: Vec<(TenantId, RunId, bool)> = Vec::new();
        for stream in self.streams.values_mut() {
            if let Subject::Run {
                place, run, logs, ..
            } = stream.open.subject
            {
                stream.passed = !stream.idle();
                if !stream.passed {
                    asked.push((place.0, run, logs));
                }
            }
        }
        if asked.is_empty() {
            return Ok(());
        }
        asked.sort_unstable();
        asked.dedup();
        let streams = &self.streams;
        let mut found = self.store.read(|c| {
            // One snapshot, so that a version and its document are of the same moment.
            let snapshot = c.unchecked_transaction()?;
            let mut found = Vec::with_capacity(asked.len());
            for (tenant, run, logs) in asked {
                let version = match status::run_version(&snapshot, tenant, run) {
                    Ok(version) => Some(version),
                    Err(StoreError::NotFound) => None,
                    Err(e) => return Err(e),
                };
                let document = match version {
                    Some(v) if streams.values().any(|s| s.wants(run, logs, v)) => Some(json!({
                        "version": format!("{:016x}", v.version),
                        "finished": v.finished,
                        "run": run_json(&status::run(&snapshot, tenant, run)?, logs),
                    })),
                    _ => None,
                };
                found.push(Found {
                    run,
                    logs,
                    version,
                    document,
                    chunk: None,
                });
            }
            Ok(found)
        })?;
        for found in &mut found {
            let render = |document: &Value, v: status::RunVersion, chunked| {
                let mut batch = Batch::new(chunked);
                let name = if v.finished { "finished" } else { "run" };
                batch.event(name, Some(&format_args!("{:016x}", v.version)), document);
                batch.finish(v.finished)
            };
            for stream in self.streams.values_mut() {
                let Some(now_at) = found.version else {
                    if stream.idle()
                        && matches!(stream.open.subject, Subject::Run { run, .. } if run == found.run)
                    {
                        stream.refuse(&store_error(StoreError::NotFound), now);
                    }
                    continue;
                };
                let (true, Some(document)) =
                    (stream.wants(found.run, found.logs, now_at), &found.document)
                else {
                    continue;
                };
                let bytes = if stream.chunked {
                    let chunk = found
                        .chunk
                        .get_or_insert_with(|| render(document, now_at, true));
                    Arc::clone(chunk)
                } else {
                    render(document, now_at, false)
                };
                stream.queue(bytes, now_at.finished, now);
                if let Subject::Run { version, .. } = &mut stream.open.subject {
                    *version = Some(now_at.version);
                }
            }
        }
        Ok(())
    }

    /// Asks again whether every stream's credential stands and may read what it shows.
    fn vet(&mut self, now: Instant) {
        let commits = self.store.changes().generation();
        let (wall, steady) = (UnixMillis::now(), UnixMillis::steady());
        let grace = self.tune.grace.as_millis() as i64;
        let access = self.access;
        let readers = access || now.duration_since(self.readers_vetted) >= self.tune.heartbeat;
        let verdicts = self.store.read(|c| {
            let mut reaches = access.then(Reaches::new);
            self.streams
                .iter()
                .filter(|(_, s)| readers || !matches!(s.open.subject, Subject::Lists(_)))
                .map(|(id, s)| {
                    let over = steady.0 - grace;
                    let verdict = verdict(c, &self.store, &s.open, wall, over, &mut reaches)?;
                    Ok((*id, verdict))
                })
                .collect::<Result<Vec<_>, StoreError>>()
        });
        let Ok(verdicts) = verdicts else {
            // A store that cannot answer grants nothing for long.
            if now.duration_since(self.vetted) > 2 * self.tune.heartbeat {
                self.streams.clear();
            } else {
                self.next_look = now + STORE_RETRY;
            }
            return;
        };
        (self.vetted, self.vetted_commits) = (now, commits);
        if readers {
            self.readers_vetted = now;
            self.access = false;
        }
        for (id, verdict) in verdicts {
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            match verdict {
                Verdict::Keep => {}
                Verdict::Reach(principal, reach, reader) => {
                    if let Subject::Lists(lists) = &mut stream.open.subject {
                        let kinds = reach.since(&lists.reach);
                        (lists.principal, lists.reach, lists.reader) = (principal, reach, reader);
                        if kinds != 0 {
                            lists.owed |= kinds;
                            lists.at = self.store.touched().newest(&lists.reach);
                        }
                    }
                }
                // Half an event is on its way: nothing can be said, and nothing more may be sent.
                Verdict::Refuse(_) if !stream.idle() => {
                    self.streams.remove(&id);
                }
                Verdict::Refuse(error) => stream.refuse(&error, now),
                Verdict::Overdue if stream.idle() => {
                    let mut batch = Batch::new(stream.chunked);
                    batch.status("overdue");
                    stream.queue(batch.finish(false), false, now);
                    if let Subject::Log(log) = &mut stream.open.subject {
                        log.overdue = true;
                    }
                }
                Verdict::Expired(attempt, gone) if stream.idle() => {
                    let mut batch = Batch::new(stream.chunked);
                    batch.event("complete", None, &log_gone(attempt, &gone));
                    stream.queue(batch.finish(true), true, now);
                }
                // Said once the client has taken what it was sent.
                Verdict::Overdue | Verdict::Expired(..) => {}
            }
        }
    }

    /// Sends every log stream that has nothing left to send what was stored since.
    fn tail(&mut self, now: Instant) {
        let appends = self.logs.changes().generation();
        let mut buffered: usize = self
            .streams
            .values()
            .filter_map(|s| s.out.as_ref())
            .map(|out| out.len())
            .sum();
        let mut broken = Vec::new();
        for (id, stream) in &mut self.streams {
            if !stream.idle() || buffered >= BUFFERED_MAX {
                continue;
            }
            let Subject::Log(log) = &mut stream.open.subject else {
                continue;
            };
            let bytes = if buffered < BUFFERED_SCARCE {
                READ_BYTES
            } else {
                READ_BYTES_SCARCE
            };
            let begun = log.at;
            let read = match log.read(&self.logs, appends, bytes) {
                Ok(Some(read)) => read,
                Ok(None) => continue,
                // A cut, not a refusal: the client comes back and is told what a page of this log answers.
                Err(_) => {
                    broken.push(*id);
                    continue;
                }
            };
            let mut batch = Batch::new(stream.chunked);
            if begun.is_none() {
                batch.status("live");
            }
            frames(&mut batch, &read, begun.map_or(log.after, |at| at.seen()));
            if let Some(gaps) = &read.ended {
                batch.event(
                    "complete",
                    None,
                    &json!({ "attempt": log.attempt.to_string(), "gaps": gaps }),
                );
            }
            if batch.is_empty() {
                continue;
            }
            let last = read.ended.is_some();
            let out = batch.finish(last);
            buffered += out.len();
            stream.queue(out, last, now);
        }
        for id in broken {
            self.streams.remove(&id);
        }
    }

    fn send(&mut self, now: Instant) {
        let (tune, mut again) = (self.tune, false);
        self.streams.retain(|_, stream| {
            if stream.idle() && now.duration_since(stream.spoke) >= tune.heartbeat {
                let mut batch = Batch::new(stream.chunked);
                batch.bytes.extend_from_slice(b":\n\n");
                stream.queue(batch.finish(false), false, now);
            }
            match stream.send(now, &tune) {
                Sent::Over => false,
                Sent::Part => true,
                Sent::All => {
                    again |= std::mem::take(&mut stream.passed);
                    true
                }
            }
        });
        self.again |= again;
    }

    /// The last word on every stream that can take one without waiting.
    fn part(&mut self) {
        let now = Instant::now();
        for stream in self.streams.values_mut() {
            if stream.idle() {
                let mut batch = Batch::new(stream.chunked);
                batch.status("stopping");
                stream.queue(batch.finish(true), true, now);
            }
            stream.send(now, &self.tune);
        }
        self.streams.clear();
    }
}

/// How long to sleep at once when `left` is left. Linux ends a long wait on sockets late by up to a two-hundredth of it,
/// unless a commit ends it before. The beat of a stream would then tell its reader whether other organizations work, so
/// the last stretch is a sleep of its own.
fn nap(left: Duration) -> Duration {
    if left > Duration::from_secs(1) {
        left - left / 100
    } else {
        left
    }
}

/// Whether something changed since. Only if nothing did is the next change armed to end the sleep: one that is known
/// already would let every commit until the next look wake this thread for nothing.
fn moved(changes: &Changes, since: u64) -> bool {
    changes.generation() != since || changes.arm() != since
}

/// `over` is the latest end of an attempt whose log is late. `known` is there when somebody's access changed.
fn verdict(
    conn: &Connection,
    store: &Store,
    open: &Opening,
    now: UnixMillis,
    over: i64,
    known: &mut Option<Reaches>,
) -> Result<Verdict, StoreError> {
    let (principal, scopes) = match open.who.principal(conn, now) {
        Ok(found) => found,
        Err(StoreError::NotFound) => {
            return Ok(Verdict::Refuse(err(
                ErrorCode::Unauthenticated,
                "the credential of this stream no longer stands; sign in again",
            )));
        }
        Err(e) => return Err(e),
    };
    if !scopes.contains(open.scope) {
        return Ok(Verdict::Refuse(store_error(StoreError::Forbidden)));
    }
    let (tenant, repo) = match &open.subject {
        Subject::Run { place, .. } => *place,
        Subject::Log(log) => log.place,
        // Its one event is on its way.
        Subject::Expired { .. } => return Ok(Verdict::Keep),
        Subject::Lists(lists) => {
            if known.is_none() && principal == lists.principal {
                return Ok(Verdict::Keep);
            }
            let mut once = Reaches::new();
            let read = known.as_mut().unwrap_or(&mut once);
            return match reaches(conn, store, principal, lists.tenant.as_deref(), read) {
                Ok((reach, reader)) => Ok(Verdict::Reach(principal, reach, reader)),
                Err(StoreError::NotFound) => Ok(Verdict::Refuse(store_error(StoreError::NotFound))),
                Err(e) => Err(e),
            };
        }
    };
    match authz::require_repo(conn, principal, repo, Permissions::READ) {
        Ok(found) if found == tenant => {}
        Ok(_) | Err(StoreError::NotFound) => {
            return Ok(Verdict::Refuse(store_error(StoreError::NotFound)));
        }
        Err(e) => return Err(e),
    }
    let Subject::Log(log) = &open.subject else {
        return Ok(Verdict::Keep);
    };
    let standing = retention::log_standing(conn, log.attempt)?;
    if let Some(gone) = standing.expired {
        return Ok(Verdict::Expired(log.attempt, gone));
    }
    let over = standing.released.is_some_and(|at| at.0 <= over);
    Ok(match (over, &log.at) {
        (true, None) => Verdict::Refuse(routes::no_log()),
        (true, Some(_)) if !log.overdue => Verdict::Overdue,
        _ => Verdict::Keep,
    })
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use std::mem::DropGuard;
    use std::{io::Read, net::TcpListener};

    use sentinel_core::{WorkerId, auth::Permissions as P};
    use sentinel_protocol::logs::Stream as Output;
    use sentinel_store::{
        Durability, jobs,
        tokens::{self, Grant},
    };

    use super::*;

    struct Hub {
        _dir: tempfile::TempDir,
        store: Arc<Store>,
        logs: Arc<LogStore>,
        streams: Streams,
        user: UserId,
        secret: String,
        tenant: TenantId,
        repo: RepoId,
        log: (RunId, JobId, AttemptId),
    }

    impl Drop for Hub {
        fn drop(&mut self) {
            self.streams.close();
        }
    }

    /// `__estimate_accuracy` in Linux's `fs/select.c`: a thousandth of the wait, a two-hundredth for a niced process.
    #[test]
    fn a_beat_is_on_time_however_late_the_kernel_ends_a_wait() {
        let mut left = Tune::DEFAULT.heartbeat;
        let mut naps = 0;
        while left > Duration::from_secs(1) {
            let slept = nap(left);
            left = left
                .checked_sub(slept + slept / 200)
                .expect("a wait that ends late still ends before the beat");
            naps += 1;
        }
        assert!(naps == 1 && nap(left) == left);
    }

    const QUICK: Tune = Tune {
        heartbeat: Duration::from_millis(200),
        stall: Duration::from_millis(400),
        recheck: Duration::from_millis(50),
        grace: Duration::from_millis(100),
        ..Tune::DEFAULT
    };

    impl Hub {
        fn new(tune: Tune) -> Hub {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("metadata.sqlite");
            let store = Arc::new(Store::open(path, Durability::Normal).unwrap());
            let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
            let (user, tenant, repo) = (UserId::new(), TenantId::new(), RepoId::new());
            let log = (RunId::new(), JobId::new(), AttemptId::new());
            store
                .writer()
                .write(move |tx| {
                    let now = UnixMillis::now();
                    authz::provisioning::insert_human(tx, user, "ada", true, now)?;
                    jobs::insert_tenant(tx, tenant, "acme", now)?;
                    jobs::insert_repo(tx, tenant, repo, "app", now)?;
                    let admin = sentinel_core::auth::Principal::new(user, P::ALL, None, None);
                    let role = sentinel_core::auth::Role::TenantAdmin;
                    authz::set_membership(tx, admin, tenant, user, role)?;
                    jobs::insert_run(tx, tenant, repo, log.0, "abc", now)?;
                    jobs::insert_job(tx, tenant, log.0, log.1, "build", 5, 0)?;
                    tx.execute(
                        "INSERT INTO attempts(id, tenant_id, job_id, fence, worker_id, lease_until_ms, repo_id)
                         VALUES (?1, ?2, ?3, 1, ?4, 0, ?5)",
                        (
                            log.2.as_bytes(),
                            tenant.as_bytes(),
                            log.1.as_bytes(),
                            WorkerId::new().as_bytes(),
                            repo.as_bytes(),
                        ),
                    )?;
                    Ok(())
                })
                .unwrap();
            let grant = Grant::new(user, "test", P::READ);
            let granted = tokens::provision(&store, grant, UnixMillis::now()).unwrap();
            Hub {
                streams: Streams::start(
                    Arc::clone(&store),
                    Arc::clone(&logs),
                    Arc::new(Objects::open(dir.path()).unwrap()),
                    tune,
                )
                .unwrap(),
                _dir: dir,
                store,
                logs,
                user,
                secret: format!("Bearer {}", sentinel_auth::token::format(&granted.secret)),
                tenant,
                repo,
                log,
            }
        }

        fn append(&self, seq: u64, bytes: Vec<u8>) {
            let (run, job, attempt) = self.log;
            let frame = Frame {
                seq,
                step: 0,
                stream: Output::Stdout,
                bytes,
            };
            self.logs
                .append_deferred(run, job, attempt, &frame)
                .unwrap();
        }

        /// The client's end of a stream of the log.
        fn open(&self) -> TcpStream {
            self.open_after(0)
        }

        /// The same for a client that has the log up to `seq`.
        fn open_after(&self, seq: u64) -> TcpStream {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (run, job, attempt) = self.log;
            let at = self.logs.position(run, job, attempt, seq).ok();
            let open = Opening {
                _seat: self.streams.admit(self.user, None).unwrap(),
                who: Presented::of(Some(&self.secret), None).unwrap(),
                scope: Scopes::LOGS_READ,
                subject: Subject::Log(LogTail::new((self.tenant, self.repo), self.log, seq, at)),
            };
            let connection = Detached {
                socket: listener.accept().unwrap().0,
                head: b"HEAD\n".to_vec(),
                chunked: false,
            };
            self.streams.adopt(open, connection);
            client
        }

        /// The client's end of a stream of the lists.
        fn open_lists(&self) -> TcpStream {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let principal = Principal::new(self.user, P::READ, None, None);
            let open = Opening {
                _seat: self.streams.admit(self.user, None).unwrap(),
                who: Presented::of(Some(&self.secret), None).unwrap(),
                scope: Scopes::RUNS_READ,
                subject: Subject::Lists(Lists::open(&self.store, principal, None, None).unwrap()),
            };
            let connection = Detached {
                socket: listener.accept().unwrap().0,
                head: b"HEAD\n".to_vec(),
                chunked: false,
            };
            self.streams.adopt(open, connection);
            client
        }

        fn end_attempt(&self) {
            let attempt = self.log.2;
            self.store
                .writer()
                .write(move |tx| {
                    tx.execute(
                        "UPDATE attempts SET released_ms = ?2, log_state = 1 WHERE id = ?1",
                        (attempt.as_bytes(), UnixMillis::steady().0),
                    )?;
                    Ok(())
                })
                .unwrap();
        }
    }

    fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Reads until the text has all of `wanted` in it.
    fn read_until(client: &mut TcpStream, wanted: &[&str]) -> String {
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        // Large, because the whole text is searched after each: a slow reader is what one test is about.
        let (mut text, mut chunk) = (String::new(), [0; 64 << 10]);
        while !wanted.iter().all(|w| text.contains(w)) {
            let n = client.read(&mut chunk).unwrap();
            assert_ne!(n, 0, "ended without {wanted:?}: {text}");
            text.push_str(std::str::from_utf8(&chunk[..n]).unwrap());
        }
        text
    }

    #[test]
    fn a_reader_that_stops_reading_is_cut_off_and_never_buffered_without_bound() {
        let hub = Hub::new(QUICK);
        for seq in 1..=600 {
            hub.append(seq, vec![b'x'; 32 << 10]);
        }
        let begun = Instant::now();
        let mut stuck = hub.open();
        // What it is sent fits into the socket's buffers, so it is not cut off itself where this test gets no CPU.
        let mut quick = hub.open_after(598);
        read_until(&mut quick, &["\"seq\":600,"]);
        drop(quick);
        eventually("the stuck reader is still served", || {
            hub.streams.held() == 0
        });
        assert!(begun.elapsed() >= QUICK.stall, "{:?}", begun.elapsed());
        let mut left = Vec::new();
        let _ = stuck.read_to_end(&mut left);
        assert!(
            left.len() < 8 << 20,
            "{} bytes were on their way",
            left.len()
        );
        hub.open();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_log_that_is_being_flushed_does_not_hold_up_the_streams() {
        let hub = Hub::new(QUICK);
        hub.append(1, b"one\n".to_vec());
        let mut follower = hub.open();
        let mut lists = hub.open_lists();
        read_until(&mut follower, &["one"]);
        read_until(&mut lists, &["live"]);

        let (run, job, attempt) = hub.log;
        let pipe = hub.logs.attempt_dir(run, job, attempt).join("holes.tmp");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let flushing = DropGuard::new(pipe, |pipe| drop(std::fs::read(pipe)));
        let logs = Arc::clone(&hub.logs);
        let frame = |seq, text: &str| Frame {
            seq,
            step: 0,
            stream: Output::Stdout,
            bytes: text.as_bytes().to_vec(),
        };
        // Its sequence leaves a hole, and the list of holes goes into a pipe that nobody reads yet.
        let third = frame(3, "three\n");
        let writer = std::thread::spawn(move || logs.append_deferred(run, job, attempt, &third));
        std::thread::sleep(Duration::from_millis(300));
        assert!(!writer.is_finished());

        // The output of another log makes the streams look at theirs.
        let other = (RunId::new(), JobId::new(), AttemptId::new());
        hub.logs
            .append_deferred(other.0, other.1, other.2, &frame(1, "other\n"))
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let repo = hub.repo;
        hub.store
            .writer()
            .write(move |tx| {
                let sql = "UPDATE repos SET default_branch = 'main' WHERE id = ?1";
                Ok(tx.execute(sql, [repo.as_bytes()])?)
            })
            .unwrap();
        read_until(&mut lists, &["repositories"]);
        assert!(!writer.is_finished());

        // A pipe cannot be synced, so the log is given up and opened again by the next frame.
        drop(flushing);
        writer.join().unwrap().unwrap_err();
        hub.append(4, b"four\n".to_vec());
        read_until(&mut follower, &["three", "four"]);
    }

    #[test]
    fn a_silent_stream_says_that_it_lives() {
        let hub = Hub::new(QUICK);
        let begun = Instant::now();
        let mut client = hub.open();
        let text = read_until(&mut client, &["waiting", "\n:\n\n:\n\n"]);
        assert!(text.starts_with("HEAD\nevent: status\ndata: {\"state\":\"waiting\"}\n\n"));
        assert!(
            begun.elapsed() >= 2 * QUICK.heartbeat,
            "{:?}",
            begun.elapsed()
        );
        drop(client);
        eventually("the closed stream is still held", || {
            hub.streams.held() == 0
        });
    }

    #[test]
    fn a_change_is_told_as_soon_after_somebody_elses_as_after_none() {
        let tune = Tune {
            rest: Duration::from_secs(3),
            ..Tune::DEFAULT
        };
        let hub = Hub::new(tune);
        let foreign = RepoId::new();
        hub.store
            .writer()
            .write(move |tx| {
                let (other, now) = (TenantId::new(), UnixMillis::now());
                jobs::insert_tenant(tx, other, "other", now)?;
                jobs::insert_repo(tx, other, foreign, "app", now)
            })
            .unwrap();
        let change = |repo: RepoId| {
            let sql = "UPDATE repos SET default_branch = 'main' WHERE id = ?1";
            let write =
                move |tx: &rusqlite::Transaction<'_>| Ok(tx.execute(sql, [repo.as_bytes()])?);
            assert_eq!(hub.store.writer().write(write).unwrap(), 1);
        };
        let mut client = hub.open_lists();
        read_until(&mut client, &["live"]);
        std::thread::sleep(tune.rest + Duration::from_millis(200));
        change(foreign);
        std::thread::sleep(Duration::from_millis(200));
        let begun = Instant::now();
        change(hub.repo);
        let text = read_until(&mut client, &["\n\n"]);
        assert!(text.contains("repositories"), "{text}");
        assert!(begun.elapsed() < tune.rest / 2, "{:?}", begun.elapsed());
    }

    #[test]
    fn a_log_whose_attempt_ended_without_it_is_called_overdue_or_refused() {
        let hub = Hub::new(QUICK);
        let mut waiting = hub.open();
        read_until(&mut waiting, &["waiting"]);
        hub.end_attempt();
        let text = read_until(&mut waiting, &["event: refused"]);
        assert!(text.contains("this attempt left no log"), "{text}");

        let hub = Hub::new(QUICK);
        hub.append(1, b"half a log\n".to_vec());
        let mut begun = hub.open();
        read_until(&mut begun, &["half a log"]);
        hub.end_attempt();
        read_until(&mut begun, &["{\"state\":\"overdue\"}"]);
        // The worker comes back with the rest.
        hub.append(2, b"the rest\n".to_vec());
        let (run, job, attempt) = hub.log;
        hub.logs.finish(run, job, attempt, 2, &[]).unwrap();
        let text = read_until(&mut begun, &["the rest", "event: complete"]);
        assert!(!text.contains("overdue"), "said once: {text}");
    }
}
