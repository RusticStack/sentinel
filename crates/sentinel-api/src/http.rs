use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write as _,
    io::{self, BufRead, BufReader, Cursor, Read, Write},
    mem::DropGuard,
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::oauth::limit::{TrustedProxy, client_key, connection_key, is_proxy};

#[derive(Clone, Copy)]
pub(crate) struct Tune {
    pub connections: usize,
    pub handlers: usize,
    pub head_bytes: usize,
    pub head_time: Duration,
    pub body_time: Duration,
    pub public_bodies: usize,
    pub public_body_time: Duration,
    /// Of the public body slots, how many readers behind a trusted proxy may hold together.
    pub proxy_bodies: usize,
    /// The longest a reader behind a trusted proxy holds a public body slot, slot wait included.
    pub proxy_body_time: Duration,
    pub per_peer: usize,
    pub write_stall: Duration,
    /// Bytes per second a client must keep taking, averaged over the response, past one `write_stall` of grace.
    pub write_rate: u64,
    pub poll: Duration,
}

impl Tune {
    pub(crate) const DEFAULT: Tune = Tune {
        connections: crate::CONNECTIONS,
        handlers: crate::WORKERS,
        head_bytes: 16 << 10,
        head_time: Duration::from_secs(15),
        body_time: Duration::from_secs(120),
        public_bodies: crate::PUBLIC_BODIES,
        public_body_time: Duration::from_secs(10),
        proxy_bodies: crate::PROXY_BODIES,
        proxy_body_time: crate::PROXY_BODY_TIME,
        per_peer: crate::CONNECTIONS_PER_PEER,
        write_stall: Duration::from_secs(60),
        write_rate: 16 << 10,
        poll: Duration::from_millis(100),
    };
}

struct Pool {
    free: Mutex<usize>,
    total: usize,
    wake: Condvar,
}

impl Pool {
    fn new(count: usize) -> Arc<Pool> {
        Arc::new(Pool {
            free: Mutex::new(count),
            total: count,
            wake: Condvar::new(),
        })
    }

    fn acquire(self: &Arc<Self>, stop: &AtomicBool, poll: Duration) -> Option<Permit> {
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if *free > 0 {
                *free -= 1;
                return Some(Permit(Arc::clone(self)));
            }
            if stop.load(Ordering::Acquire) {
                return None;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(free, poll)
                .unwrap_or_else(|e| e.into_inner());
            free = guard;
        }
    }

    fn acquire_until(
        self: &Arc<Self>,
        stop: &AtomicBool,
        poll: Duration,
        until: Instant,
    ) -> Option<Permit> {
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if *free > 0 {
                *free -= 1;
                return Some(Permit(Arc::clone(self)));
            }
            let left = until.checked_duration_since(Instant::now())?;
            if stop.load(Ordering::Acquire) {
                return None;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(free, left.min(poll))
                .unwrap_or_else(|e| e.into_inner());
            free = guard;
        }
    }

    fn wait_full(&self, poll: Duration) {
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        while *free != self.total {
            let (guard, _) = self
                .wake
                .wait_timeout(free, poll)
                .unwrap_or_else(|e| e.into_inner());
            free = guard;
        }
    }
}

struct Gate {
    handlers: Arc<Pool>,
    bodies: Arc<Pool>,
    /// The share of `bodies` that readers behind a trusted proxy hold together, so a crowd of forwarded
    /// addresses cannot take the slots direct clients need.
    forwarded: Arc<Pool>,
    body_time: Duration,
    proxy_body_time: Duration,
    readers: Arc<Mutex<HashSet<u128>>>,
    trusted: Vec<TrustedProxy>,
}

struct ReaderKey {
    readers: Arc<Mutex<HashSet<u128>>>,
    key: u128,
}

impl ReaderKey {
    fn take(readers: &Arc<Mutex<HashSet<u128>>>, key: u128) -> Option<ReaderKey> {
        let mut held = readers.lock().unwrap_or_else(|e| e.into_inner());
        held.insert(key).then(|| ReaderKey {
            readers: Arc::clone(readers),
            key,
        })
    }
}

impl Drop for ReaderKey {
    fn drop(&mut self) {
        self.readers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

struct Permit(Arc<Pool>);

impl Drop for Permit {
    fn drop(&mut self) {
        let mut free = self.0.free.lock().unwrap_or_else(|e| e.into_inner());
        *free += 1;
        drop(free);
        self.0.wake.notify_all();
    }
}

#[cfg_attr(test, derive(Debug))]
pub(crate) struct Field(String);

impl Field {
    pub(crate) fn equiv(&self, name: &str) -> bool {
        self.0.eq_ignore_ascii_case(name)
    }
}

#[cfg_attr(test, derive(Debug))]
pub(crate) struct Value(String);

impl Value {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg_attr(test, derive(Debug))]
pub(crate) struct Header {
    pub(crate) field: Field,
    pub(crate) value: Value,
}

impl Header {
    pub(crate) fn from_bytes(name: &[u8], value: &[u8]) -> Option<Header> {
        let name = std::str::from_utf8(name).ok()?;
        if name.is_empty() || !name.bytes().all(token) {
            return None;
        }
        let value = std::str::from_utf8(value).ok()?.trim_matches([' ', '\t']);
        if value.bytes().any(|b| b == b'\r' || b == b'\n') {
            return None;
        }
        Some(Header {
            field: Field(name.to_owned()),
            value: Value(value.to_owned()),
        })
    }
}

fn token(b: u8) -> bool {
    matches!(b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
        | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z')
}

pub(crate) struct StatusCode(pub u16);

pub(crate) struct Response {
    status: u16,
    headers: Vec<Header>,
    data: Box<dyn Read + Send>,
    len: Option<u64>,
}

impl Response {
    pub(crate) fn from_string(body: impl Into<String>) -> Response {
        let body = body.into();
        Response {
            status: 200,
            headers: Vec::new(),
            len: Some(body.len() as u64),
            data: Box::new(io::Cursor::new(body.into_bytes())),
        }
    }

    pub(crate) fn new<R: Read + Send + 'static>(
        status: StatusCode,
        headers: Vec<Header>,
        data: R,
        len: Option<usize>,
        content_type: Option<Header>,
    ) -> Response {
        let mut headers = headers;
        if let Some(h) = content_type {
            headers.push(h);
        }
        Response {
            status: status.0,
            headers,
            data: Box::new(data),
            len: len.map(|n| n as u64),
        }
    }

    pub(crate) fn with_status_code(mut self, code: StatusCode) -> Response {
        self.status = code.0;
        self
    }

    pub(crate) fn with_header(mut self, header: Header) -> Response {
        self.headers.push(header);
        self
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        414 => "URI Too Large",
        417 => "Expectation Failed",
        422 => "Unprocessable Content",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        507 => "Insufficient Storage",
        _ => "Status",
    }
}

/// Windows: a shutdown does not reliably wake a timed recv, so the timeout itself is the wakeup.
fn rearm(socket: &TcpStream, deadline: Instant, poll: Duration) -> io::Result<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "read deadline"));
    }
    socket.set_read_timeout(Some(left.min(poll)))
}

fn timed_out(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock
}

fn timed_read(
    r: &mut (impl Read + ?Sized),
    socket: &TcpStream,
    stop: &AtomicBool,
    poll: Duration,
    deadline: Instant,
    buf: &mut [u8],
) -> io::Result<usize> {
    loop {
        rearm(socket, deadline, poll)?;
        match r.read(buf) {
            Err(e) if timed_out(&e) => {
                if stop.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "stopping"));
                }
            }
            other => return other,
        }
    }
}

fn bounded_line(
    r: &mut dyn BufRead,
    socket: &TcpStream,
    cap: usize,
    deadline: Instant,
    stop: &AtomicBool,
    poll: Duration,
) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    loop {
        if buf.len() > cap {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        rearm(socket, deadline, poll)?;
        match r
            .take((cap + 1 - buf.len()) as u64)
            .read_until(b'\n', &mut buf)
        {
            Ok(0) => {
                return if buf.is_empty() {
                    Ok(None)
                } else {
                    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "line"))
                };
            }
            Ok(_) => {
                if buf.ends_with(b"\n") {
                    return Ok(Some(buf));
                }
            }
            Err(e) if timed_out(&e) => {
                if stop.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "stopping"));
                }
            }
            Err(e) => return Err(e),
        }
    }
}

enum Body<'a> {
    Empty,
    Fixed(Limited<'a>),
    Chunked(Chunked<'a>),
    Internal(Cursor<Vec<u8>>),
}

impl Body<'_> {
    fn cap_deadline(&mut self, deadline: Instant) {
        match self {
            Body::Fixed(f) => f.deadline = f.deadline.min(deadline),
            Body::Chunked(c) => c.l.deadline = c.l.deadline.min(deadline),
            Body::Empty | Body::Internal(_) => {}
        }
    }

    fn drained(&self) -> bool {
        match self {
            Body::Empty => true,
            Body::Fixed(f) => f.left == 0,
            Body::Chunked(c) => c.done,
            Body::Internal(c) => c.position() == c.get_ref().len() as u64,
        }
    }
}

impl Read for Body<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Body::Empty => Ok(0),
            Body::Fixed(f) => f.read(buf),
            Body::Chunked(c) => c.read(buf),
            Body::Internal(c) => c.read(buf),
        }
    }
}

struct Limited<'a> {
    r: &'a mut dyn BufRead,
    socket: &'a TcpStream,
    stop: &'a AtomicBool,
    poll: Duration,
    left: u64,
    deadline: Instant,
}

impl Read for Limited<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let mut take = self.r.take(self.left);
        let n = timed_read(
            &mut take,
            self.socket,
            self.stop,
            self.poll,
            self.deadline,
            buf,
        )?;
        self.left -= n as u64;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "body shorter than content-length",
            ));
        }
        Ok(n)
    }
}

struct Chunked<'a> {
    l: Limited<'a>,
    state: u8,
    trailers: usize,
    done: bool,
}

impl Chunked<'_> {
    fn eof() -> io::Error {
        io::Error::new(io::ErrorKind::UnexpectedEof, "chunked body")
    }
}

impl Read for Chunked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                0 => {
                    let line = bounded_line(
                        self.l.r,
                        self.l.socket,
                        64,
                        self.l.deadline,
                        self.l.stop,
                        self.l.poll,
                    )?
                    .ok_or_else(Self::eof)?;
                    let size = std::str::from_utf8(&line)
                        .ok()
                        .and_then(|l| l.strip_suffix("\r\n")?.split(';').next())
                        .and_then(|s| parse_digits(s, 16))
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "bad chunk size")
                        })?;
                    if size == 0 {
                        self.state = 3;
                    } else {
                        self.l.left = size;
                        self.state = 1;
                    }
                }
                1 => {
                    let mut take = self.l.r.take(self.l.left);
                    let n = timed_read(
                        &mut take,
                        self.l.socket,
                        self.l.stop,
                        self.l.poll,
                        self.l.deadline,
                        buf,
                    )?;
                    if n == 0 {
                        return Err(Self::eof());
                    }
                    self.l.left -= n as u64;
                    if self.l.left == 0 {
                        self.state = 2;
                    }
                    return Ok(n);
                }
                2 => {
                    let mut crlf = [0u8; 2];
                    let mut got = 0;
                    while got < 2 {
                        match timed_read(
                            self.l.r,
                            self.l.socket,
                            self.l.stop,
                            self.l.poll,
                            self.l.deadline,
                            &mut crlf[got..],
                        )? {
                            0 => return Err(Self::eof()),
                            n => got += n,
                        }
                    }
                    if &crlf != b"\r\n" {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk CRLF"));
                    }
                    self.state = 0;
                }
                _ => match bounded_line(
                    self.l.r,
                    self.l.socket,
                    8 << 10,
                    self.l.deadline,
                    self.l.stop,
                    self.l.poll,
                )? {
                    Some(line) if line == b"\r\n" => {
                        self.done = true;
                        return Ok(0);
                    }
                    Some(line) => {
                        self.trailers += line.len();
                        if self.trailers > 8 << 10 || !line.ends_with(b"\r\n") {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "trailers"));
                        }
                    }
                    None => return Err(Self::eof()),
                },
            }
        }
    }
}

#[cfg_attr(test, derive(Debug))]
enum HeadErr {
    Closed,
    Timeout,
    Status(u16),
}

fn head_line(
    r: &mut dyn BufRead,
    socket: &TcpStream,
    budget: usize,
    deadline: Instant,
    stop: &AtomicBool,
    poll: Duration,
) -> Result<Vec<u8>, HeadErr> {
    match bounded_line(r, socket, budget, deadline, stop, poll) {
        Ok(Some(line)) => Ok(line),
        Ok(None) => Err(HeadErr::Closed),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(HeadErr::Status(431)),
        Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
            Err(HeadErr::Timeout)
        }
        Err(_) => Err(HeadErr::Closed),
    }
}

#[cfg_attr(test, derive(Debug))]
struct Head {
    method: String,
    url: String,
    headers: Vec<Header>,
    length: Option<u64>,
    chunked: bool,
    close: bool,
    http11: bool,
    expect_continue: bool,
}

fn head(
    r: &mut BufReader<&TcpStream>,
    socket: &TcpStream,
    tune: Tune,
    stop: &AtomicBool,
) -> Result<Head, HeadErr> {
    let deadline = Instant::now() + tune.head_time;
    let mut total = 0usize;
    let mut next = |r: &mut dyn BufRead| -> Result<Vec<u8>, HeadErr> {
        let line = head_line(
            r,
            socket,
            tune.head_bytes.saturating_sub(total),
            deadline,
            stop,
            tune.poll,
        )?;
        total += line.len();
        Ok(line)
    };

    let mut first = next(r)?;
    while first == b"\r\n" {
        first = next(r)?;
    }
    if !first.ends_with(b"\r\n") {
        return Err(HeadErr::Status(400));
    }
    let request =
        std::str::from_utf8(&first[..first.len() - 2]).map_err(|_| HeadErr::Status(400))?;
    let mut parts = request.split(' ');
    let (method, target, version) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v), None)
            if !m.is_empty() && m.len() <= 64 && m.bytes().all(token) =>
        {
            (m.to_owned(), t.to_owned(), v)
        }
        _ => return Err(HeadErr::Status(400)),
    };
    let http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(HeadErr::Status(505)),
    };
    let mut close = !http11;
    let url = if target.starts_with('/') {
        target
    } else if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(at) => rest[at..].to_owned(),
            None => "/".to_owned(),
        }
    } else {
        return Err(HeadErr::Status(400));
    };

    let mut headers = Vec::new();
    let mut length: Option<u64> = None;
    let mut lengths = 0usize;
    let mut chunked = false;
    let mut expect_continue = false;
    let mut host = false;
    let mut keep_alive = false;
    loop {
        let raw = next(r)?;
        if raw == b"\r\n" {
            break;
        }
        if !raw.ends_with(b"\r\n") || raw[0].is_ascii_whitespace() {
            return Err(HeadErr::Status(400));
        }
        let text = std::str::from_utf8(&raw[..raw.len() - 2]).map_err(|_| HeadErr::Status(400))?;
        let (name, value) = text.split_once(':').ok_or(HeadErr::Status(400))?;
        let value = value.trim_matches([' ', '\t']);
        let header =
            Header::from_bytes(name.as_bytes(), value.as_bytes()).ok_or(HeadErr::Status(400))?;
        if header.field.equiv("content-length") {
            lengths += 1;
            length = Some(parse_digits(value, 10).ok_or(HeadErr::Status(400))?);
        } else if header.field.equiv("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(HeadErr::Status(400));
            }
            chunked = true;
        } else if header.field.equiv("connection") {
            for token in value.split(',') {
                if token.trim().eq_ignore_ascii_case("close") {
                    close = true;
                } else if token.trim().eq_ignore_ascii_case("keep-alive") {
                    keep_alive = true;
                }
            }
        } else if header.field.equiv("expect") {
            if !value.eq_ignore_ascii_case("100-continue") {
                return Err(HeadErr::Status(417));
            }
            expect_continue = true;
        } else if header.field.equiv("host") {
            // RFC 9112, 3.2: a request with more than one is answered 400.
            if host {
                return Err(HeadErr::Status(400));
            }
            host = true;
        }
        headers.push(header);
    }
    if lengths > 1 || (chunked && length.is_some()) {
        // Duplicate or conflicting length signals are the request-smuggling shape: refuse, never pick one.
        return Err(HeadErr::Status(400));
    }
    if http11 && !host {
        return Err(HeadErr::Status(400));
    }
    if keep_alive {
        close = false;
    }
    Ok(Head {
        method,
        url,
        headers,
        length,
        chunked,
        close,
        http11,
        expect_continue,
    })
}

/// Digits only: u64::from_str accepts a leading '+', which RFC 9110 forbids in lengths and chunk sizes.
fn parse_digits(text: &str, radix: u32) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| (b as char).is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(text, radix).ok()
}

/// How long a client may take over a response: no single write waits past `stall`, and all of them together wait at
/// most `stall` plus the time `rate` allows for the bytes already taken. Only time spent waiting for the client
/// counts, never the time the response's source needs to produce its bytes.
#[derive(Default)]
pub(crate) struct Pace {
    pub waited: Duration,
    pub written: u64,
}

impl Pace {
    /// How long the next write may wait.
    pub(crate) fn allowed(&self, stall: Duration, rate: u64) -> Duration {
        let earned = Duration::from_millis(self.written.saturating_mul(1_000) / rate.max(1));
        (stall + earned).saturating_sub(self.waited).min(stall)
    }
}

/// Holds a client to its [`Pace`] over blocking writes.
struct Stall<'a> {
    w: &'a TcpStream,
    stop: &'a AtomicBool,
    poll: Duration,
    stall: Duration,
    rate: u64,
    pace: Pace,
}

impl Write for Stall<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let allowed = self.pace.allowed(self.stall, self.rate);
        let entered = Instant::now();
        loop {
            let waited = entered.elapsed();
            if waited >= allowed {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "write stall"));
            }
            self.w
                .set_write_timeout(Some((allowed - waited).min(self.poll)))?;
            match self.w.write(buf) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write")),
                Ok(n) => {
                    self.pace.waited += entered.elapsed();
                    self.pace.written += n as u64;
                    return Ok(n);
                }
                Err(e) if timed_out(&e) => {
                    if self.stop.load(Ordering::Acquire) {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "stopping"));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct Request<'a> {
    method: String,
    url: String,
    headers: Vec<Header>,
    length: Option<u64>,
    body: Body<'a>,
    writer: &'a TcpStream,
    stop: &'a AtomicBool,
    poll: Duration,
    stall: Duration,
    rate: u64,
    close: bool,
    http11: bool,
    responded: bool,
    /// Set only on a child request made after the outer MCP bearer was checked; network requests never set it.
    trusted_identity: Option<crate::auth::Identity>,
    /// Shared with every child request, so a wait inside a tool call gives back the one permit the call holds.
    handler: &'a Cell<Option<Permit>>,
    gate: Option<&'a Gate>,
    ready: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyErr {
    TooLarge,
    Busy,
    Unreadable,
}

fn gone(socket: &TcpStream) -> bool {
    if socket.set_nonblocking(true).is_err() {
        return false;
    }
    let mut byte = [0u8; 1];
    let gone = match socket.peek(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => e.kind() != io::ErrorKind::WouldBlock,
    };
    let _ = socket.set_nonblocking(false);
    gone
}

impl Request<'_> {
    pub(crate) fn method(&self) -> &str {
        &self.method
    }

    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    pub(crate) fn headers(&self) -> &[Header] {
        &self.headers
    }

    pub(crate) fn peer(&self) -> Option<std::net::IpAddr> {
        self.peer_addr().map(|addr| addr.ip())
    }

    pub(crate) fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.writer.peer_addr().ok()
    }

    pub(crate) fn peer_gone(&self) -> bool {
        gone(self.writer)
    }

    /// [`Request::peer_gone`] for a long read to ask, on the thread of this request: while it asks, nobody else may write.
    pub(crate) fn peer_watch(&self) -> impl FnMut() -> bool + Send + 'static {
        let socket = self.writer.try_clone().ok();
        move || socket.as_ref().is_some_and(gone)
    }

    /// Gives the handler permit back before a wait on a client, an external service or a change to the store.
    pub(crate) fn yield_handler(&self) {
        self.handler.set(None);
    }

    /// Takes a handler permit again after [`Request::yield_handler`]. False only when the server is stopping.
    pub(crate) fn resume_handler(&self) -> bool {
        let Some(gate) = self.gate else {
            return true;
        };
        let permit = self
            .handler
            .take()
            .or_else(|| gate.handlers.acquire(self.stop, self.poll));
        let held = permit.is_some();
        self.handler.set(permit);
        held
    }

    /// Gives the handler permit back until the guard is dropped, for a wait on GitHub.
    pub(crate) fn away(&self) -> DropGuard<(), impl FnOnce(())> {
        self.yield_handler();
        DropGuard::new((), |()| {
            self.resume_handler();
        })
    }

    /// The body of a request whose sender already presented a credential, appended to `bytes`. What is still on
    /// the wire is read without a handler permit, so a slow sender costs its own connection and nothing else.
    pub(crate) fn body_into(&mut self, limit: usize, bytes: &mut Vec<u8>) -> Result<(), BodyErr> {
        if self.length.is_some_and(|n| n > limit as u64) {
            return Err(BodyErr::TooLarge);
        }
        if !self.ready {
            self.yield_handler();
        }
        let read = self.drain_body(limit, bytes);
        if !self.resume_handler() {
            return Err(BodyErr::Unreadable);
        }
        read
    }

    fn drain_body(&mut self, limit: usize, bytes: &mut Vec<u8>) -> Result<(), BodyErr> {
        (&mut self.body)
            .take(limit as u64 + 1)
            .read_to_end(bytes)
            .map_err(|_| BodyErr::Unreadable)?;
        if bytes.len() > limit {
            return Err(BodyErr::TooLarge);
        }
        Ok(())
    }

    pub(crate) fn public_body(&mut self, limit: usize) -> Result<Vec<u8>, BodyErr> {
        if self.length.is_some_and(|n| n > limit as u64) {
            return Err(BodyErr::TooLarge);
        }
        let mut slot = None;
        if let (false, Some(gate)) = (self.ready, self.gate) {
            // A trusted-proxy peer is not capped per peer, and the one-slot-per-client key below does not
            // bound how many clients it names: its readers draw on a sub-pool and hold a slot for less.
            let via_proxy = self
                .peer_addr()
                .is_some_and(|addr| is_proxy(addr.ip(), &gate.trusted));
            let hold = if via_proxy {
                gate.body_time.min(gate.proxy_body_time)
            } else {
                gate.body_time
            };
            let deadline = Instant::now() + hold;
            self.yield_handler();
            let key = connection_key(self.peer_addr(), self.forwarded_for(), &gate.trusted);
            let Some(reader) = ReaderKey::take(&gate.readers, key) else {
                return Err(self.turned_away());
            };
            let share = if via_proxy {
                let Some(share) = gate.forwarded.acquire_until(self.stop, self.poll, deadline)
                else {
                    drop(reader);
                    return Err(self.turned_away());
                };
                Some(share)
            } else {
                None
            };
            let Some(permit) = gate.bodies.acquire_until(self.stop, self.poll, deadline) else {
                drop((share, reader));
                return Err(self.turned_away());
            };
            slot = Some((permit, share, reader));
            self.body.cap_deadline(deadline);
        }
        let mut bytes = Vec::new();
        let read = self.drain_body(limit, &mut bytes);
        drop(slot);
        if !self.resume_handler() {
            return Err(BodyErr::Unreadable);
        }
        read.map(|()| bytes)
    }

    fn turned_away(&self) -> BodyErr {
        if self.resume_handler() {
            BodyErr::Busy
        } else {
            BodyErr::Unreadable
        }
    }

    /// The last `X-Forwarded-For` line: a proxy that adds one of its own puts it after what the client sent.
    pub(crate) fn forwarded_for(&self) -> Option<&str> {
        self.headers
            .iter()
            .rfind(|h| h.field.equiv("x-forwarded-for"))
            .map(|h| h.value.as_str())
    }

    pub(crate) fn body_length(&self) -> Option<usize> {
        self.length
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
    }

    pub(crate) fn trusted_identity(&self) -> Option<crate::auth::Identity> {
        self.trusted_identity
    }

    pub(crate) fn internal(
        &self,
        method: String,
        url: String,
        headers: Vec<Header>,
        body: Vec<u8>,
        identity: crate::auth::Identity,
    ) -> Request<'_> {
        let length = body.len() as u64;
        Request {
            method,
            url,
            headers,
            length: Some(length),
            body: Body::Internal(Cursor::new(body)),
            writer: self.writer,
            stop: self.stop,
            poll: self.poll,
            stall: self.stall,
            rate: self.rate,
            close: true,
            http11: self.http11,
            responded: false,
            trusted_identity: Some(identity),
            handler: self.handler,
            gate: self.gate,
            ready: true,
        }
    }

    /// Writes the answer. The work is done once there is one, so the handler permit goes back first: a client that
    /// reads slowly holds its connection, and a streamed file or archive its transfer slot.
    pub(crate) fn respond(&mut self, response: Response) -> io::Result<()> {
        if self.responded {
            return Err(io::Error::other("responded twice"));
        }
        self.responded = true;
        self.yield_handler();
        let close = self.must_close() || response.len.is_none();
        let mut head = String::with_capacity(256);
        let _ = write!(
            head,
            "HTTP/1.1 {} {}\r\n",
            response.status,
            reason(response.status)
        );
        for h in &response.headers {
            let _ = write!(head, "{}: {}\r\n", h.field.0, h.value.0);
        }
        // A 304 has no body, and a length on it would claim to be the document's.
        if let Some(len) = response.len
            && response.status != 304
        {
            let _ = write!(head, "content-length: {len}\r\n");
        }
        if close {
            head.push_str("connection: close\r\n");
        }
        head.push_str("\r\n");
        let mut writer = Stall {
            w: self.writer,
            stop: self.stop,
            poll: self.poll,
            stall: self.stall,
            rate: self.rate,
            pace: Pace::default(),
        };
        writer.write_all(head.as_bytes())?;
        if self.method != "HEAD" {
            let mut data = response.data;
            let copied = match response.len {
                Some(len) => io::copy(&mut data.by_ref().take(len), &mut writer),
                None => io::copy(&mut data, &mut writer),
            };
            let copied = match copied {
                Ok(copied) => copied,
                Err(e) => {
                    self.close = true;
                    let _ = self.writer.shutdown(Shutdown::Both);
                    return Err(e);
                }
            };
            writer.flush()?;
            if response.len.is_some_and(|len| copied != len) {
                self.close = true;
            }
        }
        if close || self.close {
            let _ = self.writer.shutdown(Shutdown::Write);
            self.close = true;
        }
        Ok(())
    }

    /// Gives the connection up to whoever writes the rest of the answer, `head` first: the request is over, and its
    /// thread, handler permit and connection slot go back.
    pub(crate) fn detach(&mut self, headers: &[Header]) -> io::Result<Detached> {
        if self.responded {
            return Err(io::Error::other("responded twice"));
        }
        let socket = self.writer.try_clone()?;
        self.responded = true;
        self.close = true;
        self.yield_handler();
        let mut head = String::with_capacity(256);
        head.push_str("HTTP/1.1 200 OK\r\n");
        for h in headers {
            let _ = write!(head, "{}: {}\r\n", h.field.0, h.value.0);
        }
        if self.http11 {
            head.push_str("transfer-encoding: chunked\r\n");
        }
        head.push_str("connection: close\r\n\r\n");
        Ok(Detached {
            socket,
            head: head.into_bytes(),
            chunked: self.http11,
        })
    }

    fn must_close(&self) -> bool {
        self.close || !self.body.drained()
    }
}

pub(crate) struct Detached {
    pub socket: TcpStream,
    pub head: Vec<u8>,
    /// The body is chunked, so its end can be told from a cut; an HTTP/1.0 client reads until the close.
    pub chunked: bool,
}

fn refuse(stream: &TcpStream, status: u16) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let mut w = stream;
    let _ = w.write_all(
        format!(
            "HTTP/1.1 {status} {}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            reason(status)
        )
        .as_bytes(),
    );
    let _ = stream.shutdown(Shutdown::Write);
}

pub(crate) struct Conns {
    stop: Arc<AtomicBool>,
    sockets: Arc<Mutex<BTreeMap<u64, TcpStream>>>,
    permits: Arc<Pool>,
    poll: Duration,
    /// A second handle on the listening socket, kept to wake the acceptor: it outlives the acceptor's own, so the
    /// descriptor cannot be reused by anything else while shutdown signals it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    waker: Option<TcpListener>,
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    wake: SocketAddr,
    acceptor: Option<JoinHandle<()>>,
}

/// How long a platform without a listener-shutdown wake may spend reaching the acceptor with a loopback connect.
#[cfg(not(target_os = "linux"))]
const WAKE_BY_CONNECT: Duration = Duration::from_secs(2);

impl Conns {
    pub(crate) fn close(mut self) {
        self.shutdown();
    }

    /// Stop accepting, cut every open connection, join the acceptor and wait for the handlers to finish. Returns
    /// whether the acceptor was joined.
    fn shutdown(&mut self) -> bool {
        self.stop.store(true, Ordering::Release);
        for socket in self
            .sockets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            let _ = socket.shutdown(Shutdown::Both);
        }
        let mut joined = true;
        if let Some(acceptor) = self.acceptor.take() {
            self.wake_acceptor(&acceptor);
            joined = acceptor.is_finished();
            if joined {
                let _ = acceptor.join();
            }
        }
        self.permits.wait_full(self.poll);
        joined
    }

    /// Linux: `shutdown(2)` on a listening socket fails a blocked `accept` at once and every later one, so the acceptor
    /// always reaches its stop check; every other wait it has is bounded by `poll`, and the join below cannot hang.
    #[cfg(target_os = "linux")]
    fn wake_acceptor(&self, acceptor: &JoinHandle<()>) {
        use std::os::fd::AsRawFd;
        if let Some(listener) = &self.waker {
            // SAFETY: the descriptor is owned by `listener`, open for this whole call.
            unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
        }
        // A failed signal (the acceptor was already past it) still ends within `poll`; wait for that, not for a retry.
        let deadline = Instant::now() + self.poll * 4 + Duration::from_millis(250);
        while !acceptor.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Elsewhere there is no wake for a blocked `accept` but a connection, so make one and look again, bounded.
    #[cfg(not(target_os = "linux"))]
    fn wake_acceptor(&self, acceptor: &JoinHandle<()>) {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let target = match self.wake.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => {
                SocketAddr::from((Ipv4Addr::LOCALHOST, self.wake.port()))
            }
            IpAddr::V6(ip) if ip.is_unspecified() => {
                SocketAddr::from((Ipv6Addr::LOCALHOST, self.wake.port()))
            }
            _ => self.wake,
        };
        let deadline = Instant::now() + WAKE_BY_CONNECT;
        while !acceptor.is_finished() && Instant::now() < deadline {
            let _ = TcpStream::connect_timeout(&target, Duration::from_millis(100));
            let settle = Instant::now() + Duration::from_millis(20);
            while !acceptor.is_finished() && Instant::now() < settle {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

impl Drop for Conns {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(crate) fn listen(
    listener: TcpListener,
    serve: Arc<dyn Fn(&mut Request) + Send + Sync>,
    stop: Arc<AtomicBool>,
    tune: Tune,
    exempt: Vec<TrustedProxy>,
) -> io::Result<Conns> {
    listener.set_nonblocking(false)?;
    let wake = listener.local_addr()?;
    let waker = listener.try_clone().ok();
    let (sockets, permits) = (
        Arc::new(Mutex::new(BTreeMap::new())),
        Pool::new(tune.connections),
    );
    let gate = Arc::new(Gate {
        handlers: Pool::new(tune.handlers),
        bodies: Pool::new(tune.public_bodies),
        forwarded: Pool::new(tune.proxy_bodies.min(tune.public_bodies)),
        body_time: tune.public_body_time,
        proxy_body_time: tune.proxy_body_time,
        readers: Arc::new(Mutex::new(HashSet::new())),
        trusted: exempt.clone(),
    });
    let peers = Arc::new(Peers {
        cap: tune.per_peer,
        exempt,
        held: Mutex::new(HashMap::new()),
        told: AtomicBool::new(false),
    });
    let acceptor = sentinel_core::vital::spawn("sentinel-api-accept", {
        let (stop, sockets, permits) = (
            Arc::clone(&stop),
            Arc::clone(&sockets),
            Arc::clone(&permits),
        );
        move || accept_loop(listener, serve, stop, sockets, permits, gate, peers, tune)
    })?;
    Ok(Conns {
        stop,
        sockets,
        permits,
        poll: tune.poll,
        waker,
        wake,
        acceptor: Some(acceptor),
    })
}

static CONN: AtomicU64 = AtomicU64::new(0);

struct Peers {
    cap: usize,
    exempt: Vec<TrustedProxy>,
    held: Mutex<HashMap<u128, usize>>,
    /// Whether the log has said that somebody was turned away.
    told: AtomicBool,
}

struct PeerSlot {
    peers: Arc<Peers>,
    key: u128,
}

impl Peers {
    fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<Option<PeerSlot>> {
        if is_proxy(peer, &self.exempt) {
            return Some(None);
        }
        // This listener has no TLS. Beyond this machine only the proxies that add it may connect, so that an address too
        // wide by mistake shows nothing to anybody.
        if !peer.to_canonical().is_loopback() {
            if !self.told.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    event = "api_peer_refused",
                    "an address that is not in trusted_proxies tried to connect"
                );
            }
            return None;
        }
        let key = client_key(Some(peer), None, &[]);
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let count = held.entry(key).or_insert(0);
        if *count >= self.cap {
            return None;
        }
        *count += 1;
        Some(Some(PeerSlot {
            peers: Arc::clone(self),
            key,
        }))
    }
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut held = self.peers.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = held.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.key);
            }
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "the acceptor's whole state")]
fn accept_loop(
    listener: TcpListener,
    serve: Arc<dyn Fn(&mut Request) + Send + Sync>,
    stop: Arc<AtomicBool>,
    sockets: Arc<Mutex<BTreeMap<u64, TcpStream>>>,
    connections: Arc<Pool>,
    gate: Arc<Gate>,
    peers: Arc<Peers>,
    tune: Tune,
) {
    while !stop.load(Ordering::Acquire) {
        let Some(slot) = connections.acquire(&stop, tune.poll) else {
            break;
        };
        match listener.accept() {
            Ok((stream, addr)) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let Some(peer_slot) = peers.admit(addr.ip()) else {
                    continue;
                };
                let Ok(registered) = stream.try_clone() else {
                    continue;
                };
                let id = CONN.fetch_add(1, Ordering::Relaxed);
                sockets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id, registered);
                let (serve, gate, stop, registry) = (
                    Arc::clone(&serve),
                    Arc::clone(&gate),
                    Arc::clone(&stop),
                    Arc::clone(&sockets),
                );
                if thread::Builder::new()
                    .name("sentinel-api-conn".into())
                    .spawn(move || {
                        connection(stream, &*serve, &gate, &stop, tune);
                        // Released last: wait_full must not return while a reader still holds State through serve.
                        drop(serve);
                        drop(gate);
                        drop(peer_slot);
                        registry
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&id);
                        drop(registry);
                        drop(slot);
                    })
                    .is_err()
                {
                    sockets
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id);
                }
            }
            Err(_) if stop.load(Ordering::Acquire) => break,
            Err(_) => thread::sleep(tune.poll),
        }
    }
}

fn connection(
    stream: TcpStream,
    serve: &dyn Fn(&mut Request),
    gate: &Gate,
    stop: &AtomicBool,
    tune: Tune,
) {
    // Accepted sockets inherit the listener's nonblocking mode on Windows; deadlines need blocking reads.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let stream = &stream;
    let mut reader = BufReader::with_capacity(8 << 10, stream);
    while !stop.load(Ordering::Acquire) {
        let head = match head(&mut reader, stream, tune, stop) {
            Ok(head) => head,
            Err(HeadErr::Closed | HeadErr::Timeout) => break,
            Err(HeadErr::Status(status)) => {
                refuse(stream, status);
                break;
            }
        };
        if head.expect_continue
            && (Stall {
                w: stream,
                stop,
                poll: tune.poll,
                stall: tune.write_stall,
                rate: tune.write_rate,
                pace: Pace::default(),
            })
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .is_err()
        {
            break;
        }
        let Some(handler) = gate.handlers.acquire(stop, tune.poll) else {
            break;
        };
        let ready = !head.chunked
            && head
                .length
                .is_none_or(|n| n as usize <= reader.buffer().len());
        let body_deadline = Instant::now() + tune.body_time;
        let body = if head.chunked {
            Body::Chunked(Chunked {
                l: Limited {
                    r: &mut reader,
                    socket: stream,
                    stop,
                    poll: tune.poll,
                    left: 0,
                    deadline: body_deadline,
                },
                state: 0,
                trailers: 0,
                done: false,
            })
        } else {
            match head.length {
                Some(0) | None => Body::Empty,
                Some(left) => Body::Fixed(Limited {
                    r: &mut reader,
                    socket: stream,
                    stop,
                    poll: tune.poll,
                    left,
                    deadline: body_deadline,
                }),
            }
        };
        let handler = Cell::new(Some(handler));
        let mut request = Request {
            method: head.method,
            url: head.url,
            headers: head.headers,
            length: head.length,
            body,
            writer: stream,
            stop,
            poll: tune.poll,
            stall: tune.write_stall,
            rate: tune.write_rate,
            close: head.close,
            http11: head.http11,
            responded: false,
            trusted_identity: None,
            handler: &handler,
            gate: Some(gate),
            ready,
        };
        let panicked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| serve(&mut request))).is_err();
        if panicked || !request.responded {
            let _ = request
                .respond(Response::from_string(String::new()).with_status_code(StatusCode(500)));
            break;
        }
        if request.must_close() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use std::net::Ipv4Addr;

    use super::*;
    use std::sync::mpsc;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn tune() -> Tune {
        Tune {
            connections: 2,
            handlers: 1,
            head_bytes: 1 << 10,
            head_time: Duration::from_millis(800),
            body_time: Duration::from_millis(300),
            public_bodies: 1,
            public_body_time: Duration::from_millis(300),
            proxy_bodies: 1,
            proxy_body_time: Duration::from_secs(60),
            per_peer: 16,
            write_stall: Duration::from_secs(1),
            write_rate: 16 << 10,
            poll: Duration::from_millis(10),
        }
    }

    fn parse(wire: &[u8], tune: Tune) -> Result<Head, HeadErr> {
        let (mut client, server) = pair();
        client.write_all(wire).unwrap();
        let stop = AtomicBool::new(false);
        let mut reader = BufReader::with_capacity(1024, &server);
        head(&mut reader, &server, tune, &stop)
    }

    fn limited<'a>(
        r: &'a mut dyn BufRead,
        socket: &'a TcpStream,
        stop: &'a AtomicBool,
        left: u64,
    ) -> Limited<'a> {
        Limited {
            r,
            socket,
            stop,
            poll: Duration::from_millis(10),
            left,
            deadline: Instant::now() + Duration::from_secs(5),
        }
    }

    #[test]
    fn head_accepts_origin_and_absolute_forms() {
        let got = parse(b"GET /a?b=c HTTP/1.1\r\nhost: h\r\nx-a: 1\r\n\r\n", tune()).unwrap();
        assert_eq!(got.method, "GET");
        assert_eq!(got.url, "/a?b=c");
        assert!(!got.close && !got.chunked && got.length.is_none());
        assert!(
            got.headers
                .iter()
                .any(|h| h.field.equiv("X-A") && h.value.as_str() == "1")
        );

        let got = parse(b"GET http://ex.com/p?q=1 HTTP/1.0\r\n\r\n", tune()).unwrap();
        assert_eq!(got.url, "/p?q=1");
        assert!(got.close);
    }

    #[test]
    fn head_refuses_smuggling_shapes() {
        for wire in [
            &b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 1\r\ncontent-length: 2\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 1\r\ntransfer-encoding: chunked\r\n\r\n",
            b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: gzip\r\n\r\n",
            b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\ntransfer-encoding: chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nhost: h\r\nhost: i\r\n\r\n",
            b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: +5\r\n\r\n",
            b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: -0\r\n\r\n",
            b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length:\r\n\r\n",
        ] {
            match parse(wire, tune()) {
                Err(HeadErr::Status(400)) => {}
                other => panic!("expected 400, got {other:?}"),
            }
        }
        match parse(
            b"GET / HTTP/1.1\r\nhost: h\r\nexpect: magic\r\n\r\n",
            tune(),
        ) {
            Err(HeadErr::Status(417)) => {}
            other => panic!("expected 417, got {other:?}"),
        }
        for (wire, want) in [
            (&b"GET / HTTP/1.1\r\n\r\n"[..], 400),
            (b"GET / HTTP/9.9\r\nhost: h\r\n\r\n", 505),
            (b"GET / HTTP/1.1\r\nhost: h\r\n folded\r\n\r\n", 400),
        ] {
            match parse(wire, tune()) {
                Err(HeadErr::Status(got)) => assert_eq!(got, want),
                other => panic!("expected {want}, got {other:?}"),
            }
        }
    }

    #[test]
    fn head_byte_cap_is_cumulative() {
        let mut wire = b"GET / HTTP/1.1\r\nhost: h\r\n".to_vec();
        while wire.len() <= 1024 {
            wire.extend_from_slice(
                b"x-pad: ..........................................................\r\n",
            );
        }
        wire.extend_from_slice(b"\r\n");
        match parse(&wire, tune()) {
            Err(HeadErr::Status(431)) => {}
            other => panic!("expected 431, got {other:?}"),
        }
    }

    #[test]
    fn head_stall_times_out() {
        let (_client, server) = pair();
        let stop = AtomicBool::new(false);
        let mut reader = BufReader::with_capacity(1024, &server);
        match head(&mut reader, &server, tune(), &stop) {
            Err(HeadErr::Timeout) => {}
            other => panic!("expected Timeout, got {other:?}"),
        }
    }

    #[test]
    fn fixed_body_is_exact_and_short_eof_errors() {
        let (mut client, server) = pair();
        client.write_all(b"abcdef").unwrap();
        let stop = AtomicBool::new(false);
        let mut reader = BufReader::with_capacity(1024, &server);
        let mut got = Vec::new();
        limited(&mut reader, &server, &stop, 4)
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, b"abcd");

        drop(client);
        assert_eq!(
            limited(&mut reader, &server, &stop, 10)
                .read_to_end(&mut Vec::new())
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn chunked_decodes_and_bounds_trailers() {
        let (mut client, server) = pair();
        client
            .write_all(b"4\r\nabcd\r\n3\r\nefg\r\n0\r\nx-t: y\r\n\r\n")
            .unwrap();
        let stop = AtomicBool::new(false);
        let mut reader = BufReader::with_capacity(1024, &server);
        let mut body = Chunked {
            l: limited(&mut reader, &server, &stop, 0),
            state: 0,
            trailers: 0,
            done: false,
        };
        let mut got = Vec::new();
        body.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"abcdefg");
        assert!(body.done);

        let (mut client, server) = pair();
        let mut wire = b"1\r\na\r\n0\r\n".to_vec();
        wire.extend_from_slice(&vec![b'x'; (8 << 10) + 16]);
        wire.extend_from_slice(b"\r\n\r\n");
        client.write_all(&wire).unwrap();
        let mut reader = BufReader::with_capacity(1024, &server);
        let mut body = Chunked {
            l: limited(&mut reader, &server, &stop, 0),
            state: 0,
            trailers: 0,
            done: false,
        };
        let mut got = Vec::new();
        assert_eq!(
            body.read_to_end(&mut got).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn chunked_rejects_bad_size_and_short_eof() {
        let stop = AtomicBool::new(false);
        // RFC 9112, 7.1: every line ends in CRLF, and white space stands only around an extension.
        for wire in [
            &b"zz\r\n"[..],
            b"4\r\nab",
            b"+4\r\nabcd\r\n0\r\n\r\n",
            b"4\nabcd\r\n0\r\n\r\n",
            b"4 \r\nabcd\r\n0\r\n\r\n",
            b"4;a\nabcd\r\n0\r\n\r\n",
            b"4\r\nabcd\r\n0\r\nx-t: y\n\r\n",
        ] {
            let (mut client, server) = pair();
            client.write_all(wire).unwrap();
            drop(client);
            let mut reader = BufReader::with_capacity(1024, &server);
            let mut body = Chunked {
                l: limited(&mut reader, &server, &stop, 0),
                state: 0,
                trailers: 0,
                done: false,
            };
            assert!(
                body.read_to_end(&mut Vec::new()).is_err(),
                "{}",
                wire.escape_ascii()
            );
        }
    }

    #[test]
    fn respond_sets_length_and_closes_on_undrained_body() {
        let (client, server) = pair();
        let stop = AtomicBool::new(false);
        let handler = Cell::new(None);
        let mut request = Request {
            method: "GET".into(),
            url: "/".into(),
            headers: Vec::new(),
            length: None,
            body: Body::Empty,
            writer: &server,
            stop: &stop,
            poll: Duration::from_millis(10),
            stall: Duration::from_secs(1),
            rate: 16 << 10,
            close: false,
            http11: true,
            responded: false,
            trusted_identity: None,
            handler: &handler,
            gate: None,
            ready: true,
        };
        request.respond(Response::from_string("hi")).unwrap();
        drop(server);
        let mut wire = String::new();
        let mut client = client;
        client.read_to_string(&mut wire).unwrap();
        assert!(wire.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(wire.contains("content-length: 2\r\n"));
        assert!(wire.ends_with("\r\n\r\nhi"));
        assert!(!wire.contains("connection: close"));

        let (client, server) = pair();
        let mut reader = BufReader::with_capacity(1024, &server);
        let mut request = Request {
            method: "POST".into(),
            url: "/".into(),
            headers: Vec::new(),
            length: Some(5),
            body: Body::Fixed(limited(&mut reader, &server, &stop, 5)),
            writer: &server,
            stop: &stop,
            poll: Duration::from_millis(10),
            stall: Duration::from_secs(1),
            rate: 16 << 10,
            close: false,
            http11: true,
            responded: false,
            trusted_identity: None,
            handler: &handler,
            gate: None,
            ready: false,
        };
        request.respond(Response::from_string("no")).unwrap();
        assert!(request.must_close());
        drop(server);
        let mut wire = String::new();
        let mut client = client;
        client.read_to_string(&mut wire).unwrap();
        assert!(wire.contains("connection: close\r\n"));
    }

    #[test]
    fn a_new_connection_is_served_without_waiting_for_a_poll() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = listen(
            listener,
            Arc::new(|request: &mut Request| {
                let _ = request.respond(Response::from_string("ok"));
            }),
            Arc::new(AtomicBool::new(false)),
            Tune {
                connections: 8,
                handlers: 4,
                poll: Duration::from_millis(100),
                ..tune()
            },
            Vec::new(),
        )
        .unwrap();
        let mut taken: Vec<Duration> = Vec::new();
        for _ in 0..15 {
            let started = Instant::now();
            let mut client = TcpStream::connect(addr).unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n")
                .unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).unwrap();
            assert!(wire.starts_with(b"HTTP/1.1 200"), "{wire:?}");
            taken.push(started.elapsed());
            thread::sleep(Duration::from_millis(7));
        }
        taken.sort();
        assert!(
            taken[taken.len() / 2] < Duration::from_millis(50),
            "median {:?} of {taken:?}",
            taken[taken.len() / 2]
        );
        conns.close();
    }

    #[test]
    fn closing_an_idle_server_wakes_its_blocked_acceptor() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let conns = listen(
            listener,
            Arc::new(|_: &mut Request| {}),
            Arc::new(AtomicBool::new(false)),
            tune(),
            Vec::new(),
        )
        .unwrap();
        thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        conns.close();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "shutdown took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn shutdown_joins_the_acceptor_well_under_a_second_with_the_default_poll() {
        for busy in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut conns = listen(
                listener,
                Arc::new(|request: &mut Request| {
                    let _ = request.respond(Response::from_string("ok"));
                }),
                Arc::new(AtomicBool::new(false)),
                Tune {
                    poll: Duration::from_millis(100),
                    ..tune()
                },
                Vec::new(),
            )
            .unwrap();
            // Busy: fill the pool so the acceptor waits for a permit instead of sitting in accept.
            let held: Vec<TcpStream> = if busy {
                (0..2).map(|_| TcpStream::connect(addr).unwrap()).collect()
            } else {
                Vec::new()
            };
            thread::sleep(Duration::from_millis(150));
            let started = Instant::now();
            assert!(conns.shutdown(), "the acceptor must be joined");
            assert!(
                started.elapsed() < Duration::from_millis(800),
                "shutdown took {:?}",
                started.elapsed()
            );
            drop(held);
            assert!(conns.acceptor.is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shutdown_does_not_need_the_wake_address_to_be_reachable() {
        // A listener on an address a self-connect cannot reach used to cost the whole retry budget (about 6 s) and leave
        // the acceptor detached; the listener-level wake does not use the address at all.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut conns = listen(
            listener,
            Arc::new(|_: &mut Request| {}),
            Arc::new(AtomicBool::new(false)),
            Tune {
                poll: Duration::from_millis(100),
                ..tune()
            },
            Vec::new(),
        )
        .unwrap();
        conns.wake = SocketAddr::from((std::net::Ipv4Addr::new(192, 0, 2, 1), 9));
        thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        assert!(conns.shutdown());
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "shutdown took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn server_caps_connections_and_parks_overflow() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let conns = listen(
            listener,
            Arc::new(|request: &mut Request| {
                let _ = request.respond(Response::from_string("ok"));
            }),
            stop,
            tune(),
            Vec::new(),
        )
        .unwrap();

        let _a = TcpStream::connect(addr).unwrap();
        let _b = TcpStream::connect(addr).unwrap();
        thread::sleep(Duration::from_millis(150));

        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n").unwrap();
        c.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buf = [0u8; 64];
        assert!(c.read(&mut buf).is_err(), "overflow conn must wait");

        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let n = c.read(&mut buf).unwrap();
        assert!(n > 0 && buf.starts_with(b"HTTP/1.1 200"));
        conns.close();
    }

    #[test]
    fn server_bounds_handlers_and_kills_stalled_bodies() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(AtomicU64::new(0));
        let (gate, wait) = mpsc::channel::<()>();
        let wait = Mutex::new(wait);
        let conns = listen(
            listener,
            Arc::new(move |request: &mut Request| {
                if entered.fetch_add(1, Ordering::SeqCst) == 0 {
                    let _ = wait
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .recv_timeout(Duration::from_secs(5));
                } else {
                    let _ = request.body_into(1 << 10, &mut Vec::new());
                }
                let _ = request.respond(Response::from_string("ok"));
            }),
            stop,
            tune(),
            Vec::new(),
        )
        .unwrap();

        let mut one = TcpStream::connect(addr).unwrap();
        one.write_all(b"GET /one HTTP/1.1\r\nhost: h\r\n\r\n")
            .unwrap();
        let mut two = TcpStream::connect(addr).unwrap();
        two.write_all(b"POST /two HTTP/1.1\r\nhost: h\r\ncontent-length: 100\r\n\r\nx")
            .unwrap();
        thread::sleep(Duration::from_millis(150));

        two.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buf = [0u8; 64];
        assert!(two.read(&mut buf).is_err(), "second request must wait");
        gate.send(()).unwrap();
        one.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let n = one.read(&mut buf).unwrap();
        assert!(n > 0 && buf.starts_with(b"HTTP/1.1 200"));

        two.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut all = Vec::new();
        two.read_to_end(&mut all).unwrap();
        assert!(all.starts_with(b"HTTP/1.1 200"), "got {all:?}");
        conns.close();
    }

    #[test]
    fn a_client_that_keeps_reading_below_the_floor_is_cut_off() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // More than a machine with large socket buffers takes at once.
        const LEN: usize = 128 << 20;
        let (tell, told) = mpsc::channel();
        let conns = listen(
            listener,
            Arc::new(move |request: &mut Request| {
                let sent = request.respond(Response::from_string("x".repeat(LEN)));
                tell.send(sent.is_err()).unwrap();
            }),
            Arc::new(AtomicBool::new(false)),
            Tune {
                write_stall: Duration::from_millis(500),
                write_rate: 32 << 20,
                ..tune()
            },
            Vec::new(),
        )
        .unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
            .unwrap();
        // A read every 20 ms, so no single write ever stalls for the whole write_stall.
        // What the buffers hold can still be read long after the server has given up, so the server is asked.
        let (started, mut buf) = (Instant::now(), vec![0u8; 32 << 10]);
        let cut_off = loop {
            if let Ok(cut_off) = told.try_recv() {
                break cut_off;
            }
            assert!(started.elapsed() < Duration::from_secs(10), "never cut off");
            let _ = client.read(&mut buf);
            thread::sleep(Duration::from_millis(20));
        };
        assert!(cut_off, "all of it was sent");
        conns.close();
    }

    #[test]
    fn stalled_public_bodies_hold_no_handler_permit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = listen(
            listener,
            Arc::new(|request: &mut Request| {
                let outcome = if request.url() == "/public" {
                    request.public_body(1024).map(|b| b.len())
                } else {
                    Ok(0)
                };
                let status = if outcome.is_ok() { 200 } else { 400 };
                let _ = request.respond(
                    Response::from_string(String::new()).with_status_code(StatusCode(status)),
                );
            }),
            Arc::new(AtomicBool::new(false)),
            Tune {
                connections: 4,
                public_body_time: Duration::from_millis(600),
                ..tune()
            },
            Vec::new(),
        )
        .unwrap();
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"POST /public HTTP/1.1\r\nhost: h\r\ncontent-length: 100\r\n\r\nx")
            .unwrap();
        thread::sleep(Duration::from_millis(150));

        let mut fast = TcpStream::connect(addr).unwrap();
        fast.write_all(b"GET /fast HTTP/1.1\r\nhost: h\r\n\r\n")
            .unwrap();
        fast.set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        let mut buf = [0u8; 64];
        let n = fast.read(&mut buf).expect("served while a body trickles");
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"));

        slow.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut all = Vec::new();
        let _ = slow.read_to_end(&mut all);
        assert!(all.starts_with(b"HTTP/1.1 400"), "got {all:?}");
        conns.close();
    }

    #[test]
    fn a_client_holds_one_public_body_slot_and_others_still_get_theirs() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = listen(
            listener,
            Arc::new(|request: &mut Request| {
                let outcome = request.public_body(1024).map(|b| b.len());
                let status = if outcome.is_ok() { 200 } else { 400 };
                let _ = request.respond(
                    Response::from_string(String::new()).with_status_code(StatusCode(status)),
                );
            }),
            Arc::new(AtomicBool::new(false)),
            Tune {
                connections: 6,
                handlers: 4,
                public_bodies: 2,
                proxy_bodies: 2,
                public_body_time: Duration::from_secs(3),
                ..tune()
            },
            TrustedProxy::loopback(),
        )
        .unwrap();
        let post = |client: &str, body: &str, declared: usize| {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .write_all(
                    format!(
                        "POST /p HTTP/1.1\r\nhost: h\r\nx-forwarded-for: {client}\r\ncontent-length: {declared}\r\n\r\n{body}"
                    )
                    .as_bytes(),
                )
                .unwrap();
            stream
        };
        let status = |mut stream: TcpStream| {
            stream
                .set_read_timeout(Some(Duration::from_millis(1500)))
                .unwrap();
            let mut buf = [0u8; 16];
            let n = stream.read(&mut buf).expect("answered in time");
            buf[..n].to_vec()
        };
        let _slow = post("198.51.100.1", "x", 100);
        thread::sleep(Duration::from_millis(150));

        let same = status(post("198.51.100.1", "o", 2));
        assert!(same.starts_with(b"HTTP/1.1 400"), "got {same:?}");
        let mut other = post("198.51.100.2", "o", 2);
        thread::sleep(Duration::from_millis(100));
        other.write_all(b"k").unwrap();
        let other = status(other);
        assert!(other.starts_with(b"HTTP/1.1 200"), "got {other:?}");
        conns.close();
    }

    // A trusted proxy that names no client must not serialize everyone behind it onto one body slot.
    #[test]
    fn connections_of_an_unforwarding_proxy_hold_separate_body_slots() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = listen(
            listener,
            Arc::new(|request: &mut Request| {
                let outcome = request.public_body(1024).map(|b| b.len());
                let status = if outcome.is_ok() { 200 } else { 400 };
                let _ = request.respond(
                    Response::from_string(String::new()).with_status_code(StatusCode(status)),
                );
            }),
            Arc::new(AtomicBool::new(false)),
            Tune {
                connections: 6,
                handlers: 4,
                public_bodies: 2,
                proxy_bodies: 2,
                public_body_time: Duration::from_secs(3),
                ..tune()
            },
            TrustedProxy::loopback(),
        )
        .unwrap();
        let post = |body: &str, declared: usize| {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .write_all(
                    format!(
                        "POST /p HTTP/1.1\r\nhost: h\r\ncontent-length: {declared}\r\n\r\n{body}"
                    )
                    .as_bytes(),
                )
                .unwrap();
            stream
        };
        let _slow = post("x", 100);
        thread::sleep(Duration::from_millis(150));
        // A second connection from the same proxy address is another client, not a refused duplicate.
        let mut other = post("o", 2);
        thread::sleep(Duration::from_millis(100));
        other.write_all(b"k").unwrap();
        other
            .set_read_timeout(Some(Duration::from_millis(1500)))
            .unwrap();
        let mut buf = [0u8; 16];
        let n = other.read(&mut buf).expect("answered in time");
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "got {:?}", &buf[..n]);
        conns.close();
    }

    // 127.0.0.1 is the proxy and 127.0.0.2 a direct client. Both are IPv4: a host with IPv6 turned off drops a
    // connection to ::1 instead of refusing it.
    #[cfg(target_os = "linux")]
    const PROXY: Ipv4Addr = Ipv4Addr::LOCALHOST;
    #[cfg(target_os = "linux")]
    const DIRECT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

    /// A connection whose source address is `source`; std connects before a source can be chosen.
    #[cfg(target_os = "linux")]
    fn connect_from(source: Ipv4Addr, port: u16) -> TcpStream {
        use std::os::fd::FromRawFd;
        let address = |ip: Ipv4Addr, port: u16| libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(ip).to_be(),
            },
            sin_zero: [0; 8],
        };
        let len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: socket takes no pointers.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        // SAFETY: fd is a socket this function just opened and nothing else owns.
        let stream = unsafe { TcpStream::from_raw_fd(fd) };
        let (from, to) = (address(source, 0), address(PROXY, port));
        // SAFETY: from outlives the call and len is its size.
        let bound = unsafe { libc::bind(fd, (&raw const from).cast(), len) };
        assert_eq!(bound, 0, "{}", io::Error::last_os_error());
        // SAFETY: to outlives the call and len is its size.
        let connected = unsafe { libc::connect(fd, (&raw const to).cast(), len) };
        assert_eq!(connected, 0, "{}", io::Error::last_os_error());
        stream
    }

    #[cfg(target_os = "linux")]
    fn proxy_listener(proxy_time: Duration) -> (Conns, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let conns = listen(
            listener,
            Arc::new(|request: &mut Request| {
                let outcome = request.public_body(1024).map(|b| b.len());
                let status = if outcome.is_ok() { 200 } else { 400 };
                let _ = request.respond(
                    Response::from_string(String::new()).with_status_code(StatusCode(status)),
                );
            }),
            Arc::new(AtomicBool::new(false)),
            Tune {
                connections: 8,
                handlers: 4,
                public_bodies: 2,
                proxy_bodies: 1,
                public_body_time: Duration::from_secs(3),
                body_time: Duration::from_secs(5),
                proxy_body_time: proxy_time,
                ..tune()
            },
            vec![TrustedProxy::parse(&PROXY.to_string()).unwrap()],
        )
        .unwrap();
        (conns, port)
    }

    #[cfg(target_os = "linux")]
    fn post_via(
        source: Ipv4Addr,
        port: u16,
        client: Option<&str>,
        body: &str,
        declared: usize,
    ) -> TcpStream {
        let mut stream = connect_from(source, port);
        let forwarded = client.map_or_default(|c| format!("x-forwarded-for: {c}\r\n"));
        stream
            .write_all(
                format!(
                    "POST /p HTTP/1.1\r\nhost: h\r\n{forwarded}content-length: {declared}\r\n\r\n{body}"
                )
                .as_bytes(),
            )
            .unwrap();
        stream
    }

    #[cfg(target_os = "linux")]
    fn reply_of(mut stream: TcpStream, within: Duration) -> Vec<u8> {
        stream.set_read_timeout(Some(within)).unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).expect("answered in time");
        buf[..n].to_vec()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn forwarded_clients_cannot_take_the_slot_direct_clients_need() {
        let (conns, port) = proxy_listener(Duration::from_millis(1500));
        let _slow = post_via(PROXY, port, Some("198.51.100.1"), "x", 100);
        thread::sleep(Duration::from_millis(150));

        // A direct client still gets the remaining slot while a forwarded reader is held.
        let mut direct = post_via(DIRECT, port, None, "o", 2);
        thread::sleep(Duration::from_millis(100));
        direct.write_all(b"k").unwrap();
        let direct = reply_of(direct, Duration::from_millis(400));
        assert!(direct.starts_with(b"HTTP/1.1 200"), "got {direct:?}");

        // Another forwarded address waits for the proxy share although a slot is free, and is served
        // once the first reader's shorter hold ends.
        let mut other = post_via(PROXY, port, Some("198.51.100.2"), "o", 2);
        thread::sleep(Duration::from_millis(100));
        other.write_all(b"k").unwrap();
        other
            .set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        let mut buf = [0u8; 16];
        assert!(other.read(&mut buf).is_err(), "served past the proxy share");
        let late = reply_of(other, Duration::from_millis(2500));
        assert!(late.starts_with(b"HTTP/1.1 200"), "got {late:?}");
        conns.close();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_forwarded_reader_holds_its_slot_for_less_than_a_direct_one() {
        let (conns, port) = proxy_listener(Duration::from_millis(500));
        let started = Instant::now();
        let forwarded = post_via(PROXY, port, Some("198.51.100.1"), "x", 100);
        let reply = reply_of(forwarded, Duration::from_millis(2500));
        assert!(reply.starts_with(b"HTTP/1.1 400"), "got {reply:?}");
        assert!(started.elapsed() < Duration::from_millis(2000));

        // The same trickle from a direct client is still being waited on after the forwarded limit.
        let mut direct = post_via(DIRECT, port, None, "x", 100);
        direct
            .set_read_timeout(Some(Duration::from_millis(1200)))
            .unwrap();
        let mut buf = [0u8; 16];
        assert!(
            direct.read(&mut buf).is_err(),
            "direct reader cut too early"
        );
        conns.close();
    }

    #[test]
    fn beyond_this_machine_only_the_trusted_proxies_may_connect() {
        let peers = Arc::new(Peers {
            cap: 1,
            exempt: vec![TrustedProxy::parse("10.89.77.0/28").unwrap()],
            held: Mutex::default(),
            told: AtomicBool::new(false),
        });
        for (peer, served) in [
            ("127.0.0.1", true),
            ("::1", true),
            ("::ffff:127.0.0.1", true),
            ("10.89.77.10", true),
            ("::ffff:10.89.77.10", true),
            ("10.89.77.16", false),
            ("192.168.1.9", false),
            ("203.0.113.7", false),
            ("2001:db8::7", false),
        ] {
            assert_eq!(
                peers.admit(peer.parse().unwrap()).is_some(),
                served,
                "{peer}"
            );
        }
    }

    #[test]
    fn a_peer_is_capped_unless_it_is_a_trusted_proxy() {
        for (exempt, capped) in [(Vec::new(), true), (TrustedProxy::loopback(), false)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let conns = listen(
                listener,
                Arc::new(|request: &mut Request| {
                    let _ = request.respond(Response::from_string("ok"));
                }),
                Arc::new(AtomicBool::new(false)),
                Tune {
                    connections: 8,
                    per_peer: 2,
                    head_time: Duration::from_secs(5),
                    ..tune()
                },
                exempt,
            )
            .unwrap();
            let held: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(addr).unwrap()).collect();
            thread::sleep(Duration::from_millis(150));
            let mut third = &held[2];
            let _ = third.write_all(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n");
            third
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut buf = [0u8; 16];
            let n = third.read(&mut buf).unwrap_or(0);
            assert_eq!(n == 0, capped, "capped={capped}");
            conns.close();
        }
    }

    #[test]
    fn close_wakes_parked_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let conns = listen(
            listener,
            Arc::new(|request: &mut Request| {
                let _ = request.respond(Response::from_string("ok"));
            }),
            stop,
            Tune {
                head_time: Duration::from_secs(30),
                ..tune()
            },
            Vec::new(),
        )
        .unwrap();
        let mut idle = TcpStream::connect(addr).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        thread::sleep(Duration::from_millis(100));
        let start = Instant::now();
        conns.close();
        assert!(start.elapsed() < Duration::from_secs(2));
        let mut buf = [0u8; 8];
        assert!(idle.read(&mut buf).unwrap_or(0) == 0);
    }
}
