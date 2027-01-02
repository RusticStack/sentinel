//! The listener: it takes connections, admits workers and runs their sessions.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::Digest;
use sentinel_core::{UnixMillis, WorkerId};
use sentinel_protocol::negotiate::Hello;
use sentinel_store::{Store, workers};

use super::{Inner, Peer};
use crate::{
    Error, address, admission,
    session::{self, Accepted, Admission, Admitted, BulkSession, Capacity, Rejection},
    tls::{Membership, Roster},
};

impl Inner {
    /// A worker authenticated from `ip`: remember the source, and tell the store when it has not heard of it lately.
    fn vouch(&self, ip: IpAddr) {
        let Some(source) = self.pending.vouch(ip, Instant::now()) else {
            return;
        };
        let _ = self.write_store(move |tx| {
            sentinel_store::known_sources::record(
                tx,
                source,
                UnixMillis::now().0,
                admission::KNOWN_TTL.as_millis() as i64,
            )
        });
    }

    fn register(&self, worker: WorkerId, peer: Arc<Peer>) {
        let old = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(worker, peer);
        if let Some(old) = old {
            old.sender.close();
        }
        self.store.touched().worker(worker);
    }

    fn unregister(&self, worker: WorkerId, generation: u64) {
        let mut fleet = self.fleet.lock().unwrap_or_else(|p| p.into_inner());
        if fleet
            .get(&worker)
            .is_some_and(|p| p.generation == generation)
        {
            fleet.remove(&worker);
            drop(fleet);
            self.store.touched().worker(worker);
        }
    }

    fn serve(self: &Arc<Self>, socket: TcpStream, addr: SocketAddr) {
        let deadline = Duration::from_millis(self.handshake_ms.load(Ordering::Relaxed));
        let addr = SocketAddr::new(address::canonical(addr.ip()), addr.port());
        let outcome = session::accept_within(socket, &self.tls, &**self, deadline);
        self.pending.leave(addr.ip());
        let mut session = match outcome {
            Ok(Accepted::Control(session)) => {
                self.vouch(addr.ip());
                session
            }
            Ok(Accepted::Bulk(bulk)) => {
                self.vouch(addr.ip());
                self.serve_bulk(bulk);
                return;
            }
            Err(error) => {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                if matches!(error, Error::Rejected(Rejection::Revoked)) {
                    self.stats.revoked_refused.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        };
        self.stats.admitted.fetch_add(1, Ordering::Relaxed);
        let Admitted { worker, pool, .. } = session.admitted;
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let capacity = session.capacity();
        let peer = Arc::new(Peer {
            sender: session.sender(),
            addr,
            pool,
            generation,
            since: UnixMillis::steady(),
            cpu_millis: i64::try_from(capacity.cpu_millis).unwrap_or(i64::MAX),
            memory_bytes: i64::try_from(capacity.memory_bytes).unwrap_or(i64::MAX),
            disk_bytes: AtomicI64::new(0),
            load_ns: AtomicI64::new(0),
            cache_bytes: AtomicI64::new(0),
            host: Mutex::new(None),
            stated: Mutex::new(None),
            unstated: Mutex::new(None),
            declined: AtomicBool::new(false),
            profiled: AtomicBool::new(false),
            seen_recorded_ms: AtomicI64::new(0),
            fingerprint: session.fingerprint,
            arch: session.admitted.negotiated.arch,
            protocol: session.admitted.negotiated.protocol,
            transport: Mutex::new(None),
            missing_images: Mutex::default(),
            logging: Mutex::new(HashMap::new()),
            bulk: Mutex::new(None),
            prefetch_sent: Mutex::new(None),
            exposed_sent: Mutex::new(None),
        });
        self.register(worker, Arc::clone(&peer));
        let revoked = || self.store.read(|c| workers::revoked(c, worker));
        // A revocation committed after the admission may have been swept before this session was in the fleet, and no
        // later pass would look for it. The same goes for a shutdown, which closes the sessions it finds there.
        if revoked().is_ok_and(|revoked| !revoked)
            && !self.stop.load(Ordering::Acquire)
            && session.welcome().is_ok()
            && self.state_exposure(worker, &peer)
        {
            self.wake();
            let _ = session.serve(&**self);
        }
        // Counted here because a revocation ends a session in several ways: the dispatcher closes it, its next heartbeat
        // is refused first, or it is never served.
        if revoked().unwrap_or(false) {
            self.stats.revoked_sessions.fetch_add(1, Ordering::Relaxed);
        }
        self.unregister(worker, generation);
        peer.sender.close();
        if let Some(bulk) = peer.bulk.lock().unwrap_or_else(|p| p.into_inner()).take() {
            bulk.close();
        }
        self.stats.sessions_ended.fetch_add(1, Ordering::Relaxed);
    }

    fn serve_bulk(self: &Arc<Self>, mut bulk: BulkSession) {
        let Some(peer) = self.peer(bulk.worker) else {
            self.stats.bulk_refused.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if !sentinel_auth::secret::digest_eq(&peer.fingerprint, &bulk.fingerprint) {
            self.stats.bulk_refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.stats.bulk_attached.fetch_add(1, Ordering::Relaxed);
        let sender = bulk.sender();
        if let Some(previous) = peer
            .bulk
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replace(sender.clone())
        {
            previous.close();
        }
        let worker = bulk.worker;
        let alive = || {
            self.peer(worker)
                .is_some_and(|live| Arc::ptr_eq(&live, &peer))
        };
        // A session that ended before this connection was in its peer could not close it.
        if alive() {
            let _ = bulk.serve(&**self, &alive);
        }
        sender.close();
        self.stats.sessions_ended.fetch_add(1, Ordering::Relaxed);
    }
}

/// Worker certificates are judged against the store itself: a redemption or a revocation counts from the moment
/// its transaction commits, for one indexed read per handshake of a peer that knocked.
pub(super) struct Enrolled(pub(super) Arc<Store>);

impl Roster for Enrolled {
    fn membership(&self, fingerprint: &Digest) -> Option<Membership> {
        let revoked = self
            .0
            .read(|c| workers::certificate_revoked(c, fingerprint))
            .ok()?;
        Some(match revoked {
            Some(false) => Membership::Enrolled,
            Some(true) => Membership::Revoked,
            None => Membership::Unknown,
        })
    }
}

impl Admission for Inner {
    fn admit(
        &self,
        fingerprint: &Digest,
        worker: WorkerId,
        hello: &Hello,
        capacity: Capacity,
    ) -> std::result::Result<Admitted, Rejection> {
        let negotiated = sentinel_protocol::negotiate::negotiate(hello).map_err(Rejection::from)?;
        // The size itself is recorded with the profile.
        if i64::try_from(capacity.cpu_millis).is_err()
            || i64::try_from(capacity.memory_bytes).is_err()
        {
            return Err(Rejection::Capacity);
        }
        let known = match self.store.read(|c| workers::authenticate(c, fingerprint)) {
            Ok(known) => known,
            // The handshake found this certificate enrolled: it was revoked since, or its pool is not active.
            Err(sentinel_store::Error::NotFound) => {
                return Err(
                    match Enrolled(Arc::clone(&self.store)).membership(fingerprint) {
                        Some(Membership::Revoked) => Rejection::Revoked,
                        Some(Membership::Unknown) => Rejection::NotEnrolled,
                        Some(Membership::Enrolled) | None => Rejection::Unavailable,
                    },
                );
            }
            Err(_) => return Err(Rejection::Unavailable),
        };
        // A certificate belongs to one worker. A hello that carries it under another worker identifier is a
        // copy of the identity (or a confused host), not a reconnect.
        if known.id != worker || known.negotiated.arch != negotiated.arch {
            return Err(Rejection::Identity);
        }
        let id = known.id;
        let renegotiated = (known.negotiated != negotiated).then_some(negotiated);
        let software = workers::software_label(&hello.software)
            .filter(|s| known.software.as_deref() != Some(s.as_str()));
        if renegotiated.is_some() || software.is_some() {
            self.write(move |tx| {
                if let Some(negotiated) = renegotiated {
                    workers::renegotiate(tx, id, negotiated)?;
                }
                if let Some(software) = &software {
                    workers::record_software(tx, id, software)?;
                }
                Ok(())
            })
            .map_err(|_| Rejection::Unavailable)?;
        }
        Ok(Admitted {
            worker: known.id,
            pool: known.pool,
            negotiated,
        })
    }
}

/// Listens on `listen`. An address this host does not have yet, such as a VPN's before its interface is up at
/// boot, is listened on all the same: the kernel serves it from the moment it exists.
pub fn bind(listen: SocketAddr) -> std::io::Result<TcpListener> {
    match TcpListener::bind(listen) {
        #[cfg(target_os = "linux")]
        Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable => {
            tracing::warn!(
                event = "link_address_absent",
                addr = %listen,
                "no interface of this host has the link's address yet; workers can connect once one does"
            );
            bind_absent(listen)
        }
        bound => bound,
    }
}

#[cfg(target_os = "linux")]
fn bind_absent(listen: SocketAddr) -> std::io::Result<TcpListener> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    const BACKLOG: libc::c_int = 1024;
    let check = |code: libc::c_int| {
        (code == 0)
            .then_some(())
            .ok_or_else(std::io::Error::last_os_error)
    };
    let (family, level, freebind) = match listen {
        SocketAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_IP, libc::IP_FREEBIND),
        SocketAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_IPV6, libc::IPV6_FREEBIND),
    };
    // SAFETY: a plain system call without pointers.
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let on: libc::c_int = 1;
    for (level, name) in [(libc::SOL_SOCKET, libc::SO_REUSEADDR), (level, freebind)] {
        // SAFETY: the option value is a live `c_int` and its size is passed with it.
        check(unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw const on).cast(),
                size_of_val(&on) as libc::socklen_t,
            )
        })?;
    }
    check(match listen {
        SocketAddr::V4(v4) => {
            let addr = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `addr` is a live, fully set address of the length passed.
            unsafe {
                libc::bind(
                    socket.as_raw_fd(),
                    (&raw const addr).cast(),
                    size_of_val(&addr) as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let addr = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: `addr` is a live, fully set address of the length passed.
            unsafe {
                libc::bind(
                    socket.as_raw_fd(),
                    (&raw const addr).cast(),
                    size_of_val(&addr) as libc::socklen_t,
                )
            }
        }
    })?;
    // SAFETY: a plain system call on a descriptor this function owns.
    check(unsafe { libc::listen(socket.as_raw_fd(), BACKLOG) })?;
    Ok(TcpListener::from(socket))
}

/// Ends a blocked `accept`. Connecting would not do on Linux: the address may be one this host does not have yet.
#[cfg(target_os = "linux")]
pub(super) fn wake_acceptor(listener: &TcpListener, _: SocketAddr) {
    use std::os::fd::AsRawFd;
    // SAFETY: a plain system call on a descriptor that `listener` keeps open.
    unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
}

#[cfg(not(target_os = "linux"))]
pub(super) fn wake_acceptor(_: &TcpListener, addr: SocketAddr) {
    let _ = TcpStream::connect_timeout(&addr, Duration::from_secs(1));
}

pub(super) fn accept_loop(inner: &Arc<Inner>, listener: &TcpListener) {
    let mut failures = 0u32;
    loop {
        let accepted = listener.accept();
        if inner.stop.load(Ordering::Acquire) {
            return;
        }
        let (socket, addr) = match accepted {
            Ok(accepted) => {
                failures = 0;
                accepted
            }
            Err(error) => {
                if !admission::accept_error_is_peer_local(&error) {
                    thread::sleep(admission::accept_backoff(failures));
                    failures = failures.saturating_add(1);
                }
                continue;
            }
        };
        let ip = address::canonical(addr.ip());
        if inner.sessions.load(Ordering::Acquire) >= inner.session_cap
            || !inner.pending.enter(
                ip,
                inner.max_pending.load(Ordering::Relaxed),
                Instant::now(),
            )
        {
            inner.stats.shed.fetch_add(1, Ordering::Relaxed);
            drop(socket);
            continue;
        }
        inner.sessions.fetch_add(1, Ordering::AcqRel);
        let session = Arc::clone(inner);
        let spawned = thread::Builder::new()
            .name("sentinel-link-session".into())
            .spawn(move || {
                session.serve(socket, addr);
                session.sessions.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            inner.pending.leave(ip);
            inner.sessions.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[cfg(test)]
mod tests {
    use sentinel_core::PoolId;
    use sentinel_store::{dispatch, logs::LogStore, objects::Objects};

    use super::*;
    use crate::{controller::Controller, identity::Identity};

    /// The sweep that saw the revocation ran before the session was in the fleet, and it looks for it no more.
    #[test]
    fn a_worker_revoked_between_its_admission_and_its_registration_keeps_no_session() {
        use sentinel_protocol::negotiate::{Arch, Capabilities, SUPPORTED_MAX, SUPPORTED_MIN};
        use sentinel_store::{
            Durability,
            auth::Authority,
            tenancy::{self, PoolKind},
        };

        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
        let pool = PoolId::new();
        let secret = store
            .writer()
            .write(move |tx| {
                let now = UnixMillis::now();
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "builders",
                    PoolKind::Shared,
                    now,
                )?;
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, now)
            })
            .unwrap()
            .secret;
        let (worker, identity) = (WorkerId::new(), Identity::generate("w").unwrap());
        crate::testing::enroll(&store, &secret, worker, &identity).unwrap();
        let controller = Controller::start(
            Arc::clone(&store),
            Arc::new(LogStore::open(dir.path().join("logs")).unwrap()),
            Arc::new(Objects::open(dir.path().join("objects")).unwrap()),
            Identity::generate("controller").unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();

        // Registration needs the fleet, so the session stops between its admission and there.
        let fleet = controller.inner.fleet.lock().unwrap();
        let endpoint = controller.local_addr().into();
        let client = crate::tls::client(identity, controller.fingerprint()).unwrap();
        let link = thread::spawn(move || {
            session::connect(
                &endpoint,
                &Default::default(),
                &client,
                worker,
                Hello {
                    protocol_min: SUPPORTED_MIN,
                    protocol_max: SUPPORTED_MAX,
                    capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                    arch: Arch::X86_64,
                    software: "test".into(),
                },
                Capacity::default(),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while controller.stats().admitted.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "the worker was never admitted");
            thread::sleep(Duration::from_millis(1));
        }
        store
            .writer()
            .write(move |tx| workers::revoke(tx, Authority::HostLocal, worker, UnixMillis::now()))
            .unwrap();
        *controller.inner.revocations.lock().unwrap() = store.read(dispatch::revocations).unwrap();
        drop(fleet);

        let ended = || controller.stats().sessions_ended.load(Ordering::SeqCst) == 1;
        let deadline = Instant::now() + session::HEARTBEAT_DEADLINE / 3;
        while !ended() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(ended(), "the revoked worker still holds its session");
        assert!(link.join().unwrap().is_err());
    }
}
