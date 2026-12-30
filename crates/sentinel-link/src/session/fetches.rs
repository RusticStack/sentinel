//! The controller's end of the caches a worker fetches: a few at once on each connection, and the others in line.

use std::{
    collections::VecDeque,
    mem::DropGuard,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
};

use sentinel_cache::remote::{Chunk, End, Need, Refusal, Serving};
use sentinel_core::AttemptId;

use super::{
    handoff::Flow,
    messages::{MAX_CACHE_CHUNK_BYTES, ServerMessage},
    remote::FETCH_WINDOW,
    serve::{CacheSource, MAX_CACHE_TRANSFERS, send_cache_refused},
    transport::Sender,
};
use crate::Result;

/// An attempt fetches one cache after the other, so this is more attempts than one machine runs.
const MAX_WAITING: usize = 256;

struct Fetch {
    attempt: AttemptId,
    need: Need,
    source: CacheSource,
}

struct Running {
    attempt: AttemptId,
    tenant: [u8; 16],
    flow: Arc<Flow>,
}

#[derive(Default)]
struct Places {
    running: Vec<Running>,
    waiting: VecDeque<Fetch>,
}

impl Places {
    /// Gives a free place to the organization that has the fewest, and in it to whoever came first.
    fn next(&mut self) -> Option<(Fetch, Arc<Flow>)> {
        if self.running.len() >= MAX_CACHE_TRANSFERS {
            return None;
        }
        let held = |tenant| self.running.iter().filter(|r| r.tenant == tenant).count();
        let (index, _) = self
            .waiting
            .iter()
            .enumerate()
            .min_by_key(|(_, fetch)| held(fetch.need.tenant))?;
        let fetch = self.waiting.remove(index)?;
        let flow = Arc::new(Flow::new(if fetch.source.credited {
            FETCH_WINDOW
        } else {
            u32::MAX
        }));
        self.running.push(Running {
            attempt: fetch.attempt,
            tenant: fetch.need.tenant,
            flow: Arc::clone(&flow),
        });
        Some((fetch, flow))
    }

    fn done(&mut self, flow: &Arc<Flow>) {
        self.running.retain(|r| !Arc::ptr_eq(&r.flow, flow));
    }

    /// The newest one of the attempt: the one before it may have sent its last frame and still be here.
    fn flow(&self, attempt: AttemptId) -> Option<&Flow> {
        let of = self.running.iter().rev().find(|r| r.attempt == attempt)?;
        Some(&of.flow)
    }
}

fn lock(places: &Mutex<Places>) -> MutexGuard<'_, Places> {
    places.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) struct Fetches {
    sender: Sender,
    places: Arc<Mutex<Places>>,
}

impl Fetches {
    pub(super) fn new(sender: Sender) -> Self {
        Self {
            sender,
            places: Arc::default(),
        }
    }

    /// Sends the cache when there is a place. The worker gives up by itself when its job has waited long enough.
    pub(super) fn start(
        &mut self,
        attempt: AttemptId,
        need: Need,
        source: CacheSource,
    ) -> Result<()> {
        let mut places = lock(&self.places);
        if places.waiting.len() >= MAX_WAITING
            || places.waiting.iter().any(|w| w.attempt == attempt)
        {
            drop(places);
            return send_cache_refused(&self.sender, need.attempt, Refusal::Busy);
        }
        places.waiting.push_back(Fetch {
            attempt,
            need,
            source,
        });
        let Some((fetch, flow)) = places.next() else {
            return Ok(());
        };
        drop(places);
        let raw = fetch.need.attempt;
        let (all, sender, of) = (
            Arc::clone(&self.places),
            self.sender.clone(),
            Arc::clone(&flow),
        );
        let spawned = thread::Builder::new()
            .name("sentinel-cache-serve".into())
            .spawn(move || serve_all(&all, &sender, fetch, of));
        if spawned.is_err() {
            lock(&self.places).done(&flow);
            return send_cache_refused(&self.sender, raw, Refusal::Store);
        }
        Ok(())
    }

    pub(super) fn credit(&self, attempt: AttemptId, frames: u32) {
        if let Some(flow) = lock(&self.places).flow(attempt) {
            flow.grant(frames);
        }
    }

    pub(super) fn cancel(&self, attempt: AttemptId) -> Result<()> {
        let mut places = lock(&self.places);
        let waiting = places.waiting.iter().position(|w| w.attempt == attempt);
        let Some(fetch) = waiting.and_then(|index| places.waiting.remove(index)) else {
            if let Some(flow) = places.flow(attempt) {
                flow.grant(0);
            }
            return Ok(());
        };
        drop(places);
        // The attempt asks for its next cache only after a last word about this one.
        send_cache_refused(&self.sender, fetch.need.attempt, Refusal::Aborted)
    }
}

impl Drop for Fetches {
    fn drop(&mut self) {
        let mut places = lock(&self.places);
        places.waiting.clear();
        for running in &places.running {
            running.flow.grant(0);
        }
    }
}

/// Serves one cache, and then with the same thread those that waited for its place.
fn serve_all(places: &Mutex<Places>, sender: &Sender, fetch: Fetch, flow: Arc<Flow>) {
    let mut next = Some((fetch, flow));
    while let Some((fetch, flow)) = next {
        let place = DropGuard::new(flow, |flow| lock(places).done(&flow));
        // A connection that broke ends its session, and that ends the others.
        let _ = serve(&fetch.source.root, &fetch.need, sender, &place);
        drop(place);
        next = lock(places).next();
    }
}

fn serve(root: &Path, need: &Need, sender: &Sender, flow: &Flow) -> Result<()> {
    let mut serving = match Serving::open(root, need) {
        Ok(serving) => serving,
        Err(code) => return send_cache_refused(sender, need.attempt, code),
    };
    let plan = serving.plan();
    let digest = plan.digest;
    sender.send(&ServerMessage::CacheGrant(plan))?;
    let mut message = ServerMessage::CacheChunk(Chunk {
        attempt: need.attempt,
        offset: 0,
        bytes: Vec::with_capacity(MAX_CACHE_CHUNK_BYTES),
        prefix: [0; 32],
    });
    loop {
        let ServerMessage::CacheChunk(chunk) = &mut message else {
            return send_cache_refused(sender, need.attempt, Refusal::Store);
        };
        match serving.next_chunk_into(chunk) {
            Ok(true) => {
                if chunk.bytes.len() > MAX_CACHE_CHUNK_BYTES {
                    return send_cache_refused(sender, need.attempt, Refusal::TooLarge);
                }
                // Cancelled, or the worker made no room for too long.
                if !flow.take() {
                    return send_cache_refused(sender, need.attempt, Refusal::Aborted);
                }
                sender.send(&message)?;
            }
            Ok(false) => {
                return sender.send(&ServerMessage::CacheEnd(End {
                    attempt: need.attempt,
                    digest,
                }));
            }
            Err(code) => return send_cache_refused(sender, need.attempt, code),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sentinel_cache::remote::Upload;

    use super::*;
    use crate::session::tests::tls_pair;

    /// Stores a cache that is larger than the window, and asks for it.
    fn stored(store: &Path) -> Need {
        let content = vec![7u8; 8 << 20];
        let upload = Upload {
            attempt: *AttemptId::new().as_bytes(),
            tenant: *sentinel_core::TenantId::new().as_bytes(),
            repo: *sentinel_core::RepoId::new().as_bytes(),
            class: 0,
            trust: 0,
            os: sentinel_cache::remote::OS_LINUX,
            arch: sentinel_cache::remote::ARCH_X86_64,
            toolchain: [0; 32],
            name: "deps".into(),
            key: "key".into(),
            total: content.len() as u64,
        };
        let mut receiving =
            sentinel_cache::remote::Receiving::begin(store, &upload, 1 << 40).unwrap();
        for (index, piece) in content.chunks(MAX_CACHE_CHUNK_BYTES).enumerate() {
            let offset = (index * MAX_CACHE_CHUNK_BYTES) as u64;
            receiving.push(offset, piece).unwrap();
        }
        receiving.end(*blake3::hash(&content).as_bytes()).unwrap();
        Need {
            attempt: upload.attempt,
            tenant: upload.tenant,
            repo: upload.repo,
            class: 0,
            trust: 0,
            os: upload.os,
            arch: upload.arch,
            toolchain: upload.toolchain,
            name: upload.name.clone(),
            key: upload.key.clone(),
            offset: 0,
            have: *blake3::hash(b"").as_bytes(),
        }
    }

    #[test]
    fn a_job_waits_for_a_place_and_the_last_word_comes_also_for_one_that_gave_up_waiting() {
        let store = tempfile::tempdir().unwrap();
        let need = stored(store.path());
        let (sender, mut peer) = tls_pair();
        let mut fetches = Fetches::new(sender);
        let mut start = || {
            let attempt = AttemptId::new();
            let need = Need {
                attempt: *attempt.as_bytes(),
                ..need.clone()
            };
            let root = store.path().to_path_buf();
            let source = CacheSource {
                root,
                credited: true,
            };
            fetches.start(attempt, need, source).unwrap();
            attempt
        };
        let first = start();
        for _ in 1..MAX_CACHE_TRANSFERS {
            start();
        }
        let (waits, gives_up) = (start(), start());
        let mut answer = || loop {
            match peer.recv(Duration::from_secs(10)).unwrap() {
                ServerMessage::CacheChunk(_) => {}
                ServerMessage::CacheGrant(grant) => break (grant.attempt, None),
                ServerMessage::CacheRefused(refused) => {
                    break (refused.attempt, Refusal::from_code(refused.code));
                }
                _ => panic!("another message"),
            }
        };
        for _ in 0..MAX_CACHE_TRANSFERS {
            let (attempt, refused) = answer();
            assert_eq!(refused, None);
            assert_ne!(attempt, *waits.as_bytes());
        }
        fetches.cancel(gives_up).unwrap();
        assert_eq!(answer(), (*gives_up.as_bytes(), Some(Refusal::Aborted)));
        fetches.cancel(first).unwrap();
        assert_eq!(answer(), (*first.as_bytes(), Some(Refusal::Aborted)));
        assert_eq!(answer(), (*waits.as_bytes(), None));
    }

    #[test]
    fn a_free_place_goes_to_the_organization_that_has_the_fewest() {
        let mut places = Places::default();
        let ask = |tenant: u8| {
            let attempt = AttemptId::new();
            let need = Need {
                attempt: *attempt.as_bytes(),
                tenant: [tenant; 16],
                repo: [1; 16],
                class: 0,
                trust: 0,
                os: 0,
                arch: 0,
                toolchain: [0; 32],
                name: String::new(),
                key: String::new(),
                offset: 0,
                have: [0; 32],
            };
            let source = CacheSource {
                root: Default::default(),
                credited: true,
            };
            Fetch {
                attempt,
                need,
                source,
            }
        };
        places.waiting.extend((0..8).map(|_| ask(1)));
        let mut held = Vec::new();
        while let Some((_, flow)) = places.next() {
            held.push(flow);
        }
        assert_eq!(held.len(), MAX_CACHE_TRANSFERS, "alone it may have all");
        places.waiting.extend((0..3).map(|_| ask(2)));
        let mut given = Vec::new();
        for flow in &held[..3] {
            places.done(flow);
            given.push(places.next().unwrap().0.need.tenant[0]);
        }
        assert_eq!(given, [2, 2, 1]);
    }

    #[test]
    fn a_worker_that_takes_nothing_is_sent_no_more_of_a_cache_than_its_window() {
        let store = tempfile::tempdir().unwrap();
        let need = stored(store.path());
        let (sender, mut peer) = tls_pair();
        let flow = Flow::new(FETCH_WINDOW);
        thread::scope(|scope| {
            let serving = scope.spawn(|| serve(store.path(), &need, &sender, &flow));
            let ServerMessage::CacheGrant(_) = peer.recv(Duration::from_secs(10)).unwrap() else {
                panic!("no grant");
            };
            let mut chunks = 0;
            while let Ok(ServerMessage::CacheChunk(_)) = peer.recv(Duration::from_millis(500)) {
                chunks += 1;
            }
            assert_eq!(chunks, FETCH_WINDOW);
            flow.grant(0);
            serving.join().unwrap().unwrap();
        });
        let ServerMessage::CacheRefused(refused) = peer.recv(Duration::from_secs(10)).unwrap()
        else {
            panic!("the transfer went on");
        };
        assert_eq!(refused.code, Refusal::Aborted.code());
    }
}
