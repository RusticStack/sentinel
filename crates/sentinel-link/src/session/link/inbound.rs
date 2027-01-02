//! What may travel either connection: specs, secrets, and the answers about logs, artifacts and caches.

use std::time::Duration;

use sentinel_core::{AttemptId, Fence, UnixMillis};
use sentinel_protocol::limits::MAX_ARTIFACT_ENTRIES;

use super::Executor;
use crate::{
    Error, Result,
    session::{
        messages::{
            ArtifactCode, CheckoutSource, JobContext, MAX_SPEC_BYTES, SOURCE_ACCESS_WINDOW,
            SOURCE_ACCESS_WINDOW_MS, SPEC_CHUNK_BYTES, ServerMessage, append_outputs, hex_revision,
        },
        remote::{CacheAnswer, LinkRemote},
    },
};

const MAX_IN_FLIGHT_SECRET_BYTES: usize = 8 * sentinel_protocol::secrets::MAX_DELIVERY_BYTES;

pub(super) fn handle_bulk_message(
    message: ServerMessage,
    executor: &dyn Executor,
    state: &mut Inbound,
    remote: &LinkRemote,
) -> Result<()> {
    match message {
        ServerMessage::Spec {
            attempt,
            seq,
            last,
            bytes,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            let buffer = state.specs.entry(attempt).or_default();
            if seq as usize != buffer.1 || buffer.0.len() + bytes.len() > MAX_SPEC_BYTES {
                return Err(Error::Protocol("spec chunk"));
            }
            buffer.0.extend_from_slice(&bytes);
            buffer.1 += 1;
            if last {
                let (bytes, _) = state.specs.remove(&attempt).expect("just inserted");
                let context = state
                    .contexts
                    .remove(&attempt)
                    .ok_or(Error::Protocol("spec without context"))?;
                if state.secret_parts.contains_key(&attempt) {
                    return Err(Error::Protocol("spec before secret bundle end"));
                }
                if state.discarded.remove(&attempt) {
                    return Ok(());
                }
                let secrets = state.secret_bundles.remove(&attempt).map_or_else(
                    sentinel_protocol::secrets::DeliveryBundle::empty,
                    |(bundle, length)| {
                        state.secret_bytes = state.secret_bytes.saturating_sub(length);
                        bundle
                    },
                );
                executor.spec_with_secrets(attempt, context, bytes, secrets);
            }
        }
        ServerMessage::SecretBegin {
            attempt,
            fence,
            length,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            let length = length as usize;
            if length == 0
                || length > sentinel_protocol::secrets::MAX_DELIVERY_BYTES
                || state.secret_bytes.saturating_add(length) > MAX_IN_FLIGHT_SECRET_BYTES
                || state.secret_parts.contains_key(&attempt)
                || state.secret_bundles.contains_key(&attempt)
                || state.discarded.contains(&attempt)
                || !state.contexts.contains_key(&attempt)
            {
                return Err(Error::Protocol("secret bundle length or duplicate"));
            }
            if !fence_held(remote, executor, attempt, Fence(fence)) {
                state.discarded.insert(attempt);
                return Ok(());
            }
            state.secret_bytes += length;
            state.secret_parts.insert(
                attempt,
                SecretAssembly {
                    bytes: sentinel_protocol::secrets::SecretBytes::new(Vec::with_capacity(length)),
                    length,
                    fence: Fence(fence),
                    next_seq: 0,
                },
            );
        }
        ServerMessage::SecretChunk {
            attempt,
            fence,
            seq,
            last,
            bytes,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            if bytes.len() > SPEC_CHUNK_BYTES {
                return Err(Error::Protocol("secret chunk size"));
            }
            if state.discarded.contains(&attempt) {
                return Ok(());
            }
            let assembly = state
                .secret_parts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("secret chunk without begin"))?;
            if assembly.fence.0 != fence
                || !fence_held(remote, executor, attempt, Fence(fence))
                || seq != assembly.next_seq
                || assembly.bytes.len().saturating_add(bytes.len()) > assembly.length
            {
                return Err(Error::Protocol("secret chunk order or length"));
            }
            assembly.bytes.extend_from_slice(bytes.as_slice());
            assembly.next_seq += 1;
            if last {
                let assembly = state.secret_parts.remove(&attempt).expect("checked above");
                if assembly.bytes.len() != assembly.length {
                    return Err(Error::Protocol("secret bundle incomplete"));
                }
                let bundle =
                    sentinel_protocol::secrets::DeliveryBundle::decode(assembly.bytes.as_slice())
                        .filter(|bundle| !bundle.is_empty())
                        .ok_or(Error::Protocol("secret bundle invalid"))?;
                state
                    .secret_bundles
                    .insert(attempt, (bundle, assembly.length));
            } else if assembly.bytes.len() == assembly.length {
                return Err(Error::Protocol("secret bundle missing final marker"));
            }
        }
        ServerMessage::Context(wire) => {
            let (attempt, context) = JobContext::from_wire(*wire)?;
            state.contexts.insert(attempt, context);
        }
        ServerMessage::ContextOutputs { attempt, outputs } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            let context = state
                .contexts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("outputs without context"))?;
            append_outputs(&mut context.outputs, outputs)?;
        }
        ServerMessage::ContextUsual { attempt, ms } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            let context = state
                .contexts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("usual time without context"))?;
            context.usual = Some(Duration::from_millis(ms));
        }
        ServerMessage::Handoff { attempt, part } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            remote.handoffs.route(attempt, part);
        }
        ServerMessage::Source { attempt, access } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            if !access.well_formed() {
                return Err(Error::Protocol("source access"));
            }
            let access = access.rebased(UnixMillis::now().0, SOURCE_ACCESS_WINDOW_MS);
            // An unrepresentable instant fails closed: the access is already expired.
            let now = std::time::Instant::now();
            let valid_until = now.checked_add(SOURCE_ACCESS_WINDOW).unwrap_or(now);
            let context = state
                .contexts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("source without context"))?;
            if context.source.replace(access).is_some() {
                return Err(Error::Protocol("duplicate source"));
            }
            context.source_valid_until = Some(valid_until);
        }
        ServerMessage::CheckoutSource {
            attempt,
            index,
            repo,
            revision,
            recorded,
            access,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            if !access.well_formed() || revision.as_deref().is_some_and(|r| !hex_revision(r)) {
                return Err(Error::Protocol("checkout source"));
            }
            let repo = sentinel_core::RepoId::from_bytes(repo)
                .map_err(|_| Error::Protocol("checkout repo"))?;
            let context = state
                .contexts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("checkout source without context"))?;
            // In index order, one frame each, counting from 1 (the run's own checkout is 0): an index that
            // repeats or skips is a protocol error, never a checkout that runs with somebody else's access.
            if index as usize != context.checkouts.len() + 1
                || context.checkouts.len() >= sentinel_protocol::negotiate::MAX_CHECKOUT_SOURCES
            {
                return Err(Error::Protocol("checkout source order"));
            }
            context.checkouts.push(CheckoutSource::at_arrival(
                index, repo, revision, recorded, access,
            ));
        }
        ServerMessage::LogAck { attempt, through } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            executor.log_acked(attempt, through);
        }
        ServerMessage::LogRefused { attempt } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            executor.log_refused(attempt);
        }
        ServerMessage::LogEndAck { attempt } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            executor.log_ended(attempt);
        }
        ServerMessage::ArtifactGrant { attempt, name } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            executor.artifact_granted(attempt, &name);
        }
        ServerMessage::ArtifactVerdict {
            attempt,
            name,
            code,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            // Unpinned after the executor has the verdict, or a frame sent in between would fail as a lost connection.
            let pin = remote.pinned(attempt, &name);
            executor.artifact_verdict(attempt, &name, ArtifactCode::from_u8(code));
            if let Some(pin) = pin {
                remote.unpin(attempt, pin);
            }
        }
        ServerMessage::ArtifactHeld {
            attempt,
            name,
            held,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            if held.len() > MAX_ARTIFACT_ENTRIES {
                return Err(Error::Protocol("artifact held list"));
            }
            executor.artifact_held(attempt, &name, &held);
        }
        ServerMessage::NoSpec { attempt } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            state.specs.remove(&attempt);
            state.contexts.remove(&attempt);
            remote.forget_fence(attempt);
            state.discarded.remove(&attempt);
            if let Some(assembly) = state.secret_parts.remove(&attempt) {
                state.secret_bytes = state.secret_bytes.saturating_sub(assembly.length);
            }
            if let Some((_, length)) = state.secret_bundles.remove(&attempt) {
                state.secret_bytes = state.secret_bytes.saturating_sub(length);
            }
            executor.no_spec(attempt);
        }
        ServerMessage::CacheGrant(grant) => {
            let attempt =
                AttemptId::from_bytes(grant.attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::Grant(grant));
        }
        ServerMessage::CacheChunk(chunk) => {
            let attempt =
                AttemptId::from_bytes(chunk.attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::Chunk(chunk));
        }
        ServerMessage::CacheEnd(end) => {
            let attempt = AttemptId::from_bytes(end.attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::End);
        }
        ServerMessage::CacheRefused(refused) => {
            let attempt =
                AttemptId::from_bytes(refused.attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::Refused(refused));
        }
        ServerMessage::CacheCredit { attempt, frames } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::Credit(frames));
        }
        ServerMessage::Welcome { .. }
        | ServerMessage::Reject(_)
        | ServerMessage::Pong { .. }
        | ServerMessage::RunnerOffer(_)
        | ServerMessage::RunnerConfig { .. }
        | ServerMessage::RunnerStop { .. }
        | ServerMessage::Offer(_)
        | ServerMessage::Prefetch { .. }
        | ServerMessage::Exposed(_)
        | ServerMessage::ActivateWindows { .. }
        | ServerMessage::Update(_)
        | ServerMessage::Cancel { .. } => return Err(Error::Protocol("control message on bulk")),
    }
    Ok(())
}

struct SecretAssembly {
    bytes: sentinel_protocol::secrets::SecretBytes,
    length: usize,
    fence: Fence,
    next_seq: u32,
}

#[derive(Default)]
pub(super) struct Inbound {
    pub(super) seen: std::collections::HashSet<AttemptId>,
    specs: std::collections::HashMap<AttemptId, (Vec<u8>, usize)>,
    contexts: std::collections::HashMap<AttemptId, JobContext>,
    secret_parts: std::collections::HashMap<AttemptId, SecretAssembly>,
    secret_bundles:
        std::collections::HashMap<AttemptId, (sentinel_protocol::secrets::DeliveryBundle, usize)>,
    secret_bytes: usize,
    discarded: std::collections::HashSet<AttemptId>,
}

fn fence_held(
    remote: &LinkRemote,
    executor: &dyn Executor,
    attempt: AttemptId,
    fence: Fence,
) -> bool {
    remote.has_fence(attempt, fence) || executor.fence_of(attempt) == Some(fence)
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use sentinel_protocol::cache::Trust;

    use super::*;
    use crate::session::{
        link::Reporter,
        messages::Offer,
        remote::{BulkSlot, Router},
        tests::{context, tls_pair},
    };

    struct Awaiting {
        attempt: AttemptId,
        fence: Fence,
        delivered: std::sync::Mutex<Vec<(AttemptId, usize)>>,
    }

    impl Executor for Awaiting {
        fn offered(&self, _: &Offer) -> bool {
            true
        }
        fn stop(&self, _: AttemptId) {}
        fn cancel(&self, _: AttemptId) {}
        fn held(&self) -> Vec<AttemptId> {
            vec![self.attempt]
        }
        fn renewed(&self, _: UnixMillis) {}
        fn attached(&self, _: Reporter) {}
        fn detached(&self) {}
        fn spec(&self, attempt: AttemptId, _: JobContext, _: Vec<u8>) {
            self.delivered.lock().unwrap().push((attempt, 0));
        }
        fn spec_with_secrets(
            &self,
            attempt: AttemptId,
            _: JobContext,
            _: Vec<u8>,
            secrets: sentinel_protocol::secrets::DeliveryBundle,
        ) {
            self.delivered
                .lock()
                .unwrap()
                .push((attempt, secrets.values.len()));
        }
        fn fence_of(&self, attempt: AttemptId) -> Option<Fence> {
            (attempt == self.attempt).then_some(self.fence)
        }
        fn no_spec(&self, _: AttemptId) {}
        fn log_acked(&self, _: AttemptId, _: u64) {}
        fn log_refused(&self, _: AttemptId) {}
    }

    fn secret_answer(attempt: AttemptId, fence: u64) -> Vec<ServerMessage> {
        use sentinel_protocol::secrets::{
            DeliveryBundle, DeliveryTarget, DeliveryValue, SecretBytes, TargetKind,
        };
        let bundle = DeliveryBundle {
            values: vec![DeliveryValue::new(b"token-value".to_vec())],
            targets: vec![DeliveryTarget {
                step: 0,
                name: "TOKEN".into(),
                value: 0,
                target: TargetKind::Environment,
            }],
        };
        let payload = bundle.encode().unwrap();
        vec![
            ServerMessage::Context(Box::new(context(Trust::Protected).to_wire(attempt))),
            ServerMessage::SecretBegin {
                attempt: *attempt.as_bytes(),
                fence,
                length: payload.len() as u32,
            },
            ServerMessage::SecretChunk {
                attempt: *attempt.as_bytes(),
                fence,
                seq: 0,
                last: true,
                bytes: SecretBytes::copy_from(payload.as_slice()),
            },
            ServerMessage::Spec {
                attempt: *attempt.as_bytes(),
                seq: 0,
                last: true,
                bytes: b"spec".to_vec(),
            },
        ]
    }

    #[test]
    fn a_secret_transfer_survives_a_new_session_between_ack_and_spec() {
        let (control, _peer) = tls_pair();
        let remote = LinkRemote {
            control,
            bulk: Mutex::new(BulkSlot::default()),
            fences: Mutex::new(HashMap::new()),
            router: Router::default(),
            handoffs: Router::default(),
            artifacts: Mutex::default(),
            copies: true,
            credits: true,
        };
        let attempt = AttemptId::new();
        let executor = Awaiting {
            attempt,
            fence: Fence(7),
            delivered: std::sync::Mutex::new(Vec::new()),
        };
        let mut state = Inbound::default();
        for message in secret_answer(attempt, 7) {
            handle_bulk_message(message, &executor, &mut state, &remote).unwrap();
        }
        assert_eq!(*executor.delivered.lock().unwrap(), vec![(attempt, 1)]);
        assert_eq!(state.secret_bytes, 0);

        executor.delivered.lock().unwrap().clear();
        for message in secret_answer(attempt, 6) {
            handle_bulk_message(message, &executor, &mut state, &remote).unwrap();
        }
        assert!(executor.delivered.lock().unwrap().is_empty());
        assert!(state.discarded.is_empty() && state.contexts.is_empty());
        assert_eq!(state.secret_bytes, 0);
    }
}
