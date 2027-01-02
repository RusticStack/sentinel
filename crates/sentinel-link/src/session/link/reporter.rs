use std::{sync::Arc, time::Instant};

use sentinel_core::{AttemptId, Event, Fence};
use sentinel_protocol::{
    limits::{
        MAX_ARTIFACT_BYTES, MAX_ARTIFACT_CHUNK_BYTES, MAX_ARTIFACT_NAME_BYTES,
        MAX_ARTIFACT_PATH_BYTES, MAX_LOG_FRAME_BYTES,
    },
    logs::{Frame, Stream},
    summary::MAX_SUMMARY_BYTES,
};
use serde::Serialize;

use crate::{
    Error, Result,
    session::{
        messages::{ClientMessage, LogRef, Offered, WireEvent},
        remote::{HandoffError, HandoffSink, LinkRemote, Route},
        transport::Sender,
    },
};

#[derive(Clone)]
pub struct Reporter {
    pub(super) control: Sender,
    pub(super) remote: Arc<LinkRemote>,
    pub(super) remote_cache: bool,
}

impl Reporter {
    fn bulk_class(&self, message: &ClientMessage) -> Result<()> {
        self.bulk_routed(message).map(|_| ())
    }

    fn bulk_routed(&self, message: &impl Serialize) -> Result<Route> {
        self.remote.send(message)
    }

    pub fn route(&self) -> Route {
        self.remote.route()
    }

    /// Fetches one handoff artifact from the controller into `sink`.
    pub fn fetch_handoff(
        &self,
        attempt: AttemptId,
        from: &str,
        artifact: &str,
        deadline: Instant,
        sink: &mut dyn HandoffSink,
    ) -> std::result::Result<(), HandoffError> {
        self.remote
            .fetch_handoff(attempt, from, artifact, deadline, sink)
    }

    pub fn remote_cache(&self) -> Option<Arc<dyn sentinel_cache::remote::Remote>> {
        self.remote_cache
            .then(|| Arc::clone(&self.remote) as Arc<dyn sentinel_cache::remote::Remote>)
    }

    pub fn report(&self, attempt: AttemptId, fence: Fence, event: Event) -> Result<()> {
        let event = WireEvent::from_event(event).ok_or(Error::Protocol("not a worker event"))?;
        self.control.send(&ClientMessage::Report {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            event,
            summary: None,
        })
    }

    pub fn finish(
        &self,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Vec<u8>,
    ) -> Result<()> {
        let event = WireEvent::from_event(event).ok_or(Error::Protocol("not a worker event"))?;
        if summary.len() > MAX_SUMMARY_BYTES {
            return Err(Error::Protocol("summary size"));
        }
        self.control.send(&ClientMessage::Report {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            event,
            summary: Some(summary),
        })
    }

    /// The outcome of an attempt this worker is not done with yet; [`Reporter::settled`] follows.
    pub fn verdict(
        &self,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    ) -> Result<()> {
        let event = WireEvent::from_event(event).ok_or(Error::Protocol("not a worker event"))?;
        self.control.send(&ClientMessage::Verdict {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            event,
            summary,
        })
    }

    pub fn settled(
        &self,
        attempt: AttemptId,
        fence: Fence,
        settlement: Option<Vec<u8>>,
    ) -> Result<()> {
        self.control.send(&ClientMessage::Settled {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            settlement,
        })
    }

    pub fn need_spec(&self, attempt: AttemptId) -> Result<()> {
        self.bulk_class(&ClientMessage::NeedSpec {
            attempt: *attempt.as_bytes(),
        })
    }

    pub fn log(&self, attempt: AttemptId, frame: &Frame) -> Result<()> {
        self.log_frame(attempt, frame.seq, frame.step, frame.stream, &frame.bytes)
            .map(|_| ())
    }

    pub fn log_frame(
        &self,
        attempt: AttemptId,
        seq: u64,
        step: u32,
        stream: Stream,
        bytes: &[u8],
    ) -> Result<Route> {
        if bytes.len() > MAX_LOG_FRAME_BYTES {
            return Err(Error::Protocol("log frame size"));
        }
        self.bulk_routed(&LogRef {
            attempt: attempt.as_bytes(),
            seq,
            step,
            stream: stream as u8,
            bytes,
        })
    }

    pub fn decline(&self, attempt: AttemptId, fence: Fence) -> Result<()> {
        self.control.send(&ClientMessage::Decline {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
        })
    }

    pub fn abandon(&self, attempt: AttemptId, fence: Fence) -> Result<()> {
        self.control.send(&ClientMessage::Abandon {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
        })
    }

    pub fn log_end(&self, attempt: AttemptId, last_seq: u64, gaps: &[(u64, u64)]) -> Result<()> {
        self.bulk_class(&ClientMessage::LogEnd {
            attempt: *attempt.as_bytes(),
            last_seq,
            gaps: gaps.to_vec(),
        })
    }

    pub fn artifact_begin(&self, attempt: AttemptId, name: &str) -> Result<()> {
        if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
            return Err(Error::Protocol("artifact name"));
        }
        self.remote.begin_artifact(
            attempt,
            name,
            &ClientMessage::ArtifactBegin {
                attempt: *attempt.as_bytes(),
                name: name.to_string(),
            },
        )
    }

    /// One batch of an artifact's offer; `last` closes it and prompts the answer. Callers send the entries in
    /// path order, which the controller checks before answering.
    pub fn artifact_offer(
        &self,
        attempt: AttemptId,
        name: &str,
        entries: &[Offered],
        last: bool,
    ) -> Result<()> {
        if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
            return Err(Error::Protocol("artifact name"));
        }
        if let Some(what) = Offered::invalid(entries, "") {
            return Err(Error::Protocol(what));
        }
        self.remote.send_artifact(
            attempt,
            &ClientMessage::ArtifactOffer {
                attempt: *attempt.as_bytes(),
                name: name.to_string(),
                entries: entries.to_vec(),
                last,
            },
        )
    }

    pub fn artifact_file(&self, attempt: AttemptId, path: &str, len: u64, mode: u32) -> Result<()> {
        if path.is_empty() || path.len() > MAX_ARTIFACT_PATH_BYTES || len > MAX_ARTIFACT_BYTES {
            return Err(Error::Protocol("artifact file"));
        }
        self.remote.send_artifact(
            attempt,
            &ClientMessage::ArtifactFile {
                attempt: *attempt.as_bytes(),
                path: path.to_string(),
                len,
                mode,
            },
        )
    }

    pub fn artifact_data(&self, attempt: AttemptId, seq: u32, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_ARTIFACT_CHUNK_BYTES {
            return Err(Error::Protocol("artifact chunk"));
        }
        self.remote.send_artifact(
            attempt,
            &ClientMessage::ArtifactData {
                attempt: *attempt.as_bytes(),
                seq,
                bytes: bytes.to_vec(),
            },
        )
    }

    pub fn artifact_end(&self, attempt: AttemptId, name: &str) -> Result<()> {
        self.remote.send_artifact(
            attempt,
            &ClientMessage::ArtifactEnd {
                attempt: *attempt.as_bytes(),
                name: name.to_string(),
            },
        )
    }

    /// Nothing of the lease is left here.
    pub fn runner_ended(&self, lease: [u8; 16]) -> Result<()> {
        self.control.send(&ClientMessage::RunnerEnded { lease })
    }

    pub fn artifact_absent(&self, attempt: AttemptId, name: &str, reason: u8) -> Result<()> {
        let message = ClientMessage::ArtifactAbsent {
            attempt: *attempt.as_bytes(),
            name: name.to_string(),
            reason,
        };
        if self.remote.pinned(attempt, name).is_none() {
            self.remote.begin_artifact(attempt, name, &message)
        } else {
            self.remote.send_artifact(attempt, &message)
        }
    }
}
