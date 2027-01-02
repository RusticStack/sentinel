//! What the controller sends of its own accord.

use std::time::{Duration, Instant};

use sentinel_core::AttemptId;
use sentinel_protocol::negotiate::{
    MAX_CANCEL_PUSH, MAX_PREFETCH_IMAGES, MAX_PREFETCH_REFERENCE_BYTES,
};

use crate::{
    Error, Result,
    session::{
        messages::{JobContext, Offer, SPEC_CHUNK_BYTES, ServerMessage},
        transport::{Sender, is_busy},
    },
};

/// Sends a job's context, its outputs in as many frames as they need: a job that depends on many others can be owed
/// more of them than one frame holds.
pub fn send_context(sender: &Sender, context: &mut JobContext, attempt: AttemptId) -> Result<()> {
    sender.send(&ServerMessage::Context(Box::new(context.to_wire(attempt))))?;
    if let Some(usual) = context.usual {
        sender.send(&ServerMessage::ContextUsual {
            attempt: *attempt.as_bytes(),
            ms: u64::try_from(usual.as_millis()).unwrap_or(u64::MAX),
        })?;
    }
    let mut outputs = std::mem::take(&mut context.outputs).into_iter().peekable();
    while outputs.peek().is_some() {
        let mut batch = Vec::new();
        let mut bytes = 0;
        while let Some(output) = outputs.next_if(|(job, name, value)| {
            bytes += job.len() + name.len() + value.len() + OUTPUT_FRAMING_BYTES;
            batch.is_empty() || bytes <= SPEC_CHUNK_BYTES
        }) {
            batch.push(output);
        }
        sender.send(&ServerMessage::ContextOutputs {
            attempt: *attempt.as_bytes(),
            outputs: batch,
        })?;
    }
    Ok(())
}

/// What the encoding adds to one output: a length before each of its three strings.
const OUTPUT_FRAMING_BYTES: usize = 9;

pub fn offer(sender: &Sender, offer: &Offer) -> Result<()> {
    push(sender, &ServerMessage::Offer(offer.to_wire()))
}

/// Write one control message that must not be dropped over a moment's contention — an offer of
/// placed work, or the configuration a lease is waiting for. Another thread's write may be in
/// progress, so it waits its turn; a turn that does not come within the bound is `BUSY`, because
/// the caller serves the whole fleet and one worker's full socket must not hold it.
pub fn push<M: serde::Serialize>(sender: &Sender, message: &M) -> Result<()> {
    let give_up = Instant::now() + DISPATCH_WRITE_BOUND;
    loop {
        match sender.send_bounded(message, DISPATCH_WRITE_BOUND) {
            Err(error) if is_busy(&error) && Instant::now() < give_up => {
                std::thread::sleep(Duration::from_millis(1));
            }
            outcome => return outcome,
        }
    }
}

pub const DISPATCH_WRITE_BOUND: Duration = Duration::from_millis(250);

pub fn prefetch(sender: &Sender, images: &[String]) -> Result<()> {
    if images.len() > MAX_PREFETCH_IMAGES
        || images
            .iter()
            .any(|image| image.is_empty() || image.len() > MAX_PREFETCH_REFERENCE_BYTES)
    {
        return Err(Error::Protocol("prefetch hint"));
    }
    sender.send_bounded(
        &ServerMessage::Prefetch {
            images: images.to_vec(),
        },
        DISPATCH_WRITE_BOUND,
    )
}

pub fn exposed(sender: &Sender, exposed: bool) -> Result<()> {
    sender.send_bounded(&ServerMessage::Exposed(exposed), DISPATCH_WRITE_BOUND)
}

pub fn cancel(sender: &Sender, attempts: &[AttemptId]) -> Result<()> {
    if attempts.is_empty() || attempts.len() > MAX_CANCEL_PUSH {
        return Err(Error::Protocol("cancel push"));
    }
    sender.send_bounded(
        &ServerMessage::Cancel {
            attempts: attempts.iter().map(|a| *a.as_bytes()).collect(),
        },
        DISPATCH_WRITE_BOUND,
    )
}
