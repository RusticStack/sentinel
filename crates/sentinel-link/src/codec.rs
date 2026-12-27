//! How a message becomes the body of a frame. Nothing else in the link knows the encoding.
//!
//! Postcard names neither fields nor variants, so both ends must agree on the types byte for byte; the protocol version
//! in the hello is what says they do.

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Appends the encoded message to `frame`.
pub(crate) fn append<M: Serialize>(message: &M, frame: Vec<u8>) -> Result<Vec<u8>> {
    postcard::to_extend(message, frame).map_err(|_| Error::Protocol("encode"))
}

pub(crate) fn decode<'a, M: Deserialize<'a>>(body: &'a [u8]) -> Result<M> {
    match postcard::take_from_bytes(body) {
        Ok((message, [])) => Ok(message),
        _ => Err(Error::Protocol("decode")),
    }
}
