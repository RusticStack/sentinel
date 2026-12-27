//! The link between a worker and its controller.
//!
//! A worker needs no inbound port: it dials one TCP port of the controller ([`address`]) and both ends prove
//! themselves by certificate fingerprint, without a certificate authority ([`tls`]). One connection carries
//! control messages and a second one bulk data ([`session`]); [`worker::run`] keeps them up. An identity gets on
//! the controller's list by redeeming an enrollment over HTTPS, never over this link.

pub mod address;
#[cfg(feature = "controller")]
mod admission;
mod codec;
#[cfg(feature = "controller")]
pub mod controller;
pub mod identity;
#[cfg(feature = "controller")]
pub mod runner;
pub mod session;
#[cfg(feature = "testing")]
pub mod testing;
pub mod tls;
pub mod worker;

use std::fmt;

#[derive(Debug)]
pub enum Error {
    Identity(String),
    Tls(String),
    Protocol(&'static str),
    Lost,
    /// The peer closed the connection before it said anything.
    NoAnswer,
    /// The peer answered with a certificate other than the pinned one.
    WrongController,
    Rejected(session::Rejection),
    Internal(&'static str),
    /// The process's open-files limit cannot hold the minimum number of worker sessions.
    Descriptors(String),
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(what) => write!(f, "identity: {what}"),
            Self::Tls(what) => write!(f, "tls: {what}"),
            Self::Protocol(what) => write!(f, "protocol violation: {what}"),
            Self::Lost => f.write_str("peer stopped answering"),
            Self::NoAnswer => f.write_str(
                "the peer closed the connection without an answer: it is not the pinned controller, or it is overloaded",
            ),
            Self::WrongController => {
                f.write_str("the peer answered, but it is not the pinned controller")
            }
            Self::Rejected(why) => write!(f, "rejected ({why:?}): {}", why.reason()),
            Self::Internal(what) => write!(f, "controller: {what}"),
            Self::Descriptors(what) => write!(f, "descriptor limit: {what}"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
