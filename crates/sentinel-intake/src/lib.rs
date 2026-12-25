//! Requests are acknowledged only after the delivery commits; no pipeline runs on the request path.
pub mod ingest;
pub mod lane;
pub mod poll;
mod pool;
pub mod resolve;
pub mod runner;
pub mod schedules;
pub mod source;

pub use ingest::{Error, Github, Ingested};
pub use lane::{Batch, Lane, Settled};
pub use poll::{GitLister, ListRequest, Lister, Notice, Poll};
pub use pool::{Share, Waker};
pub use resolve::{Fetch, FileRequest, GitFetch, Outcome, Resolver};
pub use schedules::{Lane as ScheduleLane, Notice as ScheduleNotice};
