//! What the tests of this workspace use in place of a deployment: a roster that knows everyone, and enrollment
//! without the HTTPS exchange.

use std::sync::Arc;

use sentinel_auth::secret::{Digest, Secret};
use sentinel_core::{UnixMillis, WorkerId};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Store,
    workers::{self, Presentation},
};

use crate::{
    identity::Identity,
    tls::{Membership, Roster},
};

pub fn everyone() -> Arc<dyn Roster> {
    Arc::new(|_: &Digest| Some(Membership::Enrolled))
}

/// Redeems `secret` for a worker named `builder`, as its installer does over HTTPS.
pub fn enroll(
    store: &Store,
    secret: &Secret,
    worker: WorkerId,
    identity: &Identity,
) -> sentinel_store::Result<()> {
    enroll_as(store, secret, worker, identity, Arch::X86_64)
}

pub fn enroll_as(
    store: &Store,
    secret: &Secret,
    worker: WorkerId,
    identity: &Identity,
    arch: Arch,
) -> sentinel_store::Result<()> {
    let fingerprint = identity.fingerprint();
    let mut text = String::new();
    secret.expose(&mut text);
    let secret = Secret::parse(&text).expect("a secret reads back");
    store
        .writer()
        .write(move |tx| {
            workers::enroll(
                tx,
                &secret,
                Presentation {
                    worker,
                    fingerprint,
                    name: "builder",
                    negotiated: Negotiated {
                        protocol: ProtocolVersion(1),
                        capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                        arch,
                    },
                },
                UnixMillis::now(),
            )
        })
        .map(drop)
}
