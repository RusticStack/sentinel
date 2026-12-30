//! A lease for a test that is its own worker.

use sentinel_core::{AttemptId, UnixMillis, WorkerId};
use sentinel_store::{Store, dispatch};

/// Taking an attempt gives the ordinary lease, whatever the offer said, and the controller of the test ends the attempt
/// when that is over. No worker sends heartbeats here, so on a slow disk that comes before the test is done. After this
/// it never does.
pub fn hold(store: &Store, worker: WorkerId, attempt: AttemptId) {
    let (waiting, forever) = (Default::default(), i64::MAX / 2);
    let now = UnixMillis::steady();
    let renewed = dispatch::renew(store, worker, &[attempt], &waiting, forever, now).unwrap();
    assert_eq!(renewed.stop, [], "the attempt was still held");
}
