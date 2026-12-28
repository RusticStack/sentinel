//! A session as it is once the proof given at its sign-in is no longer fresh.

use sentinel_auth::cookie;
use sentinel_store::Store;

/// Writes the row anew, because a stored proof can only move forward. `cookie` is the `cookie` header its browser sends.
pub fn forget_proof(store: &Store, cookie: &str) {
    let session = cookie::read(cookie::SESSION_COOKIE, cookie).expect("a session cookie");
    let digest = session.digest().0;
    let changed = store
        .writer()
        .write(move |tx| {
            Ok(tx.execute(
                "INSERT OR REPLACE INTO sessions(token_digest, user_id, csrf_digest, created_ms, idle_deadline_ms,
                     absolute_deadline_ms, revoked_ms, id, step_up_failures, seen_ms, address, agent, tenant_id)
                 SELECT token_digest, user_id, csrf_digest, created_ms, idle_deadline_ms,
                     absolute_deadline_ms, revoked_ms, id, step_up_failures, seen_ms, address, agent, tenant_id
                 FROM sessions WHERE token_digest = ?1",
                [digest],
            )?)
        })
        .unwrap();
    assert_eq!(changed, 1);
}
