//! What a failed sync of the spool left unproven is written again, to another file.

#![cfg(target_os = "linux")]

#[path = "../../sentinel-store/tests/failing_disk/mod.rs"]
mod failing_disk;

use std::path::{Path, PathBuf};

use sentinel_core::AttemptId;
use sentinel_protocol::logs::Stream;
use sentinel_worker::spool::{SPOOL_DIR, Spool};

fn append(spool: &mut Spool, bytes: &[u8]) {
    spool.append(0, Stream::Stdout, bytes).unwrap().unwrap();
}

fn frames(root: &Path, attempt: AttemptId) -> PathBuf {
    root.join(SPOOL_DIR)
        .join(attempt.to_string())
        .join("frames")
}

fn after_a_power_cut(root: &Path, attempt: AttemptId) -> Vec<Vec<u8>> {
    failing_disk::power_cut(root);
    let mut spool = Spool::open(root, attempt).unwrap();
    let unacked = spool.unacked(0, 10).unwrap();
    unacked.into_iter().map(|f| f.bytes).collect()
}

#[test]
fn a_flush_of_the_spool_that_fails_is_made_good_in_another_file() {
    let dir = tempfile::tempdir().unwrap();
    let attempt = AttemptId::new();
    let mut spool = Spool::open(dir.path(), attempt).unwrap();
    append(&mut spool, b"one");
    spool.sync().unwrap();
    append(&mut spool, b"two");
    failing_disk::fail_next_sync(&frames(dir.path(), attempt));
    spool.sync().unwrap();
    // The new file is written on where the old one ended.
    append(&mut spool, b"three");
    spool.sync().unwrap();
    drop(spool);
    assert_eq!(
        after_a_power_cut(dir.path(), attempt),
        [&b"one"[..], b"two", b"three"]
    );
}

#[test]
fn a_spool_whose_flush_failed_before_a_restart_is_on_the_disk_after_the_next_flush() {
    let dir = tempfile::tempdir().unwrap();
    let attempt = AttemptId::new();
    let mut spool = Spool::open(dir.path(), attempt).unwrap();
    append(&mut spool, b"one");
    drop(spool);
    failing_disk::lose(&frames(dir.path(), attempt));
    Spool::open(dir.path(), attempt).unwrap().sync().unwrap();
    assert_eq!(after_a_power_cut(dir.path(), attempt), [b"one"]);
}
