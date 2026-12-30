//! What a failed sync left unproven is written again before anybody is told that it is stored.

#![cfg(target_os = "linux")]

mod failing_disk;

use std::{fs, os::unix::fs::MetadataExt, path::PathBuf, time::Duration};

use sentinel_core::{AttemptId, JobId, RunId, TenantId};
use sentinel_protocol::logs::{Frame, Stream};
use sentinel_store::{
    logs::{Appended, LogStore},
    objects::{Expect, Objects},
};

fn frame(seq: u64) -> Frame {
    Frame {
        seq,
        step: 0,
        stream: Stream::Stdout,
        bytes: format!("line {seq}\n").into_bytes(),
    }
}

struct Log {
    dir: tempfile::TempDir,
    ids: (RunId, JobId, AttemptId),
}

impl Log {
    fn new() -> Log {
        Log {
            dir: tempfile::tempdir().unwrap(),
            ids: (RunId::new(), JobId::new(), AttemptId::new()),
        }
    }

    fn open(&self) -> LogStore {
        LogStore::open(self.dir.path().join("logs")).unwrap()
    }

    fn append(&self, store: &LogStore, seq: u64) -> Appended {
        let (run, job, attempt) = self.ids;
        store
            .append_deferred(run, job, attempt, &frame(seq))
            .unwrap()
    }

    fn segment(&self, store: &LogStore) -> PathBuf {
        let (run, job, attempt) = self.ids;
        let dir = store.attempt_dir(run, job, attempt);
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.file_name().unwrap().to_str().unwrap().starts_with("seg-"))
            .unwrap()
    }

    fn after_a_power_cut(&self) -> Vec<Frame> {
        let (run, job, attempt) = self.ids;
        failing_disk::power_cut(self.dir.path());
        self.open()
            .tail(run, job, attempt, 0, 100, None)
            .unwrap()
            .frames
    }
}

#[test]
fn a_line_whose_flush_failed_is_taken_again_and_outlives_a_power_cut() {
    let log = Log::new();
    let store = log.open();
    let attempt = log.ids.2;
    for seq in 1..=2 {
        log.append(&store, seq);
    }
    assert_eq!(store.sync(attempt).unwrap(), 2);
    log.append(&store, 3);
    failing_disk::fail_next_sync(&log.segment(&store));
    store.sync(attempt).unwrap_err();

    // The connection that sent 3 must not acknowledge it, even once another one has opened the log again.
    assert_eq!(log.append(&store, 2), Appended::Duplicate { through: 2 });
    assert_eq!(store.sync(attempt).unwrap(), 2);

    assert_eq!(log.append(&store, 3), Appended::Stored { through: 3 });
    assert_eq!(store.sync(attempt).unwrap(), 3);
    drop(store);
    assert_eq!(log.after_a_power_cut(), [1, 2, 3].map(frame));
}

#[test]
fn a_line_written_and_flushed_at_once_is_taken_again_after_a_failed_flush() {
    let log = Log::new();
    let store = log.open();
    let (run, job, attempt) = log.ids;
    store.append(run, job, attempt, &frame(1)).unwrap();
    failing_disk::fail_next_sync(&log.segment(&store));
    store.append(run, job, attempt, &frame(2)).unwrap_err();
    assert_eq!(
        store.append(run, job, attempt, &frame(2)).unwrap(),
        Appended::Stored { through: 2 }
    );
    drop(store);
    assert_eq!(log.after_a_power_cut(), [1, 2].map(frame));
}

#[test]
fn a_log_whose_flush_failed_before_a_restart_is_written_again_before_a_resend_is_a_duplicate() {
    let log = Log::new();
    let store = log.open();
    for seq in 1..=2 {
        log.append(&store, seq);
    }
    let segment = log.segment(&store);
    drop(store);
    failing_disk::lose(&segment);

    let store = log.open();
    assert_eq!(log.append(&store, 2), Appended::Duplicate { through: 2 });
    drop(store);
    assert_eq!(log.after_a_power_cut(), [1, 2].map(frame));
}

#[test]
fn a_quiet_log_that_was_closed_goes_on_without_a_copy_and_only_its_unproven_lines_are_written_again()
 {
    let log = Log::new();
    let store = log.open();
    let attempt = log.ids.2;
    log.append(&store, 1);
    store.sync(attempt).unwrap();
    let segment = log.segment(&store);
    let inode = || fs::metadata(&segment).unwrap().ino();
    let (first, synced) = (inode(), failing_disk::syncs(&segment));

    assert_eq!(store.close_idle(Duration::ZERO), 1);
    log.append(&store, 2);
    assert_eq!((inode(), failing_disk::syncs(&segment)), (first, synced));

    // Closed with a line that no sync has proven, whose write then fails unseen.
    assert_eq!(store.close_idle(Duration::ZERO), 1);
    failing_disk::lose(&segment);
    assert_eq!(log.append(&store, 2), Appended::Duplicate { through: 2 });
    assert_eq!(inode(), first);
    drop(store);
    assert_eq!(log.after_a_power_cut(), [1, 2].map(frame));
}

#[test]
fn an_object_whose_directory_failed_to_sync_is_not_taken_as_stored_until_it_was_synced() {
    let dir = tempfile::tempdir().unwrap();
    let objects = Objects::open(dir.path()).unwrap();
    let tenant = TenantId::new();
    let stage = |body: &[u8]| objects.stage(tenant, body, u64::MAX, Expect::default());
    let digest = stage(b"object").unwrap().digest().to_string();
    let parent = dir
        .path()
        .join("objects")
        .join(tenant.to_string())
        .join(&digest[..2]);
    fs::remove_file(parent.join(&digest)).unwrap();

    failing_disk::fail_next_sync(&parent);
    assert!(stage(b"object").is_err());
    assert!(parent.join(&digest).exists(), "the rename came first");
    let before = failing_disk::syncs(&parent);
    stage(b"object").unwrap();
    assert!(failing_disk::syncs(&parent) > before);
}
