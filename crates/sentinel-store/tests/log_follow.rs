//! Following a log from a kept position, against the pages a poller reads.

use std::assert_matches;

use std::time::{Duration, Instant};

use sentinel_core::{AttemptId, JobId, RunId};
use sentinel_protocol::logs::{Frame, Stream};
use sentinel_store::{
    Error,
    logs::{Followed, LogStore, Page, Position},
};

struct Log {
    _dir: tempfile::TempDir,
    store: LogStore,
    id: (RunId, JobId, AttemptId),
}

impl Log {
    fn new() -> Log {
        let dir = tempfile::tempdir().unwrap();
        let store = LogStore::open(dir.path().join("logs")).unwrap();
        Log {
            _dir: dir,
            store,
            id: (RunId::new(), JobId::new(), AttemptId::new()),
        }
    }

    fn append(&self, seq: u64, bytes: Vec<u8>) {
        let (run, job, attempt) = self.id;
        let frame = Frame {
            seq,
            step: 0,
            stream: Stream::Stdout,
            bytes,
        };
        self.store
            .append_deferred(run, job, attempt, &frame)
            .unwrap();
    }

    fn finish(&self, last: u64) {
        let (run, job, attempt) = self.id;
        self.store.finish(run, job, attempt, last, &[]).unwrap();
    }

    fn at(&self, after: u64) -> Position {
        let (run, job, attempt) = self.id;
        self.store.position(run, job, attempt, after).unwrap()
    }

    fn follow(&self, at: &mut Position, bytes: u64) -> Followed {
        let (run, job, attempt) = self.id;
        self.store.follow(run, job, attempt, at, bytes).unwrap()
    }

    /// Whether every sealed segment has been compressed and its plain file removed.
    fn compressed(&self) -> bool {
        let (run, job, attempt) = self.id;
        std::fs::read_dir(self.store.attempt_dir(run, job, attempt))
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("seg-"))
            .all(|n| n.ends_with(".z"))
    }
}

/// Frames of uneven size whose lines cross frame ends, 12 MiB in all: three segments.
fn text(seq: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut n = 0;
    while bytes.len() < 1 + (seq as usize * 7_919) % 30_000 {
        bytes.extend_from_slice(format!("frame {seq} line {n}\n").as_bytes());
        n += 1;
    }
    if seq.is_multiple_of(3) {
        bytes.pop();
    }
    bytes
}

const FRAMES: u64 = 800;

#[test]
fn a_follower_reads_each_frame_once_across_segments_while_the_log_grows() {
    let log = Log::new();
    let (run, job, attempt) = log.id;
    assert_matches!(
        log.store.position(run, job, attempt, 0),
        Err(Error::NotFound)
    );
    log.append(1, text(1));
    let mut at = log.at(0);
    let (mut read, mut lines) = (Vec::new(), 0u64);
    let mut next = 2;
    loop {
        let got = log.follow(&mut at, 40_000);
        if let Some(first) = got.frames.first() {
            assert_eq!(got.first_line, lines + 1, "before frame {}", first.seq);
        }
        for frame in got.frames {
            lines += frame.bytes.iter().filter(|b| **b == b'\n').count() as u64;
            assert_eq!(frame.bytes, text(frame.seq));
            read.push(frame.seq);
        }
        assert!(got.gaps.is_empty());
        if let Some(gaps) = got.ended {
            assert!(gaps.is_empty() && !got.more);
            break;
        }
        // The writer runs ahead of the reader by up to a segment, then waits for it.
        while next <= FRAMES && next < at.seen() + 200 && !got.more {
            log.append(next, text(next));
            next += 1;
        }
        if next > FRAMES && at.seen() == FRAMES {
            log.finish(FRAMES);
        }
    }
    assert_eq!(read, (1..=FRAMES).collect::<Vec<_>>());
}

#[test]
fn a_follower_resumes_after_any_frame_and_numbers_its_lines() {
    let log = Log::new();
    let mut starts = vec![0];
    let mut lines = 0;
    for seq in 1..=FRAMES {
        starts.push(lines + 1);
        lines += text(seq).iter().filter(|b| **b == b'\n').count() as u64;
        log.append(seq, text(seq));
    }
    log.finish(FRAMES);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !log.compressed() {
        assert!(
            Instant::now() < deadline,
            "the segments were never compressed"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let (run, job, attempt) = log.id;
    for after in [0, 1, 2, 63, 64, 65, 300, 500, 797, FRAMES - 1] {
        let mut at = log.at(after);
        let got = log.follow(&mut at, 100_000);
        assert_eq!(got.frames[0].seq, after + 1);
        assert_eq!(got.first_line, starts[after as usize + 1], "after {after}");
        let page = Page {
            limit: 500,
            bytes: 100_000,
            scan: u64::MAX,
        };
        let page = log
            .store
            .tail_page(run, job, attempt, after, page, None)
            .unwrap();
        assert_eq!(page.frames, got.frames);
        assert_eq!(page.first_line, Some(got.first_line));
    }
    let mut at = log.at(FRAMES);
    let done = log.follow(&mut at, 100_000);
    assert!(done.frames.is_empty() && done.ended.is_some());
}

#[test]
fn a_gap_is_told_with_the_frame_behind_it_and_a_late_frame_still_comes() {
    let log = Log::new();
    let line = |n: u64| format!("{n}\n").into_bytes();
    log.append(1, line(1));
    let mut at = log.at(0);
    log.follow(&mut at, 1_000);
    log.append(5, line(5));
    let got = log.follow(&mut at, 1_000);
    assert_eq!((got.frames.len(), got.gaps), (1, vec![(2, 4)]));
    log.append(3, line(3));
    let got = log.follow(&mut at, 1_000);
    assert_eq!(
        (got.frames[0].seq, got.gaps.len(), got.first_line),
        (3, 0, 3)
    );
    assert_eq!(at.seen(), 5);
    log.finish(6);
    let got = log.follow(&mut at, 1_000);
    assert_eq!(got.ended, Some(vec![(2, 2), (4, 4), (6, 6)]));

    let mut resumed = log.at(5);
    let got = log.follow(&mut resumed, 1_000);
    assert!(got.frames.is_empty() && got.gaps.is_empty() && got.ended.is_some());
}
