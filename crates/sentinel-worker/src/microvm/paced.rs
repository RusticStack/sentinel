//! Writing gigabytes without making anybody wait for them.
//!
//! What is written waits in memory for the disk. Where the disk takes little, by its nature or by a limit, that can be
//! minutes of writing, and an `fsync` of any other file on the same file system may have to wait for all of it, in one
//! sleep that cannot be interrupted. Many machines are set to restart when a process sleeps like that for two minutes.

use std::{fs, io, os::unix::fs::FileExt};

/// What may wait for the disk at a time. An `fsync` beside it gets behind several of these, one after another: with 16 MiB
/// that is seconds, also on a disk that takes 25 MB in one.
const WAITING: u64 = 16 << 20;

pub(super) struct Paced<'a> {
    file: &'a fs::File,
    waiting: u64,
}

impl<'a> Paced<'a> {
    pub(super) fn new(file: &'a fs::File) -> Self {
        Self { file, waiting: 0 }
    }

    pub(super) fn write_all_at(&mut self, data: &[u8], at: u64) -> io::Result<()> {
        self.file.write_all_at(data, at)?;
        self.waiting += data.len() as u64;
        if self.waiting >= WAITING {
            self.file.sync_data()?;
            self.waiting = 0;
        }
        Ok(())
    }

    /// Returns once everything is on the disk.
    pub(super) fn finish(self) -> io::Result<()> {
        self.file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        os::fd::AsRawFd,
        thread,
        time::{Duration, Instant},
    };

    use super::*;

    const PIECE: usize = 1 << 20;

    /// How much of `file` waits in memory for the disk. The kernel of our own microVMs is built without the call that says it.
    fn dirty(file: &fs::File) -> Option<u64> {
        const CACHESTAT: libc::c_long = 451;
        let range = [0_u64; 2];
        // Pages in the cache, dirty, being written, evicted, recently evicted.
        let mut pages = [0_u64; 5];
        // SAFETY: both pointers are to arrays of the sizes the call reads and writes.
        let ended = unsafe {
            libc::syscall(
                CACHESTAT,
                file.as_raw_fd(),
                range.as_ptr(),
                pages.as_mut_ptr(),
                0,
            )
        };
        if ended != 0 {
            let error = io::Error::last_os_error();
            assert_eq!(
                error.raw_os_error(),
                Some(libc::ENOSYS),
                "cachestat: {error}"
            );
            return None;
        }
        // SAFETY: takes no pointers.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        Some((pages[1] + pages[2]) * page as u64)
    }

    #[test]
    fn little_waits_for_the_disk_however_much_is_written() {
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let file = fs::File::create_new(dir.path().join("disk")).unwrap();
        if dirty(&file).is_none() {
            eprintln!("skipped: this kernel does not say what waits for the disk");
            return;
        }
        let mut paced = Paced::new(&file);
        let piece = vec![7; PIECE];
        for at in 0..200 {
            paced.write_all_at(&piece, at << 20).unwrap();
            assert!(dirty(&file).unwrap() < WAITING, "after {at} MiB");
        }
        paced.finish().unwrap();
        assert_eq!(dirty(&file), Some(0));
    }

    /// An `fsync` beside a copy waits for a piece of it, not for all. It shows a difference only on a disk that takes
    /// less than memory does: `sentinel-verify`'s hosts limit theirs.
    #[test]
    #[ignore = "writes 6 GB, to a disk with a limit"]
    fn an_fsync_beside_a_large_copy_waits_for_seconds_only() {
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let from = dir.path().join("from");
        let file = fs::File::create_new(&from).unwrap();
        let mut paced = Paced::new(&file);
        let piece: Vec<u8> = (0..PIECE).map(|n| (n % 251) as u8).collect();
        for at in 0..3 << 10 {
            paced.write_all_at(&piece, at << 20).unwrap();
        }
        paced.finish().unwrap();
        let mut longest = Duration::ZERO;
        let mut syncs = 0;
        thread::scope(|scope| {
            let to = dir.path().join("to");
            let from = &from;
            let copying = scope.spawn(move || {
                let began = Instant::now();
                crate::microvm::snapshot::clone_file(from, &to).unwrap();
                began.elapsed()
            });
            // What the copy left waiting counts too.
            let mut after = 0;
            while after < 3 {
                after += u32::from(copying.is_finished());
                let began = Instant::now();
                let mut small = fs::File::create(dir.path().join("small")).unwrap();
                small.write_all(b"small").unwrap();
                small.sync_all().unwrap();
                longest = longest.max(began.elapsed());
                syncs += 1;
                thread::sleep(Duration::from_millis(100));
            }
            println!("copied in {:?}", copying.join().unwrap());
        });
        println!("{syncs} syncs, the longest took {longest:?}");
        assert!(longest < Duration::from_secs(10), "{longest:?}");
    }
}
