//! What a snapshot by Firecracker is: only the memory that the guest wrote to, compared with the guest before any other
//! may start from it. All of this is Firecracker's alone; what another VMM saves is another matter.
//!
//! Firecracker calls these diff snapshots a developer preview, and writes the pages it noted as written to. One it missed
//! would be a hole, and every guest that starts from the file would read zeroes there: where a program or a file of the
//! image was, or what the kernel keeps. A job could then fail for no reason of its own, or pass although it should
//! not. The template is paused, so its memory is still there to compare the whole file with, which no look from inside
//! a guest could do.

use std::{
    fs, io,
    ops::Range,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    process::Child,
};

use super::{CONTROL_TIMEOUT, SNAPSHOT_TIMEOUT, fcapi, snapshot::data_ranges};
use crate::{Error, Result};

/// How the marker of a snapshot names who made it.
pub(super) const VMM: &str = "firecracker";

/// Where Firecracker lays the memory of an x86-64 guest past the gap for devices (`MMIO32_MEM_START`): it maps what is
/// below and what is above on their own, and writes them to the file one after the other.
const LOW_MEMORY: u64 = 3 << 30;
const STEP: usize = 1 << 20;
/// In an entry of `/proc/PID/pagemap`: the page is in memory, or in swap.
const TOUCHED: u64 = 0b11 << 62;

/// About what a snapshot of a guest with this much memory takes: what every guest writes while it boots, and what the
/// kernel notes about each of its pages.
pub(super) fn expected_bytes(mib: u64) -> u64 {
    (512 + mib / 32) << 20
}

/// Has the template's writes noted. Without it Firecracker asks which pages are in memory, and one that was swapped out
/// would be saved as zeroes.
pub(super) fn track(config: &mut serde_json::Value) {
    config["machine-config"]["track_dirty_pages"] = true.into();
}

/// Pauses the template that `launched` runs in `dir` and saves its state and memory there.
pub(super) fn save(launched: &Child, dir: &Path) -> Result<()> {
    let api = dir.join("api.sock");
    let paused = serde_json::json!({ "state": "Paused" });
    fcapi::call(&api, "PATCH", "/vm", Some(&paused), CONTROL_TIMEOUT)?;
    let files = serde_json::json!({
        // Of a guest that was booted, not restored, this is all there is: the rest of its memory is zero.
        "snapshot_type": "Diff",
        "snapshot_path": "/state",
        "mem_file_path": "/mem",
        // What a power cut takes is noted by whoever publishes it.
        "sync_snapshot_files": false,
    });
    fcapi::call(
        &api,
        "PUT",
        "/snapshot/create",
        Some(&files),
        SNAPSHOT_TIMEOUT,
    )?;
    let vmm = crate::podman::cgroup_of(launched.id() as i32)
        .and_then(|scope| vmm_in(&scope))
        .ok_or_else(|| Error::Runtime("the VMM of the snapshot is gone".into()))?;
    Ok(check(vmm, &dir.join("mem"))?)
}

/// The Firecracker process in a VM's cgroup.
fn vmm_in(scope: &Path) -> Option<i32> {
    let all = fs::read_to_string(scope.join("cgroup.procs")).ok()?;
    all.lines()
        .filter(|pid| {
            fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|comm| comm.trim() == super::net::VMM)
        })
        .find_map(|pid| pid.parse().ok())
}

/// Fails unless `file` holds, byte for byte, the guest memory that the paused VMM `pid` has mapped.
fn check(pid: i32, file: &Path) -> io::Result<()> {
    let proc = PathBuf::from(format!("/proc/{pid}"));
    let guest = Guest {
        memory: fs::File::open(proc.join("mem"))?,
        pages: fs::File::open(proc.join("pagemap"))?,
        // SAFETY: sysconf takes no pointers.
        page: unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize,
    };
    let file = fs::File::open(file)?;
    let len = file.metadata()?.len();
    let data = data_ranges(&file)?;
    let low = match cfg!(target_arch = "x86_64") {
        true => len.min(LOW_MEMORY),
        false => len,
    };
    let maps = anonymous(&fs::read_to_string(proc.join("maps"))?);
    // Which of two regions is which is not written anywhere, so both ways are tried.
    let mut differs = None;
    for places in placed(&maps, low, len - low) {
        let regions = [(0, places[0], low), (low, places[1], len - low)];
        differs = regions
            .iter()
            .find_map(|&(at, address, len)| {
                guest
                    .differs(&file, &data, at..at + len, address)
                    .transpose()
            })
            .transpose()?;
        if differs.is_none() {
            return Ok(());
        }
    }
    Err(io::Error::other(match differs {
        Some(at) => format!("the saved memory is not the guest's at {at:#x}"),
        None => "the guest's memory was not found in the VMM".into(),
    }))
}

/// The writable private mappings without a file.
fn anonymous(maps: &str) -> Vec<Range<u64>> {
    maps.lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let (from, to) = fields.next()?.split_once('-')?;
            let plain =
                fields.next()? == "rw-p" && fields.nth(2)? == "0" && fields.next().is_none();
            let address = |text| u64::from_str_radix(text, 16).ok();
            plain.then_some(address(from)?..address(to)?)
        })
        .collect()
}

/// Where the two regions of a guest's memory may be mapped, `high` being 0 for a guest with one. The kernel makes
/// one mapping of two that lie side by side.
fn placed(maps: &[Range<u64>], low: u64, high: u64) -> Vec<[u64; 2]> {
    let of = |size: u64| maps.iter().filter(move |m| m.end - m.start == size);
    if high == 0 {
        return of(low).map(|m| [m.start, m.end]).collect();
    }
    let apart = of(low).flat_map(|l| of(high).map(|h| [l.start, h.start]));
    let joined = of(low + high).flat_map(|m| [[m.start, m.start + low], [m.start + high, m.start]]);
    apart.filter(|[l, h]| l != h).chain(joined).collect()
}

struct Guest {
    memory: fs::File,
    pages: fs::File,
    page: usize,
}

impl Guest {
    /// The first place in `region` of the file, up to a page, that is not what the memory from `address` on has.
    fn differs(
        &self,
        file: &fs::File,
        data: &[Range<u64>],
        region: Range<u64>,
        address: u64,
    ) -> io::Result<Option<u64>> {
        let (mut saved, mut held) = (vec![0; STEP], vec![0; STEP]);
        let mut entries = vec![0; STEP / self.page * 8];
        for at in region.clone().step_by(STEP) {
            let len = STEP.min((region.end - at) as usize);
            let from = address + (at - region.start);
            let in_file = data.partition_point(|d| d.end <= at);
            let hole = data.get(in_file).is_none_or(|d| d.start >= at + len as u64);
            if hole {
                let entries = &mut entries[..len / self.page * 8];
                self.pages
                    .read_exact_at(entries, from / self.page as u64 * 8)?;
                let (entries, _) = entries.as_chunks::<8>();
                if entries
                    .iter()
                    .all(|e| u64::from_ne_bytes(*e) & TOUCHED == 0)
                {
                    continue;
                }
                saved[..len].fill(0);
            } else {
                file.read_exact_at(&mut saved[..len], at)?;
            }
            self.memory.read_exact_at(&mut held[..len], from)?;
            if saved[..len] != held[..len] {
                let pages = saved[..len].chunks(self.page).zip(held.chunks(self.page));
                let before = pages.take_while(|(a, b)| a == b).count();
                return Ok(Some(at + (before * self.page) as u64));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_regions_of_a_guest_are_found_apart_and_side_by_side() {
        let maps = "7f0000000000-7f0000003000 rw-p 00000000 00:00 0 \n\
                    7f0000010000-7f0000011000 rw-p 00000000 00:00 0 \n\
                    7f0000020000-7f0000023000 r--p 00000000 00:00 0 \n\
                    7f0000030000-7f0000033000 rw-p 00000000 00:00 0                  [stack]\n\
                    7f0000040000-7f0000043000 rw-p 00000000 08:01 77                 /a/file\n";
        let maps = anonymous(maps);
        let start = 0x7f00_0000_0000;
        assert_eq!(maps.len(), 2, "{maps:?}");
        assert_eq!(placed(&maps, 0x3000, 0)[0][0], start);
        assert_eq!(placed(&maps, 0x3000, 0x1000), [[start, start + 0x10000]]);
        assert_eq!(
            placed(&maps, 0x2000, 0x1000),
            [[start, start + 0x2000], [start + 0x1000, start]]
        );
        assert!(placed(&maps, 0x5000, 0).is_empty());
    }

    /// Memory of this process in the place of a guest's, with a few pages written to.
    #[test]
    fn a_page_that_is_missing_in_the_file_or_another_there_is_found() {
        // No other mapping of the process has this size.
        const LEN: usize = (37 << 20) + (12 << 10);
        let map = unsafe {
            // SAFETY: a new private mapping, which nothing else uses.
            let at = libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            );
            assert_ne!(at, libc::MAP_FAILED);
            // Its neighbours cannot join it.
            assert_eq!(libc::madvise(at, LEN, libc::MADV_DONTDUMP), 0);
            // SAFETY: the mapping is that long and lives as long as the process.
            std::slice::from_raw_parts_mut(at.cast::<u8>(), LEN)
        };
        let pid = std::process::id() as i32;
        let temp = tempfile::NamedTempFile::new().unwrap();
        let file = temp.as_file();
        file.set_len(LEN as u64).unwrap();
        check(pid, temp.path()).unwrap();
        let pages = [0, 5 << 20, (20 << 20) + 8192, LEN - 4096];
        for at in pages {
            map[at] = 7;
            let missing = check(pid, temp.path()).unwrap_err().to_string();
            assert!(missing.contains(&format!("{at:#x}")), "{missing}");
            file.write_all_at(&map[at..at + 4096], at as u64).unwrap();
            check(pid, temp.path()).unwrap();
        }
        // Written to and zero again: nothing is lost with it.
        map[9 << 20] = 1;
        map[9 << 20] = 0;
        check(pid, temp.path()).unwrap();
        file.write_all_at(b"x", 30 << 20).unwrap();
        assert!(check(pid, temp.path()).is_err(), "more than the guest has");
        file.set_len(LEN as u64 + 4096).unwrap();
        let unknown = check(pid, temp.path()).unwrap_err().to_string();
        assert!(unknown.contains("not found"), "{unknown}");
    }
}
