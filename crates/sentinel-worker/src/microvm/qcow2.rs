//! A disk that holds only what differs from another file, in the format both QEMU and Cloud Hypervisor read (QEMU's
//! `docs/interop/qcow2`, version 3): a machine writes into its own and shares the rest.

use std::{
    fs, io,
    ops::Range,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
};

use super::paced::Paced;

const CLUSTER_BITS: u32 = 16;
const CLUSTER: u64 = 1 << CLUSTER_BITS;
/// What one entry of the first table covers: a cluster of entries that cover a cluster each.
const L1_REACH: u64 = CLUSTER / 8 * CLUSTER;
const HEADER_BYTES: u32 = 104;
/// The bits of an entry that say where its cluster lies, and those that say it is packed or reads as zeros.
const OFFSET: u64 = 0x00ff_ffff_ffff_fe00;
const COMPRESSED: u64 = 1 << 62;
const ZERO: u64 = 1;
const BACKING_FORMAT: u32 = 0xe279_2aca;
/// The largest disk whose first table fits one cluster.
pub(super) const MAX_BYTES: u64 = CLUSTER / 8 * L1_REACH;

/// What lies below a disk.
#[derive(Clone, Copy)]
pub(super) enum Below {
    Raw,
    Overlay,
}

/// Makes the empty disk `path` of `bytes` over the file `below`, whose name is written as the machine's monitor finds it.
pub(super) fn create(path: &Path, bytes: u64, below: &str, kind: Below) -> io::Result<()> {
    let header = header(bytes, below, kind)?;
    let file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    // The header, the table of the reference counts, their first block and the first table: one cluster each.
    file.set_len(4 * CLUSTER)?;
    file.write_all_at(&header, 0)?;
    file.write_all_at(&(2 * CLUSTER).to_be_bytes(), CLUSTER)?;
    file.write_all_at(&[0, 1, 0, 1, 0, 1, 0, 1], 2 * CLUSTER)
}

fn header(bytes: u64, below: &str, kind: Below) -> io::Result<Vec<u8>> {
    if bytes == 0 || bytes > MAX_BYTES || !bytes.is_multiple_of(512) || below.len() > 1023 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let format: &[u8] = match kind {
        Below::Raw => b"raw",
        Below::Overlay => b"qcow2",
    };
    // Each extension takes a multiple of eight bytes; an empty one ends them.
    let name_at = u64::from(HEADER_BYTES) + 16 + 8;
    let mut out = Vec::with_capacity(name_at as usize + below.len());
    out.extend(b"QFI\xfb");
    out.extend(3u32.to_be_bytes());
    out.extend(name_at.to_be_bytes());
    out.extend((below.len() as u32).to_be_bytes());
    out.extend(CLUSTER_BITS.to_be_bytes());
    out.extend(bytes.to_be_bytes());
    // No encryption.
    out.extend(0u32.to_be_bytes());
    out.extend((bytes.div_ceil(L1_REACH) as u32).to_be_bytes());
    out.extend((3 * CLUSTER).to_be_bytes());
    out.extend(CLUSTER.to_be_bytes());
    out.extend(1u32.to_be_bytes());
    // No snapshots of its own, and no features.
    out.extend([0; 4 + 8 + 3 * 8]);
    // Counts of two to the fourth bits.
    out.extend(4u32.to_be_bytes());
    out.extend(HEADER_BYTES.to_be_bytes());
    out.extend(BACKING_FORMAT.to_be_bytes());
    out.extend((format.len() as u32).to_be_bytes());
    out.extend(format);
    out.resize(name_at as usize, 0);
    out.extend(below.as_bytes());
    Ok(out)
}

/// What a machine that has ended wrote into its disk.
pub(super) struct Overlay {
    file: fs::File,
    bytes: u64,
    /// The clusters it holds, by their places on the disk, and where they lie in the file. One that reads as zeros lies
    /// nowhere.
    clusters: Vec<(u64, Option<u64>)>,
}

impl Overlay {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        Self::open_with(path, 0)
    }

    /// Also one whose monitor was killed. "Dirty" says that the counts of references may be wrong, which nothing here reads;
    /// the tables are those of the last flush (QEMU's `docs/interop/qcow2.rst`, incompatible features).
    pub(super) fn open_cut_off(path: &Path) -> io::Result<Self> {
        const DIRTY: u64 = 1;
        Self::open_with(path, DIRTY)
    }

    fn open_with(path: &Path, allowed: u64) -> io::Result<Self> {
        let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
        let mut header = [0; HEADER_BYTES as usize];
        file.read_exact_at(&mut header, 0)?;
        let long =
            |at: usize| u64::from_be_bytes(*header[at..].first_chunk().expect("inside the header"));
        let word =
            |at: usize| u32::from_be_bytes(*header[at..].first_chunk().expect("inside the header"));
        if header[..4] != *b"QFI\xfb" || word(4) != 3 || word(20) != CLUSTER_BITS || word(32) != 0 {
            return Err(unread("another format"));
        }
        // A feature that has to be known, one of which says that its monitor did not close it.
        if long(72) & !allowed != 0 {
            return Err(unread("it was not closed"));
        }
        let bytes = long(24);
        if bytes == 0 || bytes > MAX_BYTES {
            return Err(unread("a size it cannot have"));
        }
        let table = |at: u64| -> io::Result<Vec<u8>> {
            let mut table = vec![0; CLUSTER as usize];
            file.read_exact_at(&mut table, at)?;
            Ok(table)
        };
        let mut clusters = Vec::new();
        let first = table(long(40))?;
        let first = first.as_chunks::<8>().0;
        for (index, entry) in first
            .iter()
            .take(bytes.div_ceil(L1_REACH) as usize)
            .enumerate()
        {
            let at = u64::from_be_bytes(*entry) & OFFSET;
            if at == 0 {
                continue;
            }
            for (cluster, entry) in table(at)?.as_chunks::<8>().0.iter().enumerate() {
                let entry = u64::from_be_bytes(*entry);
                let to = index as u64 * L1_REACH + cluster as u64 * CLUSTER;
                if entry & COMPRESSED != 0 {
                    return Err(unread("a compressed cluster"));
                }
                let zero = entry & ZERO != 0;
                if (entry & OFFSET == 0 && !zero) || to >= bytes {
                    continue;
                }
                clusters.push((to, (!zero).then_some(entry & OFFSET)));
            }
        }
        Ok(Self {
            file,
            bytes,
            clusters,
        })
    }

    /// The parts of the disk that it holds.
    pub(super) fn written(&self) -> Vec<Range<u64>> {
        let mut written: Vec<Range<u64>> = Vec::new();
        for &(to, _) in &self.clusters {
            let end = self.bytes.min(to + CLUSTER);
            match written.last_mut() {
                Some(last) if last.end == to => last.end = end,
                _ => written.push(to..end),
            }
        }
        written
    }

    /// The pieces of `range` of the disk that lie in the file, and where.
    fn pieces(&self, range: Range<u64>) -> impl Iterator<Item = (Range<u64>, u64)> {
        let from = self
            .clusters
            .partition_point(|(to, _)| to + CLUSTER <= range.start);
        self.clusters[from..]
            .iter()
            .take_while(move |(to, _)| *to < range.end)
            .filter_map(move |&(to, at)| {
                let piece = range.start.max(to)..range.end.min(to + CLUSTER);
                Some((piece.clone(), at? + piece.start - to))
            })
    }

    /// Reads from `at` on the disk. What it does not hold reads as zeros.
    pub(super) fn read(&self, into: &mut [u8], at: u64) -> io::Result<()> {
        into.fill(0);
        for (piece, from) in self.pieces(at..at + into.len() as u64) {
            let part = (piece.start - at) as usize..(piece.end - at) as usize;
            self.file.read_exact_at(&mut into[part], from)?;
        }
        Ok(())
    }

    /// Makes `range` of the disk zeros where it holds it.
    pub(super) fn blank(&self, range: Range<u64>) -> io::Result<()> {
        for (piece, from) in self.pieces(range) {
            self.file
                .write_all_at(&vec![0; (piece.end - piece.start) as usize], from)?;
        }
        Ok(())
    }

    /// Writes what it holds into `below`, the raw disk under it, and returns once it is on the disk.
    pub(super) fn merge(&self, below: &fs::File) -> io::Result<()> {
        if self.bytes != below.metadata()?.len() {
            return Err(unread("it has another size than the disk below it"));
        }
        let mut paced = Paced::new(below);
        let mut data = vec![0; CLUSTER as usize];
        for &(to, _) in &self.clusters {
            let data = &mut data[..(self.bytes.min(to + CLUSTER) - to) as usize];
            self.read(data, to)?;
            paced.write_all_at(data, to)?;
        }
        paced.finish()
    }
}

fn unread(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("overlay: {what}"))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// What a monitor that was killed leaves of a machine that wrote `fill` over a disk of one cluster at most.
    pub(in crate::microvm) fn cut_off(path: &Path, bytes: u64, fill: u8) {
        assert!(bytes <= CLUSTER);
        create(path, bytes, "/x", Below::Raw).unwrap();
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_len(6 * CLUSTER).unwrap();
        for (at, value) in [(3 * CLUSTER, 4 * CLUSTER), (4 * CLUSTER, 5 * CLUSTER)] {
            file.write_all_at(&(value | 1 << 63).to_be_bytes(), at)
                .unwrap();
        }
        file.write_all_at(&[fill; CLUSTER as usize], 5 * CLUSTER)
            .unwrap();
        file.write_all_at(&1_u64.to_be_bytes(), 72).unwrap();
    }

    #[test]
    fn a_disk_over_another_is_laid_out_as_the_format_says() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk");
        create(&path, 60 << 30, "/snap/disk", Below::Overlay).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len() as u64, 4 * CLUSTER);
        let u32_at = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
        assert_eq!((&bytes[..4], u32_at(4)), (&b"QFI\xfb"[..], 3));
        let name = u64_at(8) as usize;
        assert_eq!(&bytes[name..name + u32_at(16) as usize], b"/snap/disk");
        assert_eq!((u32_at(20), u64_at(24)), (16, 60 << 30));
        // The table of 60 GiB, its place, and that of the reference counts.
        assert_eq!((u32_at(36), u64_at(40)), (120, 3 * CLUSTER));
        assert_eq!((u64_at(48), u32_at(56)), (CLUSTER, 1));
        assert_eq!((u32_at(96), u32_at(100)), (4, 104));
        assert_eq!((u32_at(104), u32_at(108)), (BACKING_FORMAT, 5));
        assert_eq!(&bytes[112..117], b"qcow2");
        assert_eq!((u32_at(120), u32_at(124)), (0, 0));
        // All four clusters are in use, and no other.
        assert_eq!(u64_at(CLUSTER as usize), 2 * CLUSTER);
        assert_eq!(
            bytes[2 * CLUSTER as usize..][..10],
            [0, 1, 0, 1, 0, 1, 0, 1, 0, 0]
        );

        assert!(
            create(&path, 1 << 30, "/x", Below::Raw).is_err(),
            "it is there already"
        );
        let other = dir.path().join("other");
        for bytes in [0, 1000, MAX_BYTES + 512] {
            assert!(create(&other, bytes, "/x", Below::Raw).is_err());
        }
        assert!(!other.exists());
    }

    /// Laid out by hand after the format's description: a table in its fifth cluster, then data.
    #[test]
    fn what_an_overlay_holds_goes_into_the_disk_below_it_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let (path, raw) = (dir.path().join("disk"), dir.path().join("raw"));
        let bytes = L1_REACH + 3 * CLUSTER + 512;
        let below = fs::File::create_new(&raw).unwrap();
        below.set_len(bytes).unwrap();
        for at in [0, CLUSTER, 2 * CLUSTER, bytes - 512] {
            below.write_all_at(&[7; 512], at).unwrap();
        }
        create(&path, bytes, "/x", Below::Raw).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        let entry = |at: u64, value: u64| file.write_all_at(&value.to_be_bytes(), at).unwrap();
        const USED: u64 = 1 << 63;
        file.set_len(8 * CLUSTER).unwrap();
        entry(3 * CLUSTER, (4 * CLUSTER) | USED);
        entry(3 * CLUSTER + 8, (6 * CLUSTER) | USED);
        entry(4 * CLUSTER + 8, (5 * CLUSTER) | USED);
        entry(4 * CLUSTER + 16, ZERO);
        entry(6 * CLUSTER + 24, (7 * CLUSTER) | USED);
        file.write_all_at(&[1; CLUSTER as usize], 5 * CLUSTER)
            .unwrap();
        file.write_all_at(&[2; CLUSTER as usize], 7 * CLUSTER)
            .unwrap();

        let below = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&raw)
            .unwrap();
        let overlay = Overlay::open(&path).unwrap();
        assert_eq!(
            overlay.written(),
            [CLUSTER..3 * CLUSTER, bytes - 512..bytes]
        );
        let mut across = [9; 1024];
        overlay.read(&mut across, 2 * CLUSTER - 512).unwrap();
        assert_eq!((across[511], across[512]), (1, 0));
        overlay.blank(CLUSTER - 100..CLUSTER + 512).unwrap();
        overlay.merge(&below).unwrap();
        let read = |at: u64| {
            let mut found = [0; 512];
            below.read_exact_at(&mut found, at).unwrap();
            found
        };
        assert_eq!(read(0), [7; 512]);
        assert_eq!(read(CLUSTER), [0; 512]);
        assert_eq!(read(CLUSTER + 512), [1; 512]);
        assert_eq!(read(2 * CLUSTER - 512), [1; 512]);
        assert_eq!(read(2 * CLUSTER), [0; 512]);
        assert_eq!(read(bytes - 512), [2; 512]);

        entry(4 * CLUSTER + 24, COMPRESSED | 512);
        assert!(Overlay::open(&path).is_err());
        entry(4 * CLUSTER + 24, 0);
        // The first feature that has to be known: its monitor did not close it.
        entry(72, 1);
        assert!(Overlay::open(&path).is_err());
        assert!(Overlay::open_cut_off(&path).is_ok());
        // The second says that it is damaged.
        entry(72, 3);
        assert!(Overlay::open_cut_off(&path).is_err());
    }
}
