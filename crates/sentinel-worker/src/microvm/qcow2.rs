//! A disk that holds only what differs from another file, in the format both QEMU and Cloud Hypervisor read (QEMU's
//! `docs/interop/qcow2`, version 3): a machine writes into its own and shares the rest.

use std::{
    fs, io,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
};

const CLUSTER_BITS: u32 = 16;
const CLUSTER: u64 = 1 << CLUSTER_BITS;
/// What one entry of the first table covers: a cluster of entries that cover a cluster each.
const L1_REACH: u64 = CLUSTER / 8 * CLUSTER;
const HEADER_BYTES: u32 = 104;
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
