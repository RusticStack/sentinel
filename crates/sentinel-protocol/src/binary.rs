//! Little-endian records, as logs and stored objects are laid out.

/// Cuts the next `N` bytes off.
pub fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = rest.split_first_chunk()?;
    *rest = tail;
    Some(*head)
}

pub fn put_ranges(out: &mut Vec<u8>, ranges: &[(u64, u64)]) {
    for (from, to) in ranges {
        out.extend_from_slice(&from.to_le_bytes());
        out.extend_from_slice(&to.to_le_bytes());
    }
}

/// The whole ranges in `bytes`; the caller has checked the length.
pub fn ranges(bytes: &[u8]) -> impl Iterator<Item = (u64, u64)> {
    let (pairs, _) = bytes.as_chunks::<16>();
    pairs.iter().map(|pair| {
        let pair = u128::from_le_bytes(*pair);
        (pair as u64, (pair >> 64) as u64)
    })
}
