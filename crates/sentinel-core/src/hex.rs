//! Lower-case hexadecimal, the one form in which ids and digests are written and read here.

/// The two digits of a byte.
pub const fn pair(byte: u8) -> [u8; 2] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    [HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]]
}

pub fn push(out: &mut String, bytes: &[u8]) {
    // The text may be a secret, so growing must not leave half of it in freed memory.
    out.reserve(bytes.len() * 2);
    out.extend(bytes.iter().flat_map(|byte| pair(*byte)).map(char::from));
}

pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    push(&mut out, bytes);
    out
}

/// Fills `out` from exactly two lower-case digits for each of its bytes. After a refusal it may hold some of them.
pub fn decode(text: &[u8], out: &mut [u8]) -> Option<()> {
    const fn digit(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let (pairs, []) = text.as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != out.len() {
        return None;
    }
    for (byte, [high, low]) in out.iter_mut().zip(pairs) {
        *byte = (digit(*high)? << 4) | digit(*low)?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_read_back_and_nothing_else_is() {
        let all: Vec<u8> = (0..=255).collect();
        let text = encode(&all);
        assert!(text.starts_with("000102") && text.ends_with("fdfeff"));
        let mut back = [0u8; 256];
        assert_eq!(decode(text.as_bytes(), &mut back), Some(()));
        assert_eq!(back[..], all);
        for bad in ["", "0", "0a0", "0A", "+1", "0g", " 1", "0a0b"] {
            assert_eq!(decode(bad.as_bytes(), &mut [0]), None, "{bad:?}");
        }
    }
}
