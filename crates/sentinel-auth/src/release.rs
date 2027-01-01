//! Who made a release: an Ed25519 signature over the bytes of its manifest.

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::STANDARD};

/// A signature is 88 characters and the end of its line.
pub const MAX_SIGNATURE_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsigned {
    /// There is no key to check it with.
    NoKey,
    /// The signature is not one line of base64 with 64 bytes in it.
    Malformed,
    /// No key made this signature for these bytes.
    Mismatch,
}

/// The keys in a list: one in base64 per line, and what follows a `#` is for people.
fn keys(list: &str) -> impl Iterator<Item = [u8; 32]> {
    list.lines().filter_map(|line| {
        let key = line.split('#').next().unwrap_or_default().trim();
        STANDARD.decode(key).ok()?.try_into().ok()
    })
}

/// Keys and signatures as they are written down.
pub fn encoded(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Whether `list` holds nothing but keys and remarks. A line that is neither would be passed over in silence.
pub fn is_key_list(list: &str) -> bool {
    let named = list
        .lines()
        .filter(|line| !line.split('#').next().unwrap_or_default().trim().is_empty());
    named.count() == keys(list).count()
}

/// Checks that one of the keys in `list` signed exactly these bytes.
pub fn verify(list: &str, message: &[u8], signature: &[u8]) -> Result<(), Unsigned> {
    let signature = str::from_utf8(signature)
        .ok()
        .filter(|text| text.len() <= MAX_SIGNATURE_BYTES)
        .and_then(|text| STANDARD.decode(text.trim_end()).ok())
        .filter(|bytes| bytes.len() == 64)
        .ok_or(Unsigned::Malformed)?;
    let mut keys = keys(list).peekable();
    if keys.peek().is_none() {
        return Err(Unsigned::NoKey);
    }
    keys.any(|key| {
        UnparsedPublicKey::new(&ED25519, key)
            .verify(message, &signature)
            .is_ok()
    })
    .then_some(())
    .ok_or(Unsigned::Mismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032, section 7.1, test 3.
    const KEY: &str = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
    const MESSAGE: [u8; 2] = [0xaf, 0x82];
    const SIGNATURE: &str = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";

    fn encoded(hex: &str) -> String {
        let (pairs, _) = hex.as_bytes().as_chunks::<2>();
        let bytes: Vec<u8> = pairs
            .iter()
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        STANDARD.encode(bytes)
    }

    #[test]
    fn a_signature_stands_for_its_bytes_and_its_key_alone() {
        let (key, signature) = (encoded(KEY), format!("{}\n", encoded(SIGNATURE)));
        let other = STANDARD.encode([7u8; 32]);
        let signature = signature.as_bytes();
        assert_eq!(verify(&key, &MESSAGE, signature), Ok(()));
        let list = format!("# the first\n{other} # from before\n\n{key}\n");
        assert!(is_key_list(&list));
        assert_eq!(verify(&list, &MESSAGE, signature), Ok(()));
        assert_eq!(
            verify(&key, &[0xaf, 0x83], signature),
            Err(Unsigned::Mismatch)
        );
        assert_eq!(verify(&other, &MESSAGE, signature), Err(Unsigned::Mismatch));
        assert_eq!(
            verify("# none yet\n", &MESSAGE, signature),
            Err(Unsigned::NoKey)
        );
        for wrong in ["", "AAAA", "not base64"] {
            assert_eq!(
                verify(&key, &MESSAGE, wrong.as_bytes()),
                Err(Unsigned::Malformed)
            );
        }
        assert!(!is_key_list("AAAA\n") && !is_key_list(&format!("{key}{other}")));
    }
}
