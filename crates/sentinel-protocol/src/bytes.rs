//! For payload fields: `#[serde(with = "sentinel_protocol::bytes")]`. serde hands a `Vec<u8>` to a codec one byte at a
//! time; this hands it over whole. What postcard writes is the same.

use std::fmt;

use serde::{Deserializer, Serialize, Serializer, de};

pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    struct Whole;
    impl de::Visitor<'_> for Whole {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("bytes")
        }

        fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Vec<u8>, E> {
            Ok(bytes.to_vec())
        }
    }
    deserializer.deserialize_bytes(Whole)
}

/// The same for a borrowed payload.
pub struct Borrowed<'a>(pub &'a [u8]);

impl Serialize for Borrowed<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Whole(#[serde(with = "crate::bytes")] Vec<u8>);

    #[test]
    fn a_payload_reads_the_same_either_way() {
        for len in [0, 1, 127, 128, 70_000] {
            let bytes: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let wire = postcard::to_allocvec(&bytes).unwrap();
            assert_eq!(postcard::to_allocvec(&Whole(bytes.clone())).unwrap(), wire);
            assert_eq!(postcard::to_allocvec(&Borrowed(&bytes)).unwrap(), wire);
            assert_eq!(postcard::from_bytes::<Whole>(&wire).unwrap().0, bytes);
            assert!(len == 0 || postcard::from_bytes::<Whole>(&wire[..wire.len() - 1]).is_err());
        }
    }
}
