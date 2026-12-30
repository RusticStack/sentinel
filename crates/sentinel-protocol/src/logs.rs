//! The spool and the controller log share this record encoding, so acknowledged bytes are written bytes.
//! Frame: kind u8 | seq u64 | step u32 | stream u8 | len u32 | bytes.
//! End: kind u8 | last_seq u64 | gaps u32 | (from u64, to u64)*.
//! With `SUMMED` in its kind, a record is followed by the CRC-32 of all its bytes, u32. Nothing writes that yet: a
//! release that cannot read it would cut the log there.

use crate::{
    binary::{self, take},
    limits::MAX_LOG_FRAME_BYTES,
};

/// Begins the line that a worker writes above the log of a service, in the log of the step that failed: its name follows.
pub const SERVICE_LOG: &str = "--- service ";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Stream {
    Stdout = 1,
    Stderr = 2,
}

impl Stream {
    pub const fn from_code(code: u8) -> Option<Stream> {
        match code {
            1 => Some(Stream::Stdout),
            2 => Some(Stream::Stderr),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub seq: u64,
    pub step: u32,
    pub stream: Stream,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Frame(Frame),
    End {
        last_seq: u64,
        gaps: Vec<(u64, u64)>,
    },
}

const KIND_FRAME: u8 = 1;
const KIND_END: u8 = 2;
/// Two bits, so that one flipped bit makes no kind of another.
const SUMMED: u8 = 0x60;
pub const CHECKSUM_BYTES: usize = 4;
pub const FRAME_HEADER_BYTES: usize = 1 + 8 + 4 + 1 + 4;
pub const MAX_GAPS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    Incomplete,
    Invalid,
    /// It has the form of a record, and other bytes than were written.
    Damaged,
}

pub fn encode_frame(
    seq: u64,
    step: u32,
    stream: Stream,
    bytes: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), RecordError> {
    if bytes.len() > MAX_LOG_FRAME_BYTES {
        return Err(RecordError::Invalid);
    }
    out.reserve(FRAME_HEADER_BYTES + bytes.len());
    out.push(KIND_FRAME);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&step.to_le_bytes());
    out.push(stream as u8);
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

impl Record {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        match self {
            Record::Frame(frame) => {
                encode_frame(frame.seq, frame.step, frame.stream, &frame.bytes, out)?;
            }
            Record::End { last_seq, gaps } => {
                if gaps.len() > MAX_GAPS {
                    return Err(RecordError::Invalid);
                }
                out.push(KIND_END);
                out.extend_from_slice(&last_seq.to_le_bytes());
                out.extend_from_slice(&(gaps.len() as u32).to_le_bytes());
                binary::put_ranges(out, gaps);
            }
        }
        Ok(())
    }

    /// The first record in `bytes`, and its length.
    pub fn decode(bytes: &[u8]) -> Result<(Record, usize), RecordError> {
        use RecordError::{Damaged, Incomplete, Invalid};

        let mut rest = bytes;
        let [kind] = take(&mut rest).ok_or(Incomplete)?;
        let summed = kind & SUMMED == SUMMED;
        let record = match if summed { kind ^ SUMMED } else { kind } {
            KIND_FRAME => {
                let seq = u64::from_le_bytes(take(&mut rest).ok_or(Incomplete)?);
                let step = u32::from_le_bytes(take(&mut rest).ok_or(Incomplete)?);
                let [stream] = take(&mut rest).ok_or(Incomplete)?;
                let len = u32::from_le_bytes(take(&mut rest).ok_or(Incomplete)?) as usize;
                let stream = Stream::from_code(stream).ok_or(Invalid)?;
                if len > MAX_LOG_FRAME_BYTES {
                    return Err(Invalid);
                }
                let payload = rest.split_off(..len).ok_or(Incomplete)?;
                Record::Frame(Frame {
                    seq,
                    step,
                    stream,
                    bytes: payload.to_vec(),
                })
            }
            KIND_END => {
                let last_seq = u64::from_le_bytes(take(&mut rest).ok_or(Incomplete)?);
                let count = u32::from_le_bytes(take(&mut rest).ok_or(Incomplete)?) as usize;
                if count > MAX_GAPS {
                    return Err(Invalid);
                }
                let gaps = rest.split_off(..count * 16).ok_or(Incomplete)?;
                Record::End {
                    last_seq,
                    gaps: binary::ranges(gaps).collect(),
                }
            }
            _ => return Err(Invalid),
        };
        if summed {
            let record = &bytes[..bytes.len() - rest.len()];
            let sum = u32::from_le_bytes(take(&mut rest).ok_or(Incomplete)?);
            if crc32fast::hash(record) != sum {
                return Err(Damaged);
            }
        }
        Ok((record, bytes.len() - rest.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip_and_torn_tails_are_incomplete() {
        let frame = Record::Frame(Frame {
            seq: 7,
            step: 2,
            stream: Stream::Stderr,
            bytes: b"hello\n".to_vec(),
        });
        let end = Record::End {
            last_seq: 7,
            gaps: vec![(3, 4)],
        };
        let mut buf = Vec::new();
        frame.encode(&mut buf).unwrap();
        end.encode(&mut buf).unwrap();
        let (a, n) = Record::decode(&buf).unwrap();
        assert_eq!(a, frame);
        let (b, m) = Record::decode(&buf[n..]).unwrap();
        assert_eq!(b, end);
        assert_eq!(n + m, buf.len());
        for cut in 1..buf.len() {
            let head = &buf[..cut];
            match Record::decode(head) {
                Ok((r, used)) => assert!(r == frame && used == n && cut >= n),
                Err(RecordError::Incomplete) => {}
                Err(e) => panic!("valid prefix reported {e:?} at {cut}"),
            }
        }
        assert_eq!(Record::decode(&[9]), Err(RecordError::Invalid));
        let oversized = Record::Frame(Frame {
            seq: 1,
            step: 0,
            stream: Stream::Stdout,
            bytes: vec![0; MAX_LOG_FRAME_BYTES + 1],
        });
        assert_eq!(oversized.encode(&mut Vec::new()), Err(RecordError::Invalid));
    }

    /// The sums are those of zlib.
    #[test]
    fn a_record_with_a_checksum_is_read_and_one_flipped_bit_in_it_is_never_taken() {
        let frame = Record::Frame(Frame {
            seq: 1,
            step: 0,
            stream: Stream::Stdout,
            bytes: b"one\n".to_vec(),
        });
        let end = Record::End {
            last_seq: 4,
            gaps: vec![(3, 3)],
        };
        let mut summed_frame = b"\x61\x01\0\0\0\0\0\0\0\0\0\0\0\x01\x04\0\0\0one\n".to_vec();
        summed_frame.extend_from_slice(&0x2868_8a80_u32.to_le_bytes());
        let mut summed_end = b"\x62\x04\0\0\0\0\0\0\0\x01\0\0\0".to_vec();
        summed_end.extend_from_slice(b"\x03\0\0\0\0\0\0\0\x03\0\0\0\0\0\0\0");
        summed_end.extend_from_slice(&0xa9fd_29d1_u32.to_le_bytes());
        for (record, bytes) in [(frame, summed_frame), (end, summed_end)] {
            assert_eq!(Record::decode(&bytes), Ok((record, bytes.len())));
            for cut in 0..bytes.len() {
                assert_eq!(
                    Record::decode(&bytes[..cut]),
                    Err(RecordError::Incomplete),
                    "{cut}"
                );
            }
            for bit in 0..bytes.len() * 8 {
                let mut damaged = bytes.clone();
                damaged[bit / 8] ^= 1 << (bit % 8);
                Record::decode(&damaged).unwrap_err();
            }
        }
    }
}
