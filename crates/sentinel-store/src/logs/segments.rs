//! The files that hold the records, plain while they are written and compressed once closed.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use sentinel_protocol::logs::{Record, RecordError};

use super::sidecars::body;
use crate::{Error, Result, objects::sync_dir};

const COMPRESSED_MAGIC: &[u8; 4] = b"SNLZ";
const COMPRESSED_FORMAT: u16 = 1;
const CODEC_ZSTD: u8 = 1;
/// Higher levels cost more time than they save space on build output.
const ZSTD_LEVEL: i32 = 1;

pub(super) fn seg_path(dir: &Path, seg: u32, compressed: bool) -> PathBuf {
    if compressed {
        dir.join(format!("seg-{seg:06}.z"))
    } else {
        dir.join(format!("seg-{seg:06}"))
    }
}

pub(super) fn segs(dir: &Path) -> Result<BTreeMap<u32, bool>> {
    let mut out = BTreeMap::new();
    let read = match fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
        Err(e) => return Err(e.into()),
    };
    for entry in read.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix("seg-") else {
            continue;
        };
        let (num, compressed) = match rest.strip_suffix(".z") {
            Some(num) => (num, true),
            None => (rest, false),
        };
        if let Ok(n) = num.parse::<u32>() {
            *out.entry(n).or_insert(false) |= compressed;
        }
    }
    Ok(out)
}

pub(super) struct Decoder {
    reader: Box<dyn Read>,
    buf: Vec<u8>,
    /// Where the next record starts in `buf`.
    at: usize,
    /// Bytes of whole records decoded.
    pub(super) complete: u64,
    plain: bool,
}

impl Decoder {
    pub(super) fn next(&mut self) -> Result<Option<Record>> {
        loop {
            match Record::decode(&self.buf[self.at..]) {
                Ok((record, used)) => {
                    self.at += used;
                    self.complete += used as u64;
                    return Ok(Some(record));
                }
                Err(RecordError::Invalid | RecordError::Damaged) => {
                    return if self.plain && self.rest_is_zero()? {
                        Ok(None)
                    } else {
                        Err(Error::Corrupt("log record"))
                    };
                }
                Err(RecordError::Incomplete) => {
                    let mut chunk = [0u8; 64 << 10];
                    let read = self.reader.read(&mut chunk)?;
                    if read == 0 {
                        return Ok(None);
                    }
                    self.buf.drain(..std::mem::take(&mut self.at));
                    self.buf.extend_from_slice(&chunk[..read]);
                }
            }
        }
    }

    /// Like `next`, but damage ends the segment instead of failing the read.
    pub(super) fn next_sound(&mut self) -> Result<Option<Record>> {
        use std::io::ErrorKind::{InvalidData, InvalidInput, UnexpectedEof};
        match self.next() {
            Err(Error::Corrupt(_)) => Ok(None),
            Err(Error::Io(e))
                if !self.plain
                    && matches!(e.kind(), InvalidData | InvalidInput | UnexpectedEof) =>
            {
                Ok(None)
            }
            next => next,
        }
    }

    fn rest_is_zero(&mut self) -> Result<bool> {
        if self.buf[self.at..].iter().any(|b| *b != 0) {
            return Ok(false);
        }
        let mut chunk = [0u8; 64 << 10];
        loop {
            let read = self.reader.read(&mut chunk)?;
            if read == 0 {
                return Ok(true);
            }
            if chunk[..read].iter().any(|b| *b != 0) {
                return Ok(false);
            }
        }
    }
}

pub(super) fn seg_decoder(dir: &Path, seg: u32, compressed: bool) -> Result<Decoder> {
    let mut file = File::open(seg_path(dir, seg, compressed))?;
    if !compressed {
        return Ok(Decoder {
            reader: Box::new(file),
            buf: Vec::new(),
            at: 0,
            complete: 0,
            plain: true,
        });
    }
    let mut header = [0u8; 7];
    file.read_exact(&mut header).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => Error::Corrupt("compressed log segment"),
        _ => Error::Io(e),
    })?;
    if body(&header, COMPRESSED_MAGIC, COMPRESSED_FORMAT) != Some(&[CODEC_ZSTD]) {
        return Err(Error::Corrupt("compressed log segment"));
    }
    Ok(Decoder {
        reader: Box::new(zstd::Decoder::new(file)?),
        buf: Vec::new(),
        at: 0,
        complete: 0,
        plain: false,
    })
}

/// Windows: a delete-pending plain segment fails open with PermissionDenied; read its .z twin instead.
pub(super) fn listed_seg_decoder(
    dir: &Path,
    seg: u32,
    compressed: bool,
) -> Result<Option<Decoder>> {
    use std::io::ErrorKind;
    const DELETE_PENDING: i32 = 303;
    let replaced = |e: &std::io::Error| {
        e.kind() == ErrorKind::NotFound
            || (cfg!(windows)
                && (e.kind() == ErrorKind::PermissionDenied
                    || e.raw_os_error() == Some(DELETE_PENDING)))
    };
    match seg_decoder(dir, seg, compressed) {
        Ok(decoder) => Ok(Some(decoder)),
        Err(Error::Io(e)) if !compressed && replaced(&e) => match seg_decoder(dir, seg, true) {
            Ok(decoder) => Ok(Some(decoder)),
            Err(Error::Io(z)) if z.kind() == ErrorKind::NotFound => {
                if e.kind() == ErrorKind::NotFound {
                    Ok(None)
                } else {
                    Err(Error::Io(e))
                }
            }
            Err(z) => Err(z),
        },
        Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The plain segment goes only once the compressed one is durable; where both exist the compressed one counts.
pub(super) fn compress(path: &Path) -> Result<()> {
    let tmp = path.with_extension("z.tmp");
    let done = path.with_extension("z");
    {
        let mut input = File::open(path)?;
        let mut out = File::create(&tmp)?;
        out.write_all(COMPRESSED_MAGIC)?;
        out.write_all(&COMPRESSED_FORMAT.to_le_bytes())?;
        out.write_all(&[CODEC_ZSTD])?;
        let mut encoder = zstd::Encoder::new(out, ZSTD_LEVEL)?;
        encoder.include_checksum(true)?;
        let mut chunk = [0u8; 64 << 10];
        loop {
            let read = input.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            encoder.write_all(&chunk[..read])?;
        }
        encoder.finish()?.sync_data()?;
    }
    fs::rename(&tmp, &done)?;
    if let Some(dir) = path.parent() {
        sync_dir(dir)?;
    }
    fs::remove_file(path)?;
    Ok(())
}

/// The decoder of a segment from `offset` on, `None` when there is no such segment.
pub(super) fn seg_decoder_at(dir: &Path, seg: u32, offset: u64) -> Result<Option<Decoder>> {
    if let Ok(mut file) = File::open(seg_path(dir, seg, false)) {
        file.seek(SeekFrom::Start(offset))?;
        return Ok(Some(Decoder {
            reader: Box::new(file),
            buf: Vec::new(),
            at: 0,
            complete: 0,
            plain: true,
        }));
    }
    let Some(mut decoder) = listed_seg_decoder(dir, seg, false)? else {
        return Ok(None);
    };
    std::io::copy(
        &mut (&mut decoder.reader).take(offset),
        &mut std::io::sink(),
    )?;
    Ok(Some(decoder))
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::{
        fs::OpenOptions,
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
        time::{Duration, Instant},
    };

    use sentinel_core::{AttemptId, JobId, RunId};
    use sentinel_protocol::logs::{Frame, Stream};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_DISPOSITION_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileDispositionInfo, SetFileInformationByHandle,
    };

    use super::*;
    use crate::logs::LogStore;

    fn delete_pending(path: &Path) -> File {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(path)
            .unwrap();
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: `file` is an open handle with `DELETE` access that outlives
        // the call; `info` is a live `FILE_DISPOSITION_INFO` and the size
        // passed is its own, as the `FileDispositionInfo` class requires.
        let marked = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&raw const info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        assert_ne!(marked, 0, "{}", std::io::Error::last_os_error());
        file
    }

    #[test]
    fn a_plain_segment_pending_delete_is_read_from_its_compressed_twin() {
        let temp = tempfile::tempdir().unwrap();
        let logs = LogStore::open(temp.path().join("logs")).unwrap();
        let (run, job, attempt) = (RunId::new(), JobId::new(), AttemptId::new());
        for seq in 1..=3u64 {
            let frame = Frame {
                seq,
                step: 0,
                stream: Stream::Stdout,
                bytes: format!("line {seq}\n").into_bytes(),
            };
            logs.append(run, job, attempt, &frame).unwrap();
        }
        logs.finish(run, job, attempt, 3, &[]).unwrap();
        let dir = logs.attempt_dir(run, job, attempt);
        let (plain, twin) = (seg_path(&dir, 0, false), seg_path(&dir, 0, true));
        let deadline = Instant::now() + Duration::from_secs(30);
        while !twin.exists() || plain.exists() {
            assert!(Instant::now() < deadline, "seg-000000 never compressed");
            std::thread::sleep(Duration::from_millis(25));
        }

        let pending = delete_pending(&plain);
        assert!(
            fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .any(|e| e.path() == plain),
            "a delete-pending file stays listed"
        );
        let refused = File::open(&plain).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);

        let mut decoder = listed_seg_decoder(&dir, 0, false)
            .unwrap()
            .expect("the twin is read");
        let mut read = Vec::new();
        while let Some(record) = decoder.next().unwrap() {
            if let Record::Frame(frame) = record {
                read.push((frame.seq, String::from_utf8(frame.bytes).unwrap()));
            }
        }
        assert_eq!(
            read,
            (1..=3u64)
                .map(|seq| (seq, format!("line {seq}\n")))
                .collect::<Vec<_>>()
        );

        fs::remove_file(&twin).unwrap();
        match listed_seg_decoder(&dir, 0, false) {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            Ok(found) => panic!(
                "a refused segment without a twin read as {:?}",
                found.is_some()
            ),
            Err(e) => panic!("unexpected {e:?}"),
        }
        drop(pending);
        assert!(!plain.exists());
    }
}
