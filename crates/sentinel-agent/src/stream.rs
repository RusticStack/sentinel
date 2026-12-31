//! What the agents of the machines share: files as streams of frames, and the changes of a tree.

use std::{
    collections::HashMap,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};

use sentinel_protocol::{
    agent::{self, Reply, Request},
    archive,
};

use crate::touched;

/// The worker's end of a connection.
pub(crate) type Connection = cfg_select! {
    windows => { std::net::TcpStream }
    _ => { std::fs::File }
};
pub(crate) type Writer = Arc<Mutex<Connection>>;

pub(crate) fn send(writer: &Writer, reply: &Reply) -> io::Result<()> {
    let mut w = writer
        .lock()
        .map_err(|_| io::Error::other("writer poisoned"))?;
    agent::write(&mut *w, reply)
}

/// Reads `Data` frames as one byte stream until `End`.
pub(crate) struct DataIn<'a, R: Read> {
    reader: &'a mut R,
    buf: Vec<u8>,
    pos: usize,
    ended: bool,
}

impl<R: Read> Read for DataIn<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.buf.len() {
            if self.ended {
                return Ok(0);
            }
            match agent::read::<Request>(self.reader)? {
                Some(Request::Data(bytes)) => {
                    self.buf = bytes;
                    self.pos = 0;
                }
                Some(Request::End) => self.ended = true,
                other => return Err(io::Error::other(format!("expected Data, got {other:?}"))),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl<R: Read> DataIn<'_, R> {
    /// Consumes what the archive left unread, through `End`, so the stream stays in step.
    fn finish(&mut self) -> io::Result<()> {
        let mut sink = [0u8; 8192];
        while self.read(&mut sink)? > 0 {}
        Ok(())
    }
}

/// Unpacks what follows into the place given, read to its end even without one: the rest would pass for requests.
pub(crate) fn put(reader: &mut impl Read, root: io::Result<PathBuf>) -> io::Result<()> {
    let mut data = DataIn {
        reader,
        buf: Vec::new(),
        pos: 0,
        ended: false,
    };
    let result = root.and_then(|root| {
        if !root.is_absolute() {
            return Err(io::Error::other("root must be absolute"));
        }
        archive::unpack(&mut data, &root)
    });
    data.finish()?;
    result
}

/// Writes a byte stream as `Data` frames of at most [`agent::CHUNK`].
pub(crate) struct DataOut<'a> {
    writer: &'a Writer,
    buf: Vec<u8>,
}

impl Write for DataOut<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let room = agent::CHUNK - self.buf.len();
        let n = bytes.len().min(room);
        self.buf.extend_from_slice(&bytes[..n]);
        if self.buf.len() == agent::CHUNK {
            self.flush()?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            send(self.writer, &Reply::Data(std::mem::take(&mut self.buf)))?;
        }
        Ok(())
    }
}

/// Answers with the stream `write` makes from what was noted of `root`.
pub(crate) fn tell(
    writer: &Writer,
    noted: &HashMap<String, touched::Noted>,
    root: &str,
    write: impl FnOnce(&touched::Noted, &mut DataOut<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut out = DataOut {
        writer,
        buf: Vec::with_capacity(agent::CHUNK),
    };
    let told = match noted.get(root) {
        Some(before) => write(before, &mut out).and_then(|()| out.flush()),
        None => Err(io::Error::other("nothing was noted")),
    };
    let reply = match told {
        Ok(()) => Reply::End,
        Err(e) => Reply::Failed {
            message: format!("changes of {root}: {e}"),
        },
    };
    send(writer, &reply)
}

pub(crate) fn get(writer: &Writer, root: &Path, paths: &[String], links: bool) -> io::Result<()> {
    let mut out = DataOut {
        writer,
        buf: Vec::with_capacity(agent::CHUNK),
    };
    {
        let mut packer = archive::Packer::new(&mut out);
        if links {
            packer = packer.keep_links();
        }
        for rel in paths {
            let rel = Path::new(rel.trim_start_matches('/'));
            // On Windows a drive and a leading backslash leave the root as well.
            if !rel
                .components()
                .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
            {
                return Err(io::Error::other(format!(
                    "{}: escapes the root",
                    rel.display()
                )));
            }
            let rel = standing_at(root, rel);
            let full = root.join(&rel);
            if std::fs::symlink_metadata(&full).is_ok() {
                packer.append_all(&rel, &full)?;
            }
        }
        packer.finish()?;
    }
    out.flush()?;
    send(writer, &Reply::End)
}

/// `rel`, or the part of it that ends at the first link or file on the way: the job may have put one there, and the
/// worker has to see that instead of what lies behind it.
pub(crate) fn standing_at(root: &Path, rel: &Path) -> PathBuf {
    let mut at = PathBuf::new();
    for part in rel.components() {
        at.push(part);
        if std::fs::symlink_metadata(root.join(&at)).is_ok_and(|meta| !meta.is_dir()) {
            break;
        }
    }
    at
}
