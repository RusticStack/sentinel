//! The protocol between the worker and the agent that is the first process of a sandbox.
//!
//! In a container the agent inherits one end of a socket pair, [`Request::Exec`] is the only request, and the frame
//! brings the step's standard input, output and error as descriptors, so there are no output frames.
//!
//! In a microVM it serves several connections at once: the attempt's, and a canceler's that only signals.
//!
//! Every frame is a little-endian `u32` body length followed by a postcard body;
//! bodies are bounded by [`MAX_FRAME`]. The worker sends [`Request`]s, the agent answers with [`Reply`]s.
//! While a command runs the agent keeps reading requests, so [`Request::Signal`] reaches it mid-step, and
//! output frames for that command interleave with the replies to other requests.

#[cfg(feature = "agent-auth")]
pub mod auth;

use std::ffi::{OsStr, OsString};

use serde::{Deserialize, Serialize};

/// Bumped on any change to these types; the agent states its own in [`Reply::Ready`].
pub const VERSION: u16 = 6;

/// The word on the guest's kernel command line that says its third drive has a Docker engine, which the agent starts.
pub const ENGINE_ARG: &str = "sentinel.engine";

/// Guest paths, relative to the job root, where a step's secret files and environment file are delivered. The
/// agent mounts a tmpfs on each at boot, so secret bytes never reach the guest's disk, and
/// [`Request::Wipe`] empties them after the step.
pub const SECRET_MOUNTS: [&str; 2] = ["/run/sentinel-secrets", "/run/sentinel-env"];

/// What every sandbox calls itself, and its whole `/etc/hosts`: the machine's own file names that machine and whatever
/// else its operator wrote there.
pub const HOST_NAME: &str = "sentinel";
pub const HOSTS: &str =
    "127.0.0.1\tlocalhost sentinel\n::1\tlocalhost ip6-localhost ip6-loopback\n";

/// Where a container finds the agent.
pub const CONTAINER_PATH: &str = "/run/sentinel-agent";

/// The descriptor on which the agent of a container finds its end of the socket pair.
pub const CONTAINER_SOCKET: i32 = 3;

/// What the agent of a container is started with. One of another version ends at once.
pub fn container_args() -> [String; 2] {
    ["container".to_owned(), VERSION.to_string()]
}

/// The first argument of an agent that is the host's way to the agent of a Windows machine; the socket to listen on and the
/// machine's address follow.
pub const RELAY_ARG: &str = "relay";

/// The port the agent listens on, of vsock in a Linux guest and of TCP in a Windows one.
pub const PORT: u32 = 1024;

/// Upper bound of one frame body; `Data` and `Output` chunks stay well below it.
pub const MAX_FRAME: usize = 1 << 20;

/// The account that runs the agent on Windows.
pub const SYSTEM: &str = "SYSTEM";

/// Bytes of a data or output chunk.
pub const CHUNK: usize = 256 << 10;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// First frame on a connection.
    Hello {
        version: u16,
    },
    /// A tar stream follows as `Data` frames ended by `End`; the agent unpacks it under `root`, an absolute
    /// guest path it creates, and answers `Done` or `Failed`.
    Put {
        root: String,
    },
    Data(#[serde(with = "crate::bytes")] Vec<u8>),
    End,
    /// Packs `paths` (relative to `root`; missing ones are skipped) into a tar stream sent back as `Data`
    /// frames ended by `End`, or `Failed`.
    ///
    /// With `links`, a file with several names comes once and as links to it.
    Get {
        root: String,
        paths: Vec<String>,
        links: bool,
    },
    /// Starts a command in its own process group; its output comes as `Output` and its end as `Exited`.
    Exec(Exec),
    /// Signals a running command's process group.
    Signal {
        id: u32,
        signal: i32,
    },
    /// Signals every process except the agent: a cancel's polite stop, then its forced one. Answers `Done`.
    SignalAll {
        signal: i32,
    },
    /// Answers `Done` once the guest's Docker engine answers, at once in a guest without one, or `Failed`.
    Engine,
    /// Kills every process except the agent: what earlier steps left running. Answers `Done` once they are gone.
    KillStrays,
    /// Answers `OomKills` with the guest kernel's OOM-kill count.
    OomKills,
    /// Syncs file systems and powers the guest off; the stream ends.
    Shutdown,
    /// First request to a guest restored from a snapshot: the restored guest knows neither the time that
    /// passed nor that it is not the only copy of the snapshot. The agent credits `entropy` to the kernel's
    /// random pool (bytes the worker drew fresh for this attempt, so no two restores share a random stream),
    /// sets the wall clock to `realtime_ns` nanoseconds since the Unix epoch and answers `Done`. Windows takes no
    /// entropy: there the agent waits until the system has renewed its own, and answers `Failed` when it does not.
    Resume {
        #[serde(with = "crate::bytes")]
        entropy: Vec<u8>,
        realtime_ns: u64,
    },
    /// Removes everything inside each of `dirs` (absolute guest paths under the job root; the directory itself
    /// stays, it may be a mount point; a missing one is skipped) and answers `Done`, or `Failed` for a path
    /// outside the job root.
    Wipe {
        dirs: Vec<String>,
    },
    /// Waits until no command started by `Exec` is running, for at most `timeout_ms`, and answers `Idle`
    /// with whether that happened: what a cancel asks after its polite signal, to tell a step that stopped
    /// by itself from one that needs the forced stop.
    WaitIdle {
        timeout_ms: u32,
    },
    /// Caps the memory the steps share at `bytes` (a memory cgroup the agent keeps its own processes out of),
    /// so a step that outgrows its reservation is OOM-killed instead of starving the agent. Answers `Done`, or
    /// `Failed` when the guest kernel has no memory cgroups.
    MemoryLimit {
        bytes: u64,
    },
    /// Notes how everything below `root`, an absolute guest path, looks now, so that `Touched` can tell what was written
    /// since. Answers `Done` or `Failed`. Before the first step: a change that came earlier is not seen.
    Note {
        root: String,
    },
    /// Sends back, as `Data` frames ended by `End`, the path below `root` of everything noted there that has been written,
    /// replaced or removed since, each ended by a NUL byte; that of `root` itself is empty. `Failed` when nothing was noted.
    Touched {
        root: String,
    },
    /// Packs what changed below `root` since it was noted, as `Data` frames ended by `End`: the upper layer that an overlay
    /// over the noted tree would have (`archive::unpack_layer`). `Failed` when nothing was noted.
    Changes {
        root: String,
    },
    /// Shows the caches on the guest's last drive, which has `sectors` once the worker has put it in place: its directory
    /// `i` at `paths[i]`, an absolute guest path, below what the job writes there, and with `workspace` its directory
    /// `workspace` below the workspace, before anything is put there. Answers `Done` or `Failed`.
    Caches {
        sectors: u64,
        paths: Vec<String>,
        workspace: bool,
    },
    /// Nobody wants the disk of this Windows machine once it has ended, so Windows need not wait until something is on it.
    /// Answers `Done` or `Failed`.
    Disposable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exec {
    pub id: u32,
    pub argv: Vec<String>,
    /// The later one of a name wins. In a microVM this is the whole environment; a container's agent has the image's
    /// already and adds these.
    pub env: Vec<(String, String)>,
    /// Absolute path in the sandbox.
    pub workdir: String,
    /// The command's root in a microVM: the job image's file system, entered with `chroot`.
    pub root: String,
    /// The image's `USER` in a microVM (`name`, `uid`, `name:group` or `uid:gid`); empty runs the step as root. On
    /// Windows [`SYSTEM`], for what the worker itself does to an image, or empty for a step.
    pub user: String,
    /// Only the agent knows what `PATH` is without them: it may be the image's or that of a Windows user.
    pub tools: Tools,
}

/// The directories that steps added to the `PATH` of the steps after them, the first to be searched first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tools {
    pub dirs: Vec<String>,
    /// Behind what `PATH` has: a tool is found there, and takes the place of no program.
    pub last: bool,
}

/// Where a Linux program is looked for without a `PATH`.
pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

impl Tools {
    /// The `PATH` of a step that has `path` without them; `None` when nothing was added to it.
    pub fn onto(&self, path: Option<&OsStr>) -> Option<OsString> {
        if self.dirs.is_empty() {
            return None;
        }
        let (separator, default) = if cfg!(windows) {
            (";", "")
        } else {
            (":", DEFAULT_PATH)
        };
        let path = path.unwrap_or(default.as_ref());
        let tools = self.dirs.join(separator);
        // An empty entry would be the working directory.
        Some(if path.is_empty() {
            tools.into()
        } else {
            let (first, then) = if self.last {
                (path, tools.as_ref())
            } else {
                (tools.as_ref(), path)
            };
            let mut all = first.to_owned();
            all.push(separator);
            all.push(then);
            all
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Ready {
        version: u16,
        kernel: String,
    },
    Done,
    Failed {
        message: String,
    },
    Data(#[serde(with = "crate::bytes")] Vec<u8>),
    End,
    Output {
        id: u32,
        stream: Stream,
        #[serde(with = "crate::bytes")]
        bytes: Vec<u8>,
    },
    /// `code` for a normal exit, `signal` when a signal ended it.
    Exited {
        id: u32,
        code: Option<i32>,
        signal: Option<i32>,
    },
    OomKills(u64),
    /// The answer to `WaitIdle`: whether the commands had ended when it returned.
    Idle(bool),
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    TooLarge(usize),
    Decode,
    Encode,
}

/// The frame bytes for `message`: length prefix and body.
pub fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>, FrameError> {
    let mut out = postcard::to_extend(message, vec![0; 4]).map_err(|_| FrameError::Encode)?;
    let len = out.len() - 4;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    out[..4].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(out)
}

/// The body length a prefix announces, refused above [`MAX_FRAME`] before any body is read.
pub fn body_len(prefix: [u8; 4]) -> Result<usize, FrameError> {
    let len = u32::from_le_bytes(prefix) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    Ok(len)
}

pub fn decode<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, FrameError> {
    match postcard::take_from_bytes(body) {
        Ok((value, [])) => Ok(value),
        _ => Err(FrameError::Decode),
    }
}

/// Reads one frame from a blocking reader; `Ok(None)` at a clean end of stream.
pub fn read<T: for<'de> Deserialize<'de>>(
    reader: &mut impl std::io::Read,
) -> std::io::Result<Option<T>> {
    let mut prefix = [0u8; 4];
    match reader.read_exact(&mut prefix) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = body_len(prefix).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    decode(&body)
        .map(Some)
        .map_err(|e| std::io::Error::other(format!("{e:?}")))
}

pub fn write<T: Serialize>(writer: &mut impl std::io::Write, message: &T) -> std::io::Result<()> {
    let frame = encode(message).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
    writer.write_all(&frame)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn frames_round_trip_and_oversized_bodies_are_refused() {
        let exec = Request::Exec(Exec {
            id: 7,
            argv: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
            env: vec![("HOME".into(), "/root".into())],
            workdir: "/workspace".into(),
            root: "/job".into(),
            user: "65534:65534".into(),
            tools: Tools {
                dirs: vec!["/opt/tool/bin".into()],
                last: true,
            },
        });
        let frame = encode(&exec).unwrap();
        let len = body_len(frame[..4].try_into().unwrap()).unwrap();
        assert_eq!(len, frame.len() - 4);
        assert_eq!(decode::<Request>(&frame[4..]).unwrap(), exec);
        assert_eq!(
            decode::<Request>(&frame[4..frame.len() - 1]),
            Err(FrameError::Decode)
        );
        let too_big = ((MAX_FRAME + 1) as u32).to_le_bytes();
        assert_eq!(body_len(too_big), Err(FrameError::TooLarge(MAX_FRAME + 1)));
        assert_matches!(
            encode(&Reply::Data(vec![0; MAX_FRAME])),
            Err(FrameError::TooLarge(_))
        );
        let chunk = encode(&Reply::Data(vec![0; CHUNK])).unwrap();
        assert!(chunk.len() <= MAX_FRAME + 4);
    }

    #[test]
    fn added_directories_go_before_path_or_behind_it_and_never_add_the_working_directory() {
        let separator = if cfg!(windows) { ";" } else { ":" };
        let joined = |parts: &[&str]| Some(OsString::from(parts.join(separator)));
        let mut tools = Tools::default();
        assert_eq!(tools.onto(Some("/bin".as_ref())), None);
        tools.dirs = vec!["/b".into(), "/a".into()];
        assert_eq!(
            tools.onto(Some("/bin".as_ref())),
            joined(&["/b", "/a", "/bin"])
        );
        assert_eq!(tools.onto(Some("".as_ref())), joined(&["/b", "/a"]));
        tools.last = true;
        assert_eq!(
            tools.onto(Some("/bin".as_ref())),
            joined(&["/bin", "/b", "/a"])
        );
        if !cfg!(windows) {
            assert_eq!(tools.onto(None), joined(&[DEFAULT_PATH, "/b", "/a"]));
        }
    }

    #[test]
    fn a_resume_request_carries_its_entropy_and_clock() {
        let resume = Request::Resume {
            entropy: vec![7; 64],
            realtime_ns: 1_790_000_000_123_456_789,
        };
        let frame = encode(&resume).unwrap();
        assert_eq!(decode::<Request>(&frame[4..]).unwrap(), resume);
    }

    #[test]
    fn a_wipe_request_names_the_directories_to_empty() {
        let wipe = Request::Wipe {
            dirs: SECRET_MOUNTS.iter().map(|d| format!("/job{d}")).collect(),
        };
        let frame = encode(&wipe).unwrap();
        assert_eq!(decode::<Request>(&frame[4..]).unwrap(), wipe);
        assert!(SECRET_MOUNTS.iter().all(|d| d.starts_with("/run/")));
    }

    #[test]
    fn a_memory_limit_round_trips() {
        let limit = Request::MemoryLimit { bytes: 128 << 20 };
        let frame = encode(&limit).unwrap();
        assert_eq!(decode::<Request>(&frame[4..]).unwrap(), limit);
    }

    #[test]
    fn a_wait_for_idle_and_its_answer_round_trip() {
        let wait = Request::WaitIdle { timeout_ms: 2_000 };
        let frame = encode(&wait).unwrap();
        assert_eq!(decode::<Request>(&frame[4..]).unwrap(), wait);
        for idle in [true, false] {
            let frame = encode(&Reply::Idle(idle)).unwrap();
            assert_eq!(decode::<Reply>(&frame[4..]).unwrap(), Reply::Idle(idle));
        }
    }

    #[test]
    fn a_stream_of_frames_reads_back_and_ends_cleanly() {
        let mut buf = Vec::new();
        for r in [Reply::Done, Reply::OomKills(3), Reply::End] {
            write(&mut buf, &r).unwrap();
        }
        let mut cursor = std::io::Cursor::new(buf);
        assert_eq!(read::<Reply>(&mut cursor).unwrap(), Some(Reply::Done));
        assert_eq!(
            read::<Reply>(&mut cursor).unwrap(),
            Some(Reply::OomKills(3))
        );
        assert_eq!(read::<Reply>(&mut cursor).unwrap(), Some(Reply::End));
        assert_eq!(read::<Reply>(&mut cursor).unwrap(), None);
    }
}
