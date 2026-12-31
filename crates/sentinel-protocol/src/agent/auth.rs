//! How the worker and the agent of a Windows machine know each other. The agent listens on the machine's network, where any
//! process of a job can dial it, so a connection says first who it is.
//!
//! The worker claims a machine with a key made for it, before any code of a job is in it, and only the first claim counts.
//! Every later connection proves on both sides that it knows the key, without sending it. A connection that does neither is
//! taken only while nobody has claimed the machine: that is how its image is prepared.
//!
//! An image outlives many versions of the worker, so before the claim the worker can also hand over the agent that fits it.
//! Agents in images that exist speak these messages: they never change, unlike those that follow them.

use std::{
    io::{self, Read, Write},
    sync::OnceLock,
};

pub type Key = [u8; 32];

const OPEN: u8 = 1;
const CLAIM: u8 = 2;
const PROVE: u8 = 3;
const RENEW: u8 = 4;

/// What the agent answers to [`RENEW`], and once it has the program.
const OTHER: u8 = 0;
const SAME: u8 = 1;
const TAKEN: u8 = 2;

/// Bound of an agent program.
const MAX_PROGRAM: u32 = 64 << 20;

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// 32 bytes nobody can guess: a new key, or the number one end contributes to a proof.
pub fn random() -> io::Result<Key> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

/// What `who` can say of the two numbers only with the key.
fn proof(key: &Key, who: &[u8], worker: &Key, agent: &Key) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(worker).update(agent).update(who);
    hasher.finalize()
}

fn read(stream: &mut impl Read) -> io::Result<Key> {
    let mut bytes = [0; 32];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// The worker's side of a connection to a machine that nobody has claimed.
pub fn open(stream: &mut impl Write) -> io::Result<()> {
    stream.write_all(&[OPEN])
}

/// The worker's side of the first connection to the machine of an attempt.
pub fn claim(stream: &mut (impl Read + Write), key: &Key) -> io::Result<()> {
    let mut message = [CLAIM; 33];
    message[1..].copy_from_slice(key);
    stream.write_all(&message)?;
    // Comparing two hashes takes the same time wherever they differ.
    if proof(key, b"claimed", key, key) != read(stream)? {
        return Err(refused("the agent did not take the key"));
    }
    Ok(())
}

/// The worker's side of every other connection to it.
pub fn prove(stream: &mut (impl Read + Write), key: &Key) -> io::Result<()> {
    let worker = random()?;
    let mut message = [PROVE; 33];
    message[1..].copy_from_slice(&worker);
    stream.write_all(&message)?;
    let agent = read(stream)?;
    if proof(key, b"agent", &worker, &agent) != read(stream)? {
        return Err(refused("the agent does not know the key"));
    }
    stream.write_all(proof(key, b"worker", &worker, &agent).as_bytes())
}

/// Asks the agent of a machine that nobody has claimed whether it is `program`. If so the same connection goes on with one
/// of the ways above, if not with [`give`].
pub fn is(stream: &mut (impl Read + Write), program: &blake3::Hash) -> io::Result<bool> {
    let mut message = [RENEW; 33];
    message[1..].copy_from_slice(program.as_bytes());
    stream.write_all(&message)?;
    let mut answer = [0];
    stream.read_exact(&mut answer)?;
    match answer[0] {
        SAME => Ok(true),
        OTHER => Ok(false),
        _ => Err(refused("not the agent")),
    }
}

/// Hands over the program that [`is`] asked for. The connection ends with it.
pub fn give(stream: &mut (impl Read + Write), program: &[u8]) -> io::Result<()> {
    let bytes = u32::try_from(program.len()).map_err(io::Error::other)?;
    stream.write_all(&bytes.to_le_bytes())?;
    stream.write_all(program)?;
    let mut answer = [0];
    stream.read_exact(&mut answer)?;
    match answer[0] {
        TAKEN => Ok(()),
        _ => Err(refused("the agent did not take the program")),
    }
}

/// The agent's last word to who gave it a program, once that is ready to start.
pub fn taken(stream: &mut impl Write) -> io::Result<()> {
    stream.write_all(&[TAKEN])
}

/// The program an agent runs.
pub struct Program {
    pub hash: blake3::Hash,
    /// Whether it can still be exchanged. One that was handed over is the last.
    pub renewable: bool,
}

/// What a connection turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum Entered {
    Worker,
    /// The program that runs from now on in place of this one; [`taken`] is still to be said.
    Newer(Vec<u8>),
}

/// The agent's side of all of them; `claimed` is the machine's key once it has one.
pub fn accept(
    stream: &mut (impl Read + Write),
    claimed: &OnceLock<Key>,
    own: &Program,
) -> io::Result<Entered> {
    let mut kind = [0];
    stream.read_exact(&mut kind)?;
    if kind[0] == RENEW {
        // From the claim on, code of a job may be what asks.
        if claimed.get().is_some() {
            return Err(refused("the machine is claimed already"));
        }
        let wanted = blake3::Hash::from_bytes(read(stream)?);
        if wanted != own.hash {
            if !own.renewable {
                return Err(refused("this agent was handed over already"));
            }
            stream.write_all(&[OTHER])?;
            return receive(stream, &wanted).map(Entered::Newer);
        }
        stream.write_all(&[SAME])?;
        stream.read_exact(&mut kind)?;
    }
    enter(kind[0], stream, claimed).map(|()| Entered::Worker)
}

fn receive(stream: &mut impl Read, wanted: &blake3::Hash) -> io::Result<Vec<u8>> {
    let mut bytes = [0; 4];
    stream.read_exact(&mut bytes)?;
    let bytes = u32::from_le_bytes(bytes);
    if bytes > MAX_PROGRAM {
        return Err(refused("no agent is that large"));
    }
    let mut program = Vec::new();
    stream.take(bytes.into()).read_to_end(&mut program)?;
    if blake3::hash(&program) != *wanted {
        return Err(refused("the program did not arrive whole"));
    }
    Ok(program)
}

fn enter(kind: u8, stream: &mut (impl Read + Write), claimed: &OnceLock<Key>) -> io::Result<()> {
    match kind {
        OPEN if claimed.get().is_none() => Ok(()),
        CLAIM => {
            let key = read(stream)?;
            claimed
                .set(key)
                .map_err(|_| refused("the machine is claimed already"))?;
            stream.write_all(proof(&key, b"claimed", &key, &key).as_bytes())
        }
        PROVE => {
            let key = claimed
                .get()
                .ok_or_else(|| refused("nobody has claimed the machine"))?;
            let (worker, agent) = (read(stream)?, random()?);
            let mut message = [0; 64];
            message[..32].copy_from_slice(&agent);
            message[32..].copy_from_slice(proof(key, b"agent", &worker, &agent).as_bytes());
            stream.write_all(&message)?;
            if proof(key, b"worker", &worker, &agent) != read(stream)? {
                return Err(refused("the caller does not know the key"));
            }
            Ok(())
        }
        _ => Err(refused("not the worker")),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{TcpListener, TcpStream},
        sync::Arc,
        thread,
    };

    use super::*;

    /// What both ends made of one connection.
    fn meet(
        claimed: &Arc<OnceLock<Key>>,
        worker: impl FnOnce(&mut TcpStream) -> io::Result<()>,
    ) -> (bool, bool) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut far = listener.accept().unwrap().0;
        let claimed = Arc::clone(claimed);
        let agent = thread::spawn(move || accept(&mut far, &claimed, &own(b"own", true)).is_ok());
        let near_is = worker(&mut near).is_ok();
        drop(near);
        (near_is, agent.join().unwrap())
    }

    fn own(program: &[u8], renewable: bool) -> Program {
        let hash = blake3::hash(program);
        Program { hash, renewable }
    }

    /// What the agent `own` makes of a worker that wants `program` and sends the first `sent` bytes of it.
    fn renewed(
        claimed: &OnceLock<Key>,
        own: &Program,
        program: &[u8],
        sent: usize,
    ) -> io::Result<Entered> {
        let mut said = [&[RENEW][..], blake3::hash(program).as_bytes()].concat();
        said.extend((program.len() as u32).to_le_bytes());
        said.extend(&program[..sent]);
        /// Answers go nowhere.
        struct Said(io::Cursor<Vec<u8>>);
        impl Read for Said {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.0.read(out)
            }
        }
        impl Write for Said {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        accept(&mut Said(io::Cursor::new(said)), claimed, own)
    }

    #[test]
    fn an_agent_is_exchanged_once_whole_and_only_before_the_claim() {
        let (open, newer) = (OnceLock::new(), vec![3; 100_000]);
        let image = own(b"own", true);
        assert_eq!(
            renewed(&open, &image, &newer, newer.len()).unwrap(),
            Entered::Newer(newer.clone())
        );
        assert!(renewed(&open, &image, &newer, newer.len() - 1).is_err());
        assert!(renewed(&open, &image, &newer, 0).is_err());
        assert!(renewed(&open, &own(b"own", false), &newer, newer.len()).is_err());
        assert!(renewed(&OnceLock::from([7; 32]), &image, &newer, newer.len()).is_err());

        let claimed = Arc::default();
        let key = [7; 32];
        let fits = |s: &mut TcpStream| {
            assert!(is(s, &blake3::hash(b"own"))?);
            claim(s, &key)
        };
        assert_eq!(meet(&claimed, fits), (true, true));
    }

    #[test]
    fn only_who_has_the_key_of_the_first_claim_gets_in() {
        let claimed = Arc::default();
        let (key, other) = ([7; 32], [8; 32]);
        assert_eq!(meet(&claimed, |s| prove(s, &key)), (false, false));
        assert_eq!(meet(&claimed, open), (true, true));
        assert_eq!(meet(&claimed, |s| claim(s, &key)), (true, true));

        assert_eq!(meet(&claimed, |s| prove(s, &key)), (true, true));
        assert_eq!(meet(&claimed, |s| prove(s, &other)), (false, false));
        assert_eq!(meet(&claimed, |s| claim(s, &other)), (false, false));
        assert_eq!(meet(&claimed, |s| claim(s, &key)), (false, false));
        assert!(!meet(&claimed, open).1);
        assert!(!meet(&claimed, |s| s.write_all(&[0; 200])).1);
        assert_eq!(meet(&claimed, |s| prove(s, &key)), (true, true));
    }

    /// A process of the job that sits on the port says what an earlier agent said.
    #[test]
    fn a_repeated_answer_proves_nothing() {
        let (key, claimed) = ([7; 32], OnceLock::from([7; 32]));
        let mut asked = io::Cursor::new([&[PROVE][..], &[1; 32]].concat());
        assert!(accept(&mut asked, &claimed, &own(b"own", true)).is_err());
        let recorded = asked.into_inner()[33..].to_vec();
        assert_eq!(recorded.len(), 64);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        listener.accept().unwrap().0.write_all(&recorded).unwrap();
        assert!(prove(&mut near, &key).is_err());
    }
}
