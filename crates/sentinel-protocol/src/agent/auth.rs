//! How the worker and the agent of a Windows machine know each other. The agent listens on the machine's network, where any
//! process of a job can dial it, so a connection says first who it is.
//!
//! The worker claims a machine with a key made for it, before any code of a job is in it, and only the first claim counts.
//! Every later connection proves on both sides that it knows the key, without sending it. A connection that does neither is
//! taken only while nobody has claimed the machine: that is how its image is prepared.

use std::{
    io::{self, Read, Write},
    sync::OnceLock,
};

pub type Key = [u8; 32];

const OPEN: u8 = 1;
const CLAIM: u8 = 2;
const PROVE: u8 = 3;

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

/// The agent's side of all of them; `claimed` is the machine's key once it has one.
pub fn accept(stream: &mut (impl Read + Write), claimed: &OnceLock<Key>) -> io::Result<()> {
    let mut kind = [0];
    stream.read_exact(&mut kind)?;
    match kind[0] {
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
        let agent = thread::spawn(move || accept(&mut far, &claimed).is_ok());
        let near_is = worker(&mut near).is_ok();
        drop(near);
        (near_is, agent.join().unwrap())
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
        assert!(accept(&mut asked, &claimed).is_err());
        let recorded = asked.into_inner()[33..].to_vec();
        assert_eq!(recorded.len(), 64);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        listener.accept().unwrap().0.write_all(&recorded).unwrap();
        assert!(prove(&mut near, &key).is_err());
    }
}
