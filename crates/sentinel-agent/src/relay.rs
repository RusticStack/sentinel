//! The way to the agent of a Windows machine, which has no vsock. In the machine's network namespace on the host this program
//! listens on a Unix socket and speaks on it as Firecracker does for vsock: `CONNECT <port>` is answered with `OK <port>`
//! once the port of the guest took the connection.
//!
//! It only dials into the guest. The guest finds nothing here to dial.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, SocketAddrV4, TcpStream},
    os::unix::net::{UnixListener, UnixStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

/// Connections at once. An attempt has a few, and a canceler one more.
const MAX_CONNECTIONS: usize = 32;
/// How long the caller may take to say what it wants, and the guest to take a connection.
const PATIENCE: Duration = Duration::from_secs(5);
/// The longest first line.
const MAX_LINE: usize = 32;

pub(crate) fn main(mut args: impl Iterator<Item = String>) -> ! {
    let served = (|| {
        let (Some(socket), Some(guest), None) = (args.next(), args.next(), args.next()) else {
            return Err(io::Error::other("relay SOCKET ADDRESS"));
        };
        let guest: std::net::Ipv4Addr = guest.parse().map_err(io::Error::other)?;
        serve(&UnixListener::bind(socket)?, guest)
    })();
    if let Err(e) = served {
        eprintln!("sentinel: the way to the machine's agent: {e}");
    }
    std::process::exit(1)
}

fn serve(listener: &UnixListener, guest: std::net::Ipv4Addr) -> io::Result<()> {
    let open = Arc::new(AtomicUsize::new(0));
    loop {
        let (caller, _) = listener.accept()?;
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let open = Arc::clone(&open);
        thread::spawn(move || {
            // The caller sees its connection end and asks again.
            let _ = relay(caller, guest);
            open.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn relay(mut caller: UnixStream, guest: std::net::Ipv4Addr) -> io::Result<()> {
    caller.set_read_timeout(Some(PATIENCE))?;
    let port = wanted(&mut caller)?;
    caller.set_read_timeout(None)?;
    let at = SocketAddr::V4(SocketAddrV4::new(guest, port));
    let mut machine = TcpStream::connect_timeout(&at, PATIENCE)?;
    machine.set_nodelay(true)?;
    caller.write_all(format!("OK {port}\n").as_bytes())?;
    let (mut from_caller, mut to_machine) = (caller.try_clone()?, machine.try_clone()?);
    let up = thread::spawn(move || {
        let _ = io::copy(&mut from_caller, &mut to_machine);
        let _ = to_machine.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut machine, &mut caller);
    // The agent never ends one direction alone, so nobody is left to send to.
    let _ = caller.shutdown(Shutdown::Both);
    let _ = machine.shutdown(Shutdown::Both);
    let _ = up.join();
    Ok(())
}

/// The port of the first line. Byte by byte: what follows it is the agent's.
fn wanted(caller: &mut impl Read) -> io::Result<u16> {
    let mut line = Vec::with_capacity(MAX_LINE);
    let mut byte = [0];
    while line.len() < MAX_LINE {
        caller.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    str::from_utf8(&line)
        .ok()
        .and_then(|line| line.strip_prefix("CONNECT ")?.parse().ok())
        .ok_or_else(|| io::Error::other("not a request to connect"))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;

    fn relayed() -> (tempfile::TempDir, TcpListener, impl Fn() -> UnixStream) {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        thread::spawn(move || serve(&listener, Ipv4Addr::LOCALHOST));
        let guest = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        (dir, guest, move || UnixStream::connect(&socket).unwrap())
    }

    #[test]
    fn what_either_end_sends_arrives_and_the_end_of_one_is_the_end_of_both() {
        const BYTES: usize = 5 << 20;
        let (_dir, guest, dial) = relayed();
        let port = guest.local_addr().unwrap().port();
        let mut caller = dial();
        // What comes with the first line is for the agent already.
        caller
            .write_all(format!("CONNECT {port}\nhello").as_bytes())
            .unwrap();
        let mut machine = guest.accept().unwrap().0;
        let mut first = [0; 5];
        machine.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"hello");
        let mut ok = vec![0; format!("OK {port}\n").len()];
        caller.read_exact(&mut ok).unwrap();
        assert_eq!(ok, format!("OK {port}\n").as_bytes());

        let mut sender = machine.try_clone().unwrap();
        let sent = thread::spawn(move || sender.write_all(&vec![7; BYTES]).unwrap());
        let mut got = vec![0; BYTES];
        caller.read_exact(&mut got).unwrap();
        sent.join().unwrap();
        assert!(got.iter().all(|&byte| byte == 7));

        machine.shutdown(Shutdown::Both).unwrap();
        assert_eq!(caller.read(&mut first).unwrap(), 0);

        let mut caller = dial();
        writeln!(caller, "CONNECT {port}").unwrap();
        let mut machine = guest.accept().unwrap().0;
        drop(caller);
        assert_eq!(machine.read(&mut first).unwrap(), 0);
    }

    #[test]
    fn a_port_nobody_listens_on_and_a_line_that_is_none_end_the_connection() {
        let (_dir, guest, dial) = relayed();
        let port = guest.local_addr().unwrap().port();
        drop(guest);
        for line in [
            format!("CONNECT {port}\n"),
            "CONNECT 70000\n".into(),
            "GET / HTTP/1.1\n".into(),
            "x".repeat(MAX_LINE),
        ] {
            let mut caller = dial();
            caller.write_all(line.as_bytes()).unwrap();
            assert_eq!(caller.read(&mut [0; 8]).unwrap(), 0, "{line}");
        }
    }
}
