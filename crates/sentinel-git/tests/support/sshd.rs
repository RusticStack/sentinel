//! `sshd` as distributions set it up: it does not accept `GIT_PROTOCOL`.

use std::{
    fs,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

pub struct Sshd {
    child: Child,
    /// Everything below it is served to the account that runs the test, and removed in the end.
    pub root: PathBuf,
    /// Without the path.
    pub address: String,
    pub trust: String,
    pub private_key: String,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn keygen(path: &Path) -> String {
    let status = Command::new("ssh-keygen")
        .args(["-q", "-N", "", "-t", "ed25519", "-f"])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
    fs::read_to_string(path.with_extension("pub")).unwrap()
}

/// `forced`, a program below the root, runs instead of what a client asks for.
pub fn serve(forced: Option<&str>) -> Sshd {
    let sshd = std::env::var("SENTINEL_TEST_SSHD").unwrap_or_else(|_| "/usr/sbin/sshd".to_owned());
    // The source policy refuses hidden directories, which the usual temporary ones are.
    let root = PathBuf::from(format!("/tmp/sentinel-sshd-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    let id = Command::new("id").arg("-un").output().unwrap().stdout;
    let user = String::from_utf8(id).unwrap().trim().to_owned();
    let (host, client, authorized) = (root.join("host"), root.join("client"), root.join("allowed"));
    let trust = format!("127.0.0.1 {}", keygen(&host));
    let options = forced.map_or_else(String::new, |program| {
        format!("command=\"{}\" ", root.join(program).display())
    });
    fs::write(&authorized, options + &keygen(&client)).unwrap();
    let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let config = root.join("sshd_config");
    fs::write(
        &config,
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile none\nUsePAM no\n\
             StrictModes no\nPasswordAuthentication no\nAuthorizedKeysFile {}\n",
            host.display(),
            authorized.display()
        ),
    )
    .unwrap();
    let child = Command::new(sshd)
        .args(["-D", "-e", "-f"])
        .arg(&config)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let server = Sshd {
        child,
        address: format!("ssh://{user}@127.0.0.1:{port}"),
        trust,
        private_key: fs::read_to_string(&client).unwrap(),
        root,
    };
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return server;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("sshd does not listen");
}
