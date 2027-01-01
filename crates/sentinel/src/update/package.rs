//! From a release's package to the program in it: fetched, checked against its digest, unpacked, and run.

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    mem::DropGuard,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use sentinel_protocol::update::shortened;

use super::manifest::MAX_ARCHIVE_BYTES;
use crate::host::{Failure, Result, at};

/// A directory of its own under `/var/tmp`, which unlike `/tmp` is seldom mounted `noexec`.
pub fn stage(name: &str) -> Result<DropGuard<PathBuf, impl FnOnce(PathBuf) + use<>>> {
    let path = PathBuf::from(format!("/var/tmp/{name}.{}", uuid::Uuid::new_v4()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(at("create", &path))?;
    Ok(DropGuard::new(path, |path| drop(fs::remove_dir_all(path))))
}

/// An address that anybody on the way could change what comes from is taken only where the caller says so, and so is being
/// sent on to another one.
pub fn agent(plain: bool, redirects: u32) -> ureq::Agent {
    ureq::Agent::new_with_config(
        sentinel::client::agent_config()
            .https_only(!plain)
            .max_redirects(redirects)
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_global(Some(Duration::from_secs(1800)))
            .build(),
    )
}

/// Downloads `url`, which has this digest and, if it is known, this size.
pub fn download(
    agent: &ureq::Agent,
    url: &str,
    sha256: &str,
    bytes: Option<u64>,
    to: &Path,
) -> Result<()> {
    let failed = |why: String| Failure::failed(format!("cannot download {url}: {why}"));
    let mut response = agent
        .get(url)
        .call()
        .map_err(|error| failed(error.to_string()))?;
    let limit = bytes.unwrap_or(MAX_ARCHIVE_BYTES);
    let mut body = response.body_mut().as_reader().take(limit + 1);
    let mut file = fs::File::create(to).map_err(at("create", to))?;
    let mut digest = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = vec![0u8; 256 << 10];
    let mut size = 0;
    loop {
        let n = body
            .read(&mut buf)
            .map_err(|error| failed(error.to_string()))?;
        if n == 0 {
            break;
        }
        size += n as u64;
        digest.update(&buf[..n]);
        file.write_all(&buf[..n]).map_err(at("write", to))?;
    }
    if size > limit || bytes.is_some_and(|bytes| size != bytes) {
        return Err(failed(format!("it is not {limit} bytes long")));
    }
    let found = hex(digest.finish().as_ref());
    if found != sha256 {
        // Without the digest of what came: whoever reads this may have no business knowing what is at an address.
        return Err(failed("it does not match the published digest".to_owned()));
    }
    Ok(())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Unpacks a package into the directory it lies in.
pub fn unpack(file: &Path, stage: &Path) -> Result<()> {
    let unpacked = Command::new("tar")
        .args(["--strip-components=1", "--no-same-owner", "-xzf"])
        .arg(file)
        .arg("-C")
        .arg(stage)
        .status();
    if unpacked.is_ok_and(|status| status.success()) {
        // It is as large as what was in it, and a machine may have room for both only once.
        let _ = fs::remove_file(file);
        return Ok(());
    }
    Err(Failure::failed("the downloaded package cannot be unpacked"))
}

/// Runs the unpacked program, which knows its own way onto this machine, and repeats what it says. Returns the end of
/// that too, for those who are not there to read it.
pub fn run(stage: &Path, args: &[&str]) -> (Result<()>, String) {
    let mut said = String::new();
    let outcome = (|| {
        let failed = |error: io::Error| {
            Failure::failed(format!("the downloaded program does not run: {error}"))
        };
        let (reader, writer) = io::pipe().map_err(failed)?;
        let mut command = Command::new(stage.join("bin/sentinel"));
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(writer.try_clone().map_err(failed)?)
            .stderr(writer);
        let mut child = command.spawn().map_err(failed)?;
        // It holds the writing end, and the reading would not end.
        drop(command);
        for line in BufReader::new(reader).split(b'\n') {
            let line = String::from_utf8_lossy_owned(line.map_err(failed)?);
            sentinel::outln!("{line}");
            said.push_str(&line);
            said.push('\n');
            if said.len() > 64 << 10 {
                said = shortened(&said);
                said.push('\n');
            }
        }
        let status = child.wait().map_err(failed)?;
        match status.code() {
            Some(0) => Ok(()),
            // It has said why.
            code => Err(Failure {
                code: code.and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
                message: String::new(),
            }),
        }
    })();
    (outcome, shortened(&said))
}
