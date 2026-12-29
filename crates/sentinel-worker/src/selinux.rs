//! What SELinux, where it is on, has to be told before a container may use what the worker mounts into it.

use std::{
    io,
    os::{fd::AsFd, unix::net::UnixStream},
    path::Path,
    sync::OnceLock,
};

use crate::{Error, Result};

const LABEL: &str = "security.selinux";
/// The type that container-selinux lets a container read, write and execute.
const TYPE: &str = "container_file_t";

fn on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| Path::new("/sys/fs/selinux/enforce").exists())
}

/// Podman gives each container categories of its own, and what a job writes carries them: the next job could not read
/// the cache. Without them a container is still confined to its type.
pub(crate) fn container_arguments() -> &'static [&'static str] {
    if on() {
        &["--security-opt", "label=level:s0"]
    } else {
        &[]
    }
}

/// A connection of which a container may inherit an end. A socket has the label of the process that makes it, and that of
/// a service is none a container may use; the policy does not even log the refusal.
pub(crate) fn socket_pair() -> io::Result<(UnixStream, UnixStream)> {
    /// The label of the sockets this thread makes from now on, up to an empty line.
    const NEXT: &str = "/proc/thread-self/attr/sockcreate";
    if !on() {
        return UnixStream::pair();
    }
    std::fs::write(NEXT, "system_u:system_r:container_t:s0")?;
    let pair = UnixStream::pair();
    std::fs::write(NEXT, "\n")?;
    pair
}

/// Lets a container open this pipe by name, as `tee /dev/stderr` does; writing to an inherited one needs no more than it.
pub(crate) fn open_pipe(pipe: impl AsFd) -> io::Result<()> {
    if on() {
        rustix::fs::fsetxattr(
            pipe,
            LABEL,
            format!("system_u:object_r:{TYPE}:s0").as_bytes(),
            rustix::fs::XattrFlags::empty(),
        )?;
    }
    Ok(())
}

/// Lets containers use what is made in these directories from now on: a new file takes the type of its directory.
pub(crate) fn open_to_containers<'a>(dirs: impl IntoIterator<Item = &'a Path>) -> Result<()> {
    if !on() {
        return Ok(());
    }
    for dir in dirs {
        label(dir).map_err(|error| {
            Error::Preparation(format!(
                "SELinux keeps containers from {}: it cannot be labeled {TYPE}: {error}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn label(dir: &Path) -> io::Result<()> {
    let mut held = [0u8; 4096];
    let length = rustix::fs::lgetxattr(dir, LABEL, &mut held[..])?;
    let context = std::str::from_utf8(&held[..length])
        .ok()
        .and_then(|context| for_containers(context.trim_end_matches('\0')))
        .ok_or_else(|| io::Error::other("its label is not one of SELinux"))?;
    if held[..length].trim_suffix(b"\0") == context.as_bytes() {
        return Ok(());
    }
    rustix::fs::lsetxattr(
        dir,
        LABEL,
        context.as_bytes(),
        rustix::fs::XattrFlags::empty(),
    )?;
    Ok(())
}

/// The context `user:role:type:level` with the type of container files and no categories.
fn for_containers(context: &str) -> Option<String> {
    let mut fields = context.splitn(4, ':');
    let (user, role) = (fields.next()?, fields.next()?);
    let (_type, _level) = (fields.next()?, fields.next()?);
    Some(format!("{user}:{role}:{TYPE}:s0"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_keeps_its_user_and_role_and_loses_its_categories() {
        // As `ls -Zd` shows the worker's data directory on Fedora 45, and a file that a container made.
        assert_eq!(
            for_containers("system_u:object_r:var_lib_t:s0").as_deref(),
            Some("system_u:object_r:container_file_t:s0")
        );
        assert_eq!(
            for_containers("unconfined_u:object_r:user_tmp_t:s0:c12,c345").as_deref(),
            Some("unconfined_u:object_r:container_file_t:s0")
        );
        assert_eq!(for_containers("unlabeled"), None);
    }
}
