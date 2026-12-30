//! What SELinux, where it is on, has to be told before a container may use what the worker mounts into it.

use std::{
    collections::BTreeSet,
    io,
    os::{fd::AsFd, unix::net::UnixStream},
    path::Path,
    sync::OnceLock,
};

use crate::{Error, Result};

const LABEL: &str = "security.selinux";
/// The type that container-selinux lets a container read, write and execute.
const TYPE: &str = "container_file_t";

pub(crate) fn on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| Path::new("/sys/fs/selinux/enforce").exists())
}

/// Podman gives each container categories of its own, with which no job could read what [`keep_to_tenant`] keeps for its
/// organization. With those of its organization it reads that and what has none, and out of its container it would still
/// reach neither the files of a job of another organization nor its processes.
pub(crate) fn container_arguments(tenant: &[u8; 16]) -> impl Iterator<Item = String> {
    on().then(|| {
        [
            "--security-opt".to_owned(),
            format!("label=level:{}", level(tenant)),
        ]
    })
    .into_iter()
    .flatten()
}

/// Four of the 1024 categories there are, which make 45 billion sets. Of the pairs that Podman takes there are half a
/// million, and SELinux keeps nothing apart between two organizations with the same one.
fn level(tenant: &[u8; 16]) -> String {
    let hash = blake3::hash(tenant);
    let mut categories = BTreeSet::new();
    for bytes in hash.as_bytes().as_chunks::<2>().0 {
        if categories.len() < 4 {
            categories.insert(u16::from_le_bytes(*bytes) % 1024);
        }
    }
    let categories = categories.iter().map(|category| format!("c{category}"));
    format!("s0:{}", categories.collect::<Vec<_>>().join(","))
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
        label(dir, "s0")?;
    }
    Ok(())
}

/// Keeps what is made in `dir` from now on, by a job or by the worker, from the containers of other organizations. A new
/// file takes the categories of its directory: those of the process that makes it do not count.
pub(crate) fn keep_to_tenant(dir: &Path, tenant: &[u8; 16]) -> Result<()> {
    if on() {
        label(dir, &level(tenant))?;
    }
    Ok(())
}

fn label(dir: &Path, level: &str) -> Result<()> {
    set_label(dir, level).map_err(|error| {
        Error::Preparation(format!(
            "SELinux: {} cannot be labeled {TYPE}:{level}: {error}",
            dir.display()
        ))
    })
}

fn set_label(dir: &Path, level: &str) -> io::Result<()> {
    let mut held = [0u8; 4096];
    let length = rustix::fs::lgetxattr(dir, LABEL, &mut held[..])?;
    let context = std::str::from_utf8(&held[..length])
        .ok()
        .and_then(|context| for_containers(context.trim_end_matches('\0'), level))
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

/// The context `user:role:type:level` with the type of container files and this level.
fn for_containers(context: &str, level: &str) -> Option<String> {
    let mut fields = context.splitn(4, ':');
    let (user, role) = (fields.next()?, fields.next()?);
    let (_type, _level) = (fields.next()?, fields.next()?);
    Some(format!("{user}:{role}:{TYPE}:{level}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_organization_has_categories_that_no_other_has_together() {
        let mut levels = std::collections::HashSet::new();
        for number in 0..5000u128 {
            let level = level(&number.to_le_bytes());
            let categories = level.strip_prefix("s0:c").unwrap().split(",c");
            let categories: Vec<u16> = categories.map(|c| c.parse().unwrap()).collect();
            assert!(
                categories.len() == 4 && categories.is_sorted() && categories[3] < 1024,
                "{level}"
            );
            assert!(levels.insert(level), "two organizations have the same");
        }
    }

    #[test]
    fn a_label_keeps_its_user_and_role_and_gets_the_level() {
        // As `ls -Zd` shows the worker's data directory on Fedora 45, and a file that a container made.
        assert_eq!(
            for_containers("system_u:object_r:var_lib_t:s0", "s0:c1,c2").as_deref(),
            Some("system_u:object_r:container_file_t:s0:c1,c2")
        );
        assert_eq!(
            for_containers("unconfined_u:object_r:user_tmp_t:s0:c12,c345", "s0").as_deref(),
            Some("unconfined_u:object_r:container_file_t:s0")
        );
        assert_eq!(for_containers("unlabeled", "s0"), None);
    }
}
