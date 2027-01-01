//! The caches of a job as one read-only drive of its guest, without a copy of what they hold.
//!
//! The drive is an ext4 file system of which only the listing is written here: inodes, directories and the maps that say
//! where the contents of each file lie. They lie behind the listing, where a VMDK descriptor places the cached files
//! themselves, one extent each. Firecracker takes extents only from the descriptor's own directory, so that has a hard link
//! to every file. What a file's last block has beyond its end reads as zeros.
//!
//! The listing is made from what the host's file system says of a sealed tree, never from anything a job wrote, and only
//! the guest's kernel ever mounts it.

use std::{
    fs, io,
    io::Write,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

pub(super) const DESCRIPTOR: &str = "caches.vmdk";
const LISTING: &str = "listing";
const SECTOR: u64 = 512;

/// Firecracker reads a descriptor of at most 2 MiB and keeps each extent open. The smallest files beyond this are written
/// into the listing.
const MAX_EXTENTS: usize = 32_768;
/// What the VMM opens besides.
const OTHER_FILES: u64 = 256;

const BLOCK: u64 = 4096;
const GROUP_BLOCKS: u64 = 8 * BLOCK;
const INODE: u64 = 256;
const ROOT: u32 = 2;
const FIRST: u32 = 11;
/// Blocks that one entry of a map covers, entries in an inode and in a block of its own.
const RUN: u64 = 32_768;
const INLINE: usize = 4;
const LEAF: usize = 340;
/// A shorter target of a link stands in the inode, in the place of the map.
const FAST: usize = 60;

/// What an entry of a directory is, in the numbers of ext4.
#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
enum Type {
    File = 1,
    Dir = 2,
    Link = 7,
}

enum Kind {
    Dir {
        parent: u32,
        names: Vec<(Vec<u8>, u32, Type)>,
    },
    File {
        path: PathBuf,
    },
    Link {
        target: Vec<u8>,
    },
}

struct Node {
    kind: Kind,
    mode: u32,
    size: u64,
    mtime: (i64, u32),
    /// The first block of its contents.
    start: u64,
    /// The first of the blocks that hold its map, when the inode is too small for it.
    map: u64,
}

impl Node {
    fn blocks(&self) -> u64 {
        match &self.kind {
            Kind::Link { target } if target.len() < FAST => 0,
            _ => self.size.div_ceil(BLOCK),
        }
    }

    fn maps(&self) -> u64 {
        let runs = self.blocks().div_ceil(RUN) as usize;
        if runs <= INLINE {
            0
        } else {
            runs.div_ceil(LEAF) as u64
        }
    }
}

/// Head of a map, of which `depth` says whether its entries name other maps.
fn map_head(out: &mut Vec<u8>, entries: usize, most: usize, depth: u16) {
    out.extend(0xF30A_u16.to_le_bytes());
    out.extend((entries as u16).to_le_bytes());
    out.extend((most as u16).to_le_bytes());
    out.extend(depth.to_le_bytes());
    out.extend([0; 4]);
}

fn runs(node: &Node) -> impl Iterator<Item = [u8; 12]> + '_ {
    (0..node.blocks().div_ceil(RUN)).map(|run| {
        let (first, at) = (run * RUN, node.start + run * RUN);
        let len = (node.blocks() - first).min(RUN);
        let mut entry = [0; 12];
        entry[..4].copy_from_slice(&(first as u32).to_le_bytes());
        entry[4..6].copy_from_slice(&(len as u16).to_le_bytes());
        entry[8..].copy_from_slice(&(at as u32).to_le_bytes());
        entry
    })
}

fn inode(node: &Node) -> [u8; INODE as usize] {
    let mut out = [0; INODE as usize];
    let mut put = |at: usize, bytes: &[u8]| out[at..at + bytes.len()].copy_from_slice(bytes);
    let (kind, links) = match &node.kind {
        Kind::File { .. } => (0o100_000, 1),
        Kind::Link { .. } => (0o120_000, 1),
        Kind::Dir { names, .. } => {
            let dirs = names.iter().filter(|(.., kind)| *kind == Type::Dir);
            (0o040_000, 2 + dirs.count())
        }
    };
    put(0, &(kind | node.mode as u16 & 0o7777).to_le_bytes());
    put(4, &(node.size as u32).to_le_bytes());
    // More than the field may say is told as one.
    let links = if links > 65_000 { 1 } else { links as u16 };
    put(26, &links.to_le_bytes());
    let sectors = (node.blocks() + node.maps()) * (BLOCK / SECTOR);
    put(28, &(sectors as u32).to_le_bytes());
    put(108, &((node.size >> 32) as u32).to_le_bytes());
    put(128, &32_u16.to_le_bytes());
    let (secs, nanos) = node.mtime;
    // The first field counts from 1901 to 2038, and two bits of the second say how many such spans to add.
    let spans = ((secs - i64::from(secs as i32)) >> 32) as u32 & 3;
    let more = (nanos << 2 | spans).to_le_bytes();
    for (field, rest) in [(8, 140), (12, 132), (16, 136)] {
        put(field, &(secs as u32).to_le_bytes());
        put(rest, &more);
    }
    if let Kind::Link { target } = &node.kind
        && target.len() < FAST
    {
        put(40, target);
        return out;
    }
    // Its contents are named by runs of blocks.
    put(32, &0x8_0000_u32.to_le_bytes());
    let mut map = Vec::with_capacity(60);
    if node.maps() == 0 {
        map_head(&mut map, runs(node).count(), INLINE, 0);
        map.extend(runs(node).flatten());
    } else {
        map_head(&mut map, node.maps() as usize, INLINE, 1);
        for leaf in 0..node.maps() {
            map.extend(((leaf * LEAF as u64 * RUN) as u32).to_le_bytes());
            map.extend(((node.map + leaf) as u32).to_le_bytes());
            map.extend([0; 4]);
        }
    }
    put(40, &map);
    out
}

/// The blocks of a directory. It is read from front to back; the kernel remembers what it found.
fn entries(own: u32, parent: u32, names: &[(Vec<u8>, u32, Type)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut last = 0;
    let dots = [(&b"."[..], own, Type::Dir), (&b".."[..], parent, Type::Dir)];
    let all = dots
        .into_iter()
        .chain(names.iter().map(|(n, i, d)| (&n[..], *i, *d)));
    for (name, inode, kind) in all {
        let need = (8 + name.len()).next_multiple_of(4);
        let used = out.len() % BLOCK as usize;
        if used != 0 && used + need > BLOCK as usize {
            close(&mut out, last);
        }
        last = out.len();
        out.extend(inode.to_le_bytes());
        out.extend((need as u16).to_le_bytes());
        out.extend([name.len() as u8, kind as u8]);
        out.extend(name);
        out.resize(last + need, 0);
    }
    close(&mut out, last);
    out
}

/// Has the entry at `last` reach to the end of its block.
fn close(out: &mut Vec<u8>, last: usize) {
    out.resize(out.len().next_multiple_of(BLOCK as usize), 0);
    let reach = (out.len() - last) as u16;
    out[last + 4..last + 6].copy_from_slice(&reach.to_le_bytes());
}

/// Where a sealed tree is to be on the drive, and where it is here.
pub(super) type Place<'a> = (String, &'a Path);

/// What the trees hold, each at its place.
fn read(trees: &[Place<'_>], cancel: &AtomicBool) -> io::Result<Vec<Node>> {
    let number = |at: usize| if at == 0 { ROOT } else { FIRST - 1 + at as u32 };
    let node = |kind, meta: Option<&fs::Metadata>| Node {
        kind,
        mode: meta.map_or(0o755, MetadataExt::mode),
        size: 0,
        mtime: meta.map_or((0, 0), |m| (m.mtime(), m.mtime_nsec() as u32)),
        start: 0,
        map: 0,
    };
    let dir = |parent| Kind::Dir {
        parent,
        names: Vec::new(),
    };
    let mut nodes = vec![node(dir(ROOT), None)];
    let mut unread = Vec::new();
    for (place, tree) in trees {
        let mut above = 0;
        let mut parts = place.split('/').peekable();
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            let meta = last.then(|| fs::symlink_metadata(tree)).transpose()?;
            let next = nodes.len();
            let Kind::Dir { names, .. } = &mut nodes[above].kind else {
                continue;
            };
            let found = names.iter().find(|(name, ..)| name == part.as_bytes());
            let found = found.map(|(_, inode, _)| (*inode + 1 - FIRST) as usize);
            above = match found {
                Some(at) if !last && unread.iter().all(|(tree, _)| *tree != at) => at,
                Some(_) => return Err(io::Error::other("one cache lies in another")),
                None => {
                    names.push((part.as_bytes().to_vec(), number(next), Type::Dir));
                    nodes.push(node(dir(number(above)), meta.as_ref()));
                    next
                }
            };
        }
        unread.push((above, tree.to_path_buf()));
    }
    while let Some((at, path)) = unread.pop() {
        go_on(cancel)?;
        let mut found = fs::read_dir(&path)?.collect::<io::Result<Vec<_>>>()?;
        // Cargo takes the first of the newest files for the one to remember, so the order is the same for every job.
        found.sort_by_key(fs::DirEntry::file_name);
        let mut names = Vec::with_capacity(found.len());
        for entry in found {
            let (meta, path) = (entry.metadata()?, entry.path());
            let inode = number(nodes.len());
            let (kind, next) = if meta.is_dir() {
                unread.push((nodes.len(), path));
                (Type::Dir, node(dir(number(at)), Some(&meta)))
            } else if meta.is_symlink() {
                let target = fs::read_link(path)?.into_os_string().into_vec();
                let size = target.len() as u64;
                let link = node(Kind::Link { target }, Some(&meta));
                (Type::Link, Node { size, ..link })
            } else if meta.is_file() {
                let file = node(Kind::File { path }, Some(&meta));
                let size = meta.len();
                (Type::File, Node { size, ..file })
            } else {
                return Err(io::Error::other(
                    "a cache holds more than files, directories and links",
                ));
            };
            names.push((entry.file_name().as_bytes().to_vec(), inode, kind));
            nodes.push(next);
        }
        if let Kind::Dir { names: own, .. } = &mut nodes[at].kind {
            *own = names;
        }
    }
    Ok(nodes)
}

/// Groups of the file system and inodes in each, for `inodes` and what `rest` blocks hold beside the tables.
struct Shape {
    groups: u64,
    inodes: u64,
    blocks: u64,
}

impl Shape {
    fn of(inodes: u64, rest: u64) -> Shape {
        let mut groups = 1;
        loop {
            let own = inodes.div_ceil(groups).next_multiple_of(BLOCK / INODE);
            let shape = Shape {
                groups,
                inodes: own,
                blocks: 0,
            };
            // Two maps of what is free for each group, which nobody reads where nothing is written.
            let blocks = shape.tables() + rest + 2 * groups;
            let needed = blocks.div_ceil(GROUP_BLOCKS);
            if own <= GROUP_BLOCKS && needed <= groups {
                let blocks = blocks.max((groups - 1) * GROUP_BLOCKS + 1);
                return Shape { blocks, ..shape };
            }
            groups = needed.max(groups + 1);
        }
    }

    fn descriptors(&self) -> u64 {
        (self.groups * 32).div_ceil(BLOCK)
    }

    /// Blocks before the contents of the first directory.
    fn tables(&self) -> u64 {
        1 + self.descriptors() + self.groups * self.inodes * INODE / BLOCK
    }

    fn head(&self, dirs: u64) -> Vec<u8> {
        let mut out = vec![0; ((1 + self.descriptors()) * BLOCK) as usize];
        let mut put = |at: usize, bytes: &[u8]| {
            out[1024 + at..1024 + at + bytes.len()].copy_from_slice(bytes);
        };
        for (at, value) in [
            (0, (self.inodes * self.groups) as u32),
            (4, self.blocks as u32),
            (24, BLOCK.ilog2() - 10),
            (28, BLOCK.ilog2() - 10),
            (32, GROUP_BLOCKS as u32),
            (36, GROUP_BLOCKS as u32),
            (40, self.inodes as u32),
            // Of revision 1, whose fields follow.
            (76, 1),
            (84, FIRST),
            // The head stands in the first group only.
            (92, 0x200),
            // Kinds in directories, runs of blocks, and tables that lie in any group.
            (96, 0x2 | 0x40 | 0x200),
            // Files over 2 GiB, any number of subdirectories, and times in nanoseconds.
            (100, 0x2 | 0x20 | 0x40),
        ] {
            put(at, &value.to_le_bytes());
        }
        for (at, value) in [
            (54, u16::MAX),
            (56, 0xEF53),
            // In order, and to be left alone when it is not.
            (58, 1),
            (60, 1),
            (88, INODE as u16),
            (348, 32),
            (350, 32),
        ] {
            put(at, &value.to_le_bytes());
        }
        put(120, b"sentinel-caches");
        let table = self.inodes * INODE / BLOCK;
        for group in 0..self.groups {
            let at = (BLOCK + group * 32) as usize;
            let maps = self.blocks - 2 * self.groups + 2 * group;
            for (field, block) in [
                (0, maps),
                (4, maps + 1),
                (8, 1 + self.descriptors() + group * table),
            ] {
                out[at + field..at + field + 4].copy_from_slice(&(block as u32).to_le_bytes());
            }
            if group == 0 {
                let dirs = dirs.min(u64::from(u16::MAX)) as u16;
                out[at + 16..at + 18].copy_from_slice(&dirs.to_le_bytes());
            }
        }
        out
    }
}

/// Files that this process, and so the VMM it starts, may have open.
fn may_open() -> u64 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a writable `rlimit`.
    match unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } {
        0 => limit.rlim_max,
        _ => 0,
    }
}

/// A drive in its directory.
pub(super) struct Drive {
    dir: PathBuf,
    pub sectors: u64,
    /// Size and time of what the links name, in their order.
    linked: Vec<(u64, (i64, u32))>,
}

impl Drive {
    /// Whether every cached file is still what the drive was made of. One that became shorter would have read as zeros.
    pub(super) fn is_sound(&self) -> bool {
        self.linked.iter().enumerate().all(|(name, was)| {
            fs::symlink_metadata(self.dir.join(name.to_string()))
                .is_ok_and(|now| (now.len(), (now.mtime(), now.mtime_nsec() as u32)) == *was)
        })
    }
}

fn go_on(cancel: &AtomicBool) -> io::Result<()> {
    match cancel.load(Ordering::Acquire) {
        true => Err(io::Error::other("canceled")),
        false => Ok(()),
    }
}

/// Lays out in the empty directory `dir` a drive with sealed trees, none of which may be inside another. The files that are
/// written into the listing may take `room` bytes: they are the only ones that are there twice. After an error nothing is
/// left in `dir`.
pub(super) fn lay(
    dir: &Path,
    trees: &[Place<'_>],
    room: u64,
    cancel: &AtomicBool,
) -> io::Result<Drive> {
    let extents = may_open()
        .saturating_sub(OTHER_FILES)
        .min(MAX_EXTENTS as u64);
    lay_with(dir, trees, extents as usize, room, cancel).inspect_err(|_| {
        // The guest gets a copy now, and the disk may be what was too small.
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let _ = fs::remove_file(entry.path());
        }
    })
}

fn lay_with(
    dir: &Path,
    trees: &[Place<'_>],
    extents: usize,
    room: u64,
    cancel: &AtomicBool,
) -> io::Result<Drive> {
    let mut nodes = read(trees, cancel)?;
    let mut contents = Vec::with_capacity(nodes.len());
    // What stands in the listing besides the smallest files: the directories and the links that do not fit their inode.
    let (mut listed, mut dirs) = (Vec::new(), 0);
    let mut files = Vec::new();
    for (at, node) in nodes.iter_mut().enumerate() {
        match &node.kind {
            Kind::Dir { parent, names } => {
                let own = if at == 0 { ROOT } else { FIRST - 1 + at as u32 };
                let body = entries(own, *parent, names);
                node.size = body.len() as u64;
                contents.push(body);
                listed.push(at);
                dirs += 1;
            }
            Kind::Link { target } if target.len() >= FAST => {
                let mut body = target.clone();
                body.resize(body.len().next_multiple_of(BLOCK as usize), 0);
                contents.push(body);
                listed.push(at);
            }
            Kind::Link { .. } => {}
            Kind::File { .. } if node.size > 0 => files.push(at),
            Kind::File { .. } => {}
        }
    }
    let within = files.len().saturating_sub(extents);
    if within > 0 {
        files.sort_by_key(|at| (nodes[*at].size, *at));
    }
    let (written, linked) = files.split_at(within);

    let blocks = |list: &[usize]| list.iter().map(|at| nodes[*at].blocks()).sum::<u64>();
    if blocks(written) > room / BLOCK {
        return Err(io::Error::other(
            "the caches have more files than a drive can take",
        ));
    }
    let maps = nodes.iter().map(Node::maps).sum::<u64>();
    let head = blocks(&listed) + maps + blocks(written);
    let rest = head + blocks(linked);
    let shape = Shape::of(u64::from(FIRST) - 1 + nodes.len() as u64, rest);
    if shape.blocks > u64::from(u32::MAX) {
        return Err(io::Error::other(
            "the caches are larger than a drive can be",
        ));
    }
    let mut next = shape.tables();
    let mut take = |count: u64| {
        next += count;
        next - count
    };
    for at in &listed {
        nodes[*at].start = take(nodes[*at].blocks());
    }
    for node in &mut nodes {
        node.map = take(node.maps());
    }
    for at in written.iter().chain(linked) {
        nodes[*at].start = take(nodes[*at].blocks());
    }

    let mut out = io::BufWriter::new(fs::File::create_new(dir.join(LISTING))?);
    out.write_all(&shape.head(dirs))?;
    let nobody = [0; INODE as usize];
    let table = shape.inodes * shape.groups;
    out.write_all(&nobody)?;
    out.write_all(&inode(&nodes[0]))?;
    for _ in ROOT + 1..FIRST {
        out.write_all(&nobody)?;
    }
    for node in &nodes[1..] {
        out.write_all(&inode(node))?;
    }
    for _ in u64::from(FIRST) - 1 + nodes.len() as u64 - 1..table {
        out.write_all(&nobody)?;
    }
    for body in &contents {
        out.write_all(body)?;
    }
    for node in nodes.iter().filter(|node| node.maps() > 0) {
        let all: Vec<_> = runs(node).collect();
        for part in all.chunks(LEAF) {
            let mut leaf = Vec::with_capacity(BLOCK as usize);
            map_head(&mut leaf, part.len(), LEAF, 0);
            leaf.extend(part.iter().flatten());
            leaf.resize(BLOCK as usize, 0);
            out.write_all(&leaf)?;
        }
    }
    let changed = || io::Error::other("a sealed cache changed");
    for at in written {
        go_on(cancel)?;
        let node = &nodes[*at];
        let Kind::File { path } = &node.kind else {
            continue;
        };
        if io::copy(
            &mut io::Read::take(fs::File::open(path)?, node.size),
            &mut out,
        )? != node.size
        {
            return Err(changed());
        }
        let short = (node.blocks() * BLOCK - node.size) as usize;
        out.write_all(&[0; BLOCK as usize][..short])?;
    }
    out.into_inner().map_err(io::IntoInnerError::into_error)?;

    let per = BLOCK / SECTOR;
    let head = shape.tables() + head;
    let mut text = descriptor();
    text += &format!("RDONLY {} FLAT \"{LISTING}\" 0\n", head * per);
    for (name, at) in linked.iter().enumerate() {
        go_on(cancel)?;
        let node = &nodes[*at];
        if let Kind::File { path } = &node.kind {
            fs::hard_link(path, dir.join(name.to_string()))?;
            text += &format!("RDONLY {} FLAT \"{name}\" 0\n", node.blocks() * per);
        }
    }
    text += &format!("RDONLY {} ZERO\n", (shape.blocks - next) * per);
    fs::write(dir.join(DESCRIPTOR), text)?;
    Ok(Drive {
        dir: dir.to_owned(),
        sectors: shape.blocks * per,
        linked: linked
            .iter()
            .map(|at| (nodes[*at].size, nodes[*at].mtime))
            .collect(),
    })
}

/// The beginning of every descriptor.
fn descriptor() -> String {
    "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType=\"monolithicFlat\"\n".into()
}

/// A drive that holds nothing. A guest starts with it, and the one with its caches takes its place.
pub(super) fn empty() -> String {
    descriptor() + "RDONLY 8 ZERO\n"
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{FileTimes, Permissions},
        io::Read,
        os::unix::fs::{FileExt, PermissionsExt},
        process::{Command, Stdio},
        time::{Duration, UNIX_EPOCH},
    };

    use super::*;

    /// The drive as one file, which is what the reader in Firecracker makes of the descriptor.
    fn image(dir: &Path, to: &Path) -> u64 {
        let out = fs::File::create(to).unwrap();
        let text = fs::read_to_string(dir.join(DESCRIPTOR)).unwrap();
        let mut at = 0;
        for line in text.lines().filter(|line| line.starts_with("RDONLY")) {
            let words: Vec<&str> = line.split(' ').collect();
            let bytes = words[1].parse::<u64>().unwrap() * SECTOR;
            if words[2] == "FLAT" {
                let extent = fs::File::open(dir.join(words[3].trim_matches('"'))).unwrap();
                let size = extent.metadata().unwrap().len();
                assert!(size <= bytes);
                let mut part = vec![0; 1 << 20];
                for from in (0..size).step_by(part.len()) {
                    let part = &mut part[..(size - from).min(1 << 20) as usize];
                    extent.read_exact_at(part, from).unwrap();
                    // Holes stay holes, or the test writes gigabytes.
                    if part.iter().any(|byte| *byte != 0) {
                        out.write_all_at(part, at + from).unwrap();
                    }
                }
            }
            at += bytes;
        }
        out.set_len(at).unwrap();
        at
    }

    fn run(program: &str, args: &[&str]) -> String {
        let out = Command::new(program).args(args).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    }

    /// As `e2fsck` and `debugfs`, which share no code with this writer, read it.
    #[test]
    fn other_programs_read_a_drive_as_the_trees_it_was_made_of() {
        let temp = tempfile::tempdir().unwrap();
        let (one, two) = (temp.path().join("one"), temp.path().join("two"));
        let three = temp.path().join("three");
        let at = |ns: u64| UNIX_EPOCH + Duration::from_nanos(ns);
        fs::create_dir_all(one.join("deep/er/empty")).unwrap();
        fs::create_dir_all(&two).unwrap();
        fs::create_dir_all(&three).unwrap();
        for (name, size) in [("deep/a", 0), ("deep/er/b", 1), ("c", 4096), ("d", 9000)] {
            let body: Vec<u8> = (0..size).map(|n| n as u8 | 1).collect();
            fs::write(one.join(name), body).unwrap();
        }
        fs::set_permissions(one.join("d"), Permissions::from_mode(0o755)).unwrap();
        // One whose target stands in its inode, the longest such, and ones that take a block.
        let links =
            [3, 59, 60, 4095].map(|length| (format!("deep/link-{length}"), "t".repeat(length)));
        for (name, target) in &links {
            std::os::unix::fs::symlink(target, one.join(name)).unwrap();
        }
        // More than one block of a directory and one group of inodes.
        for name in 0..33_000 {
            fs::write(
                two.join(format!("a rather long name of a file {name}")),
                "x",
            )
            .unwrap();
        }
        // More runs of blocks than an inode names. It takes no space.
        let large = fs::File::create(three.join("large")).unwrap();
        large.set_len(700 << 20).unwrap();
        large.write_all_at(b"end", (700 << 20) - 3).unwrap();
        for (path, time) in [
            (one.join("d"), 1_700_000_000_123_456_789),
            (three.join("large"), 5_000_000_000_000_000_001),
        ] {
            let file = fs::File::options().write(true).open(path).unwrap();
            file.set_times(FileTimes::new().set_modified(at(time)))
                .unwrap();
        }

        let places = [
            ("in/one".to_owned(), &*one),
            ("in/a/two".to_owned(), &*two),
            ("in/three".to_owned(), &*three),
        ];
        for extents in [MAX_EXTENTS, 2, 0] {
            let dir = temp.path().join(format!("drive-{extents}"));
            fs::create_dir(&dir).unwrap();
            // The large one would be written in full.
            let places = &places[..if extents == 0 { 2 } else { 3 }];
            let drive = lay_with(&dir, places, extents, u64::MAX, &AtomicBool::new(false)).unwrap();
            assert!(drive.linked.len() <= extents && drive.is_sound());
            let image_path = temp.path().join("image");
            assert_eq!(image(&dir, &image_path), drive.sectors * SECTOR);
            let image = image_path.to_str().unwrap();

            let said = run("e2fsck", &["-fn", image]);
            let checked = said
                .split_once("Pass 1")
                .and_then(|(_, rest)| rest.split_once("Pass 5"))
                .unwrap_or_else(|| panic!("{said}"))
                .0;
            // It misses a directory for what it repairs, and what is free nobody wrote down.
            let faults: Vec<&str> = checked
                .lines()
                .skip(1)
                .filter(|line| !line.trim().is_empty() && !line.starts_with("Pass "))
                .filter(|line| !line.contains("lost+found"))
                .collect();
            assert!(faults.is_empty(), "{extents}: {faults:?}");

            let back = temp.path().join(format!("back-{extents}"));
            fs::create_dir(&back).unwrap();
            run(
                "debugfs",
                &["-R", &format!("rdump /in/one {}", back.display()), image],
            );
            for name in ["deep/a", "deep/er/b", "c", "d"] {
                let same = fs::read(one.join(name)).unwrap()
                    == fs::read(back.join("one").join(name)).unwrap();
                assert!(same, "{extents}: {name}");
            }
            assert!(back.join("one/deep/er/empty").is_dir());
            for (name, target) in &links {
                let said = fs::read_link(back.join("one").join(name)).unwrap();
                assert_eq!(said, Path::new(target), "{extents}: {name}");
            }
            let stat = run("debugfs", &["-R", "stat /in/one/d", image]);
            assert!(
                stat.contains("Mode:  0755") && stat.contains("Links: 1"),
                "{stat}"
            );
            // The seconds, and the rest shifted by the two bits that extend them.
            assert!(
                stat.contains(&format!("mtime: 0x6553f100:{:08x}", 123_456_789_u32 << 2)),
                "{stat}"
            );
            let last = run(
                "debugfs",
                &[
                    "-R",
                    "cat \"/in/a/two/a rather long name of a file 32999\"",
                    image,
                ],
            );
            assert!(last.starts_with('x'), "{last}");
            fs::remove_dir_all(&back).unwrap();
            if extents == 0 {
                continue;
            }
            let mut cat = Command::new("debugfs")
                .args(["-R", "cat /in/three/large", image])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let (mut size, mut told) = (0, Vec::new());
            let mut part = vec![0; 1 << 20];
            let mut out = cat.stdout.take().unwrap();
            while let read @ 1.. = out.read(&mut part).unwrap() {
                size += read;
                told.extend(part[..read].iter().filter(|byte| **byte != 0));
            }
            cat.wait().unwrap();
            assert_eq!((size, &*told), (700 << 20, &b"end"[..]), "{extents}");
            let late = run("debugfs", &["-R", "stat /in/three/large", image]);
            let word = 5_000_000_000_u64 as u32;
            assert!(
                late.contains(&format!("mtime: 0x{word:08x}:{:08x}", 1 << 2 | 1)),
                "{late}"
            );
        }
    }

    #[test]
    fn a_cached_file_that_changed_under_the_drive_is_noticed() {
        let temp = tempfile::tempdir().unwrap();
        let (tree, dir) = (temp.path().join("tree"), temp.path().join("drive"));
        fs::create_dir(&tree).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(tree.join("a"), "whole").unwrap();
        let one = |place: &str| (place.to_owned(), &*tree);
        let go = AtomicBool::new(false);
        for inside in [["a", "a/b"], ["a/b", "a"], ["a", "a"]] {
            assert!(lay(&dir, &inside.map(one), 0, &go).is_err(), "{inside:?}");
        }
        let drive = lay(&dir, &[one("0")], 0, &go).unwrap();
        // It stays readable for the guest when the cache is cleared away.
        fs::rename(tree.join("a"), tree.join("b")).unwrap();
        fs::remove_file(tree.join("b")).unwrap();
        assert!(drive.is_sound());
        fs::File::options()
            .write(true)
            .open(dir.join("0"))
            .unwrap()
            .set_len(2)
            .unwrap();
        assert!(!drive.is_sound());
    }

    #[test]
    fn what_a_drive_holds_twice_is_bounded_and_a_drive_that_cannot_be_made_leaves_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let (tree, dir) = (temp.path().join("tree"), temp.path().join("drive"));
        fs::create_dir(&tree).unwrap();
        fs::create_dir(&dir).unwrap();
        for name in ["a", "b", "c"] {
            fs::write(tree.join(name), [1; 5000]).unwrap();
        }
        let places = [("0".to_owned(), &*tree)];
        let go = AtomicBool::new(false);
        let laid = |extents, room| {
            let made = lay_with(&dir, &places, extents, room, &go).is_ok();
            for entry in fs::read_dir(&dir).unwrap() {
                fs::remove_file(entry.unwrap().path()).unwrap();
            }
            made
        };
        assert!(laid(3, 0));
        assert!(!laid(1, 4 * BLOCK - 1));
        assert!(laid(1, 4 * BLOCK));

        // A file that cannot be linked shows only after the listing was written.
        fs::write(dir.join("2"), "in the way").unwrap();
        assert!(lay(&dir, &places, 0, &go).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        assert!(lay(&dir, &places, 0, &AtomicBool::new(true)).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        assert_eq!(fs::read(tree.join("a")).unwrap(), [1; 5000]);
    }
}
