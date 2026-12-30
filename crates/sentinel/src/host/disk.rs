//! A file system of the worker's own, in a file beside its data directory. Nothing jobs do crosses its border, and it can
//! encrypt what a machine keeps for an organization, which nobody should switch on for the file system the machine
//! starts from.

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use rustix::fs::{FallocateFlags, fallocate, fstatvfs, major, minor};

use super::{Account, Host, Layout, Result, State, at, must, release, remove, replace, say};

const GIB: u64 = 1 << 30;
/// Half of what is free, but no more than this unless asked for.
const MOST: u64 = 200;
/// Less holds no images and caches worth a border.
const LEAST: u64 = 20;
/// What the machine keeps when an existing file gets the space it lacks.
const SPARE: u64 = 2 * GIB;

const UNIT: &str = "[Unit]
Description=Disk of the Sentinel worker
Before=sentinel-worker.service user@@UID@.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=mount -t ext4 -o loop,noatime @IMAGE@ @DATA@
# Without it the machine holds every page twice. Not every disk below can do it.
ExecStartPost=-/bin/sh -c 'losetup --direct-io=on \"$$(findmnt -nro SOURCE @DATA@)\"'
ExecStop=/bin/sh -c 'umount @DATA@ || umount -l @DATA@'
[Install]
RequiredBy=sentinel-worker.service
";

pub fn image(layout: &Layout) -> PathBuf {
    layout.data.with_extension("img")
}

fn service(layout: &Layout) -> String {
    format!("{}-disk.service", layout.product.name)
}

/// The GiB it gets, or why there is none. `wanted` is what the operator said, 0 for none.
fn size(wanted: Option<u64>, free: u64) -> std::result::Result<u64, String> {
    match wanted {
        Some(0) => Err("not wanted".into()),
        Some(wanted) if wanted >= free => {
            Err(format!("{wanted} GiB are wanted and {free} GiB are free"))
        }
        Some(wanted) => Ok(wanted),
        None if free / 2 < LEAST => Err(format!("only {free} GiB are free")),
        None => Ok((free / 2).min(MOST)),
    }
}

/// Makes and mounts it at the data directory. A machine where that does not work gets a worker without, and is told.
pub fn make(
    layout: &Layout,
    host: &mut dyn Host,
    state: &mut State,
    account: Account,
    wanted: Option<u64>,
) -> Result<()> {
    let beside = layout.data.parent().unwrap_or(&layout.root);
    let free = rustix::fs::statvfs(beside).map_or(0, |disk| disk.f_bavail * disk.f_frsize / GIB);
    let made = match size(wanted, free) {
        Ok(size) => mounted(layout, host, state, account, size).map(|()| size),
        Err(why) => Err(super::Failure::refused(why)),
    };
    match made {
        Ok(size) => say(
            "disk",
            format_args!(
                "{size} GiB for jobs, images and caches, in {}",
                image(layout).display()
            ),
        ),
        // What was asked for by its size is not left out in silence.
        Err(failure) if wanted.is_some_and(|size| size > 0) => return Err(failure),
        Err(failure) => {
            let mut left = Vec::new();
            unmount(layout, host, &mut left);
            remove::gone(&image(layout), &mut left);
            say(
                "disk",
                format_args!(
                    "no file system of its own ({}). Jobs can fill this machine's disk, and if others have root here no cache is kept",
                    failure.message.trim()
                ),
            );
        }
    }
    Ok(())
}

fn mounted(
    layout: &Layout,
    host: &mut dyn Host,
    state: &mut State,
    account: Account,
    size: u64,
) -> Result<()> {
    let (file, data) = (image(layout), &layout.data);
    let (path, dir) = (file.display().to_string(), data.display().to_string());
    state.set(layout, State::DISK, "1")?;
    replace(&file, b"", 0o600)?;
    // btrfs writes changed data elsewhere, for which a full disk has no room whatever the file has reserved. It takes
    // this only while the file is empty, and other file systems, which do not need it, refuse it.
    host.run(&["chattr", "+C", &path]);
    // All of it now: a machine whose disk fills up later would damage the file system in the file.
    must(
        host,
        &["fallocate", "--length", &format!("{size}GiB"), &path],
    )?;
    // Unless told, it gives back at once what was just reserved, or leaves zeroing the inode tables to the kernel, for
    // which a loop device punches holes into its file.
    let format = |features| {
        [
            "mkfs.ext4",
            "-q",
            "-m",
            "0",
            "-E",
            "nodiscard,lazy_itable_init=0",
            "-O",
            features,
            &path,
        ]
    };
    // A kernel that does not know verity mounts the file system read-only. ext4 says what it knows once it is loaded.
    host.run(&["modprobe", "--quiet", "ext4"]);
    let verity = layout.root.join("sys/fs/ext4/features/verity").exists();
    if !verity || !host.run(&format("encrypt,verity")).ok {
        must(host, &format("encrypt"))?;
    }
    super::directory(data, 0o700)?;
    let service = service(layout);
    let unit = UNIT
        .replace("@UID@", &account.uid.to_string())
        .replace("@IMAGE@", &path)
        .replace("@DATA@", &dir);
    release::write_units(layout, &[(&service, unit)])?;
    must(host, &["systemctl", "daemon-reload"])?;
    must(host, &["systemctl", "enable", "--quiet", "--now", &service])?;
    must(host, &["mountpoint", "--quiet", &dir])?;
    // SELinux knows nothing of a file system that is this new.
    host.run(&["restorecon", &dir]);
    fs::set_permissions(data, fs::Permissions::from_mode(0o700)).map_err(at("change", data))
}

/// The file a loop device shows at `data`, whoever mounted it there.
fn below(data: &Path) -> Option<PathBuf> {
    let dev = fs::metadata(data).ok()?.dev();
    if fs::metadata(data.join("..")).ok()?.dev() == dev {
        return None;
    }
    let (major, minor) = (major(dev), minor(dev));
    let file = format!("/sys/dev/block/{major}:{minor}/loop/backing_file");
    Some(fs::read_to_string(file).ok()?.trim_end().into())
}

/// How much of a file the machine can still give to others.
fn missing(file: &fs::Metadata) -> u64 {
    file.len().saturating_sub(file.blocks() * 512)
}

/// The file below `data` and how much of it is not reserved, if that is worth a word: ext4 gives back single blocks
/// while it is used.
pub fn unreserved(data: &Path) -> Option<(PathBuf, u64)> {
    let file = below(data)?;
    let found = fs::metadata(&file).ok()?;
    let missing = missing(&found);
    (missing > found.len() / 100).then_some((file, missing))
}

/// Reserves what the file below `data` lacks, while it is in use, and says how that went. An upgrade works without it.
pub fn keep(data: &Path) {
    let Some(path) = below(data) else {
        return;
    };
    let kept = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|error| error.to_string())
        .and_then(|file| {
            let disk = fstatvfs(&file).map_err(|error| error.to_string())?;
            reserve(&file, disk.f_bavail * disk.f_frsize)
        });
    let path = path.display();
    match kept {
        Ok(0) => {}
        Ok(bytes) => say(
            "disk",
            format_args!(
                "reserved the {} GiB that {path} lacked",
                bytes.div_ceil(GIB)
            ),
        ),
        Err(why) => say(
            "disk",
            format_args!(
                "{path} is not fully reserved: {why}. If this machine's disk fills up, the worker's file system is damaged. Once that is changed, run `sudo sentinel-worker upgrade` again"
            ),
        ),
    }
}

/// Fills the holes of `file`, which reads and holds the same as before, and returns how much that was. `free` is what
/// its file system has left.
fn reserve(file: &fs::File, free: u64) -> std::result::Result<u64, String> {
    let found = file.metadata().map_err(|error| error.to_string())?;
    let (size, lacks) = (found.len(), missing(&found));
    if lacks == 0 {
        return Ok(0);
    }
    if lacks + SPARE > free {
        return Err(format!(
            "it lacks {} GiB, {} GiB have to stay free beside that, and {} GiB are free",
            lacks.div_ceil(GIB),
            SPARE / GIB,
            free / GIB
        ));
    }
    // Whoever writes to the file waits for each step.
    for at in (0..size).step_by(GIB as usize) {
        fallocate(file, FallocateFlags::empty(), at, GIB.min(size - at))
            .map_err(|error| error.to_string())?;
    }
    let left = file.metadata().map_or(lacks, |found| missing(&found));
    if left > size / 100 {
        return Err("its file system does not reserve space".into());
    }
    Ok(lacks)
}

/// Takes the mount away, not the file. The user manager of the worker's account may still use it, so the file system is
/// gone only when that has stopped.
pub fn unmount(layout: &Layout, host: &mut dyn Host, left: &mut Vec<String>) {
    let service = service(layout);
    let unit = layout.unit(&service);
    if unit.symlink_metadata().is_ok() {
        host.run(&["systemctl", "disable", "--now", &service]);
        remove::gone(&unit, left);
        host.run(&["systemctl", "daemon-reload"]);
        host.run(&["systemctl", "reset-failed", &service]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{host::testing::Fake, worker_host::PRODUCT};

    #[test]
    fn it_takes_half_of_what_is_free_unless_told() {
        assert_eq!(size(None, 1000), Ok(200));
        assert_eq!(size(None, 100), Ok(50));
        assert!(size(None, 39).is_err());
        assert_eq!(size(Some(300), 1000), Ok(300));
        assert!(size(Some(300), 300).is_err() && size(Some(0), 1000).is_err());
    }

    #[test]
    fn a_machine_that_cannot_have_one_is_left_as_it_was_unless_it_was_asked_for() {
        // Not where TMPDIR says: that can be in memory, with less free than the smallest size there is.
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let layout = Layout::under(dir.path(), &PRODUCT);
        for path in [&layout.units, &layout.prefix, layout.data.parent().unwrap()] {
            fs::create_dir_all(path).unwrap();
        }
        let ids = Account { uid: 998, gid: 998 };
        let unit = layout.unit("sentinel-worker-disk.service");
        for command in ["fallocate", "mkfs.ext4", "systemctl enable", "mountpoint"] {
            let mut host = Fake::default().answer(command, false, "it cannot\n");
            let mut state = State::default();
            let asked = make(&layout, &mut host, &mut state, ids, Some(1));
            assert!(asked.unwrap_err().message.contains("it cannot"));
            let mut left = Vec::new();
            unmount(&layout, &mut host, &mut left);
            assert!(left.is_empty() && !unit.exists());
        }
        let mut state = State::default();
        make(&layout, &mut Fake::default(), &mut state, ids, Some(1))
            .map_err(|f| f.message)
            .unwrap();
        let text = fs::read_to_string(&unit).unwrap();
        assert!(text.contains("user@998.service") && !text.contains("@DATA@"));
        assert_eq!(state.get(State::DISK), Some("1"));
        assert!(image(&layout).exists());
    }

    /// chattr(1) wants an empty file for `C`. The kernel's `loop.c` punches a hole for the zeros that
    /// `ext4_init_inode_table` asks for.
    #[test]
    fn what_is_reserved_for_it_stays_reserved() {
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let layout = Layout::under(dir.path(), &PRODUCT);
        for path in [&layout.units, &layout.prefix, layout.data.parent().unwrap()] {
            fs::create_dir_all(path).unwrap();
        }
        let ids = Account { uid: 998, gid: 998 };
        let mut host = Fake::default().answer("chattr", false, "Operation not supported\n");
        make(&layout, &mut host, &mut State::default(), ids, Some(1))
            .map_err(|f| f.message)
            .unwrap();
        let at = |start: &str| host.ran.iter().position(|line| line.starts_with(start));
        let format = at("mkfs.ext4 -q -m 0 -E nodiscard,lazy_itable_init=0 ");
        assert!(at("chattr +C ").is_some() && format.is_some());
        assert!(at("chattr") < at("fallocate") && at("fallocate") < format);
    }

    /// A loop device with direct I/O writes to its file as this does, and punches the same holes.
    #[test]
    fn holes_are_filled_while_the_file_is_written_and_it_holds_the_same() {
        use std::{
            os::unix::fs::FileExt,
            sync::atomic::{AtomicBool, Ordering},
        };
        const BLOCK: usize = 4096;
        const BLOCKS: u64 = 8192;
        let file = tempfile::tempfile_in("/var/tmp").unwrap();
        file.set_len(BLOCKS * BLOCK as u64).unwrap();
        let free = u64::MAX;
        assert_eq!(reserve(&file, free), Ok(BLOCKS * BLOCK as u64));
        assert_eq!(reserve(&file, free), Ok(0));
        // The first of every four blocks was written before, the second is written meanwhile, the others are holes.
        let old = [7; BLOCK];
        for block in (0..BLOCKS).step_by(4) {
            file.write_all_at(&old, block * BLOCK as u64).unwrap();
        }
        let hole = |block: u64| {
            let flags = FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE;
            fallocate(&file, flags, block * BLOCK as u64, 2 * BLOCK as u64).unwrap();
        };
        let done = AtomicBool::new(false);
        let last = std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                let mut round = 0;
                while round == 0 || !done.load(Ordering::Acquire) {
                    round = round % 250 + 1;
                    for block in (1..BLOCKS).step_by(4) {
                        file.write_all_at(&[round; BLOCK], block * BLOCK as u64)
                            .unwrap();
                    }
                }
                round
            });
            for _ in 0..20 {
                (2..BLOCKS).step_by(4).for_each(hole);
                assert!(missing(&file.metadata().unwrap()) > 0);
                reserve(&file, free).unwrap();
                assert_eq!(missing(&file.metadata().unwrap()), 0);
            }
            done.store(true, Ordering::Release);
            writer.join().unwrap()
        });
        let mut read = [0; BLOCK];
        for block in 0..BLOCKS {
            file.read_exact_at(&mut read, block * BLOCK as u64).unwrap();
            let expected = [7, last, 0, 0][(block % 4) as usize];
            assert!(read.iter().all(|byte| *byte == expected), "block {block}");
        }
    }

    #[test]
    fn a_file_that_does_not_fit_is_left_as_it_is_and_the_figures_are_named() {
        let file = tempfile::tempfile_in("/var/tmp").unwrap();
        file.set_len(5 * GIB).unwrap();
        let why = reserve(&file, 6 * GIB).unwrap_err();
        assert!(why.contains("lacks 5 GiB") && why.ends_with("6 GiB are free"));
        assert_eq!(missing(&file.metadata().unwrap()), 5 * GIB);
    }

    /// The name of the file is the kernel's (`fs/ext4/sysfs.c`): it is there when ext4 was built with fs-verity.
    #[test]
    fn verity_is_left_out_where_the_kernel_or_the_tools_do_not_know_it() {
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let layout = Layout::under(dir.path(), &PRODUCT);
        for path in [&layout.units, &layout.prefix, layout.data.parent().unwrap()] {
            fs::create_dir_all(path).unwrap();
        }
        let ids = Account { uid: 998, gid: 998 };
        let with = "mkfs.ext4 -q -m 0 -E nodiscard,lazy_itable_init=0 -O encrypt,verity ";
        let without = "mkfs.ext4 -q -m 0 -E nodiscard,lazy_itable_init=0 -O encrypt /";
        let made = |mut host: Fake| {
            make(&layout, &mut host, &mut State::default(), ids, Some(1))
                .map_err(|f| f.message)
                .unwrap();
            (host.did(with), host.did(without))
        };
        assert_eq!(made(Fake::default()), (false, true));
        let known = dir.path().join("sys/fs/ext4/features");
        fs::create_dir_all(&known).unwrap();
        fs::write(known.join("verity"), "supported\n").unwrap();
        assert_eq!(made(Fake::default()), (true, false));
        let old = Fake::default().answer(with, false, "Invalid filesystem option set\n");
        assert_eq!(made(old), (true, true));
    }
}
