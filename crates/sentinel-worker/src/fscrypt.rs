//! The file system's own encryption (`Documentation/filesystems/fscrypt.rst`), as far as an account without rights needs
//! it: a key is added to a file system and removed again, and an empty directory is bound to it.

use std::{fs::File, io, mem, os::fd::AsRawFd};

use zeroize::Zeroize;

/// What the kernel calls a key: a hash of it.
pub type KeyId = [u8; 16];
/// As long as AES-256-XTS takes. The kernel derives every file's key from it.
pub type RawKey = [u8; 64];

const AES_256_XTS: u8 = 1;
const AES_256_CTS: u8 = 4;
/// Names are padded to 32 bytes, so that their length says little.
const PAD_32: u8 = 3;
const IDENTIFIER: u32 = 2;

/// `struct fscrypt_policy_v2`
#[repr(C)]
#[derive(Default)]
struct Policy {
    version: u8,
    contents: u8,
    names: u8,
    flags: u8,
    data_unit: u8,
    reserved: [u8; 3],
    key: KeyId,
}

/// `struct fscrypt_get_policy_ex_arg`
#[repr(C)]
#[derive(Default)]
struct GetPolicy {
    size: u64,
    policy: Policy,
}

/// `struct fscrypt_key_specifier`
#[repr(C)]
#[derive(Default)]
struct Specifier {
    kind: u32,
    reserved: u32,
    key: KeyId,
    unused: [u8; 16],
}

/// `struct fscrypt_add_key_arg`, and the key that follows it
#[repr(C)]
struct AddKey {
    specifier: Specifier,
    size: u32,
    id: u32,
    reserved: [u32; 8],
    raw: RawKey,
}

/// `struct fscrypt_remove_key_arg`
#[repr(C)]
#[derive(Default)]
struct RemoveKey {
    specifier: Specifier,
    left: u32,
    reserved: [u32; 5],
}

/// `struct fscrypt_get_key_status_arg`
#[repr(C)]
#[derive(Default)]
struct KeyStatus {
    specifier: Specifier,
    reserved: [u32; 6],
    status: u32,
    flags: u32,
    users: u32,
    unused: [u32; 13],
}

const ABSENT: u32 = 1;

const _: () = assert!(
    mem::size_of::<Policy>() == 24
        && mem::size_of::<KeyStatus>() == 128
        && mem::size_of::<AddKey>() == 80 + mem::size_of::<RawKey>()
        && mem::size_of::<RemoveKey>() == 64
);

/// `_IOC` of the letter these all have. The size is that of the argument's first version, which is not always what is passed.
const fn number(direction: u32, number: u32, size: u32) -> u32 {
    direction << 30 | size << 16 | (b'f' as u32) << 8 | number
}

const SET_POLICY: u32 = number(2, 19, 12);
const GET_POLICY_EX: u32 = number(3, 22, 9);
const ADD_KEY: u32 = number(3, 23, 80);
const REMOVE_KEY: u32 = number(3, 24, 64);
const KEY_STATUS: u32 = number(3, 26, 128);

fn ioctl<T>(file: &File, request: u32, argument: &mut T) -> io::Result<()> {
    // SAFETY: the descriptor is open, and every caller passes the structure its request reads and writes, laid out as in
    // the kernel's header and with the room it states.
    let done = unsafe { libc::ioctl(file.as_raw_fd(), request as _, argument as *mut T) };
    if done == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether directories on the file system of `dir` can be encrypted.
pub fn supported(dir: &File) -> bool {
    !matches!(policy(dir), Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOTTY)))
}

/// The key a directory is bound to. Known without the key itself.
pub fn policy(dir: &File) -> io::Result<Option<KeyId>> {
    let mut asked = GetPolicy {
        size: mem::size_of::<Policy>() as u64,
        ..GetPolicy::default()
    };
    match ioctl(dir, GET_POLICY_EX, &mut asked) {
        Ok(()) => Ok(Some(asked.policy.key)),
        Err(e) if e.raw_os_error() == Some(libc::ENODATA) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Encrypts what will be in `dir`, which has to be empty, under a key that was added.
pub fn set_policy(dir: &File, key: KeyId) -> io::Result<()> {
    ioctl(
        dir,
        SET_POLICY,
        &mut Policy {
            version: 2,
            contents: AES_256_XTS,
            names: AES_256_CTS,
            flags: PAD_32,
            key,
            ..Policy::default()
        },
    )
}

/// Gives the kernel a key for the file system of `dir`. It stays there when this process ends.
pub fn add_key(dir: &File, raw: &RawKey) -> io::Result<KeyId> {
    let mut argument = AddKey {
        specifier: Specifier {
            kind: IDENTIFIER,
            ..Specifier::default()
        },
        size: raw.len() as u32,
        id: 0,
        reserved: [0; 8],
        raw: *raw,
    };
    let added = ioctl(dir, ADD_KEY, &mut argument);
    argument.raw.zeroize();
    added.map(|()| argument.specifier.key)
}

/// Whether the file system of `dir` has the key, or still has files open that were read with it.
pub fn holds_key(dir: &File, key: KeyId) -> io::Result<bool> {
    let mut asked = KeyStatus {
        specifier: Specifier {
            kind: IDENTIFIER,
            key,
            ..Specifier::default()
        },
        ..KeyStatus::default()
    };
    ioctl(dir, KEY_STATUS, &mut asked).map(|()| asked.status != ABSENT)
}

/// Takes the key back, and with it every page and name the kernel holds in plain. False while a file is still open: that one
/// stays readable until this is asked again after it was closed. False too while another account gave the same key.
///
/// The kernel first writes out everything of the file system that is not on the disk yet, whoever wrote it. Callers for whom
/// somebody waits do most of that beforehand, with `syncfs`.
pub fn remove_key(dir: &File, key: KeyId) -> io::Result<bool> {
    let mut argument = RemoveKey {
        specifier: Specifier {
            kind: IDENTIFIER,
            key,
            ..Specifier::default()
        },
        ..RemoveKey::default()
    };
    match ioctl(dir, REMOVE_KEY, &mut argument) {
        Ok(()) => Ok(argument.left == 0),
        Err(e) if e.raw_os_error() == Some(libc::ENOKEY) => Ok(true),
        Err(e) => Err(e),
    }
}
