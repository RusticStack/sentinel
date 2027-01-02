/// The key a worker states for the physical host it runs on: identities that state the same key are charged
/// against one machine. It is the machine id joined with this boot's id, so a cloned image that kept the
/// original's `/etc/machine-id` is its own host (its kernel boots with its own id), and a machine without a
/// machine id (a minimal container) is still one host for every identity on its kernel. A reboot changes the
/// key, and every identity of the machine restarts with it. All zeros when neither file can be read.
pub fn host_id() -> [u8; 16] {
    let read = |paths: &[&str]| {
        paths.iter().find_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            let text = text.trim();
            (!text.is_empty()).then(|| text.to_owned())
        })
    };
    host_id_from(
        read(&["/etc/machine-id", "/var/lib/dbus/machine-id"]).as_deref(),
        read(&["/proc/sys/kernel/random/boot_id"]).as_deref(),
    )
}

/// What [`host_id`] makes of the two files. Without either the worker states no host and is accounted for alone.
pub fn host_id_from(machine: Option<&str>, boot: Option<&str>) -> [u8; 16] {
    let mut out = [0u8; 16];
    let digest = match (machine, boot) {
        (Some(machine), Some(boot)) => {
            let mut hasher = blake3::Hasher::new_derive_key("sentinel host id machine+boot v1");
            hasher.update(&(machine.len() as u64).to_le_bytes());
            hasher.update(machine.as_bytes());
            hasher.update(boot.as_bytes());
            hasher.finalize()
        }
        (Some(machine), None) => blake3::hash(machine.as_bytes()),
        (None, Some(boot)) => {
            let mut hasher = blake3::Hasher::new_derive_key("sentinel host id boot v1");
            hasher.update(boot.as_bytes());
            hasher.finalize()
        }
        (None, None) => return out,
    };
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_key_separates_clones_and_joins_identities_on_one_boot() {
        let machine = Some("0123456789abcdef0123456789abcdef");
        let one = host_id_from(machine, Some("boot-a"));
        // Identities of one machine in one boot state the same key.
        assert_eq!(one, host_id_from(machine, Some("boot-a")));
        // A clone keeps the machine id but boots its own kernel.
        assert_ne!(one, host_id_from(machine, Some("boot-b")));
        // A container may show only one of the two, and neither alone collides with the other or with the joined key.
        let keys = [
            one,
            host_id_from(machine, None),
            host_id_from(None, Some("boot-a")),
        ];
        assert!(keys.iter().all(|k| *k != [0u8; 16]));
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2]);
        assert_ne!(keys[1], keys[2]);
        // Nothing readable is the unreported host, never a shared key.
        assert_eq!(host_id_from(None, None), [0u8; 16]);
        // The joined key cannot be forged by moving bytes between the two ids.
        assert_ne!(
            host_id_from(Some("ab"), Some("c")),
            host_id_from(Some("a"), Some("bc"))
        );
    }
}
