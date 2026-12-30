//! What a job in a microVM takes of its machine beyond the memory it asked for. The worker sets its limits by it and the
//! controller counts it against what the machine has, so both have to say the same.

/// The guest's kernel, its agent, what they allocate for the steps, and the memory the kernel keeps free. The guest runs
/// out as a whole before the steps reach their limit when this is too little, although files could be written out.
const GUEST: u64 = 192 << 20;
/// What the VMM holds itself, and the files a guest's disk is written to until they are written out.
const VMM: u64 = 192 << 20;
/// Above the limit from which on the kernel writes those files out before it gives more memory.
const GAP: u64 = 128 << 20;

/// What Windows itself takes beside the steps. A job on it is counted as one that asked for this much more.
pub const WINDOWS: u64 = 832 << 20;

/// The memory of the guest of a job that asked for `job` bytes. Its kernel describes every 4 KiB in 64 bytes, and the
/// steps may hold all they asked for beside that.
pub const fn guest_bytes(job: u64) -> u64 {
    job.saturating_add(GUEST).saturating_add(job / 64)
}

/// From here on the VM waits until its files are written out. All the guest can hold fits below, with the tables that
/// map it, one in the VMM and one in the machine's KVM.
pub const fn high_bytes(job: u64) -> u64 {
    guest_bytes(job)
        .saturating_add(VMM)
        .saturating_add(job / 256)
}

/// The most the VM of a job that asked for `job` bytes takes. The kernel slows down by the share a VM is above its
/// limit, so a larger one gets further above it before it stands still.
pub const fn reserved_bytes(job: u64) -> u64 {
    high_bytes(job).saturating_add(GAP).saturating_add(job / 64)
}

/// The most a job may ask for whose VM is to fit into `room` bytes.
pub const fn largest_job(room: u64) -> u64 {
    // In this order no product overflows.
    let left = room.saturating_sub(GUEST + VMM + GAP);
    left / 265 * 256 + left % 265 * 256 / 265
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_job_is_one_that_fits_and_hardly_a_larger_one_does() {
        for room in [1 << 20, 1 << 30, (8 << 30) + 12_345, 40 << 30, 1 << 50] {
            let job = largest_job(room);
            if job == 0 {
                assert!(room <= reserved_bytes(0));
                continue;
            }
            assert!(reserved_bytes(job) <= room, "{room}");
            assert!(reserved_bytes(job + 1024) > room, "{room}");
        }
        assert_eq!(largest_job(0), 0);
    }

    #[test]
    fn a_guest_can_hold_all_a_job_asked_for_beside_its_own_tables() {
        for job in [512u64 << 20, 8 << 30, 64 << 30] {
            let guest = guest_bytes(job);
            assert!(guest - guest / 64 >= job + (160 << 20));
        }
    }
}
