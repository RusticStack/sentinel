use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use sentinel_core::TenantId;

use super::{Digest, Objects};

pub(super) type Pins = Arc<Mutex<HashMap<(TenantId, Digest), u64>>>;

pub(super) fn lock_pins(
    pins: &Pins,
) -> std::sync::MutexGuard<'_, HashMap<(TenantId, Digest), u64>> {
    pins.lock().unwrap_or_else(|p| p.into_inner())
}

pub(super) fn unpin(pins: &mut HashMap<(TenantId, Digest), u64>, key: (TenantId, Digest)) {
    if let Some(count) = pins.get_mut(&key) {
        *count -= 1;
        if *count == 0 {
            pins.remove(&key);
        }
    }
}

/// A counted pin over many objects. Reclamation skips every key while the guard lives; dropping it releases the counts in one pass.
pub struct ObjectPins {
    pins: Pins,
    keys: Vec<(TenantId, Digest)>,
}

impl Drop for ObjectPins {
    fn drop(&mut self) {
        let mut pins = lock_pins(&self.pins);
        for key in self.keys.drain(..) {
            unpin(&mut pins, key);
        }
    }
}

impl Objects {
    pub fn reader_active(&self, tenant: TenantId, digest: Digest) -> bool {
        lock_pins(&self.pins).contains_key(&(tenant, digest))
    }

    /// Pins a set of live objects without opening every file. The caller uses this when it must know the files
    /// cannot be removed across a long checksum or copy pass; opening every object would cost a file descriptor each.
    pub fn pin_objects(&self, keys: Vec<(TenantId, Digest)>) -> ObjectPins {
        let mut pins = lock_pins(&self.pins);
        for key in &keys {
            *pins.entry(*key).or_insert(0) += 1;
        }
        drop(pins);
        ObjectPins {
            pins: Arc::clone(&self.pins),
            keys,
        }
    }
}
