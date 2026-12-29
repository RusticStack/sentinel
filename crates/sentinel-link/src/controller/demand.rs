//! Which caches the controller should have a copy of: those another worker looked for since the last copy was made.

use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
};

use sentinel_cache::remote::{Need, Upload};
use sentinel_core::WorkerId;

type Asked = VecDeque<([u8; 32], WorkerId)>;

/// Of one organization, so that none can push out what another one's workers asked for.
const MAX_ASKED: usize = 512;

/// Kept in memory only: after a restart, a worker that lacks a cache asks again.
#[derive(Default)]
pub(super) struct Demand(Mutex<HashMap<[u8; 16], Asked>>);

impl Demand {
    pub(super) fn asked(&self, worker: WorkerId, need: &Need) {
        let ask = (need.cache(), worker);
        let mut tenants = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let asked = tenants.entry(need.tenant).or_default();
        asked.retain(|earlier| *earlier != ask);
        if asked.len() == MAX_ASKED {
            asked.pop_front();
        }
        asked.push_back(ask);
    }

    /// Whether a worker other than this one, which has the cache now, is waiting for it. Whoever asked gets the copy that
    /// is made now, and has to ask again for the one after it.
    pub(super) fn take(&self, worker: WorkerId, upload: &Upload) -> bool {
        let cache = upload.cache();
        let mut tenants = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let Some(asked) = tenants.get_mut(&upload.tenant) else {
            return false;
        };
        let mut wanted = false;
        asked.retain(|(asked, by)| {
            wanted |= *asked == cache && *by != worker;
            *asked != cache
        });
        wanted
    }
}

#[cfg(test)]
mod tests {
    use sentinel_cache::remote::{ARCH_X86_64, OS_LINUX};

    use super::*;

    fn cache(tenant: u8, name: &str) -> (Need, Upload) {
        let upload = Upload {
            attempt: [0; 16],
            tenant: [tenant; 16],
            repo: [1; 16],
            class: 0,
            trust: 0,
            os: OS_LINUX,
            arch: ARCH_X86_64,
            toolchain: [0; 32],
            name: name.to_owned(),
            key: "key".to_owned(),
            total: 0,
        };
        let need = Need {
            attempt: [0; 16],
            tenant: upload.tenant,
            repo: upload.repo,
            class: upload.class,
            trust: upload.trust,
            os: upload.os,
            arch: upload.arch,
            toolchain: upload.toolchain,
            name: upload.name.clone(),
            key: upload.key.clone(),
            offset: 0,
            have: [0; 32],
        };
        (need, upload)
    }

    #[test]
    fn an_organization_that_asks_for_much_forgets_its_own_oldest_only() {
        let (demand, asker, holder) = (Demand::default(), WorkerId::new(), WorkerId::new());
        let (theirs, ours) = (cache(1, "theirs"), cache(2, "first"));
        demand.asked(asker, &theirs.0);
        demand.asked(asker, &ours.0);
        for n in 0..MAX_ASKED {
            demand.asked(asker, &cache(2, &n.to_string()).0);
        }
        assert!(!demand.take(holder, &ours.1));
        assert!(demand.take(holder, &cache(2, "0").1));
        assert!(demand.take(holder, &theirs.1));
    }
}
