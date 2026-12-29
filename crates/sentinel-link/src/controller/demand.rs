//! Which caches the controller should have a copy of: those that a machine which uses the cache lacks.

use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
};

use sentinel_cache::remote::{Need, Upload};
use sentinel_core::{UnixMillis, WorkerId};
use sentinel_protocol::cache::Class;

/// Of one organization, so that none can push out what is known of another one's machines.
const MAX_USES: usize = 2048;
const MAX_COPIES: usize = 512;
const USED_FOR_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const COPY_EVERY_MS: i64 = 60 * 60 * 1000;
/// Of one organization within [`COPY_EVERY_MS`], about half of what the controller writes in that time. All share its pace
/// and its store, which forgets the oldest copy, whoever it belongs to.
const MAX_COPY_BYTES: u64 = 36 << 30;

/// That a machine looked for a cache or stored it.
struct Use {
    family: [u8; 32],
    cache: [u8; 32],
    worker: WorkerId,
    at: UnixMillis,
    /// It has the cache, or can fetch it.
    has: bool,
}

#[derive(Default)]
struct Tenant {
    uses: VecDeque<Use>,
    copies: VecDeque<([u8; 32], UnixMillis, u64)>,
}

impl Tenant {
    fn note(&mut self, used: Use) {
        self.uses.retain(|earlier| {
            used.at.0 - earlier.at.0 < USED_FOR_MS
                && (earlier.cache != used.cache || earlier.worker != used.worker)
        });
        if self.uses.len() == MAX_USES {
            self.uses.pop_front();
        }
        self.uses.push_back(used);
    }
}

/// Kept in memory only: after a restart, a machine is known again once it has looked for the cache or stored it.
#[derive(Default)]
pub(super) struct Demand(Mutex<HashMap<[u8; 16], Tenant>>);

impl Demand {
    /// `served`: the controller has a copy for it.
    pub(super) fn asked(&self, worker: WorkerId, need: &Need, served: bool, now: UnixMillis) {
        let mut tenants = self.0.lock().unwrap_or_else(|p| p.into_inner());
        tenants.entry(need.tenant).or_default().note(Use {
            family: need.family(),
            cache: need.cache(),
            worker,
            at: now,
            has: served,
        });
    }

    /// The other machines that use the cache and lack what this one has stored.
    pub(super) fn lacking(
        &self,
        worker: WorkerId,
        upload: &Upload,
        now: UnixMillis,
    ) -> Vec<WorkerId> {
        let (family, cache) = (upload.family(), upload.cache());
        let mut tenants = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let tenant = tenants.entry(upload.tenant).or_default();
        tenant.note(Use {
            family,
            cache,
            worker,
            at: now,
            has: true,
        });
        let mut lacking = Vec::new();
        for used in tenant.uses.iter().filter(|used| used.family == family) {
            if used.worker != worker && !lacking.contains(&used.worker) {
                lacking.push(used.worker);
            }
        }
        lacking.retain(|worker| {
            !tenant
                .uses
                .iter()
                .any(|used| used.has && used.cache == cache && used.worker == *worker)
        });
        lacking
    }

    /// Whether the copy may be made now. One an hour for each cache; what a lock file names is a cache of its own.
    pub(super) fn due(&self, upload: &Upload, now: UnixMillis) -> bool {
        let id = if upload.class == Class::Dependencies.to_u8() {
            upload.cache()
        } else {
            upload.family()
        };
        let mut tenants = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let copies = &mut tenants.entry(upload.tenant).or_default().copies;
        copies.retain(|(_, at, _)| now.0 - at.0 < COPY_EVERY_MS);
        let bytes = copies.iter().fold(upload.total, |sum, (_, _, bytes)| {
            sum.saturating_add(*bytes)
        });
        // Without room to remember one more, the hour could not be kept.
        if copies.len() == MAX_COPIES
            || bytes > MAX_COPY_BYTES
            || copies.iter().any(|(copied, _, _)| *copied == id)
        {
            return false;
        }
        copies.push_back((id, now, upload.total));
        true
    }
}

#[cfg(test)]
mod tests {
    use sentinel_cache::remote::{ARCH_X86_64, OS_LINUX};
    use sentinel_protocol::cache::Trust;

    use super::*;

    const NOW: UnixMillis = UnixMillis(1_000_000_000_000);

    fn cache(tenant: u8, class: Class, key: &str) -> Upload {
        Upload {
            attempt: [0; 16],
            tenant: [tenant; 16],
            repo: [1; 16],
            class: class.to_u8(),
            trust: Trust::Protected.to_u8(),
            os: OS_LINUX,
            arch: ARCH_X86_64,
            toolchain: [0; 32],
            name: "deps".to_owned(),
            key: key.to_owned(),
            total: 0,
        }
    }

    fn need(upload: &Upload) -> Need {
        Need {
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
        }
    }

    #[test]
    fn a_machine_counts_for_the_caches_it_uses_and_no_others() {
        let (demand, asker, holder) = (Demand::default(), WorkerId::new(), WorkerId::new());
        let first = cache(1, Class::Dependencies, "first");
        demand.asked(asker, &need(&first), false, NOW);
        let next = cache(1, Class::Dependencies, "next");
        assert_eq!(demand.lacking(holder, &next, NOW), [asker]);
        assert_eq!(demand.lacking(asker, &next, NOW), [holder; 0]);

        let others = [
            Upload {
                tenant: [2; 16],
                ..next.clone()
            },
            Upload {
                repo: [2; 16],
                ..next.clone()
            },
            Upload {
                trust: Trust::PullRequest.to_u8(),
                ..next.clone()
            },
            Upload {
                class: Class::Downloads.to_u8(),
                ..next.clone()
            },
            Upload {
                arch: ARCH_X86_64 + 1,
                ..next.clone()
            },
            Upload {
                toolchain: [1; 32],
                ..next.clone()
            },
            Upload {
                name: "other".into(),
                ..next.clone()
            },
        ];
        for other in &others {
            assert_eq!(demand.lacking(holder, other, NOW), [asker; 0]);
        }
    }

    #[test]
    fn a_machine_that_has_the_cache_or_was_long_away_lacks_nothing() {
        let (demand, asker, holder) = (Demand::default(), WorkerId::new(), WorkerId::new());
        let built = cache(1, Class::Compiler, "built");
        demand.asked(asker, &need(&built), false, NOW);
        assert_eq!(demand.lacking(holder, &built, NOW), [asker]);
        demand.asked(asker, &need(&built), true, NOW);
        assert_eq!(demand.lacking(holder, &built, NOW), [asker; 0]);
        // Its own disk lost it, and the controller had none.
        demand.asked(asker, &need(&built), false, NOW);
        assert_eq!(demand.lacking(holder, &built, NOW), [asker]);
        demand.lacking(asker, &built, NOW);
        assert_eq!(demand.lacking(holder, &built, NOW), [asker; 0]);

        let next = cache(1, Class::Compiler, "next");
        let week = UnixMillis(NOW.0 + USED_FOR_MS);
        assert_eq!(demand.lacking(holder, &next, NOW), [asker]);
        assert_eq!(demand.lacking(holder, &next, week), [asker; 0]);
    }

    #[test]
    fn a_cache_is_copied_once_an_hour_and_a_new_lock_file_at_once() {
        let demand = Demand::default();
        let hour = UnixMillis(NOW.0 + COPY_EVERY_MS);
        for (class, at_once) in [(Class::Dependencies, true), (Class::Compiler, false)] {
            assert!(demand.due(&cache(1, class, "a"), NOW));
            assert!(!demand.due(&cache(1, class, "a"), NOW));
            assert_eq!(demand.due(&cache(1, class, "b"), NOW), at_once);
            assert!(demand.due(&cache(1, class, "a"), hour));
        }
    }

    #[test]
    fn an_organization_has_a_bound_for_what_is_copied_in_an_hour() {
        let demand = Demand::default();
        let large = |tenant, key| Upload {
            total: MAX_COPY_BYTES / 3,
            ..cache(tenant, Class::Dependencies, key)
        };
        for key in ["a", "b", "c"] {
            assert!(demand.due(&large(1, key), NOW));
        }
        assert!(!demand.due(&large(1, "d"), NOW));
        assert!(demand.due(&large(2, "d"), NOW));
        assert!(demand.due(&large(1, "d"), UnixMillis(NOW.0 + COPY_EVERY_MS)));
    }

    #[test]
    fn an_organization_with_many_caches_forgets_its_own_oldest_only() {
        let (demand, asker, holder) = (Demand::default(), WorkerId::new(), WorkerId::new());
        let named = |tenant, name: String| Upload {
            name,
            ..cache(tenant, Class::Dependencies, "key")
        };
        let (theirs, ours) = (named(1, "theirs".into()), named(2, "first".into()));
        demand.asked(asker, &need(&theirs), false, NOW);
        demand.asked(asker, &need(&ours), false, NOW);
        for n in 0..MAX_USES {
            demand.asked(asker, &need(&named(2, n.to_string())), false, NOW);
        }
        assert_eq!(demand.lacking(holder, &ours, NOW), [asker; 0]);
        assert_eq!(demand.lacking(holder, &theirs, NOW), [asker]);

        for n in 0..MAX_COPIES {
            assert!(demand.due(&named(2, n.to_string()), NOW));
        }
        assert!(!demand.due(&ours, NOW));
        assert!(demand.due(&theirs, NOW));
    }
}
