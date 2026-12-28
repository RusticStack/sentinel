//! On which day a person last looked at an organization, for its administrators.

use std::{
    collections::HashSet,
    hash::{BuildHasher, RandomState},
    sync::Mutex,
};

use sentinel_core::{UnixMillis, UserId};

const DAY_MS: i64 = 86_400_000;
/// Forgetting costs one read of the store for each that is asked about again.
const MOST: usize = 4096;

/// What was noted since the start, so that every other request of the day costs one look here.
#[derive(Default)]
pub(crate) struct Visits {
    keys: RandomState,
    noted: Mutex<HashSet<u64>>,
}

impl Visits {
    /// Failing to note a visit is nothing to refuse a request for.
    pub(crate) fn note(
        &self,
        store: &sentinel_store::Store,
        user: UserId,
        url: &str,
        now: UnixMillis,
    ) {
        let Some(slug) = organization(url) else {
            return;
        };
        let day = now.0.div_euclid(DAY_MS);
        {
            let key = self.keys.hash_one((user.as_bytes(), slug, day));
            let mut noted = self.noted.lock().unwrap_or_else(|p| p.into_inner());
            if noted.contains(&key) {
                return;
            }
            if noted.len() >= MOST {
                noted.clear();
            }
            noted.insert(key);
        }
        let _ = sentinel_store::local_auth::here(store, user, slug, day);
    }
}

/// The organization a request names: `/tenants/{slug}/…` or `?tenant={slug}`.
fn organization(url: &str) -> Option<&str> {
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    path.split_once("/api/v1/tenants/")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
        .or_else(|| crate::routes::query_param(query, "tenant"))
        .filter(|slug| !slug.is_empty())
}

#[cfg(test)]
mod tests {
    use super::organization;

    #[test]
    fn a_request_names_its_organization_in_the_path_or_the_query() {
        for (url, named) in [
            ("/api/v1/tenants/acme/members?after=x", Some("acme")),
            ("/ci/api/v1/tenants/acme", Some("acme")),
            ("/api/v1/queue?limit=5&tenant=acme", Some("acme")),
            ("/api/v1/tenants", None),
            ("/api/v1/events?tenant=", None),
            ("/api/v1/runs", None),
        ] {
            assert_eq!(organization(url), named, "{url}");
        }
    }
}
