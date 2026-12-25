//! Which of a tenant's repositories runner mode may serve, by what GitHub says of each now.

use std::collections::HashMap;

use sentinel_core::{TenantId, UnixMillis};
use sentinel_github::app::App;
use sentinel_store::{Store, runner_lease};

/// The remotes of a tenant's bound GitHub repositories, by whether runner mode serves them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Visibility {
    pub private: Vec<String>,
    /// Public or internal ones, and ones the App may not see: their jobs are refused.
    pub refused: Vec<String>,
}

#[derive(Debug)]
pub enum Error {
    Store(sentinel_store::Error),
    Github(sentinel_github::Error),
}

pub fn visibility(store: &Store, app: &App, tenant: TenantId) -> Result<Visibility, Error> {
    let bindings = store
        .read(|c| runner_lease::tenant_bindings(c, tenant))
        .map_err(Error::Store)?;
    let mut installations: HashMap<u64, HashMap<u64, bool>> = HashMap::new();
    let mut out = Visibility::default();
    for binding in bindings {
        let known = match installations.entry(binding.installation) {
            std::collections::hash_map::Entry::Occupied(known) => known.into_mut(),
            std::collections::hash_map::Entry::Vacant(slot) => slot.insert(
                app.repositories_private(
                    binding.installation,
                    binding.account,
                    UnixMillis::now().0,
                )
                .map_err(Error::Github)?,
            ),
        };
        if known.get(&binding.repository) == Some(&true) {
            out.private.push(binding.remote);
        } else {
            out.refused.push(binding.remote);
        }
    }
    Ok(out)
}
