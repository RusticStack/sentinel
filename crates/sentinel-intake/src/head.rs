//! Which branch a remote calls its default one. A forge's webhooks name it; of any other Git server nobody hears it
//! unless its HEAD is asked for.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use sentinel_core::RepoId;
use sentinel_store::{Error as StoreError, Store, forge_repos};

use crate::source::Binding;

/// How often it is asked for on its own, where nothing that is read anyway says it.
const ASKED_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
const RETRIED_AFTER: Duration = Duration::from_secs(60 * 60);

/// When each repository's HEAD is asked for next.
#[derive(Default)]
pub(crate) struct Heads(Mutex<HashMap<RepoId, Instant>>);

impl Heads {
    /// Whether to ask now. Whoever is told so is the only one for a day.
    pub fn due(&self, repo: RepoId) -> bool {
        let now = Instant::now();
        let mut next = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if next.get(&repo).is_some_and(|at| *at > now) {
            return false;
        }
        // One that is no longer used has no entry a day later.
        next.retain(|_, at| *at > now);
        next.insert(repo, now + ASKED_EVERY);
        true
    }

    /// The remote did not answer.
    pub fn failed(&self, repo: RepoId) {
        let mut next = self.0.lock().unwrap_or_else(|p| p.into_inner());
        next.insert(repo, Instant::now() + RETRIED_AFTER);
    }
}

/// Keeps what the remote just said: the branch without `refs/heads/`, or `None` when its HEAD is no branch. Takes the
/// writer only when that is news.
pub(crate) fn heard(
    store: &Store,
    binding: &Binding,
    branch: Option<&str>,
) -> Result<(), StoreError> {
    let repo = binding.repo;
    let branch = branch.filter(|branch| (1..=forge_repos::MAX_BRANCH).contains(&branch.len()));
    // A forge has named one, and its repositories always have one.
    if branch.is_none() && binding.forge.is_some() {
        return Ok(());
    }
    if store
        .read(|c| forge_repos::default_branch(c, repo))?
        .as_deref()
        == branch
    {
        return Ok(());
    }
    let branch = branch.map(str::to_owned);
    store
        .writer()
        .write(move |tx| forge_repos::set_default_branch(tx, repo, branch.as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_head_is_asked_for_once_a_day_and_sooner_only_after_a_failure() {
        let (heads, a, b) = (Heads::default(), RepoId::new(), RepoId::new());
        assert!(heads.due(a));
        assert!(!heads.due(a));
        assert!(heads.due(b), "each repository has its own day");
        let next = || heads.0.lock().unwrap()[&a] - Instant::now();
        assert!(next() > RETRIED_AFTER);
        heads.failed(a);
        assert!(!heads.due(a));
        assert!(next() <= RETRIED_AFTER);
    }
}
