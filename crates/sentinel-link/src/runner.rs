//! Runner mode's policy, and where a repository's runners are registered. The provisioning itself is the
//! controller's `runners` module.

use std::sync::Arc;

use sentinel_core::RunnerClass;
use sentinel_github::runner::Scope;

/// A runner that no job took within this bound is retired.
pub const DEFAULT_IDLE_MS: i64 = 120_000;

/// How often repositories are compared with GitHub, for the deliveries that never came.
pub const DEFAULT_RECONCILE_MS: i64 = 60_000;

/// GitHub's default runner group.
pub const DEFAULT_RUNNER_GROUP: u64 = 1;

/// What the deployment states about runner mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub classes: Arc<[RunnerClass]>,
    /// The organization runner group runners join. It must not admit public repositories.
    pub runner_group: u64,
    pub idle_ms: i64,
    pub reconcile_ms: i64,
}

impl Policy {
    pub fn new(classes: Arc<[RunnerClass]>) -> Self {
        Self {
            classes,
            runner_group: DEFAULT_RUNNER_GROUP,
            idle_ms: DEFAULT_IDLE_MS,
            reconcile_ms: DEFAULT_RECONCILE_MS,
        }
    }
}

/// Where this repository's runners are registered. A personal namespace has no organization, so its
/// runners belong to the repository.
pub(crate) fn scope<'a>(remote: &'a str, login: &'a str, personal: bool) -> Option<Scope<'a>> {
    if personal {
        let (owner, repo) = github_owner_repo(remote)?;
        return Some(Scope::Repository { owner, repo });
    }
    Some(Scope::Organization(login))
}

/// `owner` and `repository` of an `https://github.com/owner/repository(.git)` remote. Anything else
/// (a self-hosted forge, another host, a credential in the URL) is not a GitHub repository this
/// build can register a runner for.
pub(crate) fn github_owner_repo(remote: &str) -> Option<(&str, &str)> {
    let rest = remote
        .strip_prefix("https://github.com/")
        .or_else(|| remote.strip_prefix("ssh://git@github.com/"))?;
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let (owner, repo) = rest.split_once('/')?;
    let valid = |part: &str| {
        !part.is_empty()
            && part.len() <= 100
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    (valid(owner) && valid(repo)).then_some((owner, repo))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_github_remote_spells_the_owner_and_repository_and_nothing_else_does() {
        for remote in [
            "https://github.com/acme/app.git",
            "ssh://git@github.com/acme/app.git",
            "https://github.com/acme/app",
        ] {
            assert_eq!(github_owner_repo(remote), Some(("acme", "app")), "{remote}");
        }
        for other in [
            "https://gitlab.com/acme/app.git",
            "https://github.com/acme",
            "https://github.com/acme/app/extra",
            "https://token@github.com/acme/app.git",
            "https://github.com/../app.git",
            "https://forge.example/acme/app.git",
        ] {
            assert_eq!(github_owner_repo(other), None, "{other}");
        }
    }

    #[test]
    fn a_personal_namespace_registers_at_the_repository_and_an_organization_at_itself() {
        assert_eq!(
            scope("https://github.com/acme/app.git", "acme", false),
            Some(Scope::Organization("acme"))
        );
        assert_eq!(
            scope("https://github.com/acme/app.git", "acme", true),
            Some(Scope::Repository {
                owner: "acme",
                repo: "app"
            })
        );
        assert_eq!(scope("https://gitlab.com/acme/app.git", "acme", true), None);
    }
}
