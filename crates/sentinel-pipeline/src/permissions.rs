//! What a job's GitHub token may do. The words are those of a GitHub workflow's `permissions`; nothing is given that the
//! job does not name.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The variables a job with a token finds it in, which it therefore cannot set itself.
pub const TOKEN_VARIABLES: [&str; 3] = ["GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Scope {
    Actions = 0,
    Attestations = 1,
    Checks = 2,
    Contents = 3,
    Deployments = 4,
    Discussions = 5,
    Issues = 6,
    Packages = 7,
    Pages = 8,
    PullRequests = 9,
    SecurityEvents = 10,
    Statuses = 11,
}

impl Scope {
    pub const ALL: [Scope; 12] = [
        Scope::Actions,
        Scope::Attestations,
        Scope::Checks,
        Scope::Contents,
        Scope::Deployments,
        Scope::Discussions,
        Scope::Issues,
        Scope::Packages,
        Scope::Pages,
        Scope::PullRequests,
        Scope::SecurityEvents,
        Scope::Statuses,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Scope::Actions => "actions",
            Scope::Attestations => "attestations",
            Scope::Checks => "checks",
            Scope::Contents => "contents",
            Scope::Deployments => "deployments",
            Scope::Discussions => "discussions",
            Scope::Issues => "issues",
            Scope::Packages => "packages",
            Scope::Pages => "pages",
            Scope::PullRequests => "pull-requests",
            Scope::SecurityEvents => "security-events",
            Scope::Statuses => "statuses",
        }
    }

    /// The same permission in GitHub's REST API and in an App's settings.
    pub const fn api(self) -> &'static str {
        match self {
            Scope::PullRequests => "pull_requests",
            Scope::SecurityEvents => "security_events",
            other => other.as_str(),
        }
    }

    pub fn named(name: &str) -> Option<Scope> {
        Scope::ALL.into_iter().find(|scope| scope.as_str() == name)
    }

    /// The token is of the App that publishes Sentinel's own results. One that could write checks or commit statuses
    /// could turn a failed run green, also in the eyes of a rule that accepts only this App's.
    pub const fn writable(self) -> bool {
        !matches!(self, Scope::Checks | Scope::Statuses)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Access {
    Read = 0,
    Write = 1,
}

impl Access {
    pub const fn as_str(self) -> &'static str {
        match self {
            Access::Read => "read",
            Access::Write => "write",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Permission {
    pub scope: Scope,
    pub access: Access,
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.scope.as_str(), self.access.as_str())
    }
}
