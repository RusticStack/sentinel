//! The `details_url` a check carries: where a person lands from the GitHub UI.
//!
//! The route contract is owned here and documented in `docs/checks.md`: the
//! web interface (whatever it is built with) serves `GET <base>/runs/<run id>`
//! and `GET <base>/runs/<run id>/jobs/<job id>` for the whole life of the
//! check, signed-out visitors included (it asks them to sign in and returns
//! them). Nothing else is promised, so no check ever links to a page that only
//! one implementation of the interface happens to serve. The page of a failed
//! run opens at its failed job, so its link stays right when the run goes on.

use sentinel_core::RunId;
use sentinel_store::checks::{AGGREGATE_SCOPE, Publication};

/// Path of the run page, relative to the configured base.
pub const RUN_ROUTE: &str = "/runs";
/// Path of a job, relative to its run.
pub const JOB_ROUTE: &str = "/jobs";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Details {
    base: Option<String>,
}

impl Details {
    /// `base` is the web interface's origin (`https://ci.example.com`); a
    /// trailing slash is dropped. Anything that is not an `http(s)` origin
    /// (empty, a path prefix, another scheme) means no links: the interface is
    /// served at the root of its origin, so a prefixed base would publish a
    /// link that never resolves and a completed check is never updated again.
    pub fn new(base: Option<String>) -> Details {
        Details {
            base: base
                .map(|url| url.trim_end_matches('/').to_owned())
                .filter(|url| is_web_origin(url)),
        }
    }

    /// The run page, or `None` without a base.
    pub fn run(&self, run: RunId) -> Option<String> {
        Some(format!("{}{RUN_ROUTE}/{run}", self.base.as_deref()?))
    }

    /// The link for one publication, by kind:
    ///
    /// - aggregate check of a run: the run page;
    /// - per-job check: the job on the run page;
    /// - a check that belongs to no run (a refused delivery): none.
    pub fn of(&self, publication: &Publication) -> Option<String> {
        let mut url = self.run(publication.run?)?;
        if publication.scope != AGGREGATE_SCOPE
            && publication.scope.parse::<sentinel_core::JobId>().is_ok()
        {
            url.push_str(&format!("{JOB_ROUTE}/{}", publication.scope));
        }
        Some(url)
    }
}

fn is_web_origin(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && sentinel_github::manifest::is_origin(url)
        && !url.contains(['?', '#'])
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::{CheckId, JobId, RepoId, TenantId};
    use sentinel_store::checks::{Conclusion, State, Status};

    fn publication(run: Option<RunId>, scope: &str) -> Publication {
        Publication {
            id: CheckId::new(),
            tenant: TenantId::new(),
            repo: RepoId::new(),
            run,
            delivery: None,
            scope: scope.to_owned(),
            name: "sentinel / ci".into(),
            head_sha: "0".repeat(40),
            external_id: String::new(),
            status: Status::Completed,
            conclusion: Some(Conclusion::Success),
            title: String::new(),
            summary: String::new(),
            check_run_id: None,
            check_suite_id: None,
            create_seq: None,
            seq: 1,
            published_seq: 0,
            state: State::Pending,
            reason: None,
            waits: None,
        }
    }

    #[test]
    fn each_check_kind_gets_its_documented_route() {
        let details = Details::new(Some("https://ci.example.com/".into()));
        let (run, job) = (RunId::new(), JobId::new());
        assert_eq!(
            details.of(&publication(Some(run), AGGREGATE_SCOPE)),
            Some(format!("https://ci.example.com/runs/{run}"))
        );
        assert_eq!(
            details.of(&publication(Some(run), &job.to_string())),
            Some(format!("https://ci.example.com/runs/{run}/jobs/{job}"))
        );
        // A refused delivery belongs to no run, so it has no page to link.
        assert_eq!(details.of(&publication(None, AGGREGATE_SCOPE)), None);
    }

    #[test]
    fn an_unrecognised_scope_links_the_run() {
        let details = Details::new(Some("https://ci.example.com".into()));
        let run = RunId::new();
        assert_eq!(
            details.of(&publication(Some(run), "not a job?x=1&y")),
            Some(format!("https://ci.example.com/runs/{run}"))
        );
    }

    #[test]
    fn a_base_that_is_not_a_web_origin_publishes_no_link_instead_of_a_dead_one() {
        let run = RunId::new();
        for base in [
            "https://ci.example.com/sentinel",
            "https://ci.example.com/sentinel/",
            "https://ci.example.com/?x=1",
            "https://ci.example.com#top",
            "ftp://ci.example.com",
            "ci.example.com",
        ] {
            let details = Details::new(Some(base.into()));
            assert_eq!(details.run(run), None, "{base}");
            assert_eq!(details.of(&publication(Some(run), AGGREGATE_SCOPE)), None);
        }
        for base in ["https://ci.example.com", "http://127.0.0.1:3000/"] {
            let details = Details::new(Some(base.into()));
            assert!(details.run(run).is_some(), "{base}");
        }
    }

    #[test]
    fn without_a_base_no_check_carries_a_link() {
        let run = RunId::new();
        for base in [None, Some(String::new()), Some("/".into())] {
            let details = Details::new(base);
            assert_eq!(details.run(run), None);
            assert_eq!(details.of(&publication(Some(run), AGGREGATE_SCOPE)), None);
        }
    }
}
