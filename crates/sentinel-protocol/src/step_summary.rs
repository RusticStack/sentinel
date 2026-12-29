//! The Markdown a step writes about itself: where it writes it, and how it travels.
//!
//! It is published as an artifact under a name no job can declare, one entry for each step, so it has the transfer, the
//! storage, the quota and the retention every artifact has. Nothing that lists artifacts shows it.

/// The artifact that holds a job's summaries: a declared name starts with a letter or a digit.
pub const ARTIFACT: &str = ".summary";
/// Where a step sees the directory it writes into. Every step of a job writes a file of its own there.
pub const MOUNT: &str = "/run/sentinel-summary";
/// The environment variable that names the step's own file.
pub const FILE_VAR: &str = "SENTINEL_SUMMARY";
/// How long a summary is kept, unless the repository's retention ends sooner.
pub const RETAIN_SECS: u64 = 90 * 24 * 3600;

/// The name of a step's file in [`MOUNT`].
pub fn file(index: usize) -> String {
    format!("{index}.md")
}

/// The artifact entry of a step's summary. It carries the step's id, so that a reader needs no run spec.
pub fn entry(index: u32, id: &str) -> String {
    format!("{index:03}-{id}.md")
}

/// The step an entry belongs to.
pub fn step_of(entry: &str) -> Option<(u32, &str)> {
    let (index, id) = entry.strip_suffix(".md")?.split_once('-')?;
    Some((index.parse().ok()?, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_names_its_step_and_sorts_by_it() {
        assert_eq!(step_of(&entry(7, "unit-tests")), Some((7, "unit-tests")));
        assert!(entry(9, "a") < entry(10, "a"));
        for other in ["7-a", "x-a.md", "7.md", "../7-a.md"] {
            assert_eq!(step_of(other), None, "{other}");
        }
    }
}
