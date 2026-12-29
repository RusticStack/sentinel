//! Which jobs a change concerns: the `paths` a pipeline or a job declares, against the files that changed.

use crate::{CompiledPipeline, policy::segments_match};

pub const MAX_PATH_PATTERNS: usize = 32;
pub const MAX_PATH_PATTERN_BYTES: usize = 256;
/// Every pattern of every job is tried on every file, and a repository chooses all three. A longer list is as good as an
/// unknown one: everything runs.
pub const MAX_CHANGED_FILES: usize = 3_000;

pub(crate) fn valid_pattern(pattern: &str) -> Result<(), &'static str> {
    let path = pattern.trim_prefix('!');
    if path.contains("${{") {
        return Err("may only use matrix values");
    }
    if path.starts_with('!') || !crate::schema::valid_relative_path(path) {
        return Err(
            "must be a relative path of 1-256 bytes without `.`, `..` or a trailing slash, after at most one `!`",
        );
    }
    if path.bytes().any(|b| b < 32 || b == 127) {
        return Err("must not contain control characters");
    }
    if path.split('/').any(|s| s != "**" && s.contains("**")) {
        return Err("must not contain `**` inside a segment");
    }
    Ok(())
}

struct Patterns<'a> {
    named: Vec<Vec<&'a str>>,
    left_out: Vec<Vec<&'a str>>,
}

impl<'a> Patterns<'a> {
    fn new(patterns: &'a [String]) -> Self {
        let mut out = Self {
            named: Vec::new(),
            left_out: Vec::new(),
        };
        for pattern in patterns {
            let (list, path) = match pattern.strip_prefix('!') {
                Some(path) => (&mut out.left_out, path),
                None => (&mut out.named, pattern.as_str()),
            };
            let mut segments: Vec<&str> = path.split('/').collect();
            // The name of a directory covers what is in it. Taken literally it would match nothing, and the job would
            // never run without anybody being told.
            if segments.last().is_some_and(|last| !last.contains('*')) {
                segments.push("**");
            }
            list.push(segments);
        }
        out
    }

    fn cover(&self, file: &[&str]) -> bool {
        (self.named.is_empty() || self.named.iter().any(|p| segments_match(p, file)))
            && !self.left_out.iter().any(|p| segments_match(p, file))
    }

    fn concern(&self, changed: &[Vec<&str>]) -> bool {
        changed.iter().any(|file| self.cover(file))
    }
}

impl CompiledPipeline {
    /// Whether anything here depends on which files changed.
    pub fn filters_paths(&self) -> bool {
        !self.paths.is_empty() || self.jobs.iter().any(|job| !job.spec.paths.is_empty())
    }

    /// For each job, whether the change concerns none of the files it declares. `definition` is the pipeline file: a job
    /// that a change redefines has not run as it now is, so then nothing is left out.
    pub fn left_out(&self, changed: &[String], definition: &str) -> Vec<bool> {
        if changed.len() > MAX_CHANGED_FILES || changed.iter().any(|file| file == definition) {
            return vec![false; self.jobs.len()];
        }
        let changed: Vec<Vec<&str>> = changed.iter().map(|f| f.split('/').collect()).collect();
        if !self.paths.is_empty() && !Patterns::new(&self.paths).concern(&changed) {
            return vec![true; self.jobs.len()];
        }
        // The cells of a matrix declare the same paths, one after another.
        let mut last: Option<(&[String], bool)> = None;
        self.jobs
            .iter()
            .map(|job| {
                let paths = job.spec.paths.as_slice();
                if paths.is_empty() {
                    return false;
                }
                if let Some((same, out)) = last
                    && same == paths
                {
                    return out;
                }
                let out = !Patterns::new(paths).concern(&changed);
                last = Some((paths, out));
                out
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn concerns(patterns: &[&str], file: &str) -> bool {
        let patterns: Vec<String> = patterns.iter().map(|p| (*p).to_owned()).collect();
        for pattern in &patterns {
            valid_pattern(pattern).unwrap();
        }
        Patterns::new(&patterns).concern(&[file.split('/').collect()])
    }

    #[test]
    fn patterns_name_files_directories_and_exceptions() {
        assert!(concerns(&["src/**"], "src/a/b.rs"));
        assert!(!concerns(&["src/**"], "docs/a.md"));
        assert!(concerns(&["*.md"], "README.md"));
        assert!(!concerns(&["*.md"], "docs/a.md"));
        assert!(concerns(&["**/*.md"], "docs/a.md"));
        assert!(concerns(&["**/*.md"], "README.md"));
        assert!(concerns(&["src"], "src/a/b.rs"));
        assert!(concerns(&["Cargo.lock"], "Cargo.lock"));
        assert!(!concerns(&["src/*"], "src/a/b.rs"));
        assert!(!concerns(&["src"], "srcs/a.rs"));
        assert!(concerns(
            &["app/[slug]/page one.tsx"],
            "app/[slug]/page one.tsx"
        ));
        assert!(!concerns(&["src", "!src/docs"], "src/docs/a.md"));
        assert!(concerns(&["src", "!src/docs"], "src/a.rs"));
        assert!(!concerns(&["!src/docs", "src"], "src/docs/a.md"));
        assert!(concerns(&["!docs", "!*.md"], "src/a.rs"));
        assert!(!concerns(&["!docs", "!*.md"], "docs/a.png"));
    }

    #[test]
    fn a_pattern_that_could_never_match_is_refused() {
        for bad in [
            "",
            "!",
            "!!a",
            "/src",
            "src/",
            "./src",
            "../src",
            "a//b",
            "a\\b",
            "a**/b",
            "a\nb",
            "${{ inputs.x }}/**",
        ] {
            assert!(valid_pattern(bad).is_err(), "{bad:?}");
        }
        assert!(valid_pattern(&"a".repeat(MAX_PATH_PATTERN_BYTES + 1)).is_err());
    }
}
