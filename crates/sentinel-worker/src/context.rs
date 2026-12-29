use std::path::{Path, PathBuf};

use sentinel_link::session::JobContext;
use sentinel_pipeline::{
    RunSpec,
    expr::{Context, DependencySummary, HashFilesError, Lookup, Phase, Value},
};

/// Brings the files `hash_files` is about to read up to date with what the steps did. On an error the host's copy
/// may be older than the steps, or cut short.
pub type Refresh<'a> = &'a dyn Fn(&[&str]) -> crate::Result<()>;

pub struct WorkerContext<'a> {
    pub job: &'a JobContext,
    pub spec: &'a RunSpec,
    pub workspace: PathBuf,
    /// Set when the steps run somewhere that does not share the host workspace (a microVM): called with the
    /// patterns before each `hash_files`, so a condition sees the files earlier steps wrote.
    refresh: Option<Refresh<'a>>,
}

impl<'a> WorkerContext<'a> {
    pub fn new(job: &'a JobContext, spec: &'a RunSpec, workspace: &Path) -> Self {
        WorkerContext {
            job,
            spec,
            workspace: workspace.to_path_buf(),
            refresh: None,
        }
    }

    pub fn with_refresh(mut self, refresh: Refresh<'a>) -> Self {
        self.refresh = Some(refresh);
        self
    }
}

impl Context for WorkerContext<'_> {
    fn phase(&self) -> Phase {
        Phase::Worker
    }

    // Unknown fields are Unresolved, never defaulted: preparation fails naming the field.
    fn lookup(&self, path: &[String]) -> Lookup {
        let key: Vec<&str> = path.iter().map(String::as_str).collect();
        let value = match key.as_slice() {
            ["event", field] => match self.job.event.lookup(field, &self.job.sha) {
                Some(value) => value,
                None => return Lookup::Unresolved,
            },
            ["repo", "id"] => Value::Str(self.job.repo.to_string()),
            ["repo", "name"] => Value::Str(self.job.repo_name.clone()),
            ["run", "id"] => Value::Str(self.job.run.to_string()),
            ["job", "id"] => Value::Str(self.job.job.to_string()),
            ["job", "name"] => Value::Str(self.job.job_name.clone()),
            ["needs", name, "result"] => match self.job.needs.iter().find(|(n, _)| n == name) {
                Some((_, outcome)) => Value::Str(outcome.as_str().to_owned()),
                None => return Lookup::Unresolved,
            },
            ["inputs", name] => match self.spec.inputs.iter().find(|(n, _)| n == name) {
                Some((_, value)) => value.expr_value(),
                None => return Lookup::Unresolved,
            },
            _ => return Lookup::Unresolved,
        };
        Lookup::Value(value)
    }

    fn dependency_summary(&self) -> Option<DependencySummary> {
        Some(DependencySummary {
            all_succeeded: self.job.needs.iter().all(|(_, o)| o.is_success()),
            any_failed: self.job.needs.iter().any(|(_, o)| !o.is_success()),
        })
    }

    fn cancelled(&self) -> Option<bool> {
        Some(self.job.cancelled)
    }

    fn hash_files(&self, patterns: &[&str]) -> Result<String, HashFilesError> {
        if let Some(refresh) = self.refresh {
            refresh(patterns).map_err(|_| {
                HashFilesError::Io("the steps' files could not be copied out of the sandbox".into())
            })?;
        }
        sentinel_pipeline::hash_files(&self.workspace, patterns)
    }
}
