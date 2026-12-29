//! What becomes of the jobs behind one that ended.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    Actor, DependencyPolicy, Event, JobId, JobState, Outcome, RepoId, RunId, TenantId, UnixMillis,
    dependency_decision,
};
use sentinel_pipeline::expr::{Context, DependencySummary, HashFilesError, Lookup, Phase, Value};

use crate::{
    Error, Result, jobs,
    runs::{self, SkipReason},
};

pub fn release_dependents(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    now: UnixMillis,
) -> Result<usize> {
    release_dependents_with(tx, tenant, run, now, &mut None)
}

pub(super) fn release_dependents_with(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    now: UnixMillis,
    cached: &mut Option<sentinel_pipeline::RunSpec>,
) -> Result<usize> {
    let mut states = runs::run_jobs(tx, tenant, run)?;
    if !states.iter().any(|(_, s)| *s == JobState::Blocked) {
        return Ok(0);
    }
    if cached.is_none() {
        *cached = Some(runs::get_run_spec(tx, tenant, run)?);
    }
    let spec = cached.as_ref().ok_or(Error::Corrupt("run_specs.spec"))?;
    let mut by_failure = failure_skips(&states, spec)?;
    // Asked only of a pipeline that filters: every other release goes without the query.
    let left_out = if spec.pipeline.filters_paths() {
        runs::left_out(tx, tenant, run)?
    } else {
        Vec::new()
    };
    let mut facts: Option<RunFacts> = None;
    let mut released = 0;
    for index in 0..states.len() {
        let (job, state) = states[index];
        if state != JobState::Blocked {
            continue;
        }
        let effective = |need: u16| effective_state(&states, &by_failure, usize::from(need));
        let Some(compiled) = spec.pipeline.jobs.get(index) else {
            return Err(Error::Corrupt("run_specs.spec"));
        };
        if compiled
            .needs
            .iter()
            .any(|need| usize::from(*need) >= index)
        {
            return Err(Error::Corrupt("run_specs.spec"));
        }
        let mut why = SkipReason::Condition;
        let event = match &compiled.spec.condition {
            // It waits for its turn like any other, or what needs it would start before what it needs.
            _ if left_out.contains(&job) => {
                if compiled
                    .needs
                    .iter()
                    .any(|need| !matches!(effective(*need), JobState::Terminal(_)))
                {
                    continue;
                }
                why = SkipReason::Paths;
                Event::Skip
            }
            None => {
                let mut decision = Some(true);
                for need in &compiled.needs {
                    match dependency_decision(DependencyPolicy::OnSuccess, effective(*need)) {
                        Some(true) => {}
                        Some(false) => {
                            decision = Some(false);
                            break;
                        }
                        None => {
                            decision = None;
                            break;
                        }
                    }
                }
                match decision {
                    Some(true) => Event::DependenciesSatisfied,
                    Some(false) => {
                        why = SkipReason::Dependency;
                        Event::Skip
                    }
                    None => continue,
                }
            }
            Some(condition) => {
                let mut summary = DependencySummary {
                    all_succeeded: true,
                    any_failed: false,
                };
                let mut results = Vec::with_capacity(compiled.needs.len());
                let mut waiting = false;
                for need in &compiled.needs {
                    let JobState::Terminal(counted) = effective(*need) else {
                        waiting = true;
                        break;
                    };
                    let need = usize::from(*need);
                    let JobState::Terminal(actual) = states[need].1 else {
                        return Err(Error::Corrupt("run_specs.spec"));
                    };
                    summary.all_succeeded &= counted.is_success();
                    summary.any_failed |= !counted.is_success();
                    results.push((spec.pipeline.jobs[need].name.as_str(), actual));
                }
                if waiting {
                    continue;
                }
                if facts.is_none() {
                    facts = Some(run_facts(tx, tenant, run)?);
                }
                let Some(facts) = facts.as_ref() else {
                    return Err(Error::Corrupt("run facts"));
                };
                if !condition.uses_status_function() && (!summary.all_succeeded || facts.cancelled)
                {
                    why = if summary.all_succeeded {
                        SkipReason::Canceled
                    } else {
                        SkipReason::Dependency
                    };
                    Event::Skip
                } else {
                    let context = ScheduleContext {
                        facts,
                        sha: &spec.source.sha,
                        run,
                        job,
                        job_name: &compiled.name,
                        inputs: &spec.inputs,
                        summary,
                        results,
                    };
                    match condition.eval(&context).map(|v| v.as_condition()) {
                        Ok(Some(true)) => Event::DependenciesSatisfied,
                        Ok(Some(false)) => Event::Skip,
                        Ok(None) | Err(_) => Event::ConditionFailed,
                    }
                }
            }
        };
        if event == Event::Skip {
            runs::set_skip(tx, tenant, job, why)?;
        }
        let next = if event == Event::DependenciesSatisfied {
            crate::approvals::proceed(tx, tenant, job, now)?
        } else {
            jobs::transition(tx, tenant, job, Actor::Controller, event, now)?
        };
        if next == JobState::Blocked {
            continue;
        }
        let ended_by_failure = next == JobState::Terminal(Outcome::Skipped)
            && compiled.needs.iter().any(|need| {
                matches!(
                    effective_state(&states, &by_failure, usize::from(*need)),
                    JobState::Terminal(o) if !o.is_success()
                )
            });
        states[index].1 = next;
        by_failure[index] = ended_by_failure;
        released += 1;
    }
    Ok(released)
}

fn effective_state(states: &[(JobId, JobState)], by_failure: &[bool], index: usize) -> JobState {
    if by_failure[index] {
        JobState::Terminal(Outcome::Failed)
    } else {
        states[index].1
    }
}

/// Jobs skipped because something before them failed count as failed for those behind them, so a skip never hides a
/// failure.
fn failure_skips(
    states: &[(JobId, JobState)],
    spec: &sentinel_pipeline::RunSpec,
) -> Result<Vec<bool>> {
    let mut blocked = vec![false; states.len()];
    for (index, (_, state)) in states.iter().enumerate() {
        if *state != JobState::Terminal(Outcome::Skipped) {
            continue;
        }
        let compiled = spec
            .pipeline
            .jobs
            .get(index)
            .ok_or(Error::Corrupt("run_specs.spec"))?;
        let mut by_failure = false;
        for need in &compiled.needs {
            let need = usize::from(*need);
            if need >= index {
                return Err(Error::Corrupt("run_specs.spec"));
            }
            by_failure |=
                blocked[need] || matches!(states[need].1, JobState::Terminal(o) if !o.is_success());
        }
        blocked[index] = by_failure;
    }
    Ok(blocked)
}

struct RunFacts {
    repo: RepoId,
    repo_name: String,
    cancelled: bool,
    event: sentinel_pipeline::EventValues,
}

fn run_facts(conn: &Connection, tenant: TenantId, run: RunId) -> Result<RunFacts> {
    let (repo, repo_name, cancelled): ([u8; 16], String, i64) = conn
        .prepare_cached(
            "SELECT r.repo_id, p.name, r.cancel_requested FROM runs r
             JOIN repos p ON p.id = r.repo_id AND p.tenant_id = r.tenant_id
             WHERE r.id = ?1 AND r.tenant_id = ?2",
        )?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(RunFacts {
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        repo_name,
        cancelled: cancelled != 0,
        event: crate::provenance::event_facts(conn, run)?,
    })
}

struct ScheduleContext<'a> {
    facts: &'a RunFacts,
    sha: &'a str,
    run: RunId,
    job: JobId,
    job_name: &'a str,
    /// The values this run was given, so a condition reads the same `inputs.<name>` a dispatch did.
    inputs: &'a [(String, sentinel_pipeline::InputValue)],
    summary: DependencySummary,
    results: Vec<(&'a str, Outcome)>,
}

impl Context for ScheduleContext<'_> {
    fn phase(&self) -> Phase {
        Phase::Schedule
    }

    fn lookup(&self, path: &[String]) -> Lookup {
        let key: Vec<&str> = path.iter().map(String::as_str).collect();
        Lookup::Value(match key.as_slice() {
            ["event", field] => match self.facts.event.lookup(field, self.sha) {
                Some(value) => value,
                None => return Lookup::Unresolved,
            },
            ["repo", "id"] => Value::Str(self.facts.repo.to_string()),
            ["repo", "name"] => Value::Str(self.facts.repo_name.clone()),
            ["run", "id"] => Value::Str(self.run.to_string()),
            ["job", "id"] => Value::Str(self.job.to_string()),
            ["job", "name"] => Value::Str(self.job_name.to_owned()),
            ["needs", name, "result"] => match self.results.iter().find(|(n, _)| n == name) {
                Some((_, outcome)) => Value::Str(outcome.as_str().to_owned()),
                None => return Lookup::Unresolved,
            },
            ["inputs", name] => match self.inputs.iter().find(|(n, _)| n == name) {
                Some((_, value)) => value.expr_value(),
                None => return Lookup::Unresolved,
            },
            _ => return Lookup::Unresolved,
        })
    }

    fn dependency_summary(&self) -> Option<DependencySummary> {
        Some(self.summary)
    }

    fn cancelled(&self) -> Option<bool> {
        Some(self.facts.cancelled)
    }

    fn hash_files(&self, _patterns: &[&str]) -> std::result::Result<String, HashFilesError> {
        Err(HashFilesError::UnsupportedPlatform)
    }
}
