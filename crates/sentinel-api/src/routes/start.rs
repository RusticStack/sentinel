//! What somebody can start by hand from a repository: its branches, and the pipelines of the file at the tip of one of them
//! with the inputs each asks for. The run itself is made by `POST /tenants/{slug}/repos/{name}/runs`, which gets back
//! `source` as it is here, so it runs the commit whose form the person filled in.

use std::time::{Duration, Instant};

use sentinel_core::auth::{Permissions, Scopes};
use sentinel_git::Error as GitError;
use sentinel_pipeline::{CompiledPipeline, InputKind, InputSpec, InputValue};
use sentinel_protocol::source::ref_matches;
use sentinel_store::{auth as authz, lookup};
use serde_json::{Value, json};

use super::{Route, decoded, identify, ok, store_error};
use crate::State;
use crate::auth;
use crate::first_pipeline::{compile, refused, source};
use crate::http::Request;
use crate::repositories::conflict;

const READ_BUDGET: Duration = Duration::from_secs(20);
/// Names in one answer. The tip of any other branch is still found by its name.
const MAX_BRANCHES: usize = 1000;

/// `GET /tenants/{slug}/repos/{name}/start?branch=`
pub(super) fn view(state: &State, request: &Request, slug: &str, name: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let asked = decoded(query, "branch")?;
    let repo = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            authz::require_repo(c, who.principal, repo, Permissions::RUN)?;
            Ok(repo)
        })
        .map_err(store_error)?;
    let binding = source(state, repo)?;
    let Some(sources) = &state.sources else {
        return Err(refused(GitError::UnsupportedPlatform));
    };
    let bound = &binding.metadata.binding;
    let deadline = Instant::now() + READ_BUDGET;
    let slot = crate::repositories::lookup(state, binding.tenant)?;
    request.yield_handler();
    let found = sources
        .0
        .branches(&binding, READ_BUDGET)
        .map(|mut branches| {
            // A run of any other one would be refused.
            branches.tips.retain(|(name, _)| {
                let name = format!("refs/heads/{name}");
                bound
                    .allowed_refs
                    .iter()
                    .any(|allowed| ref_matches(allowed, &name))
            });
            // The default one first, where a person looks for it.
            branches
                .tips
                .sort_by_key(|(name, _)| Some(name) != branches.default.as_ref());
            let tip = match &asked {
                Some(asked) => branches.tips.iter().find(|(name, _)| name == asked),
                None => branches.tips.first(),
            }
            .cloned();
            let file = tip.as_ref().map(|(name, sha)| {
                sources.0.source_file(
                    &binding,
                    sha,
                    Some(&format!("refs/heads/{name}")),
                    &bound.pipeline_path,
                    sentinel_protocol::limits::MAX_PIPELINE_FILE_BYTES,
                    deadline.saturating_duration_since(Instant::now()),
                )
            });
            (branches, tip, file)
        });
    drop(slot);
    request.resume_handler();
    let (branches, tip, file) = found.map_err(refused)?;
    if let (Some(asked), None) = (&asked, &tip) {
        return Err(conflict(
            "no_branch",
            format!("the repository has no branch `{asked}` that its source builds"),
        ));
    }
    let mut answer = json!({
        "path": bound.pipeline_path,
        "default_branch": branches.default,
        "branches": branches
            .tips
            .iter()
            .take(MAX_BRANCHES)
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        "more_branches": branches.tips.len() > MAX_BRANCHES,
        "branch": null,
        "state": "empty",
        "error": null,
        "pipelines": [],
        "source": null,
    });
    let (Some((branch, sha)), Some(file)) = (tip, file) else {
        return ok(answer);
    };
    answer["branch"] = json!(branch);
    answer["source"] = json!({
        "sha": sha,
        "ref": format!("refs/heads/{branch}"),
    });
    let bytes = match file {
        Ok(bytes) => bytes,
        Err(GitError::Missing) => {
            answer["state"] = json!("missing");
            return ok(answer);
        }
        Err(error) => return Err(refused(error)),
    };
    match compile(&bytes) {
        Ok(pipelines) => {
            answer["state"] = json!("valid");
            answer["pipelines"] = pipelines.iter().map(pipeline).collect();
        }
        Err(error) => {
            answer["state"] = json!("invalid");
            answer["error"] = error;
        }
    }
    ok(answer)
}

fn pipeline(pipeline: &CompiledPipeline) -> Value {
    json!({
        "name": pipeline.name,
        "manual": pipeline.on.manual,
        "jobs": pipeline.jobs.iter().map(|job| &job.name).collect::<Vec<_>>(),
        "inputs": pipeline.inputs.iter().map(|(name, spec)| input(name, spec)).collect::<Vec<_>>(),
    })
}

fn input(name: &str, spec: &InputSpec) -> Value {
    let mut out = json!({
        "name": name,
        "type": spec.kind.type_name(),
        "description": spec.description,
        // Absent for one that must be given.
        "default": spec.default.as_ref().map(|value| match value {
            InputValue::Str(text) => json!(text),
            InputValue::Bool(on) => json!(on),
            InputValue::Int(number) => json!(number),
        }),
    });
    match &spec.kind {
        InputKind::Str {
            min_length,
            max_length,
        } => {
            out["min_length"] = json!(min_length);
            out["max_length"] = json!(max_length);
        }
        InputKind::Choice { values } => out["values"] = json!(values),
        InputKind::Int { min, max } => {
            out["min"] = json!(min);
            out["max"] = json!(max);
        }
        InputKind::Bool => {}
    }
    out
}
