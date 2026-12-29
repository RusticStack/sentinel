//! A run started through the API: its commit, its inputs, its images, and the run itself.

use sentinel_core::{
    RepoId, RunId, UnixMillis,
    auth::{Permissions, Scopes},
};
use sentinel_pipeline::{PinnedSource, RunSpec};
use sentinel_protocol::{
    error::{ApiError, ErrorCode},
    idempotency::{Fingerprint, IdempotencyKey},
};
use sentinel_store::{
    Error as StoreError, auth as authz, checks, idempotency, lookup, provenance, runs, sources,
    status,
};
use serde::Deserialize;
use serde_json::Value;

use super::{Route, body, err, header_value, identify, json_text, parse, run_json, store_error};
use crate::{State, auth, http::Request};

#[derive(Default, Deserialize)]
struct SourceBody {
    repo: Option<String>,
    sha: Option<String>,
    #[serde(rename = "ref")]
    ref_name: Option<String>,
}

#[derive(Deserialize)]
struct DispatchBody {
    /// Absent: the file of the commit, which the controller reads from the repository's own source.
    #[serde(default)]
    pipeline: Option<String>,
    #[serde(default)]
    source: SourceBody,
    /// The named pipeline of the document to run; absent names the document's only pipeline.
    #[serde(default)]
    name: Option<String>,
    /// Typed values for the pipeline's declared inputs, checked against their bounds here.
    #[serde(default)]
    inputs: std::collections::BTreeMap<String, Value>,
    /// Run every task this run carries instead of serving a sealed result for it. A forced run seals
    /// nothing, so it behaves exactly as a pipeline that declares no `reuse:`.
    #[serde(default)]
    fresh: bool,
}

/// The pipeline a manual dispatch names, or the document's only pipeline.
fn select_pipeline(
    text: &str,
    name: Option<&str>,
) -> std::result::Result<sentinel_pipeline::CompiledPipeline, ApiError> {
    let mut pipelines = sentinel_pipeline::compile_document(text)
        .map_err(|e| err(ErrorCode::InvalidRequest, format!("pipeline: {e}")))?;
    match name {
        Some(name) => pipelines
            .into_iter()
            .find(|pipeline| pipeline.name.as_deref() == Some(name))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    format!("pipeline: the document declares no pipeline `{name}`"),
                )
            }),
        None => match pipelines.len() {
            1 => Ok(pipelines.pop().expect("one pipeline")),
            n => Err(err(
                ErrorCode::InvalidRequest,
                format!("pipeline: the document declares {n} pipelines; name one"),
            )),
        },
    }
}

/// The typed values a manual dispatch passes, refused against the declaration that bounds them.
fn resolve_inputs(
    pipeline: &sentinel_pipeline::CompiledPipeline,
    provided: &std::collections::BTreeMap<String, Value>,
) -> std::result::Result<Vec<(String, sentinel_pipeline::InputValue)>, ApiError> {
    let typed = provided
        .iter()
        .map(|(name, value)| Ok((name.clone(), input_value(name, value)?)))
        .collect::<std::result::Result<Vec<_>, ApiError>>()?;
    pipeline
        .inputs
        .resolve(&typed)
        .map_err(|e| err(ErrorCode::InvalidRequest, e.to_string()))
}

fn input_value(
    name: &str,
    value: &Value,
) -> std::result::Result<sentinel_pipeline::InputValue, ApiError> {
    let found = match value {
        Value::String(s) => return Ok(sentinel_pipeline::InputValue::Str(s.clone())),
        Value::Bool(b) => return Ok(sentinel_pipeline::InputValue::Bool(*b)),
        Value::Number(n) => {
            return n
                .as_i64()
                .map(sentinel_pipeline::InputValue::Int)
                .ok_or_else(|| {
                    err(
                        ErrorCode::InvalidRequest,
                        format!("inputs.{name}: expected an integer"),
                    )
                });
        }
        Value::Null => "null",
        Value::Array(_) => "a sequence",
        Value::Object(_) => "a mapping",
    };
    Err(err(
        ErrorCode::InvalidRequest,
        format!("inputs.{name}: expected a string, boolean or integer, found {found}"),
    ))
}

/// A pipeline the controller read from the repository, and the commit and ref it is the file of.
pub(super) struct Committed {
    binding: sentinel_intake::source::Binding,
    repo: RepoId,
    ref_name: String,
    commit: String,
    pipeline: String,
}

/// For each of the listing, the ancestry and the file. The caller waits for all of them.
const COMMITTED_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

/// Reads the pipeline of the commit a manual run names, which has to be on a ref the source allows.
fn committed(
    state: &State,
    request: &Request,
    who: &auth::Identity,
    (slug, name): (&str, &str),
    wanted: &SourceBody,
) -> Result<Committed, ApiError> {
    use sentinel_git::{Cause, Error as Git};
    use sentinel_intake::resolve::Uncommitted;

    use crate::repositories::conflict as refused;
    // Judged again with the run: this one only decides whether to ask the source for the caller.
    let (tenant, repo, default_branch) = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            let tenant = authz::require_repo(c, who.principal, repo, Permissions::RUN)?;
            Ok((
                tenant,
                repo,
                sentinel_store::forge_repos::default_branch(c, repo)?,
            ))
        })
        .map_err(store_error)?;
    let none = || {
        refused(
            "no_source",
            "this repository has no source to read a pipeline from; send one with the run",
        )
    };
    let sources = state.sources.as_ref().ok_or_else(none)?;
    let binding = sources
        .0
        .source(repo)
        .map_err(store_error)?
        .ok_or_else(none)?;
    let terms = &binding.metadata.binding;
    if wanted
        .repo
        .as_ref()
        .is_some_and(|repo| *repo != terms.remote)
    {
        return Err(another_source());
    }
    let ref_name = match (&wanted.ref_name, &default_branch) {
        (Some(name), _) if name.starts_with("refs/") => name.clone(),
        (Some(branch), _) | (None, Some(branch)) => format!("refs/heads/{branch}"),
        (None, None) => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "source.ref: the default branch is not known; name the branch or tag",
            ));
        }
    };
    if !terms
        .allowed_refs
        .iter()
        .any(|allowed| sentinel_protocol::source::ref_matches(allowed, &ref_name))
    {
        return Err(ref_not_allowed(&ref_name, terms));
    }
    let slot = crate::repositories::lookup(state, tenant)?;
    request.yield_handler();
    let found = sources
        .0
        .committed(&binding, &ref_name, wanted.sha.as_deref(), COMMITTED_BUDGET);
    drop(slot);
    request.resume_handler();
    let found = found.map_err(|error| match error {
        Uncommitted::NoRef => refused("ref_missing", format!("the repository has no {ref_name}")),
        Uncommitted::NotOnRef
        | Uncommitted::Git(Git::Remote {
            cause: Cause::NotOnRef,
            ..
        }) => refused(
            "commit_not_on_ref",
            format!("the commit is not among the newest ones of {ref_name}; name the ref it is on"),
        ),
        Uncommitted::Git(Git::Missing) => refused(
            "no_pipeline",
            format!("the commit has no file {}", terms.pipeline_path),
        ),
        Uncommitted::Git(Git::TooLarge(_)) => {
            refused("too_large", "the pipeline file is over the size limit")
        }
        Uncommitted::Git(error @ Git::FetchLimit(_)) => refused("too_large", error.to_string()),
        Uncommitted::Git(Git::Io(e)) if e.kind() == std::io::ErrorKind::StorageFull => err(
            ErrorCode::StorageFull,
            "the controller's disk is too full to read a repository",
        ),
        Uncommitted::Git(Git::Remote {
            cause: Cause::Auth, ..
        }) => refused(
            "refused",
            "the Git server does not give the repository to its credential",
        ),
        Uncommitted::Git(Git::Preparation(_)) => err(
            ErrorCode::InvalidRequest,
            "source: the ref or the commit is malformed",
        ),
        Uncommitted::Git(Git::UnsupportedPlatform) => none(),
        Uncommitted::Git(_) => err(
            ErrorCode::UpstreamFailed,
            "the Git server did not answer in time; retry shortly",
        ),
    })?;
    let pipeline = String::from_utf8(found.file)
        .map_err(|_| err(ErrorCode::InvalidRequest, "pipeline: not UTF-8"))?;
    Ok(Committed {
        repo,
        ref_name,
        commit: found.commit,
        pipeline,
        binding,
    })
}

/// Where a run whose pipeline was sent along fetches its commit. What is wrong with the request is said only to somebody who
/// may start runs of the repository; the run is judged again when it is made.
fn sent_remote(
    state: &State,
    who: &auth::Identity,
    (slug, name): (&str, &str),
    wanted: &SourceBody,
) -> Result<String, ApiError> {
    let source = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            authz::require_repo(c, who.principal, repo, Permissions::RUN)?;
            match sources::load_metadata(c, repo) {
                Ok(source) => Ok(Some(source)),
                Err(StoreError::NotFound) => Ok(None),
                Err(error) => Err(error),
            }
        })
        .map_err(store_error)?;
    match (source, &wanted.repo) {
        (Some(source), repo) => {
            let own = &source.binding.remote;
            if repo
                .as_ref()
                .is_some_and(|repo| repo != own && !source.former.contains(repo))
            {
                return Err(another_source());
            }
            if let Some(name) = &wanted.ref_name
                && !source.binding.allows(name)
            {
                return Err(ref_not_allowed(name, &source.binding));
            }
            Ok(own.clone())
        }
        (None, Some(repo)) if repo.contains("://") || sources::manual_remote_allowed(repo) => {
            Ok(repo.clone())
        }
        (None, _) => Err(err(
            ErrorCode::InvalidRequest,
            "source.repo: this repository has no source of its own; name a whole address, such as \
             https://git.example.com/team/app.git",
        )),
    }
}

fn another_source() -> ApiError {
    err(
        ErrorCode::InvalidRequest,
        "source.repo: not this repository's source; leave it out",
    )
}

fn ref_not_allowed(name: &str, terms: &sentinel_protocol::source::Binding) -> ApiError {
    crate::repositories::conflict(
        "ref_not_allowed",
        format!(
            "{name} is not a ref this repository builds; its source allows {}",
            terms.allowed_refs.join(", ")
        ),
    )
}

/// Refuses a run whose jobs would not get the GitHub token they declare, before it exists and in the same words.
fn require_tokens(
    state: &State,
    request: &Request,
    who: &auth::Identity,
    from: &Committed,
    spec: &RunSpec,
) -> Result<(), ApiError> {
    let mut declared = spec
        .pipeline
        .jobs
        .iter()
        .filter(|job| !job.spec.permissions.is_empty())
        .peekable();
    if declared.peek().is_none() {
        return Ok(());
    }
    let withheld = state
        .store
        .read(|c| {
            for job in declared {
                let permissions = &job.spec.permissions;
                if let Some(why) = sentinel_store::job_tokens::withheld_from(
                    c,
                    who.principal,
                    from.repo,
                    &from.ref_name,
                    permissions,
                )? {
                    return Ok(Some(format!("jobs.{}.{why}", job.name)));
                }
            }
            Ok(None)
        })
        .map_err(store_error)?;
    if let Some(why) = withheld {
        return Err(err(ErrorCode::Forbidden, why).with_detail("reason", "token_withheld"));
    }
    let Some(sources) = &state.sources else {
        return Err(err(ErrorCode::Internal, "controller fault"));
    };
    let slot = crate::repositories::lookup(state, from.binding.tenant)?;
    request.yield_handler();
    let ungranted = sources.0.ungranted(&from.binding, spec);
    drop(slot);
    request.resume_handler();
    match ungranted.map_err(store_error)? {
        Ok(None) => Ok(()),
        Ok(Some(why)) => Err(crate::repositories::conflict("app_permission", why)),
        Err(_) => Err(err(
            ErrorCode::UpstreamFailed,
            "GitHub did not say what the App may do; retry shortly",
        )),
    }
}

/// Gives every image named by tag the digest its registry has for it now, which the run records.
fn resolve_tags(
    state: &State,
    request: &Request,
    who: &auth::Identity,
    (slug, name): (&str, &str),
    from: Option<&Committed>,
    spec: &mut RunSpec,
) -> Result<(), ApiError> {
    use sentinel_intake::{
        images::Error as Image,
        pin::{Questions, Unpinned},
    };
    use sentinel_store::secrets::Login;
    let mut questions = Questions::default();
    let open = questions
        .of(spec, |job, secret| match (from, &state.sources) {
            (Some(from), Some(sources)) => sources.0.registry_auth(from.repo, job, secret),
            _ => Ok(Login::Missing),
        })
        .map_err(store_error)?
        .map_err(|why| err(ErrorCode::InvalidRequest, format!("pipeline: {why}")))?;
    if open.is_empty() {
        return Ok(());
    }
    // Judged again with the run: this one only decides whether to ask a registry for the caller.
    let tenant = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            authz::require_repo(c, who.principal, repo, Permissions::RUN)
        })
        .map_err(store_error)?;
    let slot = crate::repositories::lookup(state, tenant)?;
    request.yield_handler();
    let answers = state.images.digests(questions.wanted());
    drop(slot);
    request.resume_handler();
    match open.settle(spec, &answers).map_err(store_error)? {
        Ok(()) => Ok(()),
        Err(Unpinned {
            field,
            why: Image::Refused(why),
        }) => Err(err(
            ErrorCode::InvalidRequest,
            format!("pipeline: {field}: {why}"),
        )),
        Err(Unpinned {
            field,
            why: Image::Unavailable { why, pause },
        }) => {
            let again = match pause.as_secs().div_ceil(60) {
                0 | 1 => "shortly".to_owned(),
                minutes => format!("in {minutes} minutes"),
            };
            Err(err(
                ErrorCode::UpstreamFailed,
                format!("{field}: {why}; retry {again}"),
            ))
        }
    }
}

pub(super) fn dispatch_run(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let logs = who.scopes.contains(Scopes::LOGS_READ);
    let key = header_value(request, "idempotency-key")
        .map(|raw| {
            IdempotencyKey::parse(raw)
                .map_err(|_| err(ErrorCode::InvalidRequest, "malformed Idempotency-Key"))
        })
        .transpose()?;
    let bytes = body(request)?;
    let fingerprint = Fingerprint::of(&bytes);
    let dispatch: DispatchBody = parse(&bytes)?;
    if dispatch
        .pipeline
        .as_ref()
        .is_some_and(|text| text.len() > sentinel_protocol::limits::MAX_PIPELINE_FILE_BYTES)
    {
        return Err(
            err(ErrorCode::PayloadTooLarge, "pipeline too large").with_detail(
                "limit_bytes",
                sentinel_protocol::limits::MAX_PIPELINE_FILE_BYTES,
            ),
        );
    }
    let committed = match dispatch.pipeline {
        Some(_) => None,
        None => Some(committed(
            state,
            request,
            &who,
            (slug, name),
            &dispatch.source,
        )?),
    };
    let text = match (&dispatch.pipeline, &committed) {
        (Some(text), _) => text,
        (None, Some(committed)) => &committed.pipeline,
        (None, None) => unreachable!("read above when none was sent"),
    };
    let compiled = select_pipeline(text, dispatch.name.as_deref())?;
    if committed.is_some() && !compiled.on.admits(&sentinel_pipeline::Event::manual()) {
        return Err(crate::repositories::conflict(
            "no_trigger",
            "the pipeline of this commit does not have `manual` in `on`",
        ));
    }
    // A value the declaration does not allow is refused here, before any run exists.
    let inputs = resolve_inputs(&compiled, &dispatch.inputs)?;
    if committed.is_none()
        && compiled.jobs.iter().any(|job| {
            !job.spec.secrets.is_empty()
                || job.spec.registry_auth.is_some()
                || !job.spec.permissions.is_empty()
        })
    {
        return Err(err(
            ErrorCode::Forbidden,
            "a pipeline that is sent along gets no secrets and no GitHub token; start the run without `pipeline`, \
             and it takes the file of the commit",
        )
        .with_detail("reason", "pipeline_sent_along"));
    }
    // A class the deployment does not define is refused here too, not only when the artifact is
    // recorded: a manual run that could never publish its artifacts should not be created.
    let classes = state
        .store
        .read(sentinel_store::retention::artifact_classes)
        .map_err(store_error)?;
    let declared = compiled
        .jobs
        .iter()
        .flat_map(|job| job.spec.artifacts.iter())
        .filter_map(|a| a.class.as_deref());
    if let Some(unknown) = sentinel_store::retention::unknown_class(&classes, declared) {
        return Err(err(
            ErrorCode::InvalidRequest,
            format!("pipeline: artifact class `{unknown}` is not defined by this deployment"),
        ));
    }
    let source = match &committed {
        Some(from) => PinnedSource::new(
            &from.binding.metadata.binding.remote,
            &from.commit,
            Some(&from.ref_name),
        ),
        None => {
            let sha = dispatch.source.sha.as_ref().ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    "source.sha: a pipeline that is sent along needs the commit it runs at",
                )
            })?;
            let repo = sent_remote(state, &who, (slug, name), &dispatch.source)?;
            PinnedSource::new(&repo, sha, dispatch.source.ref_name.as_deref())
        }
    }
    .map_err(|e| err(ErrorCode::InvalidRequest, format!("source: {e:?}")))?;
    let mut spec = RunSpec::new(source, compiled)
        .map_err(|e| err(ErrorCode::InvalidRequest, format!("spec: {e:?}")))?;
    spec.inputs = inputs;
    if let Some(from) = &committed {
        require_tokens(state, request, &who, from, &spec)?;
    }
    resolve_tags(
        state,
        request,
        &who,
        (slug, name),
        committed.as_ref(),
        &mut spec,
    )?;
    let images = runs::pinned_images(&spec).map_err(store_error)?;
    let digest = spec.pipeline.digest.to_le_bytes();
    let pipeline_sha = spec.source.sha.clone();
    let source_ref = spec.source.ref_name.clone();
    let pipeline_path = committed
        .as_ref()
        .map(|from| from.binding.metadata.binding.pipeline_path.clone());
    let (slug, name) = (slug.to_owned(), name.to_owned());
    let principal = who.principal;
    let principal_text = who.user.to_string();
    let triggered_by = who.user;
    let created = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = authz::member_tenant_by_slug(tx, principal, &slug)?;
            let repo = lookup::repo_by_name(tx, tenant, &name)?;
            let scope = idempotency::Scope {
                tenant,
                principal: &principal_text,
                route: "runs.create",
            };
            let now = UnixMillis::now();
            let steady = UnixMillis::steady();
            if let Some(key) = key {
                match idempotency::recall(tx, scope, key, fingerprint, steady)? {
                    idempotency::Recall::New => {}
                    idempotency::Recall::Replay(run) => return Ok(Err(Some(run))),
                    idempotency::Recall::Mismatch => return Ok(Err(None)),
                }
            }
            let run = RunId::new();
            let jobs = authz::create_run(tx, principal, repo, run, &spec, steady)?;
            if dispatch.fresh {
                runs::force_fresh(tx, tenant, run)?;
            }
            for (job, (digest, platform)) in jobs.iter().zip(&images) {
                runs::resolve_image(tx, tenant, *job, digest, platform)?;
            }
            provenance::insert_with_actor(
                tx,
                &provenance::Provenance {
                    tenant,
                    repo,
                    trigger: "manual".into(),
                    delivery: None,
                    provider: None,
                    ref_name: source_ref.clone(),
                    old_sha: None,
                    new_sha: Some(pipeline_sha.clone()),
                    head_sha: None,
                    base_sha: None,
                    merge_sha: None,
                    pipeline_sha: pipeline_sha.clone(),
                    pipeline_path: pipeline_path.clone(),
                    pipeline_digest: digest,
                    pr_number: None,
                    group_ref: None,
                },
                run,
                now,
                Some(triggered_by),
            )?;
            // A manual run publishes nothing: it must never satisfy the required aggregate.
            checks::record_run(tx, tenant, run, now)?;
            if let Some(key) = key {
                idempotency::record(tx, scope, key, fingerprint, run, steady)?;
            }
            Ok(Ok((tenant, run, jobs)))
        })
        .map_err(store_error)?;
    match created {
        Ok((tenant, run, _)) => {
            state.controller.cancel_hint();
            let view = state
                .store
                .read(|c| status::run(c, tenant, run))
                .map_err(store_error)?;
            json_text(201, &run_json(&view, logs), Vec::new())
        }
        Err(Some(run)) => {
            let view = state
                .store
                .read(|c| {
                    let repo = lookup::run_repo(c, run)?;
                    let tenant = authz::require_repo(c, principal, repo, Permissions::READ)?;
                    status::run(c, tenant, run)
                })
                .map_err(store_error)?;
            json_text(200, &run_json(&view, logs), Vec::new())
        }
        Err(None) => Err(err(
            ErrorCode::IdempotencyMismatch,
            "Idempotency-Key was used with a different body",
        )),
    }
}
