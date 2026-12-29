//! What a run's steps wrote about themselves: the Markdown as it was written, or as HTML for a page.

use std::io::Read;

use sentinel_core::{
    RunId,
    auth::{Permissions, Scopes},
};
use sentinel_protocol::{error::ErrorCode, limits::MAX_JOB_SUMMARY_BYTES, step_summary};
use sentinel_store::{
    Error as StoreError, artifacts, auth as authz, lookup,
    objects::{Kind, Reader},
};
use serde_json::{Value, json};

use super::{Route, err, id, identify, ok, query_param, store_error, views::decoded};
use crate::{State, auth, markdown};

/// The jobs whose texts one answer opens. The others are listed, and each can be asked for by name.
const MAX_OPENED: usize = 128;
/// The HTML one answer carries. Markup can be several times its text.
const MAX_HTML_BYTES: usize = 2 << 20;

struct Step {
    index: u32,
    id: String,
    len: u64,
    reader: Reader,
}

struct Job {
    row: artifacts::Row,
    /// Absent when the answer has no room for it.
    steps: Option<Vec<Step>>,
}

pub(super) fn of_run(
    state: &State,
    request: &crate::http::Request,
    run: &str,
    query: &str,
) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::LOGS_READ)?;
    let run: RunId = id(run, "run")?;
    let job = decoded(query, "job")?;
    let html = match query_param(query, "format") {
        None | Some("markdown") => false,
        Some("html") => true,
        Some(_) => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "format is markdown or html",
            ));
        }
    };
    let budget = match query_param(query, "budget") {
        None => MAX_JOB_SUMMARY_BYTES,
        Some(given) => given
            .parse()
            .ok()
            .filter(|bytes| (1..=MAX_JOB_SUMMARY_BYTES).contains(bytes))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    format!("budget is 1 to {MAX_JOB_SUMMARY_BYTES} bytes"),
                )
            })?,
    } as u64;
    let (tenant, jobs) = state
        .store
        .read(|c| {
            let repo = lookup::run_repo(c, run)?;
            let (tenant, slug) =
                authz::require_repo_slug(c, who.principal, repo, Permissions::READ)?;
            let mut left = budget;
            let mut opened = 0;
            let mut jobs = Vec::new();
            for row in artifacts::step_summaries(c, tenant, run, job.as_deref())? {
                let steps = if row.bytes <= left && opened < MAX_OPENED {
                    opened += 1;
                    let steps = open(state, c, tenant, &row)?;
                    left -= row.bytes;
                    steps
                } else {
                    None
                };
                jobs.push(Job { row, steps });
            }
            Ok((slug, jobs))
        })
        .map_err(store_error)?;
    let mut room = MAX_HTML_BYTES;
    let jobs: Vec<Value> = jobs
        .into_iter()
        .map(|job| {
            let steps = job.steps.map(|steps| {
                steps
                    .into_iter()
                    .filter_map(|step| shown(step, html, &mut room))
                    .collect::<Vec<_>>()
            });
            json!({
                "job": job.row.job.map(|job| job.to_string()),
                "name": job.row.job_name,
                "attempt": job.row.attempt.map(|attempt| attempt.to_string()),
                "bytes": job.row.bytes,
                "steps": steps,
            })
        })
        .collect();
    ok(json!({ "tenant": tenant, "untrusted": true, "jobs": jobs }))
}

/// `None` when the store no longer has what the row names: one job's loss does not hide the others.
fn open(
    state: &State,
    c: &rusqlite::Connection,
    tenant: sentinel_core::TenantId,
    row: &artifacts::Row,
) -> sentinel_store::Result<Option<Vec<Step>>> {
    let manifest = match state.objects.manifest(
        c,
        tenant,
        Kind::Artifact,
        &row.manifest(),
        row.manifest_version,
    ) {
        Ok(manifest) => manifest,
        Err(StoreError::NotFound | StoreError::Corrupt(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut steps = Vec::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let Some((index, id)) = step_summary::step_of(&entry.path) else {
            continue;
        };
        match state.objects.open_read(c, tenant, entry.digest) {
            Ok((reader, len)) => steps.push(Step {
                index,
                id: id.to_owned(),
                len,
                reader,
            }),
            Err(StoreError::NotFound | StoreError::Corrupt(_)) => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    Ok(Some(steps))
}

fn shown(step: Step, html: bool, room: &mut usize) -> Option<Value> {
    let mut bytes = Vec::with_capacity(step.len as usize);
    step.reader.take(step.len).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy_owned(bytes);
    let mut shown = json!({ "index": step.index, "id": step.id, "bytes": step.len });
    if html {
        let page = markdown::html(&text, *room);
        *room = room.saturating_sub(page.len());
        shown["html"] = Value::String(page);
    } else {
        shown["markdown"] = Value::String(text);
    }
    Some(shown)
}
