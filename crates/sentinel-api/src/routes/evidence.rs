//! The evidence bundle: one attempt's failure as one bounded, redacted document, for a reader that
//! must not be handed a log — an agent, or whatever sends the text on. It is built on request from
//! what the controller already stored, and any reader of the log may read it.

use std::{borrow::Cow, ops::Range};

use sentinel_core::{
    AttemptId, JobId, RunId,
    auth::{Permissions, Scopes},
};
use sentinel_protocol::{
    diagnostics::{Diagnostic, Severity, StepReference, display_text},
    error::{ApiError, ErrorCode},
    logs::{Frame, MAX_GAPS, Stream},
    patterns,
    redact::{Redactor, mask},
    summary::{AttemptSummary, StepOutcome, StepRecord},
};
use sentinel_store::{Error as StoreError, auth as authz, dispatch, logs, lookup, secrets, status};
use serde_json::{Value, json};

use crate::evidence::{LogScope, Reports, json_len, log_reports, looks_binary, step_outcome_name};

use super::{
    Request, Route, State, auth, err, id, identify, ok, query_param, store_error, stream_name,
};

const DEFAULT_BUNDLE_BYTES: usize = 32 << 10;
const MAX_BUNDLE_BYTES: usize = 64 << 10;
/// Below this a bundle cannot hold its own frame, so a smaller `budget` is refused, not served empty.
const MIN_BUNDLE_BYTES: usize = 1 << 10;
const BUNDLE_FRAMES: usize = 512;
const BUNDLE_SCAN_BYTES: u64 = 16 << 20;
const BUNDLE_PAGE_BYTES: u64 = 4 << 20;
/// Seed text taken from the newest frames; the bound then trims what does not fit.
const BUNDLE_TEXT_BYTES: usize = 128 << 10;
const MAX_BUNDLE_DIAGNOSTICS: usize = 20;
const DIAGNOSTIC_TEXT_BYTES: usize = 1024;
const MAX_BUNDLE_STEPS: usize = 8;

pub(super) fn attempt_evidence(
    state: &State,
    request: &Request,
    attempt: &str,
    query: &str,
) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::LOGS_READ)?;
    let attempt: AttemptId = id(attempt, "attempt")?;
    let budget = match query_param(query, "budget") {
        None => DEFAULT_BUNDLE_BYTES,
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|size| (MIN_BUNDLE_BYTES..=MAX_BUNDLE_BYTES).contains(size))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    format!("budget must be {MIN_BUNDLE_BYTES}..={MAX_BUNDLE_BYTES} bytes"),
                )
            })?,
    };
    let (run, job, summary, status, values) = state
        .store
        .read(|c| {
            let job = lookup::attempt_job(c, attempt)?;
            let run = lookup::job_run(c, job)?;
            let repo = lookup::run_repo(c, run)?;
            let tenant = authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            let summary = dispatch::attempt_summary(c, tenant, attempt)?;
            let status = status::attempt_job_status(c, tenant, attempt)?;
            let values = match state.secret_key.as_deref() {
                Some(key) => secrets::attempt_values(c, key, attempt)?,
                None => secrets::Values::empty(),
            };
            Ok((run, job, summary, status, values))
        })
        .map_err(store_error)?;
    let summary = summary
        .as_deref()
        .map(AttemptSummary::decode)
        .transpose()
        .map_err(|_| err(ErrorCode::Internal, "stored summary unreadable"))?
        .unwrap_or_default();
    let step = summary
        .steps
        .iter()
        .find(|record| is_failed(record.outcome));
    let evidence = collect(state, run, job, attempt, step)?;
    let mut scrub = Scrub::new(&values);
    let mut steps = Vec::with_capacity(summary.steps.len().min(MAX_BUNDLE_STEPS));
    let mut omitted_steps = 0u64;
    for primary in [true, false] {
        for record in &summary.steps {
            if is_failed(record.outcome) != primary {
                continue;
            }
            if steps.len() == MAX_BUNDLE_STEPS {
                omitted_steps = omitted_steps.saturating_add(1);
                continue;
            }
            steps.push(step_json(record, &mut scrub));
        }
    }
    let mut omitted_diagnostics = evidence.omitted_diagnostics;
    let mut diagnostics = Vec::with_capacity(MAX_BUNDLE_DIAGNOSTICS);
    for diagnostic in evidence.diagnostics {
        if diagnostics.len() == MAX_BUNDLE_DIAGNOSTICS {
            omitted_diagnostics = omitted_diagnostics.saturating_add(1);
            continue;
        }
        let id = diagnostics.len() + 1;
        diagnostics.push(diagnostic_json(id, diagnostic, &mut scrub));
    }
    let frames = &evidence.page.frames;
    let mut seeded = 0usize;
    let mut first = frames.len();
    while first > 0 && seeded < BUNDLE_TEXT_BYTES {
        first -= 1;
        seeded = seeded.saturating_add(frames[first].bytes.len());
    }
    let page = &evidence.page;
    let mut body = json!({
        "schema": "sentinel.evidence/1",
        "attempt": attempt.to_string(),
        "run": run.to_string(),
        "job": job.to_string(),
        "authoritative": {
            "current_attempt": status.current,
            "job_state": status.state.map(|state| state.as_str()),
            "failure_class": status.failure_class.map(|class| class.as_str()),
        },
        "failed_step": step.map(|record| step_json(record, &mut scrub)),
        "steps": steps,
        "omitted_steps": omitted_steps,
        "diagnostics": diagnostics,
        "log": {
            "frames": frames_json(frames, first, &mut scrub),
            "complete": page.complete && page.gaps.is_empty(),
            "gaps": page.gaps.iter().take(MAX_GAPS).collect::<Vec<_>>(),
            "gaps_truncated": page.gaps.len() > MAX_GAPS,
            "scanned_frames": frames.len(),
        },
        "bounds": {
            "budget_bytes": budget,
            "bytes": 0,
            "truncated": first > 0,
            "omitted_diagnostics": omitted_diagnostics,
            "omitted_log_frames": first,
        },
        "redaction": {
            "values": scrub.registered,
            "value_replacements": scrub.value_replacements,
            "pattern_replacements": scrub.patterns.count(),
            "patterns": scrub.patterns.kinds().map(patterns::Kind::as_str).collect::<Vec<_>>(),
        },
    });
    fit_bundle(&mut body, budget);
    ok(body)
}

fn is_failed(outcome: StepOutcome) -> bool {
    matches!(
        outcome,
        StepOutcome::Failed { .. }
            | StepOutcome::Signaled { .. }
            | StepOutcome::OutOfMemory
            | StepOutcome::TimedOut
            | StepOutcome::Runtime
    )
}

fn is_failure(severity: Severity) -> bool {
    matches!(severity, Severity::Error | Severity::Failure)
}

/// The newest window of the failed step, or of the whole log when the attempt had no failed step:
/// the same pages the failure context reads, with a legacy flat log read as far back as it goes.
fn bundle_page(
    state: &State,
    run: RunId,
    job: JobId,
    attempt: AttemptId,
    step: Option<u32>,
) -> Result<logs::Tail, ApiError> {
    let page = logs::Page {
        limit: BUNDLE_FRAMES,
        bytes: BUNDLE_PAGE_BYTES,
        scan: BUNDLE_SCAN_BYTES,
    };
    state
        .logs
        .newest_page(run, job, attempt, page, step)
        .or_else(|error| match error {
            StoreError::NotFound => state.logs.tail_legacy_page(attempt, 0, page, step),
            other => Err(other),
        })
        .or_else(|error| match error {
            StoreError::NotFound => Ok(logs::Tail {
                first_line: None,
                frames: Vec::new(),
                complete: false,
                gaps: Vec::new(),
                next_after: None,
                step_done: false,
            }),
            other => Err(other),
        })
        .map_err(store_error)
}

/// The newest window of the failed step, and the diagnostics those frames parse into: failures and
/// errors before warnings and informational records, each group in the order it was found, so a
/// shortened bundle keeps its strongest evidence.
struct Evidence {
    page: logs::Tail,
    diagnostics: Vec<Diagnostic>,
    omitted_diagnostics: u64,
}

fn collect(
    state: &State,
    run: RunId,
    job: JobId,
    attempt: AttemptId,
    step: Option<&StepRecord>,
) -> Result<Evidence, ApiError> {
    let page = bundle_page(state, run, job, attempt, step.map(|record| record.index))?;
    let mut reports = Reports::default();
    log_reports(
        &mut reports,
        &page.frames,
        0,
        LogScope {
            run,
            job,
            attempt,
            step_index: step.map(|record| record.index),
            step_reference: step.map(|record| StepReference {
                index: record.index,
                key: Some(record.id.clone()),
            }),
            complete: page.complete && page.gaps.is_empty(),
        },
    );
    let mut diagnostics = Vec::new();
    for item in &mut reports.items {
        diagnostics.append(&mut item.report.diagnostics);
    }
    diagnostics.sort_by_key(|diagnostic| !is_failure(diagnostic.severity));
    Ok(Evidence {
        page,
        diagnostics,
        omitted_diagnostics: reports.omitted,
    })
}

/// One redaction pass over the bundle's text: the attempt's registered values and the
/// credential-shaped scanners. Both counts are what the bundle reports about itself.
struct Scrub {
    values: Redactor,
    registered: usize,
    value_replacements: usize,
    patterns: patterns::Hits,
}

impl Scrub {
    fn new(values: &secrets::Values) -> Scrub {
        let mut redactor = Redactor::new();
        let registered = values
            .iter()
            .filter(|value| redactor.register(value))
            .count();
        Scrub {
            values: redactor,
            registered,
            value_replacements: 0,
            patterns: patterns::Hits::NONE,
        }
    }

    /// What must not be served of `bytes`, in order and disjoint. Only what reaches past `from` is
    /// reported and counted: the bytes before it are read for context and not served.
    fn spans(&mut self, bytes: &[u8], from: usize) -> Vec<Range<usize>> {
        let mut spans = self.values.spans(bytes);
        spans.retain(|span| span.end > from);
        self.value_replacements += spans.len();
        for (kind, span) in patterns::scan(bytes) {
            if span.end > from {
                self.patterns.record(kind);
                spans.push(span);
            }
        }
        spans.sort_unstable_by_key(|span| span.start);
        spans.dedup_by(|later, kept| {
            let overlap = later.start < kept.end;
            if overlap {
                kept.end = kept.end.max(later.end);
            }
            overlap
        });
        spans
    }

    fn text(&mut self, text: &str) -> String {
        let bytes = text.as_bytes();
        let spans = self.spans(bytes, 0);
        shown(&mask(bytes, 0..bytes.len(), &spans))
    }
}

fn shown(bytes: &[u8]) -> String {
    match String::from_utf8_lossy(bytes) {
        Cow::Borrowed(text) => display_text(text).into_owned(),
        Cow::Owned(text) => match display_text(&text) {
            Cow::Borrowed(_) => text,
            Cow::Owned(shown) => shown,
        },
    }
}

fn step_json(record: &StepRecord, scrub: &mut Scrub) -> Value {
    json!({
        "index": record.index,
        "id": scrub.text(&record.id),
        "outcome": step_outcome_name(record.outcome),
        "exit_code": match record.outcome {
            StepOutcome::Failed { code } => Some(code),
            _ => None,
        },
        "signal": match record.outcome {
            StepOutcome::Signaled { signal } => Some(signal),
            _ => None,
        },
        "duration_ns": record.duration_ns,
    })
}

/// A diagnostic keeps its first bytes: Go, Cargo and JUnit put the assertion at the start.
fn diagnostic_json(id: usize, diagnostic: Diagnostic, scrub: &mut Scrub) -> Value {
    let message = cut_end(scrub.text(&diagnostic.message), DIAGNOSTIC_TEXT_BYTES);
    json!({
        "id": format!("diag-{id}"),
        "severity": diagnostic.severity,
        "failure_class": diagnostic.failure_class,
        "message": message,
        "code": diagnostic.code.as_deref().map(|code| scrub.text(code)),
        "step": diagnostic.step.map(|step| json!({
            "index": step.index,
            "key": step.key.as_deref().map(|key| scrub.text(key)),
        })),
        "source": diagnostic.source.map(|source| json!({
            "path": scrub.text(&source.path),
            "line": source.line,
            "column": source.column,
        })),
        "test": diagnostic.test.map(|test| json!({
            "name": scrub.text(&test.name),
            "package": test.package.as_deref().map(|package| scrub.text(package)),
            "class_name": test.class_name.as_deref().map(|name| scrub.text(name)),
        })),
        "values": diagnostic.values.iter().map(|value| json!({
            "label": scrub.text(&value.label),
            "value": scrub.text(&value.value),
        })).collect::<Vec<_>>(),
        "evidence": diagnostic.evidence.iter().map(|reference| json!({
            "sequence": reference.start.sequence,
            "offset": reference.start.payload_offset,
            "end_sequence": reference.end.sequence,
            "end_offset": reference.end.payload_offset,
        })).collect::<Vec<_>>(),
    })
}

/// The frames from `first` on. Each stream is scanned as the step wrote it, over the whole window: a
/// credential printed in several writes shows its shape in none of the frames that carry it.
fn frames_json(frames: &[Frame], first: usize, scrub: &mut Scrub) -> Vec<Value> {
    let mut served = Vec::with_capacity(frames.len() - first);
    let mut streams: Vec<(u32, Stream)> = Vec::new();
    for frame in &frames[first..] {
        if !streams.contains(&(frame.step, frame.stream)) {
            streams.push((frame.step, frame.stream));
        }
        served.push(if looks_binary(&frame.bytes) {
            json!({
                "sequence": frame.seq,
                "step": frame.step,
                "stream": stream_name(frame.stream),
                "binary": true,
                "bytes": frame.bytes.len(),
            })
        } else {
            json!({
                "id": format!("log-{}", frame.seq),
                "sequence": frame.seq,
                "step": frame.step,
                "stream": stream_name(frame.stream),
                "text": "",
            })
        });
    }
    let mut joined = Vec::new();
    let mut windows: Vec<(usize, Range<usize>)> = Vec::new();
    for key in streams {
        joined.clear();
        let mut from = 0;
        for (index, frame) in frames.iter().enumerate() {
            if (frame.step, frame.stream) != key {
                continue;
            }
            let start = joined.len();
            joined.extend_from_slice(&frame.bytes);
            if index < first {
                from = joined.len();
            } else {
                windows.push((index - first, start..joined.len()));
            }
        }
        let spans = scrub.spans(&joined, from);
        for (index, window) in windows.drain(..) {
            if let Some(text) = served[index].get_mut("text") {
                *text = Value::String(shown(&mask(&joined, window, &spans)));
            }
        }
    }
    served
}

/// The newest bytes of one value survive a cut; a cut never splits a character.
fn cut_start(text: &mut String, keep: usize) -> bool {
    if text.len() <= keep {
        return false;
    }
    let mut start = text.len() - keep;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text.replace_range(..start, "");
    true
}

/// The first bytes of one value survive a cut, where an assertion is.
fn cut_end(mut text: String, keep: usize) -> String {
    if text.len() <= keep {
        return text;
    }
    let mut end = keep;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

/// Trims the assembled bundle to `budget`, oldest evidence first: the newest log bytes are what a
/// failure is usually explained by, so a frame loses its front before a whole frame is dropped, and
/// diagnostics go only after the log is gone. Every cut is stated in the body (`truncated`, `cut`,
/// `omitted_*`), so a consumer can tell a complete bundle from a shortened one.
fn fit_bundle(body: &mut Value, budget: usize) {
    // Whole frames go in one pass, so a full window is not measured again for each of them.
    let mut excess = json_len(body).saturating_sub(budget);
    let frames = body["log"]["frames"]
        .as_array_mut()
        .expect("the bundle always has a log");
    let dropped = frames
        .iter()
        .take_while(|frame| {
            let left = excess.checked_sub(json_len(frame) + 1);
            excess = left.unwrap_or(0);
            left.is_some()
        })
        .count();
    if dropped > 0 {
        frames.drain(..dropped);
        omit_frames(body, dropped as u64);
    }
    loop {
        let size = json_len(body);
        if size <= budget {
            break;
        }
        let excess = size - budget;
        if body["bounds"]["truncated"] != Value::Bool(true) {
            body["bounds"]["truncated"] = Value::Bool(true);
        }
        let frames = body["log"]["frames"]
            .as_array_mut()
            .expect("the bundle always has a log");
        let Some(oldest) = frames.first_mut() else {
            if !shorten_diagnostic(body, excess) {
                break;
            }
            continue;
        };
        if let Some(text) = oldest
            .get("text")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
        {
            let mut kept = text.to_owned();
            let keep = kept.len().saturating_sub(excess.max(1));
            cut_start(&mut kept, keep);
            oldest["text"] = Value::String(kept);
            oldest["cut"] = Value::Bool(true);
            continue;
        }
        frames.remove(0);
        omit_frames(body, 1);
    }
    // Evidence alone cannot always fit: an attempt whose fixed frame is larger than a small
    // budget keeps its identity, its bound and what it redacted, and loses the evidence itself.
    if json_len(body) > budget {
        body["steps"] = json!([]);
        body["diagnostics"] = json!([]);
        body["failed_step"] = Value::Null;
        body["log"]["frames"] = json!([]);
        body["log"]["gaps"] = json!([]);
        body["bounds"]["truncated"] = Value::Bool(true);
    }
    // The reported size is the body's own size, so it counts its own digits: measure, write,
    // measure again until the figure and the body agree.
    loop {
        let size = json_len(body);
        if body["bounds"]["bytes"].as_u64() == Some(size as u64) {
            break;
        }
        body["bounds"]["bytes"] = json!(size);
    }
}

fn omit_frames(body: &mut Value, count: u64) {
    let omitted = body["bounds"]["omitted_log_frames"].as_u64().unwrap_or(0);
    body["bounds"]["omitted_log_frames"] = json!(omitted.saturating_add(count));
    body["bounds"]["truncated"] = Value::Bool(true);
}

/// Shortens the last diagnostic's message from its end, then drops diagnostics oldest first.
fn shorten_diagnostic(body: &mut Value, excess: usize) -> bool {
    let Some(diagnostics) = body["diagnostics"].as_array_mut() else {
        return false;
    };
    let Some(last) = diagnostics.last_mut() else {
        return false;
    };
    if let Some(message) = last
        .get("message")
        .and_then(Value::as_str)
        .filter(|message| !message.is_empty())
    {
        let kept = cut_end(
            message.to_owned(),
            message.len().saturating_sub(excess.max(1)),
        );
        last["message"] = Value::String(kept);
        last["message_cut"] = Value::Bool(true);
        return true;
    }
    diagnostics.pop();
    let omitted = body["bounds"]["omitted_diagnostics"].as_u64().unwrap_or(0);
    body["bounds"]["omitted_diagnostics"] = json!(omitted.saturating_add(1));
    true
}
