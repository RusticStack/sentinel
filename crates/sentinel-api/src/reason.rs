//! Why an attempt failed, in what a list has room for. Made once, from the log alone, when the attempt has ended.

use std::ops::Range;

use sentinel_protocol::{
    diagnostics::{self as diag, Diagnostic, LabeledValue, Severity, StepReference, display_text},
    logs::{Frame, SERVICE_LOG},
    summary::{AttemptSummary, StepOutcome},
};
use sentinel_store::{
    Error, Result, failures,
    logs::{LogStore, Page, Tail},
    outcomes::Queued,
};
use serde::Serialize;

use crate::error_line;
use crate::evidence::{LogScope, Reports, log_reports, sha256_hex, step_outcome_name};
use crate::hint;

const MAX_MESSAGE_BYTES: usize = 512;
const MAX_TEXT_BYTES: usize = 1024;
/// The end of the failed step that is read. An error further back than this is not found.
const PAGE_BYTES: u64 = 4 << 20;
const PAGE_SCAN_BYTES: u64 = 16 << 20;
const PAGE_FRAMES: usize = 64 << 10;
/// Where a line that states an error is looked for when no matcher knows the output: the last lines of the step.
const LAST_LINES: usize = 20;
const LAST_BYTES: usize = 64 << 10;

#[derive(Serialize)]
struct Failure<'a> {
    attempt: String,
    kind: &'static str,
    step: Option<Step<'a>>,
    message: Option<String>,
    test: Option<String>,
    path: Option<String>,
    line: Option<u32>,
    values: Vec<LabeledValue>,
    log_seq: Option<u64>,
    log_line: Option<u64>,
    end_line: Option<u64>,
    hint: Option<&'static str>,
    group: String,
}

#[derive(Serialize)]
struct Step<'a> {
    index: u32,
    id: &'a str,
    outcome: &'static str,
    exit_code: Option<i32>,
    signal: Option<i32>,
}

/// The failure of an attempt as JSON, where `failed` says that its job has a reason to have failed, or `None` when neither a step nor the worker says that anything failed.
pub(crate) fn of(
    logs: &LogStore,
    queued: &Queued,
    summary: &AttemptSummary,
    failed: bool,
) -> Result<Option<String>> {
    let failed = summary.failed_step(failed);
    let mut out = Failure {
        attempt: queued.attempt.to_string(),
        kind: "output",
        step: failed.map(|record| Step {
            index: record.index,
            id: &record.id,
            outcome: step_outcome_name(record.outcome),
            exit_code: record.outcome.exit_code(),
            signal: match record.outcome {
                StepOutcome::Signaled { signal } => Some(signal),
                _ => None,
            },
        }),
        message: None,
        test: None,
        path: None,
        line: None,
        values: Vec::new(),
        log_seq: None,
        log_line: None,
        end_line: None,
        hint: None,
        group: String::new(),
    };
    match failed {
        None if summary.detail.trim().is_empty() => return Ok(None),
        // Nothing ran, so the worker's own words are all there is.
        None => {
            out.kind = "message";
            out.message = Some(shown(summary.detail.trim(), MAX_MESSAGE_BYTES));
        }
        Some(record) => {
            // The worker ended it, for its disk or what it wrote as an output, or could not run it, and only the worker says
            // so.
            if let StepOutcome::Failed { code: ..0 } | StepOutcome::Runtime = record.outcome
                && !summary.detail.trim().is_empty()
            {
                out.kind = "message";
                out.message = Some(shown(summary.detail.trim(), MAX_MESSAGE_BYTES));
            }
            let page = match logs.newest_page(
                queued.run,
                queued.job,
                queued.attempt,
                Page {
                    limit: PAGE_FRAMES,
                    bytes: PAGE_BYTES,
                    scan: PAGE_SCAN_BYTES,
                },
                Some(record.index),
            ) {
                Ok(page) => Some(page),
                Err(Error::NotFound | Error::Corrupt(_)) => None,
                Err(error) => return Err(error),
            };
            // Its services wrote below the step, and what they say is not why it ended.
            let page = page.map(|mut page| {
                if summary.services_ns.is_some() {
                    without_services(&mut page.frames);
                }
                page
            });
            if let Some(page) = &page {
                out.hint = hint::of(summary, failed, &page.frames);
                // A step that was killed or ran out of time did not end because of what it printed.
                let by_itself = record.outcome.exit_code().is_some();
                let stated = by_itself
                    .then(|| {
                        let step = StepReference {
                            index: record.index,
                            key: Some(record.id.clone()),
                        };
                        first_error(queued, page, step)
                    })
                    .flatten();
                let mut ends = ending(&page.frames);
                if !by_itself {
                    ends.error = None;
                }
                let at = match stated {
                    Some(diagnostic) => {
                        let at = diagnostic
                            .evidence
                            .first()
                            .map(|e| (e.start.sequence, e.start.payload_offset as usize));
                        state(&mut out, diagnostic);
                        at
                    }
                    None => ends.error,
                };
                if let Some((seq, offset)) = at {
                    out.log_seq = Some(seq);
                    out.log_line = line_of(logs, queued, page, seq, offset);
                }
                if let Some((seq, offset)) = ends.last {
                    out.end_line = line_of(logs, queued, page, seq, offset);
                }
            }
        }
    }
    out.group = group(&out);
    let mut body = serde_json::to_string(&out).map_err(|_| Error::Corrupt("failure"))?;
    if body.len() > failures::MAX_BODY_BYTES {
        out.values.clear();
        body = serde_json::to_string(&out).map_err(|_| Error::Corrupt("failure"))?;
    }
    Ok((body.len() <= failures::MAX_BODY_BYTES).then_some(body))
}

/// The error a person should read first: of a test before one without, because a test names what it proves, and then
/// the first that was printed.
fn first_error(queued: &Queued, page: &Tail, step: StepReference) -> Option<Diagnostic> {
    let mut reports = Reports::default();
    log_reports(
        &mut reports,
        &page.frames,
        0,
        LogScope {
            run: queued.run,
            job: queued.job,
            attempt: queued.attempt,
            step_index: Some(step.index),
            step_reference: Some(step),
            complete: page.complete && page.gaps.is_empty(),
        },
    );
    reports
        .items
        .into_iter()
        .flat_map(|item| item.report.diagnostics)
        .filter(|d| matches!(d.severity, Severity::Error | Severity::Failure))
        .min_by_key(|d| {
            let start = d
                .evidence
                .first()
                .map(|e| (e.start.sequence, e.start.payload_offset));
            (d.test.is_none(), start.is_none(), start)
        })
}

fn state(out: &mut Failure<'_>, mut diagnostic: Diagnostic) {
    // `go test -json` carries the text of `go test -v`, which says more once it is read.
    if diagnostic.values.is_empty()
        && diagnostic.message.contains("--- FAIL: ")
        && let Some(step) = &diagnostic.step
        && let Some(inner) = diag::parse_text(&[diagnostic.message.as_bytes()], step)
            .into_iter()
            .flat_map(|report| report.parsed.diagnostics)
            .map(|parsed| parsed.diagnostic)
            .next()
    {
        diagnostic.message = inner.message;
        diagnostic.values = inner.values;
        diagnostic.source = inner.source.or(diagnostic.source);
    }
    out.kind = if diagnostic.values.is_empty() {
        "message"
    } else {
        "values"
    };
    out.message = Some(shown(diagnostic.message.trim(), MAX_MESSAGE_BYTES));
    out.test = diagnostic
        .test
        .map(|test| shown(&test.name, MAX_TEXT_BYTES));
    if let Some(source) = diagnostic.source {
        // A cut path would name another file.
        out.line = source.line.filter(|_| source.path.len() <= MAX_TEXT_BYTES);
        out.path = Some(source.path).filter(|path| path.len() <= MAX_TEXT_BYTES);
    }
    out.values = diagnostic.values;
    for value in &mut out.values {
        value.value = shown(&value.value, diag::MAX_DIAGNOSTIC_VALUE_BYTES);
    }
}

fn shown(text: &str, max: usize) -> String {
    let text = display_text(text);
    text[..text.floor_char_boundary(max)].to_owned()
}

fn without_services(frames: &mut Vec<Frame>) {
    let head = SERVICE_LOG.as_bytes();
    let found = frames.iter().enumerate().find_map(|(index, frame)| {
        let mut start = 0;
        frame
            .bytes
            .split_inclusive(|b| *b == b'\n')
            .find_map(|line| {
                let at = start;
                start += line.len();
                line.starts_with(head).then_some((index, at))
            })
    });
    if let Some((index, at)) = found {
        frames.truncate(index + 1);
        frames[index].bytes.truncate(at);
    }
}

/// Places in the log, each a frame and an offset in it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Ending {
    /// The line that states the error; `None` when no line does.
    error: Option<(u64, usize)>,
    /// The last line that is not blank.
    last: Option<(u64, usize)>,
}

/// The last lines of a log that are not blank, the newest first.
pub(crate) struct Last {
    pub(crate) bytes: Vec<u8>,
    /// Where each frame begins in `bytes`, and its sequence.
    starts: Vec<(usize, u64)>,
    pub(crate) lines: Vec<Range<usize>>,
}

impl Last {
    pub(crate) fn of(frames: &[Frame]) -> Last {
        let mut first = frames.len();
        let mut held = 0;
        while first > 0 && held < LAST_BYTES {
            first -= 1;
            held += frames[first].bytes.len();
        }
        let mut bytes = Vec::with_capacity(held);
        let mut starts = Vec::with_capacity(frames.len() - first);
        for frame in &frames[first..] {
            starts.push((bytes.len(), frame.seq));
            bytes.extend_from_slice(&frame.bytes);
        }
        let mut end = bytes.len();
        let mut lines = Vec::with_capacity(LAST_LINES);
        while end > 0 && lines.len() < LAST_LINES {
            let start = bytes[..end - 1]
                .iter()
                .rposition(|b| *b == b'\n')
                .map_or(0, |at| at + 1);
            if !bytes[start..end].trim_ascii().is_empty() {
                lines.push(start..end);
            }
            end = start;
        }
        Last {
            bytes,
            starts,
            lines,
        }
    }

    /// The frame a byte is of, and its offset there.
    fn place(&self, at: usize) -> (u64, usize) {
        let starts = &self.starts;
        let (start, seq) = starts[starts.partition_point(|(start, _)| *start <= at) - 1];
        (seq, at - start)
    }
}

fn ending(frames: &[Frame]) -> Ending {
    let last = Last::of(frames);
    let (mut cause, mut consequence) = (None, None);
    for line in &last.lines {
        match error_line::of(&last.bytes[line.clone()]) {
            Some(error_line::States::Cause) => {
                cause = Some(line.start);
                break;
            }
            Some(error_line::States::Consequence) => {
                consequence = consequence.or(Some(line.start));
            }
            None => {}
        }
    }
    Ending {
        error: cause.or(consequence).map(|at| last.place(at)),
        last: last.lines.first().map(|line| last.place(line.start)),
    }
}

/// The 1-based line of a byte, counted as every log answer counts them.
fn line_of(logs: &LogStore, queued: &Queued, page: &Tail, seq: u64, offset: usize) -> Option<u64> {
    let first = page.frames.first()?;
    let begins = logs
        .tail_page(
            queued.run,
            queued.job,
            queued.attempt,
            first.seq - 1,
            Page::frames(1),
            None,
        )
        .ok()?
        .first_line?;
    let newlines = |bytes: &[u8]| bytes.iter().filter(|b| **b == b'\n').count() as u64;
    let mut line = begins;
    for frame in &page.frames {
        if frame.seq == seq {
            return Some(line + newlines(&frame.bytes[..offset.min(frame.bytes.len())]));
        }
        line += newlines(&frame.bytes);
    }
    None
}

/// Equal for failures that say the same at the same place of the same step.
fn group(failure: &Failure<'_>) -> String {
    let step = failure.step.as_ref();
    let line = failure.line.map(|line| line.to_string());
    let code = step
        .and_then(|step| step.exit_code.or(step.signal))
        .map(|code| code.to_string());
    let mut text = String::new();
    for part in [
        step.map(|step| step.id),
        step.map(|step| step.outcome),
        failure.message.as_deref(),
        failure.test.as_deref(),
        failure.path.as_deref(),
        line.as_deref(),
        // An exit code tells two failures apart only when nothing else does.
        code.as_deref().filter(|_| failure.message.is_none()),
    ] {
        text.push_str(part.unwrap_or_default());
        text.push('\0');
    }
    let mut hash = sha256_hex(text.as_bytes());
    hash.truncate(16);
    hash
}

#[cfg(test)]
mod tests {
    use sentinel_protocol::logs::Stream;

    use super::*;

    fn frame(seq: u64, text: &str) -> Frame {
        Frame {
            seq,
            step: 0,
            stream: Stream::Stdout,
            bytes: text.as_bytes().to_vec(),
        }
    }

    #[test]
    fn the_line_that_states_the_error_is_told_from_where_the_output_stopped() {
        let at = |frames: &[Frame]| {
            let ending = ending(frames);
            (ending.error, ending.last)
        };
        assert_eq!(at(&[]), (None, None));
        assert_eq!(at(&[frame(1, "\n \n")]), (None, None));
        assert_eq!(
            at(&[frame(1, "one\ntwo\n"), frame(2, "\n")]),
            (None, Some((1, 4)))
        );
        // Split over frames.
        let split = [frame(3, "fine\nER"), frame(4, "ROR: no space\nbye\n")];
        assert_eq!(at(&split), (Some((3, 5)), Some((4, 14))));
        // The cause is told from what follows from it, wherever that stands.
        let made = [frame(
            1,
            "sh: 1: pnpm: not found\nmake: *** [Makefile:12: test] Error 127\n",
        )];
        assert_eq!(at(&made), (Some((1, 0)), Some((1, 23))));
        // Too far from the end to be why the step ended.
        let far = [
            frame(1, "error: x\n"),
            frame(2, &"still going\n".repeat(20)),
        ];
        assert_eq!(at(&far), (None, Some((2, 19 * 12))));
    }

    #[test]
    fn one_line_without_an_end_costs_no_more_than_the_part_that_is_read() {
        let long = frame(1, &"error".repeat(1 << 20));
        assert_eq!(
            ending(&[long]),
            Ending {
                error: None,
                last: Some((1, 0))
            }
        );
    }
}
