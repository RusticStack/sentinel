use std::io::Write;

use serde_json::{Map, Value, json};

use super::{List, MAX_ITEMS, PAGE, busy_backoff, segment, text};
use crate::client::{self, Client, Error, Output};

const MAX_JSON_TEXT: usize = 16 << 20;
/// Points of the outline that times are read from, the most the controller gives.
const POINTS: usize = 2_000;
const RUN_WAIT_MS: u64 = 25_000;

pub(super) struct Show<'a> {
    /// A run or an attempt.
    pub target: &'a str,
    pub job: Option<&'a str>,
    pub all: bool,
    pub follow: bool,
    pub step: Option<&'a str>,
    pub failed: bool,
    pub times: bool,
}

pub(super) fn show(client: &Client, output: Output, args: &Show<'_>) -> Result<(), Error> {
    if !args.target.starts_with("run_") {
        if args.all || args.job.is_some() {
            return Err(Error::usage(
                "--all and --job belong to a run: log show RUN",
            ));
        }
        let attempt = segment("attempt", args.target)?;
        let step = match (args.step, args.failed) {
            (Some(step), _) => Some(step_index(client, attempt, None, step)?),
            (None, true) => failed_step(client, attempt)?.map(|(index, _)| index),
            (None, false) => None,
        };
        if args.failed && step.is_none() {
            eprintln!(
                "[sentinel: no step of it is known to have failed, so this is the whole log]"
            );
        }
        return one(client, output, args, attempt, step);
    }
    let run = segment("run", args.target)?;
    if args.all {
        return all(client, output, args, run);
    }
    let mut since = None;
    let (view, name, attempt) = loop {
        let view = if args.follow {
            changed(client, run, &mut since)?
        } else {
            client.get(&format!("/api/v1/runs/{run}"))?
        };
        match choose(&view, args.job)? {
            Choice::Job(name, attempt) => break (view, name, attempt),
            Choice::Later(_) if args.follow => {}
            Choice::Later(why) => {
                return Err(Error::usage(format!("{why}; --follow waits for it")));
            }
        }
    };
    let attempt = segment("attempt", &attempt)?;
    let job = view["jobs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|job| text(job, "name") == name)
        .unwrap_or(&Value::Null);
    let over = job["terminal"] == true;
    let (step, why) = match args.step {
        Some(step) => (
            Some(step_index(client, attempt, Some((run, &name)), step)?),
            String::new(),
        ),
        // Whoever asks for a run that failed comes for what failed.
        None if args.failed || (over && failed(job)) => match failed_step(client, attempt)? {
            Some((index, id)) => (Some(index), format!(", step {id}, which failed")),
            None => (None, String::new()),
        },
        None => (None, String::new()),
    };
    if output == Output::Text {
        eprintln!(
            "[sentinel: job {}{why}; {}: sentinel log show {attempt}]",
            printable(&name),
            if step.is_some() {
                "its whole log"
            } else {
                "the same"
            },
        );
    }
    one(client, output, args, attempt, step)?;
    if output == Output::Text
        && over
        && let Some(line) = failure_line(job)
    {
        eprintln!("[sentinel: {line}]");
    }
    Ok(())
}

enum Choice {
    /// A job's name and its attempt.
    Job(String, String),
    /// What has to happen before there is a log.
    Later(String),
}

/// The run as it is, and when it was seen before, once it has changed or some time has passed.
fn changed(client: &Client, run: &str, since: &mut Option<String>) -> Result<Value, Error> {
    loop {
        let mut path = format!("/api/v1/runs/{run}/wait?timeout_ms={RUN_WAIT_MS}");
        if let Some(version) = &since {
            path.push_str("&since=");
            path.push_str(version);
        }
        match client.get(&path) {
            Ok(mut answer) => {
                *since = answer["version"].as_str().map(str::to_owned);
                if since.is_none() {
                    return Err(Error::remote("the server's wait answer has no version"));
                }
                return Ok(answer["run"].take());
            }
            Err(error) => match busy_backoff(&error) {
                Some(pause) => std::thread::sleep(pause),
                None => return Err(error),
            },
        }
    }
}

/// The job that a run's page opens too: the first that failed, while the run goes on the one that has run the longest,
/// or the only one. A failure of the machine comes after those of the change, and an allowed one after both.
fn choose(run: &Value, named: Option<&str>) -> Result<Choice, Error> {
    let jobs = run["jobs"].as_array().map_or(&[][..], Vec::as_slice);
    let finished = jobs.iter().all(|job| job["terminal"] == true);
    let names = || {
        let names: Vec<_> = jobs
            .iter()
            .map(|job| printable(text(job, "name")))
            .collect();
        names.join(", ")
    };
    let job = match named {
        Some(name) => Some(
            jobs.iter()
                .find(|job| text(job, "name") == name)
                .ok_or_else(|| {
                    Error::usage(format!(
                        "the run has no job of that name; it has {}",
                        names()
                    ))
                })?,
        ),
        None => jobs
            .iter()
            .filter_map(|job| {
                let rank = match text(job, "state") {
                    "failed" | "timed_out" if finished => 0,
                    "infra_failed" if finished => 1,
                    "allowed_failure" if finished => 2,
                    "leased" | "preparing" | "running" | "finalizing" => {
                        job["timestamps"]["leased_ms"].as_i64().unwrap_or(i64::MAX)
                    }
                    _ => return None,
                };
                Some((rank, job))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, job)| job)
            .or(if let [only] = jobs { Some(only) } else { None }),
    };
    let Some(job) = job else {
        return if finished {
            Err(Error::usage(format!(
                "no job of this run failed; name one with --job, or take --all: {}",
                names()
            )))
        } else {
            Ok(Choice::Later("no job of this run is running yet".into()))
        };
    };
    let name = text(job, "name");
    match job["attempt"].as_str() {
        Some(attempt) => Ok(Choice::Job(name.to_owned(), attempt.to_owned())),
        None if job["terminal"] == true => Err(Error::usage(format!(
            "job {} ended without a log: {}",
            printable(name),
            text(job, "state")
        ))),
        None => Ok(Choice::Later(format!(
            "job {} has not started",
            printable(name)
        ))),
    }
}

fn failed(job: &Value) -> bool {
    matches!(text(job, "state"), "failed" | "timed_out" | "infra_failed")
}

/// Names come from a repository and messages from a job, and a terminal obeys some characters.
pub(super) fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

fn failure_line(job: &Value) -> Option<String> {
    let failure = &job["failure"];
    let message = printable(failure["message"].as_str()?);
    Some(match (failure["path"].as_str(), failure["line"].as_u64()) {
        (Some(path), Some(line)) => format!("{message} ({}:{line})", printable(path)),
        _ => message,
    })
}

/// The first step that failed and was not allowed to, by its place and its id.
fn failed_step(client: &Client, attempt: &str) -> Result<Option<(u64, String)>, Error> {
    let settled = client.get(&format!("/api/v1/attempts/{attempt}/steps"))?;
    Ok(settled["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|step| {
            !matches!(
                text(step, "outcome"),
                "passed" | "not_run" | "skipped" | "allowed_failure"
            )
        })
        .and_then(|step| Some((step["index"].as_u64()?, printable(text(step, "id"))))))
}

/// The place of a step that is named by its id or by that place. The steps of an attempt that still runs are known from
/// its run alone.
fn step_index(
    client: &Client,
    attempt: &str,
    of: Option<(&str, &str)>,
    step: &str,
) -> Result<u64, Error> {
    if let Ok(index) = step.parse::<u32>() {
        return Ok(index.into());
    }
    let settled = client.get(&format!("/api/v1/attempts/{attempt}/steps"))?;
    let mut steps: Vec<(u64, String)> = settled["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|step| Some((step["index"].as_u64()?, text(step, "id").to_owned())))
        .collect();
    if let (true, Some((run, job))) = (steps.is_empty(), of) {
        let pipeline = client.get(&format!("/api/v1/runs/{run}/pipeline"))?;
        let jobs = pipeline["jobs"].as_array().map_or(&[][..], Vec::as_slice);
        if let Some(job) = jobs.iter().find(|each| text(each, "name") == job) {
            let ids = job["steps"].as_array().into_iter().flatten();
            steps = (0..)
                .zip(ids.map(|step| text(step, "id").to_owned()))
                .collect();
        }
    }
    if let Some((index, _)) = steps.iter().find(|(_, id)| id == step) {
        return Ok(*index);
    }
    Err(Error::usage(if steps.is_empty() {
        "the steps of this attempt are known by name once it has ended; give --step a number, from 0, or name the run"
            .to_owned()
    } else {
        let ids: Vec<_> = steps.iter().map(|(_, id)| printable(id)).collect();
        format!(
            "the job has no step of that name; it has {}",
            ids.join(", ")
        )
    }))
}

/// Every job's log under a line with its name, those that failed first.
fn all(client: &Client, output: Output, args: &Show<'_>, run: &str) -> Result<(), Error> {
    if output == Output::Json {
        return Err(Error::usage(
            "--all has no bound; use --output ndjson or text",
        ));
    }
    let view = client.get(&format!("/api/v1/runs/{run}"))?;
    let jobs = view["jobs"].as_array().map_or(&[][..], Vec::as_slice);
    let (first, rest): (Vec<_>, Vec<_>) = jobs.iter().partition(|job| failed(job));
    for job in first.into_iter().chain(rest) {
        let name = text(job, "name");
        if output == Output::Text {
            crate::out!(
                "\n===== {}: {} =====\n",
                printable(name),
                text(job, "state")
            );
        }
        let Some(attempt) = job["attempt"].as_str() else {
            continue;
        };
        let attempt = segment("attempt", attempt)?;
        let mut log = Log::new(client, output, args.times, attempt);
        log.job = Some(name);
        match log.read(None, false) {
            Ok(end) => {
                if output == Output::Text {
                    log.end_line();
                }
                end.say(false);
            }
            Err(error) if left_no_log(&error) => {
                eprintln!("[sentinel: job {} left no log]", printable(name));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn left_no_log(error: &Error) -> bool {
    error
        .api
        .as_ref()
        .is_some_and(|api| api["code"] == "not_found")
}

fn one(
    client: &Client,
    output: Output,
    args: &Show<'_>,
    attempt: &str,
    step: Option<u64>,
) -> Result<(), Error> {
    let mut log = Log::new(client, output, args.times, attempt);
    let end = log.read(step, args.follow)?;
    if output == Output::Text {
        end.say(true);
    }
    let mut extra = Map::new();
    extra.insert("attempt".into(), Value::String(attempt.to_owned()));
    extra.insert("complete".into(), Value::Bool(end.complete));
    extra.insert(
        "next_after".into(),
        if end.complete {
            Value::Null
        } else {
            json!(end.after)
        },
    );
    extra.insert("gaps".into(), end.gaps);
    log.list.finish("frames", extra);
    Ok(())
}

struct End {
    /// All that was asked for is there.
    complete: bool,
    expired: bool,
    /// Who had it deleted; null when its time was over.
    deleted_by: Value,
    gaps: Value,
    after: u64,
}

fn gone(by: &Value) -> String {
    match (by["name"].as_str(), by["platform"] == true) {
        _ if by.is_null() => "this log was deleted because its time was over".into(),
        (Some(name), _) => format!("this log was deleted by {name}"),
        (None, true) => "this log was deleted by an administrator of the platform".into(),
        (None, false) => "this log was deleted by somebody who has left".into(),
    }
}

impl End {
    fn say(&self, may_follow: bool) {
        for gap in self.gaps.as_array().into_iter().flatten() {
            eprintln!(
                "[sentinel: frames {}-{} were lost on the worker]",
                gap[0], gap[1]
            );
        }
        if self.expired {
            eprintln!("[sentinel: {}]", gone(&self.deleted_by));
        } else if !self.complete {
            let hint = if may_follow {
                "; use --follow to wait for the rest"
            } else {
                ""
            };
            eprintln!("[sentinel: log incomplete{hint}]");
        }
    }
}

struct Log<'a> {
    client: &'a Client,
    output: Output,
    attempt: &'a str,
    list: List,
    /// Set among the logs of a whole run. They all go to standard output, where their order stays.
    job: Option<&'a str>,
    times: Option<Times>,
    /// Whether standard output and standard error stand at the beginning of a line.
    fresh: [bool; 2],
}

impl<'a> Log<'a> {
    fn new(client: &'a Client, output: Output, times: bool, attempt: &'a str) -> Log<'a> {
        Log {
            client,
            output,
            attempt,
            list: List::new(output),
            job: None,
            times: times.then(Times::default),
            fresh: [true; 2],
        }
    }

    fn read(&mut self, step: Option<u64>, follow: bool) -> Result<End, Error> {
        let mut after = 0u64;
        let mut shown = 0usize;
        let mut held = 0usize;
        let mut capped = false;
        loop {
            let mut path = format!(
                "/api/v1/attempts/{}/logs?after={after}&limit={PAGE}",
                self.attempt
            );
            if let Some(step) = step {
                path.push_str(&format!("&step={step}"));
            }
            if follow {
                path.push_str("&wait=1");
            }
            let page = match self.client.get(&path) {
                Ok(page) => page,
                Err(error) => match (follow, busy_backoff(&error)) {
                    (true, Some(pause)) => {
                        std::thread::sleep(pause);
                        continue;
                    }
                    _ => return Err(error),
                },
            };
            let frames = page["frames"].as_array().map_or(&[][..], Vec::as_slice);
            if let (Some(times), Some(last)) = (&mut self.times, frames.last()) {
                times.reach(self.client, self.attempt, last["seq"].as_u64().unwrap_or(0))?;
            }
            for frame in frames {
                if self.output == Output::Json {
                    let size = text(frame, "text").len();
                    if shown >= MAX_ITEMS || (shown > 0 && held + size > MAX_JSON_TEXT) {
                        capped = true;
                        break;
                    }
                    held += size;
                }
                shown += 1;
                self.frame(frame);
                after = frame["seq"].as_u64().unwrap_or(after);
            }
            if self.output == Output::Text {
                client::stdout_flush();
            }
            capped |= self.output == Output::Json && shown >= MAX_ITEMS;
            if let Some(next) = page["next_after"].as_u64()
                && !capped
            {
                after = after.max(next);
                continue;
            }
            // The log may go on for hours after the one step that was asked for.
            let complete =
                page["complete"] == true || (step.is_some() && page["step_done"] == true);
            if complete || capped || (!follow && frames.len() < PAGE) {
                return Ok(End {
                    complete: complete && !capped,
                    expired: page["expired_ms"].is_i64(),
                    deleted_by: page["deleted_by"].clone(),
                    gaps: page["gaps"].clone(),
                    after,
                });
            }
        }
    }

    fn frame(&mut self, frame: &Value) {
        let at = self
            .times
            .as_ref()
            .and_then(|times| times.of(frame["seq"].as_u64()?));
        if self.output != Output::Text {
            let mut item = frame.clone();
            if let Some(at) = at {
                item["at_ms"] = json!(at);
            }
            if let Some(job) = self.job {
                item["job"] = json!(job);
                item["attempt"] = json!(self.attempt);
            }
            return self.list.item(item, String::new);
        }
        let bytes = text(frame, "text").as_bytes();
        let stderr = self.job.is_none() && frame["stream"] == "stderr";
        let fresh = &mut self.fresh[usize::from(stderr)];
        let stamped;
        let bytes = if self.times.is_some() {
            stamped = stamp(
                bytes,
                &at.map_or_else(|| " ".repeat(10), time_of_day),
                fresh,
            );
            &stamped
        } else {
            *fresh = bytes.last().map_or(*fresh, |last| *last == b'\n');
            bytes
        };
        if stderr {
            let _ = std::io::stderr().write_all(bytes);
        } else {
            client::stdout_bytes(bytes);
        }
    }

    fn end_line(&mut self) {
        if !std::mem::replace(&mut self.fresh[0], true) {
            client::stdout_bytes(b"\n");
        }
    }
}

/// When the controller had stored each frame, at the latest.
#[derive(Default)]
struct Times {
    points: Vec<(u64, i64)>,
}

impl Times {
    /// Has the times up to this frame.
    fn reach(&mut self, client: &Client, attempt: &str, seq: u64) -> Result<(), Error> {
        if self.points.last().is_some_and(|(last, _)| *last >= seq) {
            return Ok(());
        }
        let outline = client.get(&format!(
            "/api/v1/attempts/{attempt}/logs/outline?points={POINTS}"
        ))?;
        self.points = outline["points"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|point| Some((point[0].as_u64()?, point[3].as_i64()?)))
            .collect();
        Ok(())
    }

    fn of(&self, seq: u64) -> Option<i64> {
        let next = self.points.partition_point(|(last, _)| *last < seq);
        self.points.get(next).map(|(_, at)| *at)
    }
}

fn time_of_day(ms: i64) -> String {
    let seconds = ms.div_euclid(1_000).rem_euclid(86_400);
    let (hours, minutes) = (seconds / 3_600, seconds / 60 % 60);
    format!("{hours:02}:{minutes:02}:{:02}Z ", seconds % 60)
}

/// Puts the time before every line that begins in this text.
fn stamp(bytes: &[u8], time: &str, fresh: &mut bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 4);
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        if *fresh {
            out.extend_from_slice(time.as_bytes());
        }
        out.extend_from_slice(line);
        *fresh = line.ends_with(b"\n");
    }
    out
}

const MAX_TEXT: usize = 256;

pub(super) fn search(
    client: &Client,
    output: Output,
    attempt: &str,
    needle: &str,
    limit: Option<usize>,
) -> Result<(), Error> {
    let attempt = segment("attempt", attempt)?;
    if needle.is_empty() || needle.len() > MAX_TEXT {
        return Err(Error::usage(format!("--text must be 1..{MAX_TEXT} bytes")));
    }
    let cap = match limit {
        None => 100,
        Some(n) if (1..=MAX_ITEMS).contains(&n) => n,
        Some(_) => return Err(Error::usage(format!("--limit must be 1..{MAX_ITEMS}"))),
    };
    let query: String = form_urlencoded::byte_serialize(needle.as_bytes()).collect();
    let mut list = List::new(output);
    let mut shown = 0usize;
    let mut after = 0u64;
    // The server's scan state at `after`, so a literal split across two requests is still found once.
    let mut carry = String::new();
    let (next, complete) = loop {
        let size = (cap - shown).min(PAGE);
        let resume = if carry.is_empty() { "" } else { "&carry=" };
        let page = client.get(&format!(
            "/api/v1/attempts/{attempt}/logs/search?q={query}&after={after}&limit={size}{resume}{carry}"
        ))?;
        // Matches past the cap are cut here; the resume point precedes that frame so a rerun sees them.
        let mut cut: Option<u64> = None;
        for m in page["matches"].as_array().into_iter().flatten() {
            if shown >= cap {
                cut = m["seq"].as_u64().map(|seq| seq.saturating_sub(1));
                break;
            }
            shown += 1;
            list.item(m.clone(), || {
                format!(
                    "{} step {} {}: {}\n",
                    m["seq"],
                    m["step"],
                    text(m, "stream"),
                    text(m, "text")
                )
            });
            after = m["seq"].as_u64().unwrap_or(after);
        }
        let complete = page["complete"] == true;
        if let Some(cut) = cut {
            break (Some(cut), false);
        }
        match page["next_after"].as_u64() {
            Some(next) if shown < cap => {
                after = next;
                carry.clear();
                // Hex from the server; anything else is dropped, not sent.
                if let Some(text) = page["next_carry"].as_str()
                    && text.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    carry.push_str(text);
                }
            }
            Some(next) => break (Some(next.max(after)), complete),
            None => break (None, complete),
        }
    };
    if output == Output::Text {
        if let Some(next) = next {
            eprintln!("[sentinel: more matches may follow sequence {next}; raise --limit]");
        } else if !complete {
            eprintln!("[sentinel: the log is still being written; later lines were not searched]");
        }
    }
    let mut extra = Map::new();
    extra.insert("attempt".into(), Value::String(attempt.to_owned()));
    extra.insert("next_after".into(), next.map_or(Value::Null, |n| json!(n)));
    extra.insert("complete".into(), Value::Bool(complete && next.is_none()));
    list.finish("matches", extra);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(name: &str, state: &str, leased: i64) -> Value {
        json!({ "name": name, "state": state, "attempt": format!("att_{name}"),
            "terminal": !matches!(state, "running" | "queued"), "timestamps": { "leased_ms": leased } })
    }

    fn chosen(jobs: &[Value], named: Option<&str>) -> Result<String, String> {
        match choose(&json!({ "jobs": jobs }), named) {
            Ok(Choice::Job(name, _)) => Ok(name),
            Ok(Choice::Later(why)) => Err(why),
            Err(error) => Err(error.message),
        }
    }

    #[test]
    fn a_run_is_opened_at_the_job_somebody_comes_for() {
        let lost = job("lost", "infra_failed", 1);
        let test = job("test", "failed", 2);
        let lint = job("lint", "passed", 1);
        let ended = [lint.clone(), lost, test.clone()];
        assert_eq!(chosen(&ended, None).unwrap(), "test");
        assert_eq!(chosen(&ended, Some("lint")).unwrap(), "lint");
        assert!(chosen(&ended, Some("lind")).unwrap_err().contains("lost"));
        // While the run goes on a job that failed may not be the reason yet.
        let live = [test, job("b", "running", 9), job("a", "running", 5)];
        assert_eq!(chosen(&live, None).unwrap(), "a");
        assert_eq!(chosen(std::slice::from_ref(&lint), None).unwrap(), "lint");
        let passed = [lint, job("build", "passed", 3)];
        assert!(chosen(&passed, None).unwrap_err().contains("--job"));
    }

    #[test]
    fn a_time_stands_before_each_line_and_not_inside_one() {
        let mut fresh = true;
        let time = time_of_day(86_400_000 + 3_723_999);
        let mut out = stamp(b"one\ntw", &time, &mut fresh);
        out.extend(stamp(b"o\n", "never ", &mut fresh));
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "01:02:03Z one\n01:02:03Z two\n"
        );
        assert!(fresh);
    }
}
