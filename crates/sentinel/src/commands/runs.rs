use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use serde_json::{Map, Value, json};

use super::{
    List, PAGE, Paging, busy_backoff, jobs_and_stakes_text, jobs_text, parse_duration, passed,
    segment, tenant, text,
};
use crate::client::{self, Client, Error, Exit, Output};

pub(super) struct Dispatch {
    pub tenant: Option<String>,
    pub repo: String,
    pub pipeline: Option<PathBuf>,
    pub source: Option<String>,
    pub sha: Option<String>,
    pub ref_name: Option<String>,
    pub name: Option<String>,
    pub inputs: Vec<String>,
    pub idempotency_key: Option<String>,
}

pub(super) fn dispatch(client: &Client, output: Output, args: &Dispatch) -> Result<(), Error> {
    let slug = tenant(client, args.tenant.clone())?;
    let repo = segment("repository", &args.repo)?;
    let mut body = json!({
        "source": { "repo": args.source, "sha": args.sha, "ref": args.ref_name },
    });
    if let Some(file) = &args.pipeline {
        let pipeline = crate::bounded::text(file, crate::bounded::PIPELINE_BYTES)
            .map_err(|e| Error::usage(format!("cannot read the pipeline: {e}")))?;
        body["pipeline"] = json!(pipeline);
    }
    if let Some(name) = &args.name {
        body["name"] = json!(name);
    }
    if !args.inputs.is_empty() {
        // A value is what it parses as: `true`/`false` a boolean, digits an integer, anything else
        // the string it was typed as. The engine checks it against the declaration that bounds it.
        let mut inputs = serde_json::Map::with_capacity(args.inputs.len());
        for argument in &args.inputs {
            let Some((name, value)) = argument.split_once('=') else {
                return Err(Error::usage(format!(
                    "--input expects NAME=VALUE, not `{argument}`"
                )));
            };
            let parsed = match value {
                "true" => json!(true),
                "false" => json!(false),
                digits if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
                    match digits.parse::<i64>() {
                        Ok(number) => json!(number),
                        Err(_) => json!(value),
                    }
                }
                _ => json!(value),
            };
            inputs.insert(name.to_owned(), parsed);
        }
        body["inputs"] = serde_json::Value::Object(inputs);
    }
    let run = client.post(
        &format!("/api/v1/tenants/{slug}/repos/{repo}/runs"),
        &body,
        args.idempotency_key.as_deref(),
    )?;
    client::emit(output, &run, || {
        format!(
            "{} {}\n{}",
            text(&run, "id"),
            text(&run, "state"),
            jobs_text(&run)
        )
    });
    Ok(())
}

pub(super) fn status(client: &Client, output: Output, run: &str) -> Result<(), Error> {
    let run = segment("run", run)?;
    let view = client.get(&format!("/api/v1/runs/{run}"))?;
    let asks = view["jobs"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|job| job["approval"]["state"] == "waiting");
    // Listed only for who may answer.
    let open = if asks && output == Output::Text {
        Some(client.get(&format!("/api/v1/approvals?run={run}"))?)
    } else {
        None
    };
    client::emit(output, &view, || {
        format!(
            "{} {}\n{}{}",
            text(&view, "id"),
            text(&view, "state"),
            jobs_and_stakes_text(&view, open.as_ref()),
            on_github_text(&view, sentinel_core::UnixMillis::now())
        )
    });
    Ok(())
}

/// After a day we no longer say that a check goes on. GitHub ends a job on its own machines after 6 hours. One on a
/// machine of somebody's own may take 5 days, and until its end is heard that is not known either.
const CHECK_MISSED_MS: i64 = 24 * 60 * 60 * 1000;

/// How many checks of others ended how, in GitHub's words. They are not part of the run's state.
fn on_github_text(run: &serde_json::Value, now: sentinel_core::UnixMillis) -> String {
    let mut ends = std::collections::BTreeMap::new();
    for check in run["on_github"].as_array().into_iter().flatten() {
        let open = check["started_ms"]
            .as_i64()
            .is_some_and(|started| now.0.saturating_sub(started) < CHECK_MISSED_MS);
        let end = check["conclusion"].as_str().unwrap_or(if open {
            "no result yet"
        } else {
            "not known"
        });
        *ends.entry(end.replace('_', " ")).or_insert(0usize) += 1;
    }
    if ends.is_empty() {
        return String::new();
    }
    let counts: Vec<String> = ends.iter().map(|(end, n)| format!("{n} {end}")).collect();
    format!("also on GitHub: {}\n", counts.join(", "))
}

pub(super) fn summary(
    client: &Client,
    output: Output,
    run: &str,
    job: Option<&str>,
) -> Result<(), Error> {
    let run = segment("run", run)?;
    let of = |job: &str| {
        let name: String = form_urlencoded::byte_serialize(job.as_bytes()).collect();
        client.get(&format!("/api/v1/runs/{run}/summaries?job={name}"))
    };
    let mut view = match job {
        Some(job) => of(job)?,
        None => client.get(&format!("/api/v1/runs/{run}/summaries"))?,
    };
    // One answer has room for a bounded amount of text; what it left out always fits alone.
    for job in view["jobs"].as_array_mut().into_iter().flatten() {
        if job["steps"].is_null() {
            let name = text(job, "name").to_owned();
            *job = of(&name)?["jobs"][0].take();
        }
    }
    client::emit(output, &view, || {
        let mut out = String::new();
        for job in view["jobs"].as_array().into_iter().flatten() {
            for step in job["steps"].as_array().into_iter().flatten() {
                out.push_str(&format!("{} / {}\n\n", text(job, "name"), text(step, "id")));
                // The job chose every character, and a terminal obeys some of them.
                out.extend(
                    text(step, "markdown")
                        .trim()
                        .chars()
                        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t')),
                );
                out.push_str("\n\n");
            }
        }
        out
    });
    Ok(())
}

pub(super) fn list(
    client: &Client,
    output: Output,
    tenant_flag: Option<String>,
    repo: &str,
    paging: &Paging,
) -> Result<(), Error> {
    let cap = paging.cap()?;
    let slug = tenant(client, tenant_flag)?;
    let repo = segment("repository", repo)?;
    let mut after = match &paging.after {
        Some(cursor) => Some(segment("cursor", cursor)?.to_owned()),
        None => None,
    };
    let mut list = List::new(output);
    let mut shown = 0usize;
    let more = loop {
        let size = (cap - shown).min(PAGE);
        let mut path = format!("/api/v1/tenants/{slug}/repos/{repo}/runs?limit={size}");
        if let Some(cursor) = &after {
            path.push_str("&after=");
            path.push_str(cursor);
        }
        let page = client.get(&path)?;
        let runs = page["runs"].as_array().map_or(&[][..], Vec::as_slice);
        for run in runs.iter().take(cap - shown) {
            list.item(run.clone(), || {
                format!(
                    "{} {:<12} {} {}\n",
                    text(run, "id"),
                    text(run, "state"),
                    text(run, "sha"),
                    run["created_ms"].as_i64().unwrap_or(0)
                )
            });
        }
        shown += runs.len().min(cap - shown);
        let next = page["next"].as_str().map(str::to_owned);
        match next {
            Some(next) if shown < cap && !runs.is_empty() => after = Some(next),
            next => break next,
        }
    };
    // Text and NDJSON name the cursor on stderr, so an NDJSON consumer can tell a cut listing from a complete one.
    if let Some(next) = &more
        && output != Output::Json
    {
        eprintln!("more runs: continue with --after {next}");
    }
    let mut extra = Map::new();
    extra.insert("next".into(), more.map_or(Value::Null, Value::String));
    list.finish("runs", extra);
    Ok(())
}

pub(super) fn cancel(client: &Client, output: Output, run: &str) -> Result<(), Error> {
    let run = segment("run", run)?;
    let result = client.post(&format!("/api/v1/runs/{run}/cancel"), &json!({}), None)?;
    client::emit(output, &result, || {
        format!("{run}: cancellation recorded\n")
    });
    Ok(())
}

/// Approves the waiting job of a run, or refuses it when a reason is given.
pub(super) fn answer(
    client: &Client,
    output: Output,
    run: &str,
    job: Option<&str>,
    asked: Option<i64>,
    refusal: Option<&str>,
) -> Result<(), Error> {
    let run = segment("run", run)?;
    let view = client.get(&format!("/api/v1/runs/{run}"))?;
    let waiting: Vec<&Value> = view["jobs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|one| one["approval"]["state"] == "waiting")
        .filter(|one| job.is_none_or(|name| text(one, "name") == name))
        .collect();
    let [chosen] = waiting[..] else {
        if waiting.is_empty() {
            return Err(Error::usage(match job {
                Some(name) => format!("job {name} of run {run} does not wait for an approval"),
                None => format!("no job of run {run} waits for an approval"),
            }));
        }
        let names: Vec<&str> = waiting.iter().map(|one| text(one, "name")).collect();
        return Err(Error::usage(format!(
            "several jobs wait for an approval; name one with --job: {}",
            names.join(", ")
        )));
    };
    let id = segment("job", text(chosen, "id"))?;
    let approval = &chosen["approval"];
    if refusal.is_none() && asked.is_none() && approval["asked_again"] == true {
        return Err(Error::usage(format!(
            "job {name} has asked more than once; read what it asks now with `sentinel run status {run}` and approve that with --job {name} --asked {}",
            approval["asked_ms"],
            name = text(chosen, "name"),
        )));
    }
    let asked = asked.map_or_else(|| approval["asked_ms"].clone(), Value::from);
    let result = match refusal {
        None => client.post(
            &format!("/api/v1/jobs/{id}/approve"),
            &json!({ "asked_ms": asked }),
            None,
        )?,
        Some(reason) => client.post(
            &format!("/api/v1/jobs/{id}/refuse"),
            &json!({ "asked_ms": asked, "reason": reason }),
            None,
        )?,
    };
    client::emit(output, &result, || {
        format!(
            "{}: {}: {}\n",
            text(chosen, "name"),
            if refusal.is_some() {
                "refused"
            } else {
                "approved"
            },
            text(approval, "ask")
        )
    });
    Ok(())
}

const WAIT_SLICE: Duration = Duration::from_secs(25);

pub(super) fn wait(
    client: &Client,
    output: Output,
    run: &str,
    timeout: Option<&str>,
) -> Result<(), Error> {
    let run = segment("run", run)?;
    let deadline = timeout
        .map(parse_duration)
        .transpose()?
        .map(|limit| Instant::now() + limit);
    let mut since: Option<String> = None;
    let mut last: Option<Value> = None;
    loop {
        let remaining = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        if remaining.is_some_and(|r| r.is_zero()) {
            return Err(timed_out(run, last.as_ref()));
        }
        let slice = remaining.map_or(WAIT_SLICE, |r| r.min(WAIT_SLICE));
        let mut path = format!(
            "/api/v1/runs/{run}/wait?timeout_ms={}",
            slice.as_millis().max(1)
        );
        if let Some(version) = &since {
            path.push_str("&since=");
            path.push_str(version);
        }
        let answer = match client.get(&path) {
            Ok(answer) => answer,
            Err(error) => match busy_backoff(&error) {
                Some(pause) => {
                    let pause = remaining.map_or(pause, |r| r.min(pause));
                    std::thread::sleep(pause);
                    continue;
                }
                None => return Err(error),
            },
        };
        since = answer["version"].as_str().map(str::to_owned);
        if since.is_none() {
            return Err(Error::remote("the server's wait answer has no version"));
        }
        if answer["changed"] == true {
            match output {
                Output::Ndjson => client::emit(output, &answer, String::new),
                Output::Text => crate::out!("{}", progress(&answer["run"])),
                Output::Json => {}
            }
        }
        // `finished` must describe the view it came with: a rerun can make the run live again between two reads.
        if answer["finished"] == true && settled(&answer["run"]) {
            let view = &answer["run"];
            match output {
                Output::Json => client::emit(output, view, String::new),
                Output::Text => crate::out!("{}", jobs_text(view)),
                Output::Ndjson => {}
            }
            if passed(view) {
                return Ok(());
            }
            return Err(Error::new(
                Exit::RunFailed,
                format!("run {run} finished {}", text(view, "state")),
            ));
        }
        last = Some(answer);
    }
}

fn settled(run: &Value) -> bool {
    run["jobs"]
        .as_array()
        .is_none_or(|jobs| jobs.iter().all(|j| j["terminal"] == true))
}

fn progress(run: &Value) -> String {
    let jobs = run["jobs"].as_array().map_or(&[][..], Vec::as_slice);
    let done = jobs.iter().filter(|j| j["terminal"] == true).count();
    format!(
        "{} {} ({done}/{} jobs finished)\n",
        text(run, "id"),
        text(run, "state"),
        jobs.len()
    )
}

fn timed_out(run: &str, last: Option<&Value>) -> Error {
    let state = last.map_or("unknown", |answer| text(&answer["run"], "state"));
    Error::new(
        Exit::Timeout,
        format!("deadline reached; run {run} is still {state}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_others_say_on_github_is_one_line_and_a_missing_result_is_no_success() {
        let check = |conclusion: Option<&str>, started: i64| serde_json::json!({ "conclusion": conclusion, "started_ms": started });
        let now = sentinel_core::UnixMillis(10 * CHECK_MISSED_MS);
        let run = serde_json::json!({ "on_github": [
            check(Some("success"), 1), check(None, now.0 - CHECK_MISSED_MS + 1), check(None, now.0 - CHECK_MISSED_MS),
            check(Some("timed_out"), 1), check(Some("success"), 1),
        ]});
        assert_eq!(
            on_github_text(&run, now),
            "also on GitHub: 1 no result yet, 1 not known, 2 success, 1 timed out\n"
        );
        assert_eq!(
            on_github_text(&serde_json::json!({ "on_github": [] }), now),
            ""
        );
    }
}
