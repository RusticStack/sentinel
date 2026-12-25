//! Failures in the plain output of common tools: cargo, rustc and Rust panics, go, pytest, vitest, jest, tsc, eslint,
//! and compilers that write `path:line:column: error:`.
//!
//! A line is evidence only inside the frame its tool puts around it, so what a program prints is not taken for a
//! result; output that fits no frame gives nothing. One pass over the lines, each looked at once per tool, and
//! everything kept is bounded.

use std::collections::{HashMap, HashSet};

use super::super::{
    Diagnostic, FailureClass, LabeledValue, MAX_DIAGNOSTIC_VALUE_BYTES, MAX_DIAGNOSTIC_VALUES,
    ReportFormat, Severity, SourceReference, StepReference, TestReference, validate_label,
};
use super::{ParseResult, append_bounded, normalized_relative_path};

/// Failures kept per tool; the rest are counted.
const MAX_FOUND: usize = 100;
/// A longer line is a data dump or a progress bar, not a message.
const MAX_LINE_BYTES: usize = 8 << 10;
const MAX_MESSAGE_LINES: usize = 20;
const MAX_MESSAGE_BYTES: usize = 2 << 10;
/// Test names remembered to tell a result from text that looks like one.
const MAX_NAMES: usize = 16 << 10;
/// Tests whose output is held until their result is known.
const MAX_HELD: usize = 1 << 10;

pub struct TextReport {
    /// Which of the inputs the failures were found in.
    pub input: usize,
    pub producer: &'static str,
    pub parsed: ParseResult,
}

/// The failures the outputs of one failed step state, one report per tool and input. The inputs are read together
/// because a Rust test binary states its results on one stream and its panics on the other.
pub fn parse_text(inputs: &[&[u8]], step: &StepReference) -> Vec<TextReport> {
    let mut out = Vec::new();
    let mut rust: Vec<Rust> = Vec::with_capacity(inputs.len());
    let mut line = String::new();
    for (input, bytes) in inputs.iter().enumerate() {
        let mut tools = (
            Rust::default(),
            Go::default(),
            Pytest::default(),
            Vitest::default(),
            Jest::default(),
            Tsc::default(),
            Eslint::default(),
            Compiler::default(),
        );
        let mut at = 0;
        for raw in bytes.split_inclusive(|b| *b == b'\n') {
            let (start, end) = (at, at + raw.len());
            at = end;
            if raw.len() > MAX_LINE_BYTES {
                continue;
            }
            plain(raw, &mut line);
            let l = Line {
                text: &line,
                start: start as u64,
                end: end as u64,
            };
            tools.0.line(&l);
            tools.1.line(&l);
            tools.2.line(&l);
            tools.3.line(&l);
            tools.4.line(&l);
            tools.5.line(&l);
            tools.6.line(&l);
            tools.7.line(&l);
        }
        tools.0.end();
        rust.push(tools.0);
        for (producer, found) in [
            ("go", tools.1.end()),
            ("pytest", tools.2.end()),
            ("vitest", tools.3.end()),
            ("jest", tools.4.end()),
            ("tsc", tools.5.end()),
            ("eslint", tools.6.found),
            ("compiler", tools.7.end()),
        ] {
            found.report(input, producer, bytes.len(), step, &mut out);
        }
    }
    let results = rust.iter().any(|r| r.results);
    let failed: HashSet<String> = rust.iter_mut().flat_map(|r| r.failed.drain()).collect();
    for (input, tool) in rust.into_iter().enumerate() {
        tool.settle(results, &failed)
            .report(input, "rust", inputs[input].len(), step, &mut out);
    }
    out
}

struct Line<'a> {
    text: &'a str,
    start: u64,
    end: u64,
}

/// A line as a terminal would leave it: without escape sequences, and only what follows the last carriage return.
fn plain(raw: &[u8], out: &mut String) {
    out.clear();
    let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    let raw = match raw.iter().rposition(|b| *b == b'\r') {
        Some(at) => &raw[at + 1..],
        None => raw,
    };
    let mut rest = raw;
    while let Some(at) = rest.iter().position(|b| *b == 0x1b) {
        push_lossy(&rest[..at], out);
        rest = &rest[at + 1..];
        let end = match rest.first() {
            // CSI: parameters, then one byte from @ to ~.
            Some(b'[') => rest[1..]
                .iter()
                .position(|b| (0x40..=0x7e).contains(b))
                .map(|n| n + 2),
            // OSC, a hyperlink for one: up to BEL or ESC \.
            Some(b']') => rest.iter().position(|b| matches!(b, 0x07 | 0x1b)).map(|n| {
                if rest[n] == 0x1b {
                    (n + 2).min(rest.len())
                } else {
                    n + 1
                }
            }),
            Some(_) => Some(1),
            None => None,
        };
        let Some(end) = end else {
            return;
        };
        rest = &rest[end..];
    }
    push_lossy(rest, out);
}

fn push_lossy(bytes: &[u8], out: &mut String) {
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            out.push('\u{fffd}');
        }
    }
}

#[derive(Default)]
struct Found {
    items: Vec<Draft>,
    omitted: u64,
}

impl Found {
    fn push(&mut self, mut draft: Draft) {
        draft.message.truncate(draft.message.trim_end().len());
        if draft.message.trim().is_empty() {
            return;
        }
        if self.items.iter().any(|kept| {
            kept.message == draft.message && kept.test == draft.test && kept.source == draft.source
        }) {
            // Jest and pytest repeat their failures in a summary.
            return;
        }
        if self.items.len() == MAX_FOUND {
            self.omitted += 1;
            return;
        }
        self.items.push(draft);
    }

    fn report(
        self,
        input: usize,
        producer: &'static str,
        len: usize,
        step: &StepReference,
        out: &mut Vec<TextReport>,
    ) {
        if self.items.is_empty() {
            return;
        }
        let mut parsed = ParseResult::new(ReportFormat::PlainText, len);
        parsed.bytes_scanned = len as u64;
        parsed.omitted_diagnostics = self.omitted;
        for draft in self.items {
            let range = draft.start..draft.end;
            parsed.push(
                Diagnostic {
                    severity: if draft.test.is_some() {
                        Severity::Failure
                    } else {
                        Severity::Error
                    },
                    message: draft.message,
                    code: draft.code.filter(|code| label(code)),
                    failure_class: Some(FailureClass::CommandFailed),
                    source: draft.source,
                    test: draft
                        .test
                        .filter(|name| label(name))
                        .map(|name| TestReference {
                            name,
                            package: draft.package.filter(|package| label(package)),
                            class_name: None,
                        }),
                    step: Some(step.clone()),
                    evidence: Vec::new(),
                    values: draft.values,
                },
                range,
            );
        }
        out.push(TextReport {
            input,
            producer,
            parsed,
        });
    }
}

fn label(text: &str) -> bool {
    validate_label(text).is_ok()
}

/// A failure being read.
#[derive(Clone, Default)]
struct Draft {
    start: u64,
    end: u64,
    lines: usize,
    message: String,
    code: Option<String>,
    source: Option<SourceReference>,
    test: Option<String>,
    package: Option<String>,
    values: Vec<LabeledValue>,
}

impl Draft {
    fn at(line: &Line<'_>) -> Draft {
        Draft {
            start: line.start,
            end: line.end,
            ..Draft::default()
        }
    }

    fn say(&mut self, text: &str, line: &Line<'_>) {
        if self.lines == MAX_MESSAGE_LINES || self.message.len() + text.len() > MAX_MESSAGE_BYTES {
            if self.message.is_empty() {
                self.message.push_str(cut(text, MAX_MESSAGE_BYTES));
            }
            self.lines = MAX_MESSAGE_LINES;
            return;
        }
        if !self.message.is_empty() {
            self.message.push('\n');
        }
        append_bounded(&mut self.message, text);
        self.lines += 1;
        self.end = line.end;
    }

    /// Another line of a value, or its first.
    fn value(&mut self, label: &str, text: &str, line: &Line<'_>) {
        if let Some(value) = self.values.iter_mut().find(|v| v.label == label) {
            if value.value.len() + text.len() < MAX_DIAGNOSTIC_VALUE_BYTES {
                value.value.push('\n');
                value.value.push_str(text);
            }
        } else if self.values.len() < MAX_DIAGNOSTIC_VALUES {
            self.values.push(LabeledValue {
                label: label.to_owned(),
                value: cut(text, MAX_DIAGNOSTIC_VALUE_BYTES).to_owned(),
            });
        }
        self.end = line.end;
    }
}

fn cut(text: &str, max: usize) -> &str {
    &text[..text.floor_char_boundary(max)]
}

fn number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|n| *n > 0)
}

/// `path:line` or `path:line:column`, with nothing after it.
fn place(text: &str) -> Option<(&str, u32, Option<u32>)> {
    let (rest, last) = text.rsplit_once(':')?;
    let last = number(last)?;
    if let Some((path, line)) = rest.rsplit_once(':')
        && let Some(line) = number(line)
    {
        return Some((path, line, Some(last)));
    }
    Some((rest, last, None))
}

fn source(path: &str, line: Option<u32>, column: Option<u32>) -> Option<SourceReference> {
    Some(SourceReference {
        path: normalized_relative_path(path)?,
        line,
        column,
        end_line: None,
        end_column: None,
    })
}

fn source_at(text: &str) -> Option<SourceReference> {
    let (path, line, column) = place(text)?;
    source(path, Some(line), column)
}

/// `path:line:column: rest` (the column may be missing), the path without a space so that prose does not match.
fn located(text: &str) -> Option<(&str, u32, Option<u32>, &str)> {
    let at = text.find(": ")?;
    let (path, line, column) = place(&text[..at])?;
    (!path.is_empty() && !path.contains([' ', '\t'])).then_some((
        path,
        line,
        column,
        &text[at + 2..],
    ))
}

/// Cargo's and rustc's errors, the results of a test binary, and panics.
#[derive(Default)]
struct Rust {
    found: Found,
    /// The captured output being read, by its test.
    section: Option<String>,
    draft: Option<Draft>,
    /// The panic before the one being read, in one section.
    earlier: Option<Draft>,
    /// The lines that follow belong to the panic's message.
    body: bool,
    /// Panics outside captured output, with the thread's name: a test's, a program's, or one a test expected.
    loose: Vec<(String, Draft)>,
    loose_open: bool,
    compile: Option<Draft>,
    /// Lines since the compile error began.
    compile_age: usize,
    failed: HashSet<String>,
    results: bool,
    /// The failed test whose output cargo-nextest is showing, and the error it returned.
    nextest: Option<(String, Option<Draft>)>,
}

impl Rust {
    fn line(&mut self, line: &Line<'_>) {
        self.compiler(line);
        let text = line.text.trim();
        if let Some((result, name)) = nextest(text) {
            self.flush();
            self.returned();
            self.nextest = (result == "FAIL").then(|| (name.to_owned(), None));
            return;
        }
        if let Some(name) = text.strip_prefix("---- ").and_then(|t| {
            t.strip_suffix(" stdout ----")
                .or_else(|| t.strip_suffix(" stderr ----"))
        }) {
            self.flush();
            self.section = Some(name.to_owned());
            return;
        }
        if text == "failures:" || text.starts_with("test result: ") {
            self.flush();
            return;
        }
        if let Some((thread, place, old)) = panicked(text) {
            let mut draft = Draft::at(line);
            draft.source = place;
            draft.code = Some("rust_panic".to_owned());
            if let Some(message) = old {
                draft.say(message, line);
            }
            self.body = old.is_none();
            if self.section.is_some() {
                self.earlier = self.draft.replace(draft);
            } else {
                self.loose_open = self.loose.len() < MAX_FOUND;
                if self.loose_open {
                    self.loose.push((thread.to_owned(), draft));
                }
            }
            return;
        }
        if self.body {
            let draft = if self.section.is_some() {
                self.draft.as_mut()
            } else {
                self.loose
                    .last_mut()
                    .filter(|_| self.loose_open)
                    .map(|(_, draft)| draft)
            };
            if text.is_empty()
                || text.starts_with("note: ")
                || text == "stack backtrace:"
                || line.text.starts_with("error: ")
            {
                self.body = false;
            } else if let Some(draft) = draft {
                let compared = draft.message.starts_with("assertion `left ");
                match text.split_once(": ") {
                    Some((name @ ("left" | "right"), value)) if compared => {
                        draft.value(name, value, line);
                    }
                    _ => draft.say(text, line),
                }
                return;
            }
        }
        if self.section.is_some() {
            if let Some(message) = line.text.strip_prefix("Error: ") {
                // What a test returned. Kept unless the test panics later: then the test printed this itself.
                let mut draft = Draft::at(line);
                draft.say(message, line);
                self.draft = Some(draft);
            } else if let Some(at) = text.strip_prefix("note: test did not panic as expected") {
                let mut draft = Draft::at(line);
                draft.say("test did not panic as expected", line);
                draft.source = at.strip_prefix(" at ").and_then(source_at);
                self.draft = Some(draft);
            }
            return;
        }
        if let Some((_, returned)) = &mut self.nextest
            && let Some(message) = text.strip_prefix("Error: ")
        {
            let mut draft = Draft::at(line);
            draft.say(message, line);
            *returned = Some(draft);
            return;
        }
        if let Some((name, result)) = text
            .strip_prefix("test ")
            .and_then(|t| t.split_once(" ... "))
        {
            self.results = true;
            if result == "FAILED" && self.failed.len() < MAX_NAMES {
                let name = name.strip_suffix(" - should panic").unwrap_or(name);
                self.failed.insert(name.to_owned());
            }
        }
    }

    /// `error[E0425]: message`, then `--> path:line:column`, then the source with the reason under it.
    fn compiler(&mut self, line: &Line<'_>) {
        if let Some(rest) = line.text.strip_prefix("error")
            && let Some((code, message)) = rest
                .strip_prefix(": ")
                .map(|message| (None, message))
                .or_else(|| {
                    let (code, message) = rest.strip_prefix('[')?.split_once("]: ")?;
                    Some((Some(code.to_owned()), message))
                })
        {
            self.compiled();
            let mut draft = Draft::at(line);
            draft.code = code;
            draft.say(message, line);
            self.compile = Some(draft);
            self.compile_age = 0;
            return;
        }
        let Some(draft) = self.compile.as_mut() else {
            return;
        };
        self.compile_age += 1;
        let text = line.text.trim();
        if draft.source.is_none() {
            match text.strip_prefix("--> ") {
                Some(at) => {
                    draft.source =
                        place(at).and_then(|(path, line, column)| source(path, Some(line), column));
                    draft.end = line.end;
                    if draft.source.is_none() {
                        // In a dependency or the standard library.
                        self.compile = None;
                    }
                }
                None if text.is_empty() || self.compile_age > 5 => self.compile = None,
                None => draft.say(text, line),
            }
            return;
        }
        if text.is_empty() || self.compile_age > 40 {
            self.compiled();
        } else if let Some((_, marks)) = text.split_once('|')
            && let Some(at) = marks.rfind('^')
            && marks[..at]
                .trim_start()
                .bytes()
                .all(|b| matches!(b, b'^' | b'-' | b' ' | b'|'))
        {
            let why = marks[at + 1..].trim_start_matches(['-', ' ']);
            if !why.is_empty() {
                draft.message.push_str(": ");
                append_bounded(&mut draft.message, cut(why, MAX_DIAGNOSTIC_VALUE_BYTES));
                draft.end = line.end;
            }
            self.compiled();
        }
    }

    fn compiled(&mut self) {
        if let Some(draft) = self.compile.take()
            && draft.source.is_some()
        {
            self.found.push(draft);
        }
    }

    fn flush(&mut self) {
        self.body = false;
        let earlier = self.earlier.take();
        if let Some(name) = self.section.take() {
            let draft = match self.draft.take() {
                // The test joined a thread that had panicked: the thread's own panic says more.
                Some(last) if last.message.contains("Any { .. }") => earlier.or(Some(last)),
                other => other,
            };
            if let Some(mut draft) = draft {
                draft.test = Some(name);
                self.found.push(draft);
            }
        }
    }

    /// The error a test returned under cargo-nextest, unless the test panicked: then it printed the line itself.
    fn returned(&mut self) {
        if let Some((name, Some(mut draft))) = self.nextest.take()
            && !self.loose.iter().any(|(thread, _)| *thread == name)
        {
            draft.test = Some(name);
            self.found.push(draft);
        }
    }

    fn end(&mut self) {
        self.flush();
        self.returned();
        self.compiled();
    }

    /// With the results of every stream known: a panic belongs to a failed test or to a program that is no test.
    fn settle(mut self, results: bool, failed: &HashSet<String>) -> Found {
        for (thread, mut draft) in std::mem::take(&mut self.loose) {
            if failed.contains(&thread) {
                draft.test = Some(thread);
            } else if results && thread != "main" {
                continue;
            }
            self.found.push(draft);
        }
        self.found
    }
}

/// cargo-nextest's `FAIL [   0.003s] (2/8) binary test`.
fn nextest(text: &str) -> Option<(&str, &str)> {
    let (result, rest) = text.split_once(" [")?;
    let (took, rest) = rest.split_once("] ")?;
    (took.ends_with('s') && matches!(result, "PASS" | "FAIL" | "SKIP" | "SLOW" | "FLAKY"))
        .then(|| (result, rest.rsplit(' ').next().unwrap_or(rest)))
}

/// `thread 'name' (id) panicked at path:line:column:`; before Rust 1.73 the message stood in quotes before the place.
fn panicked(text: &str) -> Option<(&str, Option<SourceReference>, Option<&str>)> {
    let (thread, rest) = text.strip_prefix("thread '")?.split_once('\'')?;
    let at = rest.find("panicked at ")?;
    let id = rest[..at].trim();
    if !id.is_empty() && !(id.starts_with('(') && id.ends_with(')')) {
        return None;
    }
    let rest = &rest[at + "panicked at ".len()..];
    if let Some(place) = rest.strip_suffix(':') {
        return Some((thread, source_at(place), None));
    }
    let (message, place) = rest.strip_prefix('\'')?.rsplit_once("', ")?;
    Some((thread, source_at(place), Some(message)))
}

/// `go build`, `go vet` and the text of `go test`.
#[derive(Default)]
struct Go {
    found: Found,
    /// In the errors of one package, which follow `# package`.
    package: bool,
    /// `-v`: every test announces itself, so a result for a test that did not is something a test printed.
    announced: HashSet<String>,
    current: Option<String>,
    /// The last entry each test logged.
    output: HashMap<String, Option<Draft>>,
    failed: Vec<(String, u64)>,
    /// The panic whose trace is being read.
    panic: Option<Draft>,
    panicking: bool,
}

impl Go {
    fn line(&mut self, line: &Line<'_>) {
        let text = line.text;
        if let Some(name) = text.strip_prefix("# ") {
            self.package = name.contains(" [") || !(name.is_empty() || name.contains(' '));
            return;
        }
        if self.package {
            let error = text.strip_prefix("vet: ").unwrap_or(text);
            if let Some((path, at, Some(column), message)) = located(error)
                && path.ends_with(".go")
            {
                let mut draft = Draft::at(line);
                draft.source = source(path, Some(at), Some(column));
                draft.say(message, line);
                self.found.push(draft);
                return;
            }
            // The rest of a message is indented by a tab.
            self.package = text.starts_with('\t') || text.starts_with("too many errors");
            if self.package {
                return;
            }
        }
        if self.panicking {
            self.trace(line);
            return;
        }
        if let Some(message) = text
            .strip_prefix("panic: ")
            .or_else(|| text.strip_prefix("fatal error: "))
        {
            let mut draft = Draft::at(line);
            let message = message
                .split_once(" [recovered")
                .map_or(message, |(message, _)| message);
            draft.say(message, line);
            draft.code = Some("go_panic".to_owned());
            draft.test = self
                .failed
                .last()
                .map(|(name, _)| name.clone())
                .or_else(|| self.current.clone());
            self.panic = Some(draft);
            self.panicking = true;
            return;
        }
        let bare = text.trim_start();
        for prefix in ["=== RUN   ", "=== CONT  ", "=== NAME  "] {
            if let Some(name) = text.strip_prefix(prefix) {
                let name = name.trim();
                if self.announced.len() < MAX_NAMES {
                    self.announced.insert(name.to_owned());
                }
                self.current = (!name.is_empty()).then(|| name.to_owned());
                return;
            }
        }
        if let Some((result, name)) = bare
            .strip_prefix("--- ")
            .and_then(|rest| rest.split_once(": "))
            && let Some((name, took)) = name.rsplit_once(" (")
            && took.ends_with("s)")
        {
            let known = self.announced.is_empty()
                || self.announced.len() == MAX_NAMES
                || self.announced.contains(name);
            match result {
                "FAIL" if known => {
                    if self.failed.len() < MAX_HELD {
                        self.failed.push((name.to_owned(), line.start));
                    }
                    self.current = Some(name.to_owned());
                    return;
                }
                "PASS" | "SKIP" if known => {
                    self.output.remove(name);
                    self.current = None;
                    return;
                }
                _ => {}
            }
        }
        if let Some(rest) = text.strip_prefix("FAIL\t") {
            self.settle(rest.split('\t').next());
            return;
        }
        if text.starts_with("ok  \t") || text.starts_with("?   \t") {
            self.settle(None);
            return;
        }
        let Some(current) = &self.current else {
            return;
        };
        // What a test logs stands indented under it, the first line of each entry with its place.
        if !text.starts_with("    ") {
            return;
        }
        if !self.output.contains_key(current) {
            if self.output.len() == MAX_HELD {
                return;
            }
            self.output.insert(current.clone(), None);
        }
        let Some(output) = self.output.get_mut(current) else {
            return;
        };
        if let Some((place, message)) = bare
            .split_once(": ")
            .or_else(|| Some((bare.strip_suffix(':')?, "")))
            && let Some((path, at)) = place.split_once(".go:")
            && let Some(at) = number(at)
            && !path.contains([' ', '\t'])
        {
            // The last entry is the one that ended the test or its last error; what comes before it is often a trace.
            let mut draft = Draft::at(line);
            draft.source = source(&format!("{path}.go"), Some(at), None);
            if !message.trim().is_empty() {
                draft.say(message, line);
            }
            *output = Some(draft);
        } else if let Some(draft) = output {
            testify(draft, bare, line);
        }
    }

    /// The first frame of the panicking goroutine that is a file of the workspace.
    fn trace(&mut self, line: &Line<'_>) {
        let text = line.text;
        let Some(draft) = self.panic.as_mut() else {
            self.panicking = false;
            return;
        };
        if let Some(place) = text.strip_prefix('\t') {
            let place = place.split(" +0x").next().unwrap_or(place);
            if draft.source.is_none() {
                draft.source = source_at(place);
            }
        } else if text.starts_with("FAIL\t") || text.starts_with("exit status ") {
            self.panicking = false;
            if let Some(draft) = self.panic.take() {
                self.failed
                    .retain(|(name, _)| draft.test.as_ref() != Some(name));
                self.found.push(draft);
            }
            if let Some(rest) = text.strip_prefix("FAIL\t") {
                self.settle(rest.split('\t').next());
            }
        }
    }

    /// A package has ended: each failed test that has no failed test under it.
    fn settle(&mut self, package: Option<&str>) {
        let failed = std::mem::take(&mut self.failed);
        for (at, (name, start)) in failed.iter().enumerate() {
            let parent = failed[at + 1..].iter().any(|(other, _)| {
                other
                    .strip_prefix(name.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            });
            let written = self.output.remove(name).flatten();
            if parent && written.is_none() {
                continue;
            }
            let mut draft = written.unwrap_or_else(|| Draft {
                start: *start,
                end: *start,
                ..Draft::default()
            });
            if draft.message.is_empty() {
                draft.message = "test failed".to_owned();
            }
            draft.test = Some(name.clone());
            draft.package = package.map(str::to_owned);
            self.found.push(draft);
        }
        self.output.clear();
        self.announced.clear();
        self.current = None;
    }

    fn end(mut self) -> Found {
        if let Some(draft) = self.panic.take()
            && draft.source.is_some()
        {
            self.found.push(draft);
        }
        self.settle(None);
        self.found
    }
}

/// The rest of an entry. Testify writes a table: `Error Trace:`, `Error:` with the values below it, `Test:`, `Messages:`.
fn testify(draft: &mut Draft, text: &str, line: &Line<'_>) {
    if text.starts_with("Error Trace:") || text.starts_with("Test:") {
        return;
    }
    let (message, table) = match text.strip_prefix("Error:") {
        Some(message) => (message.trim(), true),
        None => (text.trim_end(), draft.code.as_deref() == Some("testify")),
    };
    if table {
        draft.code = Some("testify".to_owned());
        if let Some((name, value)) = message.split_once(": ")
            && matches!(name.trim_end(), "expected" | "actual")
        {
            draft.value(name.trim_end(), value.trim(), line);
            return;
        }
        if let Some(message) = message.strip_prefix("Messages:") {
            draft.say(message.trim(), line);
            return;
        }
        if message.trim_end_matches(':').trim() == "Not equal" {
            draft.say("Not equal", line);
            return;
        }
        if message.starts_with("Diff:") {
            draft.lines = MAX_MESSAGE_LINES;
            return;
        }
    }
    if !message.is_empty() {
        draft.say(message, line);
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum PytestPart {
    #[default]
    Outside,
    Failures,
    Summary,
}

#[derive(Default)]
struct Pytest {
    found: Found,
    part: PytestPart,
    test: Option<String>,
    draft: Option<Draft>,
    /// The message is complete.
    said: bool,
    /// The place of the error has been stated: another `E` line belongs to an exception raised while handling it.
    closed: bool,
    /// In what the test printed.
    captured: bool,
    /// Where the traceback last was, before the error is stated.
    place: Option<SourceReference>,
}

impl Pytest {
    fn line(&mut self, line: &Line<'_>) {
        let text = line.text;
        if let Some(title) = ruled(text, '=') {
            self.flush();
            self.part = match title {
                "FAILURES" | "ERRORS" => PytestPart::Failures,
                "short test summary info" => PytestPart::Summary,
                _ => PytestPart::Outside,
            };
            return;
        }
        match self.part {
            PytestPart::Outside => {}
            PytestPart::Failures => self.failure(line),
            PytestPart::Summary => self.summary(line),
        }
    }

    fn failure(&mut self, line: &Line<'_>) {
        let text = line.text;
        if let Some(title) = ruled(text, '_') {
            self.flush();
            self.test = Some(match title.strip_prefix("ERROR at ") {
                Some(phase) => phase
                    .split_once(" of ")
                    .map_or(phase, |(_, test)| test)
                    .to_owned(),
                None => title.to_owned(),
            })
            .filter(|title| !title.starts_with("ERROR collecting "));
            self.draft = Some(Draft::at(line));
            return;
        }
        self.captured |= text.starts_with("---") && text.contains(" Captured ");
        let Some(draft) = self.draft.as_mut().filter(|_| !self.captured) else {
            return;
        };
        if let Some(said) = text.strip_prefix("E ") {
            if std::mem::take(&mut self.closed) {
                *draft = Draft::at(line);
                self.said = false;
            }
            let said = said.trim_end();
            let depth = said.len() - said.trim_start().len();
            if draft.message.is_empty() {
                draft.start = line.start;
                draft.say(said.trim_start(), line);
            } else if !self.said && depth <= 8 && !said.trim_start().is_empty() {
                draft.say(said.trim_start(), line);
            } else {
                self.said = true;
            }
            return;
        }
        // `path:line: in function` before the error, `path:line: ErrorType` after it.
        if let Some((path, at, None, rest)) = located(text) {
            let place = source(path, Some(at), None);
            if draft.message.is_empty() {
                if rest.starts_with("in ") && place.is_some() {
                    self.place = place;
                }
            } else {
                self.closed = true;
                self.place = place.or_else(|| self.place.take());
            }
            return;
        }
        if let Some((path, rest)) = text
            .trim_start()
            .strip_prefix("File \"")
            .and_then(|rest| rest.split_once("\", line "))
        {
            let at = rest.split(',').next().and_then(number);
            if let Some(place) = source(path, at, None).filter(|_| !path.contains("site-packages"))
            {
                self.place = Some(place);
            }
        }
    }

    /// `FAILED path::name - message`: all there is with `--tb=no` and `--tb=line`.
    fn summary(&mut self, line: &Line<'_>) {
        let Some(rest) = line
            .text
            .strip_prefix("FAILED ")
            .or_else(|| line.text.strip_prefix("ERROR "))
        else {
            return;
        };
        let (node, message) = rest.split_once(" - ").unwrap_or((rest, "test failed"));
        let Some((path, test)) = node.split_once("::") else {
            return;
        };
        let test = test.replace("::", ".");
        if self
            .found
            .items
            .iter()
            .any(|kept| kept.test.as_deref() == Some(test.as_str()))
        {
            return;
        }
        let mut draft = Draft::at(line);
        draft.source = source(path, None, None);
        draft.test = Some(test);
        draft.say(message, line);
        self.found.push(draft);
    }

    fn flush(&mut self) {
        let place = self.place.take();
        (self.said, self.closed, self.captured) = (false, false, false);
        if let Some(mut draft) = self.draft.take() {
            draft.source = place;
            draft.test = self.test.take();
            self.found.push(draft);
        }
    }

    fn end(mut self) -> Found {
        self.flush();
        self.found
    }
}

/// The title of a line such as `==== FAILURES ====`.
fn ruled(text: &str, rule: char) -> Option<&str> {
    let title = text.trim_start_matches(rule);
    let head = text.len() - title.len();
    let title = title.trim_end_matches(rule);
    let tail = text.len() - head - title.len();
    let inner = title.strip_prefix(' ')?.strip_suffix(' ')?;
    (head >= 2 && tail >= 2 && !inner.is_empty()).then_some(inner)
}

#[derive(Default)]
struct Vitest {
    found: Found,
    /// Under `Failed Tests` or `Failed Suites`.
    failures: bool,
    draft: Option<Draft>,
    file: Option<SourceReference>,
    part: Part,
}

/// Which part of a JavaScript failure the lines belong to.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Part {
    #[default]
    Head,
    Message,
    Values,
    Rest,
}

impl Vitest {
    fn line(&mut self, line: &Line<'_>) {
        let text = line.text.trim();
        if text.starts_with('⎯') {
            self.flush();
            let title = text.trim_matches(['⎯', ' ']);
            if title.starts_with("Failed Tests ") || title.starts_with("Failed Suites ") {
                self.failures = true;
            } else if title.starts_with("Unhandled ") {
                self.failures = false;
            }
            return;
        }
        if !self.failures {
            return;
        }
        if let Some(name) = text.strip_prefix("FAIL  ") {
            if self.part != Part::Head {
                self.flush();
            }
            // Several names stand above one error that all of them share.
            if self.draft.is_none() {
                let mut draft = Draft::at(line);
                let name = match name.strip_prefix('|') {
                    Some(rest) => rest.split_once("| ").map_or(name, |(_, name)| name),
                    None => name,
                };
                let (file, test) = match name.split_once(" > ") {
                    Some((file, test)) => (file, Some(test)),
                    None => (name.split(" [ ").next().unwrap_or(name), None),
                };
                self.file = source(file, None, None);
                draft.test = test.map(str::to_owned);
                self.draft = Some(draft);
            }
            return;
        }
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        if let Some(at) = text.strip_prefix("❯ ") {
            self.part = Part::Rest;
            let at = at.rsplit(' ').next().unwrap_or(at);
            if draft.source.is_none() && !at.contains("node_modules/") {
                draft.source = source_at(at);
            }
            return;
        }
        match self.part {
            Part::Head | Part::Message if text.is_empty() => {
                if !draft.message.is_empty() {
                    self.part = Part::Values;
                }
            }
            Part::Head => {
                draft.start = line.start;
                draft.say(text, line);
                self.part = Part::Message;
            }
            Part::Message => draft.say(text, line),
            Part::Values => compared(draft, line.text, line),
            Part::Rest => {}
        }
    }

    fn flush(&mut self) {
        self.part = Part::Head;
        let file = self.file.take();
        if let Some(mut draft) = self.draft.take() {
            draft.source = draft.source.or(file);
            self.found.push(draft);
        }
    }

    fn end(mut self) -> Found {
        self.flush();
        self.found
    }
}

/// A line of `- Expected` / `+ Received` and the difference below it: only the lines that differ.
fn compared(draft: &mut Draft, text: &str, line: &Line<'_>) {
    let (side, rest) = match text.as_bytes().first() {
        Some(b'-') => ("Expected", &text[1..]),
        Some(b'+') => ("Received", &text[1..]),
        _ => return,
    };
    let rest = rest.trim();
    if rest == side || rest.strip_prefix(side).is_some_and(|r| r.starts_with("  ")) {
        // The legend: from here on the marks mean something.
        if !draft.values.iter().any(|v| v.label == side)
            && draft.values.len() < MAX_DIAGNOSTIC_VALUES
        {
            draft.values.push(LabeledValue {
                label: side.to_owned(),
                value: String::new(),
            });
        }
        return;
    }
    if let Some(value) = draft.values.iter_mut().find(|v| v.label == side) {
        if value.value.is_empty() {
            value.value.push_str(cut(rest, MAX_DIAGNOSTIC_VALUE_BYTES));
        } else if value.value.len() + rest.len() < MAX_DIAGNOSTIC_VALUE_BYTES {
            value.value.push('\n');
            value.value.push_str(rest);
        }
        draft.end = line.end;
    }
}

#[derive(Default)]
struct Jest {
    found: Found,
    file: Option<SourceReference>,
    draft: Option<Draft>,
    part: Part,
}

impl Jest {
    fn line(&mut self, line: &Line<'_>) {
        let text = line.text;
        if let Some(path) = text.trim_start().strip_prefix("FAIL ") {
            self.flush();
            let path = path.trim_start();
            let path = path.split(" (").next().unwrap_or(path);
            // Vitest writes a test's name after the file.
            self.file = (!path.contains(" > "))
                .then(|| source(path, None, None))
                .flatten();
            return;
        }
        if self.file.is_none() {
            return;
        }
        if let Some(title) = text.strip_prefix("  ● ") {
            self.flush();
            if title != "Console" {
                let mut draft = Draft::at(line);
                draft.test = (title != "Test suite failed to run").then(|| title.to_owned());
                self.draft = Some(draft);
            }
            return;
        }
        if !text.starts_with("  ") && !text.trim().is_empty() {
            // Outside the file's results: another file, or the totals.
            self.flush();
            self.file = self.file.take().filter(|_| !text.starts_with("Test"));
            return;
        }
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        let Some(text) = text.strip_prefix("    ") else {
            if self.part == Part::Message {
                self.part = Part::Values;
            }
            return;
        };
        if let Some(frame) = text.trim_start().strip_prefix("at ") {
            self.part = Part::Rest;
            let at = frame
                .rsplit_once('(')
                .map_or(frame, |(_, at)| at)
                .trim_end_matches(')');
            if draft.source.is_none() && !at.contains("node_modules/") && !at.starts_with("node:") {
                draft.source = source_at(at);
            }
            return;
        }
        match self.part {
            Part::Head => {
                draft.start = line.start;
                draft.say(text.trim_end(), line);
                self.part = Part::Message;
            }
            Part::Message => draft.say(text.trim_end(), line),
            Part::Values => match text.split_once(": ") {
                Some((name, value))
                    if (name.starts_with("Expected") || name.starts_with("Received"))
                        && name.len() <= 40 =>
                {
                    draft.value(name, value.trim(), line);
                }
                _ => compared(draft, text, line),
            },
            Part::Rest => {}
        }
    }

    fn flush(&mut self) {
        self.part = Part::Head;
        if let Some(mut draft) = self.draft.take() {
            draft.source = draft.source.or_else(|| self.file.clone());
            self.found.push(draft);
        }
    }

    fn end(mut self) -> Found {
        self.flush();
        self.found
    }
}

#[derive(Default)]
struct Tsc {
    found: Found,
    draft: Option<Draft>,
}

impl Tsc {
    fn line(&mut self, line: &Line<'_>) {
        let text = line.text;
        if let Some((place, rest)) = text
            .split_once(": error TS")
            .or_else(|| text.split_once(" - error TS"))
            .or_else(|| Some(("", text.strip_prefix("error TS")?)))
            && let Some((code, message)) = rest.split_once(": ")
            && number(code).is_some()
        {
            self.flush();
            let source = match place.strip_suffix(')').and_then(|p| p.rsplit_once('(')) {
                Some((path, at)) => match at.split_once(',') {
                    Some((at, column)) => source(path, number(at), number(column)),
                    None => None,
                },
                None => source_at(place),
            };
            if source.is_none() && !place.is_empty() {
                return;
            }
            let mut draft = Draft::at(line);
            draft.source = source;
            draft.code = Some(format!("TS{code}"));
            draft.say(message, line);
            self.draft = Some(draft);
            return;
        }
        // The reasons of an error stand under it, two spaces deeper each.
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        if text.starts_with("  ") && !text.trim_start().contains(" - ") {
            draft.say(text.trim(), line);
        } else {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if let Some(draft) = self.draft.take() {
            self.found.push(draft);
        }
    }

    fn end(mut self) -> Found {
        self.flush();
        self.found
    }
}

/// ESLint's default format: the file, its problems indented under it, and a count at the end that proves the rest.
#[derive(Default)]
struct Eslint {
    found: Found,
    waiting: Found,
    file: Option<String>,
}

impl Eslint {
    fn line(&mut self, line: &Line<'_>) {
        let text = line.text.trim_end();
        if text.starts_with("✖ ") && text.contains(" problem") {
            for draft in std::mem::take(&mut self.waiting).items {
                self.found.push(draft);
            }
            self.file = None;
            return;
        }
        if !text.starts_with(' ') {
            if text.starts_with('/') {
                self.file = Some(text.to_owned());
            } else if !text.is_empty() {
                self.file = None;
            }
            return;
        }
        let Some(file) = &self.file else {
            return;
        };
        let mut fields = text.trim_start().splitn(2, char::is_whitespace);
        let (Some(at), Some(rest)) = (fields.next(), fields.next()) else {
            return;
        };
        let Some((at, column)) = at.split_once(':') else {
            return;
        };
        let (Some(at), Some(column)) = (number(at), number(column)) else {
            return;
        };
        let Some(message) = rest.trim_start().strip_prefix("error ") else {
            return;
        };
        let (message, rule) = match message.trim().rsplit_once("  ") {
            Some((message, rule)) => (message.trim_end(), Some(rule.to_owned())),
            None => (message.trim(), None),
        };
        let mut draft = Draft::at(line);
        draft.source = source(file, Some(at), Some(column));
        draft.code = rule;
        draft.say(message, line);
        self.waiting.push(draft);
    }
}

/// GCC, Clang and the tools that took over their format, and the linker they call.
#[derive(Default)]
struct Compiler {
    found: Found,
    unresolved: Option<Draft>,
}

impl Compiler {
    fn line(&mut self, line: &Line<'_>) {
        let text = line.text;
        if let Some((path, at, column, rest)) = located(text) {
            let Some(message) = rest
                .strip_prefix("error: ")
                .or_else(|| rest.strip_prefix("fatal error: "))
            else {
                return;
            };
            let (message, code) = match message.rsplit_once(" [") {
                Some((message, code)) if code.starts_with("-W") => {
                    (message, code.strip_suffix(']').map(str::to_owned))
                }
                _ => (message, None),
            };
            let Some(source) = source(path, Some(at), column) else {
                return;
            };
            let mut draft = Draft::at(line);
            draft.source = Some(source);
            draft.code = code;
            draft.say(message, line);
            self.found.push(draft);
            return;
        }
        if let Some(at) = text.find("undefined reference to ") {
            if self.unresolved.is_none() {
                let mut draft = Draft::at(line);
                draft.say(&text[at..], line);
                self.unresolved = Some(draft);
            }
        } else if (text.starts_with("collect2: error: ")
            || text.contains("error: linker command failed"))
            && let Some(draft) = self.unresolved.take()
        {
            self.found.push(draft);
        }
    }

    fn end(self) -> Found {
        self.found
    }
}

#[cfg(test)]
mod tests;
