//! Parsers return evidence only and never influence a fenced attempt transition.

use super::{
    Diagnostic, EvidenceReference, FailureClass, MAX_DIAGNOSTIC_LABEL_BYTES,
    MAX_DIAGNOSTIC_MESSAGE_BYTES, MAX_PARSER_TEST_OUTCOMES, MAX_REPORT_DIAGNOSTICS, ReportFormat,
    ReportInput, Severity, SourceReference, StepReference, TestCounts, TestOutcome, TestReference,
    TestStatus, go_test_name, normalise_test_name, test_identity,
};
use quick_xml::{
    XmlVersion,
    escape::resolve_predefined_entity,
    events::{BytesStart, Event},
    reader::Reader,
};
use serde::{
    Deserialize, Deserializer,
    de::{IgnoredAny, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer},
};
use std::{
    borrow::Cow,
    collections::{HashMap, hash_map::DefaultHasher},
    fmt,
    hash::{Hash, Hasher},
    ops::Range,
};

pub const MAX_PARSER_INPUT_BYTES: usize = 256 << 20;
pub const MAX_PARSER_RECORD_BYTES: usize = 64 << 10;
const MAX_RECORD_BYTES: usize = MAX_PARSER_RECORD_BYTES;
const MAX_PARSER_RECORDS: usize = 2_000_000;
const MAX_TEST_OUTPUT_BYTES: usize = 4 << 10;
const MAX_XML_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseResult {
    pub format: ReportFormat,
    pub diagnostics: Vec<ParsedDiagnostic>,
    pub complete: bool,
    pub malformed_records: u64,
    pub omitted_diagnostics: u64,
    pub bytes_scanned: u64,
    /// What the report stated about the tests it ran, for the formats that say so. `None` is a report
    /// that carries no test results at all (a compiler's output), never zero tests: a report that ran
    /// none says `Some(TestCounts::default())`.
    pub tests: Option<TestCounts>,
    /// One entry per named test identity, at most [`MAX_PARSER_TEST_OUTCOMES`]: what flaky tracking
    /// persists. A report of totals alone leaves this empty.
    pub outcomes: Vec<TestOutcome>,
    /// Test records past [`MAX_PARSER_TEST_OUTCOMES`], which are counted and not listed.
    pub omitted_tests: u64,
    /// Positions in `outcomes`, so a repeated identity is merged instead of listed twice.
    identities: HashMap<String, usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDiagnostic {
    pub diagnostic: Diagnostic,
    pub input_range: Option<Range<u64>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustomInputError {
    TooLarge,
    InvalidJson,
    InvalidContract,
}

impl ParseResult {
    fn new(format: ReportFormat, input_len: usize) -> Self {
        Self {
            format,
            diagnostics: Vec::new(),
            complete: input_len <= MAX_PARSER_INPUT_BYTES,
            malformed_records: 0,
            omitted_diagnostics: 0,
            bytes_scanned: 0,
            tests: None,
            outcomes: Vec::new(),
            omitted_tests: 0,
            identities: HashMap::new(),
        }
    }

    /// A report nothing could read: one malformed record, no diagnostics, no outcomes.
    pub fn unreadable(format: ReportFormat) -> Self {
        let mut result = Self::new(format, 0);
        result.complete = false;
        result.malformed_records = 1;
        result
    }

    fn push(&mut self, diagnostic: Diagnostic, range: Range<u64>) {
        if self.diagnostics.len() == MAX_REPORT_DIAGNOSTICS {
            self.omitted_diagnostics = self.omitted_diagnostics.saturating_add(1);
            self.complete = false;
            return;
        }
        self.diagnostics.push(ParsedDiagnostic {
            diagnostic,
            input_range: Some(range),
        });
    }

    fn malformed(&mut self) {
        self.malformed_records = self.malformed_records.saturating_add(1);
        self.complete = false;
    }

    /// One test record: the terminal outcome a report states for a test, counted once.
    fn count_test(&mut self, failed: bool, skipped: bool) {
        let counts = self.tests.get_or_insert_with(TestCounts::default);
        counts.total = counts.total.saturating_add(1);
        if failed {
            counts.failed = counts.failed.saturating_add(1);
        } else if skipped {
            counts.skipped = counts.skipped.saturating_add(1);
        }
    }

    /// One named outcome. A report may state the same identity more than once (a Go parent test and its
    /// subtests, or a suite repeated across files), and the merged entry is decided by severity alone:
    /// failed over passed over skipped, never by the order the records arrived in.
    fn record_test(&mut self, suite: Option<&str>, name: &str, status: TestStatus) {
        let identity = test_identity(suite, name);
        if let Some(&at) = self.identities.get(&identity) {
            let kept = &mut self.outcomes[at].status;
            if severity(status) > severity(*kept) {
                *kept = status;
            }
            return;
        }
        if self.outcomes.len() == MAX_PARSER_TEST_OUTCOMES {
            self.omitted_tests = self.omitted_tests.saturating_add(1);
            return;
        }
        let name = normalise_test_name(name);
        let suite = suite.filter(|suite| !suite.is_empty());
        self.identities
            .insert(identity.clone(), self.outcomes.len());
        self.outcomes.push(TestOutcome {
            identity,
            name: name.to_owned(),
            suite: suite.map(str::to_owned),
            status,
        });
    }
}

const fn severity(status: TestStatus) -> u8 {
    match status {
        TestStatus::Failed => 2,
        TestStatus::Passed => 1,
        TestStatus::Skipped => 0,
    }
}

pub fn parse_go_test_json(input: &[u8], step: StepReference) -> ParseResult {
    let mut result = ParseResult::new(ReportFormat::GoTestJson, input.len());
    result.tests = Some(TestCounts::default());
    let mut lines = JsonLines::new(input);
    let mut output_by_test: HashMap<u64, TestOutput> = HashMap::new();
    let mut failed_packages: HashMap<u64, String> = HashMap::new();

    for line in lines.by_ref() {
        if line.oversized {
            result.malformed();
            continue;
        }
        if line.bytes.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let event: GoEvent<'_> = match serde_json::from_slice(line.bytes) {
            Ok(event) => event,
            Err(_) => {
                result.malformed();
                continue;
            }
        };
        let action = event.action.as_deref().unwrap_or_default();
        let package = event.package.as_deref().unwrap_or_default();
        let test = event.test.as_deref().unwrap_or_default();
        if package.len() > MAX_DIAGNOSTIC_LABEL_BYTES
            || test.len() > MAX_DIAGNOSTIC_LABEL_BYTES
            || package.chars().any(char::is_control)
            || test.chars().any(char::is_control)
        {
            result.malformed();
            continue;
        }
        let key = test_key(package, test);
        match action {
            "output" => {
                let Some(output) = event.output.as_deref() else {
                    continue;
                };
                if let Some(existing) = output_by_test.get_mut(&key) {
                    if existing.package != package || existing.test != test {
                        // A hash collision must never mix one test's output into another test's diagnostic.
                        result.malformed();
                    } else {
                        existing.push(output.as_bytes(), line.start, line.end);
                    }
                } else if output_by_test.len() < MAX_REPORT_DIAGNOSTICS {
                    let mut captured = TestOutput::new(package, test, line.start);
                    captured.push(output.as_bytes(), line.start, line.end);
                    output_by_test.insert(key, captured);
                } else {
                    result.complete = false;
                }
            }
            "fail" => {
                if !test.is_empty() {
                    result.count_test(true, false);
                    result.record_test(
                        (!package.is_empty()).then_some(package),
                        go_test_name(test),
                        TestStatus::Failed,
                    );
                }
                if test.is_empty()
                    && let Some(failed_package) = failed_packages.get(&test_key(package, ""))
                {
                    if failed_package == package {
                        continue;
                    }
                    result.malformed();
                }
                let output = match output_by_test.remove(&key) {
                    Some(captured) if captured.package == package && captured.test == test => {
                        Some(captured)
                    }
                    Some(_) => {
                        result.malformed();
                        None
                    }
                    None => None,
                };
                let message = output
                    .as_ref()
                    .map(TestOutput::text)
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| {
                        if test.is_empty() {
                            format!("go test reported a package failure in {package}")
                        } else {
                            format!("go test reported a failure in {package}: {test}")
                        }
                    });
                let code = if message.contains("WARNING: DATA RACE") {
                    Some("go_race")
                } else if message.contains("panic:") || message.contains("fatal error:") {
                    Some("go_panic")
                } else {
                    None
                };
                let source = source_from_output(&message);
                let start = output
                    .as_ref()
                    .map_or(line.start as u64, |captured| captured.start);
                if !test.is_empty() {
                    let package_key = test_key(package, "");
                    match failed_packages.get(&package_key) {
                        Some(existing) if existing != package => result.malformed(),
                        Some(_) => {}
                        None if failed_packages.len() < MAX_REPORT_DIAGNOSTICS => {
                            failed_packages.insert(package_key, package.to_owned());
                        }
                        None => result.complete = false,
                    }
                }
                result.push(
                    Diagnostic {
                        severity: Severity::Failure,
                        message: bounded_message(&message),
                        code: code.map(str::to_owned),
                        failure_class: Some(FailureClass::CommandFailed),
                        source,
                        test: (!test.is_empty()).then(|| TestReference {
                            name: test.to_owned(),
                            package: (!package.is_empty()).then(|| package.to_owned()),
                            class_name: None,
                        }),
                        step: Some(step.clone()),
                        evidence: Vec::<EvidenceReference>::new(),
                    },
                    start..line.end as u64,
                );
            }
            "pass" | "skip" => {
                if !test.is_empty() {
                    result.count_test(false, action == "skip");
                    result.record_test(
                        (!package.is_empty()).then_some(package),
                        go_test_name(test),
                        if action == "skip" {
                            TestStatus::Skipped
                        } else {
                            TestStatus::Passed
                        },
                    );
                }
                output_by_test.remove(&key);
            }
            _ => {}
        }
    }
    result.bytes_scanned = lines.cursor as u64;
    if lines.limited {
        result.complete = false;
    }
    result
}

pub fn parse_rust_compiler_json(input: &[u8], step: StepReference) -> ParseResult {
    let mut result = ParseResult::new(ReportFormat::RustCompilerJson, input.len());
    let mut lines = JsonLines::new(input);
    for line in lines.by_ref() {
        if line.oversized {
            result.malformed();
            continue;
        }
        if line.bytes.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let outer: RustEvent<'_, RustMessage<'_>> = match serde_json::from_slice(line.bytes) {
            Ok(record) => record,
            Err(_) => {
                result.malformed();
                continue;
            }
        };
        let record = match (outer.reason.as_deref(), outer.message) {
            (None, message) => RustEvent {
                reason: None,
                message_type: outer.message_type,
                message: match message {
                    Some(RustMessage::Text(text)) => Some(Text(text)),
                    _ => None,
                },
                level: outer.level,
                code: outer.code,
                spans: outer.spans,
            },
            (Some("compiler-message"), Some(RustMessage::Record(inner)))
                if inner.reason.is_none() =>
            {
                *inner
            }
            (Some("compiler-message"), _) => {
                result.malformed();
                continue;
            }
            (Some(_), _) => continue,
        };
        if record.message_type.as_deref() != Some("diagnostic") {
            continue;
        }
        let message = match record.message {
            Some(Text(message)) if !message.trim().is_empty() => message,
            _ => {
                result.malformed();
                continue;
            }
        };
        let (severity, failure_class) = match record.level.as_deref() {
            Some("error" | "error: internal compiler error") => {
                (Severity::Error, Some(FailureClass::CommandFailed))
            }
            Some("failure") => (Severity::Failure, Some(FailureClass::CommandFailed)),
            Some("warning") => (Severity::Warning, None),
            Some("note" | "help" | "failure-note") => continue,
            _ => {
                result.malformed();
                continue;
            }
        };
        let primary = record
            .spans
            .iter()
            .find(|span| span.is_primary)
            .or_else(|| record.spans.first());
        let source = primary.and_then(source_from_rust_span);
        let code = record
            .code
            .and_then(|code| code.code.map(|value| value.into_owned()));
        let code = match code {
            Some(code)
                if code.len() <= MAX_DIAGNOSTIC_LABEL_BYTES
                    && !code.chars().any(char::is_control) =>
            {
                Some(code)
            }
            Some(_) => {
                result.complete = false;
                None
            }
            None => None,
        };
        result.push(
            Diagnostic {
                severity,
                message: bounded_message(&message),
                code,
                failure_class,
                source,
                test: None,
                step: Some(step.clone()),
                evidence: Vec::new(),
            },
            line.start as u64..line.end as u64,
        );
    }
    result.bytes_scanned = lines.cursor as u64;
    if lines.limited {
        result.complete = false;
    }
    result
}

pub fn parse_junit_xml(input: &[u8], step: Option<StepReference>) -> ParseResult {
    let mut result = ParseResult::new(ReportFormat::JunitXml, input.len());
    result.tests = Some(TestCounts::default());
    let bounded = &input[..input.len().min(MAX_PARSER_INPUT_BYTES)];
    let mut reader = Reader::from_reader(bounded);
    reader.config_mut().check_end_names = true;
    let mut current: Option<JunitCase> = None;
    let mut active_failure = false;
    let mut position = 0u64;
    let mut events = 0usize;
    let mut depth = 0usize;

    loop {
        if events == MAX_PARSER_RECORDS {
            result.complete = false;
            break;
        }
        let start = reader.buffer_position();
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => {
                result.malformed();
                break;
            }
        };
        let end = reader.buffer_position();
        position = end;
        events += 1;
        match event {
            Event::Eof => {
                // quick-xml ends quietly with elements open; a truncated document is not complete.
                if depth > 0 {
                    result.malformed();
                }
                break;
            }
            Event::DocType(_) => {
                result.malformed();
                break;
            }
            Event::Start(_) if depth == MAX_XML_DEPTH => {
                result.malformed();
                break;
            }
            Event::Start(tag) => {
                depth += 1;
                junit_tag(
                    &mut result,
                    &tag,
                    start,
                    end,
                    false,
                    &mut current,
                    &mut active_failure,
                    step.as_ref(),
                )
            }
            Event::Empty(tag) => junit_tag(
                &mut result,
                &tag,
                start,
                end,
                true,
                &mut current,
                &mut active_failure,
                step.as_ref(),
            ),
            Event::End(tag) => {
                depth = depth.saturating_sub(1);
                match tag.name().as_ref() {
                    "failure" | "error" => active_failure = false,
                    "testcase" => {
                        if let Some(case) = current.take() {
                            push_junit_case(&mut result, case, end, step.as_ref());
                        } else {
                            result.malformed();
                        }
                    }
                    _ => {}
                }
            }
            Event::Text(text) if active_failure => {
                if text.as_ref().len() > MAX_RECORD_BYTES {
                    result.malformed();
                    continue;
                }
                let decoded = text.xml_content(XmlVersion::Implicit1_0);
                if let Some(failure) = current.as_mut().and_then(|case| case.failure.as_mut())
                    && failure.append_body(decoded.as_ref())
                {
                    result.complete = false;
                }
            }
            Event::CData(text) if active_failure => {
                if text.as_ref().len() > MAX_DIAGNOSTIC_MESSAGE_BYTES {
                    result.complete = false;
                    continue;
                }
                if let Some(failure) = current.as_mut().and_then(|case| case.failure.as_mut())
                    && failure.append_body(text.as_ref())
                {
                    result.complete = false;
                }
            }
            Event::GeneralRef(reference) => {
                let value = if let Some(ch) = reference.resolve_char_ref().ok().flatten() {
                    Some(ch.to_string())
                } else {
                    resolve_predefined_entity(reference.as_ref()).map(str::to_owned)
                };
                if let Some(value) = value {
                    if active_failure
                        && let Some(failure) =
                            current.as_mut().and_then(|case| case.failure.as_mut())
                        && failure.append_body(&value)
                    {
                        result.complete = false;
                    }
                } else {
                    result.malformed();
                }
            }
            Event::Text(text) if text.as_ref().len() > MAX_RECORD_BYTES => {
                result.malformed();
            }
            Event::CData(text) if text.as_ref().len() > MAX_RECORD_BYTES => {
                result.malformed();
            }
            _ => {}
        }
    }
    result.bytes_scanned = position.min(MAX_PARSER_INPUT_BYTES as u64);
    if current.is_some() {
        result.malformed();
    }
    if input.len() > MAX_PARSER_INPUT_BYTES {
        result.complete = false;
    }
    result
}

pub fn parse_custom_json(input: &[u8]) -> Result<ReportInput, CustomInputError> {
    if input.len() > crate::limits::MAX_API_BODY_BYTES {
        return Err(CustomInputError::TooLarge);
    }
    let report: ReportInput =
        serde_json::from_slice(input).map_err(|_| CustomInputError::InvalidJson)?;
    report
        .validate()
        .map_err(|_| CustomInputError::InvalidContract)?;
    Ok(report)
}

pub fn parse_custom_report(
    input: &[u8],
) -> Result<(super::Producer, ParseResult), CustomInputError> {
    if input.len() > crate::limits::MAX_API_BODY_BYTES {
        return Err(CustomInputError::TooLarge);
    }
    let report: ReportInput =
        serde_json::from_slice(input).map_err(|_| CustomInputError::InvalidJson)?;
    if report.schema_version != super::REPORT_SCHEMA_VERSION
        || super::validate_label(&report.producer.name).is_err()
        || report
            .producer
            .version
            .as_deref()
            .is_some_and(|version| super::validate_label(version).is_err())
    {
        return Err(CustomInputError::InvalidContract);
    }
    let mut result = ParseResult::new(ReportFormat::CustomJson, input.len());
    result.bytes_scanned = input.len() as u64;
    for diagnostic in report.diagnostics {
        if diagnostic.validate().is_err() {
            result.malformed();
            continue;
        }
        if result.diagnostics.len() == MAX_REPORT_DIAGNOSTICS {
            result.omitted_diagnostics = result.omitted_diagnostics.saturating_add(1);
            result.complete = false;
            continue;
        }
        result.diagnostics.push(ParsedDiagnostic {
            diagnostic,
            input_range: None,
        });
    }
    Ok((report.producer, result))
}

#[derive(Deserialize)]
struct GoEvent<'a> {
    #[serde(rename = "Action", borrow)]
    action: Option<Cow<'a, str>>,
    #[serde(rename = "Package", borrow)]
    package: Option<Cow<'a, str>>,
    #[serde(rename = "Test", borrow)]
    test: Option<Cow<'a, str>>,
    #[serde(rename = "Output", borrow)]
    output: Option<Cow<'a, str>>,
}

/// One line of the compiler's JSON, or of Cargo's, which wraps the compiler's in `message`.
#[derive(Deserialize)]
struct RustEvent<'a, M> {
    #[serde(borrow)]
    reason: Option<Cow<'a, str>>,
    #[serde(rename = "$message_type", borrow)]
    message_type: Option<Cow<'a, str>>,
    message: Option<M>,
    #[serde(borrow)]
    level: Option<Cow<'a, str>>,
    code: Option<RustCode<'a>>,
    #[serde(default, borrow)]
    spans: Vec<RustSpan<'a>>,
}

#[derive(Deserialize)]
struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

enum RustMessage<'a> {
    Text(Cow<'a, str>),
    Record(Box<RustEvent<'a, Text<'a>>>),
    Other,
}

impl<'de: 'a, 'a> Deserialize<'de> for RustMessage<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Shape;

        impl<'de> Visitor<'de> for Shape {
            type Value = RustMessage<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a compiler message")
            }

            fn visit_borrowed_str<E>(self, text: &'de str) -> Result<Self::Value, E> {
                Ok(RustMessage::Text(Cow::Borrowed(text)))
            }

            fn visit_str<E>(self, text: &str) -> Result<Self::Value, E> {
                Ok(RustMessage::Text(Cow::Owned(text.to_owned())))
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let record = RustEvent::deserialize(MapAccessDeserializer::new(map))?;
                Ok(RustMessage::Record(Box::new(record)))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RustMessage::Other)
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RustMessage::Other)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RustMessage::Other)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RustMessage::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RustMessage::Other)
            }
        }

        deserializer.deserialize_any(Shape)
    }
}

#[derive(Deserialize)]
struct RustCode<'a> {
    #[serde(borrow)]
    code: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct RustSpan<'a> {
    #[serde(borrow)]
    file_name: Option<Cow<'a, str>>,
    line_start: Option<u32>,
    line_end: Option<u32>,
    column_start: Option<u32>,
    column_end: Option<u32>,
    is_primary: bool,
}

struct JsonLine<'a> {
    bytes: &'a [u8],
    start: usize,
    end: usize,
    oversized: bool,
}

struct JsonLines<'a> {
    input: &'a [u8],
    cursor: usize,
    limit: usize,
    records: usize,
    limited: bool,
}

impl<'a> JsonLines<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            cursor: 0,
            limit: input.len().min(MAX_PARSER_INPUT_BYTES),
            records: 0,
            limited: input.len() > MAX_PARSER_INPUT_BYTES,
        }
    }
}

impl<'a> Iterator for JsonLines<'a> {
    type Item = JsonLine<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor >= self.limit {
            return None;
        }
        if self.records == MAX_PARSER_RECORDS {
            self.limited = true;
            self.cursor = self.limit;
            return None;
        }
        let start = self.cursor;
        let remaining = &self.input[start..self.limit];
        let (len, newline) = match remaining.iter().position(|&byte| byte == b'\n') {
            Some(len) => (len, true),
            None => (remaining.len(), false),
        };
        let end = start + len;
        self.cursor = end + usize::from(newline);
        self.records += 1;
        Some(JsonLine {
            bytes: &self.input[start..end],
            start,
            end,
            oversized: len > MAX_RECORD_BYTES,
        })
    }
}

#[derive(Clone)]
struct TestOutput {
    package: String,
    test: String,
    start: u64,
    ring: [u8; MAX_TEST_OUTPUT_BYTES],
    ring_start: usize,
    ring_len: usize,
    open_line: bool,
}

impl TestOutput {
    fn new(package: &str, test: &str, start: usize) -> Self {
        Self {
            package: package.to_owned(),
            test: test.to_owned(),
            start: start as u64,
            ring: [0; MAX_TEST_OUTPUT_BYTES],
            ring_start: 0,
            ring_len: 0,
            open_line: false,
        }
    }

    /// An unterminated event is followed by a line break, so retained text never joins
    /// bytes the stored log did not hold contiguously: a split value must stay split.
    fn push(&mut self, bytes: &[u8], start: usize, end: usize) {
        if bytes.is_empty() {
            return;
        }
        if self.open_line {
            self.push_bytes(b"\n", start, end);
        }
        self.open_line = bytes.last() != Some(&b'\n');
        self.push_bytes(bytes, start, end);
    }

    fn push_bytes(&mut self, bytes: &[u8], _start: usize, _end: usize) {
        if bytes.len() >= MAX_TEST_OUTPUT_BYTES {
            self.ring
                .copy_from_slice(&bytes[bytes.len() - MAX_TEST_OUTPUT_BYTES..]);
            self.ring_start = 0;
            self.ring_len = MAX_TEST_OUTPUT_BYTES;
            return;
        }
        let overflow = (self.ring_len + bytes.len()).saturating_sub(MAX_TEST_OUTPUT_BYTES);
        self.ring_start = (self.ring_start + overflow) % MAX_TEST_OUTPUT_BYTES;
        self.ring_len -= overflow;
        let tail = (self.ring_start + self.ring_len) % MAX_TEST_OUTPUT_BYTES;
        let first = bytes.len().min(MAX_TEST_OUTPUT_BYTES - tail);
        self.ring[tail..tail + first].copy_from_slice(&bytes[..first]);
        self.ring[..bytes.len() - first].copy_from_slice(&bytes[first..]);
        self.ring_len += bytes.len();
    }

    fn text(&self) -> String {
        let mut bytes = Vec::with_capacity(self.ring_len);
        let first = self.ring_len.min(MAX_TEST_OUTPUT_BYTES - self.ring_start);
        bytes.extend_from_slice(&self.ring[self.ring_start..self.ring_start + first]);
        bytes.extend_from_slice(&self.ring[..self.ring_len - first]);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

fn test_key(package: &str, test: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    package.hash(&mut hasher);
    test.hash(&mut hasher);
    hasher.finish()
}

fn source_from_output(text: &str) -> Option<SourceReference> {
    for raw_line in text.lines() {
        let line = strip_leading_csi(raw_line.trim()).trim_start();
        let mut parts = line.splitn(4, ':');
        let path = parts.next()?;
        let Some(line_number) = parts.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        let column = match parts.next() {
            Some(value) => value.parse::<u32>().ok(),
            None => None,
        };
        let Some(path) = normalized_relative_path(path) else {
            continue;
        };
        return Some(SourceReference {
            path,
            line: Some(line_number),
            column,
            end_line: None,
            end_column: None,
        });
    }
    None
}

fn source_from_rust_span(span: &RustSpan<'_>) -> Option<SourceReference> {
    if span.line_start == Some(0)
        || span.line_end == Some(0)
        || span.column_start == Some(0)
        || span.column_end == Some(0)
        || matches!((span.line_start, span.line_end), (Some(start), Some(end)) if end < start)
    {
        return None;
    }
    let path = normalized_relative_path(span.file_name.as_deref()?)?;
    Some(SourceReference {
        path,
        line: span.line_start,
        column: span.column_start,
        end_line: span.line_end,
        end_column: span.column_end,
    })
}

fn normalized_relative_path(path: &str) -> Option<String> {
    let path = path
        .strip_prefix("/workspace/")
        .or_else(|| path.strip_prefix("workspace/"))
        .or_else(|| path.strip_prefix("./"))
        .unwrap_or(path);
    super::validate_path(path).ok()?;
    Some(path.to_owned())
}

fn strip_leading_csi(mut line: &str) -> &str {
    while let Some(rest) = line.strip_prefix("\u{1b}[") {
        match rest.find(|ch: char| ('\u{40}'..='\u{7e}').contains(&ch)) {
            Some(end) => line = &rest[end + 1..],
            None => return rest,
        }
    }
    line
}

fn bounded_message(message: &str) -> String {
    let mut start = message.len().saturating_sub(MAX_DIAGNOSTIC_MESSAGE_BYTES);
    while !message.is_char_boundary(start) {
        start += 1;
    }
    message[start..].to_owned()
}

fn append_bounded(target: &mut String, value: &str) -> bool {
    let room = MAX_DIAGNOSTIC_MESSAGE_BYTES.saturating_sub(target.len());
    if value.len() <= room {
        target.push_str(value);
        return false;
    }
    let mut end = room;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    target.push_str(&value[..end]);
    true
}

#[derive(Clone, Debug)]
struct JunitCase {
    name: String,
    class_name: Option<String>,
    start: u64,
    failure: Option<JunitFailure>,
    skipped: bool,
    omitted_failures: u64,
}

#[derive(Clone, Debug)]
struct JunitFailure {
    severity: Severity,
    message: String,
    code: Option<String>,
    end: u64,
    body_started: bool,
}

impl JunitFailure {
    fn append_body(&mut self, text: &str) -> bool {
        if !self.body_started && !text.is_empty() {
            self.body_started = true;
            if !self.message.is_empty() && append_bounded(&mut self.message, "\n") {
                return true;
            }
        }
        append_bounded(&mut self.message, text)
    }
}

fn junit_case(tag: &BytesStart<'_>, start: u64) -> Result<JunitCase, ()> {
    let mut name = None;
    let mut class_name = None;
    for attribute in tag.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| ())?;
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| ())?;
        if value.len() > MAX_DIAGNOSTIC_LABEL_BYTES || value.chars().any(char::is_control) {
            return Err(());
        }
        match attribute.key.as_ref() {
            "name" => name = Some(value.into_owned()),
            "classname" if !value.is_empty() => class_name = Some(value.into_owned()),
            _ => {}
        }
    }
    let name = name.filter(|name| !name.is_empty()).ok_or(())?;
    Ok(JunitCase {
        name,
        class_name,
        start,
        failure: None,
        skipped: false,
        omitted_failures: 0,
    })
}

#[allow(clippy::too_many_arguments)]
fn junit_tag(
    result: &mut ParseResult,
    tag: &BytesStart<'_>,
    start: u64,
    end: u64,
    empty: bool,
    current: &mut Option<JunitCase>,
    active_failure: &mut bool,
    step: Option<&StepReference>,
) {
    let name = tag.name();
    match name.as_ref() {
        "testcase" => {
            if tag.as_ref().len() > MAX_RECORD_BYTES {
                result.malformed();
                return;
            }
            if current.is_some() {
                result.malformed();
                return;
            }
            match junit_case(tag, start) {
                Ok(case) => *current = Some(case),
                Err(()) => result.malformed(),
            }
            if empty && let Some(case) = current.take() {
                push_junit_case(result, case, end, step);
            }
        }
        "failure" | "error" if current.is_some() => {
            let is_error = name.as_ref() == "error";
            *active_failure = false;
            if let Some(case) = current {
                if case.failure.is_none() {
                    // The element alone says the test failed; what its attributes hold only describes how.
                    let (message, code) = junit_failure_attrs(result, tag);
                    *active_failure = !empty;
                    case.failure = Some(JunitFailure {
                        severity: if is_error {
                            Severity::Error
                        } else {
                            Severity::Failure
                        },
                        message,
                        code,
                        end,
                        body_started: false,
                    });
                } else {
                    case.omitted_failures = case.omitted_failures.saturating_add(1);
                }
            }
        }
        "skipped" if current.is_some() => {
            if let Some(case) = current {
                case.skipped = true;
            }
        }
        _ => {}
    }
}

/// A failure element's message and type: a long message is cut, and an attribute that cannot be read is left out.
fn junit_failure_attrs(result: &mut ParseResult, tag: &BytesStart<'_>) -> (String, Option<String>) {
    let mut message = String::new();
    let mut code = None;
    if tag.as_ref().len() > MAX_RECORD_BYTES {
        result.malformed();
        return (message, code);
    }
    for attribute in tag.attributes().with_checks(true) {
        let Ok(attribute) = attribute else {
            result.malformed();
            break;
        };
        let Ok(value) = attribute.normalized_value(XmlVersion::Implicit1_0) else {
            result.malformed();
            continue;
        };
        match attribute.key.as_ref() {
            "message" => {
                if append_bounded(&mut message, &value) {
                    result.complete = false;
                }
            }
            "type" => {
                if value.len() > MAX_DIAGNOSTIC_LABEL_BYTES || value.chars().any(char::is_control) {
                    result.malformed();
                } else if !value.is_empty() {
                    code = Some(value.into_owned());
                }
            }
            _ => {}
        }
    }
    (message, code)
}

fn push_junit_case(
    result: &mut ParseResult,
    case: JunitCase,
    end: u64,
    step: Option<&StepReference>,
) {
    result.count_test(case.failure.is_some(), case.skipped);
    result.record_test(
        case.class_name.as_deref(),
        &case.name,
        match (case.failure.is_some(), case.skipped) {
            (true, _) => TestStatus::Failed,
            (false, true) => TestStatus::Skipped,
            (false, false) => TestStatus::Passed,
        },
    );
    if let Some(failure) = case.failure {
        let message = if failure.message.is_empty() {
            format!("test failed: {}", case.name)
        } else {
            failure.message
        };
        result.push(
            Diagnostic {
                severity: failure.severity,
                message: bounded_message(&message),
                code: failure.code,
                failure_class: Some(FailureClass::CommandFailed),
                source: None,
                test: Some(TestReference {
                    name: case.name,
                    package: None,
                    class_name: case.class_name,
                }),
                step: step.cloned(),
                evidence: Vec::new(),
            },
            case.start..end.max(failure.end),
        );
    } else if case.skipped {
        result.push(
            Diagnostic {
                severity: Severity::Info,
                message: format!("test skipped: {}", case.name),
                code: Some("junit_skipped".into()),
                failure_class: None,
                source: None,
                test: Some(TestReference {
                    name: case.name,
                    package: None,
                    class_name: case.class_name,
                }),
                step: step.cloned(),
                evidence: Vec::new(),
            },
            case.start..end,
        );
    }
    if case.omitted_failures > 0 {
        result.complete = false;
        result.omitted_diagnostics = result
            .omitted_diagnostics
            .saturating_add(case.omitted_failures);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step() -> StepReference {
        StepReference {
            index: 3,
            key: Some("test".into()),
        }
    }

    #[test]
    fn go_json_keeps_test_output_source_and_offsets_without_duplicate_package_fail() {
        let input = concat!(
            "{\"Action\":\"run\",\"Package\":\"example/pkg\",\"Test\":\"TestCreate\"}\n",
            "{\"Action\":\"output\",\"Package\":\"example/pkg\",\"Test\":\"TestCreate\",\"Output\":\"create_test.go:42: wanted 201\\n\"}\n",
            "{\"Action\":\"fail\",\"Package\":\"example/pkg\",\"Test\":\"TestCreate\"}\n",
            "{\"Action\":\"fail\",\"Package\":\"example/pkg\"}\n"
        );
        let parsed = parse_go_test_json(input.as_bytes(), step());
        assert!(parsed.complete);
        assert_eq!(parsed.diagnostics.len(), 1);
        let diagnostic = &parsed.diagnostics[0];
        assert_eq!(
            diagnostic.diagnostic.test.as_ref().unwrap().name,
            "TestCreate"
        );
        assert_eq!(
            diagnostic.diagnostic.source.as_ref().unwrap().line,
            Some(42)
        );
        assert_eq!(diagnostic.diagnostic.step.as_ref(), Some(&step()));
        assert_eq!(
            diagnostic.diagnostic.failure_class,
            Some(FailureClass::CommandFailed)
        );
        assert!(diagnostic.input_range.as_ref().unwrap().start > 0);
    }

    #[test]
    fn go_json_marks_malformed_and_oversized_records_incomplete() {
        let mut input = b"not-json\n".to_vec();
        input.extend(std::iter::repeat_n(b'x', MAX_RECORD_BYTES + 1));
        input.push(b'\n');
        let parsed = parse_go_test_json(&input, step());
        assert!(!parsed.complete);
        assert_eq!(parsed.malformed_records, 2);
        assert!(parsed.diagnostics.is_empty());
    }

    #[test]
    fn go_json_classifies_race_and_panic_evidence_as_command_failures() {
        let input = concat!(
            "{\"Action\":\"output\",\"Package\":\"pkg\",\"Test\":\"TestRace\",\"Output\":\"WARNING: DATA RACE\\n\"}\n",
            "{\"Action\":\"fail\",\"Package\":\"pkg\",\"Test\":\"TestRace\"}\n",
            "{\"Action\":\"output\",\"Package\":\"pkg\",\"Test\":\"TestPanic\",\"Output\":\"panic: bad state\\n\"}\n",
            "{\"Action\":\"fail\",\"Package\":\"pkg\",\"Test\":\"TestPanic\"}\n"
        );
        let parsed = parse_go_test_json(input.as_bytes(), step());
        assert!(parsed.complete);
        assert_eq!(parsed.diagnostics.len(), 2);
        assert_eq!(
            parsed.diagnostics[0].diagnostic.code.as_deref(),
            Some("go_race")
        );
        assert_eq!(
            parsed.diagnostics[1].diagnostic.code.as_deref(),
            Some("go_panic")
        );
        assert!(
            parsed
                .diagnostics
                .iter()
                .all(|d| d.diagnostic.failure_class == Some(FailureClass::CommandFailed))
        );
    }

    #[test]
    fn rustc_json_uses_primary_span_and_ignores_artifact_messages() {
        let input = concat!(
            "{\"$message_type\":\"artifact\",\"artifact\":\"x\"}\n",
            "{\"$message_type\":\"diagnostic\",\"message\":\"mismatched types\",\"code\":{\"code\":\"E0308\"},\"level\":\"error\",\"spans\":[{\"file_name\":\"/workspace/src/main.rs\",\"line_start\":3,\"line_end\":3,\"column_start\":2,\"column_end\":4,\"is_primary\":true}]}\n"
        );
        let parsed = parse_rust_compiler_json(input.as_bytes(), step());
        assert!(parsed.complete);
        assert_eq!(parsed.diagnostics.len(), 1);
        let diagnostic = &parsed.diagnostics[0].diagnostic;
        assert_eq!(diagnostic.code.as_deref(), Some("E0308"));
        assert_eq!(diagnostic.source.as_ref().unwrap().path, "src/main.rs");
        assert_eq!(diagnostic.source.as_ref().unwrap().line, Some(3));
        assert_eq!(diagnostic.failure_class, Some(FailureClass::CommandFailed));
    }

    #[test]
    fn junit_reads_failures_and_skips_without_expanding_user_dtds() {
        let xml = br#"<testsuites><testsuite><testcase name="TestA" classname="pkg.A"><failure type="AssertionError" message="expected &lt;x&gt;">stack &amp; detail</failure></testcase><testcase name="TestB"><skipped/></testcase></testsuite></testsuites>"#;
        let parsed = parse_junit_xml(xml, Some(step()));
        assert!(parsed.complete);
        assert_eq!(parsed.diagnostics.len(), 2);
        assert_eq!(
            parsed.diagnostics[0].diagnostic.message,
            "expected <x>\nstack & detail"
        );
        assert_eq!(
            parsed.diagnostics[0]
                .diagnostic
                .test
                .as_ref()
                .unwrap()
                .class_name
                .as_deref(),
            Some("pkg.A")
        );
        assert_eq!(
            parsed.diagnostics[1].diagnostic.code.as_deref(),
            Some("junit_skipped")
        );

        let dtd = br#"<!DOCTYPE tests [<!ENTITY x "expanded">]><testsuite><testcase name="bad"><failure>&x;</failure></testcase></testsuite>"#;
        let rejected = parse_junit_xml(dtd, None);
        assert!(!rejected.complete);
        assert!(rejected.diagnostics.is_empty());

        let unresolved = br#"<testsuite><testcase name="bad"><failure>&custom;</failure></testcase></testsuite>"#;
        assert!(!parse_junit_xml(unresolved, None).complete);
    }

    #[test]
    fn a_report_states_the_tests_it_ran_and_one_that_ran_none_states_zero() {
        let xml = br#"<testsuite><testcase name="Pass"/><testcase name="Fail"><failure message="broken"/></testcase><testcase name="Skip"><skipped/></testcase><testcase name="Empty"/></testsuite>"#;
        let parsed = parse_junit_xml(xml, None);
        assert_eq!(
            parsed.tests,
            Some(TestCounts {
                total: 4,
                failed: 1,
                skipped: 1
            })
        );
        // A suite with no test cases states zero tests; it is not a report that says nothing.
        let empty = parse_junit_xml(b"<testsuite></testsuite>", None);
        assert_eq!(empty.tests, Some(TestCounts::default()));
        // A compiler's output carries no test results at all.
        assert_eq!(
            parse_rust_compiler_json(b"", step()).tests,
            None,
            "a report with no test records is not a report of zero tests"
        );

        let go = concat!(
            "{\"Action\":\"run\",\"Package\":\"p\",\"Test\":\"TestA\"}\n",
            "{\"Action\":\"pass\",\"Package\":\"p\",\"Test\":\"TestA\"}\n",
            "{\"Action\":\"run\",\"Package\":\"p\",\"Test\":\"TestB\"}\n",
            "{\"Action\":\"fail\",\"Package\":\"p\",\"Test\":\"TestB\"}\n",
            "{\"Action\":\"skip\",\"Package\":\"p\",\"Test\":\"TestC\"}\n",
            // A package-level failure is the package's own verdict, not another test.
            "{\"Action\":\"fail\",\"Package\":\"p\"}\n"
        );
        assert_eq!(
            parse_go_test_json(go.as_bytes(), step()).tests,
            Some(TestCounts {
                total: 3,
                failed: 1,
                skipped: 1
            })
        );
    }

    #[test]
    fn one_test_is_one_identity_however_its_report_spells_it() {
        // The same test, run twice: once passing, once failing. Nothing about the run changes its identity.
        let passing = parse_go_test_json(
            b"{\"Action\":\"pass\",\"Package\":\"example/users\",\"Test\":\"TestCreate\"}\n",
            step(),
        );
        let failing = parse_go_test_json(
            b"{\"Action\":\"fail\",\"Package\":\"example/users\",\"Test\":\"TestCreate\"}\n",
            step(),
        );
        assert_eq!(passing.outcomes.len(), 1);
        assert_eq!(passing.outcomes[0].identity, failing.outcomes[0].identity);
        assert_eq!(passing.outcomes[0].identity, "example/users::TestCreate");
        assert_eq!(passing.outcomes[0].status, TestStatus::Passed);
        assert_eq!(failing.outcomes[0].status, TestStatus::Failed);

        // A subtest is its top-level function, and a parent and its subtests are one entry, never two.
        let subtests = concat!(
            "{\"Action\":\"fail\",\"Package\":\"p\",\"Test\":\"TestParse/case_one\"}\n",
            "{\"Action\":\"pass\",\"Package\":\"p\",\"Test\":\"TestParse/case_two\"}\n",
            "{\"Action\":\"fail\",\"Package\":\"p\",\"Test\":\"TestParse\"}\n"
        );
        let parsed = parse_go_test_json(subtests.as_bytes(), step());
        assert_eq!(parsed.outcomes.len(), 1, "{:?}", parsed.outcomes);
        assert_eq!(parsed.outcomes[0].identity, "p::TestParse");
        assert_eq!(parsed.outcomes[0].name, "TestParse");
        assert_eq!(parsed.outcomes[0].status, TestStatus::Failed);

        // JUnit's parametrised names collapse to the test, with the class as the suite.
        let xml = br#"<testsuite>
            <testcase name="adds[case-1]" classname="com.acme.Calc"><failure message="no"/></testcase>
            <testcase name="adds[case-2]" classname="com.acme.Calc"/>
            <testcase name="subtracts(1, 2)" classname="com.acme.Calc"/>
            <testcase name="plain" classname="com.acme.Other"/>
            <testcase name="plain"/>
        </testsuite>"#;
        let parsed = parse_junit_xml(xml, None);
        let identities: Vec<&str> = parsed
            .outcomes
            .iter()
            .map(|outcome| outcome.identity.as_str())
            .collect();
        assert_eq!(
            identities,
            [
                "com.acme.Calc::adds",
                "com.acme.Calc::subtracts",
                "com.acme.Other::plain",
                "plain"
            ]
        );
        assert_eq!(parsed.outcomes[0].status, TestStatus::Failed);
        assert_eq!(parsed.outcomes[1].status, TestStatus::Passed);
    }

    #[test]
    fn an_identity_keeps_a_name_that_is_only_a_parameter() {
        assert_eq!(normalise_test_name("adds[case-1]"), "adds");
        assert_eq!(normalise_test_name("adds [case-1]  "), "adds");
        assert_eq!(normalise_test_name("adds(int, int)"), "adds");
        assert_eq!(normalise_test_name("adds[0][1]"), "adds");
        assert_eq!(normalise_test_name("[a]"), "[a]");
        assert_eq!(normalise_test_name("adds(f(x))"), "adds(f(x))");
        assert_eq!(normalise_test_name("adds]"), "adds]");
        assert_eq!(normalise_test_name("plain"), "plain");
        assert_eq!(go_test_name("TestA/sub/1"), "TestA");
        assert_eq!(go_test_name("TestA"), "TestA");
    }

    #[test]
    fn named_outcomes_are_bounded_and_counted_past_the_bound() {
        let mut go = String::new();
        for i in 0..(MAX_PARSER_TEST_OUTCOMES + 3) {
            go.push_str(&format!(
                "{{\"Action\":\"pass\",\"Package\":\"p\",\"Test\":\"Test{i}\"}}\n"
            ));
        }
        let parsed = parse_go_test_json(go.as_bytes(), step());
        assert_eq!(parsed.outcomes.len(), MAX_PARSER_TEST_OUTCOMES);
        assert_eq!(parsed.omitted_tests, 3);
        assert_eq!(
            parsed.tests.map(|counts| counts.total),
            Some(MAX_PARSER_TEST_OUTCOMES as u32 + 3),
            "the counts still state what the report ran"
        );
    }

    fn validates(parsed: &ParseResult) {
        let input = ReportInput {
            schema_version: super::super::REPORT_SCHEMA_VERSION,
            producer: super::super::Producer {
                name: "probe".into(),
                version: None,
            },
            diagnostics: parsed
                .diagnostics
                .iter()
                .map(|d| d.diagnostic.clone())
                .collect(),
        };
        assert_eq!(input.validate(), Ok(()));
    }

    #[test]
    fn go_locations_with_colour_control_bytes_or_oversized_paths_never_void_the_report() {
        let long = "d/".repeat(super::super::MAX_DIAGNOSTIC_PATH_BYTES / 2) + "x_test.go";
        let input = format!(
            concat!(
                "{{\"Action\":\"output\",\"Package\":\"p\",\"Test\":\"TestA\",\"Output\":\"\\u001b[31mapi_test.go:42: real failure\\u001b[0m\\n\"}}\n",
                "{{\"Action\":\"fail\",\"Package\":\"p\",\"Test\":\"TestA\"}}\n",
                "{{\"Action\":\"output\",\"Package\":\"p\",\"Test\":\"TestB\",\"Output\":\"bell\\u0007_test.go:7: second failure\\n\"}}\n",
                "{{\"Action\":\"fail\",\"Package\":\"p\",\"Test\":\"TestB\"}}\n",
                "{{\"Action\":\"output\",\"Package\":\"p\",\"Test\":\"TestC\",\"Output\":\"{long}:9: third failure\\n\"}}\n",
                "{{\"Action\":\"fail\",\"Package\":\"p\",\"Test\":\"TestC\"}}\n",
            ),
            long = long
        );
        let parsed = parse_go_test_json(input.as_bytes(), step());
        assert!(parsed.complete);
        assert_eq!(parsed.diagnostics.len(), 3);
        let first = parsed.diagnostics[0].diagnostic.source.as_ref().unwrap();
        assert_eq!((first.path.as_str(), first.line), ("api_test.go", Some(42)));
        assert_eq!(parsed.diagnostics[1].diagnostic.source, None);
        assert_eq!(parsed.diagnostics[2].diagnostic.source, None);
        validates(&parsed);

        let rust = concat!(
            "{\"$message_type\":\"diagnostic\",\"message\":\"bad\",\"level\":\"error\",\"code\":null,",
            "\"spans\":[{\"file_name\":\"src/\\u0000lib.rs\",\"line_start\":1,\"line_end\":1,\"column_start\":1,\"column_end\":2,\"is_primary\":true}]}\n"
        );
        let parsed = parse_rust_compiler_json(rust.as_bytes(), step());
        assert_eq!(parsed.diagnostics.len(), 1);
        assert_eq!(parsed.diagnostics[0].diagnostic.source, None);
        validates(&parsed);
    }

    #[test]
    fn cargo_message_format_json_yields_compiler_diagnostics_and_skips_other_records() {
        let input = include_bytes!("testdata/cargo-build-message-format-json.jsonl");
        let parsed = parse_rust_compiler_json(input, step());
        assert_eq!(parsed.malformed_records, 0);
        assert!(parsed.complete);
        assert_eq!(parsed.diagnostics.len(), 2);
        let warning = &parsed.diagnostics[0].diagnostic;
        assert_eq!(warning.severity, Severity::Warning);
        assert_eq!(warning.message, "unused variable: `unused`");
        assert_eq!(warning.source.as_ref().unwrap().path, "helper/src/lib.rs");
        let error = &parsed.diagnostics[1].diagnostic;
        assert_eq!(error.severity, Severity::Error);
        assert_eq!(error.code.as_deref(), Some("E0308"));
        assert_eq!(error.message, "mismatched types");
        assert_eq!(error.failure_class, Some(FailureClass::CommandFailed));
        let source = error.source.as_ref().unwrap();
        assert_eq!(
            (source.path.as_str(), source.line, source.column),
            ("app/src/main.rs", Some(2), Some(18))
        );
        validates(&parsed);

        let odd = concat!(
            "{\"reason\":\"compiler-message\",\"message\":\"text\"}\n",
            "{\"reason\":\"build-script-executed\",\"package_id\":\"x\"}\n"
        );
        let parsed = parse_rust_compiler_json(odd.as_bytes(), step());
        assert_eq!(parsed.malformed_records, 1);
        assert!(parsed.diagnostics.is_empty());
    }

    #[test]
    fn go_output_split_mid_line_is_never_rejoined_into_one_value() {
        let input = concat!(
            "{\"Action\":\"output\",\"Package\":\"p\",\"Test\":\"TestA\",\"Output\":\"token SECRETVA\"}\n",
            "{\"Action\":\"output\",\"Package\":\"p\",\"Test\":\"TestA\",\"Output\":\"LUE123 rejected\\n\"}\n",
            "{\"Action\":\"fail\",\"Package\":\"p\",\"Test\":\"TestA\"}\n"
        );
        let parsed = parse_go_test_json(input.as_bytes(), step());
        let message = &parsed.diagnostics[0].diagnostic.message;
        assert!(!message.contains("SECRETVALUE123"), "{message:?}");
        assert_eq!(message, "token SECRETVA\nLUE123 rejected\n");
    }

    #[test]
    fn junit_truncated_or_deeply_nested_documents_are_incomplete() {
        let truncated =
            br#"<testsuites><testsuite><testcase name="a"><failure message="boom"/></testcase>"#;
        let parsed = parse_junit_xml(truncated, None);
        assert!(!parsed.complete);
        assert_eq!(parsed.malformed_records, 1);
        assert_eq!(parsed.diagnostics.len(), 1);

        let mut nested = Vec::new();
        for _ in 0..100_000 {
            nested.extend_from_slice(b"<aaaaaaaa>");
        }
        let parsed = parse_junit_xml(&nested, None);
        assert!(!parsed.complete);
        assert_eq!(parsed.malformed_records, 1);
        assert!(parsed.bytes_scanned <= (MAX_XML_DEPTH as u64 + 1) * 10);

        let balanced = br#"<testsuites><testsuite><testcase name="a"/></testsuite></testsuites>"#;
        assert!(parse_junit_xml(balanced, None).complete);
    }

    #[test]
    fn junit_failures_whose_attributes_cannot_be_kept_still_count_as_failures() {
        let one = |attributes: &str| {
            let xml = format!(
                "<testsuite><testcase name=\"t\"><failure {attributes}/></testcase></testsuite>"
            );
            let parsed = parse_junit_xml(xml.as_bytes(), None);
            let counts = parsed.tests.unwrap();
            assert_eq!((counts.total, counts.failed), (1, 1), "{}", &xml[..80]);
            assert_eq!(parsed.outcomes[0].status, TestStatus::Failed);
            assert!(!parsed.complete, "{}", &xml[..80]);
            parsed.diagnostics[0].diagnostic.clone()
        };
        let long = one(&format!("message=\"first line {}\"", "d".repeat(20 << 10)));
        assert!(long.message.starts_with("first line"));
        assert_eq!(long.message.len(), MAX_DIAGNOSTIC_MESSAGE_BYTES);
        let typed = one(&format!(
            "type=\"{}\" message=\"expected 1\"",
            "T".repeat(MAX_DIAGNOSTIC_LABEL_BYTES + 1)
        ));
        assert_eq!((typed.message.as_str(), typed.code), ("expected 1", None));
        let unreadable = one("message=\"&undefined;\" type=\"AssertionError\"");
        assert_eq!(unreadable.code.as_deref(), Some("AssertionError"));
        assert_eq!(unreadable.message, "test failed: t");
        let huge = one(&format!("message=\"{}\"", "d".repeat(MAX_RECORD_BYTES)));
        assert_eq!(huge.message, "test failed: t");
        let skipped = format!(
            "<testsuite><testcase name=\"t\"><skipped message=\"{}\"/></testcase></testsuite>",
            "d".repeat(MAX_RECORD_BYTES)
        );
        let parsed = parse_junit_xml(skipped.as_bytes(), None);
        assert_eq!(parsed.outcomes[0].status, TestStatus::Skipped);
    }

    #[test]
    fn junit_bodies_of_omitted_failures_do_not_join_the_kept_message() {
        let xml = br#"<testsuite><testcase name="a"><failure message="first">one</failure><failure message="second">two</failure></testcase></testsuite>"#;
        let parsed = parse_junit_xml(xml, None);
        assert_eq!(parsed.diagnostics[0].diagnostic.message, "first\none");
        assert_eq!(parsed.omitted_diagnostics, 1);
    }

    #[test]
    fn a_collected_custom_report_loses_only_its_invalid_diagnostics() {
        let report = br#"{"schema_version":1,"producer":{"name":"adapter","version":"2"},"diagnostics":[
            {"severity":"failure","message":"kept","code":null,"failure_class":"command_failed","source":{"path":"a/b.go","line":3,"column":null,"end_line":null,"end_column":null},"test":null,"step":null,"evidence":[]},
            {"severity":"failure","message":"escapes","code":null,"failure_class":null,"source":{"path":"../../etc/passwd","line":1,"column":null,"end_line":null,"end_column":null},"test":null,"step":null,"evidence":[]},
            {"severity":"error","message":"","code":null,"failure_class":null,"source":null,"test":null,"step":null,"evidence":[]}
        ]}"#;
        let (producer, parsed) = parse_custom_report(report).unwrap();
        assert_eq!(producer.name, "adapter");
        assert_eq!(parsed.diagnostics.len(), 1);
        assert_eq!(parsed.diagnostics[0].diagnostic.message, "kept");
        assert_eq!(parsed.malformed_records, 2);
        assert!(!parsed.complete);
        let asserted = br#"{"schema_version":1,"producer":{"name":"a","version":null},"diagnostics":[],"freshness":"fresh"}"#;
        assert_eq!(
            parse_custom_report(asserted).unwrap_err(),
            CustomInputError::InvalidJson
        );
        let version =
            br#"{"schema_version":2,"producer":{"name":"a","version":null},"diagnostics":[]}"#;
        assert_eq!(
            parse_custom_report(version).unwrap_err(),
            CustomInputError::InvalidContract
        );
    }

    #[test]
    fn custom_json_is_byte_bounded_strict_and_never_echoes_invalid_input() {
        let valid = br#"{"schema_version":1,"producer":{"name":"repo-adapter","version":null},"diagnostics":[]}"#;
        assert!(parse_custom_json(valid).is_ok());
        assert_eq!(
            parse_custom_json(b"not json"),
            Err(CustomInputError::InvalidJson)
        );
        assert_eq!(
            parse_custom_json(&vec![b' '; crate::limits::MAX_API_BODY_BYTES + 1]),
            Err(CustomInputError::TooLarge)
        );
        let freshness = br#"{"schema_version":1,"producer":{"name":"repo","version":null},"diagnostics":[],"freshness":"fresh"}"#;
        assert_eq!(
            parse_custom_json(freshness),
            Err(CustomInputError::InvalidJson)
        );
    }
}
