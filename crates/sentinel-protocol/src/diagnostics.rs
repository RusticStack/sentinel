//! Reports are evidence only; the attempt transition alone decides pass or fail.

use serde::{Deserialize, Serialize};
use std::{borrow::Cow, str::FromStr};

mod parse;
pub use parse::{
    CustomInputError, MAX_PARSER_INPUT_BYTES, MAX_PARSER_RECORD_BYTES, ParseResult,
    ParsedDiagnostic, TextReport, parse_custom_json, parse_custom_report, parse_go_test_json,
    parse_junit_xml, parse_rust_compiler_json, parse_text,
};

pub const REPORT_SCHEMA_VERSION: u16 = 1;
pub const MAX_REPORT_DIAGNOSTICS: usize = 1_024;
pub const MAX_REPORT_EVIDENCE_PER_DIAGNOSTIC: usize = 8;
pub const MAX_DIAGNOSTIC_MESSAGE_BYTES: usize = 16 * 1024;
pub const MAX_DIAGNOSTIC_LABEL_BYTES: usize = 256;
pub const MAX_DIAGNOSTIC_PATH_BYTES: usize = 4 * 1024;
pub const MAX_DIAGNOSTIC_VALUES: usize = 8;
pub const MAX_DIAGNOSTIC_VALUE_BYTES: usize = 512;
pub const MAX_EVIDENCE_FRAME_OFFSET: u32 = 1 << 20;
/// Named outcomes one report keeps: a repository with more tests than this still gets its diagnostics and its
/// counts, and the flaky list learns nothing about the tests past the bound.
pub const MAX_PARSER_TEST_OUTCOMES: usize = 4_096;
/// An identity is a suite and a name, each bounded as a label.
pub const MAX_TEST_IDENTITY_BYTES: usize = 2 * MAX_DIAGNOSTIC_LABEL_BYTES + 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "strict::ReportInput")]
pub struct ReportInput {
    pub schema_version: u16,
    pub producer: Producer,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub schema_version: u16,
    pub provenance: Provenance,
    pub freshness: EvidenceFreshness,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Producer {
    pub name: String,
    pub version: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub producer: Producer,
    pub format: ReportFormat,
    pub collected_from: CollectionSource,
    pub run_id: String,
    pub job_id: String,
    pub attempt_id: String,
    pub step: Option<StepReference>,
    pub input_sha256: String,
    pub parser_version: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    GoTestJson,
    RustCompilerJson,
    /// What a tool printed for people.
    PlainText,
    JunitXml,
    SentinelJson,
    CustomJson,
}

impl ReportFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GoTestJson => "go_test_json",
            Self::RustCompilerJson => "rust_compiler_json",
            Self::PlainText => "plain_text",
            Self::JunitXml => "junit_xml",
            Self::SentinelJson => "sentinel_json",
            Self::CustomJson => "custom_json",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestStatus {
    Passed,
    Failed,
    Skipped,
}

impl TestStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

/// One test's terminal outcome, keyed by the identity flaky tracking holds across runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestOutcome {
    /// [`test_identity`] of the suite and name below: what two runs of the same test have in common.
    pub identity: String,
    /// The name the report stated, before normalisation.
    pub name: String,
    pub suite: Option<String>,
    pub status: TestStatus,
}

/// The name a test is known by across runs: a parametrised suffix (`test_add[case-1]`, `testAdd(int, int)`) is
/// dropped, so one parameterised test is one identity, and the suite it belongs to (a JUnit classname, a Go
/// package) is kept when the report names one. A Go subtest is reduced to its top-level function by
/// [`go_test_name`], because a subtest that exists in one revision and not the next is still the same test.
pub fn test_identity(suite: Option<&str>, name: &str) -> String {
    let name = normalise_test_name(name);
    match suite.filter(|suite| !suite.is_empty()) {
        Some(suite) => {
            let mut identity = String::with_capacity(suite.len() + name.len() + 2);
            identity.push_str(suite);
            identity.push_str("::");
            identity.push_str(name);
            identity
        }
        None => name.to_owned(),
    }
}

/// A test's own name without its parametrised or data-driven suffix: trailing `[...]` and `(...)` groups whose
/// content holds no bracket of their own are dropped. A name that is only a parameter keeps itself.
pub fn normalise_test_name(name: &str) -> &str {
    let mut end = name.trim_end().len();
    loop {
        let rest = &name[..end];
        let (close, open) = match rest.as_bytes().last() {
            Some(b']') => (']', '['),
            Some(b')') => (')', '('),
            _ => break,
        };
        let Some(at) = rest[..rest.len() - 1].rfind(open) else {
            break;
        };
        let inner = &rest[at + 1..rest.len() - 1];
        if at == 0 || inner.is_empty() || inner.contains(close) || inner.contains(open) {
            break;
        }
        end = rest[..at].trim_end().len();
        if end == 0 {
            return name;
        }
    }
    &name[..end]
}

/// The top-level test function a Go test event names: `TestA/sub/1` is `TestA`, which is the test a revision
/// either has or has not.
pub fn go_test_name(name: &str) -> &str {
    match name.split_once('/') {
        Some((top, _)) => top,
        None => name,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionSource {
    Stdout,
    Stderr,
    JunitUpload,
    CustomUpload,
}

/// Assigned only by the server when evidence binds to the current fenced attempt; never client-supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceFreshness {
    Fresh,
    Advisory,
    Incomplete,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub message: String,
    pub code: Option<String>,
    pub failure_class: Option<FailureClass>,
    pub source: Option<SourceReference>,
    pub test: Option<TestReference>,
    pub step: Option<StepReference>,
    pub evidence: Vec<EvidenceReference>,
    /// The values an assertion compared, under the names its tool printed. Only the server's own parsers fill it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<LabeledValue>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabeledValue {
    pub label: String,
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Failure,
    Warning,
    Info,
    Success,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    CommandFailed,
    CommandSignaled,
    OutOfMemory,
    ExecutionTimeout,
    QueueTimeout,
    Canceled,
    Preparation,
    LeaseExpired,
    WorkerLost,
    Reconciled,
    Publication,
    Runtime,
    ResourceLock,
    ArtifactMissing,
}

impl From<sentinel_core::FailureClass> for FailureClass {
    fn from(value: sentinel_core::FailureClass) -> Self {
        use sentinel_core::FailureClass as Core;
        match value {
            Core::CommandFailed => Self::CommandFailed,
            Core::CommandSignaled => Self::CommandSignaled,
            Core::OutOfMemory => Self::OutOfMemory,
            Core::ExecutionTimeout => Self::ExecutionTimeout,
            Core::QueueTimeout => Self::QueueTimeout,
            Core::Canceled => Self::Canceled,
            Core::Preparation => Self::Preparation,
            Core::LeaseExpired => Self::LeaseExpired,
            Core::WorkerLost => Self::WorkerLost,
            Core::Reconciled => Self::Reconciled,
            Core::Publication => Self::Publication,
            Core::Runtime => Self::Runtime,
            Core::ResourceLock => Self::ResourceLock,
            Core::ArtifactMissing => Self::ArtifactMissing,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceReference {
    pub path: String,
    pub line: Option<u32>,
    pub column: Option<u32>,
    pub end_line: Option<u32>,
    pub end_column: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReference {
    pub name: String,
    pub package: Option<String>,
    pub class_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepReference {
    pub index: u32,
    pub key: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStream {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceReference {
    pub step_index: u32,
    pub stream: EvidenceStream,
    pub start: FramePosition,
    pub end: FramePosition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FramePosition {
    pub sequence: u64,
    pub payload_offset: u32,
}

/// Report producers are untrusted, so an unknown field is a decode error, never ignored.
mod strict {
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct ReportInput {
        schema_version: u16,
        producer: Producer,
        diagnostics: Vec<Diagnostic>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Producer {
        name: String,
        version: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Diagnostic {
        severity: super::Severity,
        message: String,
        code: Option<String>,
        failure_class: Option<super::FailureClass>,
        source: Option<SourceReference>,
        test: Option<TestReference>,
        step: Option<StepReference>,
        evidence: Vec<EvidenceReference>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SourceReference {
        path: String,
        line: Option<u32>,
        column: Option<u32>,
        end_line: Option<u32>,
        end_column: Option<u32>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TestReference {
        name: String,
        package: Option<String>,
        class_name: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StepReference {
        index: u32,
        key: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct EvidenceReference {
        step_index: u32,
        stream: super::EvidenceStream,
        start: FramePosition,
        end: FramePosition,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct FramePosition {
        sequence: u64,
        payload_offset: u32,
    }

    impl From<ReportInput> for super::ReportInput {
        fn from(value: ReportInput) -> Self {
            Self {
                schema_version: value.schema_version,
                producer: super::Producer {
                    name: value.producer.name,
                    version: value.producer.version,
                },
                diagnostics: value.diagnostics.into_iter().map(Into::into).collect(),
            }
        }
    }

    impl From<Diagnostic> for super::Diagnostic {
        fn from(value: Diagnostic) -> Self {
            Self {
                severity: value.severity,
                message: value.message,
                code: value.code,
                failure_class: value.failure_class,
                source: value.source.map(|source| super::SourceReference {
                    path: source.path,
                    line: source.line,
                    column: source.column,
                    end_line: source.end_line,
                    end_column: source.end_column,
                }),
                test: value.test.map(|test| super::TestReference {
                    name: test.name,
                    package: test.package,
                    class_name: test.class_name,
                }),
                step: value.step.map(|step| super::StepReference {
                    index: step.index,
                    key: step.key,
                }),
                evidence: value
                    .evidence
                    .into_iter()
                    .map(|reference| super::EvidenceReference {
                        step_index: reference.step_index,
                        stream: reference.stream,
                        start: reference.start.into(),
                        end: reference.end.into(),
                    })
                    .collect(),
                values: Vec::new(),
            }
        }
    }

    impl From<FramePosition> for super::FramePosition {
        fn from(value: FramePosition) -> Self {
            Self {
                sequence: value.sequence,
                payload_offset: value.payload_offset,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationError {
    UnsupportedVersion,
    TooManyDiagnostics,
    TooMuchEvidence,
    EmptyMessage,
    MessageTooLong,
    InvalidLabel,
    InvalidPath,
    InvalidLocation,
    InvalidStep,
    InvalidEvidenceRange,
    InvalidValue,
    InvalidProvenance,
}

impl ReportInput {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema_version != REPORT_SCHEMA_VERSION {
            return Err(ValidationError::UnsupportedVersion);
        }
        validate_label(&self.producer.name)?;
        if let Some(version) = &self.producer.version {
            validate_label(version)?;
        }
        validate_diagnostics(&self.diagnostics)
    }
}

impl DiagnosticReport {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema_version != REPORT_SCHEMA_VERSION {
            return Err(ValidationError::UnsupportedVersion);
        }
        sentinel_core::RunId::from_str(&self.provenance.run_id)
            .map_err(|_| ValidationError::InvalidProvenance)?;
        sentinel_core::JobId::from_str(&self.provenance.job_id)
            .map_err(|_| ValidationError::InvalidProvenance)?;
        sentinel_core::AttemptId::from_str(&self.provenance.attempt_id)
            .map_err(|_| ValidationError::InvalidProvenance)?;
        validate_label(&self.provenance.run_id)?;
        validate_label(&self.provenance.job_id)?;
        validate_label(&self.provenance.attempt_id)?;
        if self.provenance.input_sha256.len() != 64
            || !self
                .provenance
                .input_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ValidationError::InvalidProvenance);
        }
        validate_label(&self.provenance.parser_version)?;
        validate_label(&self.provenance.producer.name)?;
        if let Some(version) = &self.provenance.producer.version {
            validate_label(version)?;
        }
        if let Some(step) = &self.provenance.step {
            validate_step(step)?;
        }
        validate_diagnostics(&self.diagnostics)
    }
}

fn validate_diagnostics(values: &[Diagnostic]) -> Result<(), ValidationError> {
    if values.len() > MAX_REPORT_DIAGNOSTICS {
        return Err(ValidationError::TooManyDiagnostics);
    }
    values.iter().try_for_each(Diagnostic::validate)
}

impl Diagnostic {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.message.is_empty() {
            return Err(ValidationError::EmptyMessage);
        }
        if self.message.len() > MAX_DIAGNOSTIC_MESSAGE_BYTES {
            return Err(ValidationError::MessageTooLong);
        }
        if let Some(code) = &self.code {
            validate_label(code)?;
        }
        if let Some(source) = &self.source {
            validate_path(&source.path)?;
            if source.line == Some(0)
                || source.column == Some(0)
                || source.end_line == Some(0)
                || source.end_column == Some(0)
                || matches!((source.line, source.end_line), (Some(start), Some(end)) if end < start)
            {
                return Err(ValidationError::InvalidLocation);
            }
        }
        if let Some(test) = &self.test {
            validate_label(&test.name)?;
            if let Some(package) = &test.package {
                validate_label(package)?;
            }
            if let Some(class_name) = &test.class_name {
                validate_label(class_name)?;
            }
        }
        if let Some(step) = &self.step {
            validate_step(step)?;
        }
        if self.evidence.len() > MAX_REPORT_EVIDENCE_PER_DIAGNOSTIC {
            return Err(ValidationError::TooMuchEvidence);
        }
        for reference in &self.evidence {
            if reference.step_index > 255
                || reference.start.sequence == 0
                || reference.end.sequence == 0
                || reference.start.payload_offset > MAX_EVIDENCE_FRAME_OFFSET
                || reference.end.payload_offset > MAX_EVIDENCE_FRAME_OFFSET
                || (reference.end.sequence, reference.end.payload_offset)
                    < (reference.start.sequence, reference.start.payload_offset)
            {
                return Err(ValidationError::InvalidEvidenceRange);
            }
        }
        if self.values.len() > MAX_DIAGNOSTIC_VALUES
            || self.values.iter().any(|value| {
                validate_label(&value.label).is_err()
                    || value.value.len() > MAX_DIAGNOSTIC_VALUE_BYTES
            })
        {
            return Err(ValidationError::InvalidValue);
        }
        Ok(())
    }
}

/// Keeps newline and tab; every other control character becomes U+FFFD, so responses carry no terminal escapes.
pub fn display_text(text: &str) -> Cow<'_, str> {
    let unsafe_char = |ch: char| ch.is_control() && ch != '\n' && ch != '\t';
    let Some(first) = text.find(unsafe_char) else {
        return Cow::Borrowed(text);
    };
    let mut out = String::with_capacity(text.len() + 8);
    out.push_str(&text[..first]);
    for ch in text[first..].chars() {
        out.push(if unsafe_char(ch) { '\u{fffd}' } else { ch });
    }
    Cow::Owned(out)
}

fn validate_label(value: &str) -> Result<(), ValidationError> {
    if value.is_empty()
        || value.len() > MAX_DIAGNOSTIC_LABEL_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(ValidationError::InvalidLabel);
    }
    Ok(())
}

fn validate_step(step: &StepReference) -> Result<(), ValidationError> {
    if step.index > 255 {
        return Err(ValidationError::InvalidStep);
    }
    if let Some(key) = &step.key {
        validate_label(key)?;
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), ValidationError> {
    if path.is_empty()
        || path.len() > MAX_DIAGNOSTIC_PATH_BYTES
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.bytes().any(|b| b.is_ascii_control())
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(ValidationError::InvalidPath);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn input() -> ReportInput {
        ReportInput {
            schema_version: REPORT_SCHEMA_VERSION,
            producer: Producer {
                name: "rustc".into(),
                version: Some("1.97.0".into()),
            },
            diagnostics: vec![Diagnostic {
                severity: Severity::Error,
                message: "type mismatch".into(),
                code: Some("E0308".into()),
                failure_class: Some(FailureClass::CommandFailed),
                source: Some(SourceReference {
                    path: "src/lib.rs".into(),
                    line: Some(12),
                    column: Some(8),
                    end_line: None,
                    end_column: None,
                }),
                test: None,
                step: Some(StepReference {
                    index: 0,
                    key: Some("check".into()),
                }),
                evidence: vec![EvidenceReference {
                    step_index: 0,
                    stream: EvidenceStream::Stderr,
                    start: FramePosition {
                        sequence: 4,
                        payload_offset: 15,
                    },
                    end: FramePosition {
                        sequence: 5,
                        payload_offset: 22,
                    },
                }],
                values: Vec::new(),
            }],
        }
    }

    #[test]
    fn custom_report_round_trips_versioned_source_test_and_evidence_refs() {
        let value = input();
        value.validate().unwrap();
        let encoded = serde_json::to_vec(&value).unwrap();
        let decoded: ReportInput = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, value);
        assert!(
            String::from_utf8(encoded)
                .unwrap()
                .contains("schema_version")
        );
    }

    #[test]
    fn input_cannot_assert_server_provenance_or_freshness() {
        let encoded = br#"{"schema_version":1,"producer":{"name":"repo","version":null},"freshness":"fresh","diagnostics":[]}"#;
        assert!(serde_json::from_slice::<ReportInput>(encoded).is_err());
    }

    #[test]
    fn server_report_requires_canonical_ids_and_a_lowercase_sha256() {
        let input = input();
        let report = DiagnosticReport {
            schema_version: REPORT_SCHEMA_VERSION,
            provenance: Provenance {
                producer: input.producer,
                format: ReportFormat::CustomJson,
                collected_from: CollectionSource::CustomUpload,
                run_id: sentinel_core::RunId::new().to_string(),
                job_id: sentinel_core::JobId::new().to_string(),
                attempt_id: sentinel_core::AttemptId::new().to_string(),
                step: None,
                input_sha256: "a".repeat(64),
                parser_version: "1".into(),
            },
            freshness: EvidenceFreshness::Advisory,
            diagnostics: input.diagnostics,
        };
        report.validate().unwrap();

        let mut invalid = report;
        invalid.provenance.run_id = "run_not-an-id".into();
        assert_eq!(invalid.validate(), Err(ValidationError::InvalidProvenance));
    }

    #[test]
    fn rejects_unsupported_versions_unbounded_counts_and_unsafe_paths() {
        let mut report = input();
        report.schema_version += 1;
        assert_eq!(report.validate(), Err(ValidationError::UnsupportedVersion));

        let mut report = input();
        let diagnostic = report.diagnostics[0].clone();
        report
            .diagnostics
            .resize(MAX_REPORT_DIAGNOSTICS + 1, diagnostic);
        assert_eq!(report.validate(), Err(ValidationError::TooManyDiagnostics));

        let mut report = input();
        report.diagnostics[0].source.as_mut().unwrap().path = "../../secret.rs".into();
        assert_eq!(report.validate(), Err(ValidationError::InvalidPath));

        let mut report = input();
        report.diagnostics[0].source.as_mut().unwrap().path = "./src/lib.rs".into();
        assert_eq!(report.validate(), Err(ValidationError::InvalidPath));
    }

    #[test]
    fn input_rejects_unknown_fields_at_every_depth() {
        let mut value = serde_json::to_value(input()).unwrap();
        value["diagnostics"][0]["source"]["trusted"] = true.into();
        assert!(serde_json::from_value::<ReportInput>(value).is_err());
        let mut value = serde_json::to_value(input()).unwrap();
        value["diagnostics"][0]["evidence"][0]["start"]["verified"] = true.into();
        assert!(serde_json::from_value::<ReportInput>(value).is_err());
        let mut value = serde_json::to_value(input()).unwrap();
        value["producer"]["signature"] = "x".into();
        assert!(serde_json::from_value::<ReportInput>(value).is_err());
    }

    #[test]
    fn server_reports_ignore_additive_fields_from_newer_v1_servers() {
        let input = input();
        let report = DiagnosticReport {
            schema_version: REPORT_SCHEMA_VERSION,
            provenance: Provenance {
                producer: input.producer,
                format: ReportFormat::GoTestJson,
                collected_from: CollectionSource::Stdout,
                run_id: sentinel_core::RunId::new().to_string(),
                job_id: sentinel_core::JobId::new().to_string(),
                attempt_id: sentinel_core::AttemptId::new().to_string(),
                step: None,
                input_sha256: "b".repeat(64),
                parser_version: "1".into(),
            },
            freshness: EvidenceFreshness::Fresh,
            diagnostics: input.diagnostics,
        };
        let mut value = serde_json::to_value(&report).unwrap();
        value["added_later"] = 1.into();
        value["provenance"]["collector"] = "x".into();
        value["provenance"]["producer"]["build"] = "y".into();
        value["diagnostics"][0]["hint"] = "z".into();
        value["diagnostics"][0]["source"]["snippet"] = "w".into();
        value["diagnostics"][0]["test"] = serde_json::json!({
            "name": "TestA", "package": null, "class_name": null, "duration_ns": 5
        });
        value["diagnostics"][0]["evidence"][0]["end"]["line"] = 3.into();
        let decoded: DiagnosticReport = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.provenance, report.provenance);
        assert_eq!(decoded.diagnostics[0].source, report.diagnostics[0].source);
    }

    #[test]
    fn display_text_replaces_controls_but_keeps_lines_and_tabs() {
        assert_matches!(display_text("plain\ttext\n"), Cow::Borrowed(_));
        let shown = display_text("\u{1b}[31mred\u{1b}[0m\0\r\nnext\u{7f}\u{85}");
        assert_eq!(
            shown,
            "\u{fffd}[31mred\u{fffd}[0m\u{fffd}\u{fffd}\nnext\u{fffd}\u{fffd}"
        );
        let json = serde_json::to_string(&shown).unwrap();
        assert!(!json.contains("\\u00"));
    }

    #[test]
    fn core_failure_classes_have_a_stable_wire_mapping() {
        let wire: FailureClass = sentinel_core::FailureClass::OutOfMemory.into();
        assert_eq!(serde_json::to_string(&wire).unwrap(), "\"out_of_memory\"");
    }
}
