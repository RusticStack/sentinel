//! Declared outputs: the values a step writes for the steps after it, bounded and plain text.
//!
//! An output is a small piece of text, never a secret: the worker refuses one that repeats a value it delivered as
//! a secret this attempt, and the controller stores what it accepts as plain text in the run's record, where every
//! member of the tenant reads it.

use std::borrow::Cow;

pub use sentinel_pipeline::schema::MAX_OUTPUT_BYTES;
use sentinel_pipeline::schema::MAX_OUTPUT_NAME_BYTES;

/// The file a step writes its declared outputs into, relative to [`MOUNT`].
pub const FILE: &str = "step.out";
/// The script the worker writes before a step, relative to [`VALUES_MOUNT`]: the outputs of earlier steps and of
/// the jobs this one needs, exported into the step.
pub const VALUES: &str = "values.sh";
/// Where a step sees the directory it writes into. The job controls everything in it.
pub const MOUNT: &str = "/run/sentinel-output";
/// Where a step sees the values. A directory of its own, which a container is given read-only: nothing the worker
/// writes shares a directory with what the job writes.
pub const VALUES_MOUNT: &str = "/run/sentinel-values";
/// The most a step's output file may hold: every declared output at its own bound, plus room for the names and
/// newlines. A file past this is not read into memory, and the step fails rather than grow with what it wrote.
pub const MAX_FILE_BYTES: usize =
    MAX_OUTPUT_BYTES * sentinel_pipeline::schema::MAX_OUTPUTS + 4 * 1024;
/// The environment variable naming the file a step writes its outputs into.
pub const FILE_VAR: &str = "SENTINEL_OUTPUT";
/// What an output's environment variable starts with, so a job's own environment never collides by accident.
pub const ENV_PREFIX: &str = "SENTINEL_OUTPUT_";

/// The bytes of a file a job left, or why they are not taken.
pub type Contents = std::result::Result<Vec<u8>, Violation>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// A line that is not `name=value`.
    Malformed,
    /// A link, FIFO, directory or anything else in place of the output file.
    NotAFile,
    /// A file past [`MAX_FILE_BYTES`].
    FileTooLarge,
    /// A name past the schema's bound. It is not echoed: a cut one could show part of a secret the redactor only
    /// knows whole.
    NameTooLong,
    /// A name this step does not declare.
    Undeclared(String),
    /// A name this step wrote twice.
    Duplicate(String),
    /// A value past [`MAX_OUTPUT_BYTES`]; the limit and the name, never the value.
    TooLong(String),
    /// Bytes that are not text: an output is stored as plain text.
    NotText(String),
    /// A value the attempt was given as a secret. Outputs are public within the tenant, so it is refused.
    Secret(String),
}

impl Violation {
    /// The verdict text for the step that wrote it. Nothing here echoes a value.
    pub fn reason(&self) -> String {
        match self {
            Violation::Malformed => "its output file holds a line that is not `name=value`".into(),
            Violation::NotAFile => "its output file is not a regular file".into(),
            Violation::FileTooLarge => format!(
                "its output file is larger than the {MAX_FILE_BYTES} bytes a step's outputs may take"
            ),
            Violation::NameTooLong => format!(
                "its output file writes a name longer than {MAX_OUTPUT_NAME_BYTES} bytes, which no step can declare"
            ),
            Violation::Undeclared(name) => {
                format!("its output file writes `{name}`, which the step does not declare")
            }
            Violation::Duplicate(name) => {
                format!("its output file writes `{name}` twice")
            }
            Violation::TooLong(name) => format!(
                "its output `{name}` is longer than the {MAX_OUTPUT_BYTES} bytes a declared output may hold"
            ),
            Violation::NotText(name) => {
                format!("its output `{name}` is not text; an output is stored as plain text")
            }
            Violation::Secret(name) => format!(
                "its output `{name}` repeats a delivered secret, and an output is public within the tenant"
            ),
        }
    }
}

/// Why a step's output file gave no outputs: what the job left there, or the worker's or the guest's own failure.
#[derive(Debug)]
pub enum Unread {
    Violation(Violation),
    Runtime(crate::Error),
}

impl From<Violation> for Unread {
    fn from(violation: Violation) -> Self {
        Unread::Violation(violation)
    }
}

impl From<crate::Error> for Unread {
    fn from(error: crate::Error) -> Self {
        Unread::Runtime(error)
    }
}

impl From<std::io::Error> for Unread {
    fn from(error: std::io::Error) -> Self {
        Unread::Runtime(error.into())
    }
}

/// The outputs `bytes` declares, in the order the step wrote them. `declared` is the step's own list, so a name no
/// step declares is a violation rather than a silently dropped line. An empty file is no output at all; a declared
/// output the step never wrote is absent, not empty.
pub fn parse(bytes: &[u8], declared: &[String]) -> Result<Vec<(String, String)>, Violation> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(declared.len());
    if bytes.is_empty() {
        return Ok(out);
    }
    let text = text(bytes).ok_or(Violation::Malformed)?;
    for line in lines(&text) {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(Violation::Malformed);
        };
        if name.len() > MAX_OUTPUT_NAME_BYTES {
            return Err(Violation::NameTooLong);
        }
        if !declared.iter().any(|d| d == name) {
            return Err(Violation::Undeclared(name.to_owned()));
        }
        if value.len() > MAX_OUTPUT_BYTES {
            return Err(Violation::TooLong(name.to_owned()));
        }
        if !is_text(value) {
            return Err(Violation::NotText(name.to_owned()));
        }
        if out.iter().any(|(existing, _)| existing == name) {
            return Err(Violation::Duplicate(name.to_owned()));
        }
        out.push((name.to_owned(), value.to_owned()));
    }
    Ok(out)
}

/// What a shell wrote with its own `>>`: UTF-8, or the UTF-16 behind a mark that Windows PowerShell writes.
pub(crate) fn text(bytes: &[u8]) -> Option<Cow<'_, str>> {
    let Some(wide) = bytes.strip_prefix(b"\xff\xfe") else {
        let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
        return std::str::from_utf8(bytes).ok().map(Cow::Borrowed);
    };
    let (units, []) = wide.as_chunks::<2>() else {
        return None;
    };
    let units = units.iter().map(|&unit| u16::from_le_bytes(unit));
    let text: Result<String, _> = char::decode_utf16(units).collect();
    text.ok().map(Cow::Owned)
}

/// The lines of it, however the shell ends one.
pub(crate) fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
}

/// Text as the run's record holds it: UTF-8 without a control byte that would break the line or the file it is
/// stored in.
pub(crate) fn is_text(value: &str) -> bool {
    value
        .chars()
        .all(|c| !c.is_control() && c != '\u{7f}' && c != '\0')
}

/// The environment variable an output takes. A job's own outputs are `SENTINEL_OUTPUT_<NAME>`; a job it needs
/// publishes `SENTINEL_OUTPUT_<JOB>_<NAME>`, so the two never collide.
pub fn env_name(from: Option<&str>, name: &str) -> String {
    let mut out = String::with_capacity(ENV_PREFIX.len() + 72);
    out.push_str(ENV_PREFIX);
    for (at, part) in from.into_iter().chain(std::iter::once(name)).enumerate() {
        if at > 0 {
            out.push('_');
        }
        for c in part.chars() {
            out.push(if c == '-' {
                '_'
            } else {
                c.to_ascii_uppercase()
            });
        }
    }
    out
}

/// The script a step sources to see the outputs of the steps and jobs before it and the variables its run decides, for
/// both shells. Values are quoted with single quotes, so a value holding a quote, `$`, a backtick or a newline cannot
/// run anything. One without a value is unset, because the image may bring a variable of that name.
pub fn script(values: &[(String, Option<String>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 64);
    for (env, value) in values {
        let Some(value) = value else {
            out.extend_from_slice(b"unset ");
            out.extend_from_slice(env.as_bytes());
            out.push(b'\n');
            continue;
        };
        out.extend_from_slice(b"export ");
        out.extend_from_slice(env.as_bytes());
        out.extend_from_slice(b"='");
        for c in value.chars() {
            if c == '\'' {
                out.extend_from_slice(b"'\\''");
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
        out.extend_from_slice(b"'\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn a_declared_output_is_read_and_an_undeclared_one_is_not() {
        let values = parse(
            b"version=1.4.0\nchannel=stable\n",
            &declared(&["version", "channel", "sha"]),
        )
        .unwrap();
        assert_eq!(
            values,
            vec![
                ("version".to_owned(), "1.4.0".to_owned()),
                ("channel".to_owned(), "stable".to_owned())
            ],
            "a declared output the step never wrote is absent, not empty"
        );
        assert_eq!(
            parse(b"version=1\nother=2\n", &declared(&["version"])),
            Err(Violation::Undeclared("other".to_owned()))
        );
        assert_eq!(
            parse(b"not a line\n", &declared(&["version"])),
            Err(Violation::Malformed)
        );
        let long = format!("{}=1\n", "n".repeat(MAX_OUTPUT_NAME_BYTES + 1));
        let refused = parse(long.as_bytes(), &declared(&["version"])).unwrap_err();
        assert_eq!(refused, Violation::NameTooLong);
        assert!(
            !refused.reason().contains("nnnn"),
            "a long name is not echoed"
        );
        assert_eq!(
            parse(b"version=1\nversion=2\n", &declared(&["version"])),
            Err(Violation::Duplicate("version".to_owned()))
        );
    }

    #[test]
    fn what_the_shells_of_windows_write_is_read_as_well() {
        let wide = |text: &str| -> Vec<u8> {
            let units = text.encode_utf16().flat_map(u16::to_le_bytes);
            [0xff, 0xfe].into_iter().chain(units).collect()
        };
        let declared = declared(&["version", "name"]);
        let expected = vec![
            ("version".to_owned(), "1.4.0".to_owned()),
            ("name".to_owned(), "Zoë".to_owned()),
        ];
        let lines = "version=1.4.0\r\nname=Zoë\r\n";
        for bytes in [
            lines.as_bytes().to_vec(),
            format!("\u{feff}{lines}").into_bytes(),
            wide(lines),
        ] {
            assert_eq!(parse(&bytes, &declared).as_ref(), Ok(&expected));
        }
        let mut cut = wide(lines);
        cut.pop();
        assert_eq!(parse(&cut, &declared), Err(Violation::Malformed));
        assert_eq!(
            parse(b"version=1\r0\n", &declared),
            Err(Violation::NotText("version".to_owned()))
        );
    }

    #[test]
    fn a_value_past_the_bound_is_refused_without_echoing_it() {
        let long = format!("version={}\n", "a".repeat(MAX_OUTPUT_BYTES + 1));
        let refused = parse(long.as_bytes(), &declared(&["version"])).unwrap_err();
        assert_eq!(refused, Violation::TooLong("version".to_owned()));
        assert!(
            !refused.reason().contains("aaaa"),
            "the verdict names the limit, never the value"
        );
        let at_bound = format!("version={}\n", "a".repeat(MAX_OUTPUT_BYTES));
        assert!(parse(at_bound.as_bytes(), &declared(&["version"])).is_ok());
    }

    #[test]
    fn a_value_that_is_not_text_is_refused() {
        let mut bytes = b"version=".to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        bytes.push(b'\n');
        assert_eq!(
            parse(&bytes, &declared(&["version"])),
            Err(Violation::Malformed)
        );
        assert_eq!(
            parse(b"version=a\x01b\n", &declared(&["version"])),
            Err(Violation::NotText("version".to_owned()))
        );
    }

    #[test]
    fn the_values_script_quotes_a_value_that_would_otherwise_run() {
        let script = script(&[
            (env_name(None, "version"), Some("1.4.0".to_owned())),
            (
                env_name(None, "notes"),
                Some("it's $(rm -rf /) `x`".to_owned()),
            ),
            (env_name(Some("build"), "sha"), Some("abc".to_owned())),
            ("TAG".to_owned(), None),
        ]);
        let text = String::from_utf8(script).unwrap();
        assert_eq!(
            text,
            concat!(
                "export SENTINEL_OUTPUT_VERSION='1.4.0'\n",
                "export SENTINEL_OUTPUT_NOTES='it'\\''s $(rm -rf /) `x`'\n",
                "export SENTINEL_OUTPUT_BUILD_SHA='abc'\n",
                "unset TAG\n"
            )
        );
    }

    #[test]
    fn environment_names_separate_a_job_from_the_job_it_needs() {
        assert_eq!(env_name(None, "version"), "SENTINEL_OUTPUT_VERSION");
        assert_eq!(
            env_name(Some("build-api"), "release-tag"),
            "SENTINEL_OUTPUT_BUILD_API_RELEASE_TAG"
        );
    }
}
