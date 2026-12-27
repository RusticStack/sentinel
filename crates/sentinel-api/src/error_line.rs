//! Whether a line of output states an error, by the forms in which shells, build tools and package managers write one.
//!
//! The text is hostile: each line is read once from its start, up to a bound, and nothing backtracks. A line that only
//! mentions an error states none.

/// A longer line is judged by its beginning.
const READ_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum States {
    Cause,
    /// Says only that something before it failed.
    Consequence,
}

/// What is seen of a line on a terminal, up to a bound.
pub(crate) fn readable(line: &[u8]) -> String {
    let line = seen(line);
    plain(&line[..line.len().min(READ_BYTES)])
}

fn seen(line: &[u8]) -> &[u8] {
    let line = line.trim_ascii();
    // A progress bar is overwritten in place: what is seen is what came last.
    match line.iter().rposition(|b| *b == b'\r') {
        Some(at) => &line[at + 1..],
        None => line,
    }
}

pub(crate) fn of(line: &[u8]) -> Option<States> {
    let whole = seen(line).len() <= READ_BYTES;
    let text = readable(line);
    let text = after_time(text.trim());
    if consequence(text) {
        return Some(States::Consequence);
    }
    if !cause(text, whole) {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    // The runner of a script or a recipe repeats the status of what it ran.
    let repeats = ["exit code", "exit status", "exited with"]
        .iter()
        .any(|words| lower.contains(words));
    Some(if repeats {
        States::Consequence
    } else {
        States::Cause
    })
}

/// The text without terminal control sequences.
fn plain(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes.iter().copied();
    while let Some(byte) = rest.next() {
        match byte {
            0x1b => {
                if rest.next() == Some(b'[') {
                    let _ = rest.by_ref().find(|b| (0x40..=0x7e).contains(b));
                }
            }
            b'\t' => out.push(b' '),
            0..0x20 | 0x7f => {}
            _ => out.push(byte),
        }
    }
    String::from_utf8_lossy_owned(out)
}

/// The line behind a time that a logger put before it.
fn after_time(text: &str) -> &str {
    let mut text = text;
    for _ in 0..2 {
        let Some((word, rest)) = text.split_once(' ') else {
            break;
        };
        let inner = word.trim_matches(['[', ']']);
        let time = inner.starts_with(|c: char| c.is_ascii_digit())
            && inner.contains([':', '-', '/'])
            && inner.chars().all(|c| {
                c.is_ascii_digit() || matches!(c, ':' | '-' | '/' | '.' | ',' | '+' | 'T' | 'Z')
            });
        if !time {
            break;
        }
        text = rest.trim_start();
    }
    text
}

fn starts(text: &str, with: &str) -> bool {
    text.as_bytes()
        .get(..with.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(with.as_bytes()))
}

fn consequence(text: &str) -> bool {
    let make = text
        .split_once(": *** ")
        .map(|(program, _)| program.split('[').next().unwrap_or_default());
    matches!(make, Some("make" | "gmake" | "mingw32-make"))
        || starts(text, "npm ERR! code ")
        || starts(text, "npm error code ")
        || text.trim_start().starts_with("ELIFECYCLE ")
}

fn cause(text: &str, whole: bool) -> bool {
    if [
        "warning",
        "warn",
        "note",
        "info",
        "debug",
        "[warning]",
        "[info]",
    ]
    .iter()
    .any(|word| {
        starts(text, word) && !text[word.len()..].starts_with(|c: char| c.is_alphanumeric())
    }) {
        return false;
    }
    labelled(text) || located(text) || named(text) || shell(text, whole) || ended(text, whole)
}

/// `error: …`, `ERROR …`, `[ERROR] …`, `error[E0308]: …`, `##[error]…`, `fatal: …`, `panic: …`.
fn labelled(text: &str) -> bool {
    let says = |rest: &str| {
        let rest = rest.trim();
        !rest.is_empty() && !matches!(rest, "0" | "none" | "None" | "null" | "false")
    };
    for label in [
        "error:",
        "[error]",
        "##[error]",
        "::error::",
        "fatal:",
        "fatal error:",
        "panic:",
    ] {
        if starts(text, label) {
            return says(&text[label.len()..]);
        }
    }
    if starts(text, "error[") {
        return text.contains("]:");
    }
    if let Some(rest) = text.strip_prefix("ERROR ") {
        return says(rest);
    }
    if let Some(rest) = text.strip_prefix("error ") {
        return code(rest);
    }
    text.starts_with("E: ") && says(&text[3..]) || text.starts_with("ERR_PNPM_")
}

/// A compiler's or linter's code before a colon: `TS2304: …`, `C2065: …`.
fn code(text: &str) -> bool {
    text.split_once(':').is_some_and(|(code, _)| {
        code.starts_with(|c: char| c.is_ascii_uppercase())
            && code.ends_with(|c: char| c.is_ascii_digit())
            && code.chars().all(|c| c.is_ascii_alphanumeric())
    })
}

/// `src/a.c:3:1: error: …`, `a.ts(3,1): error TS2304: …`, `cc1: fatal error: …`.
fn located(text: &str) -> bool {
    text.contains(": error: ")
        || text.contains(": fatal error: ")
        || text.contains(": fatal: ")
        || text
            .split_once(": error ")
            .is_some_and(|(_, rest)| code(rest))
}

/// An uncaught exception: `TypeError: …`, `java.io.IOException: …`, `Exception in thread "main" …`.
fn named(text: &str) -> bool {
    text.starts_with("Exception in thread ")
        || text.split_once(": ").is_some_and(|(name, _)| {
            (name.ends_with("Error") || name.ends_with("Exception"))
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$'))
        })
}

/// What a shell says of a command it could not run: `sh: 1: pnpm: not found`, `./ci.sh: line 4: x: command not found`.
fn shell(text: &str, whole: bool) -> bool {
    if text.contains(": command not found") {
        return true;
    }
    let Some((program, rest)) = text.split_once(": ") else {
        return false;
    };
    let name = program.rsplit('/').next().unwrap_or(program);
    let speaks = matches!(
        name,
        "sh" | "ash" | "bash" | "dash" | "ksh" | "zsh" | "busybox"
    ) || name.ends_with(".sh");
    speaks && whole && rest.ends_with(": not found")
}

/// Why the system refused or ended a program.
fn ended(text: &str, whole: bool) -> bool {
    if text.starts_with("Permission denied") {
        return true;
    }
    if !whole {
        return false;
    }
    let last = text.rsplit(": ").next().unwrap_or(text);
    let shell =
        |word: &str| text.contains(": line ") && last.split_ascii_whitespace().nth(1) == Some(word);
    matches!(
        text,
        "Killed"
            | "Segmentation fault"
            | "Segmentation fault (core dumped)"
            | "Aborted (core dumped)"
    ) || shell("Killed")
        || shell("Segmentation")
        || (last.len() < text.len()
            && matches!(
                last.trim_end_matches('.'),
                "Permission denied" | "No such file or directory" | "No space left on device"
            ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_that_states_the_cause_is_known_by_its_form() {
        for line in [
            "sh: pnpm: not found",
            "sh: 1: pnpm: not found",
            "/bin/sh: 1: pnpm: not found",
            "./ci.sh: line 4: cargo: command not found",
            "zsh: command not found: pnpm",
            "fatal: could not read from remote repository",
            "Killed",
            "./ci.sh: line 7:   812 Killed                  node build.js",
            "Permission denied",
            "Permission denied (publickey).",
            "sh: ./run: Permission denied",
            "cp: cannot stat 'dist': No such file or directory",
            "tar: out.tar: Cannot write: No space left on device",
            "error: linking with `cc` failed",
            "error[E0308]: mismatched types",
            "Error: quota reached",
            "[ERROR] Failed to execute goal",
            "##[error]The process failed",
            "2026-12-27T10:00:00.123Z ERROR no such table",
            "2026/12/27 10:00:00 ERROR no such table",
            "\u{1b}[31m\u{1b}[1merror\u{1b}[0m: could not compile",
            "src/a.c:3:1: error: expected ';'",
            "src/a.ts(3,1): error TS2304: Cannot find name 'x'.",
            "TypeError: x is not a function",
            "java.io.IOException: Stream closed",
            "panic: runtime error: index out of range",
            "E: Unable to locate package nodejs",
            "downloading 10%\rdownloading 20%\rerror: connection reset",
        ] {
            assert_eq!(of(line.as_bytes()), Some(States::Cause), "{line}");
        }
    }

    #[test]
    fn a_line_that_repeats_a_failure_comes_after_one_that_explains_it() {
        for line in [
            "make: *** [Makefile:12: test] Error 2",
            "make[2]: *** [all] Error 1",
            "npm ERR! code ELIFECYCLE",
            "npm error code ENOENT",
            " ELIFECYCLE  Command failed with exit code 1.",
            "##[error]Process completed with exit code 1.",
            "error: Recipe `test` failed on line 3 with exit code 1",
        ] {
            assert_eq!(of(line.as_bytes()), Some(States::Consequence), "{line}");
        }
    }

    #[test]
    fn a_line_that_only_mentions_an_error_states_none() {
        for line in [
            "",
            "##[cleanup] removing workspace",
            "0 errors, 3 warnings",
            "Errors: 0",
            "error: 0",
            "errors.log uploaded",
            "error handling enabled",
            "test error_is_reported ... ok",
            "warning: error: is not a word",
            "retrying after an error",
            "cache: not found",
            "Killed 3 stale containers",
            "asking for Permission denied nothing",
            "npm ERR! A complete log of this run can be found in:",
            "\u{1b}[",
            "\u{1b}",
        ] {
            assert_eq!(of(line.as_bytes()), None, "{line}");
        }
    }

    #[test]
    fn hostile_bytes_are_read_up_to_the_bound() {
        let mut long = b"error: ".to_vec();
        long.resize(8 << 20, 0xff);
        assert_eq!(of(&long), Some(States::Cause));
        let mut late = vec![b'x'; 8 << 20];
        late.extend_from_slice(b": error: hidden");
        assert_eq!(of(&late), None);
        assert_eq!(of("é".repeat(4096).as_bytes()), None);
    }
}
