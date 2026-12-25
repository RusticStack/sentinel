//! Credential-shaped text, found by shape rather than by registry.
//!
//! A stored log never holds a value the attempt was registered ([redaction](super::redact)), but a
//! credential can still reach it through a path no registered value covers: a token a step printed
//! from its own environment, a private key it read, a JWT a debug build echoed, a cloud key pasted
//! into a config it then dumped. The log keeps those bytes; what the evidence bundle serves does not.
//!
//! One linear pass over the bytes: the first byte of a candidate picks the only patterns that can
//! start there, and a clean text allocates nothing. A caller scans a stream's joined text, not the
//! frames it was written in, because a key printed line by line has no marker in most of them.

use std::ops::Range;

/// A JWT longer than this is not one: the bound keeps a pathological line from being one match.
pub const MAX_JWT_BYTES: usize = 4_096;
/// How far past a `BEGIN` marker the block's end marker is looked for: a 16,384-bit RSA key is under
/// 13 KiB, and a test runner's JSON around each of its lines multiplies that.
const MAX_KEY_BLOCK_BYTES: usize = 64 * 1024;
/// The longest text between a marker's dashes, as in `BEGIN ENCRYPTED PRIVATE KEY`.
const MAX_KEY_LABEL_BYTES: usize = 64;
/// A key body line is 64 to 76 base64 characters. A run this long is one; a word or a SHA-1 is not.
const MIN_KEY_RUN_BYTES: usize = 48;
/// The most text between two body lines of one key: its encryption headers, or a runner's JSON record
/// around each line.
const MAX_KEY_GAP_BYTES: usize = 512;
/// A JWT header is a small JSON object; a longer first segment is base64 of something else.
const MAX_JWT_HEADER_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A Sentinel credential, access token, refresh token, code or device code (`sntl_…`).
    SentinelToken,
    /// A GitHub credential (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`).
    GithubToken,
    /// A PEM private key: the block between its markers, or the part of one a cut log still holds.
    PemBlock,
    /// An AWS access key ID (`AKIA…`, `ASIA…` and the other documented prefixes).
    AwsKey,
    /// A Google API key (`AIza…`).
    GoogleKey,
    /// An Azure storage account key, the value after `AccountKey=`.
    AzureKey,
    /// A JSON Web Token: three base64url segments, the first a JSON header.
    Jwt,
}

impl Kind {
    pub const ALL: [Kind; 7] = [
        Self::SentinelToken,
        Self::GithubToken,
        Self::PemBlock,
        Self::AwsKey,
        Self::GoogleKey,
        Self::AzureKey,
        Self::Jwt,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SentinelToken => "sentinel_token",
            Self::GithubToken => "github_token",
            Self::PemBlock => "pem_block",
            Self::AwsKey => "aws_key",
            Self::GoogleKey => "google_key",
            Self::AzureKey => "azure_key",
            Self::Jwt => "jwt",
        }
    }

    const fn mask(self) -> u8 {
        1 << self as u8
    }
}

/// Which patterns fired and how often, for the bundle's own record of what it rewrote.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hits {
    kinds: u8,
    count: u32,
}

impl Hits {
    pub const NONE: Self = Self { kinds: 0, count: 0 };

    pub const fn count(self) -> u32 {
        self.count
    }

    pub const fn contains(self, kind: Kind) -> bool {
        self.kinds & kind.mask() != 0
    }

    /// In the kinds' own order, so two readings of one scan print alike.
    pub fn kinds(self) -> impl Iterator<Item = Kind> {
        Kind::ALL
            .into_iter()
            .filter(move |kind| self.contains(*kind))
    }

    pub fn record(&mut self, kind: Kind) {
        self.kinds |= kind.mask();
        self.count = self.count.saturating_add(1);
    }
}

/// Every credential-shaped run of `bytes`, in order and disjoint.
pub fn scan(bytes: &[u8]) -> Vec<(Kind, Range<usize>)> {
    let mut found: Vec<(Kind, Range<usize>)> = Vec::new();
    let mut from = 0usize;
    let mut at = 0usize;
    while at < bytes.len() {
        match match_at(bytes, from, at) {
            Some((kind, run)) => {
                from = run.end;
                at = run.end;
                found.push((kind, run));
            }
            None => at += 1,
        }
    }
    found
}

/// The match `at` starts. An end marker whose block began before the text also covers the key text
/// in front of it, but nothing before `from`, where the previous match ended.
fn match_at(bytes: &[u8], from: usize, at: usize) -> Option<(Kind, Range<usize>)> {
    let (kind, end) = match bytes[at] {
        b's' if bytes[at..].starts_with(b"sntl_") => {
            (Kind::SentinelToken, run(bytes, at + 5, 20, is_token_byte)?)
        }
        b'g' if bytes[at..].starts_with(b"gh") => github(bytes, at)?,
        b'g' if bytes[at..].starts_with(b"github_pat_") => {
            (Kind::GithubToken, run(bytes, at + 11, 20, is_token_byte)?)
        }
        b'-' if bytes[at..].starts_with(b"-----") => {
            return private_key(bytes, from, at).map(|run| (Kind::PemBlock, run));
        }
        b'A' => cloud(bytes, at)?,
        b'e' if bytes[at..].starts_with(b"eyJ") => jwt(bytes, at)?,
        b'=' if at >= 10 && bytes[at - 10..at].eq_ignore_ascii_case(b"AccountKey") => {
            (Kind::AzureKey, run(bytes, at + 1, 32, is_key_byte)?)
        }
        _ => return None,
    };
    Some((kind, at..end))
}

fn github(bytes: &[u8], at: usize) -> Option<(Kind, usize)> {
    const PREFIXES: [&[u8; 4]; 5] = [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"];
    if PREFIXES
        .iter()
        .any(|prefix| bytes[at..].starts_with(*prefix))
    {
        let end = run(bytes, at + 4, 36, is_token_byte)?;
        return Some((Kind::GithubToken, end));
    }
    None
}

fn cloud(bytes: &[u8], at: usize) -> Option<(Kind, usize)> {
    const AWS: [&[u8; 4]; 11] = [
        b"AKIA", b"ASIA", b"ABIA", b"ACCA", b"AGPA", b"AIDA", b"AIPA", b"ANPA", b"ANVA", b"AROA",
        b"ASCA",
    ];
    if AWS.iter().any(|prefix| bytes[at..].starts_with(*prefix)) {
        let end = at + 20;
        if end <= bytes.len()
            && bytes[at + 4..end].iter().all(|b| is_base32(*b))
            && boundary(bytes, end)
        {
            return Some((Kind::AwsKey, end));
        }
        return None;
    }
    if bytes[at..].starts_with(b"A3T") {
        let end = at + 20;
        if end <= bytes.len()
            && bytes[at + 3..end].iter().all(|b| is_base32(*b))
            && boundary(bytes, end)
        {
            return Some((Kind::AwsKey, end));
        }
        return None;
    }
    if bytes[at..].starts_with(b"AIza") {
        let end = at + 39;
        if end <= bytes.len()
            && bytes[at + 4..end].iter().all(|b| is_token_byte(*b))
            && boundary(bytes, end)
        {
            return Some((Kind::GoogleKey, end));
        }
    }
    None
}

/// The private key a marker at `at` belongs to. The markers are matched by themselves, not by the
/// lines around them, so a key with CRLF endings, a key on one line with its newlines escaped and a
/// key inside another format's records are all the same key.
///
/// A block without its other marker is one the log cut. It covers the key text that is there, which
/// is nothing for a message that only names a marker.
fn private_key(bytes: &[u8], from: usize, at: usize) -> Option<Range<usize>> {
    if let Some(len) = key_marker(&bytes[at..], b"-----BEGIN ") {
        let body = at + len;
        let mut limit = bytes.len().min(at + MAX_KEY_BLOCK_BYTES);
        let mut next = body;
        while let Some(dashes) = find(&bytes[next..limit], b"-----") {
            let marker = next + dashes;
            if let Some(len) = key_marker(&bytes[marker..], b"-----END ") {
                return Some(at..marker + len);
            }
            if key_marker(&bytes[marker..], b"-----BEGIN ").is_some() {
                limit = marker;
                break;
            }
            next = marker + 1;
        }
        let end = key_text_end(bytes, body, limit);
        return (end > body).then_some(at..end);
    }
    let len = key_marker(&bytes[at..], b"-----END ")?;
    let floor = from.max(at.saturating_sub(MAX_KEY_BLOCK_BYTES));
    let start = key_text_start(bytes, floor, at);
    (start < at).then_some(start..at + len)
}

/// The length of the private-key marker `bytes` starts with, dashes included.
fn key_marker(bytes: &[u8], prefix: &[u8]) -> Option<usize> {
    let label = bytes.strip_prefix(prefix)?;
    let len = find(&label[..label.len().min(MAX_KEY_LABEL_BYTES)], b"-----")?;
    let label = &label[..len];
    (label.ends_with(b"PRIVATE KEY") || label.ends_with(b"PRIVATE KEY BLOCK"))
        .then_some(prefix.len() + len + 5)
}

/// Where the key text that follows `from` ends, or `from` when none does. A run cut short by the end
/// of the text counts when nothing but line breaks separates it from the key before it.
fn key_text_end(bytes: &[u8], from: usize, limit: usize) -> usize {
    let mut end = from;
    let mut at = from;
    while at < limit && at - end <= MAX_KEY_GAP_BYTES {
        let start = at;
        while at < limit && is_key_byte(bytes[at]) {
            at += 1;
        }
        if at - start >= MIN_KEY_RUN_BYTES
            || (at > start && at == bytes.len() && is_line_break(&bytes[end..start]))
        {
            end = at;
        }
        at += usize::from(at < limit);
    }
    end
}

/// [`key_text_end`] read backwards: where the key text in front of `to` starts.
fn key_text_start(bytes: &[u8], floor: usize, to: usize) -> usize {
    let mut start = to;
    let mut at = to;
    while at > floor && start - at <= MAX_KEY_GAP_BYTES {
        let end = at;
        while at > floor && is_key_byte(bytes[at - 1]) {
            at -= 1;
        }
        if end - at >= MIN_KEY_RUN_BYTES
            || (at < end && at == 0 && is_line_break(&bytes[end..start]))
        {
            start = at;
        }
        at -= usize::from(at > floor);
    }
    start
}

fn jwt(bytes: &[u8], at: usize) -> Option<(Kind, usize)> {
    let limit = bytes.len().min(at + MAX_JWT_BYTES);
    let mut segments = 0usize;
    let mut cursor = at;
    loop {
        let start = cursor;
        // One byte past the header's bound settles a longer one, however long the run it starts is.
        let stop = if segments == 0 {
            limit.min(at + MAX_JWT_HEADER_BYTES + 1)
        } else {
            limit
        };
        while cursor < stop && is_token_byte(bytes[cursor]) {
            cursor += 1;
        }
        // Each segment carries at least four characters; a two-part token has no signature.
        if cursor - start < 4 || (segments == 0 && cursor - start > MAX_JWT_HEADER_BYTES) {
            return None;
        }
        segments += 1;
        if segments == 3 || cursor >= limit || bytes[cursor] != b'.' {
            break;
        }
        cursor += 1;
    }
    (segments >= 2 && boundary(bytes, cursor)).then_some((Kind::Jwt, cursor))
}

/// A run of `min` or more pattern bytes starting at `at`, ending at its last one.
fn run(bytes: &[u8], at: usize, min: usize, valid: fn(u8) -> bool) -> Option<usize> {
    let mut end = at;
    while end < bytes.len() && valid(bytes[end]) {
        end += 1;
    }
    (end - at >= min).then_some(end)
}

fn boundary(bytes: &[u8], at: usize) -> bool {
    bytes.get(at).is_none_or(|b| !is_token_byte(*b))
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_base32(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

/// Whether `gap` can stand between two lines of one key: nothing, or a line break, escaped or not, with
/// the quoting around it. A space alone separates words.
fn is_line_break(gap: &[u8]) -> bool {
    gap.is_empty()
        || (gap.iter().any(|b| matches!(b, b'\n' | b'\\'))
            && gap
                .iter()
                .all(|b| b.is_ascii_whitespace() || matches!(b, b'\\' | b'"' | b'\'')))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::mask;

    fn rewritten(text: &str) -> (String, Hits) {
        let found = scan(text.as_bytes());
        let mut hits = Hits::NONE;
        for (kind, _) in &found {
            hits.record(*kind);
        }
        let spans: Vec<_> = found.into_iter().map(|(_, span)| span).collect();
        let out = mask(text.as_bytes(), 0..text.len(), &spans);
        (String::from_utf8(out.into_owned()).unwrap(), hits)
    }

    const SENTINEL: &str = "sntl_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const GITHUB: &str = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    const GITHUB_PAT: &str = "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789";
    const AWS: &str = "AKIAIOSFODNN7EXAMPLE";
    const GOOGLE: &str = "AIzaSyA0123456789abcdefghijklmnopqrstuv";
    const JWT: &str = concat!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0",
        ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    );

    const AZURE: &str =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef+/==";

    #[test]
    fn every_documented_credential_shape_is_rewritten_with_its_kind() {
        for (text, secret, kind) in [
            (
                format!("token {SENTINEL} here"),
                SENTINEL,
                Kind::SentinelToken,
            ),
            (
                format!("export GITHUB_TOKEN={GITHUB}"),
                GITHUB,
                Kind::GithubToken,
            ),
            (
                format!("header {GITHUB_PAT}"),
                GITHUB_PAT,
                Kind::GithubToken,
            ),
            (format!("aws {AWS}"), AWS, Kind::AwsKey),
            (format!("key {GOOGLE}"), GOOGLE, Kind::GoogleKey),
            (format!("authorization: Bearer {JWT}"), JWT, Kind::Jwt),
            (
                format!("DefaultEndpointsProtocol=https;AccountKey={AZURE};EndpointSuffix=core"),
                AZURE,
                Kind::AzureKey,
            ),
        ] {
            let (out, hits) = rewritten(&text);
            assert!(hits.contains(kind), "{text}: {hits:?}");
            assert_eq!(hits.count(), 1, "{text}");
            assert!(!out.contains(secret), "{out}");
            assert!(out.contains("***"), "{out}");
        }
    }

    /// A PEM header built from parts, so no line of this file carries a whole header followed by a
    /// key body: the committed-key guard reads that shape as a key, and a test fixture is not one.
    fn pem_text(label: &str, body: &str) -> String {
        let begin = [r"-----BEGIN ", label, r"-----"].concat();
        let end = [r"-----END ", label, r"-----"].concat();
        format!("{begin}\n{body}\n{end}")
    }

    /// `lines` body lines of 64 characters and a short last one, each distinct.
    fn key_body(lines: usize) -> Vec<String> {
        let mut body: Vec<String> = (0..lines)
            .map(|line| format!("{line:02}{}", "MIIEfakeKeyBody/+".repeat(4))[..64].to_owned())
            .collect();
        body.push("shortTail0==".to_owned());
        body
    }

    #[test]
    fn a_private_key_is_rewritten_whole_however_its_lines_end() {
        let body = key_body(4);
        for label in ["RSA PRIVATE KEY", "PRIVATE KEY", "PGP PRIVATE KEY BLOCK"] {
            for newline in [
                "\n",
                "\r\n",
                "  \n",
                "\\n",
                "\\r\\n",
                "\\\\n",
                "\u{fffd}\n",
                "",
            ] {
                let key = pem_text(label, &body.join("\n")).replace('\n', newline);
                let (out, hits) = rewritten(&format!("key: \"{key}\", after\n"));
                assert_eq!(out, "key: \"***\", after\n", "{label} {newline:?}");
                assert_eq!(hits.count(), 1);
                assert!(hits.contains(Kind::PemBlock));
            }
        }
    }

    #[test]
    fn a_private_key_inside_another_formats_records_is_rewritten() {
        let mut log = String::from("{\"Action\":\"run\"}\n");
        for line in pem_text("RSA PRIVATE KEY", &key_body(20).join("\n")).lines() {
            log.push_str(&format!(
                "{{\"Time\":\"2026-12-01T00:00:00Z\",\"Action\":\"output\",\"Package\":\"example.com/app\",\"Output\":\"{line}\\n\"}}\n"
            ));
        }
        log.push_str("{\"Action\":\"fail\"}\n");
        let (out, _) = rewritten(&log);
        assert!(!out.contains("fakeKeyBody"), "{out}");
        assert!(!out.contains("shortTail0"), "{out}");
        assert!(out.ends_with("{\"Action\":\"fail\"}\n"), "{out}");
    }

    #[test]
    fn a_private_key_the_log_cut_is_rewritten_as_far_as_it_goes() {
        let body = key_body(4);
        let key = pem_text("RSA PRIVATE KEY", &body.join("\n"));
        let begin = key.lines().next().unwrap();
        let end = key.lines().last().unwrap();
        let encrypted = format!(
            "{begin}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n{}",
            body.join("\n")
        );
        for (cut, expected) in [
            // The end is missing: killed mid-key, mid-line, or on the first line.
            (format!("a\n{begin}\n{}", body.join("\n")), "a\n***"),
            (
                format!("a\n{begin}\n{}\n{}", body[0], &body[1][..20]),
                "a\n***",
            ),
            (format!("a\n{begin}\n{}", &body[0][..20]), "a\n***"),
            (encrypted, "***"),
            // The beginning is missing: the window opens inside the key.
            (format!("{}\n{end}\nb", body[1..].join("\n")), "***\nb"),
            (format!("{}\n{end}\nb", body.last().unwrap()), "***\nb"),
            (
                format!("{}\n{}\n{end}\nb", &body[0][50..], body[1]),
                "***\nb",
            ),
        ] {
            assert_eq!(rewritten(&cut).0, expected, "{cut}");
        }
    }

    #[test]
    fn a_marker_without_its_other_half_takes_nothing_else_with_it() {
        let begin = ["-----BEGIN ", "PRIVATE KEY", "-----"].concat();
        let end = ["-----END ", "PRIVATE KEY", "-----"].concat();
        let failure = "error: assertion failed at src/lib.rs:42\n";
        for text in [
            format!("no {begin} in key.pem\n{failure}"),
            format!("no {end} in key.pem\n{failure}"),
            format!(
                "no {begin} in key.pem\n{}{failure}",
                "compiling\n".repeat(200)
            ),
        ] {
            let (out, hits) = rewritten(&text);
            assert_eq!(hits, Hits::NONE, "{out}");
            assert_eq!(out, text);
        }
        let key = pem_text("PRIVATE KEY", &key_body(2).join("\n"));
        let (out, _) = rewritten(&format!("no {begin}\n{failure}{key}\n"));
        assert_eq!(out, format!("no {begin}\n{failure}***\n"));
    }

    #[test]
    fn hostile_text_is_scanned_in_linear_time() {
        let begin = ["-----BEGIN ", "PRIVATE KEY", "-----"].concat();
        let end = ["-----END ", "PRIVATE KEY", "-----"].concat();
        for unit in [
            begin.as_str(),
            &end,
            "-----BEGIN ",
            "-",
            "eyJ",
            "ghp_ ",
            "A3T",
        ] {
            let text = unit.repeat((1 << 20) / unit.len());
            let started = std::time::Instant::now();
            scan(text.as_bytes());
            let took = started.elapsed();
            assert!(
                took < std::time::Duration::from_secs(5),
                "1 MiB of {unit:?} took {took:?}"
            );
        }
    }

    #[test]
    fn prose_that_merely_mentions_a_credential_is_left_alone() {
        for text in [
            "the sntl_ credential is refused",
            "set GITHUB_TOKEN to your token",
            "run gh auth login",
            "-----BEGIN -----\nnot a key",
            "AKIA is the prefix",
            "eyJ is the start",
            "AccountKey=short",
            "the AIza prefix",
        ] {
            let (out, hits) = rewritten(text);
            assert_eq!(hits, Hits::NONE, "{text}");
            assert_eq!(out, text);
        }
    }

    #[test]
    fn several_kinds_in_one_text_are_all_rewritten_and_counted() {
        let (out, hits) = rewritten(&format!("{SENTINEL} {GITHUB} {AWS}"));
        assert_eq!(hits.count(), 3);
        assert_eq!(
            hits.kinds().collect::<Vec<_>>(),
            [Kind::SentinelToken, Kind::GithubToken, Kind::AwsKey]
        );
        assert_eq!(out, "*** *** ***");
    }

    #[test]
    fn a_jwt_too_short_or_oversized_is_not_one() {
        assert!(scan(b"eyJ.eyJ.x").is_empty());
        let long = format!(
            "eyJ{}.eyJ{}.{}",
            "a".repeat(2_000),
            "b".repeat(2_000),
            "c".repeat(2_000)
        );
        assert!(scan(long.as_bytes()).is_empty());
        assert_eq!(scan(JWT.as_bytes()), [(Kind::Jwt, 0..JWT.len())]);
    }
}
