use std::fmt;

use serde::{Deserialize, Serialize};

pub const MAX_SECRET_BYTES: usize = 65_536;
pub const MAX_IMPORT_ENTRIES: usize = 100;
pub const MAX_IMPORT_BYTES: usize = super::limits::MAX_API_BODY_BYTES;
pub const MAX_DELIVERY_BYTES: usize = 1024 * 1024;
pub const MAX_DELIVERY_TARGETS: usize = 16 * 64 + 2;
pub const MAX_DELIVERY_VALUES: usize = MAX_DELIVERY_TARGETS;
const DELIVERY_VALUE_WIRE_OVERHEAD: usize = 16;
const DELIVERY_TARGET_WIRE_UPPER_BOUND: usize = 384;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct SecretBytes(#[serde(with = "crate::bytes")] Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn copy_from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// Hand the bytes to the one holder that needs them. Nothing is copied and nothing is left
    /// for the drop to wipe, so a frame that decodes into this type can still be handed on whole.
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes({} bytes)", self.0.len())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&mut self.0);
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliveryValue {
    value: SecretBytes,
}

impl DeliveryValue {
    pub fn new(value: Vec<u8>) -> Self {
        Self {
            value: SecretBytes::new(value),
        }
    }

    pub fn expose(&self) -> &[u8] {
        self.value.as_slice()
    }
}

impl fmt::Debug for DeliveryValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeliveryValue([redacted])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeliveryTarget {
    pub step: u16,
    pub name: String,
    pub value: u16,
    pub target: TargetKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetKind {
    Environment,
    File {
        path: String,
    },
    /// Never exposed to a step: the bytes are used only for this job's image pull.
    RegistryAuth,
    /// The job's GitHub token, for every step.
    Token,
}

/// What the token's target is called.
pub const TOKEN_NAME: &str = "GITHUB_TOKEN";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliveryBundle {
    pub values: Vec<DeliveryValue>,
    pub targets: Vec<DeliveryTarget>,
}

impl fmt::Debug for DeliveryBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveryBundle")
            .field("values", &self.values.len())
            .field("targets", &self.targets.len())
            .finish()
    }
}

impl DeliveryBundle {
    pub fn empty() -> Self {
        Self {
            values: Vec::new(),
            targets: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// The bytes that travel, in one allocation of their exact size: growing a buffer would leave copies of the values
    /// nothing wipes.
    pub fn encode(&self) -> Option<SecretBytes> {
        let size = postcard::experimental::serialized_size(self).ok()?;
        if size > MAX_DELIVERY_BYTES {
            return None;
        }
        let mut out = SecretBytes(vec![0; size]);
        let written = postcard::to_slice(self, &mut out.0).ok()?.len();
        (written == size).then_some(out)
    }

    /// `None` for bytes that are not a whole bundle within its bounds.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        match postcard::take_from_bytes::<Self>(bytes) {
            Ok((bundle, [])) if bundle.valid() => Some(bundle),
            _ => None,
        }
    }

    pub fn within_wire_limit(&self) -> bool {
        if self.values.len() > MAX_DELIVERY_VALUES || self.targets.len() > MAX_DELIVERY_TARGETS {
            return false;
        }
        let Some(size) = self
            .values
            .iter()
            .try_fold(16usize, |size, value| {
                size.checked_add(value.value.len())?
                    .checked_add(DELIVERY_VALUE_WIRE_OVERHEAD)
            })
            .and_then(|size| {
                size.checked_add(
                    self.targets
                        .len()
                        .checked_mul(DELIVERY_TARGET_WIRE_UPPER_BOUND)?,
                )
            })
        else {
            return false;
        };
        size <= MAX_DELIVERY_BYTES
    }

    pub fn valid(&self) -> bool {
        self.within_wire_limit()
            && self
                .values
                .iter()
                .all(|v| (1..=MAX_SECRET_BYTES).contains(&v.value.len()))
            && self.targets.iter().all(|target| {
                target.step < 64
                    && valid_secret_name(&target.name)
                    && (target.value as usize) < self.values.len()
                    && match &target.target {
                        TargetKind::Environment => true,
                        TargetKind::File { path } => valid_delivery_path(path),
                        TargetKind::RegistryAuth | TargetKind::Token => target.step == 0,
                    }
            })
    }
}

fn valid_secret_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && !bytes[0].is_ascii_digit()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn valid_delivery_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('\0')
        && !path.contains("//")
        && !path.ends_with('/')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

struct WipeEntries(Vec<(String, Vec<u8>)>);
impl Drop for WipeEntries {
    fn drop(&mut self) {
        for (_, value) in &mut self.0 {
            value.fill(0);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFault {
    TooLarge,
    NotUtf8,
    // A UTF-16 byte-order mark, the default of PowerShell 5.1's `>` redirection.
    Utf16,
    // Bare CRs would merge records written with CR-only line endings into one value.
    BareCarriageReturn,
    InvalidLine,
    InvalidName,
    EmptyValue,
    /// No job would get it.
    ValueTooShort,
    ValueTooLarge,
    DuplicateName,
    TooManyEntries,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportError {
    pub fault: ImportFault,
    pub line: usize,
}

impl ImportError {
    const fn file(fault: ImportFault) -> Self {
        Self { fault, line: 0 }
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self.fault {
            ImportFault::TooLarge => "env file exceeds the byte limit",
            ImportFault::NotUtf8 => "env file must be UTF-8",
            ImportFault::Utf16 => {
                "env file is UTF-16; save it as UTF-8 (PowerShell: Set-Content -Encoding utf8)"
            }
            ImportFault::BareCarriageReturn => {
                "env file has a carriage return that does not end a CRLF line"
            }
            ImportFault::InvalidLine => "env file line must be NAME=value",
            ImportFault::InvalidName => "env file contains an invalid secret name",
            ImportFault::EmptyValue => "env file contains an empty value",
            ImportFault::ValueTooShort => {
                "env file contains a value shorter than 4 bytes, which could not be hidden in logs"
            }
            ImportFault::ValueTooLarge => "env file contains a value over the byte limit",
            ImportFault::DuplicateName => "env file contains a duplicate secret name",
            ImportFault::TooManyEntries => "env file contains too many secrets",
        };
        if self.line == 0 {
            f.write_str(text)
        } else {
            write!(f, "{text} (line {})", self.line)
        }
    }
}

pub fn literal_hints(value: &[u8]) -> (bool, bool) {
    let quoted =
        value.len() >= 2 && matches!(value[0], b'"' | b'\'') && value[value.len() - 1] == value[0];
    let padded = value.first().is_some_and(u8::is_ascii_whitespace)
        || value.last().is_some_and(u8::is_ascii_whitespace);
    (quoted, padded)
}

pub fn parse_env_file(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::file(ImportFault::TooLarge));
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(ImportError::file(ImportFault::Utf16));
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    std::str::from_utf8(bytes).map_err(|_| ImportError::file(ImportFault::NotUtf8))?;
    let mut entries = WipeEntries(Vec::new());
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    for (index, raw) in body.split(|byte| *byte == b'\n').enumerate() {
        let at = |fault| ImportError {
            fault,
            line: index + 1,
        };
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.contains(&b'\r') {
            return Err(at(ImportFault::BareCarriageReturn));
        }
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let Some(eq) = line.iter().position(|byte| *byte == b'=') else {
            return Err(at(ImportFault::InvalidLine));
        };
        let name = &line[..eq];
        let valid = (1..=64).contains(&name.len())
            && (name[0].is_ascii_uppercase() || name[0] == b'_')
            && name
                .iter()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'_');
        if !valid {
            return Err(at(ImportFault::InvalidName));
        }
        let value = &line[eq + 1..];
        if value.is_empty() {
            return Err(at(ImportFault::EmptyValue));
        }
        if value.len() < crate::redact::MIN_SECRET_BYTES {
            return Err(at(ImportFault::ValueTooShort));
        }
        if value.len() > MAX_SECRET_BYTES {
            return Err(at(ImportFault::ValueTooLarge));
        }
        if entries.0.iter().any(|(old, _)| old.as_bytes() == name) {
            return Err(at(ImportFault::DuplicateName));
        }
        if entries.0.len() == MAX_IMPORT_ENTRIES {
            return Err(at(ImportFault::TooManyEntries));
        }
        entries.0.push((
            String::from_utf8(name.to_vec()).expect("ASCII name"),
            value.to_vec(),
        ));
    }
    if entries.0.is_empty() {
        return Err(ImportError::file(ImportFault::InvalidLine));
    }
    Ok(std::mem::take(&mut entries.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wire_size_bound_rejects_oversized_values_before_encoding() {
        let too_large = DeliveryBundle {
            values: (0..16)
                .map(|_| DeliveryValue::new(vec![b'x'; MAX_SECRET_BYTES]))
                .collect(),
            targets: Vec::new(),
        };
        assert!(!too_large.within_wire_limit());

        let bounded = DeliveryBundle {
            values: (0..16)
                .map(|_| DeliveryValue::new(vec![b'x'; 60 * 1024]))
                .collect(),
            targets: Vec::new(),
        };
        assert!(bounded.within_wire_limit());
    }

    #[test]
    fn parses_literal_values_and_crlf_without_expansion() {
        let parsed =
            parse_env_file(b"# copied literally\r\nTOKEN=$HOME\nURL=a=b=c\nQ=\"x\" # c\n").unwrap();
        assert_eq!(
            parsed,
            [
                ("TOKEN".into(), b"$HOME".to_vec()),
                ("URL".into(), b"a=b=c".to_vec()),
                ("Q".into(), b"\"x\" # c".to_vec()),
            ]
        );
    }

    #[test]
    fn a_utf8_bom_is_skipped_and_utf16_is_named() {
        assert_eq!(
            parse_env_file(b"\xEF\xBB\xBFA=long\r\n").unwrap(),
            [("A".into(), b"long".to_vec())]
        );
        let utf16 = parse_env_file(b"\xFF\xFEA\x00=\x001\x00").unwrap_err();
        assert_eq!(utf16.fault, ImportFault::Utf16);
        assert!(utf16.to_string().contains("UTF-8"));
        assert_eq!(
            parse_env_file(b"A=\xff").unwrap_err().fault,
            ImportFault::NotUtf8
        );
    }

    #[test]
    fn a_bare_carriage_return_is_refused_with_its_line() {
        let error = parse_env_file(b"A=1\rB=2\r").unwrap_err();
        assert_eq!(
            error,
            ImportError {
                fault: ImportFault::BareCarriageReturn,
                line: 1
            }
        );
        assert_eq!(parse_env_file(b"A=long\nB=2\rC=3\n").unwrap_err().line, 2);
    }

    #[test]
    fn rejects_duplicate_invalid_empty_and_oversized_values_without_echoing_them() {
        for (body, fault, line) in [
            (&b"A=first\nA=second"[..], ImportFault::DuplicateName, 2),
            (&b"A"[..], ImportFault::InvalidLine, 1),
            (&b"A=long\n\nB="[..], ImportFault::EmptyValue, 3),
            (&b"A=long\nB=abc"[..], ImportFault::ValueTooShort, 2),
            (&b"bad-name=x"[..], ImportFault::InvalidName, 1),
            (&b"export A=1"[..], ImportFault::InvalidName, 1),
            (&b"   "[..], ImportFault::InvalidLine, 1),
        ] {
            let error = parse_env_file(body).unwrap_err();
            assert_eq!((error.fault, error.line), (fault, line), "{body:?}");
        }
        let error = parse_env_file(&[b"A=".as_slice(), &vec![b'x'; MAX_SECRET_BYTES + 1]].concat())
            .unwrap_err();
        assert_eq!(error.fault, ImportFault::ValueTooLarge);
        let message = parse_env_file(b"A=first\nA=second")
            .unwrap_err()
            .to_string();
        assert!(message.ends_with("(line 2)") && !message.contains("first"));
        assert_eq!(
            parse_env_file(&vec![b'#'; MAX_IMPORT_BYTES + 1])
                .unwrap_err()
                .fault,
            ImportFault::TooLarge
        );
        let many: String = (0..=MAX_IMPORT_ENTRIES)
            .map(|i| format!("K{i}=long\n"))
            .collect();
        assert_eq!(
            parse_env_file(many.as_bytes()).unwrap_err(),
            ImportError {
                fault: ImportFault::TooManyEntries,
                line: MAX_IMPORT_ENTRIES + 1
            }
        );
    }

    #[test]
    fn literal_hints_flag_quotes_and_padding_only() {
        assert_eq!(literal_hints(b"\"x\""), (true, false));
        assert_eq!(literal_hints(b"'x'"), (true, false));
        assert_eq!(literal_hints(b"\"x'"), (false, false));
        assert_eq!(literal_hints(b"x "), (false, true));
        assert_eq!(literal_hints(b"\""), (false, false));
    }
}
