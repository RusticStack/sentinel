use aws_lc_rs::{constant_time::verify_slices_are_equal, hmac};

use crate::secret::Digest;

/// What every authenticator app assumes when the provisioning URI names nothing else: SHA-1, six digits, 30 seconds.
const DIGITS: usize = 6;
const STEP_SECONDS: u64 = 30;
/// One step either side covers ordinary clock drift; a wider window multiplies valid codes.
const SKEW: u64 = 1;
const SEED_LEN: usize = 20;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub const RECOVERY_CODE_COUNT: usize = 10;
const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
const RECOVERY_LEN: usize = 10;

#[derive(Debug, PartialEq, Eq)]
pub enum MfaError {
    Seed,
    Label,
}

pub struct Seed([u8; SEED_LEN]);

impl core::fmt::Debug for Seed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Seed(redacted)")
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        self.0 = core::hint::black_box([0u8; SEED_LEN]);
    }
}

impl Seed {
    pub fn generate() -> Seed {
        let mut bytes = [0u8; SEED_LEN];
        getrandom::fill(&mut bytes).expect("operating system entropy");
        Seed(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Seed, MfaError> {
        let bytes: [u8; SEED_LEN] = bytes.try_into().map_err(|_| MfaError::Seed)?;
        Ok(Seed(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn from_base32(text: &str) -> Result<Seed, MfaError> {
        let mut bytes = Vec::with_capacity(SEED_LEN);
        let (mut bits, mut held) = (0u32, 0);
        for byte in text.trim_end_matches('=').bytes() {
            let value = BASE32
                .iter()
                .position(|c| *c == byte.to_ascii_uppercase())
                .ok_or(MfaError::Seed)?;
            bits = bits << 5 | value as u32;
            held += 5;
            if held >= 8 {
                held -= 8;
                bytes.push((bits >> held) as u8);
            }
        }
        Seed::from_bytes(&bytes)
    }

    /// The code an authenticator holding this seed shows at `unix_seconds`.
    pub fn code_at(&self, unix_seconds: u64) -> String {
        self.code(unix_seconds / STEP_SECONDS)
            .iter()
            .map(|digit| char::from(*digit))
            .collect()
    }

    /// RFC 4226's truncation of the step's HMAC, in ASCII digits.
    fn code(&self, step: u64) -> [u8; DIGITS] {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.0);
        let tag = hmac::sign(&key, &step.to_be_bytes());
        let tag = tag.as_ref();
        let at = usize::from(tag[tag.len() - 1] & 15);
        let word = u32::from_be_bytes([tag[at], tag[at + 1], tag[at + 2], tag[at + 3]]);
        let mut rest = word & 0x7fff_ffff;
        let mut code = [0; DIGITS];
        for digit in code.iter_mut().rev() {
            *digit = b'0' + (rest % 10) as u8;
            rest /= 10;
        }
        code
    }

    /// Contains the seed, so it is shown exactly once, at enrollment.
    pub fn provisioning_uri(&self, issuer: &str, account: &str) -> Result<String, MfaError> {
        // The colon separates the two in the label.
        if issuer.contains(':') || account.contains(':') {
            return Err(MfaError::Label);
        }
        let mut uri = String::with_capacity(128);
        uri.push_str("otpauth://totp/");
        push_encoded(&mut uri, issuer);
        uri.push(':');
        push_encoded(&mut uri, account);
        uri.push_str("?secret=");
        // 20 bytes are 32 characters exactly, so there is no padding.
        for chunk in self.0.as_chunks::<5>().0 {
            let bits = chunk
                .iter()
                .fold(0u64, |bits, byte| bits << 8 | u64::from(*byte));
            for shift in (0..8).rev() {
                uri.push(char::from(BASE32[(bits >> (shift * 5) & 31) as usize]));
            }
        }
        uri.push_str("&issuer=");
        push_encoded(&mut uri, issuer);
        Ok(uri)
    }
}

fn push_encoded(out: &mut String, text: &str) {
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            for nibble in [byte >> 4, byte & 15] {
                out.push(char::from(b"0123456789ABCDEF"[usize::from(nibble)]));
            }
        }
    }
}

/// The step `code` belongs to. The caller **must** refuse a step it has already accepted: that stops replay within the
/// 30-second window.
#[must_use]
pub fn check(seed: &Seed, code: &str, unix_seconds: u64) -> Option<u64> {
    if code.len() != DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = unix_seconds / STEP_SECONDS;
    (now.saturating_sub(SKEW)..=now + SKEW)
        .find(|step| verify_slices_are_equal(&seed.code(*step), code.as_bytes()).is_ok())
}

pub struct RecoveryCode(String);

impl core::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryCode(redacted)")
    }
}

impl RecoveryCode {
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn digest(&self) -> Digest {
        Digest(*blake3::hash(self.0.as_bytes()).as_bytes())
    }
}

pub fn recovery_codes() -> Vec<RecoveryCode> {
    (0..RECOVERY_CODE_COUNT).map(|_| recovery_code()).collect()
}

fn recovery_code() -> RecoveryCode {
    let mut bytes = [0u8; RECOVERY_LEN];
    getrandom::fill(&mut bytes).expect("operating system entropy");
    let mut code = String::with_capacity(RECOVERY_LEN + 1);
    for (at, byte) in bytes.iter().enumerate() {
        if at == RECOVERY_LEN / 2 {
            code.push('-');
        }
        code.push(RECOVERY_ALPHABET[usize::from(*byte) % RECOVERY_ALPHABET.len()] as char);
    }
    RecoveryCode(code)
}

#[must_use]
pub fn recovery_digest(presented: &str) -> Option<Digest> {
    let normalized: String = presented
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if normalized.len() != RECOVERY_LEN || !normalized.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let mut canonical = normalized;
    canonical.insert(RECOVERY_LEN / 2, '-');
    Some(Digest(*blake3::hash(canonical.as_bytes()).as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::digest_eq;

    #[test]
    fn codes_match_the_rfc_6238_reference_vectors() {
        let seed = Seed::from_bytes(b"12345678901234567890").unwrap();
        for (time, code) in [
            (59u64, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
        ] {
            assert_eq!(
                check(&seed, code, time),
                Some(time / STEP_SECONDS),
                "{code}"
            );
        }
        assert_eq!(check(&seed, "287082", 1_234_567_890), None);
        assert_eq!(seed.code_at(20_000_000_000), "353130");
    }

    #[test]
    fn a_provisioning_uri_is_what_an_authenticator_reads_back() {
        let seed = Seed::from_bytes(b"12345678901234567890").unwrap();
        let uri = seed.provisioning_uri("Acme CI", "ana@example.com").unwrap();
        assert_eq!(
            uri,
            "otpauth://totp/Acme%20CI:ana%40example.com\
             ?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme%20CI"
        );
        let read = Seed::from_base32("gezdgnbvgy3tqojqGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(read.as_bytes(), seed.as_bytes());
        assert!(Seed::from_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ1").is_err());
        assert_eq!(seed.provisioning_uri("a:b", "c"), Err(MfaError::Label));
    }

    #[test]
    fn drift_is_one_step_either_side_and_the_step_is_reported() {
        let seed = Seed::generate();
        let now = 1_700_000_000u64;
        let code = seed.code_at(now);
        assert_eq!(check(&seed, &code, now), Some(now / STEP_SECONDS));
        assert!(check(&seed, &code, now + STEP_SECONDS).is_some());
        assert!(check(&seed, &code, now - STEP_SECONDS).is_some());
        assert!(check(&seed, &code, now + 2 * STEP_SECONDS).is_none());
        assert!(check(&seed, &code, now - 2 * STEP_SECONDS).is_none());
    }

    #[test]
    fn malformed_codes_are_refused_before_any_hmac_work() {
        let seed = Seed::generate();
        for code in ["", "12345", "1234567", "12345a", " 123456", "abcdef"] {
            assert_eq!(check(&seed, code, 1_700_000_000), None, "{code}");
        }
        assert!(Seed::from_bytes(b"short").is_err());
    }

    #[test]
    fn a_provisioning_uri_carries_the_policy_and_the_seed_hides_itself() {
        let seed = Seed::generate();
        let uri = seed.provisioning_uri("Sentinel", "root").unwrap();
        assert!(uri.starts_with("otpauth://totp/"), "{uri}");
        assert!(uri.contains("issuer=Sentinel"));
        assert!(uri.contains("secret="));
        for explicit in ["digits=", "period=", "algorithm="] {
            assert!(!uri.contains(explicit), "{uri}");
        }
        assert_eq!(format!("{seed:?}"), "Seed(redacted)");
    }

    #[test]
    fn recovery_codes_are_distinct_one_use_secrets_that_survive_retyping() {
        let codes = recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        let mut seen = std::collections::HashSet::new();
        for code in &codes {
            assert!(seen.insert(code.expose().to_owned()), "duplicate code");
            assert_eq!(code.expose().len(), RECOVERY_LEN + 1);
            let digest = recovery_digest(code.expose()).unwrap();
            assert!(digest_eq(&digest, &code.digest()));
            let retyped = code.expose().replace('-', "").to_uppercase();
            assert!(digest_eq(
                &recovery_digest(&retyped).unwrap(),
                &code.digest()
            ));
            assert!(digest_eq(
                &recovery_digest(&format!("  {retyped} ")).unwrap(),
                &code.digest()
            ));
        }
        assert_eq!(format!("{:?}", codes[0]), "RecoveryCode(redacted)");
        for malformed in ["", "abc", "abcdefghijk", "abcde-fghi!"] {
            assert!(recovery_digest(malformed).is_none(), "{malformed}");
        }
    }
}
