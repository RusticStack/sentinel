//! Cursors bind the tenant, so a cursor issued to one tenant is rejected for another.
use std::fmt;

use sentinel_core::{TenantId, hex};

use crate::binary::take;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Seq(pub u64);

impl Seq {
    pub const START: Seq = Seq(0);
    #[must_use]
    pub const fn next(self) -> Seq {
        Seq(self.0.saturating_add(1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamKind {
    RunEvents = 1,
    AttemptLog = 2,
    TenantAudit = 3,
}

impl StreamKind {
    const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::RunEvents,
            2 => Self::AttemptLog,
            3 => Self::TenantAudit,
            _ => return None,
        })
    }
}

/// Binary layout (42 bytes): version(1) | tenant(16) | kind(1) | stream(16) | seq(8 BE).
/// Text form is `c1` followed by 84 lowercase hex characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cursor {
    pub tenant: TenantId,
    pub kind: StreamKind,
    pub stream: [u8; 16],
    pub seq: Seq,
}

const VERSION: u8 = 1;
const RAW_LEN: usize = 1 + 16 + 1 + 16 + 8;
pub const CURSOR_TEXT_LEN: usize = 2 + RAW_LEN * 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorError {
    Malformed,
    UnsupportedVersion,
    WrongTenant,
}

impl Cursor {
    fn to_bytes(self) -> [u8; RAW_LEN] {
        let mut out = [0u8; RAW_LEN];
        out[0] = VERSION;
        out[1..17].copy_from_slice(self.tenant.as_bytes());
        out[17] = self.kind as u8;
        out[18..34].copy_from_slice(&self.stream);
        out[34..42].copy_from_slice(&self.seq.0.to_be_bytes());
        out
    }

    pub fn parse(text: &str, caller: TenantId) -> Result<Self, CursorError> {
        let b = text.as_bytes();
        if b.len() != CURSOR_TEXT_LEN || &b[..2] != b"c1" {
            return Err(CursorError::Malformed);
        }
        let mut raw = [0u8; RAW_LEN];
        hex::decode(&b[2..], &mut raw).ok_or(CursorError::Malformed)?;
        let mut rest = &raw[..];
        fn next<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], CursorError> {
            take(rest).ok_or(CursorError::Malformed)
        }
        if next(&mut rest)? != [VERSION] {
            return Err(CursorError::UnsupportedVersion);
        }
        let tenant = TenantId::from_bytes(next(&mut rest)?).map_err(|_| CursorError::Malformed)?;
        if tenant != caller {
            return Err(CursorError::WrongTenant);
        }
        let [kind] = next(&mut rest)?;
        let kind = StreamKind::from_u8(kind).ok_or(CursorError::Malformed)?;
        Ok(Self {
            tenant,
            kind,
            stream: next(&mut rest)?,
            seq: Seq(u64::from_be_bytes(next(&mut rest)?)),
        })
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("c1")?;
        f.write_str(&hex::encode(&self.to_bytes()))
    }
}

impl fmt::Debug for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    pub next: Option<Cursor>,
    pub complete: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::RunId;

    #[test]
    fn cursor_round_trips_and_binds_tenant() {
        let tenant = TenantId::new();
        let run = RunId::new();
        let c = Cursor {
            tenant,
            kind: StreamKind::RunEvents,
            stream: *run.as_bytes(),
            seq: Seq(42),
        };
        let text = c.to_string();
        assert_eq!(text.len(), CURSOR_TEXT_LEN);
        assert!(text.starts_with("c1"));
        assert_eq!(Cursor::parse(&text, tenant), Ok(c));
        assert_eq!(
            Cursor::parse(&text, TenantId::new()),
            Err(CursorError::WrongTenant)
        );
        assert_eq!(
            Cursor::parse(&text[..text.len() - 1], tenant),
            Err(CursorError::Malformed)
        );
        assert_eq!(
            Cursor::parse(&text.to_uppercase(), tenant),
            Err(CursorError::Malformed)
        );
        let mut wrong_version = text.clone();
        wrong_version.replace_range(2..4, "02");
        assert_eq!(
            Cursor::parse(&wrong_version, tenant),
            Err(CursorError::UnsupportedVersion)
        );
        let mut bad_kind = text.clone();
        bad_kind.replace_range(36..38, "09");
        assert_eq!(
            Cursor::parse(&bad_kind, tenant),
            Err(CursorError::Malformed)
        );
    }

    #[test]
    fn seq_is_dense_and_saturating() {
        assert_eq!(Seq::START.next(), Seq(1));
        assert_eq!(Seq(u64::MAX).next(), Seq(u64::MAX));
        assert!(Seq(3) < Seq(4));
    }
}
