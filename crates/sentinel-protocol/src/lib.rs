pub mod agent;
#[cfg(feature = "archive")]
pub mod archive;
pub mod binary;
pub mod bytes;
pub mod cache;
pub mod cursor;
pub mod diagnostics;
pub mod error;
pub mod handoff;
pub mod idempotency;
pub mod intake;
pub mod limits;
pub mod logs;
pub mod mcp;
pub mod microvm;
pub mod negotiate;
pub mod oauth;
pub mod patterns;
pub mod redact;
pub mod secrets;
pub mod source;
pub mod step_summary;
pub mod summary;
pub mod update;
pub mod windows;

pub use cache::{Class, Trust};
pub use cursor::{Cursor, CursorError, Page, Seq, StreamKind};
pub use error::{ApiError, ERROR_SCHEMA, ErrorCode, ErrorSchema};
pub use idempotency::{Decision, Fingerprint, IdempotencyKey, KeyError, Stored};
pub use negotiate::{
    Arch, Availability, Capabilities, Hello, MAX_PROFILE_LABELS, Negotiated, Profile,
    ProtocolVersion, Rejected, SUPPORTED_MAX, SUPPORTED_MIN, negotiate,
};

impl From<CursorError> for ApiError {
    fn from(e: CursorError) -> Self {
        // Wrong tenant is reported as malformed: never confirm another tenant's cursor exists.
        let _ = e;
        ApiError::new(
            ErrorCode::InvalidCursor,
            "cursor is invalid for this stream",
        )
    }
}

impl From<KeyError> for ApiError {
    fn from(e: KeyError) -> Self {
        ApiError::new(
            ErrorCode::InvalidRequest,
            "Idempotency-Key must be 1 to 64 printable ASCII bytes without spaces",
        )
        .with_detail(
            "reason",
            match e {
                KeyError::Empty => "empty",
                KeyError::TooLong => "too_long",
                KeyError::InvalidByte => "invalid_byte",
            },
        )
    }
}

impl From<Rejected> for ApiError {
    fn from(r: Rejected) -> Self {
        let base = ApiError::new(ErrorCode::UnsupportedVersion, "worker session rejected");
        match r {
            Rejected::UnsupportedVersion {
                supported_min,
                supported_max,
                upgrade_worker,
            } => base
                .with_detail("supported_min", supported_min.0)
                .with_detail("supported_max", supported_max.0)
                .with_detail("upgrade_worker", upgrade_worker),
            Rejected::MissingCapabilities { missing } => base.with_detail("missing", missing.0),
            Rejected::InvalidRange => ApiError::new(
                ErrorCode::InvalidRequest,
                "protocol_min must not exceed protocol_max",
            ),
        }
    }
}
