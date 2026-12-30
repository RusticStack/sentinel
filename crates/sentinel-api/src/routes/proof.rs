//! The last step before something that cannot be taken back: its name, and the whole proof of who asks, every time.

use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{Error as StoreError, mfa};
use serde::Deserialize;

use super::{account, admin, body, err, parse, store_error};
use crate::{
    State,
    auth::{Identity, Via},
    http::Request,
};

/// The `proof` of a request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proof {
    /// The name of what is deleted, as somebody typed it.
    confirm: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    code: Option<String>,
    /// `totp` unless stated, or `recovery`.
    #[serde(default)]
    method: Option<String>,
}

/// The body of a request that needs nothing but the proof. A bearer token is sent on without one, to be refused for what it is.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Final {
    pub(crate) proof: Option<Proof>,
    /// Of an administrator of the platform who acts in an organization of others.
    pub(crate) reason: Option<String>,
}

impl Final {
    pub(crate) fn read(request: &mut Request) -> Result<Self, ApiError> {
        let bytes = body(request)?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            Ok(Self::default())
        } else {
            parse(&bytes)
        }
    }
}

/// Judges the last step. The caller has judged before that `who` may do it at all: a code is spent here, and a stranger learns
/// nothing from what is wrong.
pub(crate) fn last_step(
    state: &State,
    request: &Request,
    who: &Identity,
    proof: Option<&Proof>,
    name: &str,
) -> Result<(), ApiError> {
    // Only somebody signed in can prove who they are. The machine's administrator has the command line.
    if who.via != Via::Session {
        return Err(store_error(StoreError::StepUpRequired));
    }
    let Some(given) = proof else {
        return Err(err(
            ErrorCode::InvalidRequest,
            "proof: this cannot be taken back, so it needs the name and the password or a code",
        )
        .with_detail("field", "proof"));
    };
    if given.confirm != name {
        return Err(err(
            ErrorCode::InvalidRequest,
            "confirm must be the name of what this is about",
        )
        .with_detail("field", "confirm"));
    }
    let sized = |text: &Option<String>| text.as_ref().is_none_or(|t| (1..=1024).contains(&t.len()));
    if !sized(&given.password) || !sized(&given.code) {
        return Err(err(ErrorCode::InvalidRequest, "invalid proof"));
    }
    let code = match (given.code.as_deref(), given.method.as_deref()) {
        (None, _) => None,
        (Some(code), None | Some("totp")) => Some(mfa::Proof::Totp(code)),
        (Some(code), Some("recovery")) => Some(mfa::Proof::Recovery(code)),
        _ => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "method must be totp or recovery",
            ));
        }
    };
    account::admit(state, request)?;
    let password = given.password.as_deref().map(str::as_bytes);
    let Some(refused) = admin::prove_again(state, request, password, code)? else {
        crate::oauth::login_succeeded(state, request);
        return Ok(());
    };
    let (reason, message) = match refused {
        mfa::Refused::Password => ("wrong_password", "that password was not accepted"),
        mfa::Refused::Code => ("wrong_code", "that code was not accepted"),
    };
    Err(err(ErrorCode::Forbidden, message).with_detail("reason", reason))
}
