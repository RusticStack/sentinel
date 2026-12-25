//! The step-up an administrative consent needs, taken on the consent page itself: those pages have no
//! script to call the step-up route with.

use sentinel_core::auth::Scopes;
use sentinel_store::{mfa, oauth::PROVED_SCOPES};

use super::Form;
use crate::{State, auth::Identity, http::Request, routes};

const FIELD: &str = "proof";
const MAX_PROOF_BYTES: usize = 1024;

pub(super) const NEEDED: &str =
    "Administrative access needs proof that it is you: enter it below and approve again.";

fn needed(who: &Identity, scopes: Scopes) -> bool {
    !who.stepped_up && !scopes.intersect(PROVED_SCOPES).is_empty()
}

pub(super) fn field_into(
    state: &State,
    who: &Identity,
    scopes: Scopes,
    out: &mut String,
) -> Result<(), sentinel_store::Error> {
    if !needed(who, scopes) {
        return Ok(());
    }
    out.push_str(if state.store.read(|c| mfa::enrolled(c, who.user))? {
        "<label>Authenticator or recovery code, for administrative access \
         <input name=\"proof\" type=\"password\" autocomplete=\"one-time-code\"></label>\n"
    } else {
        "<label>Your password, for administrative access \
         <input name=\"proof\" type=\"password\" autocomplete=\"current-password\"></label>\n"
    });
    Ok(())
}

/// Steps the session up with the proof the form carries. A form without one passes: the store then
/// refuses the approval if the scopes need it.
pub(super) fn present(
    state: &State,
    request: &Request,
    form: &Form,
    who: &Identity,
    scopes: Scopes,
) -> Result<(), &'static str> {
    if !needed(who, scopes) {
        return Ok(());
    }
    let Some(text) = form
        .get(FIELD)
        .filter(|p| !p.is_empty() && p.len() <= MAX_PROOF_BYTES)
    else {
        return Ok(());
    };
    let enrolled = state
        .store
        .read(|c| mfa::enrolled(c, who.user))
        .map_err(|_| "Sentinel is busy. Try again in a moment.")?;
    let proof = if !enrolled {
        mfa::Proof::Password(text.as_bytes())
    } else if text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit()) {
        mfa::Proof::Totp(text)
    } else {
        mfa::Proof::Recovery(text)
    };
    match routes::prove(state, request, proof) {
        Ok(true) => Ok(()),
        Ok(false) => Err("That proof was not accepted. Nothing was approved."),
        Err(_) => Err("Your proof could not be checked. Nothing was approved."),
    }
}
