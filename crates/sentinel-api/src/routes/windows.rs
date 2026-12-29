//! The product key for the platform's Windows images. It goes in and never comes out: a reader sees its last group.

use sentinel_auth::secret::{wipe, wipe_string};
use sentinel_core::UnixMillis;
use sentinel_protocol::error::ErrorCode;
use sentinel_store::{Error as StoreError, windows_key};
use serde::Deserialize;
use serde_json::json;

use super::{Route, admin, body, err, ok, parse, store_error};
use crate::{State, auth::Via, http::Request};

pub(super) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
) -> Option<Route> {
    Some(match (method, parts) {
        ("GET", ["api", "v1", "admin", "windows"]) => show(state, request),
        ("PUT", ["api", "v1", "admin", "windows", "key"]) => set(state, request),
        ("DELETE", ["api", "v1", "admin", "windows", "key"]) => remove(state, request),
        _ => return None,
    })
}

fn show(state: &State, request: &Request) -> Route {
    admin::platform(state, request, false)?;
    let key = state.store.read(windows_key::shown).map_err(store_error)?;
    ok(json!({
        "editions": windows_key::EDITIONS,
        "key": key.map(|key| json!({
            "edition": key.edition,
            "ends_in": key.tail,
            "by": key.by,
            "set_ms": key.set.0,
        })),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetBody {
    edition: String,
    key: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    method: Option<String>,
}

impl Drop for SetBody {
    fn drop(&mut self) {
        wipe_string(&mut self.key);
        self.password.as_mut().into_iter().for_each(wipe_string);
    }
}

fn set(state: &State, request: &mut Request) -> Route {
    let who = admin::platform(state, request, true)?;
    // Only somebody signed in can prove who they are. The machine's administrator has the command line.
    if who.via != Via::Session {
        return Err(store_error(StoreError::StepUpRequired));
    }
    let mut bytes = body(request)?;
    let wanted = parse::<SetBody>(&bytes);
    wipe(&mut bytes);
    let wanted = wanted?;
    let master = state.secret_key.as_deref().ok_or_else(|| {
        err(
            ErrorCode::Forbidden,
            "this controller has no master key, so it keeps no secrets",
        )
    })?;
    // Before the proof: a code is spent by it.
    let key =
        windows_key::Sealed::new(master, &wanted.edition, &wanted.key).map_err(store_error)?;
    admin::whole_proof(
        state,
        request,
        wanted.password.as_deref(),
        wanted.code.as_deref(),
        wanted.method.as_deref(),
    )?;
    let (authority, user) = (who.authority(), who.user);
    state
        .store
        .writer()
        .write(move |tx| windows_key::set(tx, authority, Some(user), &key, UnixMillis::now()))
        .map_err(store_error)?;
    show(state, request)
}

fn remove(state: &State, request: &Request) -> Route {
    let who = admin::platform(state, request, true)?;
    let (authority, user) = (who.authority(), who.user);
    let removed = state
        .store
        .writer()
        .write(move |tx| windows_key::remove(tx, authority, Some(user)))
        .map_err(store_error)?;
    ok(json!({ "removed": removed }))
}
