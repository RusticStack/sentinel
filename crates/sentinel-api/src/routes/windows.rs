//! The product key for the platform's Windows images. It goes in and never comes out: a reader sees its last group.

use sentinel_auth::secret::{wipe, wipe_string};
use sentinel_core::{UnixMillis, WorkerId};
use sentinel_protocol::{error::ErrorCode, windows::Licence};
use sentinel_store::{windows_images, windows_key};
use serde::Deserialize;
use serde_json::json;

use super::{
    Route, admin, body, err, ok, parse,
    proof::{Final, Proof, last_step},
    store_error,
};
use crate::{State, http::Request};

/// What has to be typed before the key is replaced or removed: nothing here can show the old one again.
const NAME: &str = "windows";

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
        (
            "POST",
            [
                "api",
                "v1",
                "admin",
                "windows",
                "images",
                worker,
                "activation",
            ],
        ) => activate(state, request, worker),
        _ => return None,
    })
}

fn show(state: &State, request: &Request) -> Route {
    admin::platform(state, request, false)?;
    let (key, images) = state
        .store
        .read(|c| Ok((windows_key::shown(c)?, windows_images::shown(c)?)))
        .map_err(store_error)?;
    ok(json!({
        "images": images.into_iter().map(|shown| {
            let image = shown.image;
            json!({
                "worker": shown.worker.to_string(),
                "worker_name": shown.worker_name,
                "name": image.name,
                "licence": licence(&image.licence),
                "refusal": image.refusal,
                "failed": image.failed,
                "said_ms": shown.said.0,
                "activation": shown.asked.map(|asked| json!({
                    "by": asked.by,
                    "asked_ms": asked.at.0,
                    "given": asked.given,
                })),
            })
        }).collect::<Vec<_>>(),
        "editions": windows_key::EDITIONS,
        "key": key.map(|key| json!({
            "edition": key.edition,
            "ends_in": key.tail,
            "by": key.by,
            "set_ms": key.set.0,
        })),
    }))
}

fn licence(licence: &Licence) -> serde_json::Value {
    match licence {
        Licence::Trial { ends_ms } => json!({ "state": "trial", "ends_ms": ends_ms }),
        Licence::Activated { edition, channel } => {
            json!({ "state": "activated", "edition": edition, "channel": channel })
        }
        Licence::Refused { reason } => {
            json!({
                "state": "refused",
                "reason": reason,
                "kept": licence.is_kept(),
                "service_error": licence.is_service_error(),
            })
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ActivateBody {
    proof: Option<Proof>,
    another_activation: bool,
}

/// Every one may use up an activation of the key, and none is taken back.
fn activate(state: &State, request: &mut Request, worker: &str) -> Route {
    let who = admin::platform(state, request, true)?;
    let worker: WorkerId = worker
        .parse()
        .map_err(|_| err(ErrorCode::NotFound, "no such worker"))?;
    let bytes = body(request)?;
    let given: ActivateBody = if bytes.iter().all(u8::is_ascii_whitespace) {
        ActivateBody::default()
    } else {
        parse(&bytes)?
    };
    last_step(state, request, &who, given.proof.as_ref(), NAME)?;
    let (authority, user) = (who.authority(), who.user);
    let another = given.another_activation;
    state
        .store
        .writer()
        .write(move |tx| {
            windows_images::ask(
                tx,
                authority,
                Some(user),
                worker,
                another,
                UnixMillis::now(),
            )
        })
        .map_err(store_error)?;
    show(state, request)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetBody {
    edition: String,
    key: String,
    #[serde(default)]
    proof: Option<Proof>,
}

impl Drop for SetBody {
    fn drop(&mut self) {
        wipe_string(&mut self.key);
    }
}

fn set(state: &State, request: &mut Request) -> Route {
    let who = admin::platform(state, request, true)?;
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
    last_step(state, request, &who, wanted.proof.as_ref(), NAME)?;
    let (authority, user) = (who.authority(), who.user);
    state
        .store
        .writer()
        .write(move |tx| windows_key::set(tx, authority, Some(user), &key, UnixMillis::now()))
        .map_err(store_error)?;
    show(state, request)
}

fn remove(state: &State, request: &mut Request) -> Route {
    let who = admin::platform(state, request, true)?;
    let given = Final::read(request)?;
    last_step(state, request, &who, given.proof.as_ref(), NAME)?;
    let (authority, user) = (who.authority(), who.user);
    let removed = state
        .store
        .writer()
        .write(move |tx| windows_key::remove(tx, authority, Some(user)))
        .map_err(store_error)?;
    ok(json!({ "removed": removed }))
}
