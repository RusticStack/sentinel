//! New releases of Sentinel, for administrators of the platform: which there is, when it is installed, and how far it is.

use sentinel_core::UnixMillis;
use sentinel_protocol::{error::ErrorCode, update::Version};
use sentinel_store::{
    Connection, Result as Stored, settings,
    updates::{self, Progress, Wants},
};
use serde_json::{Value, json};

use super::{
    Route, admin, err, ok,
    proof::{Final, last_step},
    store_error,
    worker_enrollment::UPGRADE_COMMAND,
};
use crate::{State, http::Request, worker_setup};

pub(super) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
) -> Option<Route> {
    Some(match (method, parts) {
        ("GET", ["api", "v1", "admin", "updates"]) => show(state, request),
        ("POST", ["api", "v1", "admin", "updates", "check"]) => check(state, request),
        ("POST", ["api", "v1", "admin", "updates", "now"]) => now(state, request),
        ("POST", ["api", "v1", "admin", "updates", "workers"]) => workers(state, request),
        _ => return None,
    })
}

fn installed() -> Result<Version, sentinel_protocol::error::ApiError> {
    worker_setup::VERSION
        .parse()
        .map_err(|_| err(ErrorCode::Internal, "this build has no version"))
}

/// What the database knows of updates, `installed` being the version that runs.
pub fn shown(c: &Connection, installed: &Version) -> Stored<Value> {
    let state = updates::state(c)?;
    let followers = updates::followers(c)?;
    let settings = settings::load(c)?.updates;
    let newest = state.found.as_ref().map(|found| {
        json!({
            "version": found.version,
            "date": found.date,
            "notes": found.notes,
            "published_ms": found.published_ms,
            "page": found.page,
            "is_newer": found.version > *installed,
            // It did not come up here, or somebody went back from it: nothing installs it unasked.
            "avoided": state.avoid() == Some(&found.version),
        })
    });
    let running = match (&state.asked, &state.status) {
        (Some(asked), _) => Some(json!({
            "version": asked.version,
            "by": asked.by,
            "since_ms": asked.at.0,
            "phase": state.answer().map_or(json!("waiting"), |status| json!(status.phase)),
        })),
        (None, Some(status)) if !status.phase.is_over() => Some(json!({
            "version": status.version,
            "by": null,
            "since_ms": status.started_ms,
            "phase": status.phase,
        })),
        _ => None,
    };
    let last = state
        .status
        .as_ref()
        .filter(|status| status.phase.is_over())
        .map(|status| {
            json!({
                "version": status.version,
                "phase": status.phase,
                "ended_ms": status.at_ms,
                "message": status.message,
            })
        });
    let workers: Vec<Value> = followers
        .iter()
        .map(|worker| {
            let behind = worker.version.as_ref().is_none_or(|v| v < installed);
            let (state, detail) = match &worker.progress {
                Some((progress, detail)) => (
                    match progress {
                        Progress::Drains => "drains",
                        Progress::Told => "updates",
                        Progress::Failed => "failed",
                        Progress::Later => "later",
                    },
                    detail.as_deref(),
                ),
                None if !behind => ("current", None),
                None if worker.version.is_none() => ("unknown", None),
                None if worker.able => ("waits", None),
                None => ("by_hand", None),
            };
            json!({
                "id": worker.worker.to_string(),
                "name": worker.name,
                "version": worker.version,
                "state": state,
                "detail": detail,
            })
        })
        .collect();
    Ok(json!({
        "installed": installed,
        "mode": settings.mode,
        "from_hour": settings.from_hour,
        "to_hour": settings.to_hour,
        "newest": newest,
        "checked_ms": state.checked.map(|at| at.0),
        "check_error": state.check_error,
        "checking": state.look,
        "running": running,
        "last": last,
        "workers": workers,
    }))
}

fn show(state: &State, request: &Request) -> Route {
    admin::platform(state, request, false)?;
    answer(state)
}

fn answer(state: &State) -> Route {
    let installed = installed()?;
    let mut shown = state
        .store
        .read(|c| shown(c, &installed))
        .map_err(store_error)?;
    let connected = state.controller.connected();
    for worker in shown["workers"].as_array_mut().into_iter().flatten() {
        let is = connected.iter().any(|id| worker["id"] == id.to_string());
        worker["connected"] = json!(is);
    }
    let machine = state.updater.as_ref();
    shown["clock"] = json!(machine.map(|machine| (machine.clock)()));
    // Without the unit of the updater, or without a signed manifest to hand to the workers, somebody does it by hand.
    shown["able"] = json!(machine.is_some_and(|machine| machine.able));
    shown["workers_follow"] = json!(machine.is_some_and(|machine| machine.signed));
    shown["command"] = json!(machine.and_then(|machine| machine.command));
    shown["workers_command"] = json!(UPGRADE_COMMAND);
    ok(shown)
}

/// What the machine of this controller has for updates.
#[derive(Clone, Copy, Debug)]
pub struct Updater {
    /// Its systemd takes requests.
    pub able: bool,
    /// What updates it by hand, where the installer put it. A container, for example, is replaced and not updated.
    pub command: Option<&'static str>,
    /// The running release came with its signed manifest, so the workers can check what they are given.
    pub signed: bool,
    /// The time there, as `14:05`.
    pub clock: fn() -> String,
}

fn check(state: &State, request: &mut Request) -> Route {
    let who = admin::platform(state, request, true)?;
    let authority = who.authority();
    state
        .store
        .writer()
        .write(move |tx| updates::look(tx, authority, UnixMillis::now()))
        .map_err(store_error)?;
    answer(state)
}

/// Asks for the newest release. What has to be typed is its version, so nobody confirms another one than they read about.
fn now(state: &State, request: &mut Request) -> Route {
    let who = admin::platform(state, request, true)?;
    let given = Final::read(request)?;
    if !state.updater.as_ref().is_some_and(|machine| machine.able) {
        let command = state.updater.as_ref().and_then(|machine| machine.command);
        return Err(err(
            ErrorCode::Conflict,
            match command {
                Some(command) => format!(
                    "this installation cannot update itself yet: run `{command}` on the controller's machine once"
                ),
                None => "this installation was not made by the installer, so it is updated where it was set up (docs/upgrades.md)".to_owned(),
            },
        ));
    }
    let found = state
        .store
        .read(updates::state)
        .map_err(store_error)?
        .found
        .ok_or_else(|| err(ErrorCode::NotFound, "no release was found yet"))?;
    let version = found.version;
    last_step(
        state,
        request,
        &who,
        given.proof.as_ref(),
        &version.to_string(),
    )?;
    let (authority, installed) = (who.authority(), installed()?);
    state
        .store
        .writer()
        .write(move |tx| {
            let who = Wants::Somebody(authority);
            updates::ask(tx, who, &version, &installed, UnixMillis::now())
        })
        .map_err(store_error)?;
    answer(state)
}

fn workers(state: &State, request: &mut Request) -> Route {
    let who = admin::platform(state, request, true)?;
    if !state.updater.as_ref().is_some_and(|machine| machine.signed) {
        return Err(err(
            ErrorCode::Conflict,
            "this build has no signed manifest, so its workers are upgraded by hand: `sudo sentinel-worker upgrade`",
        ));
    }
    let authority = who.authority();
    state
        .store
        .writer()
        .write(move |tx| updates::ask_workers(tx, authority))
        .map_err(store_error)?;
    answer(state)
}
