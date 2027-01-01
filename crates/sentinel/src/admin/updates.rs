//! New releases of Sentinel, from the controller's machine.

use sentinel_core::UnixMillis;
use sentinel_store::{
    Error as StoreError,
    registration::Authority,
    settings,
    updates::{self, Wants},
};
use serde_json::json;

use super::{Error, Host, fail, note, out};
use crate::{
    cli::{UpdatesCommand, UpdatesMode},
    service::installed,
};

pub fn updates(host: &Host, command: &UpdatesCommand, now: UnixMillis) -> Result<(), Error> {
    let failed = |error| match error {
        StoreError::InvalidInput(what) => fail(what),
        other => fail(format!("cannot do that: {other}")),
    };
    match command {
        UpdatesCommand::Show => {
            let shown = host
                .store
                .read(|c| sentinel_api::updates_shown(c, &installed()))
                .map_err(failed)?;
            out!(host, "{shown:#}");
        }
        UpdatesCommand::Mode { mode, hours } => {
            let mode = match mode {
                UpdatesMode::Off => "off",
                UpdatesMode::Tell => "tell",
                UpdatesMode::Auto => "auto",
            };
            let mut patch = json!({ "mode": mode });
            if let Some(hours) = hours {
                let (from, to) = hours
                    .split_once('-')
                    .and_then(|(from, to)| Some((from.parse().ok()?, to.parse().ok()?)))
                    .filter(|hours: &(u8, u8)| hours.0 < 24 && hours.1 < 24)
                    .ok_or_else(|| fail("--hours looks like 2-5, with hours from 0 to 23"))?;
                patch["from_hour"] = json!(from);
                patch["to_hour"] = json!(to);
            }
            settings::change(
                &host.store,
                Authority::HostLocal,
                json!({ "updates": patch }),
                now,
            )
            .map_err(failed)?;
            note!(host, "updates: {mode}");
        }
        UpdatesCommand::Check => {
            host.store
                .writer()
                .write(move |tx| updates::look(tx, Authority::HostLocal, now))
                .map_err(failed)?;
            note!(
                host,
                "asked for; `sentinel admin updates show` says what was found"
            );
        }
        UpdatesCommand::Now => {
            let state = host.store.read(updates::state).map_err(failed)?;
            let found = state
                .found
                .ok_or_else(|| fail("no release was found yet"))?;
            let version = found.version.clone();
            host.store
                .writer()
                .write(move |tx| {
                    let who = Wants::Somebody(Authority::HostLocal);
                    updates::ask(tx, who, &version, &installed(), now)
                })
                .map_err(failed)?;
            note!(
                host,
                "asked for {}; `sentinel admin updates show` says how it goes",
                found.version
            );
        }
        UpdatesCommand::Workers => {
            host.store
                .writer()
                .write(|tx| updates::ask_workers(tx, Authority::HostLocal))
                .map_err(failed)?;
            note!(
                host,
                "the workers follow one after another; `sentinel admin updates show` says how far they are"
            );
        }
    }
    Ok(())
}
