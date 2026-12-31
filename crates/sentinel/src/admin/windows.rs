//! The product key for the platform's Windows images, from the controller's machine.

use sentinel_core::UnixMillis;
use sentinel_store::{registration::Authority, windows_images, windows_key};
use serde_json::json;

use super::{Error, Host, fail, note, out};
use crate::cli::{WindowsArgs, WindowsCommand, WindowsEdition};

/// The key and the end of its line.
pub const MAX_INPUT_BYTES: u64 = 64;

pub fn windows(host: &Host, args: &WindowsArgs, now: UnixMillis) -> Result<(), Error> {
    let failed = |error| fail(format!("cannot do that: {error}"));
    match &args.command {
        WindowsCommand::Show => {
            let key = host.store.read(windows_key::shown).map_err(failed)?;
            let key = key.map(|key| {
                json!({
                    "edition": key.edition,
                    "ends_in": key.tail,
                    "by": key.by,
                    "set_ms": key.set.0,
                })
            });
            let images = host.store.read(windows_images::shown).map_err(failed)?;
            let images: Vec<_> = images
                .into_iter()
                .map(|shown| {
                    json!({
                        "worker": shown.worker.to_string(),
                        "worker_name": shown.worker_name,
                        "image": shown.image,
                        "said_ms": shown.said.0,
                        "asked_ms": shown.asked.map(|asked| asked.at.0),
                    })
                })
                .collect();
            out!(host, "{}", json!({ "key": key, "images": images }));
            Ok(())
        }
        WindowsCommand::Activate {
            worker,
            another_activation,
        } => {
            let (worker, another) = (*worker, *another_activation);
            host.store
                .writer()
                .write(move |tx| {
                    windows_images::ask(tx, Authority::HostLocal, None, worker, another, now)
                })
                .map_err(failed)?;
            note!(
                host,
                "asked for; `sentinel admin windows show` says how it went"
            );
            Ok(())
        }
        WindowsCommand::SetKey { edition } => {
            let edition = match edition {
                WindowsEdition::Standard => "ServerStandard",
                WindowsEdition::Datacenter => "ServerDatacenter",
            };
            let text = str::from_utf8(&host.input)
                .map_err(|_| fail("standard input does not hold a product key"))?;
            let key = windows_key::Sealed::new(&*host.key()?, edition, text).map_err(failed)?;
            host.store
                .writer()
                .write(move |tx| windows_key::set(tx, Authority::HostLocal, None, &key, now))
                .map_err(failed)?;
            note!(
                host,
                "the key is stored; nothing shows more of it than its last group"
            );
            Ok(())
        }
        WindowsCommand::RemoveKey => {
            let removed = host
                .store
                .writer()
                .write(|tx| windows_key::remove(tx, Authority::HostLocal, None))
                .map_err(failed)?;
            note!(
                host,
                "{}",
                if removed {
                    "the key is gone"
                } else {
                    "there was no key"
                }
            );
            Ok(())
        }
    }
}
