//! The Windows images of the workers, and their activation: an administrator asks for it, the worker gets the key once and
//! says how it went. An activation may be one of a few, so nothing here asks again.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{UnixMillis, UserId, WorkerId};
use sentinel_protocol::windows::{Image, Licence};

use crate::{
    Error, Result,
    local_auth::{Event, audit},
    registration::Authority,
    windows_key,
};

/// An activation that has not ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// None from the command line of the controller's machine.
    pub by: Option<String>,
    pub at: UnixMillis,
    /// Whether the worker has the key.
    pub given: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub worker: WorkerId,
    pub worker_name: String,
    pub image: Image,
    pub said: UnixMillis,
    pub asked: Option<Asked>,
}

fn parse(text: &str) -> Result<Image> {
    serde_json::from_str(text).map_err(|_| Error::Corrupt("windows_images.image"))
}

/// The worker has said how its image is. Once it has the key and is not at it, the activation is over, whatever came of it.
pub fn said(tx: &Transaction<'_>, worker: WorkerId, image: &Image, now: UnixMillis) -> Result<()> {
    let before: Option<String> = tx
        .prepare_cached("SELECT image FROM windows_images WHERE worker_id = ?1")?
        .query_row([worker.as_bytes()], |r| r.get(0))
        .optional()?;
    let another = before.is_some_and(|text| parse(&text).is_ok_and(|before| before.id != image.id));
    let text = serde_json::to_string(image).map_err(|_| Error::InvalidInput("windows image"))?;
    tx.execute(
        "INSERT INTO windows_images(worker_id, image, said_ms) VALUES (?1, ?2, ?3)
         ON CONFLICT(worker_id) DO UPDATE SET image = excluded.image, said_ms = excluded.said_ms",
        params![worker.as_bytes(), text, now.0],
    )?;
    if !image.activating {
        tx.execute(
            "UPDATE windows_images SET asked_ms = NULL, asked_by = NULL, given_ms = NULL
             WHERE worker_id = ?1 AND (given_ms IS NOT NULL OR ?2)",
            params![worker.as_bytes(), another],
        )?;
    }
    Ok(())
}

/// Has the image of `worker` activated with the stored key. `another` says that this may use another activation, which it
/// takes where Microsoft was asked for this image before.
pub fn ask(
    tx: &Transaction<'_>,
    authority: Authority,
    actor: Option<UserId>,
    worker: WorkerId,
    another: bool,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    let (text, exposed, open): (String, bool, bool) = tx
        .query_row(
            "SELECT i.image, w.exposed, i.asked_ms IS NOT NULL
             FROM windows_images i JOIN workers w ON w.id = i.worker_id
             WHERE i.worker_id = ?1 AND w.revoked_ms IS NULL",
            [worker.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    if exposed {
        return Err(Error::InvalidInput(
            "worker: other people can get root on its machine, so it is not given the product key",
        ));
    }
    crate::updates::not_told_yet(tx, worker)?;
    let image = parse(&text)?;
    if open || image.activating {
        return Err(Error::InvalidInput("worker: its image is being activated"));
    }
    if matches!(image.licence, Licence::Activated { .. }) {
        return Err(Error::InvalidInput(
            "worker: its image is activated already",
        ));
    }
    if matches!(image.licence, Licence::Refused { .. }) && !image.licence.is_kept() && !another {
        return Err(Error::InvalidInput(if image.licence.is_service_error() {
            "another_activation: Microsoft's service had an error when it was asked for this image, and granted no activation. This asks it again, and it may grant one now. Say so to go on"
        } else {
            "another_activation: this image was sent to Microsoft before, and this may use another activation of your key. Say so to go on"
        }));
    }
    if windows_key::row(tx)?.is_none() {
        return Err(Error::InvalidInput("key: there is none"));
    }
    tx.execute(
        "UPDATE windows_images SET asked_ms = ?2, asked_by = ?3, given_ms = NULL WHERE worker_id = ?1",
        params![worker.as_bytes(), now.0, actor.as_ref().map(UserId::as_bytes)],
    )?;
    audit(
        tx,
        Event::WindowsActivationAsked,
        actor,
        None,
        actor.is_none(),
        Some(&worker.to_string()),
    )
}

/// The workers that are to get the key, and the image it is for.
pub fn waiting(conn: &Connection) -> Result<Vec<(WorkerId, String)>> {
    conn.prepare_cached(
        "SELECT i.worker_id, i.image FROM windows_images i JOIN workers w ON w.id = i.worker_id
         WHERE i.asked_ms IS NOT NULL AND i.given_ms IS NULL AND w.revoked_ms IS NULL AND w.exposed = 0",
    )?
    .query_map([], |r| Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, String>(1)?)))?
    // A row that cannot be read keeps nobody else from the key.
    .filter_map(|row| match row {
        Ok((worker, text)) => Some(Ok((WorkerId::from_bytes(worker).ok()?, parse(&text).ok()?.id))),
        Err(error) => Some(Err(error.into())),
    })
    .collect()
}

/// Notes that `worker` is sent the key now. False when it is not to have it, or had it before.
///
/// Nor while its machine may be exchanging its program: an activation that is cut off may have used one up.
pub fn give(tx: &Transaction<'_>, worker: WorkerId, now: UnixMillis) -> Result<bool> {
    if crate::updates::is_told(tx, worker)? {
        return Ok(false);
    }
    Ok(tx.execute(
        "UPDATE windows_images SET given_ms = ?2 WHERE worker_id = ?1 AND asked_ms IS NOT NULL AND given_ms IS NULL",
        params![worker.as_bytes(), now.0],
    )? > 0)
}

/// Nothing of what [`give`] noted was sent.
pub fn not_given(tx: &Transaction<'_>, worker: WorkerId) -> Result<()> {
    tx.execute(
        "UPDATE windows_images SET given_ms = NULL WHERE worker_id = ?1",
        [worker.as_bytes()],
    )?;
    Ok(())
}

pub fn shown(conn: &Connection) -> Result<Vec<Shown>> {
    conn.prepare_cached(
        "SELECT i.worker_id, w.name, i.image, i.said_ms, i.asked_ms, u.display_name, i.given_ms IS NOT NULL
         FROM windows_images i JOIN workers w ON w.id = i.worker_id LEFT JOIN users u ON u.id = i.asked_by
         WHERE w.revoked_ms IS NULL ORDER BY w.name, w.id",
    )?
    .query_map([], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, bool>(6)?,
        ))
    })?
    .map(|row| {
        let (worker, worker_name, text, said, asked, by, given) = row?;
        Ok(Shown {
            worker: WorkerId::from_bytes(worker).map_err(|_| Error::Corrupt("worker id"))?,
            worker_name,
            image: parse(&text)?,
            said: UnixMillis(said),
            asked: asked.map(|at| Asked {
                by,
                at: UnixMillis(at),
                given,
            }),
        })
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use sentinel_auth::sealed::Key;

    use super::*;
    use crate::{Durability, METADATA_FILE, Store};

    type Write = Box<dyn FnOnce(&Transaction<'_>) -> Result<()> + Send>;

    fn image(id: &str, licence: Licence) -> Image {
        Image {
            name: "server".into(),
            id: id.into(),
            licence,
            refusal: None,
            activating: false,
            failed: None,
        }
    }

    #[test]
    fn a_worker_that_waits_for_a_key_does_not_get_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join(METADATA_FILE), Durability::Normal).unwrap();
        let master = dir.path().join("master.key");
        Key::create(&master).unwrap();
        let master = Key::load(&master).unwrap();
        let [waits, has] = [WorkerId::new(), WorkerId::new()];
        let write = |f: Write| store.writer().write(move |tx| f(tx)).unwrap();
        let put = |edition| {
            let key = windows_key::Sealed::new(&master, edition, "AAAAA-BBBBB-CCCCC-DDDDD-EEE12")
                .unwrap();
            write(Box::new(move |tx| {
                windows_key::set(tx, Authority::HostLocal, None, &key, UnixMillis(1))
            }));
        };
        let ask = |worker| {
            write(Box::new(move |tx| {
                ask(tx, Authority::HostLocal, None, worker, false, UnixMillis(8))
            }));
        };
        write(Box::new(move |tx| {
            tx.execute(
                "INSERT INTO pools(id, name, kind, created_ms) VALUES (?1, 'shared', 1, 1)",
                [[1u8; 16]],
            )?;
            for (n, worker) in [waits, has].into_iter().enumerate() {
                tx.execute(
                    "INSERT INTO workers(id, pool_id, fingerprint, name, arch, capabilities, protocol, enrolled_ms)
                     VALUES (?1, ?2, ?3, ?4, 'x86_64', 0, 4, 1)",
                    params![worker.as_bytes(), [1u8; 16], [n as u8; 32], n.to_string()],
                )?;
                said(
                    tx,
                    worker,
                    &image("a", Licence::Trial { ends_ms: 100 }),
                    UnixMillis(7),
                )?;
            }
            Ok(())
        }));
        let asked = || -> Vec<bool> {
            let shown = store.read(shown).unwrap();
            shown.iter().map(|image| image.asked.is_some()).collect()
        };

        put("ServerStandard");
        ask(waits);
        ask(has);
        write(Box::new(move |tx| give(tx, has, UnixMillis(9)).map(drop)));
        put("ServerDatacenter");
        assert_eq!(asked(), [false, true], "what a worker has goes on");
        assert_eq!(store.read(waiting).unwrap(), []);

        ask(waits);
        write(Box::new(|tx| {
            windows_key::remove(tx, Authority::HostLocal, None).map(drop)
        }));
        assert_eq!(asked(), [false, true]);
    }

    #[test]
    fn a_worker_gets_the_key_once_for_each_time_somebody_asked() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join(METADATA_FILE), Durability::Normal).unwrap();
        let worker = WorkerId::new();
        let write = |f: Write| store.writer().write(move |tx| f(tx));
        let say = |image: Image| {
            write(Box::new(move |tx| said(tx, worker, &image, UnixMillis(7)))).unwrap()
        };
        let ask_again = |another| {
            write(Box::new(move |tx| {
                ask(
                    tx,
                    Authority::HostLocal,
                    None,
                    worker,
                    another,
                    UnixMillis(8),
                )
            }))
        };
        let ask = || ask_again(false);
        let give = || {
            store
                .writer()
                .write(move |tx| give(tx, worker, UnixMillis(9)))
                .unwrap()
        };
        let waits = || store.read(waiting).unwrap();
        let asked = || store.read(shown).unwrap()[0].asked.clone();
        write(Box::new(move |tx| {
            tx.execute(
                "INSERT INTO pools(id, name, kind, created_ms) VALUES (?1, 'shared', 1, 1)",
                [[1u8; 16]],
            )?;
            tx.execute(
                "INSERT INTO workers(id, pool_id, fingerprint, name, arch, capabilities, protocol, enrolled_ms)
                 VALUES (?1, ?2, ?3, 'one', 'x86_64', 0, 4, 1)",
                params![worker.as_bytes(), [1u8; 16], [1u8; 32]],
            )?;
            Ok(())
        }))
        .unwrap();
        let trial = || image("a", Licence::Trial { ends_ms: 100 });
        let refused = || {
            image(
                "a",
                Licence::Refused {
                    reason: "blocked".into(),
                },
            )
        };

        assert!(ask().is_err(), "it has said nothing of an image");
        say(trial());
        assert!(ask().is_err(), "there is no key");
        let master = dir.path().join("master.key");
        Key::create(&master).unwrap();
        let master = Key::load(&master).unwrap();
        let key =
            windows_key::Sealed::new(&master, "ServerStandard", "AAAAA-BBBBB-CCCCC-DDDDD-EEE12")
                .unwrap();
        write(Box::new(move |tx| {
            windows_key::set(tx, Authority::HostLocal, None, &key, UnixMillis(1))
        }))
        .unwrap();

        assert_eq!(waits(), []);
        assert!(!give(), "nobody asked");
        ask().unwrap();
        assert!(ask().is_err(), "it is asked for already");
        assert_eq!(waits(), [(worker, "a".to_owned())]);
        // Said again before it has the key, the state ends nothing.
        say(trial());
        assert!(give());
        assert!(!give(), "a second time");
        assert_eq!(waits(), []);
        assert!(asked().unwrap().given);
        say(Image {
            activating: true,
            ..trial()
        });
        assert!(ask().is_err() && asked().is_some());

        say(refused());
        assert_eq!(
            (asked(), waits()),
            (None, vec![]),
            "nothing asks again by itself"
        );
        let why = ask().unwrap_err().to_string();
        assert!(why.contains("another activation of your key"), "{why}");
        assert_eq!(asked(), None);
        // Microsoft granted nothing, so nothing is said of another one; the yes is asked for all the same.
        say(image(
            "a",
            Licence::Refused {
                reason: "Error: 0x87E10BC6".into(),
            },
        ));
        let why = ask().unwrap_err().to_string();
        assert!(why.contains("granted no activation"), "{why}");
        assert!(!why.contains("another activation of your key"), "{why}");
        assert_eq!(asked(), None);
        ask_again(true).unwrap();
        assert!(give());
        // Going on with a copy uses none.
        say(image("a", Licence::kept()));
        ask().unwrap();
        // Another image is not the one somebody asked for.
        say(image("b", Licence::Trial { ends_ms: 100 }));
        assert_eq!((asked(), waits()), (None, vec![]));

        write(Box::new(move |tx| {
            tx.execute("UPDATE workers SET exposed = 1", [])?;
            Ok(())
        }))
        .unwrap();
        assert!(ask().is_err(), "others can read the memory of its machine");
        write(Box::new(move |tx| {
            tx.execute("UPDATE workers SET exposed = 0", [])?;
            Ok(())
        }))
        .unwrap();
        let licence = Licence::Activated {
            edition: "ServerStandard".into(),
            channel: "Retail".into(),
        };
        say(image("c", licence));
        assert!(ask().is_err(), "it is activated");
    }
}
