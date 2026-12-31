//! The product key for the platform's Windows images. Once it is in, only its last group comes out again.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::{sealed::Key, secret::wipe_string};
use sentinel_core::{UnixMillis, UserId};
use sentinel_protocol::secrets::SecretBytes;

use crate::{
    Error, Result,
    local_auth::{Event, audit},
    registration::Authority,
};

/// What Windows calls the editions a server image can be turned into.
pub const EDITIONS: [&str; 2] = ["ServerStandard", "ServerDatacenter"];
/// Five groups of five, and what stands between them.
const KEY_BYTES: usize = 29;
const TAIL_BYTES: usize = 5;

/// The edition is part of what is sealed for: a row whose edition was changed does not open.
pub(crate) fn context(edition: &str) -> Vec<u8> {
    [b"windows-key/v1:", edition.as_bytes()].concat()
}

/// A key that may be stored, sealed before it gets to the writer.
pub struct Sealed {
    edition: &'static str,
    sealed: Vec<u8>,
    tail: String,
}

impl Sealed {
    /// `text` as it is printed, in either case, with blanks around it.
    pub fn new(key: &Key, edition: &str, text: &str) -> Result<Self> {
        let edition =
            EDITIONS
                .into_iter()
                .find(|known| *known == edition)
                .ok_or(Error::InvalidInput(
                    "edition: it is ServerStandard or ServerDatacenter",
                ))?;
        let mut plain = text.trim().to_ascii_uppercase();
        let shaped = plain.len() == KEY_BYTES
            && plain
                .split('-')
                .all(|group| group.len() == 5 && group.bytes().all(|b| b.is_ascii_alphanumeric()));
        let made = shaped.then(|| Self {
            edition,
            sealed: key.seal(&context(edition), plain.as_bytes()),
            tail: plain[KEY_BYTES - TAIL_BYTES..].to_owned(),
        });
        wipe_string(&mut plain);
        made.ok_or(Error::InvalidInput(
            "key: it has five groups of five letters and digits",
        ))
    }
}

/// What may be shown of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub edition: String,
    pub tail: String,
    /// None from the command line of the controller's machine.
    pub by: Option<String>,
    pub set: UnixMillis,
}

pub fn shown(conn: &Connection) -> Result<Option<Shown>> {
    Ok(conn
        .prepare_cached(
            "SELECT k.edition, k.tail, u.display_name, k.set_ms
             FROM windows_key k LEFT JOIN users u ON u.id = k.set_by WHERE k.id = 1",
        )?
        .query_row([], |r| {
            Ok(Shown {
                edition: r.get(0)?,
                tail: r.get(1)?,
                by: r.get(2)?,
                set: UnixMillis(r.get(3)?),
            })
        })
        .optional()?)
}

pub fn set(
    tx: &Transaction<'_>,
    authority: Authority,
    actor: Option<UserId>,
    key: &Sealed,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    tx.execute(
        "INSERT INTO windows_key(id, edition, sealed, tail, set_by, set_ms) VALUES (1, ?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET edition = excluded.edition, sealed = excluded.sealed,
             tail = excluded.tail, set_by = excluded.set_by, set_ms = excluded.set_ms",
        params![
            key.edition,
            key.sealed,
            key.tail,
            actor.as_ref().map(UserId::as_bytes),
            now.0
        ],
    )?;
    withdraw(tx)?;
    audit(
        tx,
        Event::WindowsKeySet,
        actor,
        None,
        actor.is_none(),
        Some(key.edition),
    )
}

/// Whoever asked for an activation meant the key of then, and a worker may come for it days later.
fn withdraw(tx: &Transaction<'_>) -> Result<()> {
    tx.execute(
        "UPDATE windows_images SET asked_ms = NULL, asked_by = NULL WHERE asked_ms IS NOT NULL AND given_ms IS NULL",
        [],
    )?;
    Ok(())
}

/// False when there was none.
pub fn remove(tx: &Transaction<'_>, authority: Authority, actor: Option<UserId>) -> Result<bool> {
    authority.require_platform(tx)?;
    let gone = tx.execute("DELETE FROM windows_key", [])? > 0;
    if gone {
        withdraw(tx)?;
        audit(
            tx,
            Event::WindowsKeyRemoved,
            actor,
            None,
            actor.is_none(),
            None,
        )?;
    }
    Ok(gone)
}

/// The edition and the key itself, for the worker that activates an image.
pub fn open(conn: &Connection, key: &Key) -> Result<Option<(String, SecretBytes)>> {
    let Some((edition, sealed)) = row(conn)? else {
        return Ok(None);
    };
    let plain = key
        .open(&context(&edition), &sealed)
        .map_err(|_| Error::Corrupt("windows_key.sealed"))?;
    Ok(Some((edition, SecretBytes::copy_from(&plain))))
}

/// The edition and the sealed key.
pub(crate) fn row(conn: &Connection) -> Result<Option<(String, Vec<u8>)>> {
    Ok(conn
        .prepare_cached("SELECT edition, sealed FROM windows_key WHERE id = 1")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use sentinel_auth::sealed::KeyBackup;

    use super::*;
    use crate::{Durability, METADATA_FILE, Store, reseal};

    const KEY: &str = "AAAAA-BBBBB-CCCCC-DDDDD-EEE12";

    fn master(dir: &tempfile::TempDir, name: &str) -> Key {
        let path = dir.path().join(name);
        Key::create(&path).unwrap();
        Key::load(&path).unwrap()
    }

    #[test]
    fn a_key_is_judged_by_its_shape_and_its_edition() {
        let dir = tempfile::tempdir().unwrap();
        let key = master(&dir, "master.key");
        for text in [
            "",
            "AAAAA-BBBBB-CCCCC-DDDDD",
            "AAAAA-BBBBB-CCCCC-DDDDD-EEE1",
            "AAAAABBBBB-CCCCC-DDDDD-EEE12-",
            "AAAAA-BBBBB-CCCCC-DDDDD-EEE1\"",
            "AAAAA-BBBBB-CCCCC-DDDDD-EEEé",
        ] {
            assert!(Sealed::new(&key, "ServerStandard", text).is_err(), "{text}");
        }
        assert!(Sealed::new(&key, "Professional", KEY).is_err());
        let typed =
            Sealed::new(&key, "ServerStandard", " aaaaa-bbbbb-ccccc-ddddd-eee12\n").unwrap();
        assert_eq!(typed.tail, "EEE12");
    }

    #[test]
    fn a_key_is_replaced_resealed_and_removed_and_no_record_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join(METADATA_FILE), Durability::Normal).unwrap();
        let old = master(&dir, "master.key");
        let put = |edition: &str, text: &str| {
            let sealed = Sealed::new(&old, edition, text).unwrap();
            store
                .writer()
                .write(move |tx| set(tx, Authority::HostLocal, None, &sealed, UnixMillis(5)))
                .unwrap();
        };
        assert_eq!(store.read(shown).unwrap(), None);
        assert!(!store.read(reseal::sealed_rows_exist).unwrap());
        put("ServerStandard", "11111-22222-33333-44444-55555");
        put("ServerDatacenter", KEY);
        let expected = Shown {
            edition: "ServerDatacenter".into(),
            tail: "EEE12".into(),
            by: None,
            set: UnixMillis(5),
        };
        assert_eq!(store.read(shown).unwrap(), Some(expected));
        assert!(store.read(reseal::sealed_rows_exist).unwrap());
        store.read(|c| reseal::verify_key(c, &old)).unwrap();
        let other = master(&dir, "other.key");
        assert!(store.read(|c| reseal::verify_key(c, &other)).is_err());

        let path = dir.path().join("master.key");
        let backup = KeyBackup::create(&dir.path().join("backup.key")).unwrap();
        Key::rotate(&path, backup).unwrap();
        let rotated = Arc::new(Key::load(&path).unwrap());
        assert_eq!(store.read(|c| reseal::stale(c, &rotated)).unwrap(), 1);
        assert_eq!(store.read(reseal::key_ids).unwrap(), [1].into());
        reseal::reseal_all(&store, Arc::clone(&rotated)).unwrap();
        assert_eq!(store.read(|c| reseal::stale(c, &rotated)).unwrap(), 0);
        let (edition, sealed) = store.read(row).unwrap().unwrap();
        assert_eq!(
            rotated.open(&context(&edition), &sealed).unwrap(),
            KEY.as_bytes()
        );

        let gone = || {
            store
                .writer()
                .write(|tx| remove(tx, Authority::HostLocal, None))
                .unwrap()
        };
        assert!(gone());
        assert!(!gone());
        assert_eq!(store.read(shown).unwrap(), None);
        let audited = store
            .read(|c| crate::local_auth::recent_audit(c, 10))
            .unwrap();
        assert_eq!(audited.len(), 3, "{audited:?}");
        assert!(!format!("{audited:?}").contains("BBBBB"));
    }
}
