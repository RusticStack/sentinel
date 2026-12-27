//! The key that seals secrets, source credentials and the GitHub App: `master.key` in the data directory.

use std::{fs, io, path::Path};

use sentinel_auth::sealed::{Key, SealError};
use sentinel_store::{MASTER_KEY_FILE, Store, reseal};

/// Reads the key file, when there is one.
pub fn load(data_dir: &Path) -> Result<Option<Key>, String> {
    let path = data_dir.join(MASTER_KEY_FILE);
    if matches!(fs::symlink_metadata(&path), Err(error) if error.kind() == io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    Key::load(&path).map(Some).map_err(|error| {
        let reason = match error {
            SealError::Key(reason) => reason,
            SealError::Unsealable => "invalid key file",
        };
        format!("cannot load {}: {reason}", path.display())
    })
}

/// The key of this data directory, proven against what the database holds. A deployment without one gets one, unless
/// something is sealed already: then the right file is lost, and a new key would only hide that.
pub fn open(data_dir: &Path, store: &Store) -> Result<Key, String> {
    let path = data_dir.join(MASTER_KEY_FILE);
    let Some(key) = load(data_dir)? else {
        let sealed = store
            .read(reseal::sealed_rows_exist)
            .map_err(|error| format!("cannot inspect sealed values: {error}"))?;
        if sealed {
            return Err(format!(
                "{} is missing, but the database holds sealed secrets, second factors or source credentials; restore the key file that matches this database",
                path.display()
            ));
        }
        Key::create(&path)
            .map_err(|error| format!("cannot create {}: {error:?}", path.display()))?;
        return load(data_dir)?.ok_or_else(|| format!("{} disappeared", path.display()));
    };
    store
        .read(|conn| reseal::verify_key(conn, &key))
        .map_err(|_| {
            format!(
                "{} does not open the sealed values in this database; restore the key file that matches this database snapshot",
                path.display()
            )
        })?;
    Ok(key)
}
