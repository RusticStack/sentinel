//! How one pull reaches a registry that Podman is not told the name of: a private image is stored under an opaque name,
//! and a registry configuration that exists for the pull alone maps that name to the address.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use toml::{Table, Value};

use crate::{Error, Result};

/// Writes the operator's registry configuration with one more entry, by which `opaque` is pulled from `repository`
/// the way the operator's own entry for that address says: over plain HTTP, through a mirror, or not at all.
pub fn write(path: &Path, opaque: &str, repository: &str) -> Result<()> {
    let user = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".config")))
        .map(|dir| dir.join("containers"));
    let text = render(
        user.as_deref(),
        Path::new("/etc/containers"),
        opaque,
        repository,
    )?;
    let _ = fs::remove_file(path);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(text.as_bytes())?;
    Ok(())
}

/// The user's file stands in for the system's, and the files beside them add to either: containers-registries.conf(5)
/// and containers-registries.conf.d(5).
fn render(user: Option<&Path>, system: &Path, opaque: &str, repository: &str) -> Result<String> {
    let dirs = [user, Some(system)];
    let main = dirs
        .into_iter()
        .flatten()
        .map(|dir| dir.join("registries.conf"))
        .find(|file| file.exists());
    let mut config = match &main {
        Some(file) => second_version(read(file)?),
        None => Table::new(),
    };
    let mut entries = registries(&config);
    for dir in dirs.into_iter().flatten() {
        let Ok(files) = fs::read_dir(dir.join("registries.conf.d")) else {
            continue;
        };
        for file in files.flatten().map(|file| file.path()) {
            if file.extension().is_some_and(|e| e == "conf") {
                entries.extend(registries(&read(&file)?));
            }
        }
    }
    let mut entry = Table::new();
    entry.insert("prefix".into(), opaque.into());
    entry.insert("location".into(), repository.into());
    let operators = entries
        .into_iter()
        .filter_map(|entry| Some((matched(&entry, repository)?, entry)))
        .max_by_key(|(length, _)| *length);
    if let Some((length, operators)) = operators {
        let rest = &repository[length..];
        let moved = |table: &Table| {
            let location = table.get("location").and_then(Value::as_str)?;
            Some(Value::from(format!("{location}{rest}")))
        };
        for (name, value) in &operators {
            match name.as_str() {
                "prefix" => {}
                "location" => {
                    if let Some(location) = moved(&operators) {
                        entry.insert(name.clone(), location);
                    }
                }
                "mirror" => {
                    let mut mirrors = value.clone();
                    for mirror in mirrors.as_array_mut().into_iter().flatten() {
                        if let Some(mirror) = mirror.as_table_mut()
                            && let Some(location) = moved(mirror)
                        {
                            mirror.insert("location".into(), location);
                        }
                    }
                    entry.insert(name.clone(), mirrors);
                }
                _ => {
                    entry.insert(name.clone(), value.clone());
                }
            }
        }
    }
    config
        .entry("registry")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(unusable)?
        .push(entry.into());
    toml::to_string(&config).map_err(|_| unusable())
}

/// Podman still reads the first version of the file, but refuses one that holds entries of both, so the lists of the
/// first become what Podman itself makes of them. Only the main file may be of the first version.
fn second_version(mut config: Table) -> Table {
    let Some(first) = config.remove("registries") else {
        return config;
    };
    let list = |name: &str| {
        let list = first.get(name).and_then(|table| table.get("registries"));
        list.and_then(Value::as_array).cloned().unwrap_or_default()
    };
    let search = list("search");
    if !search.is_empty() {
        config.insert("unqualified-search-registries".into(), search.into());
    }
    let mut entries: BTreeMap<String, Table> = BTreeMap::new();
    for (name, setting) in [("block", "blocked"), ("insecure", "insecure")] {
        for location in list(name).iter().filter_map(Value::as_str) {
            let location = location.trim_end_matches('/');
            let entry = entries.entry(location.to_owned()).or_default();
            entry.insert("location".into(), location.into());
            entry.insert(setting.into(), true.into());
        }
    }
    if !entries.is_empty() {
        let entries: Vec<Value> = entries.into_values().map(Value::from).collect();
        config.insert("registry".into(), entries.into());
    }
    config
}

fn unusable() -> Error {
    Error::Preparation("the host's registries.conf cannot be read".into())
}

fn read(file: &Path) -> Result<Table> {
    fs::read_to_string(file)?.parse().map_err(|_| unusable())
}

fn registries(config: &Table) -> Vec<Table> {
    let entries = config.get("registry").and_then(Value::as_array);
    entries
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.as_table().cloned())
        .collect()
}

/// How much of `repository` the entry's prefix covers: whole path components, or with `*.` any host below a domain.
fn matched(entry: &Table, repository: &str) -> Option<usize> {
    let prefix = [entry.get("prefix"), entry.get("location")]
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .find(|prefix| !prefix.is_empty())?;
    if let Some(domain) = prefix.strip_prefix('*') {
        let host = repository
            .split_once('/')
            .map_or(repository, |(host, _)| host);
        return host.ends_with(domain).then_some(host.len());
    }
    let rest = repository.strip_prefix(prefix)?;
    (rest.is_empty() || rest.starts_with('/')).then_some(prefix.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPAQUE: &str = "image.invalid/0011";

    fn entry(main: &str, beside: &str, repository: &str) -> (Table, Table) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("registries.conf"), main).unwrap();
        fs::create_dir(dir.path().join("registries.conf.d")).unwrap();
        fs::write(dir.path().join("registries.conf.d/50.conf"), beside).unwrap();
        let text = render(None, dir.path(), OPAQUE, repository).unwrap();
        let config: Table = text.parse().unwrap();
        let entry = registries(&config).pop().unwrap();
        (config, entry)
    }

    #[test]
    fn a_pull_follows_what_the_operator_says_about_the_registry() {
        let (config, plain) = entry(
            "unqualified-search-registries = [\"docker.io\"]\n",
            "",
            "registry.test/acme/app",
        );
        assert!(config.contains_key("unqualified-search-registries"));
        assert_eq!(plain["prefix"].as_str(), Some(OPAQUE));
        assert_eq!(plain["location"].as_str(), Some("registry.test/acme/app"));

        // The example of containers-registries.conf(5), with the more specific entry in a file beside the first.
        let (_, mirrored) = entry(
            "[[registry]]\nlocation = \"registry.test\"\ninsecure = true\n",
            "[[registry]]\nprefix = \"registry.test/acme\"\nlocation = \"internal.test/bar\"\n\
             [[registry.mirror]]\nlocation = \"mirror.test/acme-m\"\ninsecure = true\n",
            "registry.test/acme/app",
        );
        assert_eq!(mirrored["location"].as_str(), Some("internal.test/bar/app"));
        assert!(!mirrored.contains_key("insecure"));
        let mirror = &mirrored["mirror"].as_array().unwrap()[0];
        assert_eq!(mirror["location"].as_str(), Some("mirror.test/acme-m/app"));
        assert_eq!(mirror["insecure"].as_bool(), Some(true));

        let (_, insecure) = entry(
            "[[registry]]\nlocation = \"registry.test\"\ninsecure = true\n",
            "[[registry]]\nlocation = \"registry.test/acm\"\nblocked = true\n",
            "registry.test/acme/app",
        );
        assert_eq!(insecure["insecure"].as_bool(), Some(true));
        assert_eq!(
            insecure["location"].as_str(),
            Some("registry.test/acme/app")
        );
        assert!(!insecure.contains_key("blocked"));

        let (_, wild) = entry(
            "[[registry]]\nprefix = \"*.test\"\nblocked = true\n",
            "",
            "registry.test/acme/app",
        );
        assert_eq!(wild["blocked"].as_bool(), Some(true));
        assert_eq!(wild["location"].as_str(), Some("registry.test/acme/app"));
    }

    /// The first version of the file as Podman's `V1RegistriesConf.ConvertToV2` (containers/image v5.36.0) reads it.
    #[test]
    fn a_file_of_the_first_version_is_not_mixed_with_an_entry_of_the_second() {
        let first = "[registries.search]\nregistries = ['docker.io', 'other.test']\n\
                     [registries.insecure]\nregistries = ['plain.test:5000/', 'both.test']\n\
                     [registries.block]\nregistries = ['both.test']\n";
        let (config, plain) = entry(first, "", "plain.test:5000/acme/app");
        assert!(!config.contains_key("registries"), "{config}");
        assert_eq!(
            config["unqualified-search-registries"],
            Value::from(vec!["docker.io", "other.test"])
        );
        assert_eq!(registries(&config).len(), 3);
        assert_eq!(plain["insecure"].as_bool(), Some(true));
        assert_eq!(plain["location"].as_str(), Some("plain.test:5000/acme/app"));
        assert!(!plain.contains_key("blocked"));

        let (_, both) = entry(first, "", "both.test/acme/app");
        assert_eq!(both["blocked"].as_bool(), Some(true));
        assert_eq!(both["insecure"].as_bool(), Some(true));

        let (_, other) = entry(first, "", "registry.test/acme/app");
        assert!(!other.contains_key("blocked") && !other.contains_key("insecure"));
    }
}
