//! Trust in registries of a test that serve plain HTTP on the loopback interface.

use std::{fs, path::PathBuf};

/// The host's own `registries.conf` is what a pull reads (the pull command
/// strips an ambient `CONTAINERS_REGISTRIES_CONF`, so a host's environment cannot decide which
/// registries are trusted), and the loopback fixture serves plain HTTP. This drop-in states that
/// trust for a test's ephemeral ports and removes itself afterwards, so an operator's own
/// configuration is never rewritten.
pub struct InsecureLoopback {
    file: PathBuf,
}

impl InsecureLoopback {
    pub fn new(ports: &[u16]) -> InsecureLoopback {
        let dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap()).join(".config"))
            .join("containers/registries.conf.d");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(format!(
            "99-sentinel-test-insecure-{}.conf",
            std::process::id()
        ));
        let mut body = String::from("unqualified-search-registries = []\n");
        for port in ports {
            body.push_str(&format!(
                "[[registry]]\nlocation = \"127.0.0.1:{port}\"\ninsecure = true\n"
            ));
        }
        fs::write(&file, body).unwrap();
        InsecureLoopback { file }
    }
}

impl Drop for InsecureLoopback {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.file);
    }
}
