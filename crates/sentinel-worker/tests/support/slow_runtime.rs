//! An OCI runtime that made a container and does not say so for a while: whoever ends Podman meanwhile ends it before it has
//! noted that the container exists.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sentinel_worker::podman;

/// Has Podman use it from now on. The file that is returned appears once a container was made.
///
/// # Safety
///
/// It sets an environment variable: no other thread of the process may run yet.
pub unsafe fn install(dir: &Path) -> PathBuf {
    let info = podman::command()
        .args([
            "info",
            "--format",
            "{{.Host.CgroupManager}} {{.Host.OCIRuntime.Path}}",
        ])
        .output()
        .unwrap();
    let info = String::from_utf8(info.stdout).unwrap();
    // The manager too: the suite may have named it in the file that this one replaces.
    let (manager, runtime) = info.trim().split_once(' ').unwrap();
    let (slow, made) = (dir.join("slow-runtime"), dir.join("made"));
    let script = format!(
        "#!/bin/sh\n{} \"$@\" || exit\nfor arg; do\n  if [ \"$arg\" = create ]; then : >{made:?}; sleep 3; fi\ndone\n",
        runtime
    );
    fs::write(&slow, script).unwrap();
    fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
    let conf = dir.join("slow-runtime.conf");
    let text = format!(
        "[engine]\ncgroup_manager = {manager:?}\nruntime = \"slow\"\n[engine.runtimes]\nslow = [{slow:?}]\n"
    );
    fs::write(&conf, text).unwrap();
    // SAFETY: the caller's promise.
    unsafe { std::env::set_var("CONTAINERS_CONF_OVERRIDE", &conf) };
    made
}

pub fn wait_for(made: &Path) {
    let until = Instant::now() + Duration::from_secs(60);
    while !made.exists() {
        assert!(Instant::now() < until, "no container was made");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The processes that have `part` in the paths of their mounts, once none is left or after ten seconds.
pub fn left(part: &str) -> Vec<String> {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let left: Vec<String> = fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|pid| pid.bytes().all(|byte| byte.is_ascii_digit()))
            .filter(|pid| {
                fs::read_to_string(format!("/proc/{pid}/mountinfo"))
                    .is_ok_and(|mounts| mounts.contains(part))
            })
            .map(|pid| {
                let line = fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                format!("{pid} {}", line.replace('\0', " "))
            })
            .collect();
        if left.is_empty() || Instant::now() >= until {
            return left;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
