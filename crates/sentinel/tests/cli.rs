use std::process::{Command, Output};

fn invoke(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(args)
        .output()
        .expect("run sentinel")
}

#[test]
fn help_and_version_are_available_without_side_effects() {
    for args in [
        vec!["--help"],
        vec!["server", "--help"],
        vec!["worker", "--help"],
    ] {
        let output = invoke(&args);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert!(String::from_utf8_lossy(&output.stdout).contains("Usage:"));
    }
    for args in [
        vec!["--version"],
        vec!["server", "--version"],
        vec!["worker", "--version"],
    ] {
        let output = invoke(&args);
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains(env!("CARGO_PKG_VERSION")));
    }
}

#[test]
fn auth_login_help_names_the_credential_store_setting_and_its_values() {
    let output = invoke(&["auth", "login", "--help"]);
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("SENTINEL_CREDENTIAL_STORE"), "{help}");
    assert!(
        help.contains("\"file\"") && help.contains("\"os\""),
        "{help}"
    );
    assert!(help.contains("not a force"), "{help}");
}

#[test]
fn missing_or_invalid_commands_are_usage_errors() {
    for args in [
        vec![],
        vec!["unknown"],
        vec!["server", "--unknown"],
        vec!["worker", "--data-dir"],
    ] {
        let output = invoke(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(!output.stderr.is_empty());
    }
}

fn fixture(rel: &str) -> String {
    format!(
        "{}/../../fixtures/pipelines/{rel}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn pipeline_validate_reports_path_and_exit_code() {
    let ok = invoke(&["pipeline", "validate", &fixture("valid/full.yml")]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(ok.stdout.is_empty(), "validate prints nothing on success");

    let bad = invoke(&["pipeline", "validate", &fixture("invalid/cycle.yml")]);
    assert_eq!(bad.status.code(), Some(1));
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(err.contains("cycle.yml"), "{err}");
    assert!(err.contains("dependency cycle through a -> b"), "{err}");
    assert!(bad.stdout.is_empty());

    let missing = invoke(&["pipeline", "validate", "does/not/exist.yml"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("cannot read"));
}

/// A character device reports length 0, so only a bound on the read stops `/dev/zero`.
#[cfg(unix)]
#[test]
fn pipeline_validate_bounds_the_read_of_an_endless_device() {
    use std::time::{Duration, Instant};
    let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(["pipeline", "validate", "--json", "/dev/zero"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("pipeline validate /dev/zero did not stop");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let document: serde_json::Value = serde_json::from_slice(output.stderr.trim_ascii()).unwrap();
    assert_eq!(document["code"], "invalid_pipeline", "{document}");
}

#[test]
fn a_closed_stdout_ends_the_command_quietly_with_exit_zero() {
    let file = fixture("valid/full.yml");
    for args in [
        vec!["pipeline", "explain", file.as_str()],
        vec!["pipeline", "explain", "--json", file.as_str()],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args(&args)
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {stderr}");
        assert!(stderr.is_empty(), "{args:?}: {stderr}");
    }
}

#[test]
fn pipeline_explain_lists_requirements_and_unresolved_inputs() {
    let text = invoke(&["pipeline", "explain", &fixture("valid/conditions.yml")]);
    assert!(text.status.success());
    let out = String::from_utf8_lossy(&text.stdout);
    assert!(out.contains("job test"), "{out}");
    assert!(out.contains("job report"), "{out}");
    assert!(out.contains("needs: test"), "{out}");
    assert!(out.contains("unpinned: resolved at first pull"), "{out}");
    assert!(out.contains("resolved by worker"), "{out}");
    assert!(out.contains("unresolved until runtime:"), "{out}");
    assert!(out.contains("jobs.report.cache.deps.key"), "{out}");

    let json = invoke(&["pipeline", "explain", "--json", &fixture("valid/full.yml")]);
    assert!(json.status.success());
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(v["schema"], "sentinel.explain/1");
    assert_eq!(v["jobs"][0]["name"], "test");
    assert_eq!(v["jobs"][1]["needs"][0], "test");
    assert_eq!(v["jobs"][0]["caches"][0]["key_known"], false);
    assert_eq!(v["requires"]["repository_read"], true);
    assert_eq!(v["requires"]["artifacts"][0], "release");
    assert!(v["digest"].as_str().unwrap().len() == 32);
}

#[test]
fn unavailable_roles_fail_explicitly() {
    for (role, enabled) in [
        ("server", cfg!(feature = "server")),
        ("worker", cfg!(feature = "worker")),
    ] {
        if !enabled {
            let output = invoke(&[role, "--check"]);
            assert_eq!(output.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&output.stderr).contains("unavailable in this build"));
        }
    }
}

#[cfg(all(target_os = "linux", any(feature = "server", feature = "worker")))]
mod linux {
    use super::*;
    use std::{
        fs,
        io::{BufRead, BufReader},
        process::{Child, Stdio},
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };
    use tempfile::tempdir;

    /// What the configuration of a role cannot do without.
    fn needed(role: &str) -> String {
        if role == "server" {
            return String::new();
        }
        format!(
            "controller = '127.0.0.1:7443'\ncontroller_fingerprint = '{}'\n",
            "ab".repeat(32)
        )
    }

    fn roles() -> Vec<&'static str> {
        [
            ("server", cfg!(feature = "server")),
            ("worker", cfg!(feature = "worker")),
        ]
        .into_iter()
        .filter_map(|(role, enabled)| enabled.then_some(role))
        .collect()
    }

    #[test]
    fn configuration_precedence_and_check_have_no_writes() {
        let temp = tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let from_file = temp.path().join("from-file");
        let from_flag = temp.path().join("from-flag");
        for role in roles() {
            fs::write(&file, needed(role)).unwrap();
            let output = invoke(&[role, "--config", file.to_str().unwrap(), "--check"]);
            assert!(output.status.success());
            let default = if role == "server" {
                "/var/lib/sentinel"
            } else {
                "/var/lib/sentinel-worker"
            };
            assert!(String::from_utf8_lossy(&output.stdout).contains(default));
            let text = format!("data_dir = '{}'\n{}", from_file.display(), needed(role));
            fs::write(&file, text).unwrap();
            let output = invoke(&[role, "--config", file.to_str().unwrap(), "--check"]);
            assert!(output.status.success());
            assert!(String::from_utf8_lossy(&output.stdout).contains(from_file.to_str().unwrap()));
            let output = invoke(&[
                role,
                "--config",
                file.to_str().unwrap(),
                "--data-dir",
                from_flag.to_str().unwrap(),
                "--check",
            ]);
            assert!(output.status.success());
            assert!(String::from_utf8_lossy(&output.stdout).contains(from_flag.to_str().unwrap()));
        }
        assert!(!from_file.exists());
        assert!(!from_flag.exists());
    }

    #[cfg(feature = "server")]
    #[test]
    fn a_server_file_that_would_stop_the_start_fails_check_and_never_touches_the_database() {
        let temp = tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let data = temp.path().join("data");
        fs::create_dir(&data).unwrap();
        let config = format!(
            "data_dir = '{}'\nlisten = '127.0.0.1:0'\napi_listen = '127.0.0.1:0'\n",
            data.display()
        );
        let absent = temp.path().join("absent");
        let refused = |body: &str, path: Option<&str>, expected: &str| {
            fs::write(&file, format!("{config}{body}")).unwrap();
            for check in [&["--check"][..], &[]] {
                let mut command = Command::new(env!("CARGO_BIN_EXE_sentinel"));
                command
                    .args(["server", "--config", file.to_str().unwrap()])
                    .args(check);
                if let Some(path) = path {
                    command.env("PATH", path);
                }
                let output = command.output().unwrap();
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(output.status.code(), Some(2), "{check:?} {stderr}");
                assert!(stderr.contains(expected), "{check:?} {stderr}");
                assert!(!data.join("metadata.sqlite").exists(), "{expected}");
            }
        };
        refused(
            "",
            Some(temp.path().to_str().unwrap()),
            "git is not on PATH",
        );
        refused(
            &format!(
                "public_url = 'https://ci.example.com'\n[mail]\napi_key_file = '{}'\nfrom = 'ci@example.com'\n",
                absent.display()
            ),
            None,
            "[mail]",
        );
        refused(
            "[workers]\naddress = 'ci.example.com'\n",
            None,
            "[workers] address",
        );
        let path = data.join("master.key");
        fs::write(&path, "not valid").unwrap();
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        refused("", None, "master.key");
        fs::remove_file(&path).unwrap();
    }

    #[cfg(feature = "server")]
    #[test]
    fn a_port_another_program_has_stops_the_start_before_the_database_is_opened() {
        let temp = tempdir().unwrap();
        let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = holder.local_addr().unwrap();
        let (file, data) = (temp.path().join("server.toml"), temp.path().join("data"));
        for (listen, api_listen) in [
            ("127.0.0.1:0", taken.to_string()),
            (&*taken.to_string(), "127.0.0.1:0".into()),
        ] {
            fs::write(
                &file,
                format!("listen = '{listen}'\napi_listen = '{api_listen}'\n"),
            )
            .unwrap();
            let output = invoke(&[
                "server",
                "--config",
                file.to_str().unwrap(),
                "--data-dir",
                data.to_str().unwrap(),
            ]);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{stderr}");
            assert!(
                stderr.contains(&format!("cannot listen on {taken}")),
                "{stderr}"
            );
            assert!(!data.join("metadata.sqlite").exists());
        }
    }

    #[test]
    fn public_url_is_an_exact_absolute_url_for_the_server_only() {
        let temp = tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let data = temp.path().join("data");
        let check = |role: &str, url: &str| {
            fs::write(
                &file,
                format!("data_dir = '{}'\npublic_url = '{url}'", data.display()),
            )
            .unwrap();
            invoke(&[role, "--config", file.to_str().unwrap(), "--check"])
        };
        if cfg!(feature = "server") {
            for accepted in [
                "https://ci.example.com",
                "https://ci.example.com/sentinel",
                "http://127.0.0.1:7080",
            ] {
                let output = check("server", accepted);
                assert!(output.status.success(), "{accepted}");
                assert!(
                    String::from_utf8_lossy(&output.stdout)
                        .contains(&format!("public_url={accepted}")),
                    "{accepted}"
                );
            }
            for refused in [
                "https://ci.example.com/",
                "https://CI.example.com",
                "https://ci.example.com?x=1",
                "http://ci.example.com",
                "ci.example.com",
                "https://user@ci.example.com",
            ] {
                assert_eq!(check("server", refused).status.code(), Some(2), "{refused}");
            }
        }
        if cfg!(feature = "worker") {
            assert_eq!(
                check("worker", "https://ci.example.com").status.code(),
                Some(2)
            );
        }
        assert!(!data.exists());
    }

    #[test]
    fn runner_mode_config_needs_a_pinned_image_and_the_network() {
        let temp = tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let data = temp.path().join("data");
        let pinned = format!(
            "ghcr.io/rusticstack/sentinel-runner@sha256:{}",
            "ab".repeat(32)
        );
        let link = format!(
            "controller = '127.0.0.1:7443'\ncontroller_fingerprint = '{}'\n",
            "ab".repeat(32)
        );
        let check = |body: &str| {
            fs::write(
                &file,
                format!("data_dir = '{}'\n{link}{body}", data.display()),
            )
            .unwrap();
            let output = invoke(&["worker", "--config", file.to_str().unwrap(), "--check"]);
            (
                output.status.code(),
                String::from_utf8_lossy_owned(output.stderr),
            )
        };
        if cfg!(feature = "worker") {
            // A tag names whatever the registry serves today, and this image is the code a job's
            // steps run under.
            let (code, stderr) = check(
                "job_network = 'egress'\n[runner]\nimage = 'ghcr.io/rusticstack/sentinel-runner:latest'",
            );
            assert_eq!(code, Some(2));
            assert!(stderr.contains("must be pinned by digest"), "{stderr}");
            // A runner registers with GitHub and fetches its job from it, so a sandbox with no
            // network can never come online: the registration would be spent for nothing.
            for body in [
                format!("[runner]\nimage = '{pinned}'"),
                format!("job_network = 'none'\n[runner]\nimage = '{pinned}'"),
            ] {
                let (code, stderr) = check(&body);
                assert_eq!(code, Some(2), "{body}");
                assert!(
                    stderr.contains("runner mode needs the network"),
                    "{body}: {stderr}"
                );
            }
            let (code, stderr) = check(&format!(
                "job_network = 'egress'\n[runner]\nimage = '{pinned}'"
            ));
            assert_eq!(code, Some(0), "{stderr}");
            // What opens a private network has to be one, whole, and spelled as nothing else.
            for (network, code) in [
                ("10.20.0.0/16", 0),
                ("10.20.0.1/16", 2),
                ("8.8.8.0/24", 2),
                ("0.0.0.0/0", 2),
            ] {
                for granted in ["none", "egress"] {
                    let (got, stderr) = check(&format!(
                        "job_network = '{granted}'\njob_private_networks = ['{network}']"
                    ));
                    assert_eq!(got, Some(code), "{network}: {stderr}");
                    assert_eq!(code == 2, stderr.contains("job_private_networks must be"));
                }
            }
            // A runner's sandbox is one of two words, and a guest needs the kernel and agent it boots.
            let (code, stderr) = check(&format!(
                "job_network = 'egress'\n[runner]\nimage = '{pinned}'\nsandbox = 'firecracker'"
            ));
            assert_eq!(code, Some(2));
            assert!(
                stderr.contains("runner.sandbox must be \"container\" or \"microvm\""),
                "{stderr}"
            );
            let (code, stderr) = check(&format!(
                "job_network = 'egress'\n[runner]\nimage = '{pinned}'\nsandbox = 'microvm'"
            ));
            assert_eq!(code, Some(2));
            assert!(stderr.contains("needs the [microvm] section"), "{stderr}");
            let (code, stderr) = check(&format!(
                "job_network = 'egress'\n[runner]\nimage = '{pinned}'\nsandbox = 'container'"
            ));
            assert_eq!(code, Some(0), "{stderr}");
        }
        assert!(!data.exists());
    }

    #[test]
    fn rotation_fingerprints_are_bounded_worker_link_settings() {
        let temp = tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let data = temp.path().join("data");
        let link = format!(
            "controller = '127.0.0.1:7443'\ncontroller_fingerprint = '{}'\n",
            "ab".repeat(32)
        );
        let also = |count: usize| {
            let items: Vec<String> = (0..count)
                .map(|_| format!("'{}'", "cd".repeat(32)))
                .collect();
            format!("controller_fingerprint_also = [{}]\n", items.join(", "))
        };
        let check = |role: &str, body: &str| {
            fs::write(&file, format!("data_dir = '{}'\n{body}", data.display())).unwrap();
            invoke(&[role, "--config", file.to_str().unwrap(), "--check"])
                .status
                .code()
        };
        if cfg!(feature = "server") {
            assert_eq!(check("server", &also(1)), Some(2));
        }
        if cfg!(feature = "worker") {
            assert_eq!(check("worker", &also(1)), Some(2), "needs a controller");
            assert_eq!(
                check("worker", &format!("{link}{also}", also = also(1))),
                Some(0)
            );
            assert_eq!(
                check("worker", &format!("{link}{also}", also = also(3))),
                Some(0)
            );
            assert_eq!(
                check("worker", &format!("{link}{also}", also = also(4))),
                Some(2)
            );
            assert_eq!(
                check(
                    "worker",
                    &format!("{link}controller_fingerprint_also = ['not-hex']\n")
                ),
                Some(2)
            );
        }
        assert!(!data.exists());
    }

    #[test]
    fn malformed_oversized_and_missing_configuration_fail_without_echoing_input() {
        let temp = tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let destination = temp.path().join("must-not-exist");
        for contents in [
            b"password = 'do-not-echo-this-secret'".to_vec(),
            b"data_dir = '/a'\ndata_dir = '/b'".to_vec(),
            b"data_dir = 42".to_vec(),
            b"log_format = 'xml'".to_vec(),
            b"log_level = 'verbose'".to_vec(),
            b"[".to_vec(),
            vec![0xff],
            vec![b' '; 65537],
        ] {
            fs::write(&file, contents).unwrap();
            for role in roles() {
                let output = invoke(&[
                    role,
                    "--config",
                    file.to_str().unwrap(),
                    "--data-dir",
                    destination.to_str().unwrap(),
                ]);
                assert_eq!(output.status.code(), Some(2));
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!stderr.contains("do-not-echo-this-secret"), "{stderr}");
                assert!(stderr.contains("configuration file"), "{stderr}");
            }
        }
        fs::remove_file(&file).unwrap();
        for role in roles() {
            assert_eq!(
                invoke(&[role, "--config", file.to_str().unwrap(), "--check"])
                    .status
                    .code(),
                Some(2)
            );
            assert_eq!(
                invoke(&[role, "--config", temp.path().to_str().unwrap(), "--check"])
                    .status
                    .code(),
                Some(2)
            );
        }
        assert!(!destination.exists());
    }

    #[test]
    fn unsafe_or_non_directory_data_paths_are_rejected() {
        let temp = tempdir().unwrap();
        let file = temp.path().join("file");
        fs::write(&file, "existing data").unwrap();
        let config = temp.path().join("config.toml");
        for role in roles() {
            fs::write(&config, needed(role)).unwrap();
            let config = config.to_str().unwrap();
            for path in [
                "",
                "relative",
                "/",
                "/.",
                "/var/../tmp",
                file.to_str().unwrap(),
            ] {
                let output = invoke(&[role, "--config", config, "--data-dir", path, "--check"]);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(output.status.code(), Some(2), "{role}: {path}");
                assert!(
                    path.is_empty() || stderr.contains("data_dir"),
                    "{role}: {path}: {stderr}"
                );
            }
            let invalid_parent = file.join("child");
            let invalid_parent = invalid_parent.to_str().unwrap();
            let output = invoke(&[role, "--config", config, "--data-dir", invalid_parent]);
            assert!(!output.status.success());
        }
        assert_eq!(fs::read_to_string(file).unwrap(), "existing data");
    }

    #[test]
    fn logging_options_use_typed_config_and_cli_precedence() {
        let temp = tempdir().unwrap();
        let file = temp.path().join("config.toml");
        for role in roles() {
            let text = format!("log_format = 'json'\nlog_level = 'warn'\n{}", needed(role));
            fs::write(&file, text).unwrap();
            let output = invoke(&[role, "--config", file.to_str().unwrap(), "--check"]);
            assert!(output.status.success());
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(text.contains("log_format=Json"));
            assert!(text.contains("log_level=Warn"));
            let output = invoke(&[
                role,
                "--config",
                file.to_str().unwrap(),
                "--log-format",
                "text",
                "--log-level",
                "debug",
                "--check",
            ]);
            assert!(output.status.success());
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(text.contains("log_format=Text"));
            assert!(text.contains("log_level=Debug"));
            assert_eq!(
                invoke(&[role, "--log-format", "xml", "--check"])
                    .status
                    .code(),
                Some(2)
            );
            assert_eq!(
                invoke(&[role, "--log-level", "verbose", "--check"])
                    .status
                    .code(),
                Some(2)
            );
        }
    }

    #[test]
    fn a_failed_start_is_in_the_log_in_its_format_and_nowhere_else() {
        let temp = tempdir().unwrap();
        let data = temp.path().join("dangling-directory");
        std::os::unix::fs::symlink(temp.path().join("absent-target"), &data).unwrap();
        let config = temp.path().join("config.toml");
        for role in roles() {
            fs::write(&config, needed(role)).unwrap();
            let output = invoke(&[
                role,
                "--config",
                config.to_str().unwrap(),
                "--data-dir",
                data.to_str().unwrap(),
                "--log-format",
                "json",
            ]);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            let records: Vec<serde_json::Value> = String::from_utf8_lossy(&output.stderr)
                .lines()
                .map(|line| {
                    serde_json::from_str(line)
                        .expect("no plaintext fallback after logger initialization")
                })
                .collect();
            assert!(
                records
                    .iter()
                    .any(|record| record["fields"]["event"] == "service_failed"
                        && record["level"] == "ERROR")
            );
            assert!(
                !records
                    .iter()
                    .any(|record| record["fields"]["event"] == "service_initialized")
            );
        }
    }

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn the_controller_starts_and_shuts_down_cleanly_on_signals() {
        for role in roles().into_iter().filter(|role| *role == "server") {
            for signal in ["-INT", "-TERM", "-HUP"] {
                let format = if signal == "-INT" { "text" } else { "json" };
                let temp = tempdir().unwrap();
                let data_dir = temp.path().join("data");
                let config = temp.path().join("config.toml");
                fs::write(
                    &config,
                    "listen = '127.0.0.1:0'\napi_listen = '127.0.0.1:0'",
                )
                .unwrap();
                let mut child = ChildGuard(
                    Command::new(env!("CARGO_BIN_EXE_sentinel"))
                        .args([
                            role,
                            "--config",
                            config.to_str().unwrap(),
                            "--data-dir",
                            data_dir.to_str().unwrap(),
                            "--log-format",
                            format,
                            "--log-level",
                            "debug",
                        ])
                        .stdout(Stdio::null())
                        .stderr(Stdio::piped())
                        .spawn()
                        .unwrap(),
                );
                let stderr = child.0.stderr.take().unwrap();
                let (sender, receiver) = mpsc::channel();
                let reader = thread::spawn(move || {
                    for line in BufReader::new(stderr).lines() {
                        if sender.send(line.unwrap()).is_err() {
                            break;
                        }
                    }
                });
                // Only against a hang: what is measured is the stop below.
                let deadline = Instant::now() + Duration::from_secs(60);
                let mut lines = Vec::new();
                loop {
                    let line = receiver
                        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                        .expect("startup before deadline");
                    let initialized = line.contains(&format!("{role} initialized"));
                    lines.push(line);
                    if initialized {
                        break;
                    }
                }
                assert!(data_dir.is_dir());
                let marker = data_dir.join("keep");
                fs::write(&marker, "retained").unwrap();
                assert!(
                    Command::new("kill")
                        .args([signal, &child.0.id().to_string()])
                        .status()
                        .unwrap()
                        .success()
                );
                let deadline = Instant::now() + Duration::from_secs(5);
                let status = loop {
                    if let Some(status) = child.0.try_wait().unwrap() {
                        break status;
                    }
                    assert!(Instant::now() < deadline, "shutdown timed out");
                    thread::sleep(Duration::from_millis(10));
                };
                reader.join().unwrap();
                lines.extend(receiver.try_iter());
                let tail = lines.join("\n");
                // The process's own account of its shutdown, so a failure names the lane or the
                // phase that did not stop instead of only the exit status.
                assert!(status.success(), "{role} {signal}: {status}\n{tail}");
                assert!(tail.contains("shutdown requested"));
                assert!(tail.contains(&format!("{role} stopped")));
                assert_eq!(fs::read_to_string(marker).unwrap(), "retained");
                if format == "json" {
                    let records: Vec<serde_json::Value> = lines
                        .iter()
                        .map(|line| serde_json::from_str(line).expect("complete JSON event"))
                        .collect();
                    assert_eq!(records[0]["fields"]["event"], "service_starting");
                    assert_eq!(records[0]["fields"]["role"], role);
                    assert!(records.iter().all(|record| record["timestamp"].is_string()));
                    let initialized = records
                        .iter()
                        .find(|record| record["fields"]["event"] == "service_initialized")
                        .unwrap();
                    assert!(initialized["fields"]["took_ms"].is_u64());
                }
            }
        }
    }

    struct Logged {
        child: ChildGuard,
        lines: mpsc::Receiver<String>,
        seen: Vec<serde_json::Value>,
    }

    impl Logged {
        fn spawn(args: &[&str]) -> Logged {
            let mut child = ChildGuard(
                Command::new(env!("CARGO_BIN_EXE_sentinel"))
                    .args(args)
                    .args(["--log-format", "json", "--log-level", "debug"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let stderr = child.0.stderr.take().unwrap();
            let (sender, lines) = mpsc::channel();
            thread::spawn(move || {
                for line in BufReader::new(stderr).lines() {
                    if sender.send(line.unwrap()).is_err() {
                        break;
                    }
                }
            });
            Logged {
                child,
                lines,
                seen: Vec::new(),
            }
        }

        /// The first start writes and syncs many files, one after the other, so a busy disk may take long over it.
        fn event(&mut self, event: &str) -> serde_json::Value {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                if let Some(found) = self
                    .seen
                    .iter()
                    .find(|record| record["fields"]["event"] == event)
                {
                    return found.clone();
                }
                let line = self
                    .lines
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap_or_else(|_| panic!("no {event} before the deadline: {:?}", self.seen));
                self.seen
                    .push(serde_json::from_str(&line).expect("complete JSON event"));
            }
        }

        fn nth_event(&mut self, event: &str, n: usize, wait: Duration) -> serde_json::Value {
            let deadline = Instant::now() + wait;
            loop {
                if let Some(found) = self
                    .seen
                    .iter()
                    .filter(|record| record["fields"]["event"] == event)
                    .nth(n - 1)
                {
                    return found.clone();
                }
                let line = self
                    .lines
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap_or_else(|_| {
                        panic!("no {event} #{n} before the deadline: {:?}", self.seen)
                    });
                self.seen
                    .push(serde_json::from_str(&line).expect("complete JSON event"));
            }
        }

        fn terminate(mut self) {
            assert!(
                Command::new("kill")
                    .args(["-TERM", &self.child.0.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = self.child.0.try_wait().unwrap() {
                    assert!(status.success(), "{status}");
                    return;
                }
                assert!(Instant::now() < deadline, "shutdown timed out");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// A server configuration under which machines can enroll over loopback.
    fn enrolling_server(root: &std::path::Path) -> String {
        let workers = root.join("workers");
        fs::create_dir_all(&workers).unwrap();
        let name = sentinel_api::archive_name("x86_64");
        fs::write(workers.join(&name), "archive").unwrap();
        fs::write(
            workers.join("SHA256SUMS"),
            format!("{}  {name}\n", "a".repeat(64)),
        )
        .unwrap();
        format!(
            "listen = '127.0.0.1:0'\napi_listen = '127.0.0.1:0'\npublic_url = 'http://127.0.0.1:7080'\n[workers]\nreleases = '{}'\n",
            workers.display()
        )
    }

    fn enroll(
        url: &str,
        secret: &str,
        config: &std::path::Path,
        data: &std::path::Path,
        name: &str,
    ) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args(["worker", "enroll", "--controller-url", url, "--name", name])
            .arg("--config")
            .arg(config)
            .arg("--data-dir")
            .arg(data)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), secret.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret.trim()));
    }

    #[test]
    fn a_worker_process_enrolls_with_a_running_server_process() {
        if !(cfg!(feature = "server") && cfg!(feature = "worker")) {
            return;
        }
        let temp = tempdir().unwrap();
        let controller_dir = temp.path().join("controller");
        let worker_dir = temp.path().join("worker");
        let admin = |args: &[&str]| {
            let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
                .args(["admin"])
                .args(args)
                .args(["--data-dir", controller_dir.to_str().unwrap()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            std::io::Write::write_all(
                child.stdin.as_mut().unwrap(),
                b"correct horse battery staple",
            )
            .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        fs::create_dir_all(&controller_dir).unwrap();
        admin(&["bootstrap", "--username", "root"]);
        admin(&["tenant", "create", "--slug", "acme"]);
        admin(&["pool", "create", "--name", "builders", "--tenant", "acme"]);
        let secret = admin(&["worker", "enroll", "--pool", "builders"]);
        // Issued before the server takes ownership of the database.
        let token_file = temp.path().join("token");
        let issued = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args([
                "admin",
                "token",
                "issue",
                "--data-dir",
                controller_dir.to_str().unwrap(),
                "--user",
                "root",
                "--name",
                "cli",
                "--scope",
                "read,run,platform-admin",
                "--expires-in",
                "1h",
            ])
            .output()
            .unwrap();
        assert!(
            issued.status.success(),
            "{}",
            String::from_utf8_lossy(&issued.stderr)
        );
        let credential = issued.stdout.clone();
        fs::write(&token_file, "not-a-token\n").unwrap();

        let server_config = temp.path().join("server.toml");
        fs::write(&server_config, enrolling_server(temp.path())).unwrap();
        let mut server = Logged::spawn(&[
            "server",
            "--config",
            server_config.to_str().unwrap(),
            "--data-dir",
            controller_dir.to_str().unwrap(),
        ]);
        let listening = server.event("link_listening");
        let api = server.event("api_listening");
        let api_url = format!("http://{}", api["fields"]["addr"].as_str().unwrap());
        let addr = listening["fields"]["addr"].as_str().unwrap().to_owned();
        let fingerprint = listening["fields"]["fingerprint"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(fingerprint.len(), 64);
        let second = invoke(&[
            "server",
            "--config",
            server_config.to_str().unwrap(),
            "--data-dir",
            controller_dir.to_str().unwrap(),
        ]);
        assert_eq!(second.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&second.stderr).contains("one controller"));

        let worker_config = temp.path().join("worker.toml");
        enroll(&api_url, &secret, &worker_config, &worker_dir, "builder-1");
        let written = fs::read_to_string(&worker_config).unwrap();
        assert!(
            written.contains(&addr) && written.contains(&fingerprint),
            "{written}"
        );
        assert!(!written.contains(secret.trim()));
        let check = invoke(&[
            "worker",
            "--config",
            worker_config.to_str().unwrap(),
            "--data-dir",
            worker_dir.to_str().unwrap(),
            "--check",
        ]);
        assert!(check.status.success());
        assert!(String::from_utf8_lossy(&check.stdout).contains(&format!("controller={addr}")));
        let mut worker = Logged::spawn(&[
            "worker",
            "--config",
            worker_config.to_str().unwrap(),
            "--data-dir",
            worker_dir.to_str().unwrap(),
        ]);
        let connected = worker.event("link_connected");
        assert!(worker_dir.join("worker.key").exists());
        let id = fs::read_to_string(worker_dir.join("worker.id")).unwrap();
        assert!(id.starts_with("wrk_"));
        assert_eq!(connected["fields"]["worker"].as_str().unwrap(), id.trim());

        fs::write(&token_file, "not-a-token\n").unwrap();
        let api = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_sentinel"))
                .args([
                    "api",
                    "--server",
                    &api_url,
                    "--token-file",
                    token_file.to_str().unwrap(),
                ])
                .args(args)
                .output()
                .unwrap()
        };
        let refused = api(&["me"]);
        assert_eq!(refused.status.code(), Some(2));
        fs::write(&token_file, &credential).unwrap();
        let me = api(&["me"]);
        assert!(
            me.status.success(),
            "{}",
            String::from_utf8_lossy(&me.stderr)
        );
        assert!(String::from_utf8_lossy(&me.stdout).contains("via \"bearer\""));
        let pipeline = temp.path().join("pipeline.yml");
        fs::write(&pipeline, "schema: 1\non: [push]\njobs:\n  build:\n    image: docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662\n    steps: [{ id: s, run: 'true' }]\n").unwrap();
        let no_repo = api(&[
            "run",
            "--tenant",
            "acme",
            "--repo",
            "app",
            "--pipeline",
            pipeline.to_str().unwrap(),
            "--source",
            "/nowhere",
            "--sha",
            "0123456789abcdef0123456789abcdef01234567",
        ]);
        assert_eq!(
            no_repo.status.code(),
            Some(4),
            "{}",
            String::from_utf8_lossy(&no_repo.stderr)
        );
        assert!(String::from_utf8_lossy(&no_repo.stderr).contains("not_found"));
        let workers = api(&["--json", "workers", "--tenant", "acme"]);
        assert!(
            workers.status.success(),
            "{}",
            String::from_utf8_lossy(&workers.stderr)
        );
        let view: serde_json::Value = serde_json::from_slice(&workers.stdout).unwrap();
        assert_eq!(view["pools"][0]["name"], "builders");
        assert_eq!(view["pools"][0]["workers"][0]["connected"], true);
        assert_eq!(view["pools"][0]["workers"][0]["id"], id.trim());

        worker.terminate();
        server.terminate();
        admin(&["worker", "revoke", "--id", id.trim()]);
    }

    #[test]
    fn a_device_login_against_a_running_server_process() {
        if !cfg!(feature = "server") {
            return;
        }
        const PASSWORD: &str = "correct horse battery staple";
        let temp = tempdir().unwrap();
        let data = temp.path().join("controller");
        fs::create_dir_all(&data).unwrap();
        let mut bootstrap = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args(["admin", "bootstrap", "--username", "root", "--data-dir"])
            .arg(&data)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(bootstrap.stdin.as_mut().unwrap(), PASSWORD.as_bytes()).unwrap();
        let done = bootstrap.wait_with_output().unwrap();
        assert!(
            done.status.success(),
            "{}",
            String::from_utf8_lossy(&done.stderr)
        );
        let config = temp.path().join("server.toml");
        fs::write(
            &config,
            "listen = '127.0.0.1:0'\napi_listen = '127.0.0.1:0'",
        )
        .unwrap();
        let mut server = Logged::spawn(&[
            "server",
            "--config",
            config.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
        ]);
        let api = server.event("api_listening");
        let base = format!("http://{}", api["fields"]["addr"].as_str().unwrap());

        let profiles = temp.path().join("cli-config");
        let cli = |args: &[&str]| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_sentinel"));
            command
                .env("SENTINEL_CONFIG_DIR", &profiles)
                .env("SENTINEL_CREDENTIAL_STORE", "file")
                .env_remove("SENTINEL_TOKEN")
                .env_remove("SENTINEL_SERVER")
                .env_remove("SENTINEL_PROFILE")
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            command
        };
        let no_tokens = |text: &str| {
            for kind in ["sntl_at_", "sntl_rt_", "sntl_ac_", "sntl_dc_"] {
                assert!(!text.contains(kind), "{text}");
            }
        };
        let mut login = cli(&["auth", "login", "--device", "--server", &base])
            .spawn()
            .unwrap();
        let stderr = login.stderr.take().unwrap();
        let (sender, lines) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut all = String::new();
            for line in BufReader::new(stderr).lines() {
                let line = line.unwrap();
                all.push_str(&line);
                all.push('\n');
                let _ = sender.send(line);
            }
            all
        });
        let user_code = loop {
            let line = lines
                .recv_timeout(Duration::from_secs(15))
                .expect("the user code line");
            if let Some(rest) = line.split("enter the code ").nth(1) {
                break rest.split_whitespace().next().unwrap().replace('-', "");
            }
        };
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .build(),
        );
        let signed_in = agent
            .post(&format!("{base}/api/v1/login"))
            .header("content-type", "application/json")
            .send(
                serde_json::json!({ "username": "root", "password": PASSWORD })
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
        assert_eq!(signed_in.status().as_u16(), 200);
        let cookie = signed_in.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let page = agent
            .get(&format!("{base}/device?user_code={user_code}"))
            .header("cookie", &cookie)
            .call()
            .unwrap()
            .into_body()
            .read_to_string()
            .unwrap();
        no_tokens(&page);
        let at = page.find("name=\"form_token\" value=\"").expect("form") + 25;
        let form_token = &page[at..at + 64];
        let mut form = format!("user_code={user_code}&form_token={form_token}&action=approve");
        for scope in [
            "runs%3Aread",
            "runs%3Awrite",
            "logs%3Aread",
            "artifacts%3Aread",
            "cache%3Aread",
        ] {
            form.push_str(&format!("&scope_{scope}=1"));
        }
        let approved = agent
            .post(&format!("{base}/device"))
            .header("cookie", &cookie)
            .header("origin", &base)
            .header("content-type", "application/x-www-form-urlencoded")
            .send(form.as_bytes())
            .unwrap();
        assert_eq!(approved.status().as_u16(), 200);

        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = login.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the device login did not finish");
            thread::sleep(Duration::from_millis(50));
        };
        let said = reader.join().unwrap();
        assert!(status.success(), "{said}");
        assert!(said.contains("Signed in to"), "{said}");
        no_tokens(&said);

        let out = cli(&["auth", "status", "--json"]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            (doc["verified"].as_bool(), doc["username"].as_str()),
            (Some(true), Some("root"))
        );
        let out = cli(&["doctor", "--json"]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["checks"].as_array().unwrap().len(), 7);
        for text in [&out.stdout, &out.stderr] {
            no_tokens(&String::from_utf8_lossy(text));
        }
        let out = cli(&["auth", "logout"]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        server.terminate();
    }

    #[cfg(feature = "server")]
    #[test]
    fn a_backup_taken_online_restores_onto_a_new_data_directory_that_serves() {
        let temp = tempdir().unwrap();
        let data = temp.path().join("controller");
        let backups = temp.path().join("backups");
        let restored = temp.path().join("restored");
        fs::create_dir_all(&data).unwrap();
        let admin = |args: &[&str], dir: &std::path::Path| {
            let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
                .arg("admin")
                .args(args)
                .args(["--data-dir", dir.to_str().unwrap()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            std::io::Write::write_all(
                child.stdin.as_mut().unwrap(),
                b"correct horse battery staple",
            )
            .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        admin(&["bootstrap", "--username", "root"], &data);
        admin(&["tenant", "create", "--slug", "acme"], &data);
        let token = admin(
            &[
                "token",
                "issue",
                "--user",
                "root",
                "--name",
                "ops",
                "--scope",
                "read,platform-admin",
                "--expires-in",
                "1h",
            ],
            &data,
        )
        .trim()
        .to_owned();
        let config = temp.path().join("server.toml");
        fs::write(
            &config,
            format!(
                "listen = '127.0.0.1:0'\napi_listen = '127.0.0.1:0'\n[backup]\ndir = '{}'\n",
                backups.display()
            ),
        )
        .unwrap();
        let serve = |dir: &std::path::Path| {
            let mut server = Logged::spawn(&[
                "server",
                "--config",
                config.to_str().unwrap(),
                "--data-dir",
                dir.to_str().unwrap(),
            ]);
            let api = server.event("api_listening");
            let base = format!("http://{}", api["fields"]["addr"].as_str().unwrap());
            (server, base)
        };
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build(),
        );
        let auth = format!("Bearer {token}");
        let get = |base: &str, path: &str| -> (u16, serde_json::Value) {
            let mut response = agent
                .get(&format!("{base}{path}"))
                .header("authorization", &auth)
                .call()
                .unwrap();
            let status = response.status().as_u16();
            let body = response.body_mut().read_to_string().unwrap();
            (
                status,
                serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
            )
        };

        let (mut server, base) = serve(&data);
        server.event("backups_scheduled");
        let deadline = Instant::now() + Duration::from_secs(30);
        // An empty target waits no interval, so the scheduler's own first backup starts at once. Wait for
        // it to finish before asking for a manual one, which is judged on its own rather than against a
        // backup that still holds the lock.
        let wait_for = |backups: usize| loop {
            let (status, body) = get(&base, "/api/v1/admin/backups");
            assert_eq!(status, 200, "{body}");
            if body["backups"]
                .as_array()
                .is_some_and(|b| b.len() >= backups)
                && body["scheduler"]["running"] == false
            {
                break body;
            }
            assert!(Instant::now() < deadline, "no backup appeared: {body}");
            thread::sleep(Duration::from_millis(100));
        };
        let first = wait_for(1);
        assert_eq!(first["backups"][0]["key_required"], false);
        let mut refused = agent
            .post(&format!("{base}/api/v1/admin/backups"))
            .header("authorization", &auth)
            .header("content-type", "application/json")
            .send(b"{}".as_slice())
            .unwrap();
        let said = refused.body_mut().read_to_string().unwrap();
        assert_eq!(refused.status().as_u16(), 403, "{said}");
        assert!(said.contains("step-up required"), "{said}");
        // The running controller carries these out, and counts them apart from its own.
        for removed in [0, 0, 0, 1] {
            let to = backups.to_str().unwrap();
            let report: serde_json::Value =
                serde_json::from_str(&admin(&["backup", "create", "--to", to], &data)).unwrap();
            assert_eq!(report["removed"].as_array().unwrap().len(), removed);
        }
        let listed = wait_for(4);
        let by_hand: Vec<_> = listed["backups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["by_hand"].as_bool().unwrap())
            .collect();
        assert_eq!(by_hand, [true, true, true, false], "the newest first");
        assert_eq!(listed["configured"], true);
        assert_eq!(listed["backups"][0]["key_required"], false);
        for kind in ["schedule", "by_hand"] {
            let past = &listed["scheduler"][kind];
            assert!(past["last_success_ms"].is_i64(), "{kind}: {listed}");
            assert!(past["last_failure"].is_null(), "{kind}: {listed}");
        }
        server.terminate();

        let verified: serde_json::Value = serde_json::from_str(
            &Command::new(env!("CARGO_BIN_EXE_sentinel"))
                .args([
                    "admin",
                    "backup",
                    "verify",
                    "--dir",
                    backups.to_str().unwrap(),
                ])
                .output()
                .map(|o| {
                    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
                    String::from_utf8(o.stdout).unwrap()
                })
                .unwrap(),
        )
        .unwrap();
        assert_eq!(verified["ok"], true, "{verified}");
        assert_eq!(verified["integrity"], "ok");

        let restore = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args([
                "admin",
                "restore",
                "--from",
                backups.to_str().unwrap(),
                "--data-dir",
                restored.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            restore.status.success(),
            "{}",
            String::from_utf8_lossy(&restore.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&restore.stdout).unwrap();
        assert_eq!(report["recovery"]["missing"], 0, "{report}");
        assert!(
            report["config_files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f == "controller.key"),
            "the link identity comes back, so workers keep their pin: {report}"
        );

        let (mut again, base) = serve(&restored);
        let first = server_fingerprint(&data);
        assert_eq!(server_fingerprint(&restored), first);
        let (status, tenants) = get(&base, "/api/v1/admin/tenants");
        assert_eq!(status, 200, "{tenants}");
        assert!(
            tenants["tenants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["slug"] == "acme")
        );
        again.event("service_initialized");
        again.terminate();

        fn server_fingerprint(dir: &std::path::Path) -> Vec<u8> {
            fs::read(dir.join("controller.crt")).unwrap()
        }
    }

    #[test]
    fn a_worker_reconnects_to_a_controller_restored_onto_a_new_host() {
        if !(cfg!(feature = "server") && cfg!(feature = "worker")) {
            return;
        }
        let temp = tempdir().unwrap();
        let old_host = temp.path().join("old-host");
        let new_host = temp.path().join("new-host");
        let backups = temp.path().join("backups");
        let worker_dir = temp.path().join("worker");
        fs::create_dir_all(&old_host).unwrap();
        let admin = |args: &[&str]| {
            let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
                .arg("admin")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            std::io::Write::write_all(
                child.stdin.as_mut().unwrap(),
                b"correct horse battery staple",
            )
            .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        let old = old_host.to_str().unwrap();
        admin(&["bootstrap", "--username", "root", "--data-dir", old]);
        admin(&["tenant", "create", "--slug", "acme", "--data-dir", old]);
        admin(&[
            "pool",
            "create",
            "--name",
            "builders",
            "--tenant",
            "acme",
            "--data-dir",
            old,
        ]);
        let secret = admin(&["worker", "enroll", "--pool", "builders", "--data-dir", old]);

        let config = temp.path().join("server.toml");
        fs::write(&config, enrolling_server(temp.path())).unwrap();
        let mut server = Logged::spawn(&[
            "server",
            "--config",
            config.to_str().unwrap(),
            "--data-dir",
            old,
        ]);
        let listening = server.event("link_listening");
        let addr = listening["fields"]["addr"].as_str().unwrap().to_owned();
        let fingerprint = listening["fields"]["fingerprint"]
            .as_str()
            .unwrap()
            .to_owned();
        let api = server.event("api_listening")["fields"]["addr"]
            .as_str()
            .unwrap()
            .to_owned();
        let worker_config = temp.path().join("worker.toml");
        enroll(
            &format!("http://{api}"),
            &secret,
            &worker_config,
            &worker_dir,
            "survivor",
        );
        let mut worker = Logged::spawn(&[
            "worker",
            "--config",
            worker_config.to_str().unwrap(),
            "--data-dir",
            worker_dir.to_str().unwrap(),
        ]);
        worker.event("link_connected");
        let id = fs::read_to_string(worker_dir.join("worker.id")).unwrap();

        server.terminate();
        worker.nth_event("link_lost", 1, Duration::from_secs(15));
        let report: serde_json::Value = serde_json::from_str(&admin(&[
            "backup",
            "create",
            "--data-dir",
            old,
            "--to",
            backups.to_str().unwrap(),
        ]))
        .unwrap();
        let backup_id = report["id"].as_str().unwrap().to_owned();
        let verified = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args([
                "admin",
                "backup",
                "verify",
                "--dir",
                backups.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stdout)
        );
        fs::remove_dir_all(&old_host).unwrap();

        let restore = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args([
                "admin",
                "restore",
                "--from",
                backups.to_str().unwrap(),
                "--id",
                &backup_id,
                "--data-dir",
                new_host.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            restore.status.success(),
            "{}",
            String::from_utf8_lossy(&restore.stderr)
        );
        let new_config = temp.path().join("new-server.toml");
        fs::write(
            &new_config,
            format!("listen = '{addr}'\napi_listen = '127.0.0.1:0'"),
        )
        .unwrap();
        let mut replacement = Logged::spawn(&[
            "server",
            "--config",
            new_config.to_str().unwrap(),
            "--data-dir",
            new_host.to_str().unwrap(),
        ]);
        let listening = replacement.event("link_listening");
        assert_eq!(
            listening["fields"]["fingerprint"],
            fingerprint.as_str(),
            "the same identity"
        );

        let again = worker.nth_event("link_connected", 2, Duration::from_secs(60));
        assert_eq!(again["fields"]["worker"].as_str().unwrap(), id.trim());
        worker.terminate();
        replacement.terminate();
        admin(&[
            "worker",
            "revoke",
            "--id",
            id.trim(),
            "--data-dir",
            new_host.to_str().unwrap(),
        ]);
    }
}

/// `artifact upload` against a real controller and its object store: the CLI's own bytes, the store's own
/// digests, and the manifest the run records.
mod artifact_upload {
    use std::{
        fs,
        process::{Command, Output},
        sync::Arc,
    };

    use sentinel_core::{
        RepoId, RunId, TenantId, UnixMillis,
        auth::{Namespace, Permissions as P, Principal, Role},
    };
    use sentinel_link::{controller::Controller, identity::Identity};
    use sentinel_store::{
        Durability, Store,
        auth::{self, NamespaceKind},
        local_auth,
        logs::LogStore,
        objects::Objects,
        tokens::{self, Grant},
    };
    use serde_json::Value;

    struct Deployment {
        dir: tempfile::TempDir,
        objects: Arc<Objects>,
        _controller: Controller,
        server: Option<sentinel_api::Server>,
        base: String,
        token: String,
    }

    impl Drop for Deployment {
        fn drop(&mut self) {
            if let Some(server) = self.server.take() {
                server.shutdown();
            }
        }
    }

    fn deployment() -> Deployment {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
        let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
        let objects = Arc::new(Objects::open(dir.path()).unwrap());
        let now = UnixMillis::now();
        let root =
            local_auth::bootstrap(&store, "root", "Root", b"correct horse battery", now).unwrap();
        let (tenant, repo) = (TenantId::new(), RepoId::new());
        store
            .writer()
            .write(move |tx| {
                let admin = Principal::new(root, P::ALL, None, None);
                auth::create_namespace(
                    tx,
                    admin,
                    tenant,
                    Namespace::parse("acme").unwrap(),
                    NamespaceKind::Organization,
                    now,
                )?;
                auth::set_membership(tx, admin, tenant, root, Role::TenantAdmin)?;
                auth::create_repo(tx, admin, tenant, repo, "app", now)
            })
            .unwrap();
        let granted = tokens::provision(&store, Grant::new(root, "cli", P::ALL), now).unwrap();
        let controller = Controller::start(
            Arc::clone(&store),
            Arc::clone(&logs),
            Arc::clone(&objects),
            Identity::generate("controller").unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let server = sentinel_api::Server::start(sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs,
            objects: Arc::clone(&objects),
            controller: controller.handle(),
            sessions: local_auth::Policy::default(),
            intake: None,
            public_url: None,
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
            secret_key: None,
        })
        .unwrap();
        Deployment {
            base: format!("http://{}", server.local_addr()),
            dir,
            objects,
            _controller: controller,
            server: Some(server),
            token: sentinel_auth::token::format(&granted.secret),
        }
    }

    fn cli(d: &Deployment, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .env("SENTINEL_TOKEN", &d.token)
            .env("SENTINEL_SERVER", &d.base)
            .env_remove("SENTINEL_PROFILE")
            .env("SENTINEL_CONFIG_DIR", d.dir.path().join("no-profiles"))
            .args(args)
            .output()
            .unwrap()
    }

    fn code(output: &Output) -> i32 {
        output.status.code().unwrap()
    }

    fn stdout(output: &Output) -> Value {
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn stderr(output: &Output) -> String {
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    fn pipeline(d: &Deployment) -> std::path::PathBuf {
        let file = d.dir.path().join("pipeline.yml");
        fs::write(
            &file,
            "schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
    steps: [{ id: s, run: 'true' }]
",
        )
        .unwrap();
        file
    }

    fn run(d: &Deployment) -> RunId {
        let file = pipeline(d);
        let out = cli(
            d,
            &[
                "run",
                "dispatch",
                "--tenant",
                "acme",
                "--repo",
                "app",
                "--pipeline",
                file.to_str().unwrap(),
                "--source",
                "https://github.com/o/r.git",
                "--sha",
                "0123456789abcdef0123456789abcdef01234567",
                "--output",
                "json",
            ],
        );
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        stdout(&out)["id"].as_str().unwrap().parse().unwrap()
    }

    fn digest(bytes: &[u8]) -> String {
        blake3::hash(bytes).to_hex().to_string()
    }

    #[test]
    fn a_directory_of_files_uploads_and_reads_back_through_show_and_download() {
        let d = deployment();
        let run = run(&d);
        let tree = d.dir.path().join("tree");
        fs::create_dir_all(tree.join("out")).unwrap();
        fs::write(tree.join("out/report.txt"), b"report-bytes").unwrap();
        // The same bytes twice are one object under two entry paths.
        fs::write(tree.join("out/copy.txt"), b"report-bytes").unwrap();
        // Longer than one upload chunk, so the file goes up in more than one request.
        let payload: Vec<u8> = (0..1_600_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(tree.join("top.bin"), &payload).unwrap();

        let text = cli(
            &d,
            &[
                "artifact",
                "upload",
                &run.to_string(),
                "release",
                "--path",
                tree.to_str().unwrap(),
                "--tenant",
                "acme",
            ],
        );
        assert_eq!(code(&text), 0, "{}", stderr(&text));
        let printed = String::from_utf8(text.stdout).unwrap();
        assert!(printed.contains("release"), "{printed}");
        assert!(printed.contains("3 entries"), "{printed}");
        assert!(printed.contains("2 uploaded, 0 already held"), "{printed}");

        let out = cli(
            &d,
            &[
                "artifact",
                "upload",
                &run.to_string(),
                "release",
                "--path",
                tree.to_str().unwrap(),
                "--json",
            ],
        );
        // `artifact upload` is not idempotent: the run holds one artifact per name, and a duplicate is the
        // client's conflict code (5), the same answer a raced attach gets from the controller.
        assert_eq!(code(&out), 5, "{}", stderr(&out));
        let error: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(error["code"], "client_conflict", "{error}");
        assert!(
            error["message"]
                .as_str()
                .is_some_and(|message| message.contains("already holds an artifact named")),
            "{error}"
        );

        let out = cli(
            &d,
            &[
                "artifact",
                "upload",
                &run.to_string(),
                "notes",
                "--path",
                tree.join("out/report.txt").to_str().unwrap(),
                "--mode",
                "0755",
                "--json",
            ],
        );
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let single = stdout(&out);
        assert_eq!(single["name"], "notes");
        assert_eq!(single["entries"], 1);
        assert_eq!(single["bytes"], 12);
        assert_eq!(single["tenant"], "acme");

        let artifact = single["id"].as_str().unwrap().to_owned();
        let out = cli(
            &d,
            &["artifact", "show", &run.to_string(), &artifact, "--json"],
        );
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let shown = stdout(&out);
        let entries = shown["manifest"]["entries"].as_array().unwrap();
        assert_eq!(entries[0]["path"], "report.txt");
        assert_eq!(entries[0]["digest"], digest(b"report-bytes").as_str());
        assert_eq!(entries[0]["len"], 12);
        assert_eq!(entries[0]["mode"], 0o755);

        let listed = cli(
            &d,
            &["artifact", "list", &run.to_string(), "--output", "ndjson"],
        );
        assert_eq!(code(&listed), 0, "{}", stderr(&listed));
        let rows: Vec<Value> = String::from_utf8(listed.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let release = rows
            .iter()
            .find(|row| row["name"] == "release")
            .expect("the release artifact");
        assert_eq!(release["entries"], 3);
        assert_eq!(release["bytes"], 12 + 12 + 1_600_000);

        let out = cli(
            &d,
            &[
                "artifact",
                "show",
                &run.to_string(),
                release["id"].as_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let shown = stdout(&out);
        let entries = shown["manifest"]["entries"].as_array().unwrap();
        let paths: Vec<&str> = entries
            .iter()
            .map(|entry| entry["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, ["out/copy.txt", "out/report.txt", "top.bin"]);
        assert_eq!(entries[0]["digest"], digest(b"report-bytes").as_str());
        assert_eq!(entries[1]["digest"], digest(b"report-bytes").as_str());
        assert_eq!(entries[2]["digest"], digest(&payload).as_str());
        assert_eq!(entries[2]["len"], payload.len());
        assert_eq!(entries[2]["mode"], 0o644);

        // The bytes really are in the store: every entry downloads back with its length and digest checked.
        let back = d.dir.path().join("back");
        let out = cli(
            &d,
            &[
                "artifact",
                "download",
                &run.to_string(),
                release["id"].as_str().unwrap(),
                "--all",
                "--out",
                back.to_str().unwrap(),
            ],
        );
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        assert_eq!(
            fs::read(back.join("out/report.txt")).unwrap(),
            b"report-bytes"
        );
        assert_eq!(fs::read(back.join("top.bin")).unwrap(), payload);
    }

    #[test]
    fn a_missing_path_and_an_unknown_name_shape_are_usage_errors() {
        let d = deployment();
        let run = run(&d);
        let missing = d.dir.path().join("no-such-tree");
        let out = cli(
            &d,
            &[
                "artifact",
                "upload",
                &run.to_string(),
                "release",
                "--path",
                missing.to_str().unwrap(),
            ],
        );
        assert_eq!(code(&out), 2, "{}", stderr(&out));
        assert!(
            stderr(&out).contains("no such file or directory"),
            "{}",
            stderr(&out)
        );

        let file = d.dir.path().join("one.txt");
        fs::write(&file, b"x").unwrap();
        for name in ["", "a b\n"] {
            let out = cli(
                &d,
                &[
                    "artifact",
                    "upload",
                    &run.to_string(),
                    name,
                    "--path",
                    file.to_str().unwrap(),
                ],
            );
            assert_eq!(code(&out), 2, "{name:?}: {}", stderr(&out));
        }
        let out = cli(
            &d,
            &[
                "artifact",
                "upload",
                &run.to_string(),
                "release",
                "--path",
                file.to_str().unwrap(),
                "--mode",
                "rw-r--r--",
            ],
        );
        assert_eq!(code(&out), 2, "{}", stderr(&out));
        let out = cli(
            &d,
            &[
                "artifact",
                "upload",
                &run.to_string(),
                "release",
                "--path",
                file.to_str().unwrap(),
                "--retain",
                "0",
            ],
        );
        assert_eq!(code(&out), 2, "{}", stderr(&out));
    }

    #[test]
    fn an_attach_the_controller_refuses_is_reported_with_its_code() {
        let d = deployment();
        let run = run(&d);
        // A run budget of 8 bytes: the bytes are stored, and the manifest the run may not hold is refused.
        d.objects
            .set_deployment(sentinel_store::retention::Deployment {
                run_artifact_bytes: 8,
                ..Default::default()
            });
        let file = d.dir.path().join("too-big.txt");
        fs::write(&file, b"twelve bytes").unwrap();
        let out = cli(
            &d,
            &[
                "artifact",
                "upload",
                &run.to_string(),
                "release",
                "--path",
                file.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(code(&out), 1, "{}", stderr(&out));
        let error: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(error["code"], "quota_exceeded", "{error}");
    }
}
