//! `sentinel server update`: from "is there a newer release" to the installer in it.

use std::fs;

use sentinel_protocol::update::{Phase, Request, Version};

use crate::{
    cli::UpdateArgs,
    host::{Failure, Host, Layout, Result, at, go_on, release, say},
    server_host::Controller,
    update::{
        Origin,
        ask::{self, Journal},
        forward,
        github::{Found, Github, Newest, plain},
        manifest, package, version_of,
    },
};

pub fn update(layout: &Layout, host: &mut dyn Host, args: &UpdateArgs) -> Result<()> {
    // Before anything can go wrong: while the request lies there, the unit that waits for it starts this again and again.
    let request = if args.asked {
        ask::take(&layout.data.join(ask::REQUEST))?
    } else {
        None
    };
    release::installed(layout)?;
    if args.check {
        return check(layout, args);
    }
    let (alone, installed) = ask::prepare(layout, host, &Controller, request.as_ref())?;
    if !args.asked {
        // There is somebody to read what is wrong, so it is written down only from here on.
        let origin = origin(layout)?;
        let github = Github::new(&origin);
        let found = find(&github, &installed, args.version.as_ref())?;
        let journal = Journal::begin(&layout.updates(), alone, None, found.version.clone())?;
        return journal.keep(host, |journal| {
            install(host, &origin, &github, &found, journal)
        });
    }
    let Some(request) = request else {
        say("update", "nobody has asked for one");
        return Ok(());
    };
    let Request {
        number,
        version,
        again,
    } = request;
    let journal = Journal::begin(&layout.updates(), alone, Some(number), version.clone())?;
    journal.keep(host, |journal| {
        forward(&installed, &version, true)?;
        journal.may(again)?;
        let origin = origin(layout)?;
        let github = Github::new(&origin);
        let found = github.release(&version)?;
        install(host, &origin, &github, &found, journal)
    })
}

fn check(layout: &Layout, args: &UpdateArgs) -> Result<()> {
    let installed = layout
        .linked("current")
        .and_then(|release| version_of(&release))
        .ok_or_else(|| {
            Failure::refused("the installed release is missing; uninstall and install again")
        })?;
    let origin = origin(layout)?;
    let github = Github::new(&origin);
    let found = find(&github, &installed, args.version.as_ref())?;
    let (manifest, ..) = github.manifest(&found)?;
    let package = manifest.package("server", std::env::consts::ARCH)?;
    say(
        "newer",
        format_args!(
            "{} of {} can be installed over {installed}: signed, {} MB. `sudo sentinel server update` does it",
            found.version,
            manifest.date,
            package.bytes.div_ceil(1_000_000)
        ),
    );
    Ok(())
}

fn origin(layout: &Layout) -> Result<Origin> {
    Origin::read(&layout.conf).map_err(Failure::refused)
}

/// The release to install: a step forward.
fn find(github: &Github<'_>, installed: &Version, wanted: Option<&Version>) -> Result<Found> {
    let found = match wanted {
        Some(version) => {
            forward(installed, version, false)?;
            github.release(version)?
        }
        None => match github.newest(installed.is_candidate(), None)? {
            Newest::Found(found, _) => found,
            Newest::None | Newest::Unchanged => {
                return Err(Failure::refused("there is no release yet"));
            }
        },
    };
    forward(installed, &found.version, false)?;
    Ok(found)
}

/// Downloads a release whose manifest is signed, and has its own installer do the rest.
fn install(
    host: &dyn Host,
    origin: &Origin,
    github: &Github<'_>,
    found: &Found,
    journal: &mut Journal,
) -> Result<()> {
    let (manifest, text, signature) = github.manifest(found)?;
    let package = manifest.package("server", std::env::consts::ARCH)?;
    journal.phase(Phase::Downloading)?;
    let stage = package::stage("sentinel")?;
    let file = stage.join("server.tar.gz");
    package::download(
        &package::agent(plain(origin), 3),
        found.asset(&package.file)?,
        &package.sha256,
        Some(package.bytes),
        &file,
    )?;
    say(
        "download",
        format_args!("sentinel {}, signature and digest verified", found.version),
    );
    package::unpack(&file, &stage)?;
    for (name, bytes) in [(manifest::FILE, text), (manifest::SIGNATURE, signature)] {
        let path = stage.join(name);
        fs::write(&path, bytes).map_err(at("write", &path))?;
    }
    go_on(host)?;
    journal.run(&stage, &["server", "upgrade"])
}

#[cfg(test)]
mod tests {
    use sentinel_protocol::update::Status;

    use super::*;
    use crate::{
        host::{State, release::point, testing::Fake},
        server_host::PRODUCT,
        update::manifest::testing::{Files, Signer, manifest, package, serve},
    };

    const ARCH: &str = std::env::consts::ARCH;

    /// An installation of 1.0.0, and a release 1.1.0 whose installer writes down what it finds.
    struct Fx {
        _dir: tempfile::TempDir,
        layout: Layout,
        files: Files,
        signer: Signer,
        address: String,
    }

    fn fx(script: &str) -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path(), &PRODUCT);
        for path in [&layout.conf, &layout.data, &layout.release("1.0.0-old")] {
            fs::create_dir_all(path).unwrap();
        }
        point(&layout, "current", "1.0.0-old")
            .map_err(|f| f.message)
            .unwrap();
        State::default()
            .set(&layout, State::COMPLETE, "1")
            .map_err(|f| f.message)
            .unwrap();
        let signer = Signer::new();
        let (address, files) = serve(|_| Vec::new());
        let conf = format!(
            "repository = 'acme/fork'\napi = '{address}'\nkey = '{}'\n",
            signer.key()
        );
        fs::write(layout.conf.join("update.toml"), conf).unwrap();
        let fx = Fx {
            _dir: dir,
            layout,
            files,
            signer,
            address,
        };
        let script = script.replace("MARK", &fx.mark().display().to_string());
        fx.publish("1.1.0", "1.1.0", &package(&script));
        fx
    }

    impl Fx {
        fn mark(&self) -> std::path::PathBuf {
            self.layout.root.join("mark")
        }

        /// A release on GitHub, with the fields of docs.github.com/en/rest/releases/releases, and the manifest of `signed`.
        fn publish(&self, version: &str, signed: &str, bytes: &[u8]) {
            let (name, text) = (
                format!("sentinel-{signed}-{ARCH}-linux-server.tar.gz"),
                manifest(signed, &[("server", ARCH, bytes)]),
            );
            let asset = |name: &str| serde_json::json!({ "name": name, "browser_download_url": format!("{}/{name}", self.address) });
            let release = serde_json::json!({
                "tag_name": format!("v{version}"), "draft": false, "prerelease": false, "body": "", "html_url": "",
                "published_at": "2013-02-27T19:35:32Z",
                "assets": [asset(&name), asset("release-manifest.json"), asset("release-manifest.json.sig")],
            });
            let release = release.to_string().into_bytes();
            let signature = self.signer.sign(text.as_bytes()).into_bytes();
            *self.files.lock().unwrap() = vec![
                ("/repos/acme/fork/releases/latest".into(), release.clone()),
                (
                    format!("/repos/acme/fork/releases/tags/v{version}"),
                    release,
                ),
                ("/release-manifest.json".into(), text.into_bytes()),
                ("/release-manifest.json.sig".into(), signature),
                (format!("/{name}"), bytes.to_vec()),
            ];
        }

        fn change(&self, name: &str, bytes: &[u8]) {
            let mut files = self.files.lock().unwrap();
            files
                .iter_mut()
                .find(|(at, _)| at.ends_with(name))
                .unwrap()
                .1 = bytes.to_vec();
        }

        fn run(&self, version: Option<&str>, asked: bool) -> std::result::Result<(), String> {
            let args = UpdateArgs {
                version: version.map(|v| v.parse().unwrap()),
                check: false,
                asked,
            };
            update(&self.layout, &mut Fake::default(), &args).map_err(|f| f.message)
        }

        fn ask(&self, number: u64, version: &str) -> std::result::Result<(), String> {
            let request = Request {
                number,
                version: version.parse().unwrap(),
                again: false,
            };
            ask::leave(&self.layout.data.join(ask::REQUEST), &request).unwrap();
            self.run(None, true)
        }

        fn status(&self) -> Status {
            ask::read(&self.layout.updates()).unwrap()
        }
    }

    const INSTALLS: &str =
        "echo \"$@\" >MARK; cat \"$(dirname \"$0\")\"/../release-manifest.json.sig >>MARK";

    #[test]
    fn what_was_asked_for_is_checked_and_its_own_installer_runs() {
        let fx = fx(INSTALLS);
        fx.ask(7, "1.1.0").unwrap();
        let mark = fs::read_to_string(fx.mark()).unwrap();
        let signature = fx
            .signer
            .sign(manifest("1.1.0", &[("server", ARCH, &fx.served())]).as_bytes());
        assert_eq!(
            mark,
            format!("server upgrade\n{signature}"),
            "the signature comes along for the workers"
        );
        let status = fx.status();
        assert_eq!((status.request, status.phase), (Some(7), Phase::Done));
        fs::remove_file(fx.mark()).unwrap();
        fx.run(None, true).unwrap();
        assert!(!fx.mark().exists(), "a request is done once");
        fx.run(None, false).unwrap();
        assert!(fx.mark().exists(), "the newest, by hand");
    }

    impl Fx {
        fn served(&self) -> Vec<u8> {
            self.files.lock().unwrap().last().unwrap().1.clone()
        }
    }

    #[test]
    fn nothing_runs_that_is_not_signed_or_not_what_was_signed() {
        let fx = fx(INSTALLS);
        let bytes = fx.served();
        let refused = |why: &str| {
            let told = fx.ask(1, "1.1.0").unwrap_err();
            assert!(told.contains(why), "{told}");
            assert!(!fx.mark().exists(), "{why}");
            assert_eq!(
                (fx.status().phase, fx.status().avoid),
                (Phase::Refused, None),
                "{why}"
            );
            fx.publish("1.1.0", "1.1.0", &bytes);
        };
        fx.change("server.tar.gz", &package("echo bad >MARK"));
        refused("cannot download");
        let mut changed = bytes.clone();
        *changed.last_mut().unwrap() ^= 1;
        fx.change("server.tar.gz", &changed);
        refused("digest");
        let other = manifest("1.1.0", &[("server", ARCH, &changed)]);
        fx.change("manifest.json", other.as_bytes());
        fx.change("server.tar.gz", &changed);
        refused("from no key");
        fx.change("manifest.json.sig", Signer::new().sign(b"x").as_bytes());
        refused("from no key");
        fx.change("manifest.json.sig", b"");
        refused("signature");
        // The signed release of before, put up again under a new name.
        fx.publish("1.1.0", "0.9.0", &bytes);
        refused("brings the manifest of 0.9.0");
        let text = manifest("1.1.0", &[("server", "pdp11", &bytes)]);
        fx.change("manifest.json", text.as_bytes());
        fx.change(
            "manifest.json.sig",
            fx.signer.sign(text.as_bytes()).as_bytes(),
        );
        refused("has no");
        fx.change("manifest.json", &vec![b' '; 40_000]);
        refused("cannot download");
        fx.ask(2, "1.1.0").unwrap();
        assert!(fx.mark().exists());
    }

    #[test]
    fn nothing_older_and_no_candidate_is_installed_because_somebody_asked() {
        let fx = fx(INSTALLS);
        for (version, why) in [
            ("1.0.0", "already"),
            ("0.9.0", "older"),
            ("1.1.0-rc.1", "candidate"),
        ] {
            fx.publish(version, version, &package(INSTALLS));
            let told = fx.ask(1, version).unwrap_err();
            assert!(told.contains(why), "{told}");
            assert_eq!(fx.status().phase, Phase::Refused);
        }
        assert!(!fx.mark().exists());
        fx.run(Some("1.1.0-rc.1"), false).unwrap();
        assert!(
            fx.run(Some("0.9.0"), false).unwrap_err().contains("older"),
            "root too"
        );
        fs::write(fx.layout.data.join(ask::REQUEST), "1 http://example.com/\n").unwrap();
        assert!(fx.run(None, true).is_err());
    }

    #[test]
    fn a_request_that_meets_another_update_does_not_stay() {
        let fx = fx(INSTALLS);
        let _other = ask::alone(&fx.layout.updates())
            .map_err(|f| f.message)
            .unwrap();
        fx.ask(1, "1.1.0").unwrap_err();
        assert!(
            !fx.layout.data.join(ask::REQUEST).exists(),
            "the path unit starts the service again and again, until systemd gives both up"
        );
        let answer = ask::answers(&fx.layout.updates()).next().unwrap();
        assert_eq!((answer.request, answer.phase), (Some(1), Phase::Refused));
        assert!(
            answer.message.contains("another update"),
            "{}",
            answer.message
        );
    }

    #[test]
    fn a_release_that_did_not_come_up_is_remembered() {
        let fx = fx("echo 'the service did not start' >&2; exit 1");
        assert!(fx.ask(3, "1.1.0").is_err());
        let status = fx.status();
        assert_eq!(
            (status.phase, &*status.message),
            (Phase::Failed, "the service did not start")
        );
        assert_eq!(status.avoid, Some("1.1.0".parse().unwrap()));
        let told = fx.ask(4, "1.1.0").unwrap_err();
        assert!(told.contains("only when a person asks"), "{told}");
    }

    #[test]
    fn a_release_that_stays_without_its_web_interface_says_what_is_missing() {
        let fx = fx("echo 'the web interface does not start' >&2; exit 4");
        assert!(fx.ask(3, "1.1.0").is_err());
        let status = fx.status();
        assert_eq!(
            (status.phase, &*status.message, status.avoid),
            (Phase::Done, "the web interface does not start", None)
        );
    }
}
