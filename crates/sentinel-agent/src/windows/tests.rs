use std::{assert_matches, io::Write};

use sentinel_protocol::{
    agent::{Exec, Tools},
    archive::Packer,
};

use super::*;

const KEY: auth::Key = [7; 32];

/// The worker's end of an agent that runs as whoever runs the tests.
struct Worker {
    stream: TcpStream,
    address: SocketAddrV4,
    root: tempfile::TempDir,
}

impl Worker {
    fn new() -> Worker {
        let listener = listen_on(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("workspace")).unwrap();
        let at = root.path().to_owned();
        thread::spawn(move || {
            let own = auth::Program {
                hash: blake3::hash(b"own"),
                renewable: true,
            };
            let newer = at.join("newer/agent.exe");
            serve_all(&listener, at, User::Caller, own, &newer)
        });
        let mut stream = TcpStream::connect(address).unwrap();
        auth::claim(&mut stream, &KEY).unwrap();
        let mut worker = Worker {
            stream,
            address,
            root,
        };
        worker.hello();
        worker
    }

    fn hello(&mut self) {
        let hello = Request::Hello {
            version: agent::VERSION,
        };
        assert_matches!(self.ask(&hello), Reply::Ready { .. });
    }

    fn send(&mut self, request: &Request) {
        agent::write(&mut self.stream, request).unwrap();
    }

    fn next(&mut self) -> Reply {
        agent::read(&mut self.stream).unwrap().unwrap()
    }

    fn ask(&mut self, request: &Request) -> Reply {
        self.send(request);
        self.next()
    }

    fn start(&mut self, argv: &[&str], env: &[(&str, &str)]) {
        self.start_with(argv, env, Tools::default());
    }

    fn start_with(&mut self, argv: &[&str], env: &[(&str, &str)], tools: Tools) {
        self.send(&Request::Exec(Exec {
            id: 1,
            argv: argv.iter().map(|a| (*a).to_owned()).collect(),
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            root: JOB_ROOT.into(),
            workdir: "/workspace".into(),
            user: String::new(),
            tools,
        }));
    }

    /// What the step printed on both streams, and its exit code.
    fn end(&mut self) -> (String, String, Option<i32>) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        loop {
            match self.next() {
                Reply::Output { stream, bytes, .. } => match stream {
                    Stream::Stdout => out.extend(bytes),
                    Stream::Stderr => err.extend(bytes),
                },
                Reply::Exited { code, .. } => {
                    return (
                        String::from_utf8_lossy_owned(out),
                        String::from_utf8_lossy_owned(err),
                        code,
                    );
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    fn run(&mut self, argv: &[&str], env: &[(&str, &str)]) -> (String, String, Option<i32>) {
        self.start(argv, env);
        self.end()
    }

    fn data(&mut self) -> Vec<u8> {
        let mut data = Vec::new();
        loop {
            match self.next() {
                Reply::Data(bytes) => data.extend(bytes),
                Reply::End => return data,
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}

const POWERSHELL: [&str; 4] = ["powershell", "-NoProfile", "-NonInteractive", "-Command"];

#[test]
fn a_step_prints_on_both_streams_and_leaves_its_code() {
    let mut worker = Worker::new();
    let script = "echo out& echo err>&2& echo %Greeting%& cd& exit 7";
    let (out, err, code) = worker.run(&["cmd", "/d", "/c", script], &[("GREETING", "hällo")]);
    let lines: Vec<_> = out.lines().map(str::trim_end).collect();
    assert_eq!(lines[0], "out");
    assert!(lines[2].ends_with(r"\workspace"), "{out}");
    assert_eq!(err.trim_end(), "err");
    assert_eq!(code, Some(7));

    let (_, why, code) = worker.run(&["no-such-program"], &[]);
    assert!(why.contains("not found"), "{why}");
    assert_eq!(code, Some(127));
}

#[test]
fn a_directory_that_a_step_added_is_searched_before_the_path_of_the_user_or_behind_it() {
    let mut worker = Worker::new();
    let dir = worker.root.path().join("tools");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("sentinel-tool.cmd"), "@echo found").unwrap();
    fs::write(dir.join("hostname.cmd"), "@echo taken").unwrap();
    let script = "call sentinel-tool& call hostname& echo %PATH%";
    for last in [false, true] {
        let tools = Tools {
            dirs: vec![dir.to_str().unwrap().to_owned()],
            last,
        };
        worker.start_with(&["cmd", "/d", "/c", script], &[], tools);
        let (out, err, _) = worker.end();
        let lines: Vec<_> = out.lines().map(str::trim_end).collect();
        assert_eq!(lines[0], "found", "{err}");
        assert_eq!(lines[1] == "taken", !last, "{out}");
        assert!(lines[2].to_lowercase().contains(r"\system32"), "{out}");
    }
}

#[test]
fn arguments_arrive_as_they_were_sent() {
    let mut worker = Worker::new();
    let given = [
        "a b",
        "",
        r#"say "hi""#,
        r"C:\dir\",
        r"C:\two words\",
        r#"\"x"#,
        "%PATH%",
        "ü",
    ];
    let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; \
                  [Environment]::GetCommandLineArgs() | select -Skip 6 | % { \"<$_>\" }";
    fs::write(worker.root.path().join("workspace/args.ps1"), script).unwrap();
    let mut argv = vec![
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        "args.ps1",
    ];
    argv.extend(given);
    let (out, err, _) = worker.run(&argv, &[]);
    let got: Vec<_> = out.lines().map(str::to_owned).collect();
    assert_eq!(got, given.map(|a| format!("<{a}>")), "{err}");
}

/// A background child keeps the pipes open and silent: the end of the step is told all the same.
#[test]
fn a_background_child_does_not_hold_the_steps_end_and_is_ended_with_the_rest() {
    let mut worker = Worker::new();
    let script = "echo before& start /b ping -n 600 127.0.0.1 >nul& exit 0";
    let begun = std::time::Instant::now();
    let (out, _, code) = worker.run(&["cmd", "/d", "/c", script], &[]);
    assert!(out.contains("before"));
    assert_eq!(code, Some(0));
    assert!(begun.elapsed() < Duration::from_secs(20));
    assert_eq!(worker.ask(&Request::KillStrays), Reply::Done);
    assert_eq!(
        worker.ask(&Request::WaitIdle { timeout_ms: 0 }),
        Reply::Idle(true)
    );
}

#[test]
fn another_connection_with_the_key_ends_a_running_step() {
    let mut worker = Worker::new();
    worker.start(&["ping", "-n", "600", "127.0.0.1"], &[]);
    assert_matches!(worker.next(), Reply::Output { .. });

    let mut stranger = TcpStream::connect(worker.address).unwrap();
    assert!(auth::prove(&mut stranger, &[8; 32]).is_err());

    let mut canceler = TcpStream::connect(worker.address).unwrap();
    auth::prove(&mut canceler, &KEY).unwrap();
    for request in [
        Request::Hello {
            version: agent::VERSION,
        },
        Request::SignalAll { signal: 15 },
    ] {
        agent::write(&mut canceler, &request).unwrap();
        assert!(agent::read::<Reply>(&mut canceler).unwrap().is_some());
    }
    assert_eq!(worker.end().2, Some(137));
}

#[test]
fn all_steps_together_stay_below_the_memory_limit() {
    let mut worker = Worker::new();
    let limit = Request::MemoryLimit { bytes: 256 << 20 };
    assert_eq!(worker.ask(&limit), Reply::Done);
    let mut argv = POWERSHELL.to_vec();
    argv.push("$all = @(); foreach ($i in 1..64) { $all += ,(New-Object byte[] 16MB) }; exit 0");
    let (_, _, code) = worker.run(&[&argv[..]].concat(), &[]);
    let Reply::OomKills(times) = worker.ask(&Request::OomKills) else {
        panic!("no count")
    };
    assert!(times > 0, "ended with {code:?}");
}

#[test]
fn files_go_in_and_out_and_what_a_step_wrote_is_told() {
    let mut worker = Worker::new();
    let source = tempfile::tempdir().unwrap();
    fs::create_dir_all(source.path().join("src/deep")).unwrap();
    fs::write(source.path().join("src/deep/kept"), "kept").unwrap();
    fs::write(source.path().join("src/edited"), "one").unwrap();
    let mut packer = Packer::new(Vec::new());
    packer
        .append_all(Path::new("src"), &source.path().join("src"))
        .unwrap();
    let archive = packer.finish().unwrap();
    let root = || "/job/workspace".to_owned();
    worker.send(&Request::Put { root: root() });
    worker.send(&Request::Data(archive));
    assert_eq!(worker.ask(&Request::End), Reply::Done);
    assert_eq!(worker.ask(&Request::Note { root: root() }), Reply::Done);

    let (_, err, code) = worker.run(
        &[
            "cmd",
            "/d",
            "/c",
            r"echo two>src\edited& echo new>src\deep\new",
        ],
        &[],
    );
    assert_eq!(code, Some(0), "{err}");
    worker.send(&Request::Touched { root: root() });
    let told = String::from_utf8(worker.data()).unwrap();
    let mut told: Vec<_> = told.split_terminator('\0').collect();
    told.sort_unstable();
    assert_eq!(told, ["src/deep", "src/edited"]);

    worker.send(&Request::Get {
        root: root(),
        paths: vec!["src".into(), "absent".into()],
        links: false,
    });
    let archive = worker.data();
    let back = tempfile::tempdir().unwrap();
    sentinel_protocol::archive::unpack(&mut &archive[..], back.path()).unwrap();
    assert_eq!(
        fs::read(back.path().join("src/deep/kept")).unwrap(),
        b"kept"
    );
    assert_eq!(
        fs::read(back.path().join("src/deep/new")).unwrap(),
        b"new\r\n"
    );

    let wipe = Request::Wipe { dirs: vec![root()] };
    assert_eq!(worker.ask(&wipe), Reply::Done);
    let left = fs::read_dir(worker.root.path().join("workspace")).unwrap();
    assert_eq!(left.count(), 0);
}

/// PowerShell does not make a directory for the file it writes.
#[test]
fn a_step_can_write_its_summary_without_making_a_directory_first() {
    let mut worker = Worker::new();
    let file = worker.root.path().join("run/sentinel-summary/0.md");
    let mut argv = POWERSHELL.to_vec();
    argv.push("$ErrorActionPreference = 'Stop'; '# built' | Out-File -Encoding ascii $env:SENTINEL_SUMMARY");
    let (_, err, code) = worker.run(&argv, &[("SENTINEL_SUMMARY", file.to_str().unwrap())]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(fs::read_to_string(file).unwrap().trim_end(), "# built");
}

/// The tree a job leaves, by way of the worker, to the next one. Making a link needs Developer Mode, which an image has.
#[test]
fn links_come_back_as_they_were_and_lead_where_they_led() {
    use std::os::windows::fs::{FileTypeExt, symlink_dir, symlink_file};
    let mut worker = Worker::new();
    // mklink takes a slash for a switch.
    let tree = worker.root.path().join(r"workspace\tree");
    fs::create_dir_all(tree.join("shared/locales")).unwrap();
    fs::create_dir_all(tree.join("tool")).unwrap();
    fs::create_dir_all(tree.join("empty")).unwrap();
    fs::write(tree.join("shared/locales/en"), "text").unwrap();
    symlink_dir(r"..\shared\locales", tree.join("tool/locales")).unwrap();
    symlink_file(r"..\shared\locales\en", tree.join("tool/en")).unwrap();
    symlink_dir("empty", tree.join("a-to-nothing-yet")).unwrap();
    symlink_file("absent", tree.join("dangling")).unwrap();
    let whole = tree.join("shared");
    symlink_dir(&whole, tree.join("whole")).unwrap();
    let junction = tree.join("junction");
    let made = Command::new("cmd")
        .args(["/d", "/c", "mklink", "/J"])
        .args([&junction, &whole])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");

    let get = Request::Get {
        root: "/job/workspace".into(),
        paths: vec!["tree".into()],
        links: true,
    };
    worker.send(&get);
    let archive = worker.data();
    let time = |path: &Path| fs::symlink_metadata(path).unwrap().modified().unwrap();
    let link_time = time(&tree.join("tool/locales"));
    let back = Request::Put {
        root: "/job/workspace/back".into(),
    };
    worker.send(&back);
    for part in archive.chunks(agent::CHUNK) {
        worker.send(&Request::Data(part.to_vec()));
    }
    assert_eq!(worker.ask(&Request::End), Reply::Done);

    let back = worker.root.path().join("workspace/back/tree");
    assert_eq!(fs::read(back.join("tool/locales/en")).unwrap(), b"text");
    assert_eq!(fs::read(back.join("tool/en")).unwrap(), b"text");
    assert_eq!(time(&back.join("tool/locales")), link_time);
    for name in ["whole", "junction"] {
        assert_eq!(
            fs::read(back.join(name).join("locales/en")).unwrap(),
            b"text",
            "{name}"
        );
        assert_eq!(fs::read_link(back.join(name)).unwrap(), whole, "{name}");
    }
    for (name, target, directory) in [
        ("tool/locales", r"..\shared\locales", true),
        ("tool/en", r"..\shared\locales\en", false),
        ("a-to-nothing-yet", "empty", true),
        ("dangling", "absent", false),
    ] {
        let link = back.join(name);
        assert_eq!(fs::read_link(&link).unwrap(), Path::new(target), "{name}");
        let kind = fs::symlink_metadata(&link).unwrap().file_type();
        assert_eq!(kind.is_symlink_dir(), directory, "{name}");
    }
}

/// What the worker's checkout says of a link is Git's, which does not tell what it leads to.
#[test]
fn a_link_packed_on_linux_leads_to_its_directory() {
    let mut worker = Worker::new();
    let mut builder = tar::Builder::new(Vec::new());
    for (name, target) in [
        ("a/second", "first"),
        ("a/first", "../z/dir"),
        ("a/file", "../z/dir/f"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        builder.append_link(&mut header, name, target).unwrap();
    }
    let mut header = tar::Header::new_gnu();
    header.set_size(4);
    header.set_mode(0o644);
    builder
        .append_data(&mut header, "z/dir/f", &b"text"[..])
        .unwrap();
    worker.send(&Request::Put {
        root: "/job/workspace".into(),
    });
    worker.send(&Request::Data(builder.into_inner().unwrap()));
    assert_eq!(worker.ask(&Request::End), Reply::Done);
    let at = worker.root.path().join("workspace/a");
    for path in ["first/f", "second/f", "file"] {
        assert_eq!(fs::read(at.join(path)).unwrap(), b"text", "{path}");
    }
}

/// A refused place must leave the next request readable.
#[test]
fn no_path_leaves_the_jobs_places() {
    let mut worker = Worker::new();
    for outside in [
        "/etc",
        "/job/../x",
        "/job/c:/x",
        r"\\server\share",
        "/job/a:b",
    ] {
        worker.send(&Request::Put {
            root: outside.into(),
        });
        worker.send(&Request::Data(vec![1; 100]));
        assert_matches!(worker.ask(&Request::End), Reply::Failed { .. }, "{outside}");
        let wipe = Request::Wipe {
            dirs: vec![outside.into()],
        };
        assert_matches!(worker.ask(&wipe), Reply::Failed { .. }, "{outside}");
    }
    for outside in [r"..\x", "a/../../x", "c:x", r"\x"] {
        let get = Request::Get {
            root: "/job/workspace".into(),
            paths: vec![outside.into()],
            links: false,
        };
        assert_matches!(worker.ask(&get), Reply::Failed { .. }, "{outside}");
    }
}

/// Another process of the machine must not get the port, not even with the option that shares one.
#[test]
fn nobody_can_listen_beside_the_agent() {
    let listener = listen_on(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let std::net::SocketAddr::V4(at) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    assert!(listen_on(at).is_err());
    assert!(TcpListener::bind(at).is_err());
}

#[test]
fn a_caller_that_says_nothing_does_not_keep_others_out() {
    let mut worker = Worker::new();
    let mut silent = TcpStream::connect(worker.address).unwrap();
    silent.write_all(&[3]).unwrap();
    assert_eq!(worker.ask(&Request::Engine), Reply::Done);
    let mut other = TcpStream::connect(worker.address).unwrap();
    auth::prove(&mut other, &KEY).unwrap();
}

#[test]
fn a_copy_of_a_machine_waits_for_random_numbers_of_its_own() {
    assert!(seed_version() > 0);
    let short = Duration::from_millis(20);
    assert!(renewed(0, short, || 1).is_err());
    assert!(renewed(4, short, || 4).is_err());
    let asked = std::cell::Cell::new(0);
    let third = || {
        asked.update(|n| n + 1);
        if asked.get() < 3 { 4 } else { 5 }
    };
    renewed(4, Duration::from_secs(5), third).unwrap();
    assert_eq!(asked.get(), 3);
}

/// The script is one of those that build an image. It is tested here because these tests run on Windows.
#[test]
fn a_build_runs_only_what_microsoft_signed() {
    const SCRIPT: &str =
        include_str!("../../../sentinel-worker/src/microvm/windows/image/tools.ps1");
    let (_, check) = SCRIPT.split_once("\n$publisher = ").unwrap();
    let (check, _) = check.split_once("\nfunction Run(").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let programs = std::env::var("ProgramFiles(x86)").unwrap();
    let signed = Path::new(&programs).join(r"Microsoft Visual Studio\Installer\vswhere.exe");
    let changed = dir.path().join("changed.exe");
    let mut bytes = fs::read(&signed).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(&changed, bytes).unwrap();
    let windows = std::env::var("SystemRoot").unwrap();
    let verdict = |program: &Path, before: &str| {
        let script = format!(
            "$ErrorActionPreference = 'Stop'; $publisher = {check}\n{before}\nAssert-Microsoft '{}'; 'runs'",
            program.display()
        );
        let run = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            // The modules of a newer PowerShell around the tests are not this one's.
            .env_remove("PSModulePath")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout).trim() == "runs";
        assert_eq!(run.status.success(), said);
        (said, String::from_utf8_lossy_owned(run.stderr))
    };
    let (runs, why) = verdict(&signed, "");
    assert!(runs, "{why}");
    let own = std::env::current_exe().unwrap();
    // Valid, and of another publisher of the same company.
    let system = Path::new(&windows).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    for other in [&changed, &own, &system, &dir.path().join("absent.exe")] {
        assert!(!verdict(other, "").0, "{}", other.display());
    }
    assert!(!verdict(&signed, "$roots = @()").0, "a root nobody named");
}

#[test]
fn dates_are_the_calendars() {
    let date = |secs: u64| {
        let t = civil(secs * 1_000_000_000 + 5_000_000);
        (
            t.wYear,
            t.wMonth,
            t.wDay,
            t.wHour,
            t.wMinute,
            t.wSecond,
            t.wMilliseconds,
        )
    };
    assert_eq!(date(0), (1970, 1, 1, 0, 0, 0, 5));
    assert_eq!(date(951_782_400), (2000, 2, 29, 0, 0, 0, 5));
    assert_eq!(date(1_735_689_599), (2024, 12, 31, 23, 59, 59, 5));
    assert_eq!(date(4_107_542_400), (2100, 3, 1, 0, 0, 0, 5));
}

#[test]
fn a_desktop_is_complete_when_it_started_nothing_for_a_while_and_one_that_never_rests_is_taken() {
    use steps::wait_until_same;
    let rested = Duration::from_millis(100);
    let mut asked = 0;
    let began = std::time::Instant::now();
    wait_until_same(rested, Duration::from_secs(60), || {
        asked += 1;
        // Nothing at first, then one more each time, then no change.
        Ok((1..asked.min(6)).map(|pid| (pid, 0)).collect())
    })
    .unwrap();
    assert!(asked > 6);
    assert!(began.elapsed() >= rested);

    let (mut pid, began) = (0, std::time::Instant::now());
    wait_until_same(rested, Duration::from_millis(300), || {
        pid += 1;
        Ok([(pid, 0)].into())
    })
    .unwrap();
    assert!(began.elapsed() >= Duration::from_millis(300));
}

#[test]
fn an_agent_makes_room_only_for_a_program_that_arrived_whole() {
    let listener = listen_on(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let root = tempfile::tempdir().unwrap();
    let newer = root.path().join("newer").join("agent.exe");
    let at = newer.clone();
    let agent = thread::spawn(move || {
        let own = auth::Program {
            hash: blake3::hash(b"own"),
            renewable: true,
        };
        serve_all(&listener, DRIVE.into(), User::Caller, own, &at)
    });
    let program = vec![5; 300_000];
    let hash = blake3::hash(&program);

    let mut broken = TcpStream::connect(address).unwrap();
    assert!(!auth::is(&mut broken, &hash).unwrap());
    broken.write_all(&300_000u32.to_le_bytes()).unwrap();
    broken.write_all(&program[..1000]).unwrap();
    drop(broken);
    // The one of the image still answers, and nothing of the other is there.
    let mut whole = TcpStream::connect(address).unwrap();
    assert!(!auth::is(&mut whole, &hash).unwrap());
    assert!(!newer.exists());
    auth::give(&mut whole, &program).unwrap();
    agent.join().unwrap().unwrap();
    assert_eq!(fs::read(&newer).unwrap(), program);
}
