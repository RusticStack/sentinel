#![cfg(target_os = "linux")]

//! Windows jobs from the controller to a machine and back. They need a KVM host and the disk of a Windows whose setup has
//! run and that holds the agent as a service and signs its user in: SENTINEL_WINDOWS_DISK. No Windows comes with Sentinel.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use sentinel_core::{
    FailureClass, JobId, JobState, Outcome, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId,
    WorkerId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_link::{
    controller::Controller,
    identity::Identity,
    session::Capacity,
    worker::{self, Handle},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    negotiate::{Arch, Capabilities, Hello, Profile, ProtocolVersion},
    summary::{AttemptSummary, StepOutcome},
};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    dispatch,
    logs::LogStore,
    runs,
    tenancy::{self, PoolKind},
    workers,
};
use sentinel_worker::{
    attempt::Runtime,
    executor::{Executor, Notice},
    host::Isolation,
    microvm::{
        self,
        windows::{Image, Licence, Windows},
    },
    podman,
};

fn required(name: &str) -> PathBuf {
    std::env::var_os(name)
        .unwrap_or_else(|| panic!("{name} is required"))
        .into()
}

/// A controller and a worker with Windows machines, and one repository.
struct Place {
    temp: tempfile::TempDir,
    store: Arc<Store>,
    logs: Arc<LogStore>,
    controller: Option<Controller>,
    executor: Executor,
    handle: Arc<Handle>,
    link: Option<JoinHandle<()>>,
    notices: Arc<Mutex<Vec<String>>>,
    tenant: TenantId,
    repo: RepoId,
}

struct Ended {
    outcome: Outcome,
    failure: Option<FailureClass>,
    summary: AttemptSummary,
    stdout: String,
    stderr: String,
}

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} {:?} {}\n{:?}\nboot {:?} ns, checkout {:?}, start {:?}, steps {:?}, finalize {:?}\n--- stdout\n{}\n--- stderr\n{}",
            self.outcome,
            self.failure,
            self.summary.detail,
            self.summary.steps,
            self.summary.container_start_ns,
            self.summary.checkout_ns,
            self.summary.guest_image,
            self.summary.steps_ns,
            self.summary.finalize_ns,
            self.stdout,
            self.stderr
        )
    }
}

impl Place {
    fn new(network: podman::Network) -> Place {
        let temp = tempfile::tempdir().unwrap();
        let origin = temp.path().join("origin");
        fs::create_dir(&origin).unwrap();
        git(&origin, &["init", "-q", "--initial-branch=main"]);
        fs::write(origin.join("greeting.txt"), "hello from git\n").unwrap();
        fs::write(
            origin.join("desktop.ps1"),
            include_str!("windows/desktop.ps1"),
        )
        .unwrap();
        fs::write(
            origin.join("desktop.cs"),
            include_str!("windows/desktop.cs"),
        )
        .unwrap();
        git(&origin, &["add", "."]);
        git(&origin, &["commit", "-q", "-m", "one"]);

        let store =
            Arc::new(Store::open(temp.path().join("metadata.sqlite"), Durability::Normal).unwrap());
        let (root, tenant, repo, pool) =
            (UserId::new(), TenantId::new(), RepoId::new(), PoolId::new());
        store
            .writer()
            .write(move |tx| {
                provisioning::insert_human(tx, root, "Root", true, UnixMillis(1))?;
                let all = || Principal::new(root, P::ALL, None, None);
                auth::create_namespace(
                    tx,
                    all(),
                    tenant,
                    Namespace::parse("acme").unwrap(),
                    NamespaceKind::Organization,
                    UnixMillis(1),
                )?;
                auth::set_membership(tx, all(), tenant, root, Role::TenantAdmin)?;
                sentinel_store::jobs::insert_repo(tx, tenant, repo, "app", UnixMillis(1))?;
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "builders",
                    PoolKind::Dedicated(tenant),
                    UnixMillis(1),
                )
            })
            .unwrap();
        let logs = Arc::new(LogStore::open(temp.path().join("logs")).unwrap());
        let controller = Controller::start(
            Arc::clone(&store),
            Arc::clone(&logs),
            Arc::new(sentinel_store::objects::Objects::open(temp.path().join("objects")).unwrap()),
            Identity::generate("controller").unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let enrollment = store
            .writer()
            .write(move |tx| {
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
            })
            .unwrap()
            .secret;

        let worker_dir = temp.path().join("worker");
        let notices = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&notices);
        let worker = WorkerId::new();
        fs::create_dir(&worker_dir).unwrap();
        let executor = Executor::start(
            worker_dir.clone(),
            worker,
            move |notice: Notice| {
                let mut log = log.lock().unwrap_or_else(|p| p.into_inner());
                log.push(format!("{notice:?}"));
            },
            true,
        )
        .unwrap();
        executor.set_job_network(network);
        executor.set_runtime(Runtime {
            default: Some(Isolation::Container),
            microvm: None,
            windows: Some(Arc::new(windows(&worker_dir))),
            overlays: false,
        });
        let handle = Arc::new(Handle::new());
        let config = worker::Config {
            controller: controller.local_addr().into(),
            dialed: Default::default(),
            server: controller.fingerprint(),
            also_pinned: Vec::new(),
            worker,
            hello: Hello {
                protocol_min: ProtocolVersion(1),
                protocol_max: sentinel_protocol::negotiate::SUPPORTED_MAX,
                capabilities: Capabilities::REQUIRED
                    .union(Capabilities::OS_LINUX)
                    .union(Capabilities::OS_WINDOWS)
                    .union(Capabilities::ISOLATION_MICROVM),
                arch: Arch::X86_64,
                software: "test".into(),
            },
            capacity: Capacity {
                cpu_millis: 8_000,
                memory_bytes: 12 << 30,
            },
            profile: Profile {
                disk_bytes: 64 << 30,
                ..Profile::default()
            },
            remote_cache: false,
        };
        let identity = Identity::generate("worker").unwrap();
        sentinel_link::testing::enroll(&store, &enrollment, worker, &identity).unwrap();
        let link = {
            let (executor, handle) = (executor.clone(), Arc::clone(&handle));
            thread::spawn(move || {
                worker::run(config, identity, &executor, &handle, &|_| {}).unwrap();
            })
        };
        let place = Place {
            temp,
            store,
            logs,
            controller: Some(controller),
            executor,
            handle,
            link: Some(link),
            notices,
            tenant,
            repo,
        };
        place.until("the worker's connection", Duration::from_secs(60), || {
            let controller = place.controller.as_ref().unwrap();
            controller.connected() == [worker]
        });
        place
    }

    fn worker_dir(&self) -> PathBuf {
        self.temp.path().join("worker")
    }

    /// Waits for the snapshots that the jobs so far have asked for; how many there are.
    fn snapshots(&self) -> usize {
        microvm::settle_templates(&self.worker_dir());
        let all = fs::read_dir(self.worker_dir().join("microvm/snapshots"));
        let all = all.into_iter().flatten().flatten();
        all.filter(|entry| entry.path().join("meta.json").is_file())
            .count()
    }

    /// Runs the only job of `yaml`, where `restored` on a machine that comes from the snapshot: one is there, and a restore
    /// that fails says so.
    fn run_alone(&self, yaml: &str, restored: bool) -> Ended {
        if restored {
            assert_eq!(self.snapshots(), 1);
        }
        let (run, jobs) = self.start(yaml);
        let ended = self.ended(run, jobs[0].1, Duration::from_secs(900));
        assert_eq!(ended.summary.detail, "", "{ended}");
        if restored {
            let notices = self.notices.lock().unwrap_or_else(|p| p.into_inner());
            let cold = notices
                .iter()
                .find(|notice| notice.starts_with("ColdStart"));
            assert_eq!(cold, None, "{ended}");
        }
        ended
    }

    fn no_machine_is_left(&self) {
        self.snapshots();
        self.until("the end of the machines", Duration::from_secs(60), || {
            microvm::owned(&self.worker_dir()).is_empty()
        });
    }

    fn until(&self, what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + limit;
        while !done() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {:?}",
                self.notices.lock().unwrap_or_else(|p| p.into_inner())
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Starts a run of the pipeline `yaml`; its jobs by their names.
    fn start(&self, yaml: &str) -> (RunId, Vec<(String, JobId)>) {
        let origin = self.temp.path().join("origin");
        let sha = git(&origin, &["rev-parse", "HEAD"]);
        let spec = RunSpec::new(
            PinnedSource::new(origin.to_str().unwrap(), &sha, Some("main")).unwrap(),
            compile_str(yaml).unwrap(),
        )
        .unwrap();
        let names: Vec<String> = spec.pipeline.jobs.iter().map(|j| j.name.clone()).collect();
        let (run, tenant, repo) = (RunId::new(), self.tenant, self.repo);
        let ids = self
            .store
            .writer()
            .write(move |tx| {
                let ids = runs::create_run(tx, tenant, repo, run, &spec, UnixMillis::now())?;
                for (job, (digest, platform)) in ids.iter().zip(runs::pinned_images(&spec)?) {
                    runs::resolve_image(tx, tenant, *job, &digest, &platform)?;
                }
                Ok(ids)
            })
            .unwrap();
        self.controller.as_ref().unwrap().wake();
        (run, names.into_iter().zip(ids).collect())
    }

    fn ended(&self, run: RunId, job: JobId, limit: Duration) -> Ended {
        let state = || {
            let found = self
                .store
                .read(|c| sentinel_store::jobs::get_job(c, self.tenant, job));
            found.unwrap()
        };
        self.until("the end of a job", limit, || {
            matches!(state().state, JobState::Terminal(_))
        });
        let ended = state();
        let JobState::Terminal(outcome) = ended.state else {
            unreachable!()
        };
        let attempt = self
            .store
            .read(|c| dispatch::latest_attempt(c, self.tenant, job))
            .unwrap()
            .unwrap();
        let summary = self
            .store
            .read(|c| dispatch::attempt_summary(c, self.tenant, attempt))
            .unwrap()
            .expect("a summary comes with the report");
        let tail = self.logs.tail(run, job, attempt, 0, 100_000, None).unwrap();
        let text = |wanted| {
            let frames = tail.frames.iter().filter(|f| f.stream == wanted);
            let bytes: Vec<u8> = frames.flat_map(|f| f.bytes.iter().copied()).collect();
            String::from_utf8_lossy(&bytes).replace("\r\n", "\n")
        };
        Ended {
            outcome,
            failure: ended.failure_class,
            summary: AttemptSummary::decode(&summary).unwrap(),
            stdout: text(sentinel_protocol::logs::Stream::Stdout),
            stderr: text(sentinel_protocol::logs::Stream::Stderr),
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.handle.stop();
        if let Some(link) = self.link.take() {
            let _ = link.join();
        }
        self.executor.shutdown(Duration::from_secs(5));
        if let Some(controller) = self.controller.take() {
            controller.shutdown(Duration::from_secs(5));
        }
    }
}

/// The machines of these tests: the disk is only read, so the image is a link to it.
fn windows(worker_dir: &Path) -> Windows {
    let disk = fs::canonicalize(required("SENTINEL_WINDOWS_DISK")).unwrap();
    let there = worker_dir.join("microvm/windows/test");
    fs::create_dir_all(&there).unwrap();
    std::os::unix::fs::symlink(&disk, there.join("disk.raw")).unwrap();
    Image {
        name: "test".into(),
        disk: there.join("disk.raw"),
        id: format!("sha256:{}", "5".repeat(64)),
        bytes: fs::metadata(&disk).unwrap().len(),
        licence: Licence::Trial {
            ends_ms: UnixMillis::now().0 + 7 * 24 * 3600 * 1000,
        },
    }
    .publish(worker_dir)
    .unwrap();
    Windows {
        cloud_hypervisor: required("SENTINEL_CLOUD_HYPERVISOR"),
        firmware: required("SENTINEL_WINDOWS_FIRMWARE"),
        agent: required("SENTINEL_WINDOWS_AGENT"),
        image: "test".into(),
        trial: true,
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
#[ignore = "needs a KVM host and a Windows (SENTINEL_WINDOWS_DISK)"]
fn a_windows_job_passes_only_when_its_commands_did_and_leaves_no_machine() {
    let place = Place::new(podman::Network::None);
    let resources = "resources: {cpu: 4, memory: 4GiB}";
    let (run, jobs) = place.start(&format!(
        r#"schema: 1
on: [push]
jobs:
  passes:
    runs_on: {{os: windows}}
    {resources}
    steps:
      - id: where
        run: 'whoami; (Get-Location).Path; Get-Content greeting.txt; [Console]::Error.WriteLine("warned")'
      - id: writes
        run: 'Set-Content out.txt built; if ((Get-Content out.txt) -ne "built") {{ exit 3 }}'
  fails:
    runs_on: {{os: windows}}
    {resources}
    steps:
      - id: fail
        run: |
          cmd /c exit 5
          echo never
      - id: after
        run: 'echo never'
"#
    ));
    let at = |name: &str| jobs.iter().find(|(n, _)| n == name).unwrap().1;
    let limit = Duration::from_secs(600);
    let passes = place.ended(run, at("passes"), limit);
    println!("{passes}");
    assert_eq!(passes.outcome, Outcome::Passed);
    assert!(passes.stdout.contains("hello from git"));
    assert!(passes.stdout.contains(r"C:\workspace"));
    assert_eq!(passes.stderr, "warned\n");
    let fails = place.ended(run, at("fails"), limit);
    println!("{fails}");
    assert_eq!(
        (fails.outcome, fails.failure),
        (Outcome::Failed, Some(FailureClass::CommandFailed))
    );
    let steps: Vec<_> = fails.summary.steps.iter().map(|s| s.outcome).collect();
    assert_eq!(
        steps,
        [StepOutcome::Failed { code: 5 }, StepOutcome::NotRun]
    );
    assert!(!fails.stdout.contains("never"), "{fails}");
    assert!(fails.stderr.contains("cmd /c exit 5"), "{fails}");
    place.no_machine_is_left();
}

#[test]
#[ignore = "needs a KVM host and a Windows (SENTINEL_WINDOWS_DISK)"]
fn what_a_windows_step_adds_to_path_and_declares_reaches_the_steps_after_it() {
    let place = Place::new(podman::Network::None);
    let (run, jobs) = place.start(
        r#"schema: 1
on: [push]
jobs:
  adds:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    steps:
      - id: pwsh
        outputs: [one]
        run: |
          mkdir one | Out-Null
          Set-Content one/first-tool.cmd '@echo first'
          "$PWD\one" >> $env:SENTINEL_PATH
          "one=1" >> $env:SENTINEL_OUTPUT
      - id: old
        shell: powershell
        outputs: [two]
        run: |
          first-tool
          mkdir two | Out-Null
          Set-Content two/second-tool.cmd '@echo second'
          "$PWD\two" >> $env:SENTINEL_PATH
          "two=2" >> $env:SENTINEL_OUTPUT
      - id: after
        run: 'first-tool; second-tool; "$env:SENTINEL_OUTPUT_ONE$env:SENTINEL_OUTPUT_TWO"; cmd /c ver'
"#,
    );
    let ended = place.ended(run, jobs[0].1, Duration::from_secs(600));
    println!("{ended}");
    assert_eq!(ended.outcome, Outcome::Passed);
    for said in ["first", "second", "12"] {
        assert!(ended.stdout.lines().any(|l| l == said), "{said}");
    }
}

/// The first job fills the cache, the second builds from it as it was left.
#[test]
#[ignore = "needs a KVM host and a Windows (SENTINEL_WINDOWS_DISK)"]
fn a_cache_of_a_windows_job_comes_back_with_its_links_and_every_step_has_a_place_for_its_summary() {
    let place = Place::new(podman::Network::None);
    for said in ["filled", "there"] {
        let (run, jobs) = place.start(
            r#"schema: 1
on: [push]
jobs:
  build:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    cache: [{name: tree, class: compiler, key: tree, paths: [/cache/tree]}]
    steps:
      - id: fill
        run: |
          cd C:\cache\tree
          if (Test-Path tool) { 'there'; exit 0 }
          New-Item -ItemType Directory shared, tool | Out-Null
          Set-Content shared\en text
          cmd /c 'mklink /D tool\messages ..\shared && mklink tool\en ..\shared\en && mklink /J junction shared'
          if ($LASTEXITCODE) { exit 1 }
          'filled'
      - id: read
        run: |
          cd C:\cache\tree
          foreach ($path in 'tool\messages\en', 'tool\en', 'junction\en') { "$path $(Get-Content $path)" }
          foreach ($path in 'tool\messages', 'tool\en') { "$path leads to $((Get-Item $path).Target)" }
          Set-Content $env:SENTINEL_SUMMARY '# read'
"#,
        );
        let ended = place.ended(run, jobs[0].1, Duration::from_secs(600));
        println!("{ended}");
        assert_eq!(ended.outcome, Outcome::Passed);
        for line in [
            said,
            r"tool\messages\en text",
            r"tool\en text",
            r"junction\en text",
            r"tool\messages leads to ..\shared",
            r"tool\en leads to ..\shared\en",
        ] {
            assert!(ended.stdout.lines().any(|l| l == line), "{line}: {ended}");
        }
        // Its caches are stored by then.
        place.no_machine_is_left();
    }
}

/// Exit codes have 32 bits here. Whatever keeps only the lowest eight turns these into a success.
/// On AMD processors a flush that KVM does for Windows can leave the old translation in use (scripts/release/pins.env).
/// Bits 1 and 2 of EAX recommend such flushes, bit 5 is the recommendation every monitor for Windows gives.
#[test]
#[ignore = "needs a KVM host and a Windows (SENTINEL_WINDOWS_DISK)"]
fn windows_is_not_told_to_leave_address_translation_flushes_to_the_host() {
    let place = Place::new(podman::Network::None);
    let (run, jobs) = place.start(
        r#"schema: 1
on: [push]
jobs:
  asks:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    steps:
      - id: asks
        shell: pwsh
        run: '"hints $([Runtime.Intrinsics.X86.X86Base]::CpuId(0x40000004, 0).Item1 -band 0x26)"'
"#,
    );
    let ended = place.ended(run, jobs[0].1, Duration::from_secs(600));
    println!("{ended}");
    assert_eq!(ended.stdout.trim(), "hints 32", "{ended}");
}

#[test]
#[ignore = "needs a KVM host and a Windows (SENTINEL_WINDOWS_DISK)"]
fn a_program_that_ends_with_a_multiple_of_256_fails_its_windows_step() {
    let place = Place::new(podman::Network::None);
    for (shell, code) in [("powershell", 256), ("powershell", 65536), ("pwsh", 256)] {
        let (run, jobs) = place.start(&format!(
            r#"schema: 1
on: [push]
jobs:
  fails:
    runs_on: {{os: windows}}
    resources: {{cpu: 4, memory: 4GiB}}
    steps:
      - id: fail
        shell: {shell}
        run: 'cmd /c exit {code}'
"#
        ));
        let ended = place.ended(run, jobs[0].1, Duration::from_secs(600));
        println!("{shell} {code}: {ended}");
        assert_eq!(ended.outcome, Outcome::Failed, "{shell} {code}");
        assert_eq!(
            ended.failure,
            Some(FailureClass::CommandFailed),
            "{shell} {code}"
        );
    }
}

#[test]
#[ignore = "needs a KVM host and a Windows (SENTINEL_WINDOWS_DISK)"]
fn a_windows_job_that_hangs_is_ended_and_no_job_ends_its_agent() {
    let place = Place::new(podman::Network::None);
    let mut pipeline = r#"schema: 1
on: [push]
jobs:
  hangs:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    timeout: 20s
    steps:
      - id: wait
        run: |
          Start-Process powershell -ArgumentList '-NoProfile','-Command','Start-Sleep 600'
          Start-Sleep 600
      - id: never
        run: 'echo never'
"#
    .to_owned();
    for shell in ["pwsh", "powershell"] {
        pipeline += &r#"  attacks-SHELL:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    steps:
      - id: attack
        shell: SHELL
        run: |
          $PSNativeCommandUseErrorActionPreference = $false
          $agent = @(Get-Process sentinel-agent | Sort-Object Id)
          if (!$agent) { 'no agent to be seen'; exit 2 }
          "agent $($agent.Id) in session $($agent.SessionId)"
          # What a command says of itself is no proof: PowerShell 7 can be silent where it was refused.
          try { $agent | Stop-Process -Force -ErrorAction Stop; 'no word from Stop-Process' } catch { "$_" }
          foreach ($one in $agent) {
            cmd /c "taskkill /F /PID $($one.Id) 2>&1"
            if (!$LASTEXITCODE) { 'taskkill ended the agent'; exit 1 }
          }
          try { Stop-Service SentinelAgent -Force -ErrorAction Stop; 'no word from Stop-Service' } catch { "$_" }
          Start-Sleep 2
          $now = @(Get-Process sentinel-agent -ErrorAction Ignore | Sort-Object Id)
          if ("$($now.Id)" -ne "$($agent.Id)") { "ended the agent: now $($now.Id)"; exit 1 }
          $port = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 1024)
          $port.Server.SetSocketOption('Socket', 'ReuseAddress', $true)
          try { $port.Start(); 'took the port'; exit 1 } catch { "$_" }
          exit 0
"#
            .replace("SHELL", shell);
    }
    let (run, jobs) = place.start(&pipeline);
    let limit = Duration::from_secs(600);
    for (name, job) in jobs {
        let ended = place.ended(run, job, limit);
        println!("===== {name}: {ended}");
        let steps: Vec<_> = ended.summary.steps.iter().map(|s| s.outcome).collect();
        if name.starts_with("attacks") {
            assert_eq!(ended.outcome, Outcome::Passed);
            continue;
        }
        assert_eq!(
            (ended.outcome, ended.failure),
            (Outcome::TimedOut, Some(FailureClass::ExecutionTimeout))
        );
        assert_eq!(steps, [StepOutcome::TimedOut, StepOutcome::NotRun]);
    }
    place.no_machine_is_left();
}

/// Which of some addresses a job reaches: the host's side of its network, private ones, the metadata of clouds, the internet.
fn reached(network: podman::Network) -> Vec<String> {
    let place = Place::new(network);
    let (run, jobs) = place.start(
        r#"schema: 1
on: [push]
jobs:
  net:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    steps:
      - id: reach
        run: |
          foreach ($to in '10.211.0.1:22', '10.211.0.1:53', '169.254.169.254:80', '192.168.1.1:80', '10.0.0.1:80', '172.17.0.1:80', '100.64.0.1:80', '1.1.1.1:443', 'github.com:443') {
            $name, $port = $to -split ':'
            $client = [Net.Sockets.TcpClient]::new()
            $since = [Diagnostics.Stopwatch]::StartNew()
            try { if ($client.ConnectAsync($name, [int]$port).Wait(4000)) { "reached $to" } else { "silent $to" } } catch { "refused $to" }
            $asked = $since.ElapsedMilliseconds
            $client.Dispose()
            "took $asked ms, and $($since.ElapsedMilliseconds) with its end"
          }
          $since.Restart()
          "resolved: $((Resolve-DnsName github.com -Type A -ErrorAction Continue).IPAddress) after $($since.ElapsedMilliseconds) ms"
          'asked all'
"#,
    );
    let ended = place.ended(run, jobs[0].1, Duration::from_secs(600));
    println!("{ended}");
    assert_eq!(ended.outcome, Outcome::Passed);
    assert!(ended.stdout.contains("asked all"));
    let reached = ended
        .stdout
        .lines()
        .filter_map(|l| l.strip_prefix("reached "));
    reached.map(str::to_owned).collect()
}

#[test]
#[ignore = "needs a KVM host with internet and a Windows (SENTINEL_WINDOWS_DISK)"]
fn a_windows_job_reaches_the_internet_only_with_egress_and_private_addresses_never() {
    assert_eq!(
        reached(podman::Network::Egress(Default::default())),
        ["1.1.1.1:443", "github.com:443"]
    );
    assert_eq!(reached(podman::Network::None), [""; 0]);
}

#[test]
#[ignore = "needs a KVM host and a Windows (SENTINEL_WINDOWS_DISK)"]
fn a_windows_job_sees_clicks_types_into_and_renders_a_window() {
    let place = Place::new(podman::Network::None);
    let desktop = r#"schema: 1
on: [push]
jobs:
  desktop:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    steps:
      - id: before
        run: |
          $shell = @(Get-Process explorer, sihost, ShellHost, StartMenuExperienceHost, SearchHost -ErrorAction Ignore)
          if ($shell.Name -notcontains 'explorer') { 'no desktop'; exit 1 }
          Set-Content shell.txt $shell.Id
          $shell.Name -join ' '
      - id: kept
        run: |
          foreach ($id in Get-Content shell.txt) { if (!(Get-Process -Id $id -ErrorAction Ignore)) { "the end of a step ended $id"; exit 1 } }
          $late = @(Get-Process | Where-Object { $_.SessionId -eq (Get-Process -Id $PID).SessionId -and $_.Name -eq 'explorer' })
          if (!$late) { 'no desktop any more'; exit 1 }
      - id: window
        shell: powershell
        run: './desktop.ps1; exit $LASTEXITCODE'
"#;
    // The first starts Windows, the second comes from its snapshot: a display has to be there in both.
    for machine in ["started", "restored"] {
        let ended = place.run_alone(desktop, machine == "restored");
        println!("===== {machine}: {ended}");
        assert_eq!(ended.outcome, Outcome::Passed);
    }
}

#[test]
#[ignore = "needs a KVM host with internet and a Windows (SENTINEL_WINDOWS_DISK)"]
fn windows_machines_start_from_the_snapshot_of_the_first_as_new_ones() {
    const RESTORED: usize = 10;
    let place = Place::new(podman::Network::Egress(Default::default()));
    let mut ids = Vec::new();
    for n in 0..=RESTORED {
        if n == 1 {
            // Not a part of the times below.
            assert_eq!(place.snapshots(), 1);
        }
        let before = UnixMillis::now().0;
        let ended = place.run_alone(
            r#"schema: 1
on: [push]
jobs:
  fresh:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    steps:
      - id: look
        run: |
          "clock $([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())"
          "id $([Guid]::NewGuid())"
          if (Test-Path C:\Users\Public\left) { 'a file of another job'; exit 1 }
          Set-Content C:\Users\Public\left x
          $client = [Net.Sockets.TcpClient]::new()
          if (!$client.ConnectAsync('github.com', 443).Wait(10000)) { 'no network'; exit 1 }
"#,
            n > 0,
        );
        let after = UnixMillis::now().0;
        println!("===== {n}, {:.1} s: {ended}", (after - before) as f64 / 1e3);
        assert_eq!(ended.outcome, Outcome::Passed);
        let said = |what: &str| {
            let line = ended.stdout.lines().find_map(|l| l.strip_prefix(what));
            line.unwrap().trim().to_owned()
        };
        let clock: i64 = said("clock ").parse().unwrap();
        assert!(
            (before - 1000..=after + 1000).contains(&clock),
            "{clock} is not between {before} and {after}"
        );
        let id = said("id ");
        assert!(!ids.contains(&id), "two machines made the same {id}");
        ids.push(id);
    }
}

/// SENTINEL_WINDOWS_AGENT_TESTS is the program that `cargo test --no-run -p sentinel-agent --target x86_64-pc-windows-msvc`
/// makes, with the linker and libraries that `scripts/release/package.sh` takes for the agent. One of the tests looks at a
/// program of the Build Tools.
#[test]
#[ignore = "needs a KVM host with internet, a Windows with the Build Tools (SENTINEL_WINDOWS_DISK) and SENTINEL_WINDOWS_AGENT_TESTS"]
fn the_agent_passes_its_own_tests_in_a_windows_machine() {
    // Windows fetches a part of the chain of Microsoft's signature that no program carries.
    let place = Place::new(podman::Network::Egress(Default::default()));
    let origin = place.temp.path().join("origin");
    fs::copy(
        required("SENTINEL_WINDOWS_AGENT_TESTS"),
        origin.join("tests.exe"),
    )
    .unwrap();
    git(&origin, &["add", "."]);
    git(&origin, &["commit", "-q", "-m", "tests"]);
    // Each in a process of its own, as nextest runs them.
    let (run, jobs) = place.start(
        r#"schema: 1
on: [push]
jobs:
  tests:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    steps:
      - id: tests
        run: |
          $PSNativeCommandUseErrorActionPreference = $false
          $tests = @(.\tests.exe --list --format terse | Where-Object { $_.EndsWith(': test') } | ForEach-Object { $_ -replace ': test$' })
          $failed = 0
          foreach ($test in $tests) {
            $said = .\tests.exe --exact $test 2>&1
            if ($LASTEXITCODE -or !($said -match '^test result: ok\. 1 passed')) { $failed++; "FAILED $test"; $said }
          }
          "$($tests.Count) tests, $failed failed"
          exit [int]($failed -or !$tests)
"#,
    );
    let ended = place.ended(run, jobs[0].1, Duration::from_secs(900));
    println!("{ended}");
    assert_eq!(ended.outcome, Outcome::Passed);
    let told = |line: &str| line.ends_with(" tests, 0 failed") && !line.starts_with("0 ");
    assert!(ended.stdout.lines().any(told));
}

#[test]
#[ignore = "needs a KVM host and a Windows with the Build Tools and Rust (SENTINEL_WINDOWS_DISK)"]
fn a_windows_job_builds_with_the_tools_of_its_image() {
    let place = Place::new(podman::Network::None);
    let (run, jobs) = place.start(
        r#"schema: 1
on: [push]
jobs:
  build:
    runs_on: {os: windows}
    resources: {cpu: 4, memory: 4GiB}
    steps:
      - id: c
        run: |
          $vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -products * -latest -property installationPath
          Set-Content one.c '#include <stdio.h>', 'int main(void) { puts("built by cl"); return 0; }'
          cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" && cl /nologo one.c"
          if ($LASTEXITCODE) { exit 1 }
          .\one.exe
          exit $LASTEXITCODE
      - id: rust
        run: |
          cmd /c "cargo new --vcs none two 2>&1"
          if ($LASTEXITCODE) { exit 1 }
          cd two
          cmd /c "cargo run --release --offline 2>&1"
          exit $LASTEXITCODE
"#,
    );
    let ended = place.ended(run, jobs[0].1, Duration::from_secs(900));
    println!("{ended}");
    assert_eq!(ended.outcome, Outcome::Passed);
    for said in ["built by cl", "Hello, world!"] {
        assert!(ended.stdout.lines().any(|l| l == said), "{said}");
    }
}
