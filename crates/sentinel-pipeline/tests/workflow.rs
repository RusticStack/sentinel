//! What the workflow inventory says of a job, and the label change it leads to: only the bytes of a
//! chosen label move, and nothing that is not certain is offered.

use std::{fs, path::Path, process::Command};

use sentinel_core::runner::RunnerClass;
use sentinel_pipeline::workflow::{
    Blocker, Declared, Delivers, Deployment, Destination, DockerHosts, Job, KeepReason, Standing,
    Workflow, analyze, classify, relabel,
};

const PATH: &str = ".github/workflows/ci.yml";

fn classes() -> Vec<RunnerClass> {
    [
        "sentinel-1vcpu-ubuntu-2404",
        "sentinel-2vcpu-ubuntu-2404",
        "sentinel-4vcpu-ubuntu-2404",
        "sentinel-8vcpu-ubuntu-2404",
        "sentinel-4vcpu-ubuntu-2404-arm",
        "sentinel-2vcpu-windows-2025",
        "sentinel-4vcpu-windows-2025",
    ]
    .map(|label| RunnerClass::parse(label).unwrap())
    .to_vec()
}

fn read_with(text: &str, docker: DockerHosts) -> Workflow {
    let classes = classes();
    analyze(
        PATH,
        text,
        &Deployment {
            docker,
            classes: &classes,
        },
    )
    .unwrap_or_else(|error| panic!("{error}\n{text}"))
}

fn read(text: &str) -> Workflow {
    read_with(text, DockerHosts::MicrovmGuests)
}

fn refused(text: &str) -> String {
    analyze(
        PATH,
        text,
        &Deployment {
            docker: DockerHosts::MicrovmGuests,
            classes: &[],
        },
    )
    .unwrap_err()
    .to_string()
}

/// A workflow of one job whose `runs-on` and matrix are given.
fn job(runs_on: &str, matrix: &str) -> Job {
    let strategy = if matrix.is_empty() {
        String::new()
    } else {
        format!("    strategy:\n      matrix: {matrix}\n")
    };
    let text = format!(
        "on: push\njobs:\n  build:\n    runs-on: {runs_on}\n{strategy}    steps:\n      - run: make\n"
    );
    read(&text).jobs.remove(0)
}

fn moves_to(job: &Job) -> Option<String> {
    match &job.standing {
        Standing::Movable(to) => Some(to.to.class.to_string()),
        _ => None,
    }
}

fn movable(workflow: &Workflow) -> Vec<&Job> {
    workflow
        .jobs
        .iter()
        .filter(|job| moves_to(job).is_some())
        .collect()
}

fn fixtures() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/workflows");
    let mut out: Vec<(String, String)> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| {
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read_to_string(&path).unwrap(),
            )
        })
        .collect();
    out.sort();
    assert!(out.len() >= 6);
    out
}

/// What `git apply` makes of `text` with `diff`.
fn applied(text: &str, diff: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(PATH);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, text).unwrap();
    fs::write(dir.path().join("change.diff"), diff).unwrap();
    let out = Command::new("git")
        .args(["apply", "--whitespace=nowarn", "change.diff"])
        .current_dir(dir.path())
        .env("GIT_CEILING_DIRECTORIES", dir.path().parent().unwrap())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{diff}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::read_to_string(&file).unwrap()
}

/// Moves every movable job and checks the change against `expected`, the diff against Git, and that
/// a second run has nothing left to do.
fn relabelled(text: &str, expected: &str) {
    let workflow = read(text);
    let change = relabel(PATH, text, &movable(&workflow)).unwrap();
    assert_eq!(change.text, expected);
    assert_eq!(applied(text, &change.diff), expected, "{}", change.diff);
    let again = read(&change.text);
    assert!(movable(&again).is_empty());
    let nothing = relabel(PATH, &change.text, &again.jobs.iter().collect::<Vec<_>>()).unwrap();
    assert_eq!(nothing.text, change.text);
    assert_eq!(nothing.diff, "");
}

fn label(label: &str) -> Destination {
    set(&[label])
}

fn set(labels: &[&str]) -> Destination {
    let declared = Declared {
        labels: labels.iter().map(|label| (*label).to_owned()).collect(),
        group: None,
    };
    classify(&declared, false, DockerHosts::MicrovmGuests)
}

#[test]
fn a_label_becomes_the_class_that_serves_it_with_any_difference_stated() {
    for (from, to, changed) in [
        ("ubuntu-latest", "sentinel-4vcpu-ubuntu-2404", true),
        ("Ubuntu-24.04", "sentinel-4vcpu-ubuntu-2404", false),
        ("ubuntu-slim", "sentinel-1vcpu-ubuntu-2404", false),
        ("ubuntu-22.04", "sentinel-4vcpu-ubuntu-2404", true),
        ("ubuntu-24.04-arm", "sentinel-4vcpu-ubuntu-2404-arm", false),
        ("ubuntu-24.04-16core", "sentinel-16vcpu-ubuntu-2404", false),
        ("windows-latest", "sentinel-4vcpu-windows-2025", true),
        ("windows-2022", "sentinel-4vcpu-windows-2025", true),
        (
            "blacksmith-8vcpu-ubuntu-2204",
            "sentinel-8vcpu-ubuntu-2404",
            true,
        ),
        (
            "blacksmith-2vcpu-windows-2025",
            "sentinel-2vcpu-windows-2025",
            false,
        ),
        (
            "sentinel-16vcpu-ubuntu-2404-arm",
            "sentinel-16vcpu-ubuntu-2404-arm",
            false,
        ),
    ] {
        let Destination::Class(target) = label(from) else {
            panic!("{from}");
        };
        assert_eq!(target.class.to_string(), to, "{from}");
        assert_eq!(target.change.is_some(), changed, "{from}");
    }
    for (from, reason) in [
        ("macos-15", KeepReason::MacOs),
        ("macOS-latest", KeepReason::MacOs),
        ("blacksmith-4vcpu-ubuntu-2404-gpu", KeepReason::Gpu),
        ("self-hosted", KeepReason::NoClass),
        ("ubuntu-26.04", KeepReason::NoClass),
        ("blacksmith-4vcpu-debian-12", KeepReason::NoClass),
        ("${{ inputs.runner }}", KeepReason::Expression),
    ] {
        assert_eq!(label(from), Destination::Keep(reason), "{from}");
    }
}

#[test]
fn every_label_of_a_set_must_be_served() {
    let keep = |labels: &[&str], reason| {
        assert_eq!(set(labels), Destination::Keep(reason), "{labels:?}");
    };
    // The class one label names is not enough: the job asked for a machine with all of them.
    keep(&["self-hosted", "gpu", "ubuntu-24.04"], KeepReason::Gpu);
    keep(&["ubuntu-24.04", "private-network"], KeepReason::NoClass);
    keep(&["ubuntu-latest", "windows-latest"], KeepReason::NoClass);
    keep(
        &["ubuntu-latest", "${{ vars.EXTRA }}"],
        KeepReason::Expression,
    );
    keep(
        &["sentinel-2vcpu-ubuntu-2404", "sentinel-4vcpu-ubuntu-2404"],
        KeepReason::NoClass,
    );
    // Runner mode serves a set that names one Sentinel class.
    assert!(matches!(
        set(&["self-hosted", "sentinel-2vcpu-ubuntu-2404"]),
        Destination::Class(_)
    ));
    let group = Declared {
        labels: vec!["ubuntu-latest".to_owned()],
        group: Some("large-runners".to_owned()),
    };
    assert_eq!(
        classify(&group, false, DockerHosts::MicrovmGuests),
        Destination::Keep(KeepReason::NoClass)
    );
}

#[test]
fn a_matrix_that_chooses_the_runner_keeps_its_job() {
    let blocked = |matrix: &str| {
        let job = job("${{ matrix.os }}", matrix);
        assert_eq!(job.standing, Standing::Blocked(Blocker::Matrix), "{matrix}");
        job.placements
            .into_iter()
            .map(|placement| placement.labels.concat())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        blocked("{os: [ubuntu-latest, macos-latest]}"),
        ["ubuntu-latest", "macos-latest"]
    );
    // An `include` entry beside the axes adds a cell of its own, here on another system.
    assert_eq!(
        blocked("{os: [ubuntu-latest], include: [{os: macos-latest}]}"),
        ["ubuntu-latest", "macos-latest"]
    );
    // It also names the runner of a cell the axes make.
    assert_eq!(
        blocked(
            "{target: [a, b], include: [{target: a, os: ubuntu-latest}, {target: b, os: windows-latest}]}"
        ),
        ["ubuntu-latest", "windows-latest"]
    );
    assert_eq!(
        blocked("{include: [{os: ubuntu-latest}, {os: ubuntu-22.04}]}"),
        ["ubuntu-latest", "ubuntu-22.04"]
    );
}

#[test]
fn a_matrix_that_names_one_runner_moves() {
    for (runs_on, matrix) in [
        ("${{ matrix.os }}", "{os: [ubuntu-latest], go: [1, 2]}"),
        ("${{ matrix.OS }}", "{os: [ubuntu-latest]}"),
        (
            "${{ matrix.os }}",
            "{go: [1, 2], include: [{go: 1, os: ubuntu-latest}, {go: 2, os: ubuntu-latest}]}",
        ),
        (
            "${{ matrix.target.runner }}",
            "{target: [{runner: ubuntu-latest, arch: x64}, {runner: ubuntu-latest, arch: x86}]}",
        ),
        ("ubuntu-${{ matrix.v }}", "{v: [latest]}"),
        ("ubuntu-latest", "{os: [macos-latest, windows-latest]}"),
        ("ubuntu-latest", "${{ fromJSON(needs.plan.outputs.m) }}"),
    ] {
        assert_eq!(
            moves_to(&job(runs_on, matrix)).as_deref(),
            Some("sentinel-4vcpu-ubuntu-2404"),
            "{runs_on} {matrix}"
        );
    }
}

#[test]
fn a_label_that_cannot_be_read_from_the_file_keeps_its_job() {
    let wide = |axes: usize| {
        let axes: Vec<String> = (0..axes)
            .map(|axis| format!("a{axis}: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]"))
            .collect();
        format!("{{{}}}", axes.join(", "))
    };
    let every: String = (0..16)
        .map(|axis| format!("${{{{ matrix.a{axis} }}}}"))
        .collect();
    for (runs_on, matrix) in [
        ("${{ matrix.os }}", String::new()),
        ("${{ matrix.os }}", "{go: [1]}".to_owned()),
        ("${{ matrix.os }}", "${{ fromJSON(inputs.m) }}".to_owned()),
        (
            "${{ matrix.os }}",
            "{os: \"${{ fromJSON(inputs.m) }}\"}".to_owned(),
        ),
        (
            "${{ matrix.os }}",
            "{os: [ubuntu-latest], include: \"${{ fromJSON(inputs.m) }}\"}".to_owned(),
        ),
        (
            "${{ matrix.os }}",
            "{os: [{name: ubuntu-latest}]}".to_owned(),
        ),
        (
            "${{ matrix.os || 'ubuntu-latest' }}",
            "{os: [ubuntu-latest]}".to_owned(),
        ),
        ("${{ inputs.runner }}", String::new()),
        ("${{ matrix.os", "{os: [ubuntu-latest]}".to_owned()),
        // Ten to the sixteenth combinations are refused by their count, not built.
        (every.as_str(), wide(16)),
    ] {
        let job = job(&format!("'{}'", runs_on.replace('\'', "''")), &matrix);
        assert_eq!(
            job.standing,
            Standing::Blocked(Blocker::Label(KeepReason::Expression)),
            "{runs_on} {matrix}"
        );
        assert_eq!(job.placements.len(), 1);
    }
}

#[test]
fn a_job_needing_docker_needs_a_linux_microvm_guest() {
    let text = "on: push
jobs:
  container: {runs-on: ubuntu-24.04, container: 'node:22', steps: [{run: npm test}]}
  service: {runs-on: ubuntu-24.04, services: {db: {image: 'mysql:8'}}, steps: [{run: make}]}
  action: {runs-on: ubuntu-24.04, steps: [{uses: 'docker://alpine:3'}]}
  buildx: {runs-on: ubuntu-24.04, steps: [{uses: docker/setup-buildx-action@v3}]}
  command: {runs-on: ubuntu-24.04, steps: [{run: docker build .}]}
  windows: {runs-on: windows-2025, steps: [{run: docker build .}]}
  plain: {runs-on: ubuntu-24.04, steps: [{run: make}]}
";
    let guests = read_with(text, DockerHosts::MicrovmGuests);
    let containers = read_with(text, DockerHosts::ContainerOnly);
    for (guest, container) in guests.jobs.iter().zip(&containers.jobs) {
        let docker = Standing::Blocked(Blocker::Label(KeepReason::Docker));
        match guest.id.as_str() {
            "plain" => {
                assert!(!guest.uses.docker);
                assert_eq!(guest.standing, container.standing);
                assert!(moves_to(guest).is_some());
            }
            "windows" => assert_eq!(guest.standing, docker),
            id => {
                assert!(
                    matches!(&guest.standing, Standing::Movable(to) if to.to.requires_microvm),
                    "{id}"
                );
                assert_eq!(container.standing, docker, "{id}");
            }
        }
    }
}

#[test]
fn a_class_the_deployment_does_not_serve_is_never_offered() {
    let job = job("ubuntu-24.04-32core", "");
    let class = RunnerClass::parse("sentinel-32vcpu-ubuntu-2404").unwrap();
    assert_eq!(job.standing, Standing::Blocked(Blocker::NotServed(class)));
}

#[test]
fn a_job_that_publishes_or_deploys_says_what_gives_it_away() {
    let text = "on: {push: {}, release: {types: [published]}}
permissions: {contents: read, packages: write}
jobs:
  build:
    permissions: {contents: read}
    runs-on: ubuntu-latest
    steps: [{run: cargo build --release}]
  ship:
    runs-on: ubuntu-latest
    environment: {name: production, url: 'https://example.com'}
    steps:
      - uses: actions/checkout@v4
      - uses: softprops/action-gh-release@v2
      - run: |
          make
          npm publish --access public
  deploy-site:
    permissions: write-all
    uses: ./.github/workflows/site.yml
    secrets: inherit
";
    let workflow = read(text);
    let [build, ship, site] = workflow.jobs.as_slice() else {
        panic!("three jobs");
    };
    let release = Delivers::Event("release".to_owned());
    assert_eq!(build.delivers, std::slice::from_ref(&release));
    assert_eq!(
        ship.delivers,
        [
            Delivers::Environment("production".to_owned()),
            Delivers::Permission("packages".to_owned()),
            release.clone(),
            Delivers::Action("softprops/action-gh-release@v2".to_owned()),
            Delivers::Command { step: 3 },
        ]
    );
    assert_eq!(
        site.delivers,
        [
            Delivers::Permission("all".to_owned()),
            release,
            Delivers::Name
        ]
    );
    assert_eq!(site.standing, Standing::Blocked(Blocker::Reusable));
    assert_eq!(site.uses.secrets, ["*"]);
    let quiet = read(&text.replace(", release: {types: [published]}", ""));
    assert!(quiet.jobs[0].delivers.is_empty());
}

#[test]
fn the_inventory_names_what_a_job_uses_and_never_a_value() {
    let text = "name: ci
on: [push, pull_request]
env:
  SHARED: ${{ secrets.SHARED_KEY }}
jobs:
  build:
    name: Build
    runs-on: ubuntu-latest
    env:
      PLAIN: hunter2
    steps:
      - uses: actions/checkout@v4
      - uses: pypa/gh-action-pypi-publish@release/v1
      - run: curl -H 'token hunter2' https://example.com/secrets.txt
        env:
          A: ${{ secrets.A || secrets['B'] }}
          C: ${{ format('{0}', Secrets.C) }}
      - uses: some/action@v1
        with:
          all: ${{ toJSON(secrets) }}
          not: ${{ steps.secrets.outputs.x }}
";
    let workflow = read(text);
    assert_eq!(workflow.name.as_deref(), Some("ci"));
    assert_eq!(workflow.events, ["push", "pull_request"]);
    let build = &workflow.jobs[0];
    assert_eq!(build.name.as_deref(), Some("Build"));
    assert_eq!(build.line, 6);
    assert_eq!(build.uses.secrets, ["*", "A", "B", "C", "SHARED_KEY"]);
    assert_eq!(
        build.uses.actions,
        [
            "actions/checkout@v4",
            "pypa/gh-action-pypi-publish@release/v1",
            "some/action@v1"
        ]
    );
    assert!(!format!("{workflow:?}").contains("hunter2"));
}

#[test]
fn keys_the_change_does_not_depend_on_never_refuse_a_workflow() {
    let script = "x".repeat(20_000);
    let workflow = read(&format!(
        "on:
  workflow_run: {{workflows: [ci], types: [completed]}}
  workflow_call: {{secrets: {{T: {{required: true}}}}}}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: ${{{{ fromJSON(vars.LIMIT) }}}}
    continue-on-error: ${{{{ matrix.experimental }}}}
    strategy:
      fail-fast: ${{{{ github.ref != 'refs/heads/main' }}}}
      matrix:
        config: [{{name: a, flags: [x, y]}}]
    snapshot: a-key-added-later
    steps:
      - run: {script}
"
    ));
    assert_eq!(workflow.events, ["workflow_run", "workflow_call"]);
    assert!(moves_to(&workflow.jobs[0]).is_some());
}

#[test]
fn a_file_that_is_not_a_workflow_is_refused_with_its_reason() {
    for (text, expected) in [
        ("on: push\njobs: {}\n", "at least one job"),
        ("on: push\n", "a mapping of jobs"),
        ("on: push\njobs:\n  a b:\n    runs-on: x\n", "job ids of"),
        ("on: push\njobs:\n  a:\n    steps: []\n", "jobs.a.runs-on"),
        ("on: push\njobs:\n  a:\n    runs-on: []\n", "jobs.a.runs-on"),
        (
            "on: push\njobs:\n  a: &x {runs-on: b}\n",
            "anchors are not allowed",
        ),
        ("on: push\non: push\n", "duplicate key"),
        ("on: [push\n", "invalid YAML"),
    ] {
        let message = refused(text);
        assert!(message.contains(expected), "{message}\n{text}");
    }
    let deep = format!("on: push\njobs:\n{}", "- ".repeat(100_000));
    assert!(refused(&deep).contains("nesting deeper"));
    let large = format!("on: push\n# {}", "x".repeat(300 * 1024));
    assert!(refused(&large).contains("limit is"));
}

#[test]
fn only_the_label_changes_however_it_is_written() {
    const TO: &str = "sentinel-4vcpu-ubuntu-2404";
    // Alignment, comments, quoting beside the label and list syntax all stay as they are.
    for (before, after) in [
        ("runs-on: ubuntu-latest", format!("runs-on: {TO}")),
        (
            "runs-on:    ubuntu-latest   # the default",
            format!("runs-on:    {TO}   # the default"),
        ),
        ("runs-on: 'ubuntu-latest'", format!("runs-on: {TO}")),
        (
            "\"runs-on\": \"ubuntu-latest\"",
            format!("\"runs-on\": {TO}"),
        ),
        ("runs-on: [ubuntu-latest]", format!("runs-on: [{TO}]")),
        (
            "runs-on: [ ubuntu-24.04, 'ubuntu-24.04' ] # both",
            format!("runs-on: [ {TO} ] # both"),
        ),
        (
            "runs-on:\n      ubuntu-latest",
            format!("runs-on:\n      {TO}"),
        ),
        (
            "runs-on:\n    - ubuntu-24.04 # one\n    - ubuntu-24.04 # two",
            format!("runs-on:\n    - {TO} # two"),
        ),
        (
            "runs-on: >-\n      ubuntu-latest",
            format!("runs-on: >-\n      {TO}"),
        ),
        (
            "runs-on: {labels: ubuntu-latest}",
            format!("runs-on: {{labels: {TO}}}"),
        ),
        (
            "runs-on:\n      labels: [ubuntu-latest]",
            format!("runs-on:\n      labels: [{TO}]"),
        ),
    ] {
        let text = |runs_on: &str| {
            format!(
                "# café 🚀\nname: ci\non:   [push]\n\njobs:\n  build:\n    name: 'naïve 🚀 build'\n    {runs_on}\n    steps:\n      - run: |\n          echo runs-on: ubuntu-latest\n\n  lint:\n    runs-on: macos-15\n    steps: [{{run: make}}]\n"
            )
        };
        relabelled(&text(before), &text(&after));
        relabelled(
            &text(before).replace('\n', "\r\n"),
            &text(&after).replace('\n', "\r\n"),
        );
    }
}

#[test]
fn a_change_at_the_end_of_a_file_and_two_on_one_line_are_whole_diffs() {
    relabelled(
        "on: push\njobs:\n  a:\n    steps: [{run: x}]\n    runs-on: ubuntu-latest",
        "on: push\njobs:\n  a:\n    steps: [{run: x}]\n    runs-on: sentinel-4vcpu-ubuntu-2404",
    );
    relabelled(
        "{on: push, jobs: {a: {runs-on: ubuntu-latest, steps: []}, b: {runs-on: ubuntu-slim, steps: []}}}\n",
        "{on: push, jobs: {a: {runs-on: sentinel-4vcpu-ubuntu-2404, steps: []}, b: {runs-on: sentinel-1vcpu-ubuntu-2404, steps: []}}}\n",
    );
}

#[test]
fn a_label_written_in_a_form_the_edit_cannot_prove_is_left_alone() {
    assert_eq!(
        job("\"ubuntu\\x2dlatest\"", "").standing,
        Standing::Blocked(Blocker::Written)
    );
}

#[test]
fn a_job_moves_only_when_it_is_chosen() {
    let text = "on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps: [{run: make}]
  b:
    runs-on: ubuntu-latest
    steps: [{run: make}]
";
    let workflow = read(text);
    let change = relabel(PATH, text, &[&workflow.jobs[1]]).unwrap();
    let at = text.rfind("ubuntu-latest").unwrap();
    assert_eq!(
        change.text,
        format!(
            "{}sentinel-4vcpu-ubuntu-2404{}",
            &text[..at],
            &text[at + "ubuntu-latest".len()..]
        )
    );
}

#[test]
fn a_damaged_workflow_is_read_or_refused_and_never_changed_beyond_its_labels() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    let classes = classes();
    let deployment = Deployment {
        docker: DockerHosts::MicrovmGuests,
        classes: &classes,
    };
    let pieces = [
        "\0", "\t", "\n", " ", "-", ":", "[", "]", "{", "}", "|", ">", "'", "\"", "#", "${{", "}}",
        "é", "🚀", "\u{feff}", "\r",
    ];
    let mut changed = 0;
    for (name, text) in fixtures() {
        for _ in 0..400 {
            let mut at = next(text.len());
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            let text = format!(
                "{}{}{}",
                &text[..at],
                pieces[next(pieces.len())],
                &text[at..]
            );
            let Ok(workflow) = analyze(PATH, &text, &deployment) else {
                continue;
            };
            let chosen = movable(&workflow);
            let Ok(change) = relabel(PATH, &text, &chosen) else {
                panic!("{name}: a movable job must be provable\n{text}");
            };
            changed += usize::from(change.text != text);
        }
    }
    assert!(changed > 500, "{changed}");
}

#[test]
fn real_workflows_change_in_their_labels_alone() {
    let mut moved = 0;
    for (name, text) in fixtures() {
        let workflow = read(&text);
        let chosen = movable(&workflow);
        let change = relabel(PATH, &text, &chosen).unwrap();
        assert_eq!(change.diff.is_empty(), chosen.is_empty(), "{name}");
        if !chosen.is_empty() {
            assert_eq!(applied(&text, &change.diff), change.text, "{name}");
        }
        let differing: Vec<(&str, &str)> = text
            .lines()
            .zip(change.text.lines())
            .filter(|(before, after)| before != after)
            .collect();
        assert_eq!(differing.len(), chosen.len(), "{name}");
        for (before, after) in differing {
            assert!(before.trim_start().starts_with("runs-on:"), "{before}");
            assert!(after.contains("runs-on: sentinel-"), "{after}");
        }
        moved += chosen.len();
    }
    assert!(moved > 5);
}
