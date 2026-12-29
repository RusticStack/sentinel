//! Services beside a job: what a declaration may say, what it does to the job's isolation, and that it reaches the
//! digest, the spec and the explanation.

use sentinel_pipeline::{
    Explanation, PinnedSource, RunSpec, compile_str,
    schema::{Isolation, Job},
};

const FULL: &str = include_str!("../../../fixtures/pipelines/valid/services.yml");

fn job(rest: &str) -> String {
    format!(
        "schema: 1\non: [push]\njobs:\n  test:\n    image: busybox\n{rest}    steps: [{{id: s, run: echo}}]\n"
    )
}

fn compiled(rest: &str) -> Job {
    compile_str(&job(rest)).unwrap().jobs[0].spec.clone()
}

fn refused(rest: &str) -> String {
    compile_str(&job(rest)).unwrap_err().to_string()
}

#[test]
fn a_service_is_declared_by_the_name_the_job_reaches_it_by() {
    let jobs = compile_str(FULL).unwrap().jobs;
    assert_eq!(jobs.len(), 2);
    for (job, version) in jobs.iter().zip(["16", "17"]) {
        let [postgres, redis] = job.spec.services.as_slice() else {
            panic!("{:?}", job.spec.services);
        };
        assert_eq!(postgres.name, "postgres");
        assert_eq!(postgres.image, format!("postgres:{version}"));
        assert_eq!(
            postgres.env,
            [
                ("POSTGRES_PASSWORD".to_owned(), "example".to_owned()),
                ("POSTGRES_DB".to_owned(), "app".to_owned())
            ]
        );
        assert_eq!(
            postgres.ready.as_deref(),
            Some("pg_isready -h localhost -U postgres")
        );
        assert_eq!((postgres.timeout_secs, redis.timeout_secs), (60, 30));
    }
}

#[test]
fn a_job_with_services_runs_in_a_container_whatever_the_workers_default_is() {
    let with = compiled("    services: {db: {image: redis:7}}\n");
    assert_eq!(with.runs_on.isolation, Some(Isolation::Container));
    assert_eq!(compiled("").runs_on.isolation, None);
    for runs_on in [
        "{isolation: microvm}",
        "{os: windows, isolation: native}",
        "{os: windows}",
    ] {
        let why = refused(&format!(
            "    runs_on: {runs_on}\n    services: {{db: {{image: redis:7}}}}\n"
        ));
        let windows = runs_on.contains("windows") && why.contains("names no image");
        assert!(
            windows || why.contains("beside a job in a container"),
            "{why}"
        );
    }
}

#[test]
fn a_service_the_job_could_not_reach_or_wait_for_is_refused() {
    let long = "a".repeat(64);
    for name in [
        "localhost",
        "sentinel",
        "Db",
        "a_b",
        "-a",
        "a-",
        long.as_str(),
    ] {
        let why = refused(&format!("    services: {{{name}: {{image: redis:7}}}}\n"));
        assert!(why.contains("host name"), "{name}: {why}");
    }
    let nine: String = (0..9)
        .map(|n| format!("s{n}: {{image: redis:7}}, "))
        .collect();
    for (body, said) in [
        (format!("{{{nine}}}"), "8"),
        ("{db: {env: {A: b}}}".into(), "image"),
        ("{db: {image: 'a b'}}".into(), "OCI image reference"),
        ("{db: {image: redis:7, timeout: 11m}}".into(), "600 seconds"),
        ("{db: {image: redis:7, ports: [6379]}}".into(), "ports"),
        (
            "{db: {image: redis:7, ready: 'echo ${{ matrix.x }}'}}".into(),
            "matrix.x",
        ),
        (
            "{db: {image: redis:7, env: {A: '${{ event.sha }}'}}}".into(),
            "services.db.env.A",
        ),
        (
            r#"{db: {image: redis:7, env: {A: "a\nb"}}}"#.into(),
            "one line",
        ),
        (
            "{db: {image: redis:7, command: redis-server --requirepass 'a b'}}".into(),
            "list of its arguments",
        ),
        (
            "{db: {image: redis:7, command: ['${{ event.sha }}']}}".into(),
            "services.db.command[0]",
        ),
        ("{db: {image: redis:7, command: []}}".into(), "command"),
        ("{db: {image: redis:7, command: ' '}}".into(), "command"),
    ] {
        let why = refused(&format!("    services: {body}\n"));
        assert!(why.contains(said), "{body}: {why}");
    }
    let why = refused("    services: {db: {image: redis:7}}\n    docker: true\n");
    assert!(why.contains("docker compose"), "{why}");
    let why = refused(
        "    services: {db: {image: redis:7}}\n    reuse: {inputs: [src/**], paths: [out]}\n",
    );
    assert!(why.contains("cannot reuse"), "{why}");
}

#[test]
fn a_services_command_is_a_line_of_words_or_a_list_with_matrix_values() {
    let command = |rest: &str| compiled(rest).services[0].command.clone();
    assert_eq!(command("    services: {db: {image: redis:7}}\n"), [""; 0]);
    assert_eq!(
        command("    services: {db: {image: redis:7, command: redis-server  --port 6380}}\n"),
        ["redis-server", "--port", "6380"]
    );
    assert_eq!(
        command(
            "    matrix: {port: [6380]}\n    services: {db: {image: redis:7, command: [redis-server, --requirepass, 'a b', --port, '${{ matrix.port }}', 7]}}\n"
        ),
        [
            "redis-server",
            "--requirepass",
            "a b",
            "--port",
            "6380",
            "7"
        ]
    );
}

#[test]
fn every_part_of_a_service_is_part_of_what_the_pipeline_is() {
    let digest = |service: &str| {
        compile_str(&job(&format!("    services: {{{service}}}\n")))
            .unwrap()
            .digest
    };
    let forms = [
        "db: {image: redis:7}",
        "cache: {image: redis:7}",
        "db: {image: redis:8}",
        "db: {image: redis:7, env: {A: b}}",
        "db: {image: redis:7, command: redis-server --port 1}",
        "db: {image: redis:7, command: redis-server --port 2}",
        "db: {image: redis:7, ready: redis-cli ping}",
        "db: {image: redis:7, timeout: 2m}",
    ];
    let digests: std::collections::HashSet<_> = forms.iter().map(|form| digest(form)).collect();
    assert_eq!(digests.len(), forms.len());
}

#[test]
fn the_spec_carries_each_services_own_image() {
    let mut spec = RunSpec::new(
        PinnedSource::new("r", &"a".repeat(40), None).unwrap(),
        compile_str(FULL).unwrap(),
    )
    .unwrap();
    let digest = format!("sha256:{}", "b".repeat(64));
    spec.services[1][0].pin(&digest).unwrap();
    let read = RunSpec::decode(&spec.encode().unwrap()).unwrap();
    assert_eq!(read, spec);
    assert_eq!(
        read.services[1][0].to_string(),
        format!("postgres:17@{digest}")
    );
    assert!(!read.services[0][0].is_pinned());
}

#[test]
fn the_explanation_names_services_and_the_registries_they_need() {
    let explained = Explanation::of(&compile_str(FULL).unwrap());
    let text = explained.render_text();
    assert!(
        text.contains("service postgres: postgres:16; ready when `pg_isready -h localhost -U postgres` succeeds, within 60 s"),
        "{text}"
    );
    assert!(
        explained
            .requires
            .unpinned_images
            .contains(&"redis:7-alpine".to_owned())
    );
}
