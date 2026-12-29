use sentinel_pipeline::{CompiledPipeline, Explanation, compile_document, compile_str};

const STEPS: &str = "image: alpine:3, steps: [{id: s, run: 'true'}]";

fn compile(text: &str) -> CompiledPipeline {
    compile_str(text).unwrap_or_else(|e| panic!("compiles: {e}"))
}

fn error(text: &str) -> String {
    compile_str(text).unwrap_err().to_string()
}

fn left_out(p: &CompiledPipeline, changed: &[&str]) -> Vec<String> {
    let changed: Vec<String> = changed.iter().map(|f| (*f).to_owned()).collect();
    p.left_out(&changed, ".sentinel.yml")
        .into_iter()
        .zip(&p.jobs)
        .filter(|(out, _)| *out)
        .map(|(_, job)| job.name.clone())
        .collect()
}

#[test]
fn a_job_is_left_out_when_nothing_it_names_changed() {
    let p = compile(&format!(
        "schema: 1\non: [push]\njobs:\n  always: {{{STEPS}}}\n  docs: {{paths: [docs, '*.md'], {STEPS}}}\n  server: {{paths: ['!docs', '!**/*.md'], {STEPS}}}\n"
    ));
    assert!(p.filters_paths());
    assert_eq!(left_out(&p, &["src/a.rs"]), ["docs"]);
    assert_eq!(left_out(&p, &["README.md"]), ["server"]);
    assert_eq!(left_out(&p, &["README.md", "src/a.rs"]), [""; 0]);
    assert_eq!(
        left_out(&p, &[]),
        ["docs", "server"],
        "known to be the same"
    );
    assert_eq!(left_out(&p, &["README.md", ".sentinel.yml"]), [""; 0]);
}

#[test]
fn the_paths_of_a_pipeline_hold_for_all_its_jobs() {
    let p = compile(&format!(
        "schema: 1\non: [push]\npaths: [server]\njobs:\n  a: {{{STEPS}}}\n  b: {{paths: [server/b], {STEPS}}}\n"
    ));
    assert_eq!(left_out(&p, &["web/x"]), ["a", "b"]);
    assert_eq!(left_out(&p, &["server/a"]), ["b"]);
    assert_eq!(left_out(&p, &["server/b/x"]), [""; 0]);
    let text = Explanation::of(&p).render_text();
    assert!(text.contains("\npaths: server\n"), "{text}");
    assert!(text.contains("\n  paths: server/b\n"), "{text}");
}

#[test]
fn too_long_a_list_leaves_nothing_out() {
    let p = compile(&format!(
        "schema: 1\non: [push]\njobs:\n  a: {{paths: [src], {STEPS}}}\n"
    ));
    let many = vec!["docs/x".to_owned(); sentinel_pipeline::paths::MAX_CHANGED_FILES + 1];
    assert_eq!(p.left_out(&many[1..], "ci.yml"), [true]);
    assert_eq!(p.left_out(&many, "ci.yml"), [false]);
}

#[test]
fn every_cell_of_a_matrix_can_have_its_own_paths() {
    let p = compile(
        "schema: 1\non: [push]\njobs:\n  t:\n    matrix: {app: [web, api]}\n    paths: ['apps/${{ matrix.app }}', shared]\n    image: alpine:3\n    steps: [{id: s, run: 'true'}]\n",
    );
    assert_eq!(left_out(&p, &["apps/web/x"]).len(), 1);
    assert!(left_out(&p, &["apps/web/x"])[0].contains("api"));
    assert_eq!(left_out(&p, &["shared/x"]), [""; 0]);
}

#[test]
fn paths_are_part_of_the_digest_and_of_named_pipelines() {
    let of = |paths: &str| {
        compile(&format!(
            "schema: 1\non: [push]\njobs:\n  a: {{{paths}{STEPS}}}\n"
        ))
        .digest
    };
    assert_ne!(of(""), of("paths: [a], "));
    assert_ne!(of("paths: [a], "), of("paths: [b], "));
    let named = compile_document(&format!(
        "schema: 1\npipelines:\n  web: {{on: [push], paths: [web], jobs: {{a: {{{STEPS}}}}}}}\n"
    ))
    .unwrap();
    assert_eq!(named[0].paths, ["web"]);
}

#[test]
fn a_pattern_that_cannot_work_is_refused_where_it_stands() {
    let job = |paths: &str| {
        error(&format!(
            "schema: 1\non: [push]\njobs:\n  a: {{paths: {paths}, {STEPS}}}\n"
        ))
    };
    assert!(job("['src/']").contains("jobs.a.paths[0]"));
    assert!(job("[ok, '../x']").contains("jobs.a.paths[1]"));
    assert!(job("['${{ event.branch }}']").contains("matrix"));
    assert!(job("[]").contains("jobs.a.paths"));
    assert!(
        error(&format!(
            "schema: 1\non: [push]\npaths: [/x]\njobs:\n  a: {{{STEPS}}}\n"
        ))
        .contains("paths[0]")
    );
}
