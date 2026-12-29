use sentinel_pipeline::{
    compile_str,
    schema::{Approval, Approvers},
};

fn job(approval: &str) -> Result<sentinel_pipeline::CompiledPipeline, String> {
    compile_str(&format!(
        "schema: 1\non: [push]\njobs:\n  ship:\n    image: alpine:3\n    approval: {approval}\n    steps: [{{ id: s, run: 'true' }}]\n"
    ))
    .map_err(|e| e.to_string())
}

#[test]
fn an_approval_is_a_question_who_may_answer_it_and_how_long() {
    let of = |text: &str| job(text).unwrap().jobs[0].spec.approval.clone().unwrap();
    assert_eq!(
        of("{ ask: ' Deploy? ' }"),
        Approval {
            ask: "Deploy?".into(),
            by: Approvers::Admins,
            not_author: false,
            timeout_secs: 7 * 86_400,
        }
    );
    assert_eq!(of("{ ask: \"De\\u202eploy\\u200b?\" }").ask, "Deploy?");
    assert_eq!(
        of("{ ask: 'Deploy?', by: members, not_author: true, timeout: 30d }"),
        Approval {
            ask: "Deploy?".into(),
            by: Approvers::Members,
            not_author: true,
            timeout_secs: 30 * 86_400,
        }
    );
}

#[test]
fn an_approval_nobody_could_answer_or_read_is_refused() {
    for (text, why) in [
        ("{}", "jobs.ship.approval.ask"),
        ("{ ask: ' ' }", "one line"),
        ("{ ask: \"a\\nb\" }", "one line"),
        ("{ ask: \"\\u202e\\u200b\" }", "one line"),
        ("{ ask: 'Deploy?', by: everyone }", "members or admins"),
        ("{ ask: 'Deploy?', timeout: 31d }", "at most 30d"),
        ("{ ask: 'Deploy?', timeout: 0s }", "at most 30d"),
        ("{ ask: 'Deploy?', when: always }", "when"),
        ("{ ask: 'Deploy ${{ branch }}?' }", "takes no expression"),
    ] {
        let refused = job(text).unwrap_err();
        assert!(refused.contains(why), "{text}: {refused}");
    }
    let long = format!("{{ ask: '{}' }}", "x".repeat(201));
    assert!(job(&long).is_err());
}

#[test]
fn the_question_of_a_matrix_job_names_its_cell_and_changes_what_the_pipeline_is() {
    let of = |ask: &str| {
        compile_str(&format!(
            "schema: 1\non: [push]\njobs:\n  ship:\n    image: alpine:3\n    matrix: {{ to: [eu, us] }}\n    approval: {{ ask: '{ask}' }}\n    steps: [{{ id: s, run: 'true' }}]\n"
        ))
        .unwrap()
    };
    let pipeline = of("Deploy ${{ matrix.to }}?");
    let asks: Vec<&str> = pipeline
        .jobs
        .iter()
        .map(|job| job.spec.approval.as_ref().unwrap().ask.as_str())
        .collect();
    assert_eq!(asks, ["Deploy eu?", "Deploy us?"]);
    assert_ne!(of("Deploy?").digest, of("Really?").digest);
}
