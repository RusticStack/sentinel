//! Variables whose value comes from the run: which expressions they take, and which names never take one.

use sentinel_pipeline::{Explanation, compile_str};

fn job(env: &str) -> String {
    format!(
        "schema: 1\non: [push]\ninputs:\n  target: {{type: string, max_length: 40, default: all}}\njobs:\n  a:\n    image: busybox\n    steps: [{{id: s, run: echo, env: {{{env}}}}}]\n"
    )
}

#[test]
fn a_variable_takes_facts_of_the_run() {
    for value in [
        "${{ event.branch }}",
        "${{ event.pr_number }}",
        "${{ inputs.target }}",
        "${{ repo.name }}/${{ inputs.target }}@${{ event.sha }}",
        "${{ event.branch == 'main' }}",
        "${{ null }}",
    ] {
        let compiled = compile_str(&job(&format!("V: \"{value}\""))).unwrap();
        let explained = Explanation::of(&compiled).unresolved;
        let noted = explained.iter().any(|u| u.path == "jobs.a.steps.s.env.V");
        assert_eq!(noted, value != "${{ null }}", "{value}");
    }
}

#[test]
fn a_value_that_could_not_be_set_is_refused_when_the_file_is_compiled() {
    for (value, says) in [
        ("${{ event.brnch }}", "unknown context field"),
        ("${{ inputs.other }}", "names no input"),
        ("${{ event.sha", "unterminated"),
        ("v${{ event.tag }}", "may have no value"),
        ("${{ success() }}", "status function"),
        ("${{ cancelled() }}", "status function"),
        ("${{ hash_files('a') }}", "hash_files"),
        ("${{ needs.b.result }}", "needs"),
        ("${{ matrix.jdk }}", "names no matrix axis"),
    ] {
        let error = compile_str(&job(&format!("V: \"{value}\"")))
            .unwrap_err()
            .to_string();
        assert!(error.contains(says), "{value}: {error}");
    }
}

#[test]
fn no_value_of_the_run_steers_the_shell_that_starts_the_step() {
    for name in [
        "SENTINEL_SHA",
        "CI",
        "PATH",
        "HOME",
        "LD_PRELOAD",
        "BASH_ENV",
        "ENV",
        "IFS",
    ] {
        let error = compile_str(&job(&format!("{name}: \"${{{{ event.ref }}}}\"")))
            .unwrap_err()
            .to_string();
        assert!(error.contains("takes no value from the run"), "{error}");
        compile_str(&job(&format!("{name}: stated"))).unwrap();
    }
}

#[test]
fn a_secret_and_a_value_never_share_a_name() {
    let text = "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    secrets: [TOKEN]\n    env: {TOKEN: '${{ event.ref }}'}\n    steps: [{id: s, run: echo, secrets: [TOKEN]}]\n";
    assert!(
        compile_str(text)
            .unwrap_err()
            .to_string()
            .contains("conflicts")
    );
}

#[test]
fn a_command_never_takes_a_value_of_the_run_as_text() {
    let text = "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    steps: [{id: s, run: 'echo ${{ event.ref }}'}]\n";
    let compiled = compile_str(text).unwrap();
    assert_eq!(compiled.jobs[0].spec.steps[0].run, "echo ${{ event.ref }}");
}
