//! The files in `testdata/text` are what the tools wrote on a Linux host, each run on the same small project: cargo and rustc
//! 1.97, cargo-nextest 0.9.149, gcc 13.3, go 1.27.5 with testify 1, pytest 9.2, vitest 5.1.2, jest 30.5, tsc 7.1, eslint 10.17.
//! Only the directory of the project was replaced, by the one jobs run in.

use super::*;

fn step() -> StepReference {
    StepReference {
        index: 2,
        key: Some("test".into()),
    }
}

/// `test | message | path:line | label=value` of every failure, in the order it was found.
fn found(inputs: &[&[u8]]) -> Vec<String> {
    let mut out = Vec::new();
    for report in parse_text(inputs, &step()) {
        for item in &report.parsed.diagnostics {
            let d = &item.diagnostic;
            assert_eq!(d.validate(), Ok(()), "{d:?}");
            let range = item.input_range.clone().unwrap();
            assert!(range.start <= range.end && range.end <= inputs[report.input].len() as u64);
            let mut line = d.test.as_ref().map_or(String::new(), |t| t.name.clone());
            line.push_str(" | ");
            line.push_str(&d.message.replace('\n', "/"));
            line.push_str(" | ");
            if let Some(source) = &d.source {
                line.push_str(&source.path);
                if let Some(at) = source.line {
                    line.push_str(&format!(":{at}"));
                }
            }
            for v in &d.values {
                line.push_str(&format!(" | {}={}", v.label, v.value.replace('\n', "/")));
            }
            out.push(line);
        }
    }
    out
}

macro_rules! data {
    ($name:literal) => {
        &include_bytes!(concat!("../../testdata/text/", $name))[..]
    };
}

const RUST: [&str; 5] = [
    "tests::claims_once | assertion `left == right` failed: claimed twice | src/lib.rs:16 | left=2 | right=1",
    r#"tests::names_differ | assertion `left == right` failed | src/lib.rs:21 | left="alpha\nbeta" | right="alpha\ngamma""#,
    "tests::never_panics | test did not panic as expected | src/lib.rs:38",
    r#"tests::returns_an_error | "the lease is gone" | "#,
    r#"tests::unwraps | called `Result::unwrap()` on an `Err` value: "no lease" | src/lib.rs:27"#,
];
const CONDITION: &str = "a_condition_holds | assertion failed: left < 2 | tests/flow.rs:4";

#[test]
fn cargo_test_failures_carry_their_test_place_and_values() {
    let all = found(&[data!("cargo-test.txt"), data!("cargo-test.err.txt")]);
    assert_eq!(all[..2], [RUST[1], RUST[0]]);
    assert_eq!(all[2..5], RUST[2..]);
    assert_eq!(all[5..], [CONDITION]);
}

#[test]
fn a_panic_a_passing_test_expected_is_no_failure() {
    let all = found(&[
        data!("cargo-test-nocapture.txt"),
        data!("cargo-test-nocapture.err.txt"),
    ]);
    // What a test returned as its error is printed without its name here, so it is not claimed.
    assert_eq!(all, [RUST[2], RUST[0], RUST[1], RUST[4]]);
    let mut nextest = found(&[b"", data!("nextest.err.txt")]);
    nextest.sort();
    let mut every = RUST.map(str::to_owned).to_vec();
    every.push(CONDITION.into());
    every.sort();
    assert_eq!(nextest, every);
}

#[test]
fn a_program_that_panics_names_the_thread_that_did_first() {
    for data in [
        data!("rust-panic.err.txt"),
        data!("rust-panic-backtrace.err.txt"),
    ] {
        assert_eq!(
            found(&[data])[0],
            " | index out of bounds: the len is 0 but the index is 3 | src/main.rs:5"
        );
    }
    // As Rust wrote it before 1.73.
    assert_eq!(
        found(&[b"thread 'main' panicked at 'no lease', src/main.rs:7:5\nnote: run with `RUST_BACKTRACE=1`\n"]),
        [" | no lease | src/main.rs:7"]
    );
}

#[test]
fn compilers_give_their_errors_and_not_their_warnings() {
    let rustc = [
        " | cannot find value `missing` in this scope: not found in this scope | src/main.rs:5",
        " | mismatched types: expected `u32`, found `&str` | src/main.rs:4",
    ];
    assert_eq!(found(&[data!("cargo-build.err.txt")]), rustc);
    assert_eq!(found(&[data!("cargo-build-color.err.txt")]), rustc);
    let gcc = [
        " | ‘struct queue’ has no member named ‘length’ | c/queue.c:6",
        " | ‘missing’ undeclared (first use in this function) | c/queue.c:12",
    ];
    assert_eq!(found(&[data!("gcc.err.txt")]), gcc);
    assert_eq!(found(&[data!("gcc-color.err.txt")]), gcc);
    assert_eq!(
        found(&[data!("make.err.txt")]),
        gcc.map(|e| e.replace("c/queue.c", "queue.c"))
    );
    assert_eq!(
        found(&[data!("gcc-link.err.txt")]),
        [" | undefined reference to `nowhere' | "]
    );
    assert!(found(&[data!("gcc-absent.err.txt")]).is_empty());
    // Quoted from https://clang.llvm.org/diagnostics.html.
    assert_eq!(
        found(&[
            b"t.c:7:39: error: invalid operands to binary expression ('int' and 'struct A')\n"
        ]),
        [" | invalid operands to binary expression ('int' and 'struct A') | t.c:7"]
    );
}

#[test]
fn go_failures_are_the_innermost_tests_with_what_they_logged_last() {
    let real = [
        "TestClaimsOnce | Claim(1) = 2, want 1 | claim_test.go:15",
        "TestTable/two | claimed twice:/got  2/want 1 | claim_test.go:24",
    ];
    assert_eq!(found(&[data!("go-test-v.txt")]), real);
    // Without -v nothing tells a line that a passing test printed from a result, for go's own tools neither.
    let all = found(&[data!("go-test.txt")]);
    assert_eq!(
        all[0],
        "TestNothing | printed by a passing test | claim_test.go:1"
    );
    assert_eq!(all[1..3], real);
    assert_eq!(
        all[3..],
        ["TestIndex | runtime error: index out of range [3] with length 0 | p/p_test.go:7"]
    );
    for data in [data!("go-build.txt"), data!("go-vet.txt")] {
        assert_eq!(found(&[data]), [" | undefined: missing | bad/bad.go:4"]);
    }
    assert_eq!(
        found(&[data!("go-testify.txt")]),
        [
            "TestAssert | Not equal/claimed twice | a_test.go:11 | expected=1 | actual=2",
            "TestRequire | Received unexpected error:/assert.AnError general error for testing | a_test.go:15",
            r#"TestShape | Not equal | a_test.go:19 | expected=[]string{"a", "b"} | actual=[]string{"a", "c"}"#,
        ]
    );
}

#[test]
fn pytest_failures_are_read_in_every_traceback_style() {
    let once = "test_claims_once | AssertionError: claimed twice/assert 2 == 1/+  where 2 = claim(1) | tests/test_claims.py:13";
    let dicts = "test_dicts | AssertionError: assert {'state': 'qu... 'attempt': 1} == {'state': 'le... 'attempt': 1} | tests/test_claims.py:17";
    let rest = [
        "test_raises | RuntimeError: no lease | tests/test_claims.py:21",
        "test_param[2] | assert 2 == 1 | tests/test_claims.py:26",
    ];
    for data in [
        data!("pytest.txt"),
        data!("pytest-color.txt"),
        data!("pytest-short.txt"),
    ] {
        let all = found(&[data]);
        assert_eq!(
            all[0],
            "test_fixture | ValueError: fixture broke | tests/test_claims.py:31"
        );
        assert_eq!(all[1..3], [once, dicts]);
        assert_eq!(all[3..], rest);
    }
    assert_eq!(
        found(&[data!("pytest-native.txt")]),
        [
            "test_claims_once | AssertionError: claimed twice | tests/test_claims.py",
            "test_raises | RuntimeError: no lease | tests/test_claims.py",
        ]
    );
    let line = found(&[data!("pytest-line.txt")]);
    assert_eq!(line.len(), 5);
    assert_eq!(
        line[3],
        "test_raises | RuntimeError: no lease | tests/test_claims.py"
    );
    assert_eq!(
        found(&[data!("pytest-collect.txt")]),
        [" | ModuleNotFoundError: No module named 'nothing_like_this' | tests/test_imports.py:1"]
    );
}

#[test]
fn pytest_reports_the_last_exception_and_nothing_the_test_printed() {
    assert_eq!(
        found(&[data!("pytest-more.txt")]),
        [
            "TestLease.test_chained | ValueError: no such lease | tests/test_more.py:6",
            "TestLease.test_prints | AssertionError: assert 'a' in 'bcd' | tests/test_more.py:11",
        ]
    );
    assert_eq!(
        found(&[data!("pytest-no.txt")]),
        [
            "TestLease.test_chained | ValueError: no such lease | tests/test_more.py",
            "TestLease.test_prints | AssertionError: assert 'a' in 'bcd' | tests/test_more.py",
        ]
    );
}

#[test]
fn vitest_and_jest_failures_carry_expected_and_received() {
    assert_eq!(
        found(&[data!("vitest.txt"), data!("vitest.err.txt")]),
        [
            " | Error: Cannot find module '../src/nowhere.js' imported from /workspace/test/broken.test.js | test/broken.test.js:1",
            "claim > claims once | AssertionError: expected 2 to be 1 // Object.is equality | test/claim.test.js:10 | Expected=1 | Received=2",
            "claim > keeps the shape | AssertionError: expected { state: 'queued', attempt: 1 } to deeply equal { state: 'leased', attempt: 1 } | test/claim.test.js:13 | Expected=\"state\": \"leased\", | Received=\"state\": \"queued\",",
            "claim > throws | Error: no lease | src/claim.js:2",
            "claim > is true | AssertionError: must be leased: expected false to be truthy | test/claim.test.js:19 | Expected=true | Received=false",
        ]
    );
    for data in [data!("jest.err.txt"), data!("jest-color.err.txt")] {
        let mut all = found(&[data]);
        all.sort();
        assert_eq!(
            all,
            [
                " | Cannot find module '../src/nowhere.js' from 'broken.test.js' | jest/broken.test.js",
                "claim › claims once | expect(received).toBe(expected) // Object.is equality | claim.test.js:9 | Expected=1 | Received=2",
                "claim › keeps the shape | expect(received).toEqual(expected) // deep equality | claim.test.js:12 | Expected=\"state\": \"leased\", | Received=\"state\": \"queued\",",
                "claim › throws | no lease | claim.test.js:15",
            ]
        );
    }
}

#[test]
fn typescript_and_eslint_errors() {
    let tsc = [
        r#" | Type '"lost"' is not assignable to type '"leased" | "queued"'. | src/handler.ts:3"#,
        " | Type 'string' is not assignable to type 'number'. | src/handler.ts:5",
        " | Property 'state' is missing in type '{ id: number; }' but required in type 'Delivery'. | src/handler.ts:6",
    ];
    assert_eq!(found(&[data!("tsc.txt")]), tsc);
    assert_eq!(found(&[data!("tsc-pretty.txt")]), tsc);
    for data in [data!("eslint.txt"), data!("eslint-color.txt")] {
        assert_eq!(
            found(&[data]),
            [
                " | 'once' is never reassigned. Use 'const' instead | src/lint.js:2",
                " | 'missing' is not defined | src/lint.js:4",
            ]
        );
    }
    let codes: Vec<_> = parse_text(&[data!("tsc.txt")], &step())[0]
        .parsed
        .diagnostics
        .iter()
        .map(|d| d.diagnostic.code.clone().unwrap())
        .collect();
    assert_eq!(codes, ["TS2322", "TS2322", "TS2741"]);
}

#[test]
fn text_that_only_looks_like_a_failure_gives_no_answer() {
    for text in [
        "test tests::handles_failed_claims ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored\n",
        "error: could not reach the registry, trying again\nerror[E0001]: made up\n\n",
        "Error: something was logged\nFAIL is not a result\nassert 1 == 2\n",
        "FAILED tests/test_a.py::test_b - no summary stands above this\nE   assert 1 == 2\n",
        "  ● not under a file\n\n    Expected: 1\n",
        " FAIL  test/a.test.ts > printed by a program\nAssertionError: expected 1 to be 2\n",
        "/workspace/src/a.js\n  2:7  error  no count proves this list  some-rule\n",
        "note: see src/lib.rs:4:2: error handling\nhttp://localhost:80/x: error: refused\n",
        "--- a/claim_test.go\n+++ b/claim_test.go\n--- FAIL: not a result\n",
        "x.o:(.text+0x9): undefined reference to `nowhere'\n",
        "=== RUN   TestReal\n--- FAIL: TestPrinted (0.00s)\n    a_test.go:3: printed\n--- PASS: TestReal (0.00s)\nPASS\nok  \tp\t0.1s\n",
    ] {
        assert_eq!(found(&[text.as_bytes()]), Vec::<String>::new(), "{text}");
    }
    // A passing program prints a warning in the compiler's format.
    assert!(found(&[b"src/a.c:3:1: warning: error: is only a word here\n"]).is_empty());
}

#[test]
fn a_terminal_rewrites_lines_and_bytes_need_not_be_text() {
    let out = b"  1%\r 50%\r\x1b[2Ksrc/a.c:3:1: \x1b]8;;http://x\x07error: \x1b]8;;\x1b\\bad \xff token\r\n";
    assert_eq!(found(&[out]), [" | bad \u{fffd} token | src/a.c:3"]);
    assert!(found(&[b"\x1b[", b"\x1b", b"\x1b]", b""]).is_empty());
}

#[test]
fn what_is_kept_is_bounded_whatever_is_written() {
    let long = "x".repeat(MAX_LINE_BYTES);
    let mut text = format!("src/a.c:1:1: error: {long}\n");
    for i in 0..300 {
        text.push_str(&format!(
            "src/a.c:{}:1: error: {}\n",
            i + 1,
            "y".repeat(6 << 10)
        ));
    }
    let reports = parse_text(&[text.as_bytes()], &step());
    let parsed = &reports[0].parsed;
    assert_eq!(parsed.diagnostics.len(), MAX_FOUND);
    assert_eq!(parsed.omitted_diagnostics, 200);
    assert!(
        parsed
            .diagnostics
            .iter()
            .all(|d| d.diagnostic.message.len() <= MAX_MESSAGE_BYTES)
    );
    let go: String = (0..100_000)
        .map(|i| format!("--- FAIL: T{i} (0.00s)\n    a_test.go:1: x\n"))
        .collect();
    let reports = parse_text(&[go.as_bytes()], &step());
    assert_eq!(reports[0].parsed.diagnostics.len(), MAX_FOUND);
}

/// Not a check of speed, only that the time grows with the input: run it by hand for the figure.
#[test]
#[ignore = "a measurement"]
fn throughput() {
    let mut text = Vec::new();
    while text.len() < 64 << 20 {
        for data in [
            data!("cargo-test.txt"),
            data!("pytest-color.txt"),
            data!("vitest.err.txt"),
            data!("go-test.txt"),
        ] {
            text.extend_from_slice(data);
        }
    }
    let started = std::time::Instant::now();
    let reports = parse_text(&[&text], &step());
    println!(
        "{} MiB in {:?}, {} reports",
        text.len() >> 20,
        started.elapsed(),
        reports.len()
    );
}
