//! `serde_json` bounds its recursion per parse. Its `raw_value` feature, which Cargo turns on for the
//! whole binary when any crate asks for it, once let a string inside a `Value` start another parse
//! with a fresh bound, so a body far under the size limits could overflow the stack.

use serde_json::Value;

const KEY: &str = "$serde_json::private::RawValue";

/// Arrays to just under one parse's bound, holding an object whose string is the next layer.
/// Quotes and backslashes are written as `\u` escapes so a layer costs bytes, not a doubling.
fn layered(layers: usize) -> String {
    let mut inner = String::from("0");
    for _ in 0..layers {
        let escaped = inner.replace('\\', "\\u005c").replace('"', "\\u0022");
        inner = format!(
            "{}{{\"{KEY}\":\"{escaped}\"}}{}",
            "[".repeat(120),
            "]".repeat(120)
        );
    }
    inner
}

#[test]
fn a_string_inside_a_value_never_starts_another_parse() {
    let body = layered(200);
    assert!(
        body.len() < sentinel_protocol::limits::MAX_API_BODY_BYTES,
        "{} bytes",
        body.len()
    );
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let mut value: Value = serde_json::from_str(&body).unwrap();
            while let Value::Array(items) = &mut value {
                value = items.pop().unwrap();
            }
            assert!(value[KEY].is_string());
        })
        .unwrap()
        .join()
        .unwrap();
}
